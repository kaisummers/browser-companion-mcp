import crypto from "node:crypto";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { get_process_start_time, verify_process_start_time } from "./companion-identity.js";

/**
 * AG-INC-024 (0.5.0, Option B): Minimal detached CDP pipe holder.
 *
 * Keeps a Chromium-family browser alive across MCP companion restarts while still opening ZERO
 * TCP ports on loopback. The holder spawns the browser with --remote-debugging-pipe (fds 3/4)
 * and relays whole NUL-delimited JSON-RPC frames to a single authenticated local client over a
 * private 0700/0600 Unix domain socket guarded by a 32-byte random token.
 *
 * Platform support: Linux and macOS (Unix domain sockets). Windows named-pipe holder is not in 0.5.0.
 */

export const HOLDER_SOCKET_NAME = "cdp.sock";
export const HOLDER_TOKEN_NAME = "cdp.token";
export const HOLDER_AUTH_TIMEOUT_MS = 2_000;
export const HOLDER_MAX_AUTH_BYTES = 4_096;
/** Conservative POSIX sun_path limit (104 bytes on macOS, 108 on Linux). */
export const MAX_UNIX_SOCKET_PATH_BYTES = 104;

export interface PipeHolderPaths {
  dir: string;
  socket_path: string;
  token_path: string;
}

export interface PipeHolderLaunchSpec {
  browser_bin: string;
  args: string[];
  log_path: string;
  socket_dir: string;
  companion_id: string;
  env?: Record<string, string>;
}

export interface PipeHolderReady {
  ok: true;
  holder_pid: number;
  holder_start_time?: string;
  browser_pid: number;
  browser_start_time?: string;
  socket_path: string;
  token_path: string;
}

export interface PipeHolderControlReply {
  bcmHolder: "ok" | "busy" | "error";
  staleSessionIds?: string[];
  error?: string;
}

function current_uid(): number {
  if (typeof process.getuid !== "function") {
    throw new Error("Unix-socket CDP pipe holder is only supported on Linux and macOS (Windows named-pipe holder is not in 0.5.0).");
  }
  return process.getuid();
}

/**
 * Compute the private runtime directory, socket path, and token path for a companion ID.
 * Uses $XDG_RUNTIME_DIR/browser-companion-mcp/<companionId> when available, falling back to
 * os.tmpdir()/browser-companion-mcp-<uid>/<companionId> (or a compact hash path if sun_path > 104 bytes).
 */
export function pipe_holder_paths(companion_id: string, env: NodeJS.ProcessEnv = process.env): PipeHolderPaths {
  if (process.platform === "win32") {
    throw new Error("Unix-socket CDP pipe holder is only supported on Linux and macOS (Windows named-pipe holder is not in 0.5.0).");
  }
  const clean_id = companion_id.replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!clean_id) throw new Error("Invalid companionId for pipe holder path.");
  const uid = current_uid();
  const runtime_dir = env.XDG_RUNTIME_DIR?.trim();
  const primary_base = runtime_dir
    ? path.join(runtime_dir, "browser-companion-mcp")
    : path.join(os.tmpdir(), `browser-companion-mcp-${uid}`);
  const primary_dir = path.join(primary_base, clean_id);
  const primary_sock = path.join(primary_dir, HOLDER_SOCKET_NAME);
  if (Buffer.byteLength(primary_sock, "utf8") <= MAX_UNIX_SOCKET_PATH_BYTES) {
    return {
      dir: primary_dir,
      socket_path: primary_sock,
      token_path: path.join(primary_dir, HOLDER_TOKEN_NAME),
    };
  }
  // Fallback when XDG_RUNTIME_DIR / tmpdir is long (e.g. macOS /var/folders/...): keep sun_path <= 104 bytes.
  const short_hash = crypto.createHash("sha256").update(companion_id).digest("hex").slice(0, 24);
  const fallback_base = path.join(os.tmpdir(), `bcm-${uid}`);
  const fallback_dir = path.join(fallback_base, short_hash);
  const fallback_sock = path.join(fallback_dir, HOLDER_SOCKET_NAME);
  if (Buffer.byteLength(fallback_sock, "utf8") > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new Error(`Unix socket path exceeds ${MAX_UNIX_SOCKET_PATH_BYTES} bytes: ${fallback_sock}`);
  }
  return {
    dir: fallback_dir,
    socket_path: fallback_sock,
    token_path: path.join(fallback_dir, HOLDER_TOKEN_NAME),
  };
}

/**
 * Create (if absent) and strictly verify the holder directory and its parent:
 * - Parent directory must not be a symlink, must be a directory owned by current UID, and not group/world writable.
 * - Holder directory must not be a symlink, must be a directory owned by current UID, with EXACT mode 0o700.
 * Never silently chmods an existing directory with wrong permissions: refuses to start instead.
 */
export function ensure_and_verify_holder_dir(dir: string): void {
  const uid = current_uid();
  const resolved = path.resolve(dir);
  const parent = path.dirname(resolved);

  let parent_stat: fs.Stats;
  try {
    parent_stat = fs.lstatSync(parent);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
    fs.chmodSync(parent, 0o700);
    parent_stat = fs.lstatSync(parent);
  }
  if (parent_stat.isSymbolicLink() || !parent_stat.isDirectory()) {
    throw new Error(`Refusing to start pipe holder: parent path ${parent} is not a real directory.`);
  }
  if (parent_stat.uid !== uid) {
    throw new Error(`Refusing to start pipe holder: parent directory ${parent} is not owned by UID ${uid}.`);
  }
  if ((parent_stat.mode & 0o022) !== 0) {
    throw new Error(`Refusing to start pipe holder: parent directory ${parent} is group/world writable (mode ${(parent_stat.mode & 0o777).toString(8)}).`);
  }

  let dir_stat: fs.Stats;
  try {
    dir_stat = fs.lstatSync(resolved);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    fs.mkdirSync(resolved, { mode: 0o700 });
    fs.chmodSync(resolved, 0o700);
    dir_stat = fs.lstatSync(resolved);
  }
  if (dir_stat.isSymbolicLink() || !dir_stat.isDirectory()) {
    throw new Error(`Refusing to start pipe holder: socket directory ${resolved} is not a real directory.`);
  }
  if (dir_stat.uid !== uid) {
    throw new Error(`Refusing to start pipe holder: socket directory ${resolved} is not owned by UID ${uid}.`);
  }
  const mode = dir_stat.mode & 0o777;
  if (mode !== 0o700) {
    throw new Error(`Refusing to start pipe holder: socket directory ${resolved} has mode 0${mode.toString(8)} (required 0700).`);
  }
}

function pid_alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function cmdline_of(pid: number): string {
  try {
    if (process.platform === "linux") {
      return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ");
    }
    if (process.platform === "darwin") {
      return execFileSync("ps", ["-o", "command=", "-p", String(pid)], { encoding: "utf8", timeout: 2000 });
    }
  } catch {
    // Process gone or unreadable.
  }
  return "";
}

/**
 * AG-PRB-008: verify that a recorded holder process is still alive, has the same OS process start time,
 * and (when cmdline is readable) is actually our pipe-holder.js for the expected companionId.
 */
export function is_holder_process_alive(
  holder_pid: number | undefined,
  holder_start_time: string | undefined,
  companion_id?: string,
): boolean {
  if (!holder_pid || !Number.isInteger(holder_pid) || holder_pid <= 0) return false;
  if (!pid_alive(holder_pid)) return false;
  if (holder_start_time && !verify_process_start_time(holder_pid, holder_start_time)) return false;
  const cmd = cmdline_of(holder_pid);
  if (cmd) {
    if (!cmd.includes("pipe-holder")) return false;
    if (companion_id && !cmd.includes(companion_id)) return false;
  }
  return true;
}

/**
 * Remove stale socket and token files ONLY after proving the recorded holder process is gone
 * (PID dead or OS start time no longer matches). Returns true when safe to proceed.
 */
export function cleanup_stale_holder_files(opts: {
  socket_path?: string;
  token_path?: string;
  holder_pid?: number;
  holder_start_time?: string;
  companion_id?: string;
}): boolean {
  if (opts.holder_pid && is_holder_process_alive(opts.holder_pid, opts.holder_start_time, opts.companion_id)) {
    return false;
  }
  if (opts.socket_path) {
    try { fs.rmSync(opts.socket_path, { force: true }); } catch { /* ignore */ }
  }
  if (opts.token_path) {
    try { fs.rmSync(opts.token_path, { force: true }); } catch { /* ignore */ }
  }
  return true;
}

/** Read and validate the 0600 holder token file (rejecting symlinks or group/world-accessible files). */
export function read_holder_token(token_path: string): string {
  const uid = current_uid();
  const st = fs.lstatSync(token_path);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read pipe holder token: ${token_path} is not a regular file.`);
  }
  if (st.uid !== uid) {
    throw new Error(`Refusing to read pipe holder token: ${token_path} is not owned by UID ${uid}.`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`Refusing to read pipe holder token: ${token_path} permissions are too open (0${(st.mode & 0o777).toString(8)}).`);
  }
  const token = fs.readFileSync(token_path, "utf8").trim();
  if (token.length < 32) {
    throw new Error("Pipe holder token file is empty or corrupt.");
  }
  return token;
}

/** Resolve the compiled dist/src/pipe-holder.js entrypoint beside this module. */
export function pipe_holder_entry_path(): string {
  return fileURLToPath(import.meta.url);
}

/**
 * Spawn a detached pipe-holder process, send it the launch spec on stdin, and wait for its single
 * JSON ready line on stdout. Once ready, closes stdio pipes and unrefs the holder so it survives
 * companion exit.
 */
export async function spawn_pipe_holder(spec: PipeHolderLaunchSpec, timeout_ms = 10_000): Promise<PipeHolderReady> {
  const entry = pipe_holder_entry_path();
  const child = spawn(process.execPath, [entry, "--companion-id", spec.companion_id], {
    detached: true,
    stdio: ["pipe", "pipe", "pipe"],
    env: spec.env ?? process.env,
  });

  return new Promise<PipeHolderReady>((resolve, reject) => {
    let settled = false;
    let out_buf = "";
    let err_buf = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill("SIGTERM"); } catch { /* ignore */ }
      reject(new Error(`Timed out waiting for pipe holder startup${err_buf ? `: ${err_buf.trim()}` : ""}`));
    }, timeout_ms);

    const finish_err = (msg: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child.stdout?.destroy(); } catch { /* ignore */ }
      try { child.stderr?.destroy(); } catch { /* ignore */ }
      reject(new Error(msg));
    };

    child.stderr?.on("data", (c: Buffer) => {
      if (err_buf.length < 4096) err_buf += c.toString("utf8");
    });

    child.stdout?.on("data", (c: Buffer) => {
      if (settled) return;
      out_buf += c.toString("utf8");
      const nl = out_buf.indexOf("\n");
      if (nl < 0) return;
      const line = out_buf.slice(0, nl).trim();
      settled = true;
      clearTimeout(timer);
      try { child.stdout?.destroy(); } catch { /* ignore */ }
      try { child.stderr?.destroy(); } catch { /* ignore */ }
      try {
        const parsed = JSON.parse(line) as PipeHolderReady | { ok: false; error?: string };
        if (parsed && parsed.ok === true && typeof parsed.browser_pid === "number" && typeof parsed.holder_pid === "number") {
          child.unref();
          resolve(parsed);
        } else {
          const err_msg = (parsed as { error?: string })?.error || "Pipe holder returned an invalid startup response.";
          try { child.kill("SIGTERM"); } catch { /* ignore */ }
          reject(new Error(err_msg));
        }
      } catch (err) {
        try { child.kill("SIGTERM"); } catch { /* ignore */ }
        reject(new Error(`Failed to parse pipe holder startup response: ${(err as Error).message}`));
      }
    });

    child.once("error", (err) => finish_err(`Failed to spawn pipe holder: ${err.message}`));
    child.once("exit", (code, sig) => {
      finish_err(`Pipe holder exited during startup (code=${code}, signal=${sig})${err_buf ? `: ${err_buf.trim()}` : ""}`);
    });

    try {
      child.stdin?.end(JSON.stringify(spec) + "\n", "utf8");
    } catch (err) {
      finish_err(`Failed to send launch spec to pipe holder: ${(err as Error).message}`);
    }
  });
}

/**
 * Send a graceful shutdown control frame to a running pipe holder over its authenticated Unix socket.
 * Resolves to true when the holder acknowledges/closes; falls back cleanly on error.
 */
export async function request_holder_shutdown(socket_path: string, token: string, timeout_ms = 3_000): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(ok);
    };
    const sock = net.createConnection(socket_path);
    const timer = setTimeout(() => finish(false), timeout_ms);
    let buf: Buffer = Buffer.alloc(0);
    let authed = false;

    sock.once("connect", () => {
      sock.write(token + "\0", "utf8");
    });
    sock.on("data", (chunk: Buffer) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      const nul = buf.indexOf(0);
      if (nul < 0) return;
      const frame = buf.subarray(0, nul).toString("utf8");
      buf = buf.subarray(nul + 1);
      if (!authed) {
        try {
          const parsed = JSON.parse(frame) as PipeHolderControlReply;
          if (parsed.bcmHolder === "ok") {
            authed = true;
            sock.write(JSON.stringify({ bcmHolder: "shutdown" }) + "\0", "utf8");
            return;
          }
        } catch { /* ignore */ }
        finish(false);
      }
    });
    sock.once("close", () => finish(authed));
    sock.once("error", () => finish(authed));
  });
}

// =================================================================================================
// Standalone holder daemon runtime (executed when spawned as dist/src/pipe-holder.js)
// =================================================================================================

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function constant_time_equal(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function run_holder_daemon(): Promise<void> {
  process.on("SIGPIPE", () => { /* ignore broken stdio/socket pipe */ });

  const fail_startup = (err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    try {
      process.stdout.write(JSON.stringify({ ok: false, error: message }) + "\n");
    } catch { /* ignore */ }
    process.exit(1);
  };

  let raw_spec = "";
  try {
    raw_spec = await new Promise<string>((resolve, reject) => {
      let data = "";
      process.stdin.setEncoding("utf8");
      process.stdin.on("data", (c: string) => {
        data += c;
        if (data.length > 256 * 1024) reject(new Error("Pipe holder launch spec too large."));
      });
      process.stdin.on("end", () => resolve(data));
      process.stdin.on("error", reject);
    });
  } catch (err) {
    fail_startup(err);
    return;
  }

  let spec: PipeHolderLaunchSpec;
  try {
    spec = JSON.parse(raw_spec.trim()) as PipeHolderLaunchSpec;
    if (!spec.browser_bin || !Array.isArray(spec.args) || !spec.socket_dir || !spec.companion_id) {
      throw new Error("Incomplete pipe holder launch spec.");
    }
  } catch (err) {
    fail_startup(err);
    return;
  }

  // Strictly verify socket directory ownership and 0700 permissions before touching anything.
  try {
    ensure_and_verify_holder_dir(spec.socket_dir);
  } catch (err) {
    fail_startup(err);
    return;
  }

  const socket_path = path.join(spec.socket_dir, HOLDER_SOCKET_NAME);
  const token_path = path.join(spec.socket_dir, HOLDER_TOKEN_NAME);

  // Zero race window: umask 0077 before creating token file or listening on Unix socket.
  process.umask(0o077);

  if (fs.existsSync(socket_path)) {
    fail_startup(new Error(`Socket path already exists: ${socket_path}. Refusing to overwrite a potentially live holder socket.`));
    return;
  }

  const token = crypto.randomBytes(32).toString("hex");
  const expected_token_buf = Buffer.from(token, "utf8");
  const token_tmp = `${token_path}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(token_tmp, token + "\n", { mode: 0o600 });
    fs.chmodSync(token_tmp, 0o600);
    fs.renameSync(token_tmp, token_path);
  } catch (err) {
    try { fs.rmSync(token_tmp, { force: true }); } catch { /* ignore */ }
    fail_startup(err);
    return;
  }

  const cleanup_files = () => {
    try { fs.rmSync(socket_path, { force: true }); } catch { /* ignore */ }
    try { fs.rmSync(token_path, { force: true }); } catch { /* ignore */ }
  };

  let browser_proc: ChildProcess | undefined;
  let to_browser: Writable | undefined;
  let from_browser: Readable | undefined;
  let active_client: net.Socket | null = null;
  let current_client_ids = new Set<number>();
  let pending_attach_ids = new Set<number>();
  let attached_sessions = new Set<string>();
  let browser_buf: Buffer = Buffer.alloc(0);
  let shutting_down = false;

  const terminate_browser_and_exit = async (code: number): Promise<void> => {
    if (shutting_down) return;
    shutting_down = true;
    try { server.close(); } catch { /* ignore */ }
    if (active_client && !active_client.destroyed) {
      try { active_client.destroy(); } catch { /* ignore */ }
    }
    active_client = null;
    if (browser_proc && browser_proc.pid && pid_alive(browser_proc.pid)) {
      try {
        if (to_browser && !to_browser.destroyed) {
          to_browser.write(JSON.stringify({ id: 2_147_483_000, method: "Browser.close", params: {} }) + "\0", "utf8");
        }
      } catch { /* ignore */ }
      const deadline = Date.now() + 3_000;
      while (Date.now() < deadline && pid_alive(browser_proc.pid)) {
        await sleep(80);
      }
      if (pid_alive(browser_proc.pid)) {
        try { process.kill(-browser_proc.pid, "SIGTERM"); } catch { /* ignore */ }
        try { process.kill(browser_proc.pid, "SIGTERM"); } catch { /* ignore */ }
        const term_deadline = Date.now() + 2_500;
        while (Date.now() < term_deadline && pid_alive(browser_proc.pid)) {
          await sleep(80);
        }
      }
      if (pid_alive(browser_proc.pid)) {
        try { process.kill(-browser_proc.pid, "SIGKILL"); } catch { /* ignore */ }
        try { process.kill(browser_proc.pid, "SIGKILL"); } catch { /* ignore */ }
      }
    }
    try { to_browser?.destroy(); } catch { /* ignore */ }
    try { from_browser?.destroy(); } catch { /* ignore */ }
    cleanup_files();
    process.exit(code);
  };

  const handle_client_frame = (raw: Buffer) => {
    if (raw.length === 0 || !to_browser || to_browser.destroyed) return;
    let parsed: Record<string, unknown> | undefined;
    try {
      parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== "object") return;
    if (parsed.bcmHolder === "shutdown") {
      void terminate_browser_and_exit(0);
      return;
    }
    if (typeof parsed.id === "number") {
      current_client_ids.add(parsed.id);
      if (parsed.method === "Target.attachToTarget") {
        pending_attach_ids.add(parsed.id);
      } else if (parsed.method === "Target.detachFromTarget") {
        const params = parsed.params as { sessionId?: unknown } | undefined;
        if (typeof params?.sessionId === "string") attached_sessions.delete(params.sessionId);
      }
    }
    try {
      to_browser.write(Buffer.concat([raw, Buffer.from([0])]));
    } catch {
      // Browser pipe closed; browser exit handler cleans up.
    }
  };

  const handle_browser_chunk = (chunk: Buffer) => {
    browser_buf = browser_buf.length === 0 ? chunk : Buffer.concat([browser_buf, chunk]);
    for (;;) {
      const nul = browser_buf.indexOf(0);
      if (nul < 0) break;
      const raw = browser_buf.subarray(0, nul);
      browser_buf = browser_buf.subarray(nul + 1);
      if (raw.length === 0) continue;

      let parsed: Record<string, unknown> | undefined;
      try {
        parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== "object") continue;

      // Track live attached CDP sessions across client switches so a reconnecting companion can detach them.
      if (typeof parsed.id === "number" && pending_attach_ids.has(parsed.id)) {
        pending_attach_ids.delete(parsed.id);
        const res = parsed.result as { sessionId?: unknown } | undefined;
        if (typeof res?.sessionId === "string") attached_sessions.add(res.sessionId);
      } else if (parsed.method === "Target.attachedToTarget") {
        const params = parsed.params as { sessionId?: unknown } | undefined;
        if (typeof params?.sessionId === "string") attached_sessions.add(params.sessionId);
      } else if (parsed.method === "Target.detachedFromTarget") {
        const params = parsed.params as { sessionId?: unknown } | undefined;
        if (typeof params?.sessionId === "string") attached_sessions.delete(params.sessionId);
      }

      if (!active_client || active_client.destroyed) continue;

      if (typeof parsed.id === "number") {
        if (!current_client_ids.has(parsed.id)) {
          // Drop responses belonging to a previously disconnected client's request IDs.
          continue;
        }
        current_client_ids.delete(parsed.id);
      }

      try {
        active_client.write(Buffer.concat([raw, Buffer.from([0])]));
      } catch { /* ignore */ }
    }
  };

  const server = net.createServer((sock) => {
    let authed = false;
    let buf: Buffer = Buffer.alloc(0);

    const auth_timer = setTimeout(() => {
      if (!authed) sock.destroy();
    }, HOLDER_AUTH_TIMEOUT_MS);

    const release_client = () => {
      clearTimeout(auth_timer);
      if (active_client === sock) {
        active_client = null;
        current_client_ids.clear();
        // Keep attached_sessions intact so the next client knows which sessions survived on the pipe!
      }
    };

    sock.on("data", (chunk: Buffer) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      if (!authed) {
        const nul = buf.indexOf(0);
        if (nul < 0) {
          if (buf.length > HOLDER_MAX_AUTH_BYTES) {
            clearTimeout(auth_timer);
            sock.destroy();
          }
          return;
        }
        clearTimeout(auth_timer);
        const token_frame = buf.subarray(0, nul);
        buf = buf.subarray(nul + 1);
        if (!constant_time_equal(token_frame, expected_token_buf)) {
          sock.destroy();
          return;
        }
        if (active_client && !active_client.destroyed) {
          try {
            sock.end(JSON.stringify({ bcmHolder: "busy" } satisfies PipeHolderControlReply) + "\0", "utf8", () => {
              sock.destroy();
            });
          } catch {
            sock.destroy();
          }
          return;
        }
        authed = true;
        active_client = sock;
        current_client_ids = new Set<number>();
        const reply: PipeHolderControlReply = {
          bcmHolder: "ok",
          staleSessionIds: [...attached_sessions],
        };
        sock.write(JSON.stringify(reply) + "\0", "utf8");
      }

      // Authenticated: relay whole NUL-delimited frames only.
      for (;;) {
        const nul = buf.indexOf(0);
        if (nul < 0) break;
        const frame = buf.subarray(0, nul);
        buf = buf.subarray(nul + 1);
        handle_client_frame(frame);
      }
    });

    sock.on("close", release_client);
    sock.on("error", release_client);
  });

  try {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socket_path, () => {
        server.off("error", reject);
        resolve();
      });
    });
    fs.chmodSync(socket_path, 0o600);
  } catch (err) {
    cleanup_files();
    fail_startup(err);
    return;
  }

  let log_fd: number | undefined;
  try {
    fs.mkdirSync(path.dirname(spec.log_path), { recursive: true, mode: 0o700 });
    log_fd = fs.openSync(spec.log_path, "a", 0o600);
    browser_proc = spawn(spec.browser_bin, spec.args, {
      detached: true,
      stdio: ["ignore", log_fd, log_fd, "pipe", "pipe"],
      env: process.env,
    });
    fs.closeSync(log_fd);
    log_fd = undefined;
  } catch (err) {
    if (log_fd !== undefined) {
      try { fs.closeSync(log_fd); } catch { /* ignore */ }
    }
    try { server.close(); } catch { /* ignore */ }
    cleanup_files();
    fail_startup(err);
    return;
  }

  if (!browser_proc.pid) {
    try { server.close(); } catch { /* ignore */ }
    cleanup_files();
    fail_startup(new Error("Pipe holder failed to spawn browser process."));
    return;
  }

  to_browser = browser_proc.stdio[3] as Writable;
  from_browser = browser_proc.stdio[4] as Readable;
  from_browser.on("data", (c: Buffer | string) => {
    handle_browser_chunk(Buffer.isBuffer(c) ? c : Buffer.from(c, "utf8"));
  });
  from_browser.on("end", () => { void terminate_browser_and_exit(0); });
  from_browser.on("error", () => { void terminate_browser_and_exit(0); });
  to_browser.on("error", () => { /* handled by browser exit */ });

  browser_proc.once("exit", () => {
    void terminate_browser_and_exit(0);
  });

  process.on("SIGTERM", () => { void terminate_browser_and_exit(0); });
  process.on("SIGINT", () => { void terminate_browser_and_exit(0); });

  const ready: PipeHolderReady = {
    ok: true,
    holder_pid: process.pid,
    holder_start_time: get_process_start_time(process.pid) ?? undefined,
    browser_pid: browser_proc.pid,
    browser_start_time: get_process_start_time(browser_proc.pid) ?? undefined,
    socket_path,
    token_path,
  };
  process.stdout.write(JSON.stringify(ready) + "\n");
}

const is_main = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (is_main) {
  void run_holder_daemon();
}
