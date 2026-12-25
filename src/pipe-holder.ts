import crypto from "node:crypto";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { get_process_start_time, verify_process_start_time } from "./companion-identity.js";
import { LOOPBACK } from "./config.js";

/**
 * AG-INC-024 (0.5.0-rc.2): Minimal detached browser control holder for BOTH Chromium CDP
 * (--remote-debugging-pipe, fds 3/4) and Firefox WebDriver BiDi (single exclusive session).
 *
 * - Keeps browsers and windows alive across MCP companion restarts.
 * - Exposes a private 0600 Unix domain socket inside a strictly verified 0700 directory
 *   ($XDG_RUNTIME_DIR/browser-companion-mcp/<companionId>/<browserKey>/{cdp|bidi}.sock),
 *   guarded by a 32-byte random 0600 token checked in constant time.
 * - Enforces one authenticated client at a time.
 * - Rewrites JSON-RPC request IDs monotonically (never reset across client switches) so a
 *   delayed reply to a disconnected client can never reach a newly attached client.
 * - For Firefox BiDi, immediately claims Firefox's single allowed BiDi session on startup;
 *   if another local program grabbed it first, kills Firefox and fails closed.
 *
 * Platform support: Linux and macOS (Unix domain sockets). Windows named-pipe holder is not in 0.5.0.
 */

export type HolderProtocol = "cdp" | "bidi";

export const HOLDER_CDP_SOCKET_NAME = "cdp.sock";
export const HOLDER_CDP_TOKEN_NAME = "cdp.token";
export const HOLDER_BIDI_SOCKET_NAME = "bidi.sock";
export const HOLDER_BIDI_TOKEN_NAME = "bidi.token";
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
  protocol?: HolderProtocol;
  browser_key: string;
  browser_bin: string;
  args: string[];
  log_path: string;
  socket_dir: string;
  companion_id: string;
  /** Required when protocol === "bidi": loopback port Firefox binds for WebDriver BiDi. */
  bidi_port?: number;
  env?: Record<string, string>;
}

export interface PipeHolderReady {
  ok: true;
  protocol: HolderProtocol;
  holder_pid: number;
  holder_start_time?: string;
  browser_pid: number;
  browser_start_time?: string;
  socket_path: string;
  token_path: string;
  bidi_session_id?: string;
  browser_label?: string;
}

export interface PipeHolderControlReply {
  bcmHolder: "ok" | "busy" | "error";
  protocol?: HolderProtocol;
  staleSessionIds?: string[];
  bidiSessionId?: string;
  browser?: string;
  error?: string;
}

/**
 * Monotonic JSON-RPC proxy ID rewriter shared by Chromium CDP and Firefox BiDi holders.
 * Guarantees that a delayed response belonging to a previous client epoch is NEVER delivered
 * to a newly connected client that reused the same local request ID (e.g. id: 1).
 */
/** BiDi methods that would take or end the session the holder claimed. */
export const HOLDER_OWNED_BIDI_SESSION_METHODS = new Set(["session.end", "session.new"]);

export function is_holder_owned_bidi_session_command(method: unknown): boolean {
  return typeof method === "string" && HOLDER_OWNED_BIDI_SESSION_METHODS.has(method);
}

/** Firefox reply that means the holder's claimed BiDi session is gone. */
export function is_bidi_session_lost_reply(msg: Record<string, unknown>): boolean {
  const err = typeof msg.error === "string" ? msg.error.toLowerCase() : "";
  if (err === "invalid session id") return true;
  const message = typeof msg.message === "string" ? msg.message.toLowerCase() : "";
  return msg.type === "error" && message.includes("invalid session id");
}

export function bidi_session_ownership_error(client_id: unknown): Record<string, unknown> {
  return {
    type: "error",
    id: client_id,
    error: "unsupported operation",
    message: "The holder owns the BiDi session; use browser.close or stop_browser instead",
  };
}

export class HolderFrameRelay {
  private next_holder_id = 1;
  private client_epoch = 0;
  private pending = new Map<number, { epoch: number; client_id: number; method?: string }>();
  readonly attached_sessions = new Set<string>();

  /** Advance epoch whenever a client connects or disconnects. Never resets next_holder_id. */
  next_epoch(): number {
    this.client_epoch += 1;
    if (this.pending.size > 4096) {
      for (const [hid, entry] of this.pending) {
        if (entry.epoch !== this.client_epoch) this.pending.delete(hid);
        if (this.pending.size <= 2048) break;
      }
    }
    return this.client_epoch;
  }

  get epoch(): number {
    return this.client_epoch;
  }

  /** Rewrite an outgoing client JSON-RPC object with a monotonic holder ID. */
  rewrite_client_message(msg: Record<string, unknown>): Record<string, unknown> {
    if (typeof msg.id !== "number") return msg;
    const client_id = msg.id;
    const holder_id = this.next_holder_id++;
    const method = typeof msg.method === "string" ? msg.method : undefined;
    this.pending.set(holder_id, { epoch: this.client_epoch, client_id, method });
    if (method === "Target.detachFromTarget") {
      const params = msg.params as { sessionId?: unknown } | undefined;
      if (typeof params?.sessionId === "string") this.attached_sessions.delete(params.sessionId);
    }
    return { ...msg, id: holder_id };
  }

  /**
   * Process an incoming browser JSON-RPC object.
   * Returns the rewritten object to forward to the active client, or null if it must be dropped
   * (e.g., response to an earlier disconnected client epoch).
   */
  rewrite_browser_message(msg: Record<string, unknown>): Record<string, unknown> | null {
    if (typeof msg.id === "number") {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (entry?.method === "Target.attachToTarget") {
        const res = msg.result as { sessionId?: unknown } | undefined;
        if (typeof res?.sessionId === "string") this.attached_sessions.add(res.sessionId);
      }
      if (!entry || entry.epoch !== this.client_epoch) {
        return null;
      }
      return { ...msg, id: entry.client_id };
    }
    if (msg.method === "Target.attachedToTarget") {
      const params = msg.params as { sessionId?: unknown } | undefined;
      if (typeof params?.sessionId === "string") this.attached_sessions.add(params.sessionId);
    } else if (msg.method === "Target.detachedFromTarget") {
      const params = msg.params as { sessionId?: unknown } | undefined;
      if (typeof params?.sessionId === "string") this.attached_sessions.delete(params.sessionId);
    }
    return msg;
  }
}

function current_uid(): number {
  if (typeof process.getuid !== "function") {
    throw new Error("Unix-socket browser holder is only supported on Linux and macOS (Windows named-pipe holder is not in 0.5.0).");
  }
  return process.getuid();
}

/**
 * Compute the private runtime directory, socket path, and token path keyed by companionId + browserKey.
 * Uses $XDG_RUNTIME_DIR/browser-companion-mcp/<companionId>/<browserKey>/{cdp|bidi}.sock when <= 104 bytes,
 * falling back to os.tmpdir()/bcm-<uid>/<sha256-24>/{cdp|bidi}.sock when longer.
 */
export function pipe_holder_paths(
  companion_id: string,
  browser_key = "chromium",
  protocol: HolderProtocol = "cdp",
  env: NodeJS.ProcessEnv = process.env,
): PipeHolderPaths {
  if (process.platform === "win32") {
    throw new Error("Unix-socket browser holder is only supported on Linux and macOS (Windows named-pipe holder is not in 0.5.0).");
  }
  const clean_id = companion_id.replace(/[^a-zA-Z0-9._-]/g, "_");
  const clean_key = browser_key.replace(/[^a-zA-Z0-9._-]/g, "_") || "chromium";
  if (!clean_id) throw new Error("Invalid companionId for holder path.");
  const sock_name = protocol === "bidi" ? HOLDER_BIDI_SOCKET_NAME : HOLDER_CDP_SOCKET_NAME;
  const tok_name = protocol === "bidi" ? HOLDER_BIDI_TOKEN_NAME : HOLDER_CDP_TOKEN_NAME;
  const uid = current_uid();
  const runtime_dir = env.XDG_RUNTIME_DIR?.trim();
  const primary_base = runtime_dir
    ? path.join(runtime_dir, "browser-companion-mcp")
    : path.join(os.tmpdir(), `browser-companion-mcp-${uid}`);
  const primary_dir = path.join(primary_base, clean_id, clean_key);
  const primary_sock = path.join(primary_dir, sock_name);
  if (Buffer.byteLength(primary_sock, "utf8") <= MAX_UNIX_SOCKET_PATH_BYTES) {
    return {
      dir: primary_dir,
      socket_path: primary_sock,
      token_path: path.join(primary_dir, tok_name),
    };
  }
  const short_hash = crypto.createHash("sha256").update(`${companion_id}:${browser_key}`).digest("hex").slice(0, 24);
  const fallback_base = path.join(os.tmpdir(), `bcm-${uid}`);
  const fallback_dir = path.join(fallback_base, short_hash);
  const fallback_sock = path.join(fallback_dir, sock_name);
  if (Buffer.byteLength(fallback_sock, "utf8") > MAX_UNIX_SOCKET_PATH_BYTES) {
    throw new Error(`Unix socket path exceeds ${MAX_UNIX_SOCKET_PATH_BYTES} bytes: ${fallback_sock}`);
  }
  return {
    dir: fallback_dir,
    socket_path: fallback_sock,
    token_path: path.join(fallback_dir, tok_name),
  };
}

function verify_strict_0700_dir(target: string, uid: number, label: string): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    fs.mkdirSync(target, { mode: 0o700 });
    fs.chmodSync(target, 0o700);
    st = fs.lstatSync(target);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} is not a real directory.`);
  }
  if (st.uid !== uid) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} is not owned by UID ${uid}.`);
  }
  const mode = st.mode & 0o777;
  if (mode !== 0o700) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} has mode 0${mode.toString(8)} (required 0700).`);
  }
}

function verify_owner_base_dir(target: string, uid: number, label: string): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
    fs.mkdirSync(target, { recursive: true, mode: 0o700 });
    fs.chmodSync(target, 0o700);
    st = fs.lstatSync(target);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} is not a real directory.`);
  }
  if (st.uid !== uid) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} is not owned by UID ${uid}.`);
  }
  if ((st.mode & 0o022) !== 0) {
    throw new Error(`Refusing to start pipe holder: ${label} ${target} is group/world writable (mode ${(st.mode & 0o777).toString(8)}).`);
  }
}

/**
 * Create (if absent) and strictly verify the holder directory and its parents:
 * - When nested (<base>/<companionId>/<browserKey>), verifies <base> is owner-only non-symlink,
 *   AND both <companionId> and <browserKey> have EXACT mode 0o700 and are real dirs owned by UID.
 * - Never silently chmods an existing directory with wrong permissions: refuses to start instead.
 */
export function ensure_and_verify_holder_dir(dir: string): void {
  const uid = current_uid();
  const resolved = path.resolve(dir);
  const parent = path.dirname(resolved);
  const grand = path.dirname(parent);

  // Detect nested <base>/<companionId>/<browserKey> layout (parent sits inside browser-companion-mcp*).
  const grand_base = path.basename(grand);
  if (grand_base === "browser-companion-mcp" || grand_base.startsWith("browser-companion-mcp-")) {
    verify_owner_base_dir(grand, uid, "runtime base directory");
    verify_strict_0700_dir(parent, uid, "companion socket directory");
    verify_strict_0700_dir(resolved, uid, "socket directory");
  } else {
    verify_owner_base_dir(parent, uid, "parent directory");
    verify_strict_0700_dir(resolved, uid, "socket directory");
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
 * and (when cmdline is readable) is actually our pipe-holder.js for the expected companionId (and browserKey).
 */
export function is_holder_process_alive(
  holder_pid: number | undefined,
  holder_start_time: string | undefined,
  companion_id?: string,
  browser_key?: string,
): boolean {
  if (!holder_pid || !Number.isInteger(holder_pid) || holder_pid <= 0) return false;
  if (!pid_alive(holder_pid)) return false;
  if (holder_start_time && !verify_process_start_time(holder_pid, holder_start_time)) return false;
  const cmd = cmdline_of(holder_pid);
  if (cmd) {
    if (!cmd.includes("pipe-holder")) return false;
    if (companion_id && !cmd.includes(companion_id)) return false;
    if (browser_key && cmd.includes("--browser-key") && !cmd.includes(`--browser-key ${browser_key}`)) return false;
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
  browser_key?: string;
}): boolean {
  if (opts.holder_pid && is_holder_process_alive(opts.holder_pid, opts.holder_start_time, opts.companion_id, opts.browser_key)) {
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
 * Spawn a detached holder process, send it the launch spec on stdin, and wait for its single
 * JSON ready line on stdout. Once ready, closes stdio pipes and unrefs the holder so it survives
 * companion exit.
 */
export async function spawn_pipe_holder(spec: PipeHolderLaunchSpec, timeout_ms = 20_000): Promise<PipeHolderReady> {
  const entry = pipe_holder_entry_path();
  const child = spawn(
    process.execPath,
    [entry, "--companion-id", spec.companion_id, "--browser-key", spec.browser_key],
    {
      detached: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
    },
  );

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
 * Send a graceful shutdown control frame to a running holder over its authenticated Unix socket.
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

async function claim_firefox_bidi_session(
  port: number,
  browser_pid: number,
  deadline_ms: number,
): Promise<{ ws: WebSocket; session_id: string; browser_label: string }> {
  const ws_url = `ws://${LOOPBACK}:${port}/session`;
  while (Date.now() < deadline_ms) {
    if (!pid_alive(browser_pid)) {
      throw new Error("Firefox exited before its WebDriver BiDi endpoint became ready.");
    }
    let ws: WebSocket | undefined;
    try {
      ws = await new Promise<WebSocket>((resolve, reject) => {
        const sock = new WebSocket(ws_url);
        const t = setTimeout(() => { try { sock.close(); } catch {} reject(new Error("connect timeout")); }, 1500);
        sock.addEventListener("open", () => { clearTimeout(t); resolve(sock); });
        sock.addEventListener("error", () => { clearTimeout(t); reject(new Error("connect error")); });
      });
    } catch {
      await sleep(120);
      continue;
    }

    // Connected to Firefox BiDi! Immediately claim the single allowed session with session.new.
    try {
      const reply = await new Promise<Record<string, unknown>>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("session.new timed out")), 5000);
        const on_msg = (ev: MessageEvent) => {
          let parsed: Record<string, unknown>;
          try { parsed = JSON.parse(String(ev.data)) as Record<string, unknown>; } catch { return; }
          if (parsed.id === 1) {
            clearTimeout(t);
            ws!.removeEventListener("message", on_msg);
            resolve(parsed);
          }
        };
        ws!.addEventListener("message", on_msg);
        ws!.addEventListener("close", () => { clearTimeout(t); reject(new Error("BiDi socket closed during session.new")); }, { once: true });
        ws!.send(JSON.stringify({
          id: 1,
          method: "session.new",
          params: {
            capabilities: {
              alwaysMatch: {
                unhandledPromptBehavior: { alert: "ignore", confirm: "ignore", prompt: "ignore", default: "ignore" },
              },
            },
          },
        }));
      });

      if (reply.type === "error" || reply.error) {
        try { ws.close(); } catch { /* ignore */ }
        // Startup race closed: another local program grabbed Firefox's single BiDi session first!
        throw new Error(
          `Refusing to keep Firefox running: WebDriver BiDi session.new was refused (${String(reply.error ?? "error")}: ${String(reply.message ?? "")}). Another client may have claimed the session.`,
        );
      }

      const result = reply.result as { sessionId?: string; capabilities?: { browserName?: string; browserVersion?: string } } | undefined;
      const session_id = typeof result?.sessionId === "string" ? result.sessionId : "";
      const name = result?.capabilities?.browserName ?? "firefox";
      const ver = result?.capabilities?.browserVersion;
      const pretty = name.charAt(0).toUpperCase() + name.slice(1);
      const browser_label = ver ? `${pretty}/${ver}` : pretty;
      return { ws, session_id, browser_label };
    } catch (err) {
      try { ws.close(); } catch { /* ignore */ }
      if (err instanceof Error && err.message.startsWith("Refusing to keep Firefox running")) {
        throw err;
      }
      await sleep(150);
    }
  }
  throw new Error(`Timed out waiting for Firefox WebDriver BiDi endpoint on 127.0.0.1:${port}`);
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

  const protocol: HolderProtocol = spec.protocol === "bidi" ? "bidi" : "cdp";
  const sock_name = protocol === "bidi" ? HOLDER_BIDI_SOCKET_NAME : HOLDER_CDP_SOCKET_NAME;
  const tok_name = protocol === "bidi" ? HOLDER_BIDI_TOKEN_NAME : HOLDER_CDP_TOKEN_NAME;

  try {
    ensure_and_verify_holder_dir(spec.socket_dir);
  } catch (err) {
    fail_startup(err);
    return;
  }

  const socket_path = path.join(spec.socket_dir, sock_name);
  const token_path = path.join(spec.socket_dir, tok_name);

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
  let bidi_ws: WebSocket | undefined;
  let bidi_session_id: string | undefined;
  let browser_label: string | undefined;
  let active_client: net.Socket | null = null;
  let browser_buf: Buffer = Buffer.alloc(0);
  let shutting_down = false;
  const relay = new HolderFrameRelay();

  const kill_browser_process = async (pid: number): Promise<void> => {
    if (!pid_alive(pid)) return;
    if (protocol === "cdp" && to_browser && !to_browser.destroyed) {
      try {
        to_browser.write(JSON.stringify({ id: 2_147_483_000, method: "Browser.close", params: {} }) + "\0", "utf8");
      } catch { /* ignore */ }
    } else if (protocol === "bidi" && bidi_ws && bidi_ws.readyState === WebSocket.OPEN) {
      try {
        bidi_ws.send(JSON.stringify({ id: 2_147_483_000, method: "browser.close", params: {} }));
      } catch { /* ignore */ }
    }
    const deadline = Date.now() + 3_000;
    while (Date.now() < deadline && pid_alive(pid)) {
      await sleep(80);
    }
    if (pid_alive(pid)) {
      try { process.kill(-pid, "SIGTERM"); } catch { /* ignore */ }
      try { process.kill(pid, "SIGTERM"); } catch { /* ignore */ }
      const term_deadline = Date.now() + 2_500;
      while (Date.now() < term_deadline && pid_alive(pid)) {
        await sleep(80);
      }
    }
    if (pid_alive(pid)) {
      try { process.kill(-pid, "SIGKILL"); } catch { /* ignore */ }
      try { process.kill(pid, "SIGKILL"); } catch { /* ignore */ }
    }
  };

  const terminate_browser_and_exit = async (code: number): Promise<void> => {
    if (shutting_down) return;
    shutting_down = true;
    try { server.close(); } catch { /* ignore */ }
    if (active_client && !active_client.destroyed) {
      try { active_client.destroy(); } catch { /* ignore */ }
    }
    active_client = null;
    if (browser_proc?.pid) {
      await kill_browser_process(browser_proc.pid);
    }
    try { bidi_ws?.close(); } catch { /* ignore */ }
    try { to_browser?.destroy(); } catch { /* ignore */ }
    try { from_browser?.destroy(); } catch { /* ignore */ }
    cleanup_files();
    process.exit(code);
  };

  const handle_client_frame = (raw: Buffer) => {
    if (raw.length === 0) return;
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
    if (protocol === "bidi" && is_holder_owned_bidi_session_command(parsed.method)) {
      if (active_client && !active_client.destroyed) {
        try {
          active_client.write(JSON.stringify(bidi_session_ownership_error(parsed.id)) + "\0", "utf8");
        } catch { /* ignore */ }
      }
      return;
    }
    const rewritten = relay.rewrite_client_message(parsed);
    const out_str = JSON.stringify(rewritten);
    if (protocol === "cdp") {
      if (!to_browser || to_browser.destroyed) return;
      try { to_browser.write(out_str + "\0", "utf8"); } catch { /* handled by exit */ }
    } else {
      if (!bidi_ws || bidi_ws.readyState !== WebSocket.OPEN) return;
      try { bidi_ws.send(out_str); } catch { /* handled by close */ }
    }
  };

  const forward_browser_message = (msg: Record<string, unknown>) => {
    if (protocol === "bidi" && !shutting_down && is_bidi_session_lost_reply(msg)) {
      void terminate_browser_and_exit(1);
      return;
    }
    const rewritten = relay.rewrite_browser_message(msg);
    if (!rewritten) return;
    if (!active_client || active_client.destroyed) return;
    try {
      active_client.write(JSON.stringify(rewritten) + "\0", "utf8");
    } catch { /* ignore */ }
  };

  const handle_cdp_browser_chunk = (chunk: Buffer) => {
    browser_buf = browser_buf.length === 0 ? chunk : Buffer.concat([browser_buf, chunk]);
    for (;;) {
      const nul = browser_buf.indexOf(0);
      if (nul < 0) break;
      const raw = browser_buf.subarray(0, nul);
      browser_buf = browser_buf.subarray(nul + 1);
      if (raw.length === 0) continue;
      let parsed: Record<string, unknown> | undefined;
      try { parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>; } catch { continue; }
      if (!parsed || typeof parsed !== "object") continue;
      forward_browser_message(parsed);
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
        relay.next_epoch();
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
        relay.next_epoch();
        const reply: PipeHolderControlReply = {
          bcmHolder: "ok",
          protocol,
          ...(protocol === "cdp" ? { staleSessionIds: [...relay.attached_sessions] } : {}),
          ...(bidi_session_id ? { bidiSessionId: bidi_session_id } : {}),
          ...(browser_label ? { browser: browser_label } : {}),
        };
        sock.write(JSON.stringify(reply) + "\0", "utf8");
      }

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
      stdio: protocol === "cdp" ? ["ignore", log_fd, log_fd, "pipe", "pipe"] : ["ignore", log_fd, log_fd],
      env: spec.env ? { ...process.env, ...spec.env } : process.env,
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

  if (protocol === "cdp") {
    to_browser = browser_proc.stdio[3] as Writable;
    from_browser = browser_proc.stdio[4] as Readable;
    from_browser.on("data", (c: Buffer | string) => {
      handle_cdp_browser_chunk(Buffer.isBuffer(c) ? c : Buffer.from(c, "utf8"));
    });
    from_browser.on("end", () => { void terminate_browser_and_exit(0); });
    from_browser.on("error", () => { void terminate_browser_and_exit(0); });
    to_browser.on("error", () => { /* handled by browser exit */ });
  } else {
    if (!spec.bidi_port || spec.bidi_port <= 0) {
      await kill_browser_process(browser_proc.pid);
      try { server.close(); } catch { /* ignore */ }
      cleanup_files();
      fail_startup(new Error("BiDi holder requires a valid bidi_port."));
      return;
    }
    try {
      const claimed = await claim_firefox_bidi_session(spec.bidi_port, browser_proc.pid, Date.now() + 18_000);
      bidi_ws = claimed.ws;
      bidi_session_id = claimed.session_id;
      browser_label = claimed.browser_label;
      // Advance monotonic counter past the startup session.new (id: 1) so no collision is possible.
      relay.rewrite_client_message({ id: 1, method: "session.new" });
      bidi_ws.addEventListener("message", (ev) => {
        let parsed: Record<string, unknown> | undefined;
        try { parsed = JSON.parse(String(ev.data)) as Record<string, unknown>; } catch { return; }
        if (!parsed || typeof parsed !== "object") return;
        forward_browser_message(parsed);
      });
      bidi_ws.addEventListener("close", () => { void terminate_browser_and_exit(0); });
      bidi_ws.addEventListener("error", () => { void terminate_browser_and_exit(0); });
    } catch (err) {
      await kill_browser_process(browser_proc.pid);
      try { server.close(); } catch { /* ignore */ }
      cleanup_files();
      fail_startup(err);
      return;
    }
  }

  browser_proc.once("exit", () => {
    void terminate_browser_and_exit(0);
  });

  process.on("SIGTERM", () => { void terminate_browser_and_exit(0); });
  process.on("SIGINT", () => { void terminate_browser_and_exit(0); });

  const ready: PipeHolderReady = {
    ok: true,
    protocol,
    holder_pid: process.pid,
    holder_start_time: get_process_start_time(process.pid) ?? undefined,
    browser_pid: browser_proc.pid,
    browser_start_time: get_process_start_time(browser_proc.pid) ?? undefined,
    socket_path,
    token_path,
    ...(bidi_session_id ? { bidi_session_id } : {}),
    ...(browser_label ? { browser_label } : {}),
  };
  process.stdout.write(JSON.stringify(ready) + "\n");
}

const is_main = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (is_main) {
  void run_holder_daemon();
}
