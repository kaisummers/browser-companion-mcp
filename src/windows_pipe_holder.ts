/**
 * AG-CR-185: Windows zero-port named-pipe holder helpers, SHA-256 verifier, and stdio broker client.
 *
 * Pure and dependency-injected so all Windows security invariants can be unit-tested on Linux:
 *   - Named pipe naming with 128-bit launch_id (no token in name).
 *   - Protected owner-only + SYSTEM SDDL denying NETWORK and ANONYMOUS.
 *   - Helper binary SHA-256 verification before execution (fail closed on missing or mismatched hash).
 *   - Token file reparse-point and owner-only ACL verification.
 *   - Binary stdio bridge framing between the detached Node holder and bcm-win-pipe-helper.exe.
 */
import crypto from "node:crypto";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { Duplex, Readable, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { is_safe_browser_path, windows_system_binary } from "./platform_parity.js";

export const WINDOWS_PIPE_PREFIX = "\\\\.\\pipe\\bcm-";
export const WINDOWS_PIPE_MAX_NAME_LEN = 256;
export const WINDOWS_PIPE_HELPER_FILENAME = "bcm-win-pipe-helper.exe";
export const WINDOWS_PIPE_HELPER_MAX_BYTES = 10 * 1024 * 1024;
export const WINDOWS_LAUNCH_ID_RE = /^[0-9a-f]{32}$/;
export const WINDOWS_SID_RE = /^S-1-5-(?:21-[0-9]+-[0-9]+-[0-9]+-[0-9]+|[0-9]{1,3})$/;
export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/* Binary frame types matching native/windows-pipe-helper/bcm_win_pipe_helper.c */
export const HELPER_FRAME_SPEC_PIPE_NAME = 0x01;
export const HELPER_FRAME_SPEC_HOLDER_DIR = 0x02;
export const HELPER_FRAME_SPEC_TOKEN_PATH = 0x03;
export const HELPER_FRAME_SPEC_TOKEN_DATA = 0x04;
export const HELPER_FRAME_SPEC_BROWSER_BIN = 0x05;
export const HELPER_FRAME_SPEC_BROWSER_ARG = 0x06;
export const HELPER_FRAME_SPEC_GO = 0x07;

export const HELPER_FRAME_READY = 0x10;
export const HELPER_FRAME_ERROR = 0x11;
export const HELPER_FRAME_BROWSER_DATA = 0x20;
export const HELPER_FRAME_BROWSER_EXIT = 0x21;
export const HELPER_FRAME_CLIENT_OPEN = 0x30;
export const HELPER_FRAME_CLIENT_DATA = 0x31;
export const HELPER_FRAME_CLIENT_CLOSE = 0x32;
export const HELPER_FRAME_SHUTDOWN = 0x40;

const MAX_HELPER_FRAME_BYTES = 4 * 1024 * 1024;

function sanitize_pipe_segment(raw: string): string {
  return raw.replace(/[^A-Za-z0-9._-]/g, "_");
}

/**
 * Build the per-launch Windows named pipe path:
 * \\.\pipe\bcm-<companion_id>-<browser_key>-<launch_id>
 * Rejects empty companion_id, invalid launch_id, or names exceeding 256 characters.
 */
export function build_windows_pipe_name(
  companion_id: string,
  browser_key = "chromium",
  launch_id?: string,
): string {
  const trimmed_id = companion_id.trim();
  if (!trimmed_id) {
    throw new Error("Invalid companion_id for Windows named pipe.");
  }
  const clean_id = sanitize_pipe_segment(trimmed_id);
  if (!clean_id || /^_+$/.test(clean_id)) {
    throw new Error("Invalid companion_id for Windows named pipe.");
  }
  const clean_key = sanitize_pipe_segment(browser_key.trim()) || "chromium";
  const id_hex = (launch_id ?? crypto.randomBytes(16).toString("hex")).toLowerCase();
  if (!WINDOWS_LAUNCH_ID_RE.test(id_hex)) {
    throw new Error("Invalid launch_id for Windows named pipe (expected 32 lowercase hex chars).");
  }
  const full = `${WINDOWS_PIPE_PREFIX}${clean_id}-${clean_key}-${id_hex}`;
  if (full.length > WINDOWS_PIPE_MAX_NAME_LEN) {
    throw new Error(`Windows named pipe name exceeds ${WINDOWS_PIPE_MAX_NAME_LEN} characters.`);
  }
  return full;
}

/**
 * Build the protected owner-only + SYSTEM SDDL denying NETWORK and ANONYMOUS.
 * Validates the user SID strictly to prevent SDDL injection.
 */
export function build_windows_pipe_sddl(user_sid: string): string {
  const sid = user_sid.trim();
  if (!WINDOWS_SID_RE.test(sid)) {
    throw new Error("Invalid Windows user SID for named pipe SDDL.");
  }
  return `D:P(A;;GA;;;${sid})(A;;GA;;;SY)(D;;GA;;;NU)(D;;GA;;;AN)`;
}

/**
 * Compute %LOCALAPPDATA%\browser-companion-mcp\<companion_id>\<browser_key> for marker/token storage.
 */
export function windows_holder_dir(
  companion_id: string,
  browser_key = "chromium",
  env: NodeJS.ProcessEnv = process.env,
): string {
  const trimmed_id = companion_id.trim();
  const clean_id = sanitize_pipe_segment(trimmed_id);
  if (!trimmed_id || !clean_id || /^_+$/.test(clean_id)) {
    throw new Error("Invalid companion_id for Windows holder directory.");
  }
  const clean_key = sanitize_pipe_segment(browser_key.trim()) || "chromium";
  const local_app_data = (env.LOCALAPPDATA ?? env.LocalAppData ?? "").trim();
  if (
    !local_app_data ||
    !/^[A-Za-z]:[\\/]/.test(local_app_data) ||
    local_app_data.startsWith("\\\\") ||
    local_app_data.split(/[\\/]/).includes("..")
  ) {
    throw new Error("LOCALAPPDATA is missing or invalid for Windows pipe holder.");
  }
  return path.win32.join(local_app_data, "browser-companion-mcp", clean_id, clean_key);
}

/** Resolve package root relative to dist/src/windows_pipe_holder.js or src/windows_pipe_holder.ts. */
function package_root_dir(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  if (path.basename(here) === "src" && path.basename(path.dirname(here)) === "dist") {
    return path.dirname(path.dirname(here));
  }
  return path.dirname(here);
}

export function default_windows_helper_manifest_path(): string {
  return path.join(package_root_dir(), "native", "windows-pipe-helper", "helper-sha256.json");
}

export function default_windows_helper_binary_path(): string {
  return path.join(package_root_dir(), "native", "windows-pipe-helper", "bin", WINDOWS_PIPE_HELPER_FILENAME);
}

export function read_published_helper_sha256(
  manifest_path: string = default_windows_helper_manifest_path(),
  read_file: (p: string) => string = (p) => fs.readFileSync(p, "utf8"),
): string | undefined {
  try {
    const raw = read_file(manifest_path);
    const parsed = JSON.parse(raw) as { sha256?: unknown; filename?: unknown };
    if (parsed.filename !== WINDOWS_PIPE_HELPER_FILENAME) return undefined;
    if (typeof parsed.sha256 !== "string") return undefined;
    const hex = parsed.sha256.trim().toLowerCase();
    return SHA256_HEX_RE.test(hex) ? hex : undefined;
  } catch {
    return undefined;
  }
}

export interface helper_verification_result {
  ok: boolean;
  helper_path?: string;
  sha256?: string;
  reason?: string;
}

export interface verify_helper_opts {
  helper_path?: string;
  expected_sha256?: string;
  manifest_path?: string;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  lstat?: (p: string) => { isFile(): boolean; isSymbolicLink(): boolean; size: number };
  read_bytes?: (p: string) => Buffer;
  read_text?: (p: string) => string;
}

/**
 * Verify bcm-win-pipe-helper.exe exists as a regular non-symlink file and matches the published
 * SHA-256 hash in constant time. Fails closed on any missing file, reparse point, or mismatch.
 */
export function verify_windows_pipe_helper(opts: verify_helper_opts = {}): helper_verification_result {
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const expected_raw =
    opts.expected_sha256 ??
    read_published_helper_sha256(opts.manifest_path, opts.read_text);
  const expected = typeof expected_raw === "string" ? expected_raw.trim().toLowerCase() : "";
  if (!SHA256_HEX_RE.test(expected)) {
    return { ok: false, reason: "Published SHA-256 for bcm-win-pipe-helper.exe is missing or invalid." };
  }

  const candidate = (opts.helper_path ?? env.BCM_WINDOWS_PIPE_HELPER_PATH ?? default_windows_helper_binary_path()).trim();
  if (!candidate) {
    return { ok: false, reason: "Windows pipe helper path is empty." };
  }
  if (platform === "win32" && !is_safe_browser_path(candidate, "win32")) {
    return { ok: false, reason: `Refusing unsafe Windows pipe helper path: ${candidate}` };
  }

  const lstat_fn = opts.lstat ?? ((p: string) => fs.lstatSync(p));
  const read_fn = opts.read_bytes ?? ((p: string) => fs.readFileSync(p));

  let st: { isFile(): boolean; isSymbolicLink(): boolean; size: number };
  try {
    st = lstat_fn(candidate);
  } catch {
    return { ok: false, reason: `Windows pipe helper binary not found: ${candidate}` };
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    return { ok: false, reason: `Refusing Windows pipe helper: ${candidate} is not a regular file.` };
  }
  if (st.size <= 0 || st.size > WINDOWS_PIPE_HELPER_MAX_BYTES) {
    return { ok: false, reason: `Refusing Windows pipe helper: unexpected file size (${st.size} bytes).` };
  }

  let bytes: Buffer;
  try {
    bytes = read_fn(candidate);
  } catch {
    return { ok: false, reason: `Unable to read Windows pipe helper binary: ${candidate}` };
  }
  const actual = crypto.createHash("sha256").update(bytes).digest("hex");
  const expected_buf = Buffer.from(expected, "utf8");
  const actual_buf = Buffer.from(actual, "utf8");
  if (expected_buf.length !== actual_buf.length || !crypto.timingSafeEqual(expected_buf, actual_buf)) {
    return {
      ok: false,
      reason: `Windows pipe helper SHA-256 mismatch (expected ${expected.slice(0, 12)}..., got ${actual.slice(0, 12)}...).`,
    };
  }
  return { ok: true, helper_path: candidate, sha256: actual };
}

/**
 * Decide whether the Windows named-pipe holder is active for this launch.
 * Default off; ignored on Linux, macOS, and Firefox; explicit --cdp-port always wins.
 */
export function is_windows_pipe_holder_enabled(opts: {
  platform?: NodeJS.Platform;
  is_firefox: boolean;
  cdp_port?: number;
  windows_pipe_holder?: boolean;
}): boolean {
  const platform = opts.platform ?? process.platform;
  if (platform !== "win32") return false;
  if (opts.is_firefox) return false;
  if (opts.cdp_port !== undefined) return false;
  return opts.windows_pipe_holder === true;
}

const DISALLOWED_ACL_PRINCIPALS = new Set([
  "everyone",
  "builtin\\users",
  "users",
  "nt authority\\authenticated users",
  "authenticated users",
  "builtin\\administrators",
  "administrators",
  "nt authority\\anonymous logon",
  "anonymous logon",
  "nt authority\\network",
  "network",
]);

/**
 * Parse icacls output and confirm that only the allowed principals (current user + SYSTEM)
 * have allow ACEs, no disallowed principals have allow ACEs, and no inherited (I) ACEs exist.
 */
export function parse_icacls_owner_only(
  output: string,
  allowed_principals: string[],
): boolean {
  if (typeof output !== "string" || !output.trim()) return false;
  const allowed = new Set(allowed_principals.map((p) => p.trim().toLowerCase()).filter(Boolean));
  allowed.add("nt authority\\system");
  allowed.add("system");

  let allow_count = 0;
  for (const raw_line of output.split(/\r?\n/)) {
    const line = raw_line.trim();
    if (!line || /^Successfully processed/i.test(line)) continue;
    // icacls format: "[path ]PRINCIPAL:(flags)(perms)"
    const colon_idx = line.lastIndexOf(":");
    if (colon_idx <= 0) continue;
    const perms = line.slice(colon_idx + 1).trim();
    if (!perms.startsWith("(")) continue;
    // Reject inherited ACEs on the protected file/directory.
    if (/\(I\)/i.test(perms)) return false;

    let before_colon = line.slice(0, colon_idx).trim();
    if (/^"[^"]+"\s+/.test(before_colon)) {
      before_colon = before_colon.replace(/^"[^"]+"\s+/, "").trim();
    } else if (/^[A-Za-z]:[\\/][^\s]+\s+/.test(before_colon)) {
      before_colon = before_colon.replace(/^[A-Za-z]:[\\/][^\s]+\s+/, "").trim();
    }
    if (!before_colon) return false;
    const principal = before_colon.toLowerCase();

    // Explicit DENY ACEs for NETWORK / ANONYMOUS are expected and permitted.
    if (/\(N\)|\(DENY\)/i.test(perms)) continue;

    if (DISALLOWED_ACL_PRINCIPALS.has(principal)) return false;
    if (!allowed.has(principal)) return false;
    allow_count++;
  }
  return allow_count > 0;
}

export interface verify_windows_token_opts {
  lstat?: (p: string) => { isFile(): boolean; isSymbolicLink(): boolean };
  read_text?: (p: string) => string;
  is_reparse_point?: (p: string) => boolean;
  check_acl?: (p: string) => boolean;
  env?: NodeJS.ProcessEnv;
}

function default_windows_acl_check(target: string, env: NodeJS.ProcessEnv): boolean {
  // Q3: ask the verified helper to compare SIDs. icacls text breaks on spaces and translated names.
  try {
    const verified = verify_windows_pipe_helper({ platform: 'win32', env });
    if (!verified.ok || !verified.helper_path) return false;
    execFileSync(verified.helper_path, ['--verify-token', target], {
      timeout: 8000,
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'ignore'],
      env,
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Verify and read cdp.token on Windows: must be a regular file, not a reparse point/symlink,
 * owner-only + SYSTEM ACL, and at least 32 characters.
 */
export function verify_windows_token_file(
  token_path: string,
  opts: verify_windows_token_opts = {},
): string {
  const lstat_fn = opts.lstat ?? ((p: string) => fs.lstatSync(p));
  const read_fn = opts.read_text ?? ((p: string) => fs.readFileSync(p, "utf8"));
  const st = lstat_fn(token_path);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read Windows pipe holder token: ${token_path} is not a regular file.`);
  }
  if (opts.is_reparse_point && opts.is_reparse_point(token_path)) {
    throw new Error(`Refusing to read Windows pipe holder token: ${token_path} is a reparse point.`);
  }
  const acl_ok = opts.check_acl
    ? opts.check_acl(token_path)
    : default_windows_acl_check(token_path, opts.env ?? process.env);
  if (!acl_ok) {
    throw new Error(`Refusing to read Windows pipe holder token: ${token_path} ACL is too wide or unverifiable.`);
  }
  const token = read_fn(token_path).trim();
  if (token.length < 32) {
    throw new Error("Windows pipe holder token file is empty or corrupt.");
  }
  return token;
}

/** Encode one binary helper stdio frame: 1-byte type + 4-byte BE length + payload. */
export function encode_helper_frame(type: number, payload: Buffer | string = Buffer.alloc(0)): Buffer {
  const body = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  if (body.length > MAX_HELPER_FRAME_BYTES) {
    throw new Error(`Helper frame exceeds ${MAX_HELPER_FRAME_BYTES} bytes.`);
  }
  const out = Buffer.allocUnsafe(5 + body.length);
  out[0] = type & 0xff;
  out.writeUInt32BE(body.length, 1);
  if (body.length > 0) body.copy(out, 5);
  return out;
}

export interface helper_frame {
  type: number;
  payload: Buffer;
}

/** Incremental decoder for binary helper stdio frames. */
export class HelperFrameDecoder {
  private buf: Buffer = Buffer.alloc(0);

  push(chunk: Buffer): helper_frame[] {
    this.buf = this.buf.length === 0 ? chunk : Buffer.concat([this.buf, chunk]);
    const frames: helper_frame[] = [];
    while (this.buf.length >= 5) {
      const type = this.buf[0]!;
      const len = this.buf.readUInt32BE(1);
      if (len > MAX_HELPER_FRAME_BYTES) {
        throw new Error(`Oversized helper frame (${len} bytes).`);
      }
      if (this.buf.length < 5 + len) break;
      const payload = this.buf.subarray(5, 5 + len);
      this.buf = this.buf.subarray(5 + len);
      frames.push({ type, payload });
    }
    return frames;
  }
}

export interface windows_helper_launch_spec {
  pipe_name: string;
  holder_dir: string;
  token_path: string;
  token_data: string;
  browser_bin: string;
  browser_args: string[];
}

/**
 * Encode the helper launch spec as binary frames. Refuses any --remote-debugging-port argument
 * so the zero-port invariant is enforced in both TypeScript and C.
 */
export function encode_helper_launch_spec(spec: windows_helper_launch_spec): Buffer {
  for (const arg of spec.browser_args) {
    if (arg.startsWith("--remote-debugging-port")) {
      throw new Error("Refusing --remote-debugging-port in Windows zero-port named-pipe launch.");
    }
  }
  const parts: Buffer[] = [
    encode_helper_frame(HELPER_FRAME_SPEC_PIPE_NAME, spec.pipe_name),
    encode_helper_frame(HELPER_FRAME_SPEC_HOLDER_DIR, spec.holder_dir),
    encode_helper_frame(HELPER_FRAME_SPEC_TOKEN_PATH, spec.token_path),
    encode_helper_frame(HELPER_FRAME_SPEC_TOKEN_DATA, spec.token_data),
    encode_helper_frame(HELPER_FRAME_SPEC_BROWSER_BIN, spec.browser_bin),
  ];
  for (const arg of spec.browser_args) {
    parts.push(encode_helper_frame(HELPER_FRAME_SPEC_BROWSER_ARG, arg));
  }
  parts.push(encode_helper_frame(HELPER_FRAME_SPEC_GO));
  return Buffer.concat(parts);
}

export interface windows_broker_ready {
  browser_pid: number;
  browser_start_time?: string;
}

export interface helper_process_handle {
  stdin: Writable | null;
  stdout: Readable | null;
  stderr: Readable | null;
  kill(): boolean;
  on(event: "error", listener: (err: Error) => void): unknown;
  on(event: "exit", listener: (code: number | null) => void): unknown;
  on(event: "close", listener: (code: number | null) => void): unknown;
}

export type helper_spawn_fn = (
  file: string,
  args: string[],
  opts: { stdio: ["pipe", "pipe", "pipe"]; windowsHide: true; shell: false },
) => helper_process_handle;

/**
 * Client for bcm-win-pipe-helper.exe running inside the detached Node pipe-holder.
 * Multiplexes Chromium CDP pipe bytes and single-client named-pipe bytes over helper stdin/stdout.
 */
export class WindowsPipeBroker {
  readonly to_browser: Writable;
  readonly from_browser: Readable;
  readonly ready: Promise<windows_broker_ready>;

  private proc: helper_process_handle;
  private decoder = new HelperFrameDecoder();
  private active_client: Duplex | null = null;
  private client_handler?: (stream: Duplex) => void;
  private browser_exit_handler?: (code: number) => void;
  private closed = false;
  private active_client_id = 0;
  private suppress_close_echo = false;

  constructor(
    helper_path: string,
    spec: windows_helper_launch_spec,
    opts: { spawn_fn?: helper_spawn_fn; ready_timeout_ms?: number } = {},
  ) {
    const run_spawn: helper_spawn_fn = opts.spawn_fn ?? ((f, a, o) => spawn(f, a, o));
    this.proc = run_spawn(helper_path, [], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });
    if (!this.proc.stdin || !this.proc.stdout) {
      throw new Error("Windows pipe helper failed to open stdio pipes.");
    }

    const helper_stdin = this.proc.stdin;
    this.to_browser = new Writable({
      write: (chunk, _enc, cb) => {
        if (this.closed || helper_stdin.destroyed) {
          cb(new Error("Windows pipe helper closed"));
          return;
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        helper_stdin.write(encode_helper_frame(HELPER_FRAME_BROWSER_DATA, buf), cb);
      },
    });
    this.from_browser = new Readable({ read() {} });

    let resolve_ready!: (v: windows_broker_ready) => void;
    let reject_ready!: (e: Error) => void;
    let ready_settled = false;
    this.ready = new Promise<windows_broker_ready>((res, rej) => {
      resolve_ready = res;
      reject_ready = rej;
    });
    const timer = setTimeout(() => {
      if (!ready_settled) {
        ready_settled = true;
        this.shutdown();
        reject_ready(new Error("Timed out waiting for Windows pipe helper ready frame."));
      }
    }, opts.ready_timeout_ms ?? 15_000);
    timer.unref();

    const fail_ready = (err: Error) => {
      if (!ready_settled) {
        ready_settled = true;
        clearTimeout(timer);
        reject_ready(err);
      }
    };

    this.proc.stdout.on("data", (chunk: Buffer) => {
      let frames: helper_frame[];
      try {
        frames = this.decoder.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      } catch (err) {
        fail_ready(err instanceof Error ? err : new Error(String(err)));
        this.shutdown();
        return;
      }
      for (const frame of frames) {
        if (frame.type === HELPER_FRAME_READY) {
          if (!ready_settled) {
            ready_settled = true;
            clearTimeout(timer);
            try {
              const parsed = JSON.parse(frame.payload.toString("utf8")) as {
                ok?: boolean;
                browser_pid?: number;
                browser_start_time?: string;
              };
              if (!parsed.ok || typeof parsed.browser_pid !== "number" || parsed.browser_pid <= 0) {
                reject_ready(new Error("Windows pipe helper returned invalid ready payload."));
              } else {
                resolve_ready({
                  browser_pid: parsed.browser_pid,
                  browser_start_time: parsed.browser_start_time && parsed.browser_start_time !== "0"
                    ? parsed.browser_start_time
                    : undefined,
                });
              }
            } catch {
              reject_ready(new Error("Windows pipe helper returned malformed ready JSON."));
            }
          }
        } else if (frame.type === HELPER_FRAME_ERROR) {
          const msg = frame.payload.toString("utf8").trim() || "Windows pipe helper failed.";
          fail_ready(new Error(msg));
        } else if (frame.type === HELPER_FRAME_BROWSER_DATA) {
          this.from_browser.push(frame.payload);
        } else if (frame.type === HELPER_FRAME_BROWSER_EXIT) {
          const code = frame.payload.length >= 4 ? frame.payload.readUInt32BE(0) : 1;
          this.from_browser.push(null);
          this.browser_exit_handler?.(code);
        } else if (frame.type === HELPER_FRAME_CLIENT_OPEN) {
          const id = frame.payload.length >= 4 ? frame.payload.readUInt32BE(0) : 0;
          this.open_client_stream(id);
        } else if (frame.type === HELPER_FRAME_CLIENT_DATA) {
          this.active_client?.push(frame.payload);
        } else if (frame.type === HELPER_FRAME_CLIENT_CLOSE) {
          const id = frame.payload.length >= 4 ? frame.payload.readUInt32BE(0) : this.active_client_id;
          // Q2: a close from the helper is for one numbered client. Ignore it if a newer client is active.
          if (this.active_client && id === this.active_client_id) {
            const c = this.active_client;
            this.active_client = null;
            this.suppress_close_echo = true;
            c.push(null);
            c.destroy();
            this.suppress_close_echo = false;
          }
        }
      }
    });

    this.proc.on("error", (err) => {
      fail_ready(err instanceof Error ? err : new Error(String(err)));
    });
    let helper_stderr = "";
    this.proc.stderr?.on("data", (chunk: Buffer | string) => {
      if (helper_stderr.length >= 2048) return;
      helper_stderr = (helper_stderr + String(chunk)).slice(0, 2048);
    });

    const fail_exit = (code: number | null) => {
      this.closed = true;
      const detail = helper_stderr.trim();
      fail_ready(new Error(
        `Windows pipe helper exited before ready (code ${String(code)}).` + (detail ? " " + detail : ""),
      ));
      if (this.active_client) {
        const c = this.active_client;
        this.active_client = null;
        c.push(null);
        c.destroy();
      }
      this.from_browser.push(null);
    };
    this.proc.on("exit", (code) => {
      // stderr may arrive just after exit; close waits until stdio is finished.
      setTimeout(() => fail_exit(code), 30).unref();
    });
    this.proc.on("close", (code) => {
      fail_exit(code);
    });

    helper_stdin.write(encode_helper_launch_spec(spec));
  }

  private open_client_stream(client_id = 0): void {
    if (this.active_client) {
      this.active_client.push(null);
      this.active_client.destroy();
    }
    this.active_client_id = client_id;
    const helper_stdin = this.proc.stdin;
    let close_sent = false;
    const send_close = () => {
      if (close_sent || this.closed || this.suppress_close_echo || !helper_stdin || helper_stdin.destroyed) return;
      close_sent = true;
      try {
        const idbuf = Buffer.alloc(4);
        idbuf.writeUInt32BE(client_id >>> 0, 0);
        helper_stdin.write(encode_helper_frame(HELPER_FRAME_CLIENT_CLOSE, idbuf));
      } catch { /* ignore */ }
    };
    const stream = new Duplex({
      read() {},
      write: (chunk, _enc, cb) => {
        if (this.closed || !helper_stdin || helper_stdin.destroyed) {
          cb(new Error("Windows pipe helper closed"));
          return;
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        helper_stdin.write(encode_helper_frame(HELPER_FRAME_CLIENT_DATA, buf), cb);
      },
      final(cb) {
        send_close();
        cb();
      },
      destroy(err, cb) {
        send_close();
        cb(err);
      },
    });
    this.active_client = stream;
    this.client_handler?.(stream);
  }

  on_client(cb: (stream: Duplex) => void): void {
    this.client_handler = cb;
  }

  on_browser_exit(cb: (code: number) => void): void {
    this.browser_exit_handler = cb;
  }

  shutdown(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.proc.stdin && !this.proc.stdin.destroyed) {
        this.proc.stdin.write(encode_helper_frame(HELPER_FRAME_SHUTDOWN));
        this.proc.stdin.end();
      }
    } catch { /* ignore */ }
    try { this.proc.kill(); } catch { /* ignore */ }
  }
}

export const WINDOWS_NAMED_PIPE_PREFIX = "\\\\.\\pipe\\";
export const WINDOWS_PIPE_PROBE_TIMEOUT_MS = 1_500;

/** True for a local Windows named-pipe path (\\\\.\\pipe\\...). */
export function is_windows_named_pipe_path(socket_path: unknown): boolean {
  return typeof socket_path === "string" && /^\\\\\.\\pipe\\[^\\]+$/i.test(socket_path);
}

export type pipe_probe_outcome = "connected" | "busy" | "missing" | "error";

export type pipe_connect_fn = (pipe_path: string, timeout_ms: number) => Promise<pipe_probe_outcome>;

/** Connect briefly to a named pipe. A busy pipe (ERROR_PIPE_BUSY / EBUSY) still exists. */
export const default_pipe_connect: pipe_connect_fn = (pipe_path, timeout_ms) =>
  new Promise((resolve) => {
    let done = false;
    const sock = net.createConnection(pipe_path);
    const finish = (outcome: pipe_probe_outcome) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(outcome);
    };
    const timer = setTimeout(() => finish("error"), timeout_ms);
    sock.once("connect", () => finish("connected"));
    sock.once("error", (err: NodeJS.ErrnoException) => {
      const code = String(err.code ?? "");
      if (code === "ENOENT") finish("missing");
      else if (code === "EBUSY" || /PIPE_BUSY/i.test(String(err.message ?? ""))) finish("busy");
      else finish("error");
    });
  });

export interface holder_endpoint_opts {
  platform?: NodeJS.Platform;
  exists?: (p: string) => boolean;
  list_pipes?: () => string[];
  connect_pipe?: pipe_connect_fn;
  timeout_ms?: number;
}

/**
 * AG-CR-185: does the holder's client endpoint exist?
 * POSIX: the Unix socket file exists.
 * Windows named pipe: fs.existsSync is not reliable for \\\\.\\pipe\\ paths, so list the pipe
 * namespace first (no connection side effects); if listing is unavailable, connect briefly.
 * Callers still require the recorded holder PID and start time to be live.
 */
/**
 * AG-CR-185: decide whether an existing holder folder or cdp.token owner is acceptable.
 * Accept the current user SID. Also accept the process token's default owner when that
 * SID is an enabled group of the token (for example BUILTIN Administrators when elevated).
 * Any other owner is refused.
 */
export function accept_windows_holder_owner(opts: {
  owner_sid: string;
  user_sid: string;
  token_owner_sid: string;
  token_owner_enabled_group: boolean;
}): "user" | "default_owner" | "refuse" {
  const owner = opts.owner_sid.trim().toUpperCase();
  const user = opts.user_sid.trim().toUpperCase();
  const token_owner = opts.token_owner_sid.trim().toUpperCase();
  if (!owner || !user) return "refuse";
  if (owner === user) return "user";
  if (token_owner && owner === token_owner && opts.token_owner_enabled_group) return "default_owner";
  return "refuse";
}

export async function holder_endpoint_present(socket_path: string | undefined, opts: holder_endpoint_opts = {}): Promise<boolean> {
  if (!socket_path) return false;
  const platform = opts.platform ?? process.platform;
  const exists = opts.exists ?? ((p: string) => fs.existsSync(p));
  if (platform !== "win32" || !is_windows_named_pipe_path(socket_path)) return exists(socket_path);
  const leaf = socket_path.slice(WINDOWS_NAMED_PIPE_PREFIX.length).toLowerCase();
  const list = opts.list_pipes ?? (() => fs.readdirSync(WINDOWS_NAMED_PIPE_PREFIX));
  try {
    const names = list();
    if (Array.isArray(names)) return names.some((n) => String(n).toLowerCase() === leaf);
  } catch {
    // Listing unavailable: fall through to the connect probe.
  }
  const outcome = await (opts.connect_pipe ?? default_pipe_connect)(socket_path, opts.timeout_ms ?? WINDOWS_PIPE_PROBE_TIMEOUT_MS);
  return outcome === "connected" || outcome === "busy";
}
