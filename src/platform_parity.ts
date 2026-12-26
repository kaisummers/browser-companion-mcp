/**
 * AG-CR-109: Windows pipe/debug-port parity and macOS checks.
 *
 * Pure, dependency-injected helpers so the Windows (win32) and macOS (darwin) code paths can be
 * unit-tested on Linux. Security invariants enforced here:
 *   - DevToolsActivePort is parsed strictly (exactly two lines, port 1..65535, /devtools/browser/<id>).
 *   - CDP endpoints are accepted only on loopback (127.0.0.1, ::1, localhost).
 *   - Process teardown and focus commands are argv arrays run with shell: false and validated PIDs.
 *   - Discovered browser executables must be absolute paths with the platform's executable shape.
 */
import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const DEVTOOLS_ACTIVE_PORT_FILE = "DevToolsActivePort";
const MAX_DEVTOOLS_ACTIVE_PORT_BYTES = 4096;
const BROWSER_WS_PATH = /^\/devtools\/browser\/[A-Za-z0-9-]{1,128}$/;

export interface devtools_active_port {
  port: number;
  browser_path: string;
}

/** True for a positive 32-bit integer PID. Rejects 0, negatives, floats, NaN, and numeric strings. */
export function is_valid_pid(pid: unknown): pid is number {
  return typeof pid === "number" && Number.isInteger(pid) && pid > 0 && pid <= 0x7fffffff;
}

/** True for an integer TCP port in 1..65535. */
export function is_valid_port(port: unknown): port is number {
  return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}

/**
 * Strict DevToolsActivePort parser. Chromium writes "<port>\n/devtools/browser/<uuid>\n" (CRLF on
 * Windows is tolerated). Anything else — extra lines, traversal, a URL, a non-numeric port — is rejected.
 */
export function parse_devtools_active_port(raw: string): devtools_active_port {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_DEVTOOLS_ACTIVE_PORT_BYTES) {
    throw new Error("DevToolsActivePort is empty or too large");
  }
  if (raw.includes("\0")) throw new Error("DevToolsActivePort contains a NUL byte");
  let lines = raw.split(/\r\n|\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") lines = lines.slice(0, -1);
  if (lines.length !== 2) throw new Error("DevToolsActivePort must contain exactly two lines");
  const [port_line, path_line] = lines as [string, string];
  if (!/^[0-9]{1,5}$/.test(port_line)) throw new Error("DevToolsActivePort port line is not a plain number");
  const port = Number(port_line);
  if (!is_valid_port(port)) throw new Error(`DevToolsActivePort port ${port_line} is outside 1..65535`);
  if (!BROWSER_WS_PATH.test(path_line)) {
    throw new Error("DevToolsActivePort browser path is not /devtools/browser/<id>");
  }
  return { port, browser_path: path_line };
}

/**
 * Read <user-data-dir>/DevToolsActivePort without following a symlink. Returns undefined when the
 * file does not exist yet; throws when it exists but is malformed or not a regular file.
 */
export function read_devtools_active_port(
  profile_dir: string,
  io: { lstat?: typeof fs.lstatSync; read?: (p: string) => string } = {},
): devtools_active_port | undefined {
  const file = path.join(profile_dir, DEVTOOLS_ACTIVE_PORT_FILE);
  const lstat = io.lstat ?? fs.lstatSync;
  let st: fs.Stats;
  try {
    st = lstat(file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
  if (!st.isFile()) throw new Error("DevToolsActivePort is not a regular file");
  if (st.size > MAX_DEVTOOLS_ACTIVE_PORT_BYTES) throw new Error("DevToolsActivePort is too large");
  const raw = (io.read ?? ((p: string) => fs.readFileSync(p, "utf8")))(file);
  return parse_devtools_active_port(raw);
}

/** Remove a stale DevToolsActivePort before launch so an old port is never mistaken for the new one. */
export function remove_stale_devtools_active_port(profile_dir: string): void {
  try { fs.rmSync(path.join(profile_dir, DEVTOOLS_ACTIVE_PORT_FILE), { force: true }); } catch { /* best effort */ }
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);

/** True when host is strictly a loopback name/address (brackets around ::1 allowed). */
export function is_loopback_host(host: unknown): boolean {
  if (typeof host !== "string") return false;
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return LOOPBACK_HOSTS.has(h);
}

/** Parse and accept only http(s)/ws(s) CDP URLs on a loopback host with no credentials. */
export function assert_loopback_cdp_url(raw: string): URL {
  let u: URL;
  try { u = new URL(raw); } catch { throw new Error("Invalid CDP URL"); }
  if (!["http:", "https:", "ws:", "wss:"].includes(u.protocol)) {
    throw new Error(`Refusing CDP URL with protocol ${u.protocol}`);
  }
  if (u.username || u.password) throw new Error("Refusing CDP URL with credentials");
  if (!is_loopback_host(u.hostname)) throw new Error(`Refusing CDP endpoint on non-loopback host "${u.hostname}"`);
  if (u.port !== "" && !is_valid_port(Number(u.port))) throw new Error("Refusing CDP URL with an invalid port");
  return u;
}

/** Build the loopback WebSocket URL for a parsed DevToolsActivePort. */
export function devtools_ws_url(info: devtools_active_port): string {
  if (!is_valid_port(info.port)) throw new Error("Invalid DevTools port");
  if (!BROWSER_WS_PATH.test(info.browser_path)) throw new Error("Invalid DevTools browser path");
  return assert_loopback_cdp_url(`ws://127.0.0.1:${info.port}${info.browser_path}`).toString();
}

export interface argv_command {
  file: string;
  args: string[];
  shell: false;
  windows_hide: true;
}

/** Absolute path to a Windows System32 tool, so PATH cannot redirect taskkill/powershell. */
export function windows_system_binary(name: "taskkill.exe" | "powershell.exe", env: NodeJS.ProcessEnv = process.env): string {
  const root = env.SystemRoot ?? env.SYSTEMROOT ?? env.windir;
  const base = root && /^[A-Za-z]:[\\/]/.test(root) && !root.includes("..") ? root : "C:\\Windows";
  return path.win32.join(base, "System32", name === "powershell.exe" ? "WindowsPowerShell\\v1.0\\powershell.exe" : name);
}

/**
 * Windows process-tree teardown: taskkill /PID <pid> /T (graceful WM_CLOSE), or with /F to force.
 * Always an argv array with shell: false; the PID must be a positive integer.
 */
export function build_windows_teardown_command(
  pid: number,
  force: boolean,
  env: NodeJS.ProcessEnv = process.env,
): argv_command {
  if (!is_valid_pid(pid)) throw new Error("Refusing to terminate an invalid PID");
  const args = ["/PID", String(pid), "/T"];
  if (force) args.push("/F");
  return { file: windows_system_binary("taskkill.exe", env), args, shell: false, windows_hide: true };
}

export type exec_file_fn = (file: string, args: string[], options: { shell: false; windowsHide: boolean; timeout: number }) => Promise<void>;

const default_exec_file: exec_file_fn = (file, args, options) =>
  new Promise((resolve, reject) => {
    execFile(file, args, options, (err) => (err ? reject(err) : resolve()));
  });

/**
 * Signal one browser process (and, on Windows, its tree). Unix keeps the existing negative-pgid
 * behaviour in the caller; this handles the single PID. Never throws.
 */
export async function terminate_process_for_platform(
  pid: number,
  opts: { platform: NodeJS.Platform; force: boolean; exec_file?: exec_file_fn; env?: NodeJS.ProcessEnv },
): Promise<boolean> {
  if (!is_valid_pid(pid)) return false;
  if (opts.platform === "win32") {
    const cmd = build_windows_teardown_command(pid, opts.force, opts.env);
    try {
      await (opts.exec_file ?? default_exec_file)(cmd.file, cmd.args, { shell: false, windowsHide: true, timeout: 8000 });
      return true;
    } catch {
      // taskkill exits non-zero when the process is already gone; fall back to the direct terminate.
      try { process.kill(pid, opts.force ? "SIGKILL" : "SIGTERM"); return true; } catch { return false; }
    }
  }
  const sig: NodeJS.Signals = opts.force ? "SIGKILL" : "SIGTERM";
  try { process.kill(-pid, sig); } catch { /* no process group */ }
  try { process.kill(pid, sig); return true; } catch { return false; }
}

const MACOS_PID_FOCUS_LINES = [
  "on run argv",
  "set target_pid to item 1 of argv as integer",
  "tell application \"System Events\" to set frontmost of first process whose unix id is target_pid to true",
  "end run",
];

/**
 * macOS focus by PID. The AppleScript is a fixed program; the PID travels as an argv item after the
 * script, so no caller-controlled text is ever interpolated into AppleScript source.
 */
export function build_macos_focus_command(pid: number): argv_command {
  if (!is_valid_pid(pid)) throw new Error("Refusing to focus an invalid PID");
  const args: string[] = [];
  for (const line of MACOS_PID_FOCUS_LINES) args.push("-e", line);
  args.push("--", String(pid));
  return { file: "osascript", args, shell: false, windows_hide: true };
}

const MACOS_APP_NAMES = new Set(["Brave Browser", "Google Chrome", "Chromium", "Microsoft Edge", "Firefox", "Vivaldi", "Opera"]);

/** macOS focus by fixed application name (allowlisted names only, passed as argv, never interpolated). */
export function build_macos_app_focus_command(app_name: string): argv_command {
  if (!MACOS_APP_NAMES.has(app_name)) throw new Error("Refusing to focus an unknown application name");
  const args: string[] = [];
  for (const line of ["on run argv", "tell application (item 1 of argv) to activate", "end run"]) args.push("-e", line);
  args.push("--", app_name);
  return { file: "osascript", args, shell: false, windows_hide: true };
}

/** Validate a discovered browser executable path for the platform. */
export function is_safe_browser_path(p: string, platform: NodeJS.Platform): boolean {
  if (typeof p !== "string" || p.length === 0 || p.length > 1024) return false;
  if (/[\0\r\n"]/.test(p)) return false;
  if (platform === "win32") {
    if (!path.win32.isAbsolute(p) || p.startsWith("\\\\.\\")) return false;
    if (!/\.exe$/i.test(p)) return false;
    return !p.split(/[\\/]/).includes("..");
  }
  if (!path.posix.isAbsolute(p)) return false;
  return !p.split("/").includes("..");
}

/**
 * Look up a bare executable name on PATH without a shell. Only absolute PATH entries are searched,
 * and on Windows only "<name>.exe" is considered (never .bat/.cmd/.com via PATHEXT).
 */
export function find_on_path(
  name: string,
  env: NodeJS.ProcessEnv,
  platform: NodeJS.Platform,
  is_executable: (p: string) => boolean,
): string | undefined {
  if (!/^[A-Za-z0-9._-]+$/.test(name)) return undefined;
  // A bare name with a non-.exe extension (e.g. chrome.bat) is never resolved.
  if (/\.[A-Za-z0-9]+$/.test(name) && !(platform === "win32" && /\.exe$/i.test(name)) && /\.(exe|bat|cmd|com|ps1|vbs|js|msi)$/i.test(name)) return undefined;
  const pp = platform === "win32" ? path.win32 : path.posix;
  const sep = platform === "win32" ? ";" : ":";
  const file = platform === "win32" && !/\.exe$/i.test(name) ? `${name}.exe` : name;
  for (const raw of (env.PATH ?? env.Path ?? "").split(sep)) {
    const dir = raw.trim().replace(/^"|"$/g, "");
    if (!dir || !pp.isAbsolute(dir)) continue;
    const candidate = pp.join(dir, file);
    if (is_safe_browser_path(candidate, platform) && is_executable(candidate)) return candidate;
  }
  return undefined;
}

export interface transport_diagnostic {
  platform: NodeJS.Platform;
  transport: "pipe" | "websocket";
  reason: string;
}

/** Human-readable explanation of the chosen control transport, reported by browser_status. */
export function describe_transport(opts: {
  platform: NodeJS.Platform;
  is_firefox: boolean;
  cdp_port?: number;
  use_pipe: boolean;
}): transport_diagnostic {
  const { platform } = opts;
  if (opts.use_pipe) {
    return { platform, transport: "pipe", reason: "--remote-debugging-pipe via the detached Unix-socket holder (no TCP port)" };
  }
  if (opts.is_firefox) {
    return { platform, transport: "websocket", reason: "Firefox uses WebDriver BiDi over a loopback 127.0.0.1 port" };
  }
  if (platform === "win32") {
    return {
      platform,
      transport: "websocket",
      reason: "Windows has no Unix-socket pipe holder, so Chromium uses a loopback 127.0.0.1 debugging port (--remote-debugging-pipe is not used on Windows)",
    };
  }
  if (opts.cdp_port !== undefined) {
    return { platform, transport: "websocket", reason: "explicit --cdp-port / BCM_CDP_PORT selects loopback port mode" };
  }
  return { platform, transport: "websocket", reason: "loopback port mode" };
}

/**
 * Windows Chromium port-mode launch uses --remote-debugging-port=0 (Chromium picks a free loopback
 * port) and reads the result from DevToolsActivePort, unless the caller pinned a port explicitly.
 */
export function use_windows_ephemeral_port(opts: {
  platform: NodeJS.Platform;
  is_firefox: boolean;
  use_pipe: boolean;
  cdp_port?: number;
  requested_port: number;
  default_port: number;
}): boolean {
  if (opts.platform !== "win32" || opts.is_firefox || opts.use_pipe) return false;
  if (opts.cdp_port !== undefined) return false;
  return opts.requested_port === 0 || opts.requested_port === opts.default_port;
}

/** Apply POSIX permission bits; on Windows chmod only toggles the read-only flag, so it is skipped. */
export function apply_private_mode(target: string, mode: number, platform: NodeJS.Platform = process.platform): void {
  if (platform === "win32") return;
  fs.chmodSync(target, mode);
}
