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
function open_devtools_active_port(file: string): number {
  const nofollow = fs.constants.O_NOFOLLOW ?? 0;
  const nonblock = fs.constants.O_NONBLOCK ?? 0;
  const flags = fs.constants.O_RDONLY | nofollow | nonblock;
  try {
    return fs.openSync(file, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") throw new Error("DevToolsActivePort is not a regular file");
    // Fall back only when the OS rejects O_NOFOLLOW itself. Never follow a symlink.
    if (nofollow !== 0 && (code === "EINVAL" || code === "ENOSYS")) {
      const lst = fs.lstatSync(file);
      if (!lst.isFile() || lst.isSymbolicLink()) throw new Error("DevToolsActivePort is not a regular file");
      const fd = fs.openSync(file, fs.constants.O_RDONLY | nonblock);
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.dev !== lst.dev || st.ino !== lst.ino) {
        fs.closeSync(fd);
        throw new Error("DevToolsActivePort is not a regular file");
      }
      return fd;
    }
    if (nofollow === 0) {
      const lst = fs.lstatSync(file);
      if (!lst.isFile() || lst.isSymbolicLink()) throw new Error("DevToolsActivePort is not a regular file");
      const fd = fs.openSync(file, fs.constants.O_RDONLY | nonblock);
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.dev !== lst.dev || st.ino !== lst.ino) {
        fs.closeSync(fd);
        throw new Error("DevToolsActivePort is not a regular file");
      }
      return fd;
    }
    throw err;
  }
}

export function read_devtools_active_port(
  profile_dir: string,
  _io: { lstat?: typeof fs.lstatSync; read?: (p: string) => string } = {},
): devtools_active_port | undefined {
  const file = path.join(profile_dir, DEVTOOLS_ACTIVE_PORT_FILE);
  let fd: number;
  try {
    fd = open_devtools_active_port(file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error("DevToolsActivePort is not a regular file");
    if (st.size > MAX_DEVTOOLS_ACTIVE_PORT_BYTES) throw new Error("DevToolsActivePort is too large");
    const buf = Buffer.alloc(MAX_DEVTOOLS_ACTIVE_PORT_BYTES + 1);
    const bytes_read = fs.readSync(fd, buf, 0, buf.length, 0);
    if (bytes_read > MAX_DEVTOOLS_ACTIVE_PORT_BYTES) throw new Error("DevToolsActivePort is too large");
    return parse_devtools_active_port(buf.subarray(0, bytes_read).toString("utf8"));
  } finally {
    fs.closeSync(fd);
  }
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
export function windows_system_binary(
  name: "taskkill.exe" | "powershell.exe" | "netstat.exe" | "icacls.exe",
  env: NodeJS.ProcessEnv = process.env,
): string {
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

const MAX_PROCESS_TREE_DEPTH = 64;

/** Build the absolute-path System32 netstat command that lists TCP listeners with owning PIDs. */
export function build_windows_netstat_command(env: NodeJS.ProcessEnv = process.env): argv_command {
  return { file: windows_system_binary("netstat.exe", env), args: ["-ano", "-p", "tcp"], shell: false, windows_hide: true };
}

/**
 * Build the absolute-path System32 PowerShell command that prints "<pid> <parent_pid>" for every process.
 * The script is fixed text; no PID or caller input is interpolated.
 */
export function build_windows_process_parents_command(env: NodeJS.ProcessEnv = process.env): argv_command {
  return {
    file: windows_system_binary("powershell.exe", env),
    args: [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "Get-CimInstance Win32_Process | ForEach-Object { '{0} {1}' -f $_.ProcessId, $_.ParentProcessId }",
    ],
    shell: false,
    windows_hide: true,
  };
}

function split_netstat_endpoint(endpoint: string): { host: string; port: number } | undefined {
  const idx = endpoint.lastIndexOf(":");
  if (idx <= 0) return undefined;
  const host = endpoint.slice(0, idx).toLowerCase();
  const port_text = endpoint.slice(idx + 1);
  if (!/^[0-9]{1,5}$/.test(port_text)) return undefined;
  return { host, port: Number(port_text) };
}

const LISTENER_LOCAL_HOSTS = new Set(["127.0.0.1", "[::1]", "0.0.0.0", "[::]"]);

/**
 * Parse "netstat -ano -p tcp" output and return the PIDs listening on loopback (or wildcard) <port>.
 * A listening row is recognised by a foreign endpoint of 0.0.0.0:0 or [::]:0, which is language-independent.
 * Returns undefined (caller fails closed) when the output has no recognisable TCP rows, or when a
 * matching listening row has no valid PID.
 */
export function parse_netstat_listener_pids(output: unknown, port: number): number[] | undefined {
  if (typeof output !== "string" || !is_valid_port(port)) return undefined;
  let tcp_rows = 0;
  const pids = new Set<number>();
  for (const line of output.split(/\r?\n/)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length === 0 || cols[0]!.toUpperCase() !== "TCP") continue;
    if (cols.length < 4) return undefined;
    const local = split_netstat_endpoint(cols[1]!);
    const foreign = split_netstat_endpoint(cols[2]!);
    if (!local || !foreign) return undefined;
    tcp_rows++;
    const listening = (foreign.host === "0.0.0.0" || foreign.host === "[::]") && foreign.port === 0;
    if (!listening || local.port !== port || !LISTENER_LOCAL_HOSTS.has(local.host)) continue;
    const pid = Number(cols[cols.length - 1]);
    if (!/^[0-9]+$/.test(cols[cols.length - 1]!) || !is_valid_pid(pid)) return undefined;
    pids.add(pid);
  }
  if (tcp_rows === 0) return undefined;
  return [...pids];
}

/** Parse "<pid> <parent_pid>" lines. Returns undefined when nothing usable was printed. */
export function parse_process_parents(output: unknown): Map<number, number> | undefined {
  if (typeof output !== "string") return undefined;
  const parents = new Map<number, number>();
  for (const line of output.split(/\r?\n/)) {
    const m = /^\s*([0-9]{1,10})\s+([0-9]{1,10})\s*$/.exec(line);
    if (!m) continue;
    const pid = Number(m[1]);
    const parent = Number(m[2]);
    if (!is_valid_pid(pid) || !Number.isInteger(parent) || parent < 0 || parent > 0x7fffffff) continue;
    parents.set(pid, parent);
  }
  return parents.size > 0 ? parents : undefined;
}

/** True when pid is root_pid or a descendant of it, walking parent links with cycle and depth limits. */
export function is_pid_in_process_tree(pid: number, root_pid: number, parents: Map<number, number>): boolean {
  if (!is_valid_pid(pid) || !is_valid_pid(root_pid)) return false;
  const seen = new Set<number>();
  let current = pid;
  for (let depth = 0; depth < MAX_PROCESS_TREE_DEPTH; depth++) {
    if (current === root_pid) return true;
    if (seen.has(current)) return false;
    seen.add(current);
    const parent = parents.get(current);
    if (parent === undefined || !is_valid_pid(parent)) return false;
    current = parent;
  }
  return false;
}

export type capture_exec_fn = (
  file: string,
  args: string[],
  options: { shell: false; windowsHide: boolean; timeout: number },
) => Promise<string>;

const default_capture_exec: capture_exec_fn = (file, args, options) =>
  new Promise((resolve, reject) => {
    execFile(file, args, { ...options, encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }, (err, stdout) =>
      err ? reject(err) : resolve(String(stdout)),
    );
  });

/**
 * Verify the TCP listener on loopback <port> is owned by launched_pid or one of its descendants.
 * Fails closed (false) on invalid input, command failure, unparseable output, no listener, or any
 * listening PID outside the launched process tree.
 */
export async function verify_windows_listener_owner(
  port: number,
  launched_pid: number,
  opts: { exec_capture?: capture_exec_fn; env?: NodeJS.ProcessEnv } = {},
): Promise<boolean> {
  if (!is_valid_port(port) || !is_valid_pid(launched_pid)) return false;
  const run = opts.exec_capture ?? default_capture_exec;
  let listener_pids: number[] | undefined;
  try {
    const cmd = build_windows_netstat_command(opts.env);
    listener_pids = parse_netstat_listener_pids(
      await run(cmd.file, cmd.args, { shell: false, windowsHide: true, timeout: 8000 }),
      port,
    );
  } catch {
    return false;
  }
  if (!listener_pids || listener_pids.length === 0) return false;
  if (listener_pids.every((pid) => pid === launched_pid)) return true;
  let parents: Map<number, number> | undefined;
  try {
    const cmd = build_windows_process_parents_command(opts.env);
    parents = parse_process_parents(await run(cmd.file, cmd.args, { shell: false, windowsHide: true, timeout: 8000 }));
  } catch {
    return false;
  }
  if (!parents) return false;
  return listener_pids.every((pid) => is_pid_in_process_tree(pid, launched_pid, parents!));
}

/**
 * True when /json/version's webSocketDebuggerUrl is a loopback ws URL on <port> whose path is exactly
 * the browser_path read from DevToolsActivePort, with no credentials, query, or fragment.
 */
export function version_matches_browser_path(web_socket_debugger_url: unknown, info: devtools_active_port): boolean {
  if (typeof web_socket_debugger_url !== "string") return false;
  let u: URL;
  try { u = assert_loopback_cdp_url(web_socket_debugger_url); } catch { return false; }
  if (u.protocol !== "ws:" && u.protocol !== "wss:") return false;
  if (u.search || u.hash) return false;
  const port = u.port === "" ? (u.protocol === "wss:" ? 443 : 80) : Number(u.port);
  return port === info.port && u.pathname === info.browser_path;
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
  return { file: MACOS_OSASCRIPT, args, shell: false, windows_hide: true };
}

/** Absolute macOS osascript path, so PATH cannot redirect focus commands. */
export const MACOS_OSASCRIPT = "/usr/bin/osascript";

const MACOS_APP_NAMES = new Set(["Brave Browser", "Google Chrome", "Chromium", "Microsoft Edge", "Firefox", "Vivaldi", "Opera"]);

/** macOS focus by fixed application name (allowlisted names only, passed as argv, never interpolated). */
export function build_macos_app_focus_command(app_name: string): argv_command {
  if (!MACOS_APP_NAMES.has(app_name)) throw new Error("Refusing to focus an unknown application name");
  const args: string[] = [];
  for (const line of ["on run argv", "tell application (item 1 of argv) to activate", "end run"]) args.push("-e", line);
  args.push("--", app_name);
  return { file: MACOS_OSASCRIPT, args, shell: false, windows_hide: true };
}

/** Validate a discovered browser executable path for the platform. */
export function is_safe_browser_path(p: string, platform: NodeJS.Platform): boolean {
  if (typeof p !== "string" || p.length === 0 || p.length > 1024) return false;
  if (/[\0\r\n"]/.test(p)) return false;
  if (platform === "win32") {
    // UNC and device paths (\\\\server\\\\share, //server/share, \\\\?\\\\UNC\\\\...) can make Windows
    // authenticate to a remote SMB host and leak NTLM credentials, so a leading double separator is refused.
    if (p.startsWith("\\\\") || p.startsWith("//") || p.startsWith("\\\\/") || p.startsWith("/\\\\")) return false;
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
    if (platform === "win32") {
      return { platform, transport: "pipe", reason: "--remote-debugging-pipe via the detached Windows named-pipe holder (no TCP port)" };
    }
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
