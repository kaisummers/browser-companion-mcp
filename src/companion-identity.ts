import crypto from "node:crypto";
import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { windows_system_binary } from "./platform_parity.js";

const execFileAsync = promisify(execFile);

/**
 * AG-PRB-008 (0.5.0): unique per-companion identity and OS process start-time verification.
 *
 * Each profile folder persists a stable UUID v4 (browser-companion-id.json) so companions using
 * that profile can prove ownership of their browsers, profile slots, and markers without guessing
 * from shared folders, window titles, or loose command-line substrings. Pairing PID with a
 * timezone- and locale-independent OS process start time prevents acting on a recycled PID after
 * a browser exits.
 */

export const COMPANION_ID_FILE = "browser-companion-id.json";

interface PersistedCompanionId {
  version: 1;
  companionId: string;
  createdAt: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type StartTimeMatchResult = "match" | "mismatch" | "unreadable";

/**
 * Load or create the persistent companion ID stored in `base_dir`.
 * Uses atomic write-rename with mode 0o600. A separate --instance or --profile-dir gets its own ID.
 */
export function load_or_create_companion_id(base_dir: string): string {
  const dir = path.resolve(base_dir);
  const file = path.join(dir, COMPANION_ID_FILE);
  try {
    const raw = fs.readFileSync(file, "utf8");
    const parsed = JSON.parse(raw) as Partial<PersistedCompanionId>;
    if (typeof parsed.companionId === "string" && UUID_RE.test(parsed.companionId.trim())) {
      return parsed.companionId.trim();
    }
  } catch {
    // Missing or unreadable -> create a new persistent ID below.
  }

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const id = crypto.randomUUID();
  const payload: PersistedCompanionId = {
    version: 1,
    companionId: id,
    createdAt: new Date().toISOString(),
  };
  const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
  }
  return id;
}

/**
 * Parse the output of `LC_ALL=C TZ=UTC ps -p <pid> -o lstart=` (e.g. "Fri Dec 25 01:57:00 2026")
 * into UTC epoch seconds as a decimal string so it is completely independent of timezone and locale.
 */
const LSTART_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

export function parse_macos_lstart_to_epoch_sec(raw: string): string | null {
  const trimmed = raw.trim().replace(/\s+/g, " ");
  if (!trimmed) return null;
  // Parse the C-locale ctime form explicitly ("Fri Dec 25 01:57:00 2026") as UTC, so the result does
  // not depend on Date.parse accepting a non-ISO string. Fall back to Date.parse for other forms.
  const m = /^(?:[A-Za-z]{3} )?([A-Za-z]{3}) (\d{1,2}) (\d{1,2}):(\d{2}):(\d{2}) (\d{4})$/.exec(trimmed);
  const month_index = m ? LSTART_MONTHS.indexOf(m[1].toLowerCase()) : -1;
  if (m && month_index >= 0) {
    const ms_utc = Date.UTC(Number(m[6]), month_index, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
    return String(Math.floor(ms_utc / 1000));
  }
  const ms = Date.parse(`${trimmed} UTC`);
  if (!Number.isFinite(ms)) return null;
  return String(Math.floor(ms / 1000));
}

function parse_linux_proc_stat_starttime(stat: string): string | null {
  const close_paren = stat.lastIndexOf(")");
  if (close_paren < 0) return null;
  // After ") ", field 3 (state) is index 0, so field 22 (starttime) is index 19.
  const fields = stat.slice(close_paren + 2).trim().split(/\s+/);
  const starttime = fields[19];
  return starttime && /^\d+$/.test(starttime) ? starttime : null;
}

export function build_macos_ps_env(base_env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return { ...base_env, LC_ALL: "C", TZ: "UTC" };
}

export const WINDOWS_START_TIME_PS_EXPR = (pid: number): string =>
  `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CreationDate.ToUniversalTime().Ticks`;

/**
 * Read the timezone- and locale-independent OS process start time for `pid`:
 * - Linux: /proc/<pid>/stat field 22 (starttime in clock ticks since boot)
 * - macOS: `LC_ALL=C TZ=UTC ps -p <pid> -o lstart=` parsed to UTC epoch seconds
 * - Windows: Win32_Process.CreationDate.ToUniversalTime().Ticks
 * Returns null when the process does not exist or cannot be inspected.
 */
export function get_process_start_time(
  pid: number,
  platform: NodeJS.Platform = process.platform,
  opts: {
    exec_sync?: (file: string, args: string[], options: Record<string, unknown>) => string;
    env?: NodeJS.ProcessEnv;
  } = {},
): string | null {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  const run_sync = opts.exec_sync ?? ((file: string, args: string[], options: Record<string, unknown>) =>
    execFileSync(file, args, options as Parameters<typeof execFileSync>[2]).toString("utf8"));
  try {
    if (platform === "linux") {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      return parse_linux_proc_stat_starttime(stat);
    }
    if (platform === "darwin") {
      const out = run_sync("ps", ["-p", String(pid), "-o", "lstart="], {
        encoding: "utf8",
        timeout: 2000,
        env: build_macos_ps_env(opts.env),
      }).trim();
      return parse_macos_lstart_to_epoch_sec(out);
    }
    if (platform === "win32") {
      const out = run_sync(
        windows_system_binary("powershell.exe"),
        ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_START_TIME_PS_EXPR(pid)],
        { encoding: "utf8", timeout: 3000, windowsHide: true },
      ).trim();
      return /^\d+$/.test(out) ? out : null;
    }
  } catch {
    // Process exited or unreadable.
  }
  return null;
}

/**
 * Async version of get_process_start_time using non-blocking execFile / fs.promises (AG-INC-037).
 */
export async function get_process_start_time_async(
  pid: number,
  platform: NodeJS.Platform = process.platform,
  opts: {
    exec_async?: (file: string, args: string[], options: Record<string, unknown>) => Promise<{ stdout: string }>;
    env?: NodeJS.ProcessEnv;
  } = {},
): Promise<string | null> {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  const run_async = opts.exec_async ?? ((file: string, args: string[], options: Record<string, unknown>) =>
    execFileAsync(file, args, options as Parameters<typeof execFileAsync>[2]) as Promise<{ stdout: string }>);
  try {
    if (platform === "linux") {
      const stat = await fs.promises.readFile(`/proc/${pid}/stat`, "utf8");
      return parse_linux_proc_stat_starttime(stat);
    }
    if (platform === "darwin") {
      const { stdout } = await run_async("ps", ["-p", String(pid), "-o", "lstart="], {
        encoding: "utf8",
        timeout: 2000,
        env: build_macos_ps_env(opts.env),
      });
      return parse_macos_lstart_to_epoch_sec(stdout.trim());
    }
    if (platform === "win32") {
      const { stdout } = await run_async(
        windows_system_binary("powershell.exe"),
        ["-NoProfile", "-NonInteractive", "-Command", WINDOWS_START_TIME_PS_EXPR(pid)],
        { encoding: "utf8", timeout: 3000, windowsHide: true },
      );
      const out = stdout.trim();
      return /^\d+$/.test(out) ? out : null;
    }
  } catch {
    // Process exited or unreadable.
  }
  return null;
}

/**
 * Distinguish "match", "mismatch", and "unreadable" (AG-INC-036):
 * "couldn't read" is NOT "different". Callers may keep a record on "unreadable",
 * but must NEVER stop or signal a process unless the result is strictly "match".
 */
export function check_process_start_time(
  pid: number,
  expected_start_time: string | undefined,
  opts: { get_start_time?: (p: number) => string | null; platform?: NodeJS.Platform } = {},
): StartTimeMatchResult {
  if (!expected_start_time) return "match";
  const get_start = opts.get_start_time ?? ((p: number) => get_process_start_time(p, opts.platform));
  const live = get_start(pid);
  if (live === null) return "unreadable";
  return live === expected_start_time ? "match" : "mismatch";
}

export async function check_process_start_time_async(
  pid: number,
  expected_start_time: string | undefined,
  opts: { get_start_time?: (p: number) => Promise<string | null> | string | null; platform?: NodeJS.Platform } = {},
): Promise<StartTimeMatchResult> {
  if (!expected_start_time) return "match";
  const get_start = opts.get_start_time ?? ((p: number) => get_process_start_time_async(p, opts.platform));
  const live = await get_start(pid);
  if (live === null) return "unreadable";
  return live === expected_start_time ? "match" : "mismatch";
}

/**
 * Strict verification that `pid` still refers to the exact OS process instance recorded at `expected_start_time`.
 * Returns true ONLY on "match" (both "mismatch" and "unreadable" return false so signalling/stopping fails closed).
 */
export function verify_process_start_time(
  pid: number,
  expected_start_time: string | undefined,
  opts: { get_start_time?: (p: number) => string | null; platform?: NodeJS.Platform } = {},
): boolean {
  return check_process_start_time(pid, expected_start_time, opts) === "match";
}

/**
 * Return the process start time as UTC epoch milliseconds for comparing against an ISO `startedAt`
 * timestamp (used by AG-INC-034 legacy 0.4.x browser verification). Returns null if unreadable.
 */
export function get_process_start_epoch_ms(
  pid: number,
  platform: NodeJS.Platform = process.platform,
  opts: {
    get_start_time?: (p: number) => string | null;
    read_proc_stat?: () => string;
  } = {},
): number | null {
  const raw = opts.get_start_time ? opts.get_start_time(pid) : get_process_start_time(pid, platform);
  if (!raw || !/^\d+$/.test(raw)) return null;
  try {
    if (platform === "linux") {
      const proc_stat = opts.read_proc_stat ? opts.read_proc_stat() : fs.readFileSync("/proc/stat", "utf8");
      const m = proc_stat.match(/^btime\s+(\d+)/m);
      if (!m) return null;
      const btime_sec = Number(m[1]);
      const ticks = Number(raw);
      if (!Number.isFinite(btime_sec) || !Number.isFinite(ticks)) return null;
      // Linux USER_HZ is 100 ticks/sec across standard x86_64/arm64 kernels.
      return Math.round((btime_sec + ticks / 100) * 1000);
    }
    if (platform === "darwin") {
      const sec = Number(raw);
      return Number.isFinite(sec) ? sec * 1000 : null;
    }
    if (platform === "win32") {
      // .NET DateTime.Ticks: 100-nanosecond intervals since 0001-01-01T00:00:00Z.
      const unix_epoch_ticks = 621355968000000000n;
      const ticks = BigInt(raw);
      if (ticks < unix_epoch_ticks) return null;
      return Number((ticks - unix_epoch_ticks) / 10000n);
    }
  } catch {
    return null;
  }
  return null;
}
