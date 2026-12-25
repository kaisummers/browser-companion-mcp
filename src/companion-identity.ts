import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/**
 * AG-PRB-008 (0.5.0): unique per-companion identity and OS process start-time verification.
 *
 * Each profile folder persists a stable UUID v4 (browser-companion-id.json) so companions using
 * that profile can
 * prove ownership of its browsers, profile slots, and markers without guessing from shared folders,
 * window titles, or loose command-line substrings. Pairing PID with OS process start time prevents
 * acting on a recycled PID after a browser exits.
 */

export const COMPANION_ID_FILE = "browser-companion-id.json";

interface PersistedCompanionId {
  version: 1;
  companionId: string;
  createdAt: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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
 * Read the OS process start time for `pid` so recycled PIDs can be detected reliably.
 * - Linux: /proc/<pid>/stat field 22 (starttime in clock ticks since boot)
 * - macOS: `ps -p <pid> -o lstart=`
 * - Windows: Win32_Process.CreationDate.Ticks
 * Returns null when the process does not exist or cannot be inspected.
 */
export function get_process_start_time(pid: number, platform: NodeJS.Platform = process.platform): string | null {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    if (platform === "linux") {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const close_paren = stat.lastIndexOf(")");
      if (close_paren < 0) return null;
      // After ") ", field 3 (state) is index 0, so field 22 (starttime) is index 19.
      const fields = stat.slice(close_paren + 2).trim().split(/\s+/);
      const starttime = fields[19];
      return starttime && /^\d+$/.test(starttime) ? starttime : null;
    }
    if (platform === "darwin") {
      const out = execFileSync("ps", ["-p", String(pid), "-o", "lstart="], {
        encoding: "utf8",
        timeout: 2000,
      }).trim();
      return out || null;
    }
    if (platform === "win32") {
      const out = execFileSync(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CreationDate.Ticks`,
        ],
        { encoding: "utf8", timeout: 3000, windowsHide: true },
      ).trim();
      return out || null;
    }
  } catch {
    // Process exited or unreadable.
  }
  return null;
}

/**
 * Verify that `pid` still refers to the same OS process instance recorded at `expected_start_time`.
 * When `expected_start_time` is provided, a missing or mismatched live start time returns false.
 */
export function verify_process_start_time(
  pid: number,
  expected_start_time: string | undefined,
  opts: { get_start_time?: (p: number) => string | null; platform?: NodeJS.Platform } = {},
): boolean {
  if (!expected_start_time) return true;
  const get_start = opts.get_start_time ?? ((p: number) => get_process_start_time(p, opts.platform));
  const live = get_start(pid);
  if (!live) return false;
  return live === expected_start_time;
}
