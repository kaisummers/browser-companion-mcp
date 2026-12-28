import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { BrowserProtocol } from "./cdp.js";
import type { BrowserKey } from "./config.js";
import { check_process_start_time, get_process_start_time, verify_process_start_time } from "./companion-identity.js";
import { windows_system_binary } from "./platform_parity.js";

export const OWNED_BROWSERS_FILE = "owned-browsers.json";

export interface OwnedBrowserRecord {
  browser: BrowserKey;
  pid: number;
  profileDir: string;
  port: number;
  protocol: BrowserProtocol;
  startedAt: string;
  /** AG-PRB-008: unique ID of the companion instance that launched this browser. */
  companionId?: string;
  /** AG-PRB-008: OS process start time (e.g. /proc/<pid>/stat field 22) to defeat PID reuse. */
  processStartTime?: string;
  ownedTargets?: string[];
}

export type ConnectionErrorCode =
  | "STALE_BIDI_SESSION"
  | "CDP_UNREACHABLE"
  | "BROWSER_CONNECTION_FAILED";

export interface ConnectionErrorPayload {
  error: true;
  code: ConnectionErrorCode;
  message: string;
  browser: string;
  port: number | null;
  ownedPid: number | null;
  processRecoveryEnabled: boolean;
  canStopOwnedBrowser: boolean;
  maxRetries: 1;
  recoveryAction: string;
}

export function buildConnectionErrorPayload(input: {
  code: ConnectionErrorCode;
  message: string;
  browser: string;
  port: number | null;
  ownedPid: number | null;
  processRecoveryEnabled: boolean;
}): ConnectionErrorPayload {
  const ownedPid = typeof input.ownedPid === "number" && input.ownedPid > 0 ? input.ownedPid : null;
  const canStopOwnedBrowser = Boolean(input.processRecoveryEnabled && ownedPid !== null);
  const portLabel = input.port !== null ? String(input.port) : "unknown";
  const recoveryAction = canStopOwnedBrowser
    ? `Process recovery is enabled for this companion-owned browser (PID ${ownedPid}). Call stop_browser({ browser: "${input.browser}", force: true }) to terminate the stale companion process, then retry the failed tool call once (maxRetries: 1). If the second attempt also fails, report the failure to the user and stand down — do not retry in a loop.`
    : `Do not terminate browser processes automatically. Advise the user that ${input.browser} on port ${portLabel} is unreachable and stand down.`;

  return {
    error: true,
    code: input.code,
    message: input.message,
    browser: input.browser,
    port: input.port,
    ownedPid,
    processRecoveryEnabled: input.processRecoveryEnabled,
    canStopOwnedBrowser,
    maxRetries: 1,
    recoveryAction,
  };
}

export class BrowserConnectionError extends Error {
  readonly code: ConnectionErrorCode;
  readonly browser: string;
  readonly port: number | null;
  readonly payload?: ConnectionErrorPayload;

  constructor(opts: {
    code: ConnectionErrorCode;
    message: string;
    browser: string;
    port: number | null;
    payload?: ConnectionErrorPayload;
  }) {
    super(opts.message);
    this.name = "BrowserConnectionError";
    this.code = opts.code;
    this.browser = opts.browser;
    this.port = opts.port;
    this.payload = opts.payload;
  }
}

/** Classify a raw connection error into a structured ConnectionErrorCode, or null for non-connection errors. */
export function classifyConnectionError(err: unknown): ConnectionErrorCode | null {
  if (err instanceof BrowserConnectionError) return err.code;
  const msg = err instanceof Error ? err.message : String(err ?? "");
  if (
    /WebDriver BiDi|BiDi WebSocket|bidi.*closed|bidi.*timeout|session already|Failed to connect to WebDriver BiDi/i.test(msg)
  ) {
    return "STALE_BIDI_SESSION";
  }
  if (
    /ECONNREFUSED|ECONNRESET|socket hang up|CDP .*timed out|CDP closed|Failed to connect to CDP|on port \d+ is not responding/i.test(msg)
  ) {
    return "CDP_UNREACHABLE";
  }
  if (/WebSocket.*(closed|error|failed)|connection refused|connect EHOSTUNREACH/i.test(msg)) {
    return "BROWSER_CONNECTION_FAILED";
  }
  return null;
}

/**
 * Derive the path to owned-browsers.json:
 * - Standard layout (<dataDir>/profile) -> <dataDir>/owned-browsers.json
 * - Custom / numbered slot / test profileDir -> <profileDir>/owned-browsers.json
 */
export function ownedBrowsersStatePath(profileDir: string, dataDir?: string): string {
  if (dataDir) return path.join(path.resolve(dataDir), OWNED_BROWSERS_FILE);
  const resolved = path.resolve(profileDir);
  if (path.basename(resolved) === "profile") {
    return path.join(path.dirname(resolved), OWNED_BROWSERS_FILE);
  }
  return path.join(resolved, OWNED_BROWSERS_FILE);
}

export function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** Read live process command line across Linux (/proc), macOS (ps), and Windows (CIM). Empty if unknown. */
export function defaultGetCmdline(pid: number): string {
  if (!Number.isInteger(pid) || pid <= 0) return "";
  try {
    if (process.platform === "linux") {
      return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ").trim();
    }
    if (process.platform === "darwin") {
      return execFileSync("ps", ["-p", String(pid), "-o", "command="], { encoding: "utf8", timeout: 2000 }).trim();
    }
    if (process.platform === "win32") {
      return execFileSync(
        windows_system_binary("powershell.exe"),
        ["-NoProfile", "-NonInteractive", "-Command", `(Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}').CommandLine`],
        { encoding: "utf8", timeout: 3000, windowsHide: true },
      ).trim();
    }
  } catch {
    // process exited or unreadable
  }
  return "";
}

/**
 * Strict safety check: a PID is ONLY considered a live companion-owned browser if:
 * 1. The PID is alive, AND
 * 2. When expectedStartTime is recorded, the OS process start time still matches (defeats PID reuse), AND
 * 3. Its live command line is non-empty and contains our exact resolved dedicated companion profileDir.
 */
export function verifyPidMatchesCompanionProfile(
  pid: number,
  profileDir: string,
  opts: {
    isAlive?: (p: number) => boolean;
    getCmdline?: (p: number) => string;
    getStartTime?: (p: number) => string | null;
    expectedStartTime?: string;
    platform?: NodeJS.Platform;
  } = {},
): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  const resolvedProfile = path.resolve(profileDir);
  if (!resolvedProfile || resolvedProfile === path.parse(resolvedProfile).root) return false;
  const isAlive = opts.isAlive ?? defaultIsPidAlive;
  const getCmdline = opts.getCmdline ?? defaultGetCmdline;
  const platform = opts.platform ?? process.platform;
  if (!isAlive(pid)) return false;
  if (
    opts.expectedStartTime &&
    !verify_process_start_time(pid, opts.expectedStartTime, {
      get_start_time: opts.getStartTime,
      platform,
    })
  ) {
    return false;
  }
  const cmd = getCmdline(pid);
  if (!cmd) return false;
  if (platform === "win32") {
    return cmd.toLowerCase().includes(resolvedProfile.toLowerCase());
  }
  return cmd.includes(resolvedProfile);
}

export interface OwnedBrowserStoreOptions {
  isAlive?: (pid: number) => boolean;
  getCmdline?: (pid: number) => string;
  getStartTime?: (pid: number) => string | null;
  companionId?: string;
  platform?: NodeJS.Platform;
}

interface PersistedOwnedState {
  version: 1;
  browsers: Record<string, OwnedBrowserRecord>;
}

/**
 * Persistent store of companion-launched browser PIDs (atomic write-rename, mode 0o600).
 * Every lookup re-verifies companionId, PID liveness, OS process start time, and live cmdline containment
 * of the dedicated companion profileDir, automatically pruning dead or reused PIDs owned by this companion.
 */
export class OwnedBrowserStore {
  private readonly isAlive: (pid: number) => boolean;
  private readonly getCmdline: (pid: number) => string;
  private readonly getStartTime: (pid: number) => string | null;
  private readonly companionId?: string;
  private readonly platform: NodeJS.Platform;
  private _filePath: string;

  constructor(filePath: string, opts: OwnedBrowserStoreOptions = {}) {
    this._filePath = filePath;
    this.isAlive = opts.isAlive ?? defaultIsPidAlive;
    this.getCmdline = opts.getCmdline ?? defaultGetCmdline;
    this.platform = opts.platform ?? process.platform;
    this.getStartTime = opts.getStartTime ?? ((pid: number) => get_process_start_time(pid, this.platform));
    this.companionId = opts.companionId;
  }

  get filePath(): string {
    return this._filePath;
  }

  /**
   * Re-target this store to a newly chosen profile slot directory (AG-INC-022 + AG-INC-032),
   * carrying any verified live records (such as secondary browsers) into the new file.
   */
  setFilePath(nextPath: string): void {
    const resolved = path.resolve(nextPath);
    if (resolved === path.resolve(this._filePath)) return;
    const prev_verified = this.listVerified();
    this._filePath = nextPath;
    if (prev_verified.length > 0) {
      const next_all = this.readAll();
      let changed = false;
      for (const rec of prev_verified) {
        if (!next_all[rec.browser]) {
          next_all[rec.browser] = rec;
          changed = true;
        }
      }
      if (changed) {
        try { this.writeAll(next_all); } catch { /* ignore */ }
      }
    }
  }

  private readAll(): Record<string, OwnedBrowserRecord> {
    try {
      const raw = fs.readFileSync(this._filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedOwnedState>;
      if (parsed && parsed.version === 1 && parsed.browsers && typeof parsed.browsers === "object") {
        return { ...parsed.browsers };
      }
    } catch {
      // missing or unreadable -> fail closed with empty state
    }
    return {};
  }

  private writeAll(browsers: Record<string, OwnedBrowserRecord>): void {
    const dir = path.dirname(this._filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this._filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    const payload: PersistedOwnedState = { version: 1, browsers };
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this._filePath);
  }

  record(entry: OwnedBrowserRecord): void {
    if (!Number.isInteger(entry.pid) || entry.pid <= 0 || !entry.profileDir) return;
    const all = this.readAll();
    const start_time = entry.processStartTime ?? this.getStartTime(entry.pid) ?? undefined;
    all[entry.browser] = {
      ...entry,
      profileDir: path.resolve(entry.profileDir),
      ...(this.companionId && !entry.companionId ? { companionId: this.companionId } : {}),
      ...(start_time ? { processStartTime: start_time } : {}),
    };
    this.writeAll(all);
  }

  remove(browser: BrowserKey): void {
    const all = this.readAll();
    if (!(browser in all)) return;
    if (this.companionId && all[browser]?.companionId && all[browser].companionId !== this.companionId) {
      return;
    }
    delete all[browser];
    this.writeAll(all);
  }

  getRaw(browser: BrowserKey): OwnedBrowserRecord | undefined {
    return this.readAll()[browser];
  }

  /**
   * Return the persisted record ONLY if:
   * - when this store has a companionId, the record carries the exact same companionId, AND
   * - the PID is still alive, its OS process start time matches, and its live cmdline matches profileDir.
   */
  getVerified(browser: BrowserKey): OwnedBrowserRecord | null {
    const all = this.readAll();
    const rec = all[browser];
    if (!rec) return null;
    if (this.companionId && rec.companionId !== this.companionId) {
      // Missing or foreign companionId -> NOT MINE; leave untouched.
      return null;
    }
    if (this.isAlive(rec.pid) && rec.processStartTime) {
      const st = check_process_start_time(rec.pid, rec.processStartTime, {
        get_start_time: this.getStartTime,
        platform: this.platform,
      });
      if (st === "unreadable") {
        // AG-INC-036: "couldn't read" is NOT "different" — keep the record on disk,
        // but return null so callers never stop or signal an unverified process.
        return null;
      }
    }
    const ok = verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, {
      isAlive: this.isAlive,
      getCmdline: this.getCmdline,
      getStartTime: this.getStartTime,
      expectedStartTime: rec.processStartTime,
      platform: this.platform,
    });
    if (!ok) {
      delete all[browser];
      try { this.writeAll(all); } catch { /* ignore */ }
      return null;
    }
    return rec;
  }

  listVerified(): OwnedBrowserRecord[] {
    const all = this.readAll();
    const out: OwnedBrowserRecord[] = [];
    let dirty = false;
    for (const [key, rec] of Object.entries(all)) {
      if (this.companionId && rec.companionId !== this.companionId) {
        continue;
      }
      if (this.isAlive(rec.pid) && rec.processStartTime) {
        const st = check_process_start_time(rec.pid, rec.processStartTime, {
          get_start_time: this.getStartTime,
          platform: this.platform,
        });
        if (st === "unreadable") {
          // AG-INC-036: keep record on disk when start time is unreadable.
          continue;
        }
      }
      const ok = verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, {
        isAlive: this.isAlive,
        getCmdline: this.getCmdline,
        getStartTime: this.getStartTime,
        expectedStartTime: rec.processStartTime,
        platform: this.platform,
      });
      if (ok) {
        out.push(rec);
      } else {
        delete all[key];
        dirty = true;
      }
    }
    if (dirty) {
      try { this.writeAll(all); } catch { /* ignore */ }
    }
    return out;
  }
}

/**
 * Parse a Linux /proc/<pid>/cgroup file for a transient systemd user Snap scope.
 */
export function parseSnapUserScopeFromCgroup(cgroupContent: string): string | null {
  for (const line of cgroupContent.split(/\r?\n/)) {
    const m = line.match(/user@\d+\.service\/[^\s]*\/(snap\.[^/\s]+\.scope)\b/);
    if (m && m[1]) return m[1];
  }
  return null;
}

export function defaultReadCgroup(pid: number): string {
  if (process.platform !== "linux" || !Number.isInteger(pid) || pid <= 0) return "";
  try {
    return fs.readFileSync(`/proc/${pid}/cgroup`, "utf8");
  } catch {
    return "";
  }
}

export function defaultRunSystemctl(args: string[], timeoutMs = 8000): boolean {
  try {
    execFileSync("systemctl", args, { stdio: "ignore", timeout: timeoutMs });
    return true;
  } catch {
    return false;
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Safely terminate a verified companion-owned browser PID.
 * Re-verifies process start time and cmdline against profileDir immediately before signaling.
 */
export async function terminateVerifiedOwnedProcess(
  rec: OwnedBrowserRecord,
  opts: {
    force?: boolean;
    isAlive?: (pid: number) => boolean;
    getCmdline?: (pid: number) => string;
    getStartTime?: (pid: number) => string | null;
    signalFn?: (pid: number, sig: NodeJS.Signals) => void;
    readCgroup?: (pid: number) => string;
    runSystemctl?: (args: string[], timeoutMs?: number) => boolean;
    platform?: NodeJS.Platform;
    onConfirmedDead?: () => void;
    waitMs?: number;
  } = {},
): Promise<{ stopped: boolean; pid: number; method?: string; message: string }> {
  const isAlive = opts.isAlive ?? defaultIsPidAlive;
  const getCmdline = opts.getCmdline ?? defaultGetCmdline;
  const platform = opts.platform ?? process.platform;
  if (
    !verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, {
      isAlive,
      getCmdline,
      getStartTime: opts.getStartTime,
      expectedStartTime: rec.processStartTime,
      platform,
    })
  ) {
    return {
      stopped: false,
      pid: rec.pid,
      message: `Refusing to terminate PID ${rec.pid}: process is not alive, PID was recycled, or command line no longer matches companion profile ${rec.profileDir}.`,
    };
  }

  let gotEperm = false;
  const sendSig = (pid: number, sig: NodeJS.Signals): void => {
    if (opts.signalFn) {
      try {
        opts.signalFn(pid, sig);
      } catch (e) {
        if ((e as NodeJS.ErrnoException)?.code === "EPERM") gotEperm = true;
      }
      return;
    }
    try { process.kill(-pid, sig); } catch (e) { if ((e as NodeJS.ErrnoException)?.code === "EPERM") gotEperm = true; }
    try { process.kill(pid, sig); } catch (e) { if ((e as NodeJS.ErrnoException)?.code === "EPERM") gotEperm = true; }
  };

  const waitExit = async (ms: number): Promise<boolean> => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (!isAlive(rec.pid)) return true;
      await sleep(80);
    }
    return !isAlive(rec.pid);
  };

  sendSig(rec.pid, "SIGTERM");
  let dead = gotEperm ? !isAlive(rec.pid) : await waitExit(opts.waitMs ?? 3000);
  let method = "signal";

  if (!dead && platform === "linux") {
    const readCgroup = opts.readCgroup ?? defaultReadCgroup;
    const runSystemctl = opts.runSystemctl ?? defaultRunSystemctl;
    const scope = parseSnapUserScopeFromCgroup(readCgroup(rec.pid));
    if (scope) {
      method = "systemd-snap-scope";
      runSystemctl(["--user", "stop", scope], 8000);
      dead = await waitExit(opts.waitMs ?? 3000);
      if (!dead && opts.force) {
        runSystemctl(["--user", "kill", "--signal=SIGKILL", scope], 5000);
        dead = await waitExit(Math.min(opts.waitMs ?? 2000, 2000));
      }
    }
  }

  if (!dead && opts.force && !gotEperm) {
    sendSig(rec.pid, "SIGKILL");
    dead = await waitExit(Math.min(opts.waitMs ?? 2000, 2000));
  }

  if (dead && !isAlive(rec.pid)) {
    try { opts.onConfirmedDead?.(); } catch { /* ignore */ }
    return {
      stopped: true,
      pid: rec.pid,
      method,
      message: `Terminated stale companion ${rec.browser} process (PID ${rec.pid}) via ${method}.`,
    };
  }
  return {
    stopped: false,
    pid: rec.pid,
    method,
    message: `Companion ${rec.browser} process (PID ${rec.pid}) did not exit${gotEperm ? " (EPERM)" : ""}.`,
  };
}
