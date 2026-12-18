import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { BrowserProtocol } from "./cdp.js";
import type { BrowserKey } from "./config.js";

export const OWNED_BROWSERS_FILE = "owned-browsers.json";

export interface OwnedBrowserRecord {
  browser: BrowserKey;
  pid: number;
  profileDir: string;
  port: number;
  protocol: BrowserProtocol;
  startedAt: string;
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
    /ECONNREFUSED|ECONNRESET|socket hang up|CDP .*timed out|CDP closed|Failed to connect to CDP|on port d+ is not responding/i.test(msg)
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
 * - Custom / test profileDir -> <profileDir>/owned-browsers.json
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
        "powershell.exe",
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
 * 2. Its live command line is non-empty and contains our exact resolved dedicated companion profileDir.
 * This prevents PID-reuse kills and guarantees a user's personal browser is NEVER matched.
 */
export function verifyPidMatchesCompanionProfile(
  pid: number,
  profileDir: string,
  opts: { isAlive?: (p: number) => boolean; getCmdline?: (p: number) => string; platform?: NodeJS.Platform } = {},
): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  const resolvedProfile = path.resolve(profileDir);
  if (!resolvedProfile || resolvedProfile === path.parse(resolvedProfile).root) return false;
  const isAlive = opts.isAlive ?? defaultIsPidAlive;
  const getCmdline = opts.getCmdline ?? defaultGetCmdline;
  if (!isAlive(pid)) return false;
  const cmd = getCmdline(pid);
  if (!cmd) return false;
  const platform = opts.platform ?? process.platform;
  if (platform === "win32") {
    return cmd.toLowerCase().includes(resolvedProfile.toLowerCase());
  }
  return cmd.includes(resolvedProfile);
}

export interface OwnedBrowserStoreOptions {
  isAlive?: (pid: number) => boolean;
  getCmdline?: (pid: number) => string;
  platform?: NodeJS.Platform;
}

interface PersistedOwnedState {
  version: 1;
  browsers: Record<string, OwnedBrowserRecord>;
}

/**
 * Persistent store of companion-launched browser PIDs (atomic write-rename, mode 0o600).
 * Every lookup re-verifies PID liveness and live cmdline containment of the dedicated companion profileDir,
 * automatically pruning dead or reused PIDs.
 */
export class OwnedBrowserStore {
  private readonly isAlive: (pid: number) => boolean;
  private readonly getCmdline: (pid: number) => string;
  private readonly platform: NodeJS.Platform;

  constructor(readonly filePath: string, opts: OwnedBrowserStoreOptions = {}) {
    this.isAlive = opts.isAlive ?? defaultIsPidAlive;
    this.getCmdline = opts.getCmdline ?? defaultGetCmdline;
    this.platform = opts.platform ?? process.platform;
  }

  private readAll(): Record<string, OwnedBrowserRecord> {
    try {
      const raw = fs.readFileSync(this.filePath, "utf8");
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
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    const payload: PersistedOwnedState = { version: 1, browsers };
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.filePath);
  }

  record(entry: OwnedBrowserRecord): void {
    if (!Number.isInteger(entry.pid) || entry.pid <= 0 || !entry.profileDir) return;
    const all = this.readAll();
    all[entry.browser] = {
      ...entry,
      profileDir: path.resolve(entry.profileDir),
    };
    this.writeAll(all);
  }

  remove(browser: BrowserKey): void {
    const all = this.readAll();
    if (!(browser in all)) return;
    delete all[browser];
    this.writeAll(all);
  }

  getRaw(browser: BrowserKey): OwnedBrowserRecord | undefined {
    return this.readAll()[browser];
  }

  /** Return the persisted record ONLY if the PID is still alive and its live cmdline matches its dedicated companion profileDir. Prunes stale/reused PIDs. */
  getVerified(browser: BrowserKey): OwnedBrowserRecord | null {
    const all = this.readAll();
    const rec = all[browser];
    if (!rec) return null;
    const ok = verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, {
      isAlive: this.isAlive,
      getCmdline: this.getCmdline,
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
      const ok = verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, {
        isAlive: this.isAlive,
        getCmdline: this.getCmdline,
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

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Safely terminate a verified companion-owned browser PID (SIGTERM, then SIGKILL if force=true and still alive).
 * Re-verifies cmdline against profileDir immediately before signaling. Never touches non-companion processes.
 */
export async function terminateVerifiedOwnedProcess(
  rec: OwnedBrowserRecord,
  opts: {
    force?: boolean;
    isAlive?: (pid: number) => boolean;
    getCmdline?: (pid: number) => string;
    signalFn?: (pid: number, sig: NodeJS.Signals) => void;
    onConfirmedDead?: () => void;
    waitMs?: number;
  } = {},
): Promise<{ stopped: boolean; pid: number; message: string }> {
  const isAlive = opts.isAlive ?? defaultIsPidAlive;
  const getCmdline = opts.getCmdline ?? defaultGetCmdline;
  if (!verifyPidMatchesCompanionProfile(rec.pid, rec.profileDir, { isAlive, getCmdline })) {
    return {
      stopped: false,
      pid: rec.pid,
      message: `Refusing to terminate PID ${rec.pid}: process is not alive or command line no longer matches companion profile ${rec.profileDir}.`,
    };
  }

  const sendSig = opts.signalFn ?? ((pid: number, sig: NodeJS.Signals) => {
    try { process.kill(-pid, sig); } catch { /* ignore */ }
    try { process.kill(pid, sig); } catch { /* ignore */ }
  });

  const waitExit = async (ms: number): Promise<boolean> => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (!isAlive(rec.pid)) return true;
      await sleep(80);
    }
    return !isAlive(rec.pid);
  };

  sendSig(rec.pid, "SIGTERM");
  let dead = await waitExit(opts.waitMs ?? 3000);
  if (!dead && opts.force) {
    sendSig(rec.pid, "SIGKILL");
    dead = await waitExit(Math.min(opts.waitMs ?? 2000, 2000));
  }
  if (dead) {
    try { opts.onConfirmedDead?.(); } catch { /* ignore */ }
    return { stopped: true, pid: rec.pid, message: `Terminated stale companion ${rec.browser} process (PID ${rec.pid}).` };
  }
  return { stopped: false, pid: rec.pid, message: `Companion ${rec.browser} process (PID ${rec.pid}) did not exit.` };
}
