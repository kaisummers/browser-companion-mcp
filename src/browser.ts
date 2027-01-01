import { keepNewWindowsBehindOs } from "./window-focus.js";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BROWSER_KEYS, type BrowserKey, CompanionConfig, DEFAULT_PORT, LOOPBACK, MARKER_FILE, assertDedicatedProfileDir, normalizeLoopbackHost } from "./config.js";
import { type BrowserProtocol, type BrowserTransportKind, CdpClient, type PipeCdpClient, type ProtocolClient } from "./cdp.js";
import {
  PipeHolderStartupError,
  cleanup_stale_holder_files,
  ensure_and_verify_holder_dir,
  is_holder_process_alive,
  pipe_holder_paths,
  read_holder_token,
  request_holder_shutdown,
  spawn_pipe_holder,
} from "./pipe-holder.js";
import {
  check_process_start_time_async,
  get_process_start_epoch_ms,
  get_process_start_time,
  get_process_start_time_async,
  load_or_create_companion_id,
  verify_process_start_time,
} from "./companion-identity.js";
import { BidiProtocolAdapter, probeBidi } from "./bidi.js";
import { browserKeyFromBinary, familyOfBinary, findBrowserBinary, isFirefoxBinary, probeCdp } from "./discovery.js";
import { BROWSER_IDENTITY_ERROR, browser_launch_env, browser_spawn_path, capture_browser_launch_identity, check_browser_before_spawn, check_profile_not_tainted, open_checked_browser, is_browser_identity_error, is_post_spawn_identity_error, taint_profile_after_mismatch, verify_spawned_browser, type BrowserLaunchIdentity, type CheckedBrowserStart } from "./browser_launch_identity.js";
import {
  describe_transport,
  devtools_ws_url,
  read_devtools_active_port,
  remove_stale_devtools_active_port,
  verify_windows_listener_owner,
  version_matches_browser_path,
  terminate_process_for_platform,
  use_windows_ephemeral_port,
} from "./platform_parity.js";
import { holder_endpoint_present, verify_windows_pipe_helper } from "./windows_pipe_holder.js";
import { BrowserConnectionError, defaultReadCgroup, defaultRunSystemctl, parseSnapUserScopeFromCgroup } from "./owned-state.js";
import {
  DEFAULT_MAX_PROFILE_SLOTS,
  choose_profile_slot,
  cmdline_uses_profile,
  inspect_profile_slot,
  is_profile_in_use_error,
  live_processes_using_profile,
  release_profile_slot_claim,
  slot_claimed_by_other_companion,
} from "./profile-slots.js";

export interface InstanceMarker {
  pid: number;
  port: number;
  profileDir: string;
  browserBin: string;
  headless: boolean;
  startedAt: string;
  /** Protocol spoken by this browser instance ("cdp" for Chromium-family, "bidi" for Firefox). */
  protocol?: BrowserProtocol;
  /** Optional WebDriver BiDi sessionId recorded for reconnection if a prior session remains open. */
  bidiSessionId?: string;
  /** AG-PRB-008: unique ID of the companion instance that launched this browser. */
  companionId?: string;
  /** AG-PRB-008: OS process start time (e.g. /proc/<pid>/stat field 22) to defeat PID reuse. */
  processStartTime?: string;
  /** AG-INC-024: control transport ("pipe" for Chromium --remote-debugging-pipe, "websocket" for port/BiDi). */
  transport?: BrowserTransportKind;
  /** AG-INC-024 (Option B): detached pipe-holder process PID (when transport === "pipe"). */
  holderPid?: number;
  /** AG-INC-024 (Option B): OS process start time of the pipe-holder process (AG-PRB-008). */
  holderStartTime?: string;
  /** AG-INC-024 (Option B): private 0600 Unix domain socket path exposed by the pipe holder. */
  socketPath?: string;
  /** AG-INC-024 (Option B): private 0600 32-byte random token file for authenticating to the holder. */
  tokenPath?: string;
  /** Initial empty about:blank targetId(s) created on fresh launch so the first open_tab can clean them up. */
  starterTargetIds?: string[];
}

/**
 * AG-INC-035: choose browser control transport.
 * Chromium-family uses --remote-debugging-pipe on Linux/macOS unless --cdp-port is explicitly set.
 * On Windows, pipe-holder Unix sockets are unavailable, so Chromium falls back to loopback port mode (config.port).
 */
export function resolve_browser_transport(opts: {
  is_firefox: boolean;
  cdp_port?: number;
  platform?: NodeJS.Platform;
  windows_pipe_holder?: boolean;
}): { use_pipe: boolean; transport: BrowserTransportKind } {
  const platform = opts.platform ?? process.platform;
  const use_pipe =
    !opts.is_firefox &&
    opts.cdp_port === undefined &&
    (platform !== "win32" || opts.windows_pipe_holder === true);
  return { use_pipe, transport: use_pipe ? "pipe" : "websocket" };
}

/** Tolerance between OS process start time and marker startedAt for verified 0.4.x legacy browser checks (AG-INC-034). */
export const LEGACY_START_TIME_TOLERANCE_MS = 120_000;

export interface LegacyBrowserInfo {
  pid: number;
  port: number;
  profileDir: string;
  browserBin: string;
  protocol: BrowserProtocol;
  startedAt: string;
  message: string;
}

export function formatLegacyBrowserMessage(info: { pid: number; profileDir: string }): string {
  return (
    `A browser started by an older companion (0.4.x, PID ${info.pid}) is still open on profile ${info.profileDir}. ` +
    `Run stop_browser({ legacy: true }) to close it, or pass useNewSlot: true to launch_browser / open_tab to open a fresh browser on a new profile slot.`
  );
}

export class LegacyBrowserHoldingProfileError extends Error {
  readonly legacyBrowser: LegacyBrowserInfo;
  constructor(info: LegacyBrowserInfo) {
    super(info.message);
    this.name = "LegacyBrowserHoldingProfileError";
    this.legacyBrowser = info;
  }
}

/**
 * Canonical directory path: realpath when it exists, otherwise path.resolve.
 * macOS temp dirs (/var -> /private/var) and Windows 8.3 short names (RUNNER~1) otherwise make the
 * same folder compare unequal (AG-INC-039 / AG-INC-041).
 */
export function canonical_profile_path(p: string): string {
  const resolved = path.resolve(p);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    return resolved;
  }
}

/** True when two profile paths name the same directory after canonicalization (case-insensitive on Windows). */
export function same_profile_path(a: string, b: string): boolean {
  const left = canonical_profile_path(a);
  const right = canonical_profile_path(b);
  if (process.platform === "win32") return left.toLowerCase() === right.toLowerCase();
  return left === right;
}

/**
 * Path spellings of `profile_dir` that a browser command line may legitimately contain:
 * the resolved path, the canonical path, and the macOS /var <-> /private/var alias.
 */
export function profile_path_spellings(profile_dir: string): string[] {
  const out = new Set<string>();
  const resolved = path.resolve(profile_dir);
  out.add(resolved);
  out.add(canonical_profile_path(profile_dir));
  for (const v of [...out]) {
    if (v.startsWith("/private/var/")) out.add(v.slice("/private".length));
    else if (v.startsWith("/var/")) out.add("/private" + v);
  }
  return [...out];
}

/**
 * Profile directory arguments from a browser command line
 * (--user-data-dir, --profile, -profile), with surrounding quotes removed.
 * Windows may spell the same folder as an 8.3 short name (RUNNER~1) or as the long name,
 * so callers compare the extracted argument with same_profile_path.
 */
export function extract_profile_arguments_from_cmdline(cmd: string, flags: readonly string[]): string[] {
  const found: string[] = [];
  if (!cmd) return found;
  const names = [...flags].sort((a, b) => b.length - a.length);
  const alt = names.map((flag) => flag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const re = new RegExp(`(?:^|[\\s\\0])(?:${alt})(?:=|[ \\t]+)`, "gi");
  let match: RegExpExecArray | null;
  while ((match = re.exec(cmd))) {
    let i = match.index + match[0].length;
    while (cmd[i] === " " || cmd[i] === "\t") i++;
    if (i >= cmd.length) break;
    const quote = cmd[i];
    let value: string;
    if (quote === '"' || quote === "'") {
      const end = cmd.indexOf(quote, i + 1);
      value = end < 0 ? cmd.slice(i + 1) : cmd.slice(i + 1, end);
      re.lastIndex = end < 0 ? cmd.length : end + 1;
    } else {
      let end = i;
      while (end < cmd.length && cmd[end] !== " " && cmd[end] !== "\t" && cmd[end] !== "\0") end++;
      value = cmd.slice(i, end);
      re.lastIndex = end;
    }
    if (value) found.push(value);
  }
  return found;
}

/** True when `cmd` contains any spelling of `profile_dir` (optionally preceded by `prefix`). */
export function cmdline_mentions_profile(cmd: string, profile_dir: string, prefix = ""): boolean {
  if (!cmd) return false;
  // Prefer the explicit profile argument, compared after canonicalisation, so RUNNER~1 matches the long path.
  const flags = prefix === "--user-data-dir=" ? ["--user-data-dir"] : ["--user-data-dir", "--profile", "-profile"];
  const extracted = extract_profile_arguments_from_cmdline(cmd, flags);
  if (extracted.length > 0) {
    return extracted.some((candidate) => same_profile_path(candidate, profile_dir));
  }
  const hay = process.platform === "win32" ? cmd.toLowerCase() : cmd;
  return profile_path_spellings(profile_dir).some((spelling) => {
    const needle = prefix + spelling;
    return hay.includes(process.platform === "win32" ? needle.toLowerCase() : needle);
  });
}

export function cmdlineHasExactProfileArg(
  cmd: string,
  profileDir: string,
  protocol: BrowserProtocol,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (!cmd) return false;
  // Resolve with the path rules of the platform being checked, so a simulated Linux path is not
  // rewritten with a Windows drive letter when the tests run on Windows.
  const platform_path = platform === "win32" ? path.win32 : path.posix;
  const hay = platform === "win32" ? cmd.toLowerCase() : cmd;
  const spellings = new Set<string>([platform_path.resolve(profileDir)]);
  if (platform === process.platform) {
    for (const spelling of profile_path_spellings(profileDir)) spellings.add(spelling);
  }
  for (const spelling of spellings) {
    const needle_path = platform === "win32" ? spelling.toLowerCase() : spelling;
    const escaped = needle_path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const matched = protocol === "bidi"
      ? new RegExp(`(?:^|\\s)--?profile(?:=|\\s+)["']?${escaped}["']?(?=$|\\s)`).test(hay)
      : new RegExp(`(?:^|\\s)--user-data-dir=["']?${escaped}["']?(?=$|\\s)`).test(hay);
    if (matched) return true;
  }
  // Spelling match missed: extract the profile argument and compare canonical paths (Windows RUNNER~1 vs long name).
  if (platform === process.platform) {
    const flags = protocol === "bidi" ? ["--profile", "-profile"] : ["--user-data-dir"];
    const extracted = extract_profile_arguments_from_cmdline(cmd, flags);
    if (extracted.some((candidate) => same_profile_path(candidate, profileDir))) return true;
  }
  return false;
}

export interface BrowserManagerDeps {
  platform?: NodeJS.Platform;
  /** Test seam: override the Windows loopback listener-owner check. */
  verify_listener_owner?: (port: number, launched_pid: number) => Promise<boolean>;
  isAlive?: (pid: number) => boolean;
  getCmdline?: (pid: number) => string;
  getStartTime?: (pid: number) => Promise<string | null> | string | null;
  getStartEpochMs?: (pid: number) => number | null;
  /** AG-CR-185 test seam: override the holder endpoint (Unix socket / Windows named pipe) presence probe. */
  holder_endpoint_present?: (socket_path: string | undefined) => Promise<boolean>;
}

export interface BrowserHandle {
  client: ProtocolClient;
  protocol: BrowserProtocol;
  transport?: BrowserTransportKind;
  port: number;
  pid?: number;
  attached: boolean;
  browser: string;
  /** AG-CR-203: true when the browser was launched in headless mode (no OS window to raise). */
  headless?: boolean;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** The companion Firefox profile is held by a live process this companion cannot attach to. */
class FirefoxProfileHeld extends Error {}

/**
 * 0.4.2: a fresh companion Firefox session profile under $HOME, used when the usual profile is held by a
 * Firefox this companion cannot control. It sits beside the snap-safe folder, so Snap Firefox can open it,
 * and never inside a personal Firefox profile.
 */
export function new_firefox_session_profile_dir(held_profile_dir: string): string {
  const home = process.env.HOME || path.dirname(held_profile_dir);
  const base = path.join(home, "browser-companion-mcp", "firefox-sessions");
  return assertDedicatedProfileDir(path.join(base, `${process.pid}-${crypto.randomBytes(6).toString("hex")}`));
}

export { is_profile_in_use_error };

class ReuseRunningFirefox extends Error {
  constructor() { super("reuse-running-firefox"); }
}


function pidAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

function groupAlive(pgid: number): boolean {
  try { process.kill(-pgid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

/** Command line of a pid (Linux /proc, macOS ps). Empty if unknown. */
function cmdlineOf(pid: number): string {
  try {
    if (process.platform === "linux") return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ");
    if (process.platform === "darwin") return execFileSync("ps", ["-o", "command=", "-p", String(pid)], { encoding: "utf8" });
  } catch {}
  return "";
}

function portFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once("error", () => resolve(false));
    srv.listen({ host: LOOPBACK, port, exclusive: true }, () => srv.close(() => resolve(true)));
  });
}

async function freeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen({ host: LOOPBACK, port: 0, exclusive: true }, () => {
      const addr = srv.address() as net.AddressInfo;
      srv.close(() => resolve(addr.port));
    });
  });
}

export function bundledExtensionDir(): string | undefined {
  const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "extension");
  return fs.existsSync(path.join(dir, "manifest.json")) ? dir : undefined;
}

/**
 * Reset crash/session-restore state inside the companion profile so a fresh launch never
 * resurrects old windows or shows a "Restore pages?" crash bubble.
 * Skipped when --restore-session / BROWSER_COMPANION_RESTORE_SESSION=1 is explicitly enabled.
 */
export function clearStaleSessionState(profileDir: string): void {
  // Firefox sessionstore cleanup (lives at top level of the Firefox profile directory)
  for (const name of ["sessionstore.jsonlz4", "sessionstore-backups", "sessionCheckpoints.json"]) {
    try {
      fs.rmSync(path.join(profileDir, name), { recursive: true, force: true });
    } catch {}
  }

  const defDir = path.join(profileDir, "Default");
  if (!fs.existsSync(defDir)) return;

  const prefsPath = path.join(defDir, "Preferences");
  if (fs.existsSync(prefsPath)) {
    try {
      const raw = fs.readFileSync(prefsPath, "utf8");
      const prefs = JSON.parse(raw) as Record<string, any>;
      if (prefs && typeof prefs === "object") {
        if (!prefs.profile || typeof prefs.profile !== "object") prefs.profile = {};
        prefs.profile.exit_type = "Normal";
        prefs.profile.exited_cleanly = true;
        if (!prefs.session || typeof prefs.session !== "object") prefs.session = {};
        prefs.session.restore_on_startup = 5;
        const tmp = `${prefsPath}.${process.pid}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(prefs), { mode: 0o600 });
        fs.renameSync(tmp, prefsPath);
      }
    } catch {
      // Never fail launch if Preferences cannot be parsed
    }
  }

  for (const name of [
    "Sessions",
    "Sessions_Encrypted",
    "Session Storage",
    "Current Session",
    "Current Tabs",
    "Last Session",
    "Last Tabs",
  ]) {
    try {
      fs.rmSync(path.join(defDir, name), { recursive: true, force: true });
    } catch {}
  }
}


/**
 * Write minimal Firefox companion preferences to user.js inside the dedicated profile so
 * first-run welcome screens, telemetry, default-browser nags, and crash-restore bubbles stay quiet.
 */
export function writeFirefoxUserPrefs(profileDir: string, restoreSession: boolean): void {
  // AG-CR-025: downloads from companion tabs land in the companion download folder and are never opened.
  const downloadDir = path.join(profileDir, "companion-downloads");
  fs.mkdirSync(downloadDir, { recursive: true, mode: 0o700 });
  const lines = [
    "// Managed by browser-companion-mcp",
    'user_pref("browser.download.folderList", 2);',
    `user_pref("browser.download.dir", ${JSON.stringify(downloadDir)});`,
    'user_pref("browser.download.useDownloadDir", true);',
    'user_pref("browser.download.always_ask_before_handling_new_types", false);',
    'user_pref("browser.download.manager.addToRecentDocs", false);',
    'user_pref("browser.download.alwaysOpenPanel", false);',
    'user_pref("pdfjs.disabled", true);',
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
    `user_pref("browser.startup.page", ${restoreSession ? 3 : 0});`,
    'user_pref("browser.aboutwelcome.enabled", false);',
    'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
    'user_pref("datareporting.policy.firstRunURL", "");',
    'user_pref("datareporting.healthreport.uploadEnabled", false);',
    'user_pref("toolkit.telemetry.enabled", false);',
    'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    'user_pref("browser.aboutwelcome.enabled", false);',
    'user_pref("remote.active-protocols", 1);',
    'user_pref("browser.newtabpage.enabled", false);',
    `user_pref("browser.sessionstore.resume_from_crash", ${restoreSession ? "true" : "false"});`,
    'user_pref("browser.sessionstore.max_resumed_crashes", 0);',
    'user_pref("app.update.auto", false);',
    'user_pref("app.update.enabled", false);',
    'user_pref("dom.disable_open_during_load", false);',
  ];
  const userJsPath = path.join(profileDir, "user.js");
  const tmp = `${userJsPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, lines.join("\n") + "\n", { mode: 0o600 });
  fs.renameSync(tmp, userJsPath);
}

/** Build isolated Firefox CLI arguments for native WebDriver BiDi on loopback. */
export function buildFirefoxLaunchArgs(opts: {
  profileDir: string;
  port: number;
  headless: boolean;
  restoreSession: boolean;
  extraArgs?: string[];
}): string[] {
  const args = [
    "--no-remote",
    "-profile",
    opts.profileDir,
    "--remote-debugging-port",
    String(opts.port),
    ...(opts.extraArgs ?? []),
  ];
  if (opts.headless) args.push("-headless");
  if (!opts.restoreSession) args.push("about:blank");
  return args;
}


/** Read the PID recorded in a Firefox profile lock (Linux/macOS `lock` symlink "<ip>:+<pid>"). */
export function readFirefoxLockPid(profileDir: string): number | undefined {
  for (const name of ["lock", ".parentlock"]) {
    const p = path.join(profileDir, name);
    try {
      const st = fs.lstatSync(p);
      if (!st.isSymbolicLink()) continue;
      const target = fs.readlinkSync(p);
      const m = /\+(\d+)\s*$/.exec(target);
      if (m) return Number(m[1]);
    } catch { /* missing */ }
  }
  return undefined;
}

export interface FirefoxLockState {
  locked: boolean;
  pid?: number;
  alive: boolean;
}

/** Inspect Firefox profile lock files without modifying them. */
export function inspectFirefoxProfileLock(profileDir: string): FirefoxLockState {
  const lockPath = path.join(profileDir, "lock");
  const parentLock = path.join(profileDir, ".parentlock");
  const hasLock = fs.existsSync(lockPath) || fs.existsSync(parentLock) || (() => {
    try { fs.lstatSync(lockPath); return true; } catch { return false; }
  })();
  if (!hasLock) return { locked: false, alive: false };
  const pid = readFirefoxLockPid(profileDir);
  if (pid === undefined) {
    // Lock present but PID unknown (e.g. .parentlock only). Treat as held if any firefox cmdline uses this profile.
    const holders = findProcessesUsingProfile(profileDir);
    return { locked: true, pid: holders[0], alive: holders.length > 0 };
  }
  return { locked: true, pid, alive: pidAlive(pid) };
}

/** Live browser PIDs whose explicit profile argument targets this dedicated profile directory (AG-INC-022). */
export function findProcessesUsingProfile(profileDir: string): number[] {
  return live_processes_using_profile(profileDir);
}

/**
 * Remove stale Firefox lock files only when no live process holds them.
 * Returns true if stale locks were cleared, false if a live holder remains.
 */
export function clearStaleFirefoxProfileLock(profileDir: string): boolean {
  const state = inspectFirefoxProfileLock(profileDir);
  if (!state.locked) return true;
  if (state.alive) return false;
  const holders = findProcessesUsingProfile(profileDir).filter((pid) => pidAlive(pid));
  if (holders.length > 0) return false;
  for (const name of ["lock", ".parentlock", "parent.lock"]) {
    try { fs.rmSync(path.join(profileDir, name), { force: true }); } catch { /* ignore */ }
  }
  return true;
}

/** True when the Firefox binary is a Snap package (confined; cannot use hidden dirs such as ~/.local). */
export function isSnapFirefox(binPath: string): boolean {
  const candidates = [binPath];
  try { candidates.push(fs.realpathSync(binPath)); } catch { /* ignore */ }
  for (const c of candidates) {
    if (c.includes("/snap/")) return true;
  }
  try {
    const st = fs.statSync(binPath);
    if (st.isFile() && st.size < 64_000) {
      const text = fs.readFileSync(binPath, "utf8");
      if (/snap/.test(text) && /firefox/i.test(text)) return true;
    }
  } catch { /* ignore */ }
  return false;
}

function pathHasHiddenSegment(p: string, home: string): boolean {
  const resolved = path.resolve(p);
  const rel = resolved.startsWith(home + path.sep) ? resolved.slice(home.length + 1) : resolved;
  return rel.split(path.sep).some((seg) => seg.startsWith(".") && seg !== "." && seg !== "..");
}

/**
 * Firefox (especially the Ubuntu Snap, which cannot read hidden directories such as
 * ~/.local/share and has a private /tmp) must get a dedicated profile it can actually open.
 * If it cannot open -profile, Firefox falls back to the user's default profile.
 * Use a non-hidden dedicated directory under $HOME, never ~/.mozilla or snap .mozilla.
 */
export function snapSafeFirefoxProfileDir(profileDir: string, binPath: string, home = process.env.HOME ?? ""): string {
  void binPath;
  if (!home) return profileDir;
  const resolved = path.resolve(profileDir);
  const hidden = pathHasHiddenSegment(resolved, home);
  const posix_form = profileDir.replace(/\\/g, "/");
  const inTmp = resolved === "/tmp" || resolved.startsWith("/tmp/") || resolved.startsWith("/var/tmp/")
    || posix_form === "/tmp" || posix_form.startsWith("/tmp/") || posix_form.startsWith("/var/tmp/");
  if (!hidden && !inTmp) return resolved;
  // 0.4.2: a profile under /tmp (or /var/tmp) belongs to one companion or test run, so give each one its
  // own folder under $HOME. Before, every /tmp profile was mapped to the one shared firefox-profile, so
  // parallel runs fought over that profile and Firefox exited during startup or its BiDi connection closed.
  // Hidden profiles keep the shared folder, so an existing default Firefox profile is not moved.
  if (inTmp) {
    const profile_key = crypto.createHash("sha256").update(resolved).digest("hex").slice(0, 16);
    return path.join(home, "browser-companion-mcp", "firefox-profiles", profile_key);
  }
  return path.join(home, "browser-companion-mcp", "firefox-profile");
}


/**
 * Environment for the companion Firefox so that, even if -profile were ignored,
 * the default profile resolves inside our dedicated directory and never under
 * the user's ~/.mozilla/firefox (or the snap equivalent).
 */
export function firefoxIsolatedEnv(profileDir: string, base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const home = path.join(profileDir, "companion-home");
  fs.mkdirSync(path.join(home, ".mozilla"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(home, ".config"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(home, ".cache"), { recursive: true, mode: 0o700 });
  const env: NodeJS.ProcessEnv = { ...base };
  env.HOME = home;
  env.XDG_CONFIG_HOME = path.join(home, ".config");
  env.XDG_CACHE_HOME = path.join(home, ".cache");
  env.MOZ_NO_REMOTE = "1";
  delete env.SNAP_NAME;
  delete env.SNAP_INSTANCE_NAME;
  return env;
}

/** True when the dedicated Firefox profile shows Firefox actually opened it. */
export function firefoxProfileWasUsed(profileDir: string): boolean {
  return ["compatibility.ini", "prefs.js", ".parentlock", "parent.lock", "lock"].some((n) => {
    try { fs.lstatSync(path.join(profileDir, n)); return true; } catch { return false; }
  });
}

export type browser_launch_options = {
  headless?: boolean;
  browserBin?: string;
  browser_key?: BrowserKey;
  restoreSession?: boolean;
  useNewSlot?: boolean;
  browser_identity?: BrowserLaunchIdentity;
};

/** AG-INC-053: identify an explicitly requested browser before reusing or starting anything. */
function requested_browser_key(opts: browser_launch_options): BrowserKey | undefined {
  if (opts.browser_key) return opts.browser_key;
  if (opts.browserBin === undefined) return undefined;
  const requested = opts.browserBin;
  const parts = requested.toLowerCase().split(/[\\/]/);
  const base = parts[parts.length - 1];
  const is_safari = base === "safari" || base === "safari.exe" || parts.includes("safari.app");
  if (requested.trim() && !is_safari && !requested.includes("\0")) {
    const family = familyOfBinary(requested);
    if (family) return family;
    try {
      return browserKeyFromBinary(findBrowserBinary(requested).path);
    } catch {
      // Report unknown names and missing binaries with the supported choices below.
    }
  }
  throw new Error(
    "Unsupported browser " + JSON.stringify(requested.slice(0, 200)) + ". Supported browsers: " +
    BROWSER_KEYS.join(", ") + ". A path to an existing custom Chromium-family browser is also accepted.",
  );
}

export class BrowserManager {
  profileDir: string;
  readonly companionId: string;
  private handle?: BrowserHandle;
  /** AG-INC-037: ownership verification cached against the live ProtocolClient instance (cleared on disconnect). */
  private verified_connection?: { client: ProtocolClient; marker: InstanceMarker };
  private readonly platform: NodeJS.Platform;
  private readonly verify_listener_owner_fn: (port: number, launched_pid: number) => Promise<boolean>;
  private readonly is_alive_fn: (pid: number) => boolean;
  private readonly get_cmdline_fn: (pid: number) => string;
  private readonly get_start_time_async_fn: (pid: number) => Promise<string | null>;
  private readonly get_start_epoch_ms_fn: (pid: number) => number | null;
  private readonly holder_endpoint_present_fn: (socket_path: string | undefined) => Promise<boolean>;

  constructor(readonly config: CompanionConfig, deps: BrowserManagerDeps = {}) {
    normalizeLoopbackHost(process.env.BROWSER_COMPANION_HOST);
    let dir = assertDedicatedProfileDir(config.profileDir);
    if (config.browserBin && isFirefoxBinary(config.browserBin)) {
      dir = assertDedicatedProfileDir(snapSafeFirefoxProfileDir(dir, config.browserBin));
    }
    this.profileDir = dir;
    this.companionId = config.companionId ?? load_or_create_companion_id(path.resolve(config.profileDir));
    this.platform = deps.platform ?? process.platform;
    this.verify_listener_owner_fn = deps.verify_listener_owner ?? ((port, launched_pid) => verify_windows_listener_owner(port, launched_pid));
    this.is_alive_fn = deps.isAlive ?? pidAlive;
    this.get_cmdline_fn = deps.getCmdline ?? cmdlineOf;
    this.get_start_time_async_fn = deps.getStartTime
      ? (pid: number) => Promise.resolve(deps.getStartTime!(pid))
      : (pid: number) => get_process_start_time_async(pid, this.platform);
    this.get_start_epoch_ms_fn = deps.getStartEpochMs ?? ((pid: number) => get_process_start_epoch_ms(pid, this.platform));
    this.holder_endpoint_present_fn = deps.holder_endpoint_present ?? ((socket_path) => holder_endpoint_present(socket_path, { platform: this.platform }));
  }

  private markerPath(): string {
    return path.join(this.profileDir, MARKER_FILE);
  }

  readMarker(): InstanceMarker | undefined {
    try {
      const m = JSON.parse(fs.readFileSync(this.markerPath(), "utf8")) as InstanceMarker;
      return typeof m.pid === "number" && typeof m.port === "number" ? m : undefined;
    } catch {
      return undefined;
    }
  }

  private writeMarker(m: InstanceMarker): void {
    const tmp = `${this.markerPath()}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(m, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.markerPath());
  }

  /** Return and clear any starter empty about:blank targetIds recorded at fresh launch. */
  getStarterTargetIds(): string[] {
    return this.readMarker()?.starterTargetIds ?? [];
  }

  clearStarterTargetIds(idsToRemove: string[]): void {
    const m = this.readMarker();
    if (!m || !m.starterTargetIds?.length) return;
    const rem = new Set(idsToRemove);
    m.starterTargetIds = m.starterTargetIds.filter((id) => !rem.has(id));
    try { this.writeMarker(m); } catch {}
  }

  /**
   * Verify that the CDP endpoint on `port` belongs to OUR dedicated profile, never a user's personal
   * browser that happens to expose debugging. Uses the marker written at launch, confirmed via the
   * process command line where the OS exposes it.
   */
  private async verifyMarkerOwnershipAsync(m: InstanceMarker, opts: { strict?: boolean } = {}): Promise<boolean> {
    if (!same_profile_path(m.profileDir, this.profileDir)) return false;
    // AG-PRB-008 / AG-INC-019: missing or mismatched companionId means NOT MINE.
    if (!m.companionId || m.companionId !== this.companionId) return false;
    const alive = this.is_alive_fn(m.pid);
    if (!alive && !groupAlive(m.pid)) return false;
    if (m.processStartTime && alive) {
      const st = await check_process_start_time_async(m.pid, m.processStartTime, {
        get_start_time: this.get_start_time_async_fn,
        platform: this.platform,
      });
      if (st === "mismatch") return false;
      if (st === "unreadable" && opts.strict !== false) return false;
    }
    return true;
  }

  /** AG-PRB-008 + AG-INC-024: verify ownership of a detached CDP or BiDi holder and its browser. */
  private async verifyPipeHolderOwnershipAsync(m: InstanceMarker, opts: { strict?: boolean } = {}): Promise<boolean> {
    if (!(await this.verifyMarkerOwnershipAsync(m, opts))) return false;
    if (!m.holderPid || !m.socketPath || !m.tokenPath) return false;
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    const browser_key = browserKeyFromBinary(m.browserBin) ?? (protocol === "bidi" ? "firefox" : "custom");
    if (!is_holder_process_alive(m.holderPid, m.holderStartTime, this.companionId, browser_key)) return false;
    // AG-CR-185: Windows named pipes are not reliably reported by fs.existsSync; probe the pipe instead.
    if (!(await this.holder_endpoint_present_fn(m.socketPath)) || !fs.existsSync(m.tokenPath)) return false;
    const cmd = this.get_cmdline_fn(m.pid);
    if (cmd) {
      if (protocol === "bidi") {
        if (!cmdline_mentions_profile(cmd, this.profileDir)) return false;
      } else if (!cmdline_mentions_profile(cmd, this.profileDir, "--user-data-dir=")) {
        return false;
      }
    }
    return true;
  }

  /**
   * AG-INC-034: strictly verify whether a 0.4.x legacy companion browser (a marker with NO companionId)
   * is still holding this profile. Requires ALL THREE to hold:
   * 1. Process is alive.
   * 2. Live cmdline contains the exact profile argument.
   * 3. Process OS start time is consistent with marker.startedAt within LEGACY_START_TIME_TOLERANCE_MS.
   * If anything cannot be read or is unclear, returns null (fail closed; never attach).
   */
  inspectLegacyBrowser(profileDirOverride?: string): LegacyBrowserInfo | null {
    const dir = path.resolve(profileDirOverride ?? this.slot_base_dir ?? this.profileDir);
    let m: InstanceMarker;
    try {
      m = JSON.parse(fs.readFileSync(path.join(dir, MARKER_FILE), "utf8")) as InstanceMarker;
    } catch {
      return null;
    }
    if (!m || typeof m.pid !== "number" || m.pid <= 0) return null;
    // Only 0.4.x records (which have NO companionId) qualify as legacy.
    if (m.companionId) return null;
    if (!m.profileDir || !same_profile_path(m.profileDir, dir)) return null;
    if (typeof m.startedAt !== "string") return null;
    const recorded_ms = Date.parse(m.startedAt);
    if (!Number.isFinite(recorded_ms)) return null;
    // 1. Process alive
    if (!this.is_alive_fn(m.pid)) return null;
    // 2. Exact profile argument in live cmdline
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    const cmd = this.get_cmdline_fn(m.pid);
    if (!cmdlineHasExactProfileArg(cmd, dir, protocol, this.platform)) return null;
    // 3. Process start time consistent with startedAt within tolerance
    const start_epoch_ms = this.get_start_epoch_ms_fn(m.pid);
    if (start_epoch_ms === null) return null;
    if (Math.abs(start_epoch_ms - recorded_ms) > LEGACY_START_TIME_TOLERANCE_MS) return null;
    return {
      pid: m.pid,
      port: m.port,
      profileDir: dir,
      browserBin: m.browserBin,
      protocol,
      startedAt: m.startedAt,
      message: formatLegacyBrowserMessage({ pid: m.pid, profileDir: dir }),
    };
  }

  /**
   * AG-INC-034: one-off verified legacy stop (`stop_browser({ legacy: true })`).
   * Re-verifies all three conditions immediately before signalling. Never attaches to the browser.
   */
  async stopLegacyBrowser(opts: { force?: boolean } = {}): Promise<{ stopped: boolean; legacy: true; pid?: number; method?: string; message: string }> {
    const legacy = this.inspectLegacyBrowser();
    if (!legacy) {
      return {
        stopped: false,
        legacy: true,
        message: "No verified 0.4.x legacy browser is running on this profile (refusing to stop unverified processes).",
      };
    }
    // Re-verify right before signalling
    const rechecked = this.inspectLegacyBrowser(legacy.profileDir);
    if (!rechecked || rechecked.pid !== legacy.pid) {
      return {
        stopped: false,
        legacy: true,
        message: "Legacy browser verification changed before signalling; refusing to stop.",
      };
    }
    const sig: NodeJS.Signals = opts.force ? "SIGKILL" : "SIGTERM";
    await this.signal_browser_pid(legacy.pid, sig);
    let exited = await this.waitGroupExit(legacy.pid, opts.force ? 2000 : 4000);
    if (!exited && !opts.force) {
      // Re-verify before escalating to SIGKILL
      const still_verified = this.inspectLegacyBrowser(legacy.profileDir);
      if (still_verified && still_verified.pid === legacy.pid) {
        await this.signal_browser_pid(legacy.pid, "SIGKILL");
        exited = await this.waitGroupExit(legacy.pid, 2000);
      }
    }
    if (exited) {
      try { fs.rmSync(path.join(legacy.profileDir, MARKER_FILE), { force: true }); } catch { /* ignore */ }
      release_profile_slot_claim(legacy.profileDir);
      return {
        stopped: true,
        legacy: true,
        pid: legacy.pid,
        method: opts.force ? "sigkill" : "sigterm",
        message: `Stopped verified 0.4.x legacy browser (PID ${legacy.pid}) on ${legacy.profileDir}.`,
      };
    }
    return {
      stopped: false,
      legacy: true,
      pid: legacy.pid,
      message: `Verified 0.4.x legacy browser (PID ${legacy.pid}) did not exit.`,
    };
  }

  private async verifyCompanion(port: number): Promise<InstanceMarker | undefined> {
    const m = this.readMarker();
    if (!m || !(await this.verifyMarkerOwnershipAsync(m))) return undefined;
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    if (m.transport === "pipe" || (m.holderPid && m.socketPath && m.tokenPath)) {
      if (await this.verifyPipeHolderOwnershipAsync(m)) {
        return { ...m, protocol, transport: protocol === "bidi" ? "websocket" : "pipe" };
      }
      return undefined;
    }
    if (m.port !== port || port <= 0) return undefined;
    const cmd = this.get_cmdline_fn(m.pid);
    if (protocol === "bidi") {
      if (cmd && !cmdline_mentions_profile(cmd, this.profileDir)) return undefined;
      if (!(await probeBidi(port))) return undefined;
      return { ...m, protocol: "bidi", transport: "websocket" };
    }
    if (cmd && !cmdline_mentions_profile(cmd, this.profileDir, "--user-data-dir=")) return undefined;
    if (!(await probeCdp(port))) return undefined;
    return { ...m, protocol: "cdp", transport: "websocket" };
  }

  /** Find a running companion instance (verified holder, marker port, then configured port). */
  async findRunning(): Promise<InstanceMarker | undefined> {
    const m = this.readMarker();
    if (m) {
      const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
      if (m.transport === "pipe" || (m.holderPid && m.socketPath && m.tokenPath)) {
        if (await this.verifyPipeHolderOwnershipAsync(m)) {
          return { ...m, protocol, transport: protocol === "bidi" ? "websocket" : "pipe" };
        }
        return undefined;
      }
      const ok = await this.verifyCompanion(m.port);
      if (ok) return ok;
    }
    const configuredPort = this.config.cdpPort ?? this.config.port;
    if (configuredPort !== 0 && (!m || m.port !== configuredPort)) {
      return this.verifyCompanion(configuredPort);
    }
    return undefined;
  }

  /**
   * Connect to the running companion, if any.
   * AG-INC-037: once a live ProtocolClient is attached and verified, reuse the connection-scoped
   * verification cache without re-running OS start-time checks on every tool call.
   */
  async connect(): Promise<BrowserHandle> {
    if (
      this.handle &&
      !this.handle.client.isClosed &&
      this.verified_connection &&
      this.verified_connection.client === this.handle.client
    ) {
      return this.handle;
    }
    if (this.handle?.client.isClosed) {
      this.handle = undefined;
      this.verified_connection = undefined;
    }
    const running = await this.findRunning();
    if (!running) {
      const legacy = this.inspectLegacyBrowser();
      if (legacy) throw new LegacyBrowserHoldingProfileError(legacy);
      throw new Error("Companion browser is not running. Call launch_browser first (or start it with browser-companion-launch).");
    }
    return this.attach(running);
  }

  /**
   * AG-INC-024 (Option B): when reconnecting to a long-lived pipe holder, targets attached by
   * the previous companion stay attached on the browser pipe. Detach any stale sessionIds reported
   * by the holder and sweep Target.getTargets() for any remaining attached targets so tab actions
   * succeed cleanly on the first try.
   */
  private async cleanup_reconnected_pipe_sessions(client: PipeCdpClient): Promise<void> {
    for (const sid of client.stale_session_ids) {
      await client.send("Target.detachFromTarget", { sessionId: sid }, undefined, 2000).catch(() => undefined);
    }
    try {
      const { targetInfos } = await client.send<{ targetInfos: Array<{ targetId: string; attached?: boolean }> }>(
        "Target.getTargets",
        {},
        undefined,
        3000,
      );
      for (const info of targetInfos ?? []) {
        if (info.attached) {
          await client.send("Target.detachFromTarget", { targetId: info.targetId }, undefined, 2000).catch(() => undefined);
        }
      }
    } catch { /* ignore */ }
  }

  private async attach(m: InstanceMarker, launchedNow = false): Promise<BrowserHandle> {
    const protocol: BrowserProtocol = m.protocol ?? (isFirefoxBinary(m.browserBin) ? "bidi" : "cdp");
    const browserKey = browserKeyFromBinary(m.browserBin) ?? (protocol === "bidi" ? "firefox" : "custom");
    if (m.transport === "pipe") {
      if (!(await this.verifyPipeHolderOwnershipAsync(m))) {
        throw new BrowserConnectionError({
          code: "CDP_UNREACHABLE",
          message: `Pipe holder ownership check failed for ${browserKey} (PID ${m.pid})`,
          browser: browserKey,
          port: 0,
        });
      }
      let client: PipeCdpClient;
      try {
        const token = read_holder_token(m.tokenPath!);
        client = await CdpClient.connectPipeSocket(m.socketPath!, token, 5000);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throw new BrowserConnectionError({
          code: "CDP_UNREACHABLE",
          message: `Failed to connect to CDP pipe holder for ${browserKey}: ${msg}`,
          browser: browserKey,
          port: 0,
        });
      }
      if (!launchedNow) {
        await this.cleanup_reconnected_pipe_sessions(client);
      }
      const ver = await client.send<{ product?: string }>("Browser.getVersion", {}, undefined, 3000);
      await client.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
      this.handle = {
        client,
        protocol: "cdp",
        transport: "pipe",
        port: 0,
        pid: m.pid,
        attached: !launchedNow,
        browser: ver?.product || "Chromium",
        headless: Boolean(m.headless),
      };
      this.verified_connection = { client, marker: m };
      return this.handle;
    }
    if (protocol === "bidi") {
      let adapter: BidiProtocolAdapter | undefined;
      if (m.holderPid && m.socketPath && m.tokenPath) {
        if (!(await this.verifyPipeHolderOwnershipAsync(m))) {
          throw new BrowserConnectionError({
            code: "STALE_BIDI_SESSION",
            message: `BiDi holder ownership check failed for ${browserKey} (PID ${m.pid})`,
            browser: browserKey,
            port: m.port,
          });
        }
        try {
          const token = read_holder_token(m.tokenPath);
          adapter = await BidiProtocolAdapter.connectHolder(m.socketPath, token, { timeoutMs: 5000 });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          throw new BrowserConnectionError({
            code: "STALE_BIDI_SESSION",
            message: `Failed to connect to WebDriver BiDi holder for ${browserKey}: ${msg}`,
            browser: browserKey,
            port: m.port,
          });
        }
      } else {
        if (this.platform === "win32") {
          // AG-CR-109: same listener-owner check as Windows CDP attach. A loopback BiDi port can be
          // answered by another local user's process, so refuse unless the listener belongs to the launched browser.
          if (!(await this.verify_listener_owner_fn(m.port, m.pid))) {
            throw new BrowserConnectionError({
              code: "STALE_BIDI_SESSION",
              message: `Refusing Windows BiDi endpoint on port ${m.port}: listener is not owned by the launched browser (PID ${m.pid})`,
              browser: browserKey,
              port: m.port,
            });
          }
        }
        // Reattach to an owned Firefox can race a previous BiDi client that has just disconnected.
        // Probe readiness, then retry the WebSocket connect with bounded backoff. Fresh launches keep one attempt.
        const reattach = !launchedNow;
        const deadline = Date.now() + (reattach ? 10_000 : 0);
        let attempts = 0;
        let probe_result = "not-run";
        let last_msg = "";
        let connected = false;
        while (!connected) {
          attempts += 1;
          if (this.platform === "win32" && !(await this.verify_listener_owner_fn(m.port, m.pid))) {
            throw new BrowserConnectionError({
              code: "STALE_BIDI_SESSION",
              message: `Refusing Windows BiDi endpoint on port ${m.port}: listener is not owned by the launched browser (PID ${m.pid}); attempts=${attempts} probe=${probe_result}`,
              browser: browserKey,
              port: m.port,
            });
          }
          if (reattach) {
            const probe = await probeBidi(m.port, 1500);
            probe_result = !probe ? "unreachable" : probe.ready ? "ready" : "not-ready";
          }
          try {
            adapter = await BidiProtocolAdapter.connect(m.port, {
              sessionId: m.bidiSessionId,
              timeoutMs: launchedNow ? 30_000 : 4_000,
            });
            connected = true;
          } catch (err) {
            last_msg = err instanceof Error ? err.message : String(err);
            if (!reattach || Date.now() >= deadline) {
              throw new BrowserConnectionError({
                code: "STALE_BIDI_SESSION",
                message: `Failed to connect to WebDriver BiDi WebSocket on port ${m.port}: ${last_msg}; attempts=${attempts} probe=${probe_result}`,
                browser: browserKey,
                port: m.port,
              });
            }
            const backoff = Math.min(1000, 200 * attempts);
            await sleep(backoff);
          }
        }
      }
      if (!adapter) {
        throw new BrowserConnectionError({
          code: "STALE_BIDI_SESSION",
          message: "Failed to connect to WebDriver BiDi WebSocket: no connection",
          browser: browserKey,
          port: m.port,
        });
      }
      await adapter.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
      if (adapter.sessionId && adapter.sessionId !== m.bidiSessionId) {
        try { this.writeMarker({ ...m, protocol: "bidi", bidiSessionId: adapter.sessionId }); } catch {}
      }
      this.handle = {
        client: adapter,
        protocol: "bidi",
        transport: "websocket",
        port: m.port,
        pid: m.pid,
        attached: !launchedNow,
        browser: adapter.browser,
        headless: Boolean(m.headless),
      };
      this.verified_connection = { client: adapter, marker: m };
      return this.handle;
    }
    const v = await probeCdp(m.port, 3000);
    if (!v) {
      throw new BrowserConnectionError({
        code: "CDP_UNREACHABLE",
        message: `Companion browser (${browserKey}) on port ${m.port} is not responding`,
        browser: browserKey,
        port: m.port,
      });
    }
    let ws_url = v.webSocketDebuggerUrl;
    if (this.platform === "win32") {
      // AG-CR-109: a loopback port can be answered by any local process. Bind the endpoint to the
      // browser recorded in this profile's DevToolsActivePort and to the launched process tree.
      const refuse = (message: string): never => {
        throw new BrowserConnectionError({ code: "CDP_UNREACHABLE", message, browser: browserKey, port: m.port });
      };
      let discovered: ReturnType<typeof read_devtools_active_port>;
      try {
        discovered = read_devtools_active_port(m.profileDir);
      } catch (err) {
        refuse(`Refusing Windows CDP endpoint on port ${m.port}: ${(err as Error).message}`);
      }
      if (!discovered) refuse(`Refusing Windows CDP endpoint on port ${m.port}: DevToolsActivePort is missing`);
      const verified_devtools = discovered!;
      if (verified_devtools.port !== m.port) {
        refuse(`Refusing Windows CDP endpoint on port ${m.port}: DevToolsActivePort names port ${verified_devtools.port}`);
      }
      if (!(await this.verify_listener_owner_fn(verified_devtools.port, m.pid))) {
        refuse(`Refusing Windows CDP endpoint on port ${m.port}: listener is not owned by the launched browser (PID ${m.pid})`);
      }
      if (!version_matches_browser_path(v.webSocketDebuggerUrl, verified_devtools)) {
        refuse(`Refusing Windows CDP endpoint on port ${m.port}: /json/version browser id does not match DevToolsActivePort`);
      }
      ws_url = devtools_ws_url(verified_devtools);
    }
    let client: CdpClient;
    try {
      client = await CdpClient.connect(ws_url);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new BrowserConnectionError({
        code: "CDP_UNREACHABLE",
        message: `Failed to connect to CDP WebSocket for ${browserKey} on port ${m.port}: ${msg}`,
        browser: browserKey,
        port: m.port,
      });
    }
    await client.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
    this.handle = { client, protocol: "cdp", transport: "websocket", port: m.port, pid: m.pid, attached: !launchedNow, browser: v.Browser, headless: Boolean(m.headless) };
    this.verified_connection = { client, marker: m };
    return this.handle;
  }

  private launchChain: Promise<unknown> = Promise.resolve();

  /** Launch the dedicated browser, or reuse an already-running companion instance. Concurrent calls are serialized. */
  launch(opts: browser_launch_options = {}): Promise<BrowserHandle & { reused: boolean }> {
    const run = this.launchChain.then(() => this.launchExclusive(opts), () => this.launchExclusive(opts));
    this.launchChain = run.then(() => undefined, () => undefined);
    return run;
  }

  /** BCM-CR-013: slot-0 profile that numbered fallback slots (<base>-001 ...) are derived from. */
  private slot_base_dir?: string;
  /** Slot chosen by the last fallback selection (reported in status). */
  profile_slot?: number;

  /** Did this companion itself launch the companion browser recorded in this slot's marker? */
  private async slot_has_own_browser(dir: string): Promise<boolean> {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, MARKER_FILE), "utf8")) as InstanceMarker;
      if (typeof m.pid !== "number" || !same_profile_path(m.profileDir, dir)) return false;
      // AG-PRB-008 / AG-INC-019: require exact companionId match.
      if (!m.companionId || m.companionId !== this.companionId) return false;
      if (!pidAlive(m.pid) && !groupAlive(m.pid)) return false;
      if (m.processStartTime && pidAlive(m.pid) && !verify_process_start_time(m.pid, m.processStartTime)) return false;
      if (m.transport === "pipe" || (m.holderPid && m.socketPath && m.tokenPath)) {
        if (this.handle && !this.handle.client.isClosed && this.handle.pid === m.pid) {
          return true;
        }
        if (slot_claimed_by_other_companion(dir, this.companionId) !== undefined) return false;
        const bkey = browserKeyFromBinary(m.browserBin) ?? (m.protocol === "bidi" ? "firefox" : "custom");
        return Boolean(
          m.holderPid &&
          m.socketPath &&
          m.tokenPath &&
          is_holder_process_alive(m.holderPid, m.holderStartTime, this.companionId, bkey) &&
          (await this.holder_endpoint_present_fn(m.socketPath)) &&
          fs.existsSync(m.tokenPath),
        );
      }
      if (slot_claimed_by_other_companion(dir, this.companionId) !== undefined) return false;
      const cmd = cmdlineOf(m.pid);
      return !cmd || cmdline_uses_profile(cmd, dir);
    } catch {
      return false;
    }
  }

  /**
   * BCM-CR-013: pick the profile slot for a new launch. Slot 0 is the base profile. A slot held by a live
   * browser or another companion is skipped for the next numbered slot, up to --max-profile-slots. A slot that
   * still holds a live browser this companion launched earlier (left open) is reused.
   */
  private async select_profile_slot(skip_dirs: string[]): Promise<void> {
    const base = this.slot_base_dir ?? path.resolve(this.profileDir);
    this.slot_base_dir = base;
    const max_slots = this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS;
    const choice = await choose_profile_slot(base, max_slots, {
      skip_dirs,
      companion_id: this.companionId,
      reusable: (dir) => this.slot_has_own_browser(dir),
    });
    if (path.resolve(choice.dir) !== path.resolve(this.profileDir)) {
      this.profileDir = assertDedicatedProfileDir(choice.dir);
    }
    this.profile_slot = choice.slot;
  }

  private check_reusable_browser(running: InstanceMarker, opts: browser_launch_options): void {
    const requested = requested_browser_key(opts);
    if (!requested) return;
    const current = running.browserBin
      ? browserKeyFromBinary(running.browserBin)
      : running.protocol === "bidi" ? "firefox" : undefined;
    let matches = current === requested;
    if (matches && !opts.browser_key && requested === "custom" && opts.browserBin !== undefined) {
      const canonical = (p: string): string => {
        try { return fs.realpathSync(p); } catch { return path.resolve(p); }
      };
      matches = canonical(findBrowserBinary(opts.browserBin).path) === canonical(running.browserBin);
    }
    if (!matches) {
      throw new Error(
        'Cannot reuse the running browser "' + (current ?? "unknown") + '" because "' + requested +
        '" was requested. Stop the running browser with stop_browser first, or request a supported browser by name: ' +
        BROWSER_KEYS.join(", ") + ".",
      );
    }
  }

  private async launchExclusive(opts: browser_launch_options = {}): Promise<BrowserHandle & { reused: boolean }> {
    requested_browser_key(opts);
    const running = await this.findRunning();
    if (running) {
      this.check_reusable_browser(running, opts);
      const h = this.handle && !this.handle.client.isClosed && this.handle.port === running.port ? this.handle : await this.attach(running);
      return { ...h, reused: true };
    }
    const bin_for_slot = findBrowserBinary(opts.browserBin ?? this.config.browserBin);
    if (isFirefoxBinary(bin_for_slot.path)) {
      const safe = assertDedicatedProfileDir(snapSafeFirefoxProfileDir(this.profileDir, bin_for_slot.path));
      if (safe !== this.profileDir) {
        this.profileDir = safe;
        this.slot_base_dir = undefined;
      }
    }
    // AG-INC-034: when a verified 0.4.x legacy browser holds slot 0, stop with a clear message
    // instead of silently opening a second window, unless the caller explicitly passed useNewSlot: true.
    const legacy = this.inspectLegacyBrowser(this.slot_base_dir ?? this.profileDir);
    if (legacy && !opts.useNewSlot) {
      throw new LegacyBrowserHoldingProfileError(legacy);
    }
    const skip_dirs: string[] = legacy && opts.useNewSlot ? [path.resolve(legacy.profileDir)] : [];
    for (;;) {
      await this.select_profile_slot(skip_dirs);
      try {
        const result = await this.launchOnSelectedProfile(opts);
        if (result === "retry-next-slot") {
          skip_dirs.push(path.resolve(this.profileDir));
          release_profile_slot_claim(this.profileDir);
          continue;
        }
        return result;
      } catch (err) {
        if (is_browser_identity_error(err)) throw err;
        // A profile lock error from the browser itself: try the next slot when fallback is allowed.
        const msg = err instanceof Error ? err.message : String(err);
        const max_slots = this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS;
        if (max_slots > 0 && skip_dirs.length < max_slots && is_profile_in_use_error(msg)) {
          skip_dirs.push(path.resolve(this.profileDir));
          release_profile_slot_claim(this.profileDir);
          continue;
        }
        throw err;
      }
    }
  }

  private async launchOnSelectedProfile(opts: browser_launch_options = {}): Promise<(BrowserHandle & { reused: boolean }) | "retry-next-slot"> {
    const running = await this.findRunning();
    if (running) {
      this.check_reusable_browser(running, opts);
      const h = this.handle && !this.handle.client.isClosed && this.handle.port === running.port ? this.handle : await this.attach(running);
      return { ...h, reused: true };
    }
    const bin = findBrowserBinary(opts.browserBin ?? this.config.browserBin);
    // Every launch path (explicit path, browser key, default and secondary) verifies the executable identity.
    // Launches without an identity from authorize_browser_path record the resolved binary's canonical realpath here.
    let browser_identity = opts.browser_identity;
    if (!browser_identity) {
      try {
        browser_identity = capture_browser_launch_identity(fs.realpathSync.native(bin.path), [bin.path]);
      } catch (err) {
        const automatic = !(opts.browserBin ?? this.config.browserBin);
        if (is_browser_identity_error(err)) {
          if (automatic && err instanceof Error) {
            err.message += " The default browser file " + bin.path + " was refused. Move it later on PATH or remove it from PATH to use another installed browser.";
          }
          throw err;
        }
        const reason = err instanceof Error ? err.message : String(err);
        throw new Error(
          BROWSER_IDENTITY_ERROR + " (" + bin.path + "): refused " + bin.path + " because it could not be read: " + reason + "." +
          (automatic ? " This browser was selected automatically. Move it later on PATH or remove it from PATH to use another installed browser, or choose a system-owned browser with --browser <path> or BROWSER_COMPANION_BIN." : ""),
          { cause: err },
        );
      }
    }
    const spawn_path = browser_spawn_path(browser_identity);
    const headless = opts.headless ?? this.config.headless;
    const restoreSession = opts.restoreSession ?? this.config.restoreSession;

    if (isFirefoxBinary(bin.path)) {
      const safe = assertDedicatedProfileDir(snapSafeFirefoxProfileDir(this.profileDir, bin.path));
      if (safe !== this.profileDir) this.profileDir = safe;
    }
    check_profile_not_tainted(this.profileDir);
    fs.mkdirSync(this.profileDir, { recursive: true, mode: 0o700 });

    if (isFirefoxBinary(bin.path)) {
      try {
        await this.guardFirefoxProfileBeforeSpawn();
      } catch (err) {
        if (err instanceof ReuseRunningFirefox) {
          const again = await this.findRunning();
          if (again) {
            this.check_reusable_browser(again, opts);
            const h = await this.attach(again);
            return { ...h, reused: true };
          }
          throw err;
        }
        if (err instanceof FirefoxProfileHeld) {
          // 0.4.3 (BCM-CR-013): held by a Firefox this companion cannot control or attach to.
          // Move to the next numbered profile slot (<profile>-001, ...). The holder is left untouched.
          if ((this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS) > 0) return "retry-next-slot";
          throw err;
        } else {
          throw err;
        }
      }
    }

    if (!restoreSession) {
      clearStaleSessionState(this.profileDir);
    }

    const isFirefox = isFirefoxBinary(bin.path);
    const protocol: BrowserProtocol = isFirefox ? "bidi" : "cdp";
    // AG-INC-024 + AG-INC-035: Chromium-family uses --remote-debugging-pipe by default on Linux/macOS
    // (no TCP port opened). On Windows, Chromium falls back to loopback port mode (config.port).
    const { use_pipe, transport } = resolve_browser_transport({
      is_firefox: isFirefox,
      cdp_port: this.config.cdpPort,
      platform: this.platform,
      windows_pipe_holder: this.config.windows_pipe_holder,
    });

    let port = 0;
    // AG-CR-109: on Windows, Chromium picks its own free loopback port (--remote-debugging-port=0) and
    // publishes it in <user-data-dir>/DevToolsActivePort, which removes the check-then-bind race.
    let windows_ephemeral = false;
    let devtools_port_error: string | undefined;
    if (!use_pipe) {
      const requested_port = isFirefox ? this.config.port : (this.config.cdpPort ?? this.config.port);
      port = requested_port;
      windows_ephemeral = use_windows_ephemeral_port({
        platform: this.platform,
        is_firefox: isFirefox,
        use_pipe,
        cdp_port: this.config.cdpPort,
        requested_port,
        default_port: DEFAULT_PORT,
      });
      if (windows_ephemeral) {
        port = 0;
        remove_stale_devtools_active_port(this.profileDir);
      } else {
        if (isFirefox && port === DEFAULT_PORT) port = 0;
        if (port === 0) port = await freeLoopbackPort();
        else if (!(await portFree(port))) {
          if (requested_port === 9222) port = await freeLoopbackPort();
          else throw new Error(`Port ${port} on 127.0.0.1 is already in use by another process`);
        }
      }
    }

    let args: string[];
    if (isFirefox) {
      writeFirefoxUserPrefs(this.profileDir, restoreSession);
      args = buildFirefoxLaunchArgs({
        profileDir: this.profileDir,
        port,
        headless,
        restoreSession,
        extraArgs: this.config.extraArgs,
      });
    } else {
      args = [
        `--user-data-dir=${this.profileDir}`,
        ...(use_pipe
          ? ["--remote-debugging-pipe"]
          : [`--remote-debugging-address=${LOOPBACK}`, `--remote-debugging-port=${port}`]),
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--hide-crash-restore-bubble",
        "--disable-session-crashed-bubble",
        ...this.config.extraArgs,
      ];
      if (restoreSession) {
        args.push("--restore-last-session");
      }
      if (this.config.tabGroups) {
        const extDir = bundledExtensionDir();
        if (extDir) {
          args.push("--load-extension=" + extDir);
        }
      }
      if (headless) args.push("--headless=new");
      // AG-INC-043: hosted CI runners (Linux containers, Windows) cannot use the Chromium/Edge sandbox.
      // Only relax it in CI, and only when the caller did not already pass the flag.
      const in_ci = process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true";
      if (in_ci && !args.includes("--no-sandbox") && !this.config.extraArgs.includes("--no-sandbox")) {
        args.push("--no-sandbox");
      }
      // AG-INC-043: hosted runners also fail on the setuid helper and on a small /dev/shm, and Linux
      // runners have no usable GPU. Same CI-only scope as --no-sandbox; never duplicated.
      if (in_ci) {
        const ci_flags = ["--disable-setuid-sandbox", "--disable-dev-shm-usage"];
        if (this.platform === "linux") ci_flags.push("--disable-gpu");
        for (const flag of ci_flags) {
          if (!args.includes(flag) && !this.config.extraArgs.includes(flag)) args.push(flag);
        }
      }
      if (!restoreSession) args.push("about:blank");
    }

    const logPath = path.join(this.profileDir, "browser-companion-browser.log");
    const browser_key = browserKeyFromBinary(bin.path) ?? (isFirefox ? "firefox" : "custom");
    const use_bidi_holder = isFirefox && this.platform !== "win32";
    const use_holder = use_pipe || use_bidi_holder;
    let launchedPid: number;
    let marker: InstanceMarker;
    let pipe_client: PipeCdpClient | undefined;
    let holder_pid: number | undefined;
    let holder_start_time: string | undefined;
    let holder_socket_path: string | undefined;
    let holder_token_path: string | undefined;
    let direct_log_offset = 0;

    if (use_holder) {
      let verified_win_helper_path: string | undefined;
      if (this.platform === "win32" && use_pipe) {
        // AG-CR-185: verify helper SHA-256 before spawning; fail closed with zero TCP fallback.
        const check = verify_windows_pipe_helper({ platform: "win32" });
        if (!check.ok || !check.helper_path) {
          throw new PipeHolderStartupError(
            check.reason ?? "Windows pipe helper is missing or failed SHA-256 verification.",
          );
        }
        verified_win_helper_path = check.helper_path;
      }
      const holder_paths = pipe_holder_paths(this.companionId, browser_key, protocol, process.env, this.platform);
      // Clean up stale socket/token ONLY after proving any previously recorded holder is gone.
      const prev = this.readMarker();
      if (prev?.socketPath || prev?.holderPid) {
        const prev_key = browserKeyFromBinary(prev.browserBin) ?? (prev.protocol === "bidi" ? "firefox" : "custom");
        const cleaned = cleanup_stale_holder_files({
          socket_path: prev.socketPath,
          token_path: prev.tokenPath,
          holder_pid: prev.holderPid,
          holder_start_time: prev.holderStartTime,
          companion_id: prev.companionId,
          browser_key: prev_key,
        });
        if (!cleaned) {
          throw new Error(`Existing browser holder (PID ${prev.holderPid}) is still alive for ${this.profileDir}.`);
        }
      }
      if (this.platform !== "win32" && fs.existsSync(holder_paths.socket_path)) {
        const active = await new Promise<boolean>((resolve) => {
          const probe = net.createConnection(holder_paths.socket_path);
          probe.once("connect", () => { probe.destroy(); resolve(true); });
          probe.once("error", () => { probe.destroy(); resolve(false); });
        });
        if (active) {
          throw new Error(`Socket ${holder_paths.socket_path} is held by an active process; refusing to remove.`);
        }
        cleanup_stale_holder_files({ socket_path: holder_paths.socket_path, token_path: holder_paths.token_path });
      }
      if (this.platform !== "win32") {
        ensure_and_verify_holder_dir(holder_paths.dir);
      }
      const log_offset_before = this.getFileSize(logPath);
      let ready: Awaited<ReturnType<typeof spawn_pipe_holder>>;
      try {
        check_browser_before_spawn(browser_identity, spawn_path);
        ready = await spawn_pipe_holder({
          protocol,
          browser_key,
          browser_bin: spawn_path,
          browser_identity,
          args,
          log_path: logPath,
          socket_dir: holder_paths.dir,
          companion_id: this.companionId,
          bidi_port: use_bidi_holder ? port : undefined,
          env: browser_launch_env(browser_identity, isFirefox ? firefoxIsolatedEnv(this.profileDir) : process.env) as Record<string, string>,
          ...(this.platform === "win32" && use_pipe ? { pipe_name: holder_paths.socket_path, helper_path: verified_win_helper_path } : {}),
        });
      } catch (err) {
        if (is_post_spawn_identity_error(err)) taint_profile_after_mismatch(this.profileDir, err);
        if (is_browser_identity_error(err)) throw err;
        // AG-INC-030: inspect ONLY bytes appended by THIS launch (plus holder's reason & slot lock check).
        const new_log = this.readBrowserLogSince(logPath, log_offset_before);
        const holder_reason = err instanceof PipeHolderStartupError ? err.reason : undefined;
        const holder_log = err instanceof PipeHolderStartupError ? (err.log_tail ?? "") : "";
        const combined_new_log = new_log || holder_log;
        if (
          (this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS) > 0 &&
          (
            holder_reason === "profile_in_use" ||
            is_profile_in_use_error(combined_new_log) ||
            inspect_profile_slot(this.profileDir, { companion_id: this.companionId }).held
          )
        ) {
          return "retry-next-slot";
        }
        const base_msg = err instanceof Error ? err.message : String(err);
        if (combined_new_log && !base_msg.includes(combined_new_log.slice(0, 40))) {
          throw new Error(`${base_msg} | browser log: ${combined_new_log}`);
        }
        throw err;
      }
      launchedPid = ready.browser_pid;
      holder_pid = ready.holder_pid;
      holder_start_time = ready.holder_start_time;
      holder_socket_path = ready.socket_path;
      holder_token_path = ready.token_path;
      if (!headless) await keepNewWindowsBehindOs(launchedPid, 20_000);
      marker = {
        pid: launchedPid,
        port: use_bidi_holder ? port : 0,
        profileDir: this.profileDir,
        browserBin: bin.path,
        protocol,
        transport,
        ...(ready.bidi_session_id ? { bidiSessionId: ready.bidi_session_id } : {}),
        companionId: this.companionId,
        ...(ready.browser_start_time ? { processStartTime: ready.browser_start_time } : {}),
        holderPid: ready.holder_pid,
        ...(ready.holder_start_time ? { holderStartTime: ready.holder_start_time } : {}),
        socketPath: ready.socket_path,
        tokenPath: ready.token_path,
        headless,
        startedAt: new Date().toISOString(),
      };
      this.writeMarker(marker);
    } else {
      direct_log_offset = this.getFileSize(logPath);
      const logFd = fs.openSync(logPath, "a", 0o600);
      let start: CheckedBrowserStart = { command: spawn_path };
      try {
        start = open_checked_browser(browser_identity, spawn_path, 3);
      } catch (err) {
        fs.closeSync(logFd);
        throw err;
      }
      let child: ChildProcess;
      try {
        child = spawn(start.command, args, {
          detached: true,
          argv0: spawn_path,
          stdio: start.fd === undefined ? ["ignore", logFd, logFd] : ["ignore", logFd, logFd, start.fd],
          env: browser_launch_env(browser_identity, isFirefox ? firefoxIsolatedEnv(this.profileDir) : process.env),
        });
      } finally {
        if (start.fd !== undefined) fs.closeSync(start.fd);
      }
      fs.closeSync(logFd);
      child.unref();
      if (!child.pid) throw new Error("Failed to spawn browser");
      launchedPid = child.pid;
      try {
        verify_spawned_browser(launchedPid, browser_identity);
      } catch (err) {
        if (is_post_spawn_identity_error(err)) taint_profile_after_mismatch(this.profileDir, err);
        throw err;
      }
      if (!headless) await keepNewWindowsBehindOs(launchedPid, 20_000);
      const start_time = get_process_start_time(launchedPid) ?? undefined;
      marker = {
        pid: launchedPid,
        port,
        profileDir: this.profileDir,
        browserBin: bin.path,
        protocol,
        transport,
        companionId: this.companionId,
        ...(start_time ? { processStartTime: start_time } : {}),
        headless,
        startedAt: new Date().toISOString(),
      };
      this.writeMarker(marker);
    }

    const record_starters = async (h: BrowserHandle): Promise<void> => {
      if (restoreSession) return;
      try {
        const { targetInfos } = await h.client.send<{ targetInfos: { targetId: string; type: string; url: string }[] }>("Target.getTargets");
        const starters = targetInfos
          .filter((t) => t.type === "page" && (!t.url || t.url === "about:blank" || t.url === "about:home" || t.url === "about:newtab" || t.url === "chrome://newtab/" || t.url === "brave://newtab/"))
          .map((t) => t.targetId);
        if (starters.length) {
          const latest = this.readMarker() ?? marker;
          latest.starterTargetIds = starters;
          this.writeMarker(latest);
        }
      } catch {}
    };

    if (use_bidi_holder) {
      if (!firefoxProfileWasUsed(this.profileDir)) {
        await sleep(500);
      }
      if (!firefoxProfileWasUsed(this.profileDir)) {
        if (holder_pid && is_holder_process_alive(holder_pid, holder_start_time, this.companionId, browser_key)) {
          try { process.kill(holder_pid, "SIGTERM"); } catch { /* ignore */ }
        }
        await this.terminateLaunchedBrowser(launchedPid, true);
        cleanup_stale_holder_files({
          socket_path: holder_socket_path,
          token_path: holder_token_path,
          holder_pid,
          holder_start_time,
          companion_id: this.companionId,
          browser_key,
        });
        throw new Error(
          `Firefox started but did not open the dedicated companion profile ${this.profileDir}. Refusing to continue so the user's personal Firefox profile is not used.`,
        );
      }
      this.recheck_started_browser_identity(launchedPid, browser_identity);
      const h = await this.attach(marker, true);
      await record_starters(h);
      return { ...h, reused: false };
    }

    // AG-INC-043 + AG-CR-185: slow CI runners and cold Windows Firefox/Chromium starts can take >20s.
    const endpoint_wait_ms = (process.env.CI === "true" || process.env.GITHUB_ACTIONS === "true")
      ? 45_000
      : (this.platform === "win32" ? 30_000 : 20_000);
    const deadline = Date.now() + endpoint_wait_ms;
    while (Date.now() < deadline) {
      if (!pidAlive(launchedPid) && !groupAlive(launchedPid)) {
        pipe_client?.close();
        if (holder_pid && is_holder_process_alive(holder_pid, holder_start_time, this.companionId)) {
          try { process.kill(holder_pid, "SIGTERM"); } catch { /* ignore */ }
        }
        cleanup_stale_holder_files({
          socket_path: holder_socket_path,
          token_path: holder_token_path,
          holder_pid,
          holder_start_time,
          companion_id: this.companionId,
        });
        const exit_log = this.readBrowserLogSince(logPath, use_holder ? 0 : direct_log_offset);
        if (
          (this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS) > 0 &&
          (is_profile_in_use_error(exit_log) || inspect_profile_slot(this.profileDir, { own_pids: [launchedPid], companion_id: this.companionId }).held)
        ) {
          return "retry-next-slot";
        }
        throw new Error(`Browser exited during startup. See ${logPath}${exit_log ? ` | ${exit_log}` : ""}`);
      }

      if (use_pipe) {
        try {
          if (!pipe_client || pipe_client.isClosed) {
            const token = read_holder_token(holder_token_path!);
            pipe_client = await CdpClient.connectPipeSocket(holder_socket_path!, token, 3000);
          }
          const ver = await pipe_client.send<{ product?: string }>("Browser.getVersion", {}, undefined, 1500);
          await pipe_client.send("Target.setDiscoverTargets", { discover: true }).catch(() => undefined);
          const h: BrowserHandle = {
            client: pipe_client,
            protocol: "cdp",
            transport: "pipe",
            port: 0,
            pid: launchedPid,
            attached: false,
            browser: ver?.product || "Chromium",
            headless: Boolean(headless),
          };
          this.recheck_started_browser_identity(launchedPid, browser_identity);
          this.handle = h;
          this.verified_connection = { client: pipe_client, marker };
          await record_starters(h);
          return { ...h, reused: false };
        } catch (err) {
          if (is_post_spawn_identity_error(err) || is_browser_identity_error(err)) throw err;
          if (pipe_client?.isClosed) pipe_client = undefined;
          await sleep(150);
          continue;
        }
      }

      if (windows_ephemeral && port === 0) {
        // Malformed content throws (fail closed); a missing or half-written file keeps waiting.
        let discovered: ReturnType<typeof read_devtools_active_port>;
        try {
          discovered = read_devtools_active_port(this.profileDir);
        } catch (err) {
          // A half-written file is retried until the startup deadline; the launch then fails closed below.
          devtools_port_error = (err as Error).message;
          await sleep(150);
          continue;
        }
        if (!discovered) {
          await sleep(150);
          continue;
        }
        port = discovered.port;
        marker.port = port;
        this.writeMarker(marker);
      }

      const ready = protocol === "bidi" ? Boolean((await probeBidi(port, 1500))?.ready) : Boolean(await probeCdp(port, 1000));
      if (ready) {
        if (protocol === "bidi" && !firefoxProfileWasUsed(this.profileDir)) {
          await sleep(500);
        }
        if (protocol === "bidi" && !firefoxProfileWasUsed(this.profileDir)) {
          await this.terminateLaunchedBrowser(launchedPid, true);
          throw new Error(
            `Firefox started but did not open the dedicated companion profile ${this.profileDir}. Refusing to continue so the user's personal Firefox profile is not used.`,
          );
        }
        let h: BrowserHandle;
        try {
          h = await this.attach(marker, true);
        } catch (err) {
          // A refused Windows endpoint must not leave the just-launched browser running.
          if (this.platform === "win32") await this.terminateLaunchedBrowser(launchedPid, protocol === "bidi");
          throw err;
        }
        this.recheck_started_browser_identity(launchedPid, browser_identity);
        await record_starters(h);
        return { ...h, reused: false };
      }
      await sleep(150);
    }
    pipe_client?.close();
    if (holder_pid && is_holder_process_alive(holder_pid, holder_start_time, this.companionId)) {
      try { process.kill(holder_pid, "SIGTERM"); } catch { /* ignore */ }
    }
    this.recheck_started_browser_identity(launchedPid, browser_identity);
    await this.terminateLaunchedBrowser(launchedPid, protocol === "bidi");
    cleanup_stale_holder_files({
      socket_path: holder_socket_path,
      token_path: holder_token_path,
      holder_pid,
      holder_start_time,
      companion_id: this.companionId,
    });
    const logTail = this.readBrowserLogTail();
    throw new Error(
      `Timed out waiting for the browser ${use_pipe ? "CDP pipe" : protocol === "bidi" ? "WebDriver BiDi" : "CDP"} endpoint` +
      (use_pipe ? "" : " on 127.0.0.1") +
      (devtools_port_error ? `. DevToolsActivePort rejected: ${devtools_port_error}` : "") +
      (logTail ? `. Browser log: ${logTail}` : ""),
    );
  }


  /**
   * Repeat the Linux post-spawn identity check once the browser has had time to replace its image
   * (when CDP or BiDi first answers, or when that wait times out). A process that already exited is left
   * to the existing startup-exit handling. A mismatch kills the tree, taints the profile and refuses.
   */
  private recheck_started_browser_identity(pid: number, identity: BrowserLaunchIdentity): void {
    if (process.platform !== "linux" || !Number.isInteger(pid) || pid <= 1) return;
    try {
      const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
      const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
      if (state === "Z" || state === "X") return;
    } catch {
      return;
    }
    try {
      verify_spawned_browser(pid, identity);
    } catch (err) {
      if (is_post_spawn_identity_error(err)) taint_profile_after_mismatch(this.profileDir, err);
      throw err;
    }
  }

  private markerPidAlive(): boolean {
    const m = this.readMarker();
    if (!m || !same_profile_path(m.profileDir, this.profileDir)) return false;
    return pidAlive(m.pid) || groupAlive(m.pid);
  }

  /** Refuse to spawn a second Firefox against a profile that a live process still holds. */
  private async guardFirefoxProfileBeforeSpawn(): Promise<void> {
    const lock = inspectFirefoxProfileLock(this.profileDir);
    const holders = findProcessesUsingProfile(this.profileDir).filter((pid) => pidAlive(pid));
    const markerAlive = this.markerPidAlive();
    if ((lock.locked && lock.alive) || holders.length > 0 || markerAlive) {
      // Our companion may still be starting or BiDi may be briefly unavailable: try to reuse it.
      const m = this.readMarker();
      if (m && m.port && m.companionId === this.companionId) {
        const probe = await probeBidi(m.port, 1500);
        if (probe) {
          throw new ReuseRunningFirefox();
        }
      }
      const pid = lock.pid ?? holders[0] ?? m?.pid;
      throw new FirefoxProfileHeld(
        `Companion Firefox profile ${this.profileDir} is still held by a live process` +
        (pid ? ` (pid ${pid})` : "") +
        ", but its WebDriver BiDi endpoint is not responding. Not starting a second Firefox against the same profile.",
      );
    }
    if (lock.locked && !lock.alive) {
      const cleared = clearStaleFirefoxProfileLock(this.profileDir);
      if (!cleared) {
        throw new FirefoxProfileHeld(`Companion Firefox profile ${this.profileDir} lock is held by a live process. Not starting a second Firefox.`);
      }
    }
  }

  private getFileSize(filePath: string): number {
    try { return fs.statSync(filePath).size; } catch { return 0; }
  }

  private readBrowserLogSince(filePath: string, offset: number): string {
    try {
      const st = fs.statSync(filePath);
      if (st.size <= offset) return "";
      const toRead = Math.min(st.size - offset, 8192);
      const readStart = st.size - toRead;
      const fd = fs.openSync(filePath, "r");
      try {
        const buf = Buffer.alloc(toRead);
        fs.readSync(fd, buf, 0, toRead, readStart);
        return buf.toString("utf8").trim().split(/\n/).slice(-8).join(" | ").slice(-600);
      } finally {
        fs.closeSync(fd);
      }
    } catch {
      return "";
    }
  }

  private readBrowserLogTail(): string {
    try {
      const raw = fs.readFileSync(path.join(this.profileDir, "browser-companion-browser.log"), "utf8");
      return raw.trim().split(/\n/).slice(-8).join(" | ").slice(-600);
    } catch {
      return "";
    }
  }

  /** Signal a verified browser PID (and its tree). Windows uses taskkill /T with a validated PID and shell: false. */
  private async signal_browser_pid(pid: number, sig: NodeJS.Signals): Promise<void> {
    if (this.platform === "win32") {
      await terminate_process_for_platform(pid, { platform: "win32", force: sig === "SIGKILL" });
      return;
    }
    try { process.kill(-pid, sig); } catch { /* ignore */ }
    try { process.kill(pid, sig); } catch { /* ignore */ }
  }

  /** Stop a browser we just spawned, including children that left the original process group, and any process using this profile. */
  private async terminateLaunchedBrowser(pid: number, firefox: boolean): Promise<void> {
    const pending_windows_kills: Promise<boolean>[] = [];
    const signal = (sig: NodeJS.Signals) => {
      if (this.platform === "win32") {
        // AG-CR-109: negative PIDs are not process groups on Windows; taskkill /T ends the browser tree.
        pending_windows_kills.push(terminate_process_for_platform(pid, { platform: "win32", force: sig === "SIGKILL" }));
      } else {
        try { process.kill(-pid, sig); } catch { /* ignore */ }
        try { process.kill(pid, sig); } catch { /* ignore */ }
      }
      if (firefox) {
        for (const other of findProcessesUsingProfile(this.profileDir)) {
          try { process.kill(other, sig); } catch { /* ignore */ }
        }
        const lockPid = readFirefoxLockPid(this.profileDir);
        if (lockPid && pidAlive(lockPid)) {
          const cmd = cmdlineOf(lockPid);
          if (!cmd || cmd.includes(path.resolve(this.profileDir))) {
            try { process.kill(lockPid, sig); } catch { /* ignore */ }
          }
        }
      }
    };
    signal("SIGTERM");
    await Promise.all(pending_windows_kills.splice(0));
    let exited = await this.waitGroupExit(pid, 4000);
    if ((!exited || (firefox && findProcessesUsingProfile(this.profileDir).some((p) => pidAlive(p)))) && process.platform === "linux") {
      const candidatePids = [pid, ...(firefox ? findProcessesUsingProfile(this.profileDir) : [])];
      const scopes = new Set<string>();
      for (const p of candidatePids) {
        const sc = parseSnapUserScopeFromCgroup(defaultReadCgroup(p));
        if (sc) scopes.add(sc);
      }
      for (const sc of scopes) {
        defaultRunSystemctl(["--user", "stop", sc], 8000);
      }
      if (scopes.size > 0) {
        exited = await this.waitGroupExit(pid, 3000);
        if (!exited) {
          for (const sc of scopes) {
            defaultRunSystemctl(["--user", "kill", "--signal=SIGKILL", sc], 5000);
          }
          exited = await this.waitGroupExit(pid, 2000);
        }
      }
    }
    if (!exited || (firefox && findProcessesUsingProfile(this.profileDir).some((p) => pidAlive(p)))) {
      signal("SIGKILL");
      await Promise.all(pending_windows_kills.splice(0));
      await this.waitGroupExit(pid, 2000);
    }
    if (firefox) clearStaleFirefoxProfileLock(this.profileDir);
  }

  /** Gracefully close the companion browser (only if verified to be ours) without forcing crash state. */
  async stop(): Promise<{ stopped: boolean; pid?: number; message: string }> {
    const running = await this.findRunning();
    if (!running) {
      this.disconnect();
      const stale = this.readMarker();
      if (
        stale &&
        stale.companionId === this.companionId &&
        same_profile_path(stale.profileDir, this.profileDir) &&
        !this.is_alive_fn(stale.pid) &&
        (!stale.holderPid || !this.is_alive_fn(stale.holderPid))
      ) {
        cleanup_stale_holder_files({
          socket_path: stale.socketPath,
          token_path: stale.tokenPath,
          holder_pid: stale.holderPid,
          holder_start_time: stale.holderStartTime,
          companion_id: this.companionId,
        });
        try { fs.rmSync(this.markerPath(), { force: true }); } catch {}
        release_profile_slot_claim(this.profileDir);
        return {
          stopped: false,
          message: "Companion browser is not running (cleaned stale state and token files).",
        };
      }
      return { stopped: false, message: "Companion browser is not running." };
    }
    let client = this.handle && !this.handle.client.isClosed ? this.handle.client : undefined;
    if (!client) {
      try { client = (await this.attach(running)).client; } catch { client = undefined; }
    }
    if (client) {
      await client.send("Browser.close", {}, undefined, 5000).catch(() => undefined);
    }
    if (running.holderPid && running.socketPath && running.tokenPath) {
      // Disconnect our socket so the holder can accept a shutdown control frame if the browser hasn't exited yet.
      this.disconnect();
      if ((await this.holder_endpoint_present_fn(running.socketPath)) && fs.existsSync(running.tokenPath)) {
        try {
          const token = read_holder_token(running.tokenPath);
          await request_holder_shutdown(running.socketPath, token, 2000);
        } catch { /* ignore */ }
      }
    }
    // Wait for BOTH the launcher pid and its process group to exit cleanly so Preferences flushes exit_type="Normal".
    let exited = await this.waitGroupExit(running.pid, 8000);
    if (!exited) {
      await this.signal_browser_pid(running.pid, "SIGTERM");
      exited = await this.waitGroupExit(running.pid, 4000);
    }
    if (!exited) {
      await this.signal_browser_pid(running.pid, "SIGKILL");
      exited = await this.waitGroupExit(running.pid, 2000);
    }
    if (running.holderPid) {
      const wait_holder_exit = async (ms: number): Promise<boolean> => {
        const end = Date.now() + ms;
        while (Date.now() < end) {
          if (!is_holder_process_alive(running.holderPid, running.holderStartTime, this.companionId)) return true;
          await sleep(80);
        }
        return !is_holder_process_alive(running.holderPid, running.holderStartTime, this.companionId);
      };
      let holder_gone = await wait_holder_exit(3000);
      if (!holder_gone && is_holder_process_alive(running.holderPid, running.holderStartTime, this.companionId)) {
        if (this.platform === "win32") {
          await terminate_process_for_platform(running.holderPid, { platform: "win32", force: false });
        } else {
          try { process.kill(running.holderPid, "SIGTERM"); } catch {}
        }
        holder_gone = await wait_holder_exit(3000);
      }
      if (!holder_gone && is_holder_process_alive(running.holderPid, running.holderStartTime, this.companionId)) {
        if (this.platform === "win32") {
          await terminate_process_for_platform(running.holderPid, { platform: "win32", force: true });
        } else {
          try { process.kill(running.holderPid, "SIGKILL"); } catch {}
        }
        await wait_holder_exit(2000);
      }
      cleanup_stale_holder_files({
        socket_path: running.socketPath,
        token_path: running.tokenPath,
        holder_pid: running.holderPid,
        holder_start_time: running.holderStartTime,
        companion_id: this.companionId,
      });
    }
    this.disconnect();
    try { fs.rmSync(this.markerPath(), { force: true }); } catch {}
    const holder_alive = running.holderPid
      ? is_holder_process_alive(running.holderPid, running.holderStartTime, this.companionId)
      : false;
    const gone = !pidAlive(running.pid) && !groupAlive(running.pid) && !holder_alive;
    if (gone) release_profile_slot_claim(this.profileDir);
    return { stopped: gone, pid: running.pid, message: gone ? "Companion browser stopped." : "Companion browser did not exit." };
  }

  private async waitGroupExit(pid: number, ms: number): Promise<boolean> {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      if (!pidAlive(pid) && !groupAlive(pid)) return true;
      await sleep(100);
    }
    return !pidAlive(pid) && !groupAlive(pid);
  }

  disconnect(): void {
    this.handle?.client.close();
    this.handle = undefined;
    this.verified_connection = undefined;
  }

  async status(): Promise<Record<string, unknown>> {
    const running = await this.findRunning();
    const legacyBrowser = !running ? this.inspectLegacyBrowser() : null;
    let detected: string | undefined;
    let detectError: string | undefined;
    try { detected = findBrowserBinary(this.config.browserBin).path; } catch (e) { detectError = (e as Error).message; }
    const protocol = running
      ? (running.protocol ?? (isFirefoxBinary(running.browserBin) ? "bidi" : "cdp"))
      : (detected ? (isFirefoxBinary(detected) ? "bidi" : "cdp") : undefined);
    const transport: BrowserTransportKind = running?.transport
      ?? resolve_browser_transport({
        is_firefox: protocol === "bidi",
        cdp_port: this.config.cdpPort,
        platform: this.platform,
        windows_pipe_holder: this.config.windows_pipe_holder,
      }).transport;
    return {
      running: !!running,
      ...(legacyBrowser ? { legacyBrowser } : {}),
      companionId: this.companionId,
      transport,
      transportDiagnostic: describe_transport({
        platform: this.platform,
        is_firefox: protocol === "bidi",
        cdp_port: this.config.cdpPort,
        use_pipe: transport === "pipe",
      }).reason,
      platform: this.platform,
      cdpHost: transport === "pipe" ? null : LOOPBACK,
      port: transport === "pipe" ? 0 : (running?.port ?? this.config.cdpPort ?? this.config.port),
      pid: running?.pid,
      protocol,
      browser: running
        ? ((running.protocol === "bidi" || isFirefoxBinary(running.browserBin))
            ? (this.handle?.browser ?? "Firefox")
            : (running.transport === "pipe" ? (this.handle?.browser ?? "Chromium") : (await probeCdp(running.port))?.Browser))
        : undefined,
      browserBinary: detected,
      browserBinaryError: detectError,
      profileDir: this.profileDir,
      profileSlot: this.profile_slot ?? 0,
      profileSlotBase: this.slot_base_dir ?? this.profileDir,
      maxProfileSlots: this.config.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS,
      headless: running?.headless,
      allowUnsafeUrls: this.config.allowUnsafeUrls,
      label: this.config.label,
      groupColor: this.config.groupColor,
      tabGroups: this.config.tabGroups,
      restoreSession: this.config.restoreSession,
    };
  }
}
