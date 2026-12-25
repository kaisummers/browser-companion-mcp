import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { get_process_start_time } from "./companion-identity.js";

/**
 * BCM-CR-013 / AG-INC-022 / AG-PRB-008: numbered profile-slot fallback.
 *
 * When the companion profile a browser would use is already held by a running browser or another companion,
 * the companion uses the next free numbered slot beside it: <base>-001, <base>-002, ... up to
 * --max-profile-slots (default 5). An idle profile folder left by a closed session is NOT "held" and is
 * reused, so saved companion profiles are kept. Slot 0 is the base profile itself.
 */

export const DEFAULT_MAX_PROFILE_SLOTS = 5;
export const MAX_PROFILE_SLOTS_LIMIT = 99;
/** Companion-owned advisory marker inside a slot, written before the browser creates its own lock. */
export const SLOT_CLAIM_FILE = "browser-companion-slot-claim.json";
/** Server lock written by a running companion server (see instance-lock.ts). */
const SERVER_LOCK_FILE = "browser-companion-server.lock";
/** Browser marker written when the companion launches a browser (see config.ts MARKER_FILE). */
const BROWSER_MARKER_FILE = "browser-companion-instance.json";

const KNOWN_BROWSER_BASENAMES = new Set([
  "chrome",
  "google-chrome",
  "google-chrome-stable",
  "google-chrome-beta",
  "google-chrome-unstable",
  "chromium",
  "chromium-browser",
  "brave",
  "brave-browser",
  "brave-browser-stable",
  "brave-browser-beta",
  "brave-browser-nightly",
  "msedge",
  "microsoft-edge",
  "microsoft-edge-stable",
  "microsoft-edge-beta",
  "microsoft-edge-dev",
  "firefox",
  "firefox-bin",
  "firefox-esr",
  "firefox-nightly",
  "librewolf",
  "waterfox",
  "zen",
  "zen-bin",
  "vivaldi",
  "vivaldi-bin",
  "opera",
]);

export function pid_alive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

function group_alive(pgid: number): boolean {
  if (!Number.isInteger(pgid) || pgid <= 0) return false;
  try { process.kill(-pgid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

/** Parse --max-profile-slots / BCM_MAX_PROFILE_SLOTS: an integer 0-99 (0 disables fallback). */
export function parse_max_profile_slots(raw: string | number, source = "--max-profile-slots"): number {
  const text = String(raw).trim();
  const bad = () => new Error(`${source} must be a whole number 0-${MAX_PROFILE_SLOTS_LIMIT} (0 = no fallback), got "${raw}"`);
  if (!/^\d+$/.test(text)) throw bad();
  const n = Number(text);
  if (n > MAX_PROFILE_SLOTS_LIMIT) throw bad();
  return n;
}

/** Directory of slot n: the base itself for 0, otherwise <base>-NNN. */
export function profile_slot_dir(base_dir: string, slot: number): string {
  if (slot <= 0) return base_dir;
  return `${base_dir}-${String(slot).padStart(3, "0")}`;
}

/**
 * True when argv[0] is a known browser executable (NOT node, npx, test runners, shells, or wrappers).
 * AG-INC-022: prevents non-browser processes whose command line mentions the folder from marking a slot held.
 */
export function is_browser_executable(argv0: string): boolean {
  const trimmed = (argv0 ?? "").trim();
  if (!trimmed) return false;
  const base = path.basename(trimmed).toLowerCase().replace(/\.exe$/, "");
  return KNOWN_BROWSER_BASENAMES.has(base);
}

/**
 * True when `argv` belongs to a known browser binary AND passes an explicit profile argument
 * (--user-data-dir=<dir>, --user-data-dir <dir>, -profile <dir>, --profile <dir>, -profile=<dir>, --profile=<dir>)
 * that resolves to `profile_dir` exactly.
 */
export function argv_uses_profile_as_browser(argv: readonly string[], profile_dir: string): boolean {
  if (argv.length < 2 || !is_browser_executable(argv[0])) return false;
  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg) continue;
    let candidate: string | undefined;
    if (arg.startsWith("--user-data-dir=")) {
      candidate = arg.slice("--user-data-dir=".length);
    } else if (arg === "--user-data-dir" && i + 1 < argv.length) {
      candidate = argv[++i];
    } else if (arg.startsWith("--profile=")) {
      candidate = arg.slice("--profile=".length);
    } else if (arg.startsWith("-profile=")) {
      candidate = arg.slice("-profile=".length);
    } else if ((arg === "-profile" || arg === "--profile") && i + 1 < argv.length) {
      candidate = argv[++i];
    }
    if (candidate && same_profile_for_match(candidate, profile_dir)) return true;
  }
  return false;
}

/**
 * True when a command line refers to exactly this profile directory. A plain substring test would also
 * match the sibling slot <dir>-001, so the match must end at the end of the argument or at a separator.
 */
/**
 * Resolve a profile path for command-line matching. A POSIX absolute path such as "/h/profile"
 * (used by simulated Linux fixtures) must not gain a Windows drive letter on a Windows host.
 */
function resolve_profile_for_match(profile_dir: string): string {
  if (process.platform === "win32" && profile_dir.startsWith("/") && !profile_dir.startsWith("//")) {
    return path.posix.resolve(profile_dir);
  }
  return path.resolve(profile_dir);
}

/**
 * True when two profile paths name the same directory.
 * path.resolve alone leaves Windows 8.3 short names (RUNNER~1) unequal to the long name,
 * so both sides are canonicalised with realpathSync.native when they exist.
 */
function same_profile_for_match(a: string, b: string): boolean {
  const left = resolve_profile_for_match(a);
  const right = resolve_profile_for_match(b);
  const fold = (value: string) => process.platform === "win32" ? value.toLowerCase() : value;
  if (fold(left) === fold(right)) return true;
  try {
    return fold(fs.realpathSync.native(left)) === fold(fs.realpathSync.native(right));
  } catch {
    return false;
  }
}


/** Profile directory arguments written on a browser command line, quotes removed. */
function extract_profile_arguments_from_cmdline_text(cmd: string): string[] {
  const found: string[] = [];
  if (!cmd) return found;
  const re = /(?:^|[\s\0])(?:--user-data-dir|--profile|-profile)(?:=|[ \t]+)/gi;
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

export function cmdline_uses_profile(cmdline: string, profile_dir: string): boolean {
  const extracted = extract_profile_arguments_from_cmdline_text(cmdline);
  if (extracted.length > 0) {
    return extracted.some((candidate) => same_profile_for_match(candidate, profile_dir));
  }
  const needle = resolve_profile_for_match(profile_dir);
  let from = 0;
  for (;;) {
    const at = cmdline.indexOf(needle, from);
    if (at < 0) return false;
    const next = cmdline[at + needle.length];
    if (next === undefined || next === " " || next === "\0" || next === '"' || next === "'" || next === "/") return true;
    from = at + 1;
  }
}

function argv_of(pid: number): string[] {
  try {
    if (process.platform === "linux") {
      const raw = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8");
      if (!raw) return [];
      const parts = raw.split("\0");
      while (parts.length > 0 && parts[parts.length - 1] === "") parts.pop();
      return parts;
    }
  } catch { /* gone */ }
  return [];
}

/**
 * Live browser PIDs (other than this process) whose explicit profile argument resolves to exactly
 * this profile directory. Non-browser processes (node, test runners, shells) are ignored (AG-INC-022).
 */
export function live_processes_using_profile(profile_dir: string): number[] {
  const out: number[] = [];
  if (process.platform !== "linux") return out;
  let entries: string[] = [];
  try { entries = fs.readdirSync("/proc"); } catch { return out; }
  for (const ent of entries) {
    if (!/^\d+$/.test(ent)) continue;
    const pid = Number(ent);
    if (pid === process.pid) continue;
    const argv = argv_of(pid);
    if (argv.length >= 2 && argv_uses_profile_as_browser(argv, profile_dir) && pid_alive(pid)) {
      out.push(pid);
    }
  }
  return out;
}

function read_json(file: string): Record<string, unknown> | undefined {
  try { return JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, unknown>; } catch { return undefined; }
}

function read_link(file: string): string | undefined {
  try {
    if (!fs.lstatSync(file).isSymbolicLink()) return undefined;
    return fs.readlinkSync(file);
  } catch { return undefined; }
}

export interface SlotHoldState {
  held: boolean;
  pid?: number;
  reason?: string;
}

export interface SlotInspectOptions {
  /** PIDs that belong to this companion (its own browser); they do not count as holders. */
  own_pids?: number[];
  /** AG-PRB-008: unique ID of this companion instance. */
  companion_id?: string;
}

/**
 * Is this profile slot currently held by a live browser or another live companion?
 * Stale locks (dead PIDs) and idle folders are not held.
 */
export function inspect_profile_slot(dir: string, opts: SlotInspectOptions = {}): SlotHoldState {
  const own = new Set<number>([process.pid, ...(opts.own_pids ?? [])]);
  const is_other_live = (pid: number | undefined) => pid !== undefined && !own.has(pid) && pid_alive(pid);

  // Another companion server that locked this folder.
  const server = read_json(path.join(dir, SERVER_LOCK_FILE));
  if (server && typeof server.pid === "number" && is_other_live(server.pid)) {
    return { held: true, pid: server.pid, reason: "another companion server" };
  }
  // Advisory claim written by a companion that is starting (or running) a browser in this slot.
  const claim = read_json(path.join(dir, SLOT_CLAIM_FILE));
  if (claim && typeof claim.pid === "number") {
    const foreign_companion = Boolean(opts.companion_id && typeof claim.companionId === "string" && claim.companionId !== opts.companion_id);
    if ((is_other_live(claim.pid) || (foreign_companion && pid_alive(claim.pid)))) {
      return { held: true, pid: claim.pid, reason: "claimed by another companion" };
    }
  }
  // Chromium family: SingletonLock symlink -> "<hostname>-<pid>".
  const singleton = read_link(path.join(dir, "SingletonLock"));
  if (singleton) {
    const m = /^(.*)-(\d+)$/.exec(singleton);
    if (m) {
      const host = m[1];
      const pid = Number(m[2]);
      if (host === os.hostname()) {
        if (is_other_live(pid)) return { held: true, pid, reason: "Chromium profile lock" };
      } else {
        return { held: true, pid, reason: `Chromium profile lock from host ${host}` };
      }
    }
  }
  // Firefox: "lock" symlink -> "<ip>:+<pid>".
  const ff_lock = read_link(path.join(dir, "lock"));
  if (ff_lock) {
    const m = /\+(\d+)\s*$/.exec(ff_lock);
    if (m && is_other_live(Number(m[1]))) return { held: true, pid: Number(m[1]), reason: "Firefox profile lock" };
  }
  // A live browser process whose explicit profile argument targets this exact folder (AG-INC-022).
  const users = live_processes_using_profile(dir).filter((pid) => !own.has(pid));
  if (users.length > 0) return { held: true, pid: users[0], reason: "a running browser uses this profile" };
  // Browser marker left by a companion launch whose browser is still alive.
  const marker = read_json(path.join(dir, BROWSER_MARKER_FILE));
  if (marker && typeof marker.pid === "number" && !own.has(marker.pid) && (pid_alive(marker.pid) || group_alive(marker.pid))) {
    return { held: true, pid: marker.pid, reason: "companion browser marker" };
  }
  return { held: false };
}

export interface SlotClaim {
  dir: string;
  release: () => void;
}

const held_claims = new Map<string, SlotClaim>();

export class SlotClaimedError extends Error {
  constructor(readonly dir: string, readonly pid: number) {
    super(`Profile slot ${dir} was just claimed by another companion (PID ${pid}).`);
  }
}

/** Write this companion's advisory claim in a slot (replaces a stale claim left by a dead process). */
export function claim_profile_slot(dir: string, companion_id?: string): SlotClaim {
  const resolved = path.resolve(dir);
  const existing = held_claims.get(resolved);
  if (existing) return existing;
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const file = path.join(resolved, SLOT_CLAIM_FILE);
  const start_time = get_process_start_time(process.pid);
  const body = JSON.stringify({
    pid: process.pid,
    ...(companion_id ? { companionId: companion_id } : {}),
    ...(start_time ? { processStartTime: start_time } : {}),
    claimedAt: new Date().toISOString(),
  });
  let written = false;
  for (let attempt = 0; attempt < 3 && !written; attempt++) {
    try {
      const fd = fs.openSync(file, "wx", 0o600);
      fs.writeSync(fd, body);
      fs.closeSync(fd);
      written = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      const cur = read_json(file);
      if (cur?.pid === process.pid && (!companion_id || !cur.companionId || cur.companionId === companion_id)) {
        written = true;
        break;
      }
      if (cur && typeof cur.pid === "number" && pid_alive(cur.pid)) throw new SlotClaimedError(resolved, cur.pid);
      try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
    }
  }
  let released = false;
  const claim: SlotClaim = {
    dir: resolved,
    release: () => {
      if (released) return;
      released = true;
      held_claims.delete(resolved);
      const cur = read_json(file);
      if (cur?.pid === process.pid) { try { fs.rmSync(file, { force: true }); } catch { /* ignore */ } }
    },
  };
  held_claims.set(resolved, claim);
  process.once("exit", claim.release);
  return claim;
}

/** PID of another live companion that claimed this slot or locked it as its server profile, if any. */
export function slot_claimed_by_other_companion(dir: string, companion_id?: string): number | undefined {
  for (const name of [SLOT_CLAIM_FILE, SERVER_LOCK_FILE]) {
    const cur = read_json(path.join(dir, name));
    if (!cur || typeof cur.pid !== "number" || !pid_alive(cur.pid)) continue;
    if (companion_id && typeof cur.companionId === "string" && cur.companionId !== companion_id) return cur.pid;
    if (cur.pid !== process.pid) return cur.pid;
  }
  return undefined;
}

/** Release this process's advisory claim on a slot (for example when its browser has stopped). */
export function release_profile_slot_claim(dir: string): void {
  held_claims.get(path.resolve(dir))?.release();
}

export class ProfileSlotsExhaustedError extends Error {}

export function profile_slots_exhausted_message(base_dir: string, max_slots: number, holds: string[]): string {
  const last = max_slots > 0 ? ` to ${profile_slot_dir(base_dir, max_slots)}` : "";
  return (
    `All companion profile slots are in use: ${base_dir}${last} (${holds.join("; ")}). ` +
    (max_slots === 0
      ? "Profile slot fallback is disabled (--max-profile-slots 0). "
      : `Fallback tried ${max_slots} numbered slot${max_slots === 1 ? "" : "s"}. `) +
    `Close a browser or companion using one of these profiles, or raise --max-profile-slots <n> (env BCM_MAX_PROFILE_SLOTS, 0-${MAX_PROFILE_SLOTS_LIMIT}, currently ${max_slots}).`
  );
}

export interface SlotChoice {
  dir: string;
  slot: number;
  claim?: SlotClaim;
}

export interface ChooseSlotOptions extends SlotInspectOptions {
  /** Return true when this slot holds a browser this companion can reuse (chosen even though it is held). */
  reusable?: (dir: string, slot: number) => boolean | Promise<boolean>;
  /** Claim the chosen free slot with the advisory marker (default true). */
  claim?: boolean;
  /** Slots to skip (for example a slot whose launch just failed on a profile lock). */
  skip_dirs?: string[];
  log?: (message: string) => void;
}

/**
 * Choose the first usable slot for base_dir: a slot holding a reusable browser of this companion, else the
 * first slot (base, -001, ... -0NN) that no live browser or companion holds. Throws ProfileSlotsExhaustedError
 * when every slot is held.
 */
export async function choose_profile_slot(base_dir: string, max_slots: number, opts: ChooseSlotOptions = {}): Promise<SlotChoice> {
  const base = path.resolve(base_dir);
  const skip = new Set((opts.skip_dirs ?? []).map((d) => path.resolve(d)));
  const holds: string[] = [];
  for (let slot = 0; slot <= max_slots; slot++) {
    const dir = profile_slot_dir(base, slot);
    if (skip.has(path.resolve(dir))) {
      holds.push(`${dir}: launch failed on this profile`);
      continue;
    }
    if (opts.reusable && (await opts.reusable(dir, slot))) {
      return { dir, slot };
    }
    const state = inspect_profile_slot(dir, opts);
    if (state.held) {
      holds.push(`${dir}: ${state.reason ?? "held"}${state.pid ? ` (PID ${state.pid})` : ""}`);
      continue;
    }
    let claim: SlotClaim | undefined;
    if (opts.claim !== false) {
      try {
        claim = claim_profile_slot(dir, opts.companion_id);
      } catch (err) {
        if (err instanceof SlotClaimedError) {
          holds.push(`${dir}: ${err.message}`);
          continue;
        }
        throw err;
      }
    }
    if (slot > 0) {
      (opts.log ?? ((m: string) => process.stderr.write(m + "\n")))(
        `browser-companion-mcp: profile ${base} is in use; using profile slot ${String(slot).padStart(3, "0")}: ${dir}`,
      );
    }
    return { dir, slot, claim };
  }
  throw new ProfileSlotsExhaustedError(profile_slots_exhausted_message(base, max_slots, holds));
}

/** Browser log / error text that means the profile is locked by another running browser. */
export function is_profile_in_use_error(text: string): boolean {
  return /already running|profile (is )?(in use|locked)|cannot lock|lock file|ProcessSingleton|SingletonLock|another instance/i.test(text ?? "");
}
