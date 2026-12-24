import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * BCM-CR-013 (0.4.3): numbered profile-slot fallback.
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
 * True when a command line refers to exactly this profile directory. A plain substring test would also
 * match the sibling slot <dir>-001, so the match must end at the end of the argument or at a separator.
 */
export function cmdline_uses_profile(cmdline: string, profile_dir: string): boolean {
  const needle = path.resolve(profile_dir);
  let from = 0;
  for (;;) {
    const at = cmdline.indexOf(needle, from);
    if (at < 0) return false;
    const next = cmdline[at + needle.length];
    if (next === undefined || next === " " || next === "\0" || next === '"' || next === "'" || next === "/") return true;
    from = at + 1;
  }
}

function cmdline_of(pid: number): string {
  try {
    if (process.platform === "linux") return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ");
  } catch { /* gone */ }
  return "";
}

/** Live PIDs (other than this process) whose command line uses exactly this profile directory. */
export function live_processes_using_profile(profile_dir: string): number[] {
  const out: number[] = [];
  if (process.platform !== "linux") return out;
  let entries: string[] = [];
  try { entries = fs.readdirSync("/proc"); } catch { return out; }
  for (const ent of entries) {
    if (!/^\d+$/.test(ent)) continue;
    const pid = Number(ent);
    if (pid === process.pid) continue;
    const cmd = cmdline_of(pid);
    if (cmd && cmdline_uses_profile(cmd, profile_dir) && pid_alive(pid)) out.push(pid);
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
  if (claim && typeof claim.pid === "number" && is_other_live(claim.pid)) {
    return { held: true, pid: claim.pid, reason: "claimed by another companion" };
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
  // A live process whose command line names this profile (covers .parentlock without a readable PID).
  const users = live_processes_using_profile(dir).filter((pid) => !own.has(pid));
  if (users.length > 0) return { held: true, pid: users[0], reason: "a running process uses this profile" };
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
export function claim_profile_slot(dir: string): SlotClaim {
  const resolved = path.resolve(dir);
  const existing = held_claims.get(resolved);
  if (existing) return existing;
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const file = path.join(resolved, SLOT_CLAIM_FILE);
  const body = JSON.stringify({ pid: process.pid, claimedAt: new Date().toISOString() });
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
      if (cur?.pid === process.pid) { written = true; break; }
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
export function slot_claimed_by_other_companion(dir: string): number | undefined {
  for (const name of [SLOT_CLAIM_FILE, SERVER_LOCK_FILE]) {
    const cur = read_json(path.join(dir, name));
    if (cur && typeof cur.pid === "number" && cur.pid !== process.pid && pid_alive(cur.pid)) return cur.pid;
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
        claim = claim_profile_slot(dir);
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
