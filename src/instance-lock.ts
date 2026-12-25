import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_MAX_PROFILE_SLOTS,
  ProfileSlotsExhaustedError,
  profile_slot_dir,
  profile_slots_exhausted_message,
} from "./profile-slots.js";

export const INSTANCE_LOCK_FILE = "browser-companion-server.lock";

export interface InstanceLock {
  profileDir: string;
  release: () => void;
}

function pidAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (e) { return (e as NodeJS.ErrnoException).code === "EPERM"; }
}

function readLock(file: string): { pid?: number; instance?: string; startedAt?: string } | undefined {
  try { return JSON.parse(fs.readFileSync(file, "utf8")) as { pid?: number; instance?: string; startedAt?: string }; } catch { return undefined; }
}

/**
 * AG-CR-057: one running companion server per profile folder. A second companion server that would use the
 * same profile (and so the same browser and its signed-in sessions) is refused while the first is alive.
 * A lock left by a server that is no longer running is replaced.
 */
export interface InstanceLockOptions {
  /** BCM-CR-013: numbered fallback slots tried when another live companion server holds profileDir (default 5, 0 = refuse). */
  max_profile_slots?: number;
}

export function acquireInstanceLock(profileDir: string, instance?: string, opts: InstanceLockOptions = {}): InstanceLock {
  const max_slots = opts.max_profile_slots ?? DEFAULT_MAX_PROFILE_SLOTS;
  if (max_slots > 0) return acquire_instance_lock_with_slots(profileDir, instance, max_slots);
  return acquire_single_instance_lock(profileDir, instance);
}

/**
 * BCM-CR-013: try the base profile, then <profile>-001 .. <profile>-00N. A slot is skipped when another live
 * companion server holds its server lock; an idle folder is reused. The chosen folder is returned.
 */
function acquire_instance_lock_with_slots(profileDir: string, instance: string | undefined, max_slots: number): InstanceLock {
  const base = path.resolve(profileDir);
  const holds: string[] = [];
  for (let slot = 0; slot <= max_slots; slot++) {
    const dir = profile_slot_dir(base, slot);
    try {
      return acquire_single_instance_lock(dir, instance);
    } catch (err) {
      if (!/already running with the profile/.test((err as Error).message)) throw err;
      holds.push((err as Error).message);
    }
  }
  throw new ProfileSlotsExhaustedError(profile_slots_exhausted_message(base, max_slots, holds));
}

function acquire_single_instance_lock(profileDir: string, instance?: string): InstanceLock {
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const file = path.join(profileDir, INSTANCE_LOCK_FILE);
  const body = JSON.stringify({ pid: process.pid, instance: instance ?? null, startedAt: new Date().toISOString() }, null, 2);
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const fd = fs.openSync(file, "wx", 0o600);
      fs.writeSync(fd, body);
      fs.closeSync(fd);
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        const cur = readLock(file);
        if (cur?.pid === process.pid) { try { fs.rmSync(file, { force: true }); } catch { /* ignore */ } }
      };
      process.once("exit", release);
      return { profileDir, release };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      const cur = readLock(file);
      if (cur?.pid === process.pid) return { profileDir, release: () => undefined };
      if (cur?.pid && pidAlive(cur.pid)) {
        throw new Error(
          "Another browser companion server (PID " + cur.pid + (cur.instance ? ", instance \"" + cur.instance + "\"" : "") + ") is already running with the profile " + profileDir + ". " +
          "Each bot's companion needs its own profile and port: start this one with --instance <name> (or its own --profile-dir and --port).",
        );
      }
      try {
        const again = readLock(file);
        if ((again?.pid ?? null) === (cur?.pid ?? null)) fs.rmSync(file, { force: true });
      } catch { /* ignore */ }
    }
  }
  throw new Error("Could not lock the companion profile " + profileDir + ".");
}
