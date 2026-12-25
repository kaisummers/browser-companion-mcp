// AG-INC-044: live Firefox tests give each /tmp profile its own snap-safe folder under
// ~/browser-companion-mcp/firefox-profiles/<key> (see snapSafeFirefoxProfileDir). Removing the /tmp
// profile afterwards left that folder behind (about 68 MB per run). This helper removes only the
// folders that belong to the profile directories the calling test created.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// Matches DEFAULT_MAX_PROFILE_SLOTS: slots are named <profile>-001 .. <profile>-005.
const MAX_PROFILE_SLOTS = 5;

function is_under_tmp(profile_dir: string): boolean {
  const resolved = path.resolve(profile_dir);
  const posix_form = profile_dir.replace(/\\/g, "/");
  return resolved === "/tmp" || resolved.startsWith("/tmp/") || resolved.startsWith("/var/tmp/")
    || posix_form === "/tmp" || posix_form.startsWith("/tmp/") || posix_form.startsWith("/var/tmp/");
}

function profile_key(profile_dir: string): string {
  return crypto.createHash("sha256").update(path.resolve(profile_dir)).digest("hex").slice(0, 16);
}

/**
 * Remove the snap-safe Firefox profile folders created for `profile_dirs`, plus their numbered slot
 * siblings (<key>-001, ...). A profile directory may be the Firefox profile itself (Firefox is the
 * primary browser) or a companion profile whose Firefox profile is <dir>/browsers/firefox, so both are
 * considered. Only paths under /tmp or /var/tmp are mapped to a hashed folder, so anything else is
 * ignored. Never touches ~/browser-companion-mcp/firefox-profile or any folder beside firefox-profiles.
 */
export function remove_snap_safe_firefox_profiles(profile_dirs: readonly string[], home = os.homedir()): string[] {
  const profiles_root = path.join(home, "browser-companion-mcp", "firefox-profiles");
  const keys = new Set<string>();
  for (const profile_dir of profile_dirs) {
    if (!profile_dir) continue;
    for (const base of [profile_dir, path.join(profile_dir, "browsers", "firefox")]) {
      for (let slot = 0; slot <= MAX_PROFILE_SLOTS; slot++) {
        const candidate = slot === 0 ? base : `${base}-${String(slot).padStart(3, "0")}`;
        if (is_under_tmp(candidate)) keys.add(profile_key(candidate));
      }
    }
  }
  const removed: string[] = [];
  if (keys.size === 0 || !fs.existsSync(profiles_root)) return removed;
  for (const name of fs.readdirSync(profiles_root)) {
    const match = /^([0-9a-f]{16})(?:-\d{3,})?$/.exec(name);
    if (!match || !keys.has(match[1])) continue;
    const target = path.join(profiles_root, name);
    // Only a real directory entry directly inside firefox-profiles is removed; a symlink is unlinked, never followed.
    if (path.dirname(target) !== profiles_root) continue;
    fs.rmSync(target, { recursive: true, force: true });
    removed.push(target);
  }
  return removed;
}
