/**
 * AG-INC-044: verify snap-safe Firefox test profile cleanup removes only the
 * hashed folders created for the calling test's /tmp profiles (and their
 * numbered slots), leaving unrelated profiles and the shared companion profile
 * untouched.
 */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function profile_hash(profile_dir: string): string {
  return crypto.createHash("sha256").update(path.resolve(profile_dir)).digest("hex").slice(0, 16);
}

test("AG-INC-044: remove_snap_safe_firefox_profiles removes only target /tmp hashes and slots", () => {
  const fake_home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-inc-044-home-"));
  const outside_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-inc-044-outside-"));
  const profiles_root = path.join(fake_home, "browser-companion-mcp", "firefox-profiles");
  const shared_profile = path.join(fake_home, "browser-companion-mcp", "firefox-profile");

  try {
    const test_profile = path.join("/tmp", "bcm-ag-inc-044-target-" + process.pid);
    const primary_key = profile_hash(test_profile);
    const secondary_key = profile_hash(path.join(test_profile, "browsers", "firefox"));
    const unrelated_hash = profile_hash(path.join("/tmp", "bcm-ag-inc-044-unrelated-" + process.pid));

    fs.mkdirSync(path.join(profiles_root, primary_key), { recursive: true });
    fs.mkdirSync(path.join(profiles_root, `${primary_key}-001`), { recursive: true });
    fs.mkdirSync(path.join(profiles_root, secondary_key), { recursive: true });
    fs.mkdirSync(path.join(profiles_root, unrelated_hash), { recursive: true });
    fs.mkdirSync(shared_profile, { recursive: true });
    fs.writeFileSync(path.join(shared_profile, "prefs.js"), "// operator companion profile\n");
    fs.writeFileSync(path.join(outside_dir, "keep.txt"), "keep");

    const removed = remove_snap_safe_firefox_profiles([test_profile], fake_home);
    assert.equal(removed.length, 3);
    assert.equal(fs.existsSync(path.join(profiles_root, primary_key)), false);
    assert.equal(fs.existsSync(path.join(profiles_root, `${primary_key}-001`)), false);
    assert.equal(fs.existsSync(path.join(profiles_root, secondary_key)), false);
    assert.equal(fs.existsSync(path.join(profiles_root, unrelated_hash)), true);
    assert.equal(fs.existsSync(path.join(shared_profile, "prefs.js")), true);

    // Non-/tmp paths are ignored so operator profiles under $HOME are never touched.
    const home_profile = "/var/lib/bcm-operator-profile";
    const home_key = profile_hash(home_profile);
    fs.mkdirSync(path.join(profiles_root, home_key), { recursive: true });
    const removed_home = remove_snap_safe_firefox_profiles([home_profile], fake_home);
    assert.equal(removed_home.length, 0);
    assert.equal(fs.existsSync(path.join(profiles_root, home_key)), true);
  } finally {
    fs.rmSync(fake_home, { recursive: true, force: true });
    fs.rmSync(outside_dir, { recursive: true, force: true });
  }
});
