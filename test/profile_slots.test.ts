import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import {
  DEFAULT_MAX_PROFILE_SLOTS,
  choose_profile_slot,
  cmdline_uses_profile,
  inspect_profile_slot,
  parse_max_profile_slots,
  profile_slot_dir,
  release_profile_slot_claim,
} from "../src/profile-slots.js";
import { loadConfig, parseArgs } from "../src/config.js";
import { acquireInstanceLock, INSTANCE_LOCK_FILE } from "../src/instance-lock.js";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
let tmp_root: string;
const sleepers: ChildProcess[] = [];

before(() => { tmp_root = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-slots-")); });
after(() => {
  for (const s of sleepers) { try { s.kill("SIGKILL"); } catch { /* gone */ } }
  fs.rmSync(tmp_root, { recursive: true, force: true });
});

function live_pid(): number {
  const s = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"], { stdio: "ignore" });
  sleepers.push(s);
  return s.pid!;
}

function dead_pid(): number {
  const r = spawnSync(process.execPath, ["-e", ""]);
  return r.pid!;
}

function new_base(name: string): string {
  const dir = path.join(tmp_root, name);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function chromium_lock(dir: string, pid: number, host = os.hostname()): void {
  fs.mkdirSync(dir, { recursive: true });
  fs.symlinkSync(`${host}-${pid}`, path.join(dir, "SingletonLock"));
}

function firefox_lock(dir: string, pid: number): void {
  fs.mkdirSync(dir, { recursive: true });
  fs.symlinkSync(`127.0.1.1:+${pid}`, path.join(dir, "lock"));
  fs.writeFileSync(path.join(dir, ".parentlock"), "");
}

async function pick(base: string, max = DEFAULT_MAX_PROFILE_SLOTS): Promise<string> {
  const c = await choose_profile_slot(base, max);
  release_profile_slot_claim(c.dir);
  return c.dir;
}

test("BCM-CR-013: slot directories are <base>, <base>-001, <base>-002", () => {
  assert.equal(profile_slot_dir("/x/profile", 0), "/x/profile");
  assert.equal(profile_slot_dir("/x/profile", 1), "/x/profile-001");
  assert.equal(profile_slot_dir("/x/firefox-profile", 12), "/x/firefox-profile-012");
});

test("BCM-CR-013: primary profile unused (missing or idle existing folder) -> uses the base profile", async () => {
  const missing = path.join(tmp_root, "missing-profile");
  assert.equal(await pick(missing), missing);
  const idle = new_base("idle-profile");
  fs.writeFileSync(path.join(idle, "prefs.js"), "// saved companion profile");
  assert.equal(await pick(idle), idle, "an idle existing folder is reused, not abandoned");
  assert.equal(fs.readFileSync(path.join(idle, "prefs.js"), "utf8"), "// saved companion profile");
});

test("BCM-CR-013: primary locked by a live PID (Chromium SingletonLock and Firefox lock) -> falls back to -001", async () => {
  const chromium = new_base("chr-profile");
  chromium_lock(chromium, live_pid());
  assert.equal(inspect_profile_slot(chromium).held, true);
  assert.equal(await pick(chromium), chromium + "-001");

  const firefox = new_base("ff-profile");
  firefox_lock(firefox, live_pid());
  assert.equal(inspect_profile_slot(firefox).held, true);
  assert.equal(await pick(firefox), firefox + "-001");
});

test("BCM-CR-013: base and -001 locked -> falls back to -002", async () => {
  const base = new_base("two-profile");
  firefox_lock(base, live_pid());
  chromium_lock(base + "-001", live_pid());
  assert.equal(await pick(base), base + "-002");
});

test("BCM-CR-013: another live companion server lock or slot claim holds the slot; a claim of this process does not", async () => {
  const base = new_base("claim-profile");
  fs.writeFileSync(path.join(base, INSTANCE_LOCK_FILE), JSON.stringify({ pid: live_pid() }));
  assert.equal(await pick(base), base + "-001");
  const base2 = new_base("claim2-profile");
  fs.writeFileSync(path.join(base2, "browser-companion-slot-claim.json"), JSON.stringify({ pid: live_pid() }));
  assert.equal(await pick(base2), base2 + "-001");
  const base3 = new_base("claim3-profile");
  fs.writeFileSync(path.join(base3, "browser-companion-slot-claim.json"), JSON.stringify({ pid: process.pid }));
  assert.equal(await pick(base3), base3);
});

test("BCM-CR-013: stale locks (dead PID) -> reuses the slot cleanly", async () => {
  const dead = dead_pid();
  const chromium = new_base("stale-chr");
  chromium_lock(chromium, dead);
  assert.equal(inspect_profile_slot(chromium).held, false);
  assert.equal(await pick(chromium), chromium);

  const firefox = new_base("stale-ff");
  firefox_lock(firefox, dead);
  assert.equal(await pick(firefox), firefox);

  const claim = new_base("stale-claim");
  fs.writeFileSync(path.join(claim, "browser-companion-slot-claim.json"), JSON.stringify({ pid: dead }));
  fs.writeFileSync(path.join(claim, INSTANCE_LOCK_FILE), JSON.stringify({ pid: dead }));
  assert.equal(await pick(claim), claim);
});

test("BCM-CR-013: a running process whose command line names the profile holds it, but a sibling slot -001 does not", async () => {
  assert.equal(cmdline_uses_profile("/usr/bin/firefox --no-remote -profile /h/firefox-profile --remote-debugging-port 1", "/h/firefox-profile"), true);
  assert.equal(cmdline_uses_profile("/usr/bin/firefox --no-remote -profile /h/firefox-profile-001 ", "/h/firefox-profile"), false);
  assert.equal(cmdline_uses_profile("/usr/bin/brave --user-data-dir=/h/profile", "/h/profile"), true);
  assert.equal(cmdline_uses_profile("/usr/bin/brave --user-data-dir=/h/profile-001", "/h/profile"), false);

  const { argv_uses_profile_as_browser } = await import("../src/profile-slots.js");
  assert.equal(argv_uses_profile_as_browser(["/usr/bin/firefox", "--no-remote", "-profile", "/h/firefox-profile"], "/h/firefox-profile"), true);
  assert.equal(argv_uses_profile_as_browser(["/usr/bin/brave-browser", "--user-data-dir=/h/profile"], "/h/profile"), true);
  assert.equal(argv_uses_profile_as_browser(["/usr/bin/node", "test.js", "--profile", "/h/profile"], "/h/profile"), false, "non-browser node process does not match");
  assert.equal(argv_uses_profile_as_browser(["/usr/bin/firefox", "-profile", "/h/firefox-profile-001"], "/h/firefox-profile"), false, "sibling -001 does not match base");

  // AG-INC-022: a live non-browser process mentioning the profile folder must NOT mark the slot held.
  const base = new_base("proc-nonbrowser");
  const nonBrowser = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)", "--", "--user-data-dir=" + base], { stdio: "ignore" });
  sleepers.push(nonBrowser);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(inspect_profile_slot(base).held, false, "node process mentioning profile dir must NOT hold slot");
  assert.equal(await pick(base), base);
});

test("BCM-CR-013: exceeding --max-profile-slots (default 5, custom 2, and 0) -> clear error naming --max-profile-slots", async () => {
  for (const max of [DEFAULT_MAX_PROFILE_SLOTS, 2, 0]) {
    const base = new_base(`full-${max}`);
    for (let n = 0; n <= max; n++) firefox_lock(profile_slot_dir(base, n), live_pid());
    await assert.rejects(() => choose_profile_slot(base, max), (err: Error) => {
      assert.match(err.message, /All companion profile slots are in use/);
      assert.match(err.message, /--max-profile-slots/);
      assert.match(err.message, new RegExp(`currently ${max}`));
      if (max === 0) assert.match(err.message, /fallback is disabled/);
      return true;
    });
  }
  // With one more slot allowed, the next slot is used.
  const base = new_base("full-then-free");
  for (let n = 0; n <= 2; n++) firefox_lock(profile_slot_dir(base, n), live_pid());
  assert.equal(await pick(base, 3), base + "-003");
});

test("BCM-CR-013: --max-profile-slots CLI parsing and BCM_MAX_PROFILE_SLOTS env parsing", () => {
  assert.equal(loadConfig({}, {}).max_profile_slots, 5);
  assert.equal(parseArgs(["--max-profile-slots", "3"]).max_profile_slots, 3);
  assert.equal(parseArgs(["--max-profile-slots=7"]).max_profile_slots, 7);
  assert.equal(parseArgs(["--max-profile-slots", "0"]).max_profile_slots, 0);
  assert.equal(loadConfig(parseArgs(["--max-profile-slots", "2"]), { BCM_MAX_PROFILE_SLOTS: "9" }).max_profile_slots, 2, "CLI wins over env");
  assert.equal(loadConfig({}, { BCM_MAX_PROFILE_SLOTS: "9" }).max_profile_slots, 9);
  assert.equal(loadConfig({}, { BCM_MAX_PROFILE_SLOTS: "0" }).max_profile_slots, 0);
  assert.equal(parse_max_profile_slots("99"), 99);
  for (const bad of ["-1", "100", "abc", "1.5", ""]) {
    if (bad === "") continue;
    assert.throws(() => parseArgs(["--max-profile-slots", bad]), /--max-profile-slots must be a whole number 0-99/);
    assert.throws(() => loadConfig({}, { BCM_MAX_PROFILE_SLOTS: bad }), /BCM_MAX_PROFILE_SLOTS must be a whole number 0-99/);
  }
  assert.throws(() => parseArgs(["--max-profile-slots"]), /Missing value/);
  const help = spawnSync(process.execPath, [path.join(ROOT, "bin", "browser-companion-mcp"), "--help"], { encoding: "utf8" });
  assert.match(help.stdout, /--max-profile-slots <n>/);
  assert.match(help.stdout, /BCM_MAX_PROFILE_SLOTS/);
});

test("BCM-CR-013: server start with the profile held by another live companion server locks the next free slot; 0 keeps the refusal", () => {
  const base = new_base("server-profile");
  fs.writeFileSync(path.join(base, INSTANCE_LOCK_FILE), JSON.stringify({ pid: live_pid(), instance: "other" }));
  const lock = acquireInstanceLock(base, undefined, { max_profile_slots: 5 });
  assert.equal(lock.profileDir, base + "-001");
  // Another companion process finds -001 locked by the first fallback's live server and moves on to -002.
  const other = spawnSync(process.execPath, ["-e", `import(${JSON.stringify(pathToFileURL(path.join(ROOT, "dist", "src", "instance-lock.js")).href)}).then((m) => { const l = m.acquireInstanceLock(${JSON.stringify(base)}, undefined, { max_profile_slots: 5 }); console.log(l.profileDir); })`], { encoding: "utf8" });
  assert.equal(other.stdout.trim(), base + "-002", "a second fallback skips the slot the first fallback locked: " + other.stderr);
  lock.release();
  assert.throws(() => acquireInstanceLock(base, undefined, { max_profile_slots: 0 }), /already running with the profile/);
});
