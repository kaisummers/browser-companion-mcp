import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
import type { TestContext } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig, parseArgs, type BrowserKey } from "../src/config.js";
import { authorize_browser_path } from "../src/discovery.js";
import {
  ALLOW_WRITABLE_BROWSER_ENV,
  PROFILE_TAINT_FILE,
  capture_browser_launch_identity,
  check_browser_before_spawn,
  verify_spawned_browser,
} from "../src/browser_launch_identity.js";

const linux = { skip: process.platform !== "linux" && "Linux /proc identity verification" };
const firefox_bin = process.env.BCM_TEST_FIREFOX ?? "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
const quote = (s: string): string => "'" + s.replace(/'/g, "'\\''") + "'";

function temp(t: TestContext, base = os.tmpdir()): string {
  const dir = fs.mkdtempSync(path.join(base, "bcm-r3-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function script(file: string, body: string, interpreter = "/bin/bash"): string {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, "#!" + interpreter + "\n" + body + "\n", { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return file;
}

function set_opt_in(t: TestContext, on: boolean): void {
  const old = process.env[ALLOW_WRITABLE_BROWSER_ENV];
  if (on) process.env[ALLOW_WRITABLE_BROWSER_ENV] = "1";
  else delete process.env[ALLOW_WRITABLE_BROWSER_ENV];
  t.after(() => {
    if (old === undefined) delete process.env[ALLOW_WRITABLE_BROWSER_ENV];
    else process.env[ALLOW_WRITABLE_BROWSER_ENV] = old;
  });
}

function dead(pid: number): boolean {
  try {
    const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
    const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
    return state === "Z" || state === "X";
  } catch {
    return true;
  }
}

async function wait_dead(pid: number): Promise<void> {
  for (let i = 0; i < 200 && !dead(pid); i++) await new Promise((r) => setTimeout(r, 10));
}

function kill(pid: number | undefined): void {
  if (!pid) return;
  try { process.kill(pid, "SIGKILL"); } catch { /* already stopped */ }
}

async function free_port(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") return reject(new Error("No test port"));
      server.close(() => resolve(address.port));
    });
  });
}

async function companion_for(t: TestContext, browser: string, profile: string, direct = false, detect?: () => never[] | unknown[]): Promise<Companion> {
  const companion = new Companion(loadConfig({
    browser,
    profileDir: profile,
    headless: true,
    port: 0,
    ...(direct ? { cdpPort: await free_port() } : {}),
    max_profile_slots: 0,
    allowedBrowsers: "all",
  }), detect ? { detectBrowsers: detect as never } : {});
  t.after(async () => {
    await companion.stop().catch(() => {});
    await companion.disconnectAll().catch(() => {});
  });
  return companion;
}

// ---------- L1: family from the full canonical path ----------

test("configured browser family comes from the full realpath, keeping the chromium directory rule", async (t) => {
  set_opt_in(t, true);
  const dir = temp(t);
  const chromium = script(path.join(dir, "chromium", "chrome"), "exit 0");
  assert.equal(authorize_browser_path(chromium, chromium, ["chromium"], []), fs.realpathSync.native(chromium));
  assert.throws(() => authorize_browser_path(chromium, chromium, ["chrome"], []), /Browser "chromium" is not allowed/);

  // The configured symlink's own name does not decide the family.
  const firefox = script(path.join(dir, "other", "firefox"), "exit 0");
  const misleading = path.join(dir, "google-chrome");
  fs.symlinkSync(firefox, misleading);
  assert.throws(() => authorize_browser_path(misleading, misleading, ["chrome"], []), /Browser "firefox" is not allowed/);
  assert.equal(authorize_browser_path(misleading, misleading, ["firefox"], []), fs.realpathSync.native(firefox));
});

// ---------- (a) writable binary or directory refusal ----------

test("a browser this user can modify is refused at authorization and before spawn", linux, async (t) => {
  set_opt_in(t, false);
  const dir = temp(t);
  const writable = script(path.join(dir, "chrome"), "exit 0");
  assert.throws(() => capture_browser_launch_identity(writable), /can be modified by this user.*--allow-writable-browser/);
  assert.throws(() => authorize_browser_path(writable, writable, ["chrome"], []), /can be modified by this user/);

  set_opt_in(t, true);
  const identity = capture_browser_launch_identity(writable);
  set_opt_in(t, false);
  assert.throws(() => check_browser_before_spawn(identity, identity.path), /executable identity changed/);

  // A root-owned file inside a directory this user can modify is refused too.
  const root_owned = "/usr/bin/env";
  const link_dir = path.join(dir, "copy");
  fs.mkdirSync(link_dir);
  const copied = path.join(link_dir, "env");
  fs.copyFileSync(root_owned, copied);
  assert.throws(() => capture_browser_launch_identity(copied), /can be modified by this user/);
});

test("the writable-browser opt-in allows a user-writable browser, by CLI tack or env", linux, async (t) => {
  set_opt_in(t, false);
  const dir = temp(t);
  const writable = script(path.join(dir, "approved", "chrome"), "/bin/sleep 0.5\nexit 0");
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, writable, profile, true);
  await assert.rejects(companion.launch({ browser: writable }), /can be modified by this user/);

  set_opt_in(t, true);
  await assert.rejects(companion.launch({ browser: writable }), /Browser exited during startup/);

  set_opt_in(t, false);
  assert.equal(parseArgs(["--allow-writable-browser"]).allow_writable_browser, true);
  loadConfig(parseArgs(["--allow-writable-browser"]), process.env);
  assert.equal(process.env[ALLOW_WRITABLE_BROWSER_ENV], "1");
  await assert.rejects(companion.launch({ browser: writable }), /Browser exited during startup/);
});

test("root-owned system binaries pass the writable check without the opt-in", linux, async (t) => {
  set_opt_in(t, false);
  const identity = capture_browser_launch_identity("/usr/bin/env");
  check_browser_before_spawn(identity, identity.path);
  if (fs.existsSync("/usr/bin/google-chrome")) {
    const chrome = capture_browser_launch_identity("/usr/bin/google-chrome");
    check_browser_before_spawn(chrome, chrome.path);
  }
});

// ---------- L2: identity on every launch path ----------

/** Swap the configured file for an unapproved script inside the spawn call, in this process or a holder child. */
function swap_at_spawn(t: TestContext, approved: string, unapproved: string, direct: boolean, dir: string): () => void {
  const old_preload = process.env.NODE_OPTIONS;
  let original: typeof cp.spawn | undefined;
  if (direct) {
    original = cp.spawn;
    const base = original;
    cp.spawn = ((file: string, ...rest: unknown[]) => {
      if (file === approved && !fs.existsSync(approved + ".r3-backup")) {
        fs.renameSync(approved, approved + ".r3-backup");
        fs.linkSync(unapproved, approved);
      }
      return (base as (...args: unknown[]) => cp.ChildProcess)(file, ...rest);
    }) as typeof cp.spawn;
    syncBuiltinESMExports();
  } else {
    const preload = path.join(dir, "r3-swap.cjs");
    fs.writeFileSync(preload, [
      "const fs=require('node:fs'),cp=require('node:child_process');",
      "const original=cp.spawn;",
      "const approved=" + JSON.stringify(approved) + ",other=" + JSON.stringify(unapproved) + ";",
      "cp.spawn=function(file,...rest){",
      "if(file===approved&&!fs.existsSync(approved+'.r3-backup')){fs.renameSync(approved,approved+'.r3-backup');fs.linkSync(other,approved);}",
      "return original.call(this,file,...rest);",
      "};",
      "require('node:module').syncBuiltinESMExports();",
    ].join("\n"));
    process.env.NODE_OPTIONS = [old_preload, "--require=" + preload].filter(Boolean).join(" ");
  }
  return () => {
    if (original) {
      cp.spawn = original;
      syncBuiltinESMExports();
    } else {
      if (old_preload === undefined) delete process.env.NODE_OPTIONS;
      else process.env.NODE_OPTIONS = old_preload;
    }
    if (fs.existsSync(approved + ".r3-backup")) {
      fs.unlinkSync(approved);
      fs.renameSync(approved + ".r3-backup", approved);
    }
  };
}

for (const direct of [true, false]) {
  const mode = direct ? "direct" : "holder";
  for (const how of ["default", "primary key"] as const) {
    test("launch_browser " + how + " verifies identity in the " + mode + " path", linux, async (t) => {
      set_opt_in(t, true);
      const dir = temp(t);
      const ran = path.join(dir, "unapproved-ran");
      const approved = script(path.join(dir, "approved", "chrome"), "/bin/sleep 0.5\nexit 0");
      const unapproved = script(path.join(dir, "unapproved", "chrome"), ": > " + quote(ran) + "\n/bin/sleep 20\n", "/bin/dash");
      const companion = await companion_for(t, approved, path.join(dir, "profile"), direct);
      const restore = swap_at_spawn(t, fs.realpathSync.native(approved), unapproved, direct, dir);
      try {
        const opts = how === "default" ? {} : { browser: "chrome" };
        await assert.rejects(companion.launch(opts), /executable identity changed/);
        assert.equal(companion.browser.readMarker(), undefined);
      } finally {
        restore();
      }
    });
  }
}

test("secondary launch_browser by key verifies identity", { ...linux, timeout: 60_000 }, async (t) => {
  set_opt_in(t, true);
  if (!fs.existsSync("/usr/bin/google-chrome") || !fs.existsSync(firefox_bin)) {
    t.skip("needs system Chrome and the test Firefox");
    return;
  }
  const dir = temp(t);
  const ran = path.join(dir, "unapproved-ran");
  // A user-writable copy of the Firefox install directory, so firefox-bin can be swapped.
  const ff_dir = path.join(dir, "firefox");
  fs.cpSync(path.dirname(fs.realpathSync.native(firefox_bin)), ff_dir, { recursive: true, verbatimSymlinks: true });
  const ff_bin = path.join(ff_dir, "firefox-bin");
  const unapproved = script(path.join(dir, "unapproved", "firefox-bin"), ": > " + quote(ran) + "\n/bin/sleep 20\n", "/bin/dash");
  const companion = await companion_for(t, "/usr/bin/google-chrome", path.join(dir, "profile"), false, () => [
    { browser: "chrome" as BrowserKey, installed: true, executablePath: "/usr/bin/google-chrome" },
    { browser: "firefox" as BrowserKey, installed: true, executablePath: path.join(ff_dir, "firefox") },
  ]);
  const restore = swap_at_spawn(t, fs.realpathSync.native(ff_bin), unapproved, false, dir);
  try {
    // firefox-bin is started through its checked open fd, so a swap at spawn leaves the checked file running.
    const result = await companion.launch({ browser: "firefox" }).catch((err: Error) => err);
    if (result instanceof Error) assert.match(result.message, /executable identity changed/);
    else assert.equal(fs.readlinkSync("/proc/" + String(result.pid) + "/exe"), fs.realpathSync.native(ff_bin));
    assert.equal(fs.existsSync(ran), false, "the swapped firefox-bin never ran");
  } finally {
    restore();
  }
});

// ---------- Firefox handoff: firefox-bin swap ----------

test("a swapped firefox-bin is refused or killed and never runs", { ...linux, timeout: 60_000 }, async (t) => {
  set_opt_in(t, true);
  if (!fs.existsSync(firefox_bin)) {
    t.skip("test Firefox missing");
    return;
  }
  const dir = temp(t);
  const ran = path.join(dir, "unapproved-ran");
  const ff_dir = path.join(dir, "firefox");
  fs.cpSync(path.dirname(fs.realpathSync.native(firefox_bin)), ff_dir, { recursive: true, verbatimSymlinks: true });
  const launcher = path.join(ff_dir, "firefox");
  const ff_bin = fs.realpathSync.native(path.join(ff_dir, "firefox-bin"));
  const unapproved = script(path.join(dir, "unapproved", "firefox-bin"), "echo $$ >> " + quote(ran) + "\n/bin/sleep 20\n", "/bin/dash");
  const identity = capture_browser_launch_identity(launcher);
  assert.equal(identity.direct_exec?.path, ff_bin);

  // Replaced before spawn: refused by the pre-spawn check of firefox-bin.
  fs.renameSync(ff_bin, ff_bin + ".orig");
  fs.linkSync(unapproved, ff_bin);
  assert.throws(() => check_browser_before_spawn(identity, ff_bin), /executable identity changed/);
  fs.unlinkSync(ff_bin);
  fs.renameSync(ff_bin + ".orig", ff_bin);

  const companion = await companion_for(t, launcher, path.join(dir, "profile"));
  const restore = swap_at_spawn(t, ff_bin, unapproved, false, dir);
  try {
    // firefox-bin is started through its checked open fd, so a swap at spawn leaves the checked file running.
    const result = await companion.launch({ browser: launcher }).catch((err: Error) => err);
    if (result instanceof Error) assert.match(result.message, /executable identity changed/);
    else assert.equal(fs.readlinkSync("/proc/" + companion.browser.readMarker()!.pid + "/exe"), ff_bin);
  } finally {
    restore();
  }
  const ran_pids = fs.existsSync(ran) ? fs.readFileSync(ran, "utf8").trim().split("\n").filter(Boolean).map(Number) : [];
  for (const pid of ran_pids) await wait_dead(pid);
  const survivors = ran_pids.filter((pid) => !dead(pid));
  t.diagnostic(JSON.stringify({ unapproved_firefox_bin_runs: ran_pids.length, survivors: survivors.length }));
  assert.equal(ran_pids.length, 0, "the swapped firefox-bin never ran");
  assert.deepEqual(survivors, []);
});

// ---------- (d) process-tree containment ----------

test("a mismatch kill leaves no setsid or double-fork descendant", linux, async (t) => {
  set_opt_in(t, true);
  const dir = temp(t);
  const pids_file = path.join(dir, "descendants");
  const approved = path.join(dir, "chrome");
  fs.copyFileSync("/bin/sleep", approved);
  const identity = capture_browser_launch_identity(approved);
  const evil = script(path.join(dir, "evil"), [
    "setsid /bin/sleep 60 >/dev/null 2>&1 &",
    "echo $! >> " + quote(pids_file),
    "( /bin/sleep 60 >/dev/null 2>&1 & echo $! >> " + quote(pids_file) + " )",
    "( setsid /bin/sleep 60 >/dev/null 2>&1 & echo $! >> " + quote(pids_file) + " ) &",
    "/bin/sleep 60",
  ].join("\n"), "/bin/dash");
  identity.launch_token = "r3" + Math.random().toString(16).slice(2);
  const child = cp.spawn(evil, [], {
    detached: true,
    stdio: "ignore",
    env: { ...process.env, BCM_BROWSER_LAUNCH_TOKEN: identity.launch_token },
  });
  const recorded: number[] = [];
  try {
    for (let i = 0; i < 200; i++) {
      if (fs.existsSync(pids_file)) {
        recorded.splice(0, recorded.length, ...fs.readFileSync(pids_file, "utf8").trim().split("\n").filter(Boolean).map(Number));
      }
      if (recorded.length >= 3) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    // Let the intermediate double-fork parents exit so the grandchildren are reparented.
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(recorded.length, 3);
    assert.throws(() => verify_spawned_browser(child.pid!, identity), /executable identity changed/);
    for (const pid of recorded) await wait_dead(pid);
    const survivors = recorded.filter((pid) => !dead(pid));
    t.diagnostic(JSON.stringify({ descendants: recorded, survivors: survivors.length }));
    assert.deepEqual(survivors, []);
    await wait_dead(child.pid!);
    assert.equal(dead(child.pid!), true);
  } finally {
    kill(child.pid);
    for (const pid of recorded) kill(pid);
  }
});

// ---------- (b) profile taint after a mismatch kill ----------

test("a mismatch kill deletes a temp profile", linux, async (t) => {
  set_opt_in(t, true);
  const dir = temp(t);
  const approved = script(path.join(dir, "approved", "chrome"), "/bin/sleep 0.5\nexit 0");
  const unapproved = script(path.join(dir, "unapproved", "chrome"), "/bin/sleep 20\n", "/bin/dash");
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, approved, profile, true);
  const restore = swap_at_spawn(t, fs.realpathSync.native(approved), unapproved, true, dir);
  try {
    await assert.rejects(companion.launch({ browser: approved }), /executable identity changed.*temporary profile.*deleted/);
  } finally {
    restore();
  }
  assert.equal(fs.existsSync(profile), false);
});

test("a mismatch kill taints a persistent profile and later launches refuse it", linux, async (t) => {
  set_opt_in(t, true);
  const base = "/workspace";
  const dir = temp(t, base);
  const approved = script(path.join(dir, "approved", "chrome"), "/bin/sleep 0.5\nexit 0");
  const unapproved = script(path.join(dir, "unapproved", "chrome"), "/bin/sleep 20\n", "/bin/dash");
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, approved, profile, true);
  const restore = swap_at_spawn(t, fs.realpathSync.native(approved), unapproved, true, dir);
  try {
    await assert.rejects(companion.launch({ browser: approved }), /may have been exposed and is now tainted/);
  } finally {
    restore();
  }
  assert.equal(fs.existsSync(path.join(profile, PROFILE_TAINT_FILE)), true);
  await assert.rejects(companion.launch({ browser: approved }), /is tainted.*will not be reused/);
  fs.rmSync(path.join(profile, PROFILE_TAINT_FILE));
  await assert.rejects(companion.launch({ browser: approved }), /Browser exited during startup/);
});
