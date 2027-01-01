import "./enable_writable_browser_for_tests.js";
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
  browser_spawn_path,
  check_browser_before_spawn,
  open_checked_browser,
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



function compile_c(dir: string, name: string, source: string): string {
  const src = path.join(dir, name + ".c");
  const bin = path.join(dir, name);
  fs.writeFileSync(src, source);
  cp.execFileSync("gcc", ["-O2", "-o", bin, src]);
  fs.chmodSync(bin, 0o755);
  return bin;
}

const exec_sleep_source = `#include <unistd.h>
int main(void) {
  execl("/bin/sleep", "sleep", "60", (char *)0);
  return 1;
}
`;

const survivor_source = `#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
  const char *pids = getenv("BCM_SURVIVOR_PIDS");
  pid_t a = fork();
  if (a == 0) { setsid(); execl("/bin/sleep", "sleep", "60", (char *)0); _exit(1); }
  pid_t b = fork();
  if (b == 0) {
    pid_t g = fork();
    if (g == 0) { setsid(); execl("/bin/sleep", "sleep", "60", (char *)0); _exit(1); }
    if (pids) { FILE *f = fopen(pids, "a"); if (f) { fprintf(f, "%d\\n", g); fclose(f); } }
    _exit(0);
  }
  if (pids) { FILE *f = fopen(pids, "a"); if (f) { fprintf(f, "%d\\n%d\\n", a, b); fclose(f); } }
  execl("/bin/sleep", "sleep", "60", (char *)0);
  return 1;
}
`;

function elf_copy(file: string, source = "/bin/sleep"): string {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.copyFileSync(source, file);
  fs.chmodSync(file, 0o755);
  return file;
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
  const chromium = elf_copy(path.join(dir, "chromium", "chrome"));
  assert.equal(authorize_browser_path(chromium, chromium, ["chromium"], []), fs.realpathSync.native(chromium));
  assert.throws(() => authorize_browser_path(chromium, chromium, ["chrome"], []), /Browser "chromium" is not allowed/);

  // The configured symlink's own name does not decide the family.
  const firefox = elf_copy(path.join(dir, "other", "firefox"));
  const misleading = path.join(dir, "google-chrome");
  fs.symlinkSync(firefox, misleading);
  assert.throws(() => authorize_browser_path(misleading, misleading, ["chrome"], []), /Browser "firefox" is not allowed/);
  assert.throws(() => authorize_browser_path(misleading, misleading, ["firefox"], []), /symlink this user can replace/);
  assert.equal(authorize_browser_path(firefox, firefox, ["firefox"], []), fs.realpathSync.native(firefox));
});

// ---------- (a) writable binary or directory refusal ----------

test("a browser this user can modify is refused at authorization and before spawn", linux, async (t) => {
  set_opt_in(t, false);
  const dir = temp(t);
  const writable = elf_copy(path.join(dir, "chrome"));
  assert.throws(() => capture_browser_launch_identity(writable), /can be modified by this user\. Writable browsers are not supported in beta\.1/);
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

test("the test-only writable-browser opt-in allows a user-writable browser, by CLI tack or env", linux, async (t) => {
  set_opt_in(t, false);
  const dir = temp(t);
  const writable = elf_copy(path.join(dir, "approved", "chrome"));
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, writable, profile, true);
  await assert.rejects(companion.launch({ browser: writable }), /can be modified by this user/);

  set_opt_in(t, true);
  await assert.rejects(companion.launch({ browser: writable }), /Browser exited during startup|executable identity changed/);

  set_opt_in(t, false);
  assert.equal(parseArgs(["--allow-writable-browser"]).allow_writable_browser, true);
  loadConfig(parseArgs(["--allow-writable-browser"]), process.env);
  assert.equal(process.env[ALLOW_WRITABLE_BROWSER_ENV], "1");
  await assert.rejects(companion.launch({ browser: writable }), /Browser exited during startup|executable identity changed/);
});

test("root-owned system binaries pass the writable check without the opt-in", linux, async (t) => {
  set_opt_in(t, false);
  const identity = capture_browser_launch_identity("/usr/bin/env");
  check_browser_before_spawn(identity, identity.path);
  if (fs.existsSync("/usr/bin/google-chrome")) {
    const chrome = capture_browser_launch_identity("/usr/bin/google-chrome");
    // The launcher script is skipped; the checked spawn path is the adjacent Chrome binary.
    assert.equal(chrome.direct_exec?.path, fs.realpathSync.native("/opt/google/chrome/chrome"));
    check_browser_before_spawn(chrome, browser_spawn_path(chrome));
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
      if ((file === approved || file.startsWith("/proc/self/fd/")) && !fs.existsSync(approved + ".r3-backup")) {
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
      "if((file===approved||String(file).startsWith('/proc/self/fd/'))&&!fs.existsSync(approved+'.r3-backup')){fs.renameSync(approved,approved+'.r3-backup');fs.linkSync(other,approved);}",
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
      const approved = elf_copy(path.join(dir, "approved", "chrome"));
      const unapproved = script(path.join(dir, "unapproved", "chrome"), ": > " + quote(ran) + "\n/bin/sleep 20\n", "/bin/dash");
      const companion = await companion_for(t, approved, path.join(dir, "profile"), direct);
      const restore = swap_at_spawn(t, fs.realpathSync.native(approved), unapproved, direct, dir);
      try {
        const opts = how === "default" ? {} : { browser: "chrome" };
        await assert.rejects(companion.launch(opts), /executable identity changed|Browser exited during startup|Timed out waiting for the browser/);
        assert.equal(fs.existsSync(ran), false, "the unapproved content never ran");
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
    else assert.ok([fs.realpathSync.native(ff_bin), fs.realpathSync.native(ff_bin) + ".r3-backup"].includes(fs.readlinkSync("/proc/" + String(result.pid) + "/exe")), "the checked firefox-bin is what ran");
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
    else assert.ok([ff_bin, ff_bin + ".r3-backup"].includes(fs.readlinkSync("/proc/" + companion.browser.readMarker()!.pid + "/exe")), "the checked firefox-bin is what ran");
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

test("a mismatch kill stops connected setsid children and token-carrying double-fork descendants", linux, async (t) => {
  set_opt_in(t, true);
  const dir = temp(t);
  const pids_file = path.join(dir, "descendants");
  const approved = compile_c(dir, "chrome", survivor_source);
  const identity = capture_browser_launch_identity(approved);
  assert.equal(identity.script_sha256, undefined);
  identity.launch_token = "r4" + Math.random().toString(16).slice(2);
  const checked = open_checked_browser(identity, identity.path, 3);
  assert.ok(checked.fd !== undefined, "allowed ELF starts through the checked fd");
  const child = cp.spawn(checked.command, [], {
    detached: true,
    stdio: ["ignore", "ignore", "ignore", checked.fd],
    env: { ...process.env, BCM_BROWSER_LAUNCH_TOKEN: identity.launch_token, BCM_SURVIVOR_PIDS: pids_file },
  });
  fs.closeSync(checked.fd!);
  const recorded: number[] = [];
  try {
    for (let i = 0; i < 300; i++) {
      if (fs.existsSync(pids_file)) {
        recorded.splice(0, recorded.length, ...fs.readFileSync(pids_file, "utf8").trim().split("\n").filter(Boolean).map(Number));
      }
      if (recorded.length >= 3) break;
      await new Promise((r) => setTimeout(r, 10));
    }
    await new Promise((r) => setTimeout(r, 250));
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
  const approved = compile_c(dir, "chrome", exec_sleep_source);
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, approved, profile, true);
  await assert.rejects(companion.launch({ browser: approved }), /executable identity changed.*temporary profile.*deleted/);
  assert.equal(fs.existsSync(profile), false);
});

test("a mismatch kill taints a persistent profile and later launches refuse it", linux, async (t) => {
  set_opt_in(t, true);
  const dir = temp(t);
  // The files live in the system temp folder; only the profile classification treats this profile as persistent.
  const identity_for_tests = await import("../src/browser_launch_identity.js") as Record<string, unknown>;
  const set_persistent = identity_for_tests.set_persistent_profile_for_tests as (profile: string | undefined) => void;
  set_persistent(path.join(dir, "profile"));
  t.after(() => {
    set_persistent(undefined);
  });
  const approved = compile_c(dir, "chrome", exec_sleep_source);
  const profile = path.join(dir, "profile");
  const companion = await companion_for(t, approved, profile, true);
  await assert.rejects(companion.launch({ browser: approved }), /may have been exposed and is now tainted/);
  assert.equal(fs.existsSync(path.join(profile, PROFILE_TAINT_FILE)), true);
  await assert.rejects(companion.launch({ browser: approved }), /is tainted.*will not be reused/);
  fs.rmSync(path.join(profile, PROFILE_TAINT_FILE));
  fs.unlinkSync(approved);
  elf_copy(approved);
  await assert.rejects(companion.launch({ browser: approved }), /Browser exited during startup/);
});
