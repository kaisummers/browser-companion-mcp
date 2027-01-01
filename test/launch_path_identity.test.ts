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
import { loadConfig, type BrowserKey } from "../src/config.js";
import { authorize_browser_path, browserKeyFromBinary } from "../src/discovery.js";
import {
  capture_browser_launch_identity,
  check_browser_before_spawn,
  is_browser_identity_error,
  verify_spawned_browser,
  type BrowserLaunchIdentity,
} from "../src/browser_launch_identity.js";

// These tests launch user-writable temporary browsers, which needs the operator opt-in.
process.env.BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER = "1";
const linux = { skip: process.platform !== "linux" && "Linux /proc identity verification" };

const marker_elf_source = `#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <limits.h>
int main(void) {
  char exe[PATH_MAX];
  ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
  if (n < 0) return 1;
  exe[n] = 0;
  char marker[PATH_MAX + 8];
  snprintf(marker, sizeof(marker), "%s.ran", exe);
  FILE *f = fopen(marker, "a");
  if (f) { fprintf(f, "%d\\n%s\\n", getpid(), exe); fclose(f); }
  sleep(1);
  return 0;
}
`;
let marker_elf: string | undefined;
function elf_copy(file: string): string {
  if (!marker_elf) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-marker-elf-"));
    const src = path.join(dir, "marker.c");
    marker_elf = path.join(dir, "marker");
    fs.writeFileSync(src, marker_elf_source);
    cp.execFileSync("gcc", ["-O2", "-o", marker_elf, src]);
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.copyFileSync(marker_elf, file);
  fs.chmodSync(file, 0o755);
  return file;
}

const quote = (s: string): string => "'" + s.replace(/'/g, "'\\''") + "'";

function temp(t: TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-h1-test-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function script(file: string, body: string, interpreter = "/bin/bash"): string {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, "#!" + interpreter + "\n" + body + "\n", { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return file;
}

async function free_port(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close();
        reject(new Error("No test port"));
        return;
      }
      server.close(() => resolve(address.port));
    });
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
  for (let i = 0; i < 100 && !dead(pid); i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(dead(pid), true, "process " + pid + " should be stopped");
}

function kill(pid: number | undefined): void {
  if (!pid) return;
  try { process.kill(-pid, "SIGKILL"); } catch { /* already stopped */ }
}

async function fixture(t: TestContext, direct = false, real?: string) {
  const dir = temp(t);
  const executed = path.join(dir, "approved-executed");
  const unapproved_marker = path.join(dir, "unapproved-executed");
  const approved = path.join(dir, "approved", "chrome");
  elf_copy(approved);
  const unapproved = elf_copy(path.join(dir, "unapproved", "chrome"));
  const target = real ?? approved;
  const alias = path.join(dir, "browser-alias");
  fs.symlinkSync(target, alias);
  const profile = path.join(dir, "profile");
  const config = loadConfig({
    browser: target,
    profileDir: profile,
    headless: true,
    port: 0,
    ...(direct ? { cdpPort: await free_port() } : {}),
    max_profile_slots: 0,
    allowedBrowsers: "all",
  });
  const companion = new Companion(config, { detectBrowsers: () => [] });
  const pids: number[] = [];
  t.after(async () => {
    await companion.stop().catch(() => {});
    await companion.disconnectAll().catch(() => {});
    for (const pid of pids) kill(pid);
  });

  const replace_file = (): (() => void) => {
    const backup = approved + ".backup";
    fs.renameSync(approved, backup);
    fs.linkSync(unapproved, approved);
    return () => {
      fs.unlinkSync(approved);
      fs.renameSync(backup, approved);
    };
  };
  return { dir, executed, unapproved_marker, approved, unapproved, alias, companion, pids, replace_file };
}

function after_authorization(companion: Companion, action: () => void): string[] {
  const manager = companion.browser;
  const original = manager.launch.bind(manager);
  const paths: string[] = [];
  Object.assign(manager, {
    launch: async (opts: Parameters<typeof manager.launch>[0] = {}) => {
      if (opts.browserBin) paths.push(opts.browserBin);
      action();
      return await original(opts);
    },
  });
  return paths;
}

function observe_spawn(
  t: TestContext,
  approved: string,
  before?: () => (() => void) | void,
): { paths: string[]; pids: number[] } {
  const original = cp.spawn;
  const observed = { paths: [] as string[], pids: [] as number[] };
  cp.spawn = ((file: string, ...rest: unknown[]) => {
    if (file !== approved && !file.startsWith('/proc/self/fd/')) return (original as (...args: unknown[]) => cp.ChildProcess)(file, ...rest);
    observed.paths.push(file);
    const restore = before?.();
    try {
      const child = (original as (...args: unknown[]) => cp.ChildProcess)(file, ...rest);
      if (child.pid) observed.pids.push(child.pid);
      return child;
    } finally {
      if (restore) restore();
    }
  }) as typeof cp.spawn;
  syncBuiltinESMExports();
  t.after(() => {
    cp.spawn = original;
    syncBuiltinESMExports();
    for (const pid of observed.pids) kill(pid);
  });
  return observed;
}

test("launch_browser refuses a user-controlled symlink, even if it points at the authorized ELF", linux, async (t) => {
  const f = await fixture(t, true);
  await assert.rejects(f.companion.launch({ browser: f.alias }), /symlink this user can replace.*--browser/);
  assert.equal(fs.existsSync(f.approved + ".ran"), false);
  assert.equal(fs.existsSync(f.unapproved + ".ran"), false);
  await assert.rejects(f.companion.launch({ browser: f.approved }), /Browser exited during startup/);
  assert.equal(fs.existsSync(f.approved + ".ran"), true);
});

for (const direct of [true, false]) {
  const mode = direct ? "direct" : "holder";
  test("launch_browser refuses a replaced authorized file before " + mode + " spawn", linux, async (t) => {
    const f = await fixture(t, direct);
    let restore: (() => void) | undefined;
    after_authorization(f.companion, () => { restore = f.replace_file(); });
    try {
      await assert.rejects(f.companion.launch({ browser: f.approved }), /executable identity changed|Browser exited during startup|Timed out waiting for the browser/);
      assert.equal(fs.existsSync(f.approved + ".ran"), false);
      assert.equal(fs.existsSync(f.unapproved + ".ran"), false);
    } finally {
      restore?.();
    }
  });

  test("launch_browser kills a replacement spawned during the " + mode + " exec window", linux, async (t) => {
    const f = await fixture(t, direct);
    const pid_file = path.join(f.dir, "spawned-pid");
    let observed: ReturnType<typeof observe_spawn> | undefined;
    const old_preload = process.env.NODE_OPTIONS;
    let restore: (() => void) | undefined;
    // Keep the replacement in place: a script interpreter opens the script path after exec.
    if (direct) {
      observed = observe_spawn(t, f.approved, () => { restore = f.replace_file(); });
    } else {
      const preload = path.join(f.dir, "swap.cjs");
      fs.writeFileSync(preload, [
        "const fs=require('node:fs'),cp=require('node:child_process');",
        "const original=cp.spawn;",
        "const approved=" + JSON.stringify(f.approved) + ",other=" + JSON.stringify(f.unapproved) + ";",
        "cp.spawn=function(file,...rest){",
        "if(file!==approved&&!String(file).startsWith('/proc/self/fd/'))return original.call(this,file,...rest);",
        "fs.renameSync(approved,approved+'.backup');fs.linkSync(other,approved);",
        "const child=original.call(this,file,...rest);fs.writeFileSync(" + JSON.stringify(pid_file) + ",String(child.pid));return child;",
        "};",
        "require('node:module').syncBuiltinESMExports();",
      ].join("\n"));
      // NODE_OPTIONS applies to child holders; the parent process has already started.
      process.env.NODE_OPTIONS = [old_preload, "--require=" + preload].filter(Boolean).join(" ");
    }
    try {
      await assert.rejects(f.companion.launch({ browser: f.approved }), /executable identity changed|Browser exited during startup|Timed out waiting for the browser/);
      assert.equal(fs.existsSync(f.unapproved + ".ran"), false, "the unapproved content never ran");
    } finally {
      restore?.();
      if (!direct) {
        if (fs.existsSync(f.approved + ".backup")) {
          fs.unlinkSync(f.approved);
          fs.renameSync(f.approved + ".backup", f.approved);
        }
        if (old_preload === undefined) delete process.env.NODE_OPTIONS;
        else process.env.NODE_OPTIONS = old_preload;
        if (fs.existsSync(pid_file)) kill(Number(fs.readFileSync(pid_file, "utf8")));
      }
    }
  });
}

test("launch_browser tells the operator to configure an undetected browser with --browser", async (t) => {
  const f = await fixture(t);
  const external = script(path.join(f.dir, "external", "firefox"), "exit 0");
  f.companion.config.allowedBrowsers = ["chrome", "firefox"];
  await assert.rejects(f.companion.launch({ browser: external }), /not permitted.*--browser <path>.*BROWSER_COMPANION_BIN/);
});

test("configured browser family comes from the realpath basename", async (t) => {
  const f = await fixture(t);
  const captured: BrowserLaunchIdentity[] = [];
  assert.equal(
    authorize_browser_path(f.approved, f.approved, ["chrome"], [], (identity) => captured.push(identity)),
    f.approved,
  );
  assert.equal(captured[0]?.path, f.approved);
  assert.throws(() => authorize_browser_path(f.alias, f.alias, ["chrome"], []), /symlink this user can replace/);

  const firefox = elf_copy(path.join(f.dir, "other", "firefox"));
  const misleading = path.join(f.dir, "google-chrome");
  fs.symlinkSync(firefox, misleading);
  assert.throws(() => authorize_browser_path(misleading, misleading, ["chrome"], []), /Browser "firefox" is not allowed/);
});

test("shell wrapper verification accepts its interpreter and recorded target only", linux, async (t) => {
  const dir = temp(t);
  const native = path.join(dir, "native");
  fs.copyFileSync("/bin/sleep", native);
  fs.chmodSync(native, 0o755);
  const wrapper = script(path.join(dir, "chrome"), 'HERE="$(dirname "$0")"\nexec -a "$0" "$HERE/native" "$@"');
  const env_wrapper = script(path.join(dir, "env-wrapper"), "/bin/sleep 20\nexit 0", "/usr/bin/env bash");
  const plain = script(path.join(dir, "plain"), "/bin/sleep 20\nexit 0");

  // With the opt-in, wrapper scripts are refused. The opt-in only allows a writable real ELF binary.
  for (const file of [wrapper, env_wrapper, plain]) {
    assert.throws(() => capture_browser_launch_identity(file), /wrapper scripts are refused.*--browser/);
  }
  const identity = capture_browser_launch_identity(native);
  const other = script(path.join(dir, "other"), "/bin/sleep 20\nexit 0");
  const child = cp.spawn(other, [], { detached: true, stdio: "ignore" });
  try {
    assert.ok(child.pid);
    assert.throws(() => verify_spawned_browser(child.pid!, identity), /executable identity changed/);
    await wait_dead(child.pid!);
  } finally {
    kill(child.pid);
  }
});

test("1000 concurrent executable swaps never send commands to an unapproved process", { ...linux, timeout: 120_000 }, async (t) => {
  const dir = temp(t);
  const markers = path.join(dir, "markers");
  fs.mkdirSync(markers);
  const approved = path.join(dir, "chrome");
  const approved_store = path.join(dir, "approved-store");
  const unapproved = path.join(dir, "unapproved");
  fs.copyFileSync("/bin/sleep", approved);
  fs.chmodSync(approved, 0o755);
  fs.linkSync(approved, approved_store);
  // dash's read builtin keeps this unapproved script alive without replacing its process image.
  const fifo = path.join(dir, "fifo");
  cp.execFileSync("mkfifo", [fifo]);
  script(unapproved, ': > ' + quote(markers) + '/"$$"\nread -r line < ' + quote(fifo) + '\n:', "/bin/dash");

  const identity = capture_browser_launch_identity(approved);
  const swapper_code = [
    "import fs from 'node:fs';",
    "const [target,good,bad]=process.argv.slice(1);",
    "let n=0;",
    "process.stdout.write('ready\\n');",
    "function swap(){",
    "const tmp=target+'.swap';",
    "try{fs.unlinkSync(tmp);}catch{}",
    "fs.linkSync(n++%2===0?bad:good,tmp);",
    "fs.renameSync(tmp,target);",
    "try{fs.unlinkSync(tmp);}catch{}",
    "setImmediate(swap);",
    "}",
    "setImmediate(swap);",
  ].join("\n");
  const swapper = cp.spawn(process.execPath, ["--input-type=module", "-e", swapper_code, approved, approved_store, unapproved], {
    detached: true,
    stdio: ["ignore", "pipe", "inherit"],
  });

  const rejected = new Set<number>();
  const verified = new Set<number>();
  let attempts = 0;
  let refused_before_spawn = 0;
  let spawn_errors = 0;
  let commands = 0;
  let unapproved_commands = 0;

  const set_file = (source: string): void => {
    const tmp = approved + ".parent-" + process.pid;
    fs.linkSync(source, tmp);
    fs.renameSync(tmp, approved);
    fs.rmSync(tmp, { force: true });
  };

  try {
    await new Promise<void>((resolve, reject) => {
      swapper.stdout!.once("data", () => resolve());
      swapper.once("error", reject);
      swapper.once("exit", () => reject(new Error("swapper exited early")));
    });

    for (let i = 0; i < 1000; i++) {
      attempts++;
      // Every fifth attempt deterministically replaces the file in the remaining pre-exec window
      // and restores the approved file before the post-spawn check.
      const forced = i % 5 === 0;
      if (forced) {
        process.kill(swapper.pid!, "SIGSTOP");
        set_file(approved_store);
      }
      try {
        check_browser_before_spawn(identity, approved);
      } catch (err) {
        assert.equal(is_browser_identity_error(err), true);
        refused_before_spawn++;
        if (forced) process.kill(swapper.pid!, "SIGCONT");
        continue;
      }

      let child: cp.ChildProcess | undefined;
      try {
        if (forced && i % 10 === 0) set_file(unapproved);
        child = cp.spawn(approved, ["20"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
        child.on("error", () => {});
      } catch {
        spawn_errors++;
      }
      if (forced) set_file(approved_store);
      if (child?.pid) {
        const pid = child.pid;
        try {
          verify_spawned_browser(pid, identity);
          const actual = fs.statSync("/proc/" + pid + "/exe", { bigint: true });
          const is_approved = String(actual.dev) === identity.dev && String(actual.ino) === identity.ino;
          commands++;
          if (!is_approved) unapproved_commands++;
          verified.add(pid);
        } catch (err) {
          if (!is_browser_identity_error(err)) throw err;
          rejected.add(pid);
        } finally {
          kill(pid);
        }
      } else if (child) {
        spawn_errors++;
      }
      if (forced) process.kill(swapper.pid!, "SIGCONT");
      if (i % 20 === 19) await new Promise((r) => setImmediate(r));
    }
  } finally {
    if (swapper.pid) {
      try { process.kill(swapper.pid, "SIGKILL"); } catch { /* stopped */ }
    }
    for (const pid of [...rejected, ...verified]) kill(pid);
  }

  await Promise.all([...rejected, ...verified].map((pid) => wait_dead(pid)));
  const marker_pids = fs.readdirSync(markers).map(Number);
  for (const pid of marker_pids) {
    assert.equal(rejected.has(pid), true, "unapproved marker must belong to a rejected launch");
    assert.equal(verified.has(pid), false);
    assert.equal(dead(pid), true);
  }
  assert.equal(attempts, 1000);
  assert.equal(unapproved_commands, 0);
  assert.ok(rejected.size > 0);
  assert.ok(verified.size > 0);
  assert.equal(attempts, refused_before_spawn + spawn_errors + rejected.size + verified.size);
  t.diagnostic(JSON.stringify({
    attempts,
    refused_before_spawn,
    spawn_errors,
    killed_after_spawn: rejected.size,
    verified: verified.size,
    unapproved_markers: marker_pids.length,
    commands_after_verification: commands,
    unapproved_commands,
  }));
});

for (const browser of ["chrome", "firefox"] as const) {
  const binary = browser === "chrome"
    ? "/opt/google/chrome/chrome"
    : (process.env.BCM_TEST_FIREFOX ?? "/workspace/bcsb-firefox-verify/ff/firefox/firefox");
  test("launch_browser by path starts real " + browser, {
    skip: (process.platform !== "linux" || !fs.existsSync(binary)) && (browser + " is not installed on Linux"),
    timeout: 60_000,
  }, async (t) => {
    const f = await fixture(t, false, fs.realpathSync.native(binary));
    const result = await f.companion.launch({ browser: fs.realpathSync.native(binary), headless: true });
    assert.equal(result.launched, true);
    assert.equal(result.browserKey as BrowserKey, browserKeyFromBinary(fs.realpathSync.native(binary)));
    const marker = f.companion.browser.readMarker();
    assert.ok(marker);
    f.pids.push(marker!.pid);
    assert.equal(marker!.browserBin, fs.realpathSync.native(binary));
  });
}

test("with the test opt-in, the google-chrome launcher resolves to the Chrome binary", {
  skip: (process.platform !== "linux" || !fs.existsSync("/opt/google/chrome/google-chrome")) && "google-chrome wrapper is not installed",
}, () => {
  const wrapper = "/opt/google/chrome/google-chrome";
  const identity = capture_browser_launch_identity(wrapper);
  assert.equal(identity.direct_exec?.path, fs.realpathSync.native("/opt/google/chrome/chrome"));
  assert.deepEqual(identity.wrapper_env, { CHROME_WRAPPER: wrapper, CHROME_VERSION_EXTRA: "stable" });
});
