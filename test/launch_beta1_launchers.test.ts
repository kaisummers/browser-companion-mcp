import "./enable_writable_browser_for_tests.js";
import test from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { syncBuiltinESMExports } from "node:module";
import type { TestContext } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import {
  ALLOW_WRITABLE_BROWSER_ENV,
  LAUNCH_TOKEN_ENV,
  attach_browser_systemd_scope,
  browser_launch_env,
  browser_spawn_path,
  browser_systemd_scope_available,
  capture_browser_launch_identity,
  kill_browser_process_tree,
  open_checked_browser,
} from "../src/browser_launch_identity.js";

process.env[ALLOW_WRITABLE_BROWSER_ENV] = "1";
const linux = { skip: process.platform !== "linux" && "Linux only" };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function alive(pid: number): boolean {
  try {
    const stat = fs.readFileSync("/proc/" + pid + "/stat", "utf8");
    const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
    return state !== "Z" && state !== "X";
  } catch {
    return false;
  }
}

function stop(pid: number | undefined): void {
  if (!pid) return;
  try { process.kill(pid, "SIGKILL"); } catch { /* already stopped */ }
}

function temp(t: TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-beta1-launchers-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("known Chrome, Brave and Chromium launchers start their binary through the checked fd", linux, (t) => {
  const dir = temp(t);
  const cases = [
    ["google-chrome", "chrome", "stable"],
    ["google-chrome-beta", "chrome", "beta"],
    ["google-chrome-unstable", "chrome", "unstable"],
    ["brave-browser", "brave", "stable"],
    ["brave", "brave-browser", "stable"],
    ["brave-browser-nightly", "brave", "nightly"],
    ["chromium", "chrome", "stable"],
    ["chromium-browser", "chromium", "stable"],
  ] as const;
  const source = path.join(dir, "fixture.c");
  const compiled = path.join(dir, "fixture");
  fs.writeFileSync(source, [
    "#include <stdio.h>",
    "#include <stdlib.h>",
    "int main(int argc, char **argv) {",
    " const char *a = getenv(\"CHROME_WRAPPER\");",
    " const char *b = getenv(\"CHROME_VERSION_EXTRA\");",
    " printf(\"%s|%s|%s\", a ? a : \"\", b ? b : \"\", argc > 1 ? argv[1] : \"\");",
    " return 0;",
    "}",
  ].join("\n"));
  cp.execFileSync("gcc", ["-O2", "-o", compiled, source]);

  for (const [index, [launcher, binary, version]] of cases.entries()) {
    const folder = path.join(dir, String(index));
    fs.mkdirSync(folder);
    const target = path.join(folder, binary);
    fs.copyFileSync(compiled, target);
    fs.chmodSync(target, 0o755);
    const wrapper = path.join(folder, launcher);
    const marker = path.join(folder, "wrapper-ran");
    fs.writeFileSync(wrapper, "#!/bin/bash\n: > '" + marker + "'\nexit 9\n", { mode: 0o755 });

    const identity = capture_browser_launch_identity(wrapper);
    assert.equal(browser_spawn_path(identity), fs.realpathSync.native(target));
    assert.equal(identity.script_sha256, undefined);
    const checked = open_checked_browser(identity, browser_spawn_path(identity), 3);
    assert.ok(checked.fd !== undefined);
    try {
      // Replacing the checked binary after opening it must not change what runs.
      fs.renameSync(target, target + ".checked");
      fs.writeFileSync(target, "#!/bin/sh\n: > '" + marker + "'\n", { mode: 0o755 });
      const result = cp.spawnSync(checked.command, ["argument"], {
        argv0: target,
        env: browser_launch_env(identity, process.env),
        stdio: ["ignore", "pipe", "pipe", checked.fd],
        encoding: "utf8",
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, fs.realpathSync.native(wrapper) + "|" + version + "|argument");
      assert.equal(fs.existsSync(marker), false, "neither the launcher nor the replacement ran");
    } finally {
      fs.closeSync(checked.fd!);
    }
  }
});

test("other scripts are refused with the test opt-in and retain system-owned launcher support without it", linux, (t) => {
  const dir = temp(t);
  const other = path.join(dir, "custom-browser");
  fs.writeFileSync(other, "#!/bin/sh\nexec /bin/sleep 1\n", { mode: 0o755 });
  const missing = path.join(dir, "google-chrome");
  fs.writeFileSync(missing, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  assert.throws(() => capture_browser_launch_identity(other), /wrapper scripts are refused/);
  assert.throws(() => capture_browser_launch_identity(missing), /wrapper scripts are refused/);

  delete process.env[ALLOW_WRITABLE_BROWSER_ENV];
  try {
    assert.throws(() => capture_browser_launch_identity(other), /can be modified by this user/);
    const system_script = ["/usr/bin/ldd", "/usr/bin/which", "/bin/which", "/usr/bin/zcat"].find((file) => {
      try {
        const fd = fs.openSync(file, "r");
        const header = Buffer.alloc(2);
        fs.readSync(fd, header, 0, 2, 0);
        fs.closeSync(fd);
        return header.toString() === "#!";
      } catch { return false; }
    });
    if (system_script) {
      const identity = capture_browser_launch_identity(system_script);
      assert.ok(identity.script_sha256);
      const checked = open_checked_browser(identity, browser_spawn_path(identity), 3);
      assert.equal(checked.command, identity.path);
      assert.equal(checked.fd, undefined);
    } else {
      t.diagnostic("No known system-owned script was found for the default script check.");
    }
  } finally {
    process.env[ALLOW_WRITABLE_BROWSER_ENV] = "1";
  }
});

for (const direct of [true, false]) {
  test("installed google-chrome launcher starts Chrome directly in the " + (direct ? "direct" : "holder") + " path", {
    skip: (process.platform !== "linux" || !fs.existsSync("/usr/bin/google-chrome")) && "system Chrome is not installed",
    timeout: 60_000,
  }, async (t) => {
    const dir = temp(t);
    delete process.env[ALLOW_WRITABLE_BROWSER_ENV];
    let companion: Companion | undefined;
    const original_spawn = cp.spawn;
    try {
      const config = loadConfig({
        browser: "/usr/bin/google-chrome",
        profileDir: path.join(dir, "profile"),
        headless: true,
        port: 0,
        ...(direct ? { cdpPort: await free_port() } : {}),
        max_profile_slots: 0,
        allowedBrowsers: "all",
      });
      // Chrome rewrites its process title after startup and reuses the environ area, so CHROME_WRAPPER and
      // CHROME_VERSION_EXTRA disappear from /proc/<pid>/environ. Assert them on the env object passed to spawn.
      const spawn_log = path.join(dir, "spawn-env.jsonl");
      const preload = path.join(dir, "record-spawn.mjs");
      fs.writeFileSync(preload, [
        "import cp from 'node:child_process';",
        "import fs from 'node:fs';",
        "import { syncBuiltinESMExports } from 'node:module';",
        "const original = cp.spawn;",
        "cp.spawn = function(file, args, options) {",
        "  const opts = options ?? (args && !Array.isArray(args) ? args : undefined);",
        "  const env = opts && opts.env ? opts.env : undefined;",
        "  if (env && (String(file).startsWith('/proc/self/fd/') || String(file).includes('chrome'))) {",
        "    fs.appendFileSync(process.env.BCM_SPAWN_ENV_LOG, JSON.stringify({ file: String(file), wrapper: env.CHROME_WRAPPER ?? null, extra: env.CHROME_VERSION_EXTRA ?? null }) + '\\n');",
        "  }",
        "  return original.apply(this, arguments);",
        "};",
        "syncBuiltinESMExports();",
        "",
      ].join("\n"));
      const old_node_options = process.env.NODE_OPTIONS;
      const old_log = process.env.BCM_SPAWN_ENV_LOG;
      process.env.BCM_SPAWN_ENV_LOG = spawn_log;
      process.env.NODE_OPTIONS = [old_node_options, "--import=" + preload].filter(Boolean).join(" ");
      t.after(() => {
        if (old_node_options === undefined) delete process.env.NODE_OPTIONS;
        else process.env.NODE_OPTIONS = old_node_options;
        if (old_log === undefined) delete process.env.BCM_SPAWN_ENV_LOG;
        else process.env.BCM_SPAWN_ENV_LOG = old_log;
      });
      if (direct) {
        cp.spawn = ((file: string, ...rest: unknown[]) => {
          const opts = (rest.length >= 2 ? rest[1] : rest[0]) as { env?: NodeJS.ProcessEnv } | undefined;
          const env = opts && typeof opts === "object" && !Array.isArray(opts) ? opts.env : undefined;
          if (env && (String(file).startsWith("/proc/self/fd/") || String(file).includes("chrome"))) {
            fs.appendFileSync(spawn_log, JSON.stringify({ file: String(file), wrapper: env.CHROME_WRAPPER ?? null, extra: env.CHROME_VERSION_EXTRA ?? null }) + "\n");
          }
          return (original_spawn as (...args: unknown[]) => cp.ChildProcess)(file, ...rest);
        }) as typeof cp.spawn;
        syncBuiltinESMExports();
      }
      companion = new Companion(config, { detectBrowsers: () => [] });
      const result = await companion.launch({ headless: true });
      assert.equal(result.launched, true);
      const marker = companion.browser.readMarker();
      assert.ok(marker);
      const exe = fs.readlinkSync("/proc/" + marker!.pid + "/exe");
      assert.equal(exe, fs.realpathSync.native("/opt/google/chrome/chrome"));
      const cmdline = fs.readFileSync("/proc/" + marker!.pid + "/cmdline", "utf8");
      assert.equal(cmdline.includes("--type="), false, "marker pid is the browser process, not a zygote or renderer");
      const recorded = fs.existsSync(spawn_log)
        ? fs.readFileSync(spawn_log, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line) as { file: string; wrapper: string | null; extra: string | null })
        : [];
      const browser_starts = recorded.filter((row) => row.file.startsWith("/proc/self/fd/"));
      assert.ok(browser_starts.length >= 1, "recorded the checked-fd browser spawn: " + JSON.stringify(recorded));
      const wrapper = fs.realpathSync.native("/usr/bin/google-chrome");
      for (const row of browser_starts) {
        assert.equal(row.wrapper, wrapper);
        assert.equal(row.extra, "stable");
      }
    } finally {
      if (companion) {
        await companion.stop().catch(() => {});
        await companion.disconnectAll().catch(() => {});
      }
      cp.spawn = original_spawn;
      syncBuiltinESMExports();
      process.env[ALLOW_WRITABLE_BROWSER_ENV] = "1";
    }
  });
}

async function free_port(): Promise<number> {
  const net = await import("node:net");
  return await new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") return reject(new Error("No free port"));
      server.close(() => resolve(address.port));
    });
  });
}

// BCM-CR-046 limitation test, not a kill test: without a systemd user scope, a detached descendant
// that removed the launch token can survive. Do not count this as proof that every descendant is stopped.
test("BCM-CR-046 limitation: detached descendant without the launch token may survive", linux, async (t) => {
  const dir = temp(t);
  const identity = capture_browser_launch_identity("/bin/bash");
  const env = browser_launch_env(identity, process.env);
  const trigger = path.join(dir, "trigger");
  const report = path.join(dir, "report");
  // Equivalent to (env -i setsid sleep 60 &), with the descendant recording its PID for cleanup.
  const helper = path.join(dir, "record.sh");
  fs.writeFileSync(helper, "echo $$ > \"$1\"\nexec /bin/sleep 60\n");
  const command = "while [ ! -e \"$1\" ]; do sleep 0.02; done; (env -i setsid /bin/sh \"$3\" \"$2\" &); while :; do sleep 1; done";
  const child = cp.spawn("/bin/bash", ["-c", command, "survivor-check", trigger, report, helper], {
    detached: true, stdio: "ignore", env,
  });
  const read_pid = (): number | undefined => {
    try {
      const pid = Number(fs.readFileSync(report, "utf8").trim());
      return Number.isInteger(pid) && pid > 1 ? pid : undefined;
    } catch { return undefined; }
  };
  try {
    assert.ok(child.pid);
    const scoped = attach_browser_systemd_scope(child.pid!, identity);
    fs.writeFileSync(trigger, "");
    let descendant: number | undefined;
    for (let i = 0; i < 200; i++) {
      descendant = read_pid();
      if (descendant) {
        try {
          if (fs.readFileSync("/proc/" + descendant + "/cmdline", "utf8").includes("sleep")) break;
        } catch { /* not started yet */ }
      }
      await sleep(20);
    }
    assert.ok(descendant, "the detached descendant started");
    await sleep(100);
    const environ = fs.readFileSync("/proc/" + descendant! + "/environ", "utf8");
    assert.equal(environ.includes(LAUNCH_TOKEN_ENV + "="), false);
    kill_browser_process_tree(child.pid!, identity.launch_token);
    for (let i = 0; i < 30 && alive(descendant!); i++) await sleep(20);
    await sleep(50);
    assert.equal(alive(child.pid!), false, "the original process was stopped");
    if (scoped) {
      assert.equal(alive(descendant!), false, "the systemd scope stops a detached descendant without the token");
      t.diagnostic("systemd scope available: detached descendant without the launch token was stopped.");
    } else {
      t.diagnostic("No systemd user scope: detached descendant without the launch token is still running = " + String(alive(descendant!)) + ". Follow-up: BCM-CR-046.");
      assert.equal(alive(descendant!), true, "known limitation without a systemd scope; covered by the BCM-CR-046 follow-up");
    }
  } finally {
    stop(read_pid());
    stop(child.pid);
    if (child.pid) { try { process.kill(-child.pid, "SIGKILL"); } catch { /* already stopped */ } }
  }
});
