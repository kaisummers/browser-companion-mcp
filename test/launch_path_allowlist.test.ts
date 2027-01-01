import "./enable_writable_browser_for_tests.js";
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { BrowserManager, type BrowserHandle } from "../src/browser.js";
import { Companion } from "../src/companion.js";
import { loadConfig, type BrowserKey } from "../src/config.js";
import { browserKeyFromBinary } from "../src/discovery.js";
// These tests use user-writable temporary browser files, which needs the operator opt-in.
process.env.BROWSER_COMPANION_ALLOW_WRITABLE_BROWSER = "1";

function fixture(t: { after: (fn: () => void | Promise<void>) => void }, kind: "chrome" | "custom" = "chrome") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-launch-path-allowlist-"));
  const marker = path.join(dir, "executed");
  const binary = (name: string): string => {
    const bin_dir = path.join(dir, name);
    fs.mkdirSync(bin_dir);
    const file = path.join(bin_dir, name);
    fs.copyFileSync("/bin/sleep", file);
    fs.chmodSync(file, 0o755);
    return file;
  };
  const chrome = binary("chrome");
  const firefox = binary("firefox");
  const opera = binary("opera");
  const configured = kind === "custom" ? opera : chrome;
  const calls: { browser: string; bin: string }[] = [];

  const make_manager = (bin: string, profile: string): BrowserManager => {
    fs.mkdirSync(profile, { recursive: true, mode: 0o700 });
    const manager = new BrowserManager(loadConfig({ browser: bin, profileDir: profile, headless: true, port: 0 }));
    Object.assign(manager, {
      launch: async (opts: { browserBin?: string } = {}) => {
        const selected = opts.browserBin ?? bin;
        calls.push({ browser: browserKeyFromBinary(selected), bin: selected });
        const protocol = browserKeyFromBinary(selected) === "firefox" ? "bidi" : "cdp";
        return {
          client: { protocol, isClosed: false, onEvent: () => () => {}, send: async () => ({}), close() {} },
          protocol,
          transport: "websocket",
          port: 34974,
          attached: false,
          reused: false,
          browser: "simulated",
        } as unknown as BrowserHandle & { reused: boolean };
      },
      stop: async () => ({ stopped: false, message: "Companion browser is not running." }),
    });
    return manager;
  };

  const primary = make_manager(configured, path.join(dir, "profile"));
  const companion = new Companion(
    loadConfig({ browser: configured, profileDir: primary.profileDir, headless: true, port: 0 }),
    {
      primaryManager: primary,
      detectBrowsers: () => [
        { browser: "chrome", installed: true, executablePath: chrome },
        { browser: "firefox", installed: true, executablePath: firefox },
        ...(kind === "custom" ? [{ browser: "custom" as const, installed: true, executablePath: opera }] : []),
      ],
      createSecondaryManager: (_key: BrowserKey, bin: string, profile: string) => make_manager(bin, profile),
    },
  );
  t.after(async () => {
    await companion.stop().catch(() => {});
    await companion.disconnectAll().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { dir, marker, chrome, firefox, opera, companion, calls };
}

test("launch_browser refuses a browser path outside the allowlist", async (t) => {
  const f = fixture(t);
  const alias = path.join(f.dir, "google-chrome");
  fs.symlinkSync(f.firefox, alias);
  await assert.rejects(f.companion.launch({ browser: f.firefox }), /Browser "firefox" is not allowed.*Allowed browsers: chrome/);
  await assert.rejects(f.companion.launch({ browser: alias }), /firefox.*not allowed|symlink this user can replace/);
  assert.deepEqual(f.calls, []);
  assert.equal(fs.existsSync(f.marker), false);

  const allowed = await f.companion.launch({ browser: f.chrome });
  assert.equal(allowed.launched, true);
  assert.deepEqual(f.calls, [{ browser: "chrome", bin: f.chrome }]);
});

test("launch_browser refuses unconfigured executables and never runs them", async (t) => {
  const f = fixture(t);
  // Use real browser launching so a missing check would execute the script and create the marker.
  Object.assign(f.companion.browser, { launch: BrowserManager.prototype.launch });
  const disguised = path.join(f.dir, "google-chrome-stable");
  fs.copyFileSync(f.opera, disguised);
  fs.chmodSync(disguised, 0o755);
  for (const browser of [f.opera, disguised, "", path.join(f.dir, "missing")]) {
    await assert.rejects(f.companion.launch({ browser }), /not permitted.*Allowed browsers: chrome/);
  }
  assert.deepEqual(f.calls, []);
  assert.equal(fs.existsSync(f.marker), false);
});

test("launch_browser accepts the configured custom binary and symlinks to it, through the browser manager", async (t) => {
  const f = fixture(t, "custom");
  const alias = path.join(f.dir, "custom-alias");
  fs.symlinkSync(f.opera, alias);

  // Use the real BrowserManager launch and replace only process creation.
  const manager = f.companion.browser;
  let spawned: string[] = [];
  Object.assign(manager, {
    launch: BrowserManager.prototype.launch,
    findRunning: async () => undefined,
    launchOnSelectedProfile: async (opts: { browserBin?: string }) => {
      spawned.push(opts.browserBin ?? manager.config.browserBin ?? "");
      return {
        client: { protocol: "cdp", isClosed: false, onEvent: () => () => {}, send: async () => ({}), close() {} },
        protocol: "cdp",
        transport: "websocket",
        port: 34975,
        attached: false,
        reused: false,
        browser: "simulated-custom",
      };
    },
  });

  const result = await f.companion.launch({ browser: f.opera });
  assert.equal(result.launched, true);
  await assert.rejects(f.companion.launch({ browser: alias }), /symlink this user can replace|not permitted|not allowed/);
  assert.deepEqual(spawned, [f.opera]);

  const other = path.join(f.dir, "vivaldi");
  fs.copyFileSync(f.opera, other);
  fs.chmodSync(other, 0o755);
  spawned = [];
  await assert.rejects(f.companion.launch({ browser: other }), /not permitted/);
  assert.deepEqual(spawned, []);
  assert.equal(fs.existsSync(f.marker), false);
});

test("launch_browser still accepts allowed browsers by key and refuses disallowed keys", async (t) => {
  const f = fixture(t);
  await f.companion.launch({ browser: "chrome" });
  await f.companion.launch();
  assert.deepEqual(f.calls, [
    { browser: "chrome", bin: f.chrome },
    { browser: "chrome", bin: f.chrome },
  ]);
  await assert.rejects(f.companion.launch({ browser: "firefox" }), /not allowed/);

  const allowed = fixture(t);
  allowed.companion.config.allowedBrowsers = ["chrome", "firefox"];
  const firefox = await allowed.companion.launch({ browser: "firefox" });
  assert.equal(firefox.browserKey, "firefox");
  const by_path = await allowed.companion.launch({ browser: allowed.firefox });
  assert.equal(by_path.launched, true);
  assert.deepEqual(allowed.calls.map((c) => c.browser), ["firefox", "firefox"]);

  const custom = fixture(t, "custom");
  await custom.companion.launch({ browser: "custom" });
  assert.deepEqual(custom.calls, [{ browser: "custom", bin: custom.opera }]);
  for (const x of [f, allowed, custom]) assert.equal(fs.existsSync(x.marker), false);
});
