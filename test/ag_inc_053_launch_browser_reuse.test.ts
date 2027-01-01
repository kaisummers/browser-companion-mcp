// AG-INC-053: launch_browser must never silently reuse a different running browser.
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { loadConfig, BROWSER_KEYS } from "../src/config.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const chrome = "/usr/bin/google-chrome";
const firefox = process.env.BCM_TEST_FIREFOX || "/workspace/bcsb-firefox-verify/ff/firefox/firefox";

type fixture = {
  dir: string;
  companion: Companion;
  initial: Record<string, unknown>;
};

const fixtures: fixture[] = [];

async function start_chrome(allow_firefox: boolean): Promise<fixture> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-launch-reuse-"));
  const companion = new Companion(
    loadConfig({
      browser: chrome,
      profileDir: dir,
      headless: true,
      port: 0,
      allowedBrowsers: allow_firefox ? ["chrome", "firefox"] : ["chrome"],
    }),
    {
      detectBrowsers: () => [
        { browser: "chrome", installed: true, executablePath: chrome },
        { browser: "firefox", installed: fs.existsSync(firefox), executablePath: firefox },
      ],
    },
  );
  const f: fixture = { dir, companion, initial: {} };
  fixtures.push(f);
  f.initial = await companion.launch({ headless: true });
  assert.equal(f.initial.browserKey, "chrome");
  return f;
}

let restricted: fixture;

before(async () => {
  restricted = await start_chrome(false);
});

after(async () => {
  for (const f of fixtures) {
    await f.companion.stop().catch(() => {});
    await f.companion.disconnectAll().catch(() => {});
    remove_snap_safe_firefox_profiles([f.dir]);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

async function assert_chrome_unchanged(f: fixture): Promise<void> {
  const running = await f.companion.browser.findRunning();
  assert.ok(running, "the original Chrome browser must still be running");
  assert.equal(running.pid, f.initial.pid);
  assert.equal(running.browserBin, chrome);
}

test("AG-INC-053: safari and other unsupported browsers are rejected while Chrome is running", async () => {
  for (const name of ["safari", "unknown-browser", "", path.join(restricted.dir, "missing", "browser")]) {
    await assert.rejects(
      restricted.companion.launch({ browser: name }),
      (err: Error) => {
        assert.match(err.message, /Supported browsers:/);
        for (const key of BROWSER_KEYS) assert.ok(err.message.includes(key), err.message);
        return true;
      },
    );
  }
  await assert_chrome_unchanged(restricted);
});

test("AG-INC-053: safari is rejected when no browser is running", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-launch-fresh-"));
  const companion = new Companion(loadConfig({ browser: chrome, profileDir: dir, headless: true, port: 0 }));
  try {
    await assert.rejects(companion.launch({ browser: "safari" }), /Supported browsers:/);
    assert.equal(await companion.browser.findRunning(), undefined);
  } finally {
    await companion.stop().catch(() => {});
    await companion.disconnectAll().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-INC-053: firefox requests while Chrome is running do not return Chrome", async () => {
  await assert.rejects(restricted.companion.launch({ browser: "firefox" }), /not allowed/);
  await assert.rejects(restricted.companion.browser.launch({ browserBin: firefox }), /firefox/i);
  await assert.rejects(restricted.companion.launch({ browser: firefox }), /firefox/i);
  await assert_chrome_unchanged(restricted);

  const f = await start_chrome(true);
  const launched = await f.companion.launch({ browser: "firefox" });
  assert.equal(launched.browserKey, "firefox");
  assert.notEqual(launched.pid, f.initial.pid);
  const reused = await f.companion.launch({ browser: "firefox" });
  assert.equal(reused.browserKey, "firefox");
  assert.equal(reused.pid, launched.pid);
  await assert_chrome_unchanged(f);
});

test("AG-INC-053: same-browser and unspecified requests still reuse Chrome", async () => {
  for (const opts of [{}, { browser: "chrome" }, { browser: " CHROME " }, { browser: chrome }, { browser: "google-chrome" }]) {
    const result = await restricted.companion.launch(opts);
    assert.equal(result.reused, true);
    assert.equal(result.browserKey, "chrome");
    assert.equal(result.pid, restricted.initial.pid);
  }
});
