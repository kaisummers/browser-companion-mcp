// AG-INC-053: launch_browser must never silently reuse a different running browser.
import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Companion } from "../src/companion.js";
import { BrowserManager, type BrowserHandle, type InstanceMarker } from "../src/browser.js";
import { loadConfig, type BrowserKey } from "../src/config.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const chrome = "/usr/bin/google-chrome";
function find_firefox(): string | undefined {
  const from_env = process.env.BCM_TEST_FIREFOX;
  const on_path = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((dir) => path.join(dir, "firefox"));
  const candidates = from_env
    ? [from_env]
    : ["/workspace/bcsb-firefox-verify/ff/firefox/firefox", ...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox"];
  return candidates.find((candidate) => {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.statSync(candidate).isFile();
    } catch {
      return false;
    }
  });
}

const system_firefox = "/usr/lib/firefox-esr/firefox-esr";
// The release refuses user-writable browsers, so prefer the distro's system-owned Firefox.
const real_firefox = process.platform === "linux" && fs.existsSync(system_firefox) ? system_firefox : find_firefox();

type fixture = {
  dir: string;
  companion: Companion;
  initial: Record<string, unknown>;
};

const fixtures: fixture[] = [];
const simulated_binary_dirs: string[] = [];

function create_simulated_firefox(bin: string, dir: string): { manager: BrowserManager; launches: () => number } {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const manager = new BrowserManager(loadConfig({ browser: bin, profileDir: dir, headless: true, port: 0 }));
  let marker: InstanceMarker | undefined;
  let launches = 0;
  const fake_pid = 2_000_000_000;
  const make_handle = (attached: boolean): BrowserHandle => ({
    client: {
      protocol: "bidi",
      isClosed: false,
      onEvent: () => () => {},
      send: async () => ({}),
      close() {},
    } as unknown as BrowserHandle["client"],
    protocol: "bidi",
    transport: "websocket",
    port: 34973,
    pid: fake_pid,
    attached,
    browser: "Firefox/simulated",
  });
  Object.assign(manager, {
    findRunning: async () => marker,
    readMarker: () => marker,
    connect: async () => {
      if (!marker) throw new Error("Companion browser is not running.");
      return make_handle(true);
    },
    attach: async () => {
      const handle = make_handle(true);
      (manager as unknown as { handle?: BrowserHandle }).handle = handle;
      return handle;
    },
    launchOnSelectedProfile: async () => {
      launches++;
      marker = {
        pid: fake_pid,
        port: 34973,
        profileDir: manager.profileDir,
        browserBin: bin,
        protocol: "bidi",
        transport: "websocket",
        headless: true,
        startedAt: new Date().toISOString(),
        companionId: manager.companionId,
      };
      return { ...make_handle(false), reused: false };
    },
    stop: async () => {
      const stopped = Boolean(marker);
      marker = undefined;
      return { stopped, message: stopped ? "Stopped simulated Firefox." : "Companion browser is not running." };
    },
  });
  return { manager, launches: () => launches };
}

async function start_chrome(
  allow_firefox: boolean,
  firefox: string | null = real_firefox ?? null,
  create_secondary?: (dir: string) => BrowserManager,
): Promise<fixture> {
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
        { browser: "firefox", installed: Boolean(firefox), executablePath: firefox ?? null },
      ],
      ...(create_secondary ? { createSecondaryManager: (_key: BrowserKey, _bin: string, profile: string) => create_secondary(profile) } : {}),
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
  for (const dir of simulated_binary_dirs) fs.rmSync(dir, { recursive: true, force: true });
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
        assert.ok(
          err.message.startsWith("Browser " + JSON.stringify(name) + " is not permitted. Allowed browsers: chrome; configured browser: " + JSON.stringify(chrome) + "."),
          err.message,
        );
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
    await assert.rejects(companion.launch({ browser: "safari" }), /^Error: Browser "safari" is not permitted\. Allowed browsers: chrome; configured browser: "\/usr\/bin\/google-chrome"\./);
    assert.equal(await companion.browser.findRunning(), undefined);
  } finally {
    await companion.stop().catch(() => {});
    await companion.disconnectAll().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-INC-053: firefox requests while Chrome is running do not return Chrome (simulated Firefox)", async () => {
  const binary_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-simulated-firefox-"));
  simulated_binary_dirs.push(binary_dir);
  const firefox = path.join(binary_dir, "firefox");
  // The simulated manager never executes this file; it only needs to resolve as a Firefox binary.
  fs.symlinkSync(process.execPath, firefox);

  await assert.rejects(restricted.companion.launch({ browser: "firefox" }), /not allowed/);
  await assert.rejects(restricted.companion.browser.launch({ browserBin: firefox }), /Cannot reuse.*"chrome".*"firefox"/);
  await assert.rejects(restricted.companion.launch({ browser: firefox }), (err: Error) => {
    assert.ok(
      err.message.startsWith("Browser " + JSON.stringify(firefox) + " is not permitted. Allowed browsers: chrome; configured browser: " + JSON.stringify(chrome) + "."),
      err.message,
    );
    return true;
  });
  await assert_chrome_unchanged(restricted);

  const absent = await start_chrome(true, null);
  await assert.rejects(absent.companion.launch({ browser: "firefox" }), /Browser "firefox" is not installed/);
  await assert_chrome_unchanged(absent);

  let simulated: ReturnType<typeof create_simulated_firefox> | undefined;
  const f = await start_chrome(true, firefox, (profile) => {
    simulated = create_simulated_firefox(firefox, profile);
    return simulated.manager;
  });
  const launched = await f.companion.launch({ browser: "firefox" });
  assert.equal(launched.launched, true);
  assert.equal(launched.reused, false);
  assert.equal(launched.browserKey, "firefox");
  assert.notEqual(launched.pid, f.initial.pid);
  assert.ok(simulated);
  assert.equal(simulated.launches(), 1);

  const reused = await f.companion.launch({ browser: "firefox" });
  assert.equal(reused.reused, true);
  assert.equal(reused.browserKey, "firefox");
  assert.equal(reused.pid, launched.pid);
  assert.equal(simulated.launches(), 1);

  const same = await f.companion.launch({ browser: "chrome" });
  assert.equal(same.browserKey, "chrome");
  assert.equal(same.reused, true);
  assert.equal(same.pid, f.initial.pid);

  await assert.rejects(simulated.manager.launch({ browser_key: "chrome" }), /Cannot reuse.*"firefox".*"chrome"/);
  await assert.rejects(f.companion.launch({ browser: "safari" }), /^Error: Browser "safari" is not permitted\. Allowed browsers: chrome, firefox; configured browser: "\/usr\/bin\/google-chrome"\./);
  assert.equal(simulated.launches(), 1);
  await assert_chrome_unchanged(f);
});

test(
  "AG-INC-053: firefox requests while Chrome is running do not return Chrome (real Firefox)",
  { skip: real_firefox ? false : "Firefox is not installed; set BCM_TEST_FIREFOX to run the real-Firefox test" },
  async () => {
    const firefox = real_firefox!;
    await assert.rejects(restricted.companion.launch({ browser: "firefox" }), /not allowed/);
    await assert.rejects(restricted.companion.browser.launch({ browserBin: firefox }), /Cannot reuse.*"chrome".*"firefox"/);
    await assert.rejects(restricted.companion.launch({ browser: firefox }), /^Error: Browser "firefox" is not allowed\. Allowed browsers: chrome; configured browser: "\/usr\/bin\/google-chrome"\./);
    await assert_chrome_unchanged(restricted);

    const f = await start_chrome(true, firefox);
    const launched = await f.companion.launch({ browser: "firefox" });
    assert.equal(launched.browserKey, "firefox");
    assert.notEqual(launched.pid, f.initial.pid);
    const reused = await f.companion.launch({ browser: "firefox" });
    assert.equal(reused.browserKey, "firefox");
    assert.equal(reused.pid, launched.pid);
    await assert_chrome_unchanged(f);
  },
);

test("AG-INC-053: same-browser and unspecified requests still reuse Chrome", async () => {
  for (const opts of [{}, { browser: "chrome" }, { browser: " CHROME " }, { browser: chrome }, { browser: "google-chrome" }]) {
    const result = await restricted.companion.launch(opts);
    assert.equal(result.reused, true);
    assert.equal(result.browserKey, "chrome");
    assert.equal(result.pid, restricted.initial.pid);
  }
});
