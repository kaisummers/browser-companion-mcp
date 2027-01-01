#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { loadConfig, parseArgs, BROWSER_KEYS, type BrowserKey } from "./config.js";
import { reject_unsupported_writable_browser_opt_in } from "./browser_launch_identity.js";
import { BrowserManager } from "./browser.js";
import { browserKeyFromBinary, familyOfBinary, findBrowserBinary } from "./discovery.js";
import { OwnershipStore } from "./ownership.js";
import { VERSION } from "./server.js";

const HELP = `browser-companion-launch ${VERSION} - start or reuse the dedicated loopback-CDP companion browser

Usage: browser-companion-launch [options]      (e.g. from a launcher such as: my-assistant --with-external-browser)
       browser-companion-launch --status [--json]
       browser-companion-launch --stop

Options:
  --browser <path>       Browser binary (env BROWSER_COMPANION_BIN)
  --profile-dir <path>   Dedicated profile dir (env BROWSER_COMPANION_PROFILE_DIR)
  --port <n>             Loopback CDP port, 0 = auto (env BROWSER_COMPANION_PORT, default 9222)
  --max-profile-slots <n> Numbered fallback profile slots <profile>-001..-<n> when the profile is held
                         (0-99, 0 = off; env BCM_MAX_PROFILE_SLOTS, default 5)
  --headless / --headed  Headless or headed (default headed)
  --label <name>         Owned tab/group label (env BROWSER_COMPANION_LABEL, default "Agent")
  --group-color <color>  Tab group color (env BROWSER_COMPANION_GROUP_COLOR, default "blue")
  --no-tab-groups        Disable bundled MV3 Tab Groups helper extension (env BROWSER_COMPANION_TAB_GROUPS=0)
  --restore-session      Restore previous session instead of starting fresh (env BROWSER_COMPANION_RESTORE_SESSION=1)
  --json                 Print machine-readable JSON
  --status               Report status without launching
  --stop                 Stop the companion browser
Writable browsers are not supported in beta.1. Use a system-installed browser, or --browser with a system-owned binary.

  -h, --help             Show this help

Prints the CDP endpoint (always on 127.0.0.1) and exits 0 on success. The browser keeps running detached.
`;

/** Match launch_browser: an explicit browser must agree with the browser already running. */
function check_requested_browser(requested: string, running?: Awaited<ReturnType<BrowserManager["findRunning"]>>): void {
  const parts = requested.toLowerCase().split(/[\\/]/);
  const base = parts[parts.length - 1];
  const is_safari = base === "safari" || base === "safari.exe" || parts.includes("safari.app");
  let requested_key: BrowserKey | undefined;
  if (requested.trim() && !is_safari && !requested.includes("\0")) {
    requested_key = familyOfBinary(requested);
    if (!requested_key) {
      try { requested_key = browserKeyFromBinary(findBrowserBinary(requested).path); } catch { /* rejected below */ }
    }
  }
  if (!requested_key) {
    throw new Error(
      "Unsupported browser " + JSON.stringify(requested.slice(0, 200)) + ". Supported browsers: " +
      BROWSER_KEYS.join(", ") + ". A path to an existing custom Chromium-family browser is also accepted.",
    );
  }
  if (!running) return;
  const current = running.browserBin
    ? browserKeyFromBinary(running.browserBin)
    : running.protocol === "bidi" ? "firefox" : undefined;
  let matches = current === requested_key;
  if (matches && requested_key === "custom") {
    const canonical = (p: string): string => {
      try { return fs.realpathSync(p); } catch { return path.resolve(p); }
    };
    matches = canonical(findBrowserBinary(requested).path) === canonical(running.browserBin);
  }
  if (!matches) {
    throw new Error(
      'Cannot reuse the running browser "' + (current ?? "unknown") + '" because "' + requested_key +
      '" was requested. Stop the running browser with browser-companion-launch --stop first, or omit --browser to reuse it.',
    );
  }
}

async function main() {
  reject_unsupported_writable_browser_opt_in(
    process.argv.slice(2).some((arg) => arg === "--allow-writable-browser" || arg.startsWith("--allow-writable-browser=")),
    process.env,
  );
  const args = parseArgs(process.argv.slice(2));
  if (args.help) { process.stdout.write(HELP); return 0; }
  const config = loadConfig(args);
  // Standalone launcher exposes a detached loopback CDP URL for external callers, so opt into port mode.
  if (config.cdpPort === undefined) config.cdpPort = config.port;
  const mgr = new BrowserManager(config);
  const emit = (obj: Record<string, unknown>, text: string) => process.stdout.write(args.json ? JSON.stringify(obj) + "\n" : text + "\n");

  if (args.stop) {
    const r = await mgr.stop();
    emit({ ...r }, r.message);
    return r.stopped || r.message.includes("not running") ? 0 : 1;
  }
  if (args.status) {
    const s = await mgr.status();
    const owned = new OwnershipStore(mgr.profileDir).list().length;
    emit({ ...s, ownedTabsRecorded: owned }, `${s.running ? "running" : "not running"} on 127.0.0.1:${s.port} (profile ${s.profileDir})`);
    return 0;
  }
  if (args.browser !== undefined) {
    check_requested_browser(args.browser, await mgr.findRunning());
  }
  const h = await mgr.launch();
  if (args.browser !== undefined && h.reused) {
    try {
      const marker = mgr.readMarker();
      if (!marker) throw new Error("Cannot verify the reused browser because its browser record is missing.");
      check_requested_browser(args.browser, marker);
    } catch (err) {
      mgr.disconnect();
      throw err;
    }
  }
  emit(
    { reused: h.reused, port: h.port, pid: h.pid, browser: h.browser, cdpUrl: `http://127.0.0.1:${h.port}`, profileDir: mgr.profileDir },
    `${h.reused ? "Reusing" : "Started"} companion browser (${h.browser}) - CDP http://127.0.0.1:${h.port} pid ${h.pid}`,
  );
  mgr.disconnect();
  return 0;
}

main().then((code) => process.exit(code), (e) => {
  process.stderr.write(`browser-companion-launch: ${(e as Error).message}\n`);
  process.exit(1);
});
