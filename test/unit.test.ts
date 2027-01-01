import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { validateUrl } from "../src/urls.js";
import { normalizeLoopbackHost, assertLoopbackWsUrl, assertDedicatedProfileDir, loadConfig, parseArgs, defaultProfileDir } from "../src/config.js";
import { OwnershipStore, NotOwnedError } from "../src/ownership.js";
import { Companion } from "../src/companion.js";
import { fileURLToPath } from "node:url";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "bcm-unit-"));

test("URL validation allows http and https only by default", () => {
  assert.equal(validateUrl("https://example.com/a?b=1"), "https://example.com/a?b=1");
  assert.equal(validateUrl("  http://127.0.0.1:8080/ "), "http://127.0.0.1:8080/");
  for (const bad of ["file:///etc/passwd", "chrome://settings", "javascript:alert(1)", "data:text/html,hi", "about:blank", "ftp://x", "chrome-extension://abc/x"]) {
    assert.throws(() => validateUrl(bad), /not allowed/, bad);
  }
  assert.throws(() => validateUrl("not a url"), /Invalid URL/);
  assert.throws(() => validateUrl(""), /non-empty/);
  assert.throws(() => validateUrl("https://user:pw@example.com"), /credentials/);
});

test("URL validation opt-in permits other schemes", () => {
  assert.equal(validateUrl("file:///tmp/x.html", true), "file:///tmp/x.html");
  assert.equal(validateUrl("about:blank", true), "about:blank");
  assert.throws(() => validateUrl("ftp://example.com", true), /not allowed/);
});

test("loopback-only enforcement", () => {
  assert.equal(normalizeLoopbackHost(undefined), "127.0.0.1");
  assert.equal(normalizeLoopbackHost("127.0.0.1"), "127.0.0.1");
  assert.equal(normalizeLoopbackHost("localhost"), "127.0.0.1");
  assert.equal(normalizeLoopbackHost("[::1]"), "127.0.0.1");
  for (const bad of ["0.0.0.0", "192.168.1.10", "::", "example.com", "10.0.0.1"]) {
    assert.throws(() => normalizeLoopbackHost(bad), /non-loopback/, bad);
  }
  assert.equal(assertLoopbackWsUrl("ws://127.0.0.1:9222/devtools/browser/x").port, "9222");
  assert.throws(() => assertLoopbackWsUrl("ws://0.0.0.0:9222/devtools/browser/x"), /non-loopback/);
  assert.throws(() => assertLoopbackWsUrl("wss://127.0.0.1:9222/x"), /protocol/);
  const prev = process.env.BROWSER_COMPANION_HOST;
  process.env.BROWSER_COMPANION_HOST = "0.0.0.0";
  try {
    assert.throws(() => new Companion(loadConfig({ profileDir: tmp() })), /non-loopback/);
  } finally {
    if (prev === undefined) delete process.env.BROWSER_COMPANION_HOST; else process.env.BROWSER_COMPANION_HOST = prev;
  }
});

test("dedicated profile dir refuses personal browser profiles", () => {
  const home = os.homedir();
  assert.equal(defaultProfileDir({}), path.join(home, ".local", "share", "browser-companion-mcp", "profile"));
  assert.throws(() => assertDedicatedProfileDir(path.join(home, ".config", "google-chrome"), {}, "linux"), /personal browser profile/);
  assert.throws(() => assertDedicatedProfileDir(path.join(home, ".config", "BraveSoftware", "Brave-Browser", "Default"), {}, "linux"), /personal browser profile/);
  assert.throws(() => assertDedicatedProfileDir(path.join(home, ".config"), {}, "linux"), /personal browser profile/);
  assert.throws(() => assertDedicatedProfileDir(home, {}, "linux"), /Refusing/);
  assert.throws(() => assertDedicatedProfileDir(path.join(home, "Library", "Application Support", "Google", "Chrome"), {}, "darwin"), /personal/);
  const ok = path.join(home, ".local", "share", "browser-companion-mcp", "profile");
  assert.equal(assertDedicatedProfileDir(ok, {}, "linux"), ok);
});

test("CLI argument parsing and config precedence", () => {
  const a = parseArgs(["--browser", "/usr/bin/chromium", "--port=0", "--headless", "--profile-dir", "/tmp/x"]);
  assert.deepEqual(a, { browser: "/usr/bin/chromium", port: 0, headless: true, profileDir: "/tmp/x" });
  assert.throws(() => parseArgs(["--bogus"]), /Unknown argument/);
  assert.throws(() => parseArgs(["--port", "99999"]), /port/);
  const c = loadConfig({ port: 9333 }, { BROWSER_COMPANION_PORT: "9444", BROWSER_COMPANION_PROFILE_DIR: "/tmp/bcm-prof" });
  assert.equal(c.port, 9333);
  // On Windows path.resolve("/tmp/bcm-prof") is "<drive>:\tmp\bcm-prof".
  assert.equal(c.profileDir, path.resolve("/tmp/bcm-prof"));
  assert.throws(() => loadConfig({}, { BROWSER_COMPANION_EXTRA_ARGS: "--remote-debugging-address=0.0.0.0" }), /may not override/);
});

test("tab ownership state persists across store instances (server restarts)", () => {
  const dir = tmp();
  const s1 = new OwnershipStore(dir);
  s1.add({ targetId: "A", tag: "run-1", openedAt: "t" });
  s1.add({ targetId: "B", tag: "run-2", openedAt: "t" });
  s1.add({ targetId: "C", tag: "run-1", openedAt: "t" });
  const s2 = new OwnershipStore(dir);
  assert.deepEqual(s2.list().map((t) => t.targetId), ["A", "B", "C"]);
  assert.deepEqual(s2.byTag("run-1").map((t) => t.targetId), ["A", "C"]);
  assert.ok(fs.existsSync(path.join(dir, "browser-companion-owned-tabs.json")));
  s2.remove(["B"]);
  assert.deepEqual(new OwnershipStore(dir).list().map((t) => t.targetId), ["A", "C"]);
});

test("corrupt ownership state fails closed", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "browser-companion-owned-tabs.json"), "{not json");
  const s = new OwnershipStore(dir);
  assert.equal(s.isOwned("anything"), false);
});

test("refuses to close or mutate tabs not owned by the companion", async () => {
  const dir = tmp();
  const c = new Companion(loadConfig({ profileDir: dir, port: 0 }));
  c.ownership.add({ targetId: "OWNED", openedAt: "t" });
  assert.throws(() => c.ownership.assertOwned("USER_TAB", "close"), NotOwnedError);
  // These reject before any browser connection is attempted.
  await assert.rejects(c.closeTab("USER_TAB"), /not owned by this companion/);
  await assert.rejects(c.closeTab(""), /required/);
  assert.deepEqual(c.ownership.list().map((t) => t.targetId), ["OWNED"]);
  // With no companion browser running, owned operations report that instead of acting elsewhere.
  await assert.rejects(c.closeTab("OWNED"), /not running/);
});

test("open_tab rejects unsafe URLs before touching the browser", async () => {
  const c = new Companion(loadConfig({ profileDir: tmp(), port: 0 }));
  await assert.rejects(c.openTab({ url: "file:///etc/passwd" }), /not allowed/);
  await assert.rejects(c.openTab({ url: "javascript:alert(1)" }), /not allowed/);
  await assert.rejects(c.navigateTab("X", "chrome://settings"), /not allowed/);
});

// ---- OS system-default browser resolution ----
import { resolveBrowserBinary, familyFromDesktopId, familyFromBundleId, familyFromProgId, execFromDesktopFile } from "../src/discovery.js";

const INSTALLED = new Set([
  "/usr/bin/brave-browser", "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/microsoft-edge", "/opt/custom/chrome",
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
]);
const fakeEnv: NodeJS.ProcessEnv = { PATH: "", PROGRAMFILES: "C:\\Program Files", LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" };
const installed = (p: string) => INSTALLED.has(p);

test("browser id mappers recognise supported browser defaults (Chromium-family + Firefox) and ignore others", () => {
  assert.equal(familyFromDesktopId("brave-browser.desktop"), "brave");
  assert.equal(familyFromDesktopId("google-chrome.desktop"), "chrome");
  assert.equal(familyFromDesktopId("chromium_chromium.desktop"), "chromium");
  assert.equal(familyFromDesktopId("microsoft-edge.desktop"), "edge");
  assert.equal(familyFromDesktopId("firefox.desktop"), "firefox");
  assert.equal(familyFromDesktopId("org.gnome.Epiphany.desktop"), undefined);
  assert.equal(familyFromBundleId("com.google.Chrome"), "chrome");
  assert.equal(familyFromBundleId("org.mozilla.firefox"), "firefox");
  assert.equal(familyFromBundleId("com.apple.Safari"), undefined);
  assert.equal(familyFromProgId("MSEdgeHTM"), "edge");
  assert.equal(familyFromProgId("FirefoxURL-308046B0AF4A39CB"), "firefox");
  assert.equal(familyFromProgId("SafariHTML"), undefined);
  assert.equal(execFromDesktopFile("[Desktop Entry]\nName=X\nExec=/usr/bin/chromium %U\n[Desktop Action new]\nExec=/bin/false\n"), "/usr/bin/chromium");
});

test("explicit --browser overrides the OS system default", () => {
  const r = resolveBrowserBinary("/opt/custom/chrome", {
    env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => "brave-browser.desktop",
  });
  assert.equal(r.path, "/opt/custom/chrome");
  assert.equal(r.source, "explicit");
  assert.throws(() => resolveBrowserBinary("/opt/missing/chrome", { env: fakeEnv, platform: "linux", isExecutable: installed }), /not found/);
});

test("OS system-default Chromium browser is preferred over the static fallback order", () => {
  const linux = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => "google-chrome.desktop" });
  assert.deepEqual([linux.path, linux.source], ["/usr/bin/google-chrome", "system-default"]);
  const linuxEdge = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => "microsoft-edge.desktop" });
  assert.equal(linuxEdge.path, "/usr/bin/microsoft-edge");
  const mac = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "darwin", isExecutable: installed, detectDefault: () => "com.google.Chrome" });
  assert.deepEqual([mac.path, mac.source], ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "system-default"]);
  const win = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "win32", isExecutable: installed, detectDefault: () => "ChromeHTML" });
  assert.deepEqual([win.path, win.source], ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "system-default"]);
});

test("Linux desktop id unknown by name falls back to a validated Exec binary", () => {
  const r = resolveBrowserBinary(undefined, {
    env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => "my-wrapper.desktop",
    findDesktop: () => "/x/my-wrapper.desktop", readFile: () => "[Desktop Entry]\nExec=/usr/bin/chromium %U\n",
  });
  assert.deepEqual([r.path, r.source], ["/usr/bin/chromium", "system-default"]);
  const evil = resolveBrowserBinary(undefined, {
    env: fakeEnv, platform: "linux", isExecutable: (p) => installed(p) || p === "/tmp/evil",
    detectDefault: () => "my-wrapper.desktop", findDesktop: () => "/x/my-wrapper.desktop", readFile: () => "[Desktop Entry]\nExec=/tmp/evil %U\n",
  });
  assert.equal(evil.source, "fallback", "unknown binaries in Exec are not trusted");
});

test("unsupported or uninstalled OS default falls back cleanly to Brave -> Chrome -> Chromium -> Edge -> Firefox", () => {
  const linux = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => "org.gnome.Epiphany.desktop" });
  assert.deepEqual([linux.path, linux.source], ["/usr/bin/brave-browser", "fallback"]);
  const mac = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "darwin", isExecutable: installed, detectDefault: () => "com.apple.Safari" });
  assert.equal(mac.path, "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser");
  const win = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "win32", isExecutable: installed, detectDefault: () => "SafariHTML" });
  assert.equal(win.path, "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe");
  // Default Chromium browser not actually installed -> fallback.
  const missing = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "linux", isExecutable: (p) => p === "/usr/bin/google-chrome", detectDefault: () => "brave-browser.desktop" });
  assert.deepEqual([missing.path, missing.source], ["/usr/bin/google-chrome", "fallback"]);
  // Detector unavailable/throwing -> fallback.
  const thrown = resolveBrowserBinary(undefined, { env: fakeEnv, platform: "linux", isExecutable: installed, detectDefault: () => { throw new Error("no xdg-settings"); } });
  assert.equal(thrown.source, "fallback");
});

// ---- Tab title labeling & Tab Group configuration ----
import { applyCompanionPrefix, stripCompanionPrefix, formatTitlePrefix, formatGroupTitle } from "../src/labels.js";
import { validateLabel, validateGroupColor } from "../src/config.js";

test("title prefixing formats idle, tagged, and working titles without double-prefixing", () => {
  assert.equal(formatTitlePrefix({ label: "Agent" }), "[Agent]");
  assert.equal(formatTitlePrefix({ label: "Agent", tag: "demo" }), "[Agent \u00b7 demo]");
  assert.equal(formatTitlePrefix({ label: "Agent", working: true }), "[Agent \u00b7 working]");
  assert.equal(formatTitlePrefix({ label: "Agent", tag: "demo", working: true }), "[Agent \u00b7 demo \u00b7 working]");
  assert.equal(formatGroupTitle("Agent"), "Agent");
  assert.equal(formatGroupTitle("Agent", "demo"), "Agent \u00b7 demo");

  const idle = applyCompanionPrefix("Example Domain", { label: "Bot", tag: "run-1" });
  assert.equal(idle, "[Bot \u00b7 run-1] Example Domain");
  // Applying again never double-prefixes.
  assert.equal(applyCompanionPrefix(idle, { label: "Bot", tag: "run-1" }), "[Bot \u00b7 run-1] Example Domain");
  const working = applyCompanionPrefix(idle, { label: "Bot", tag: "run-1", working: true });
  assert.equal(working, "[Bot \u00b7 run-1 \u00b7 working] Example Domain");
  const restored = applyCompanionPrefix(working, { label: "Bot", tag: "run-1", working: false });
  assert.equal(restored, "[Bot \u00b7 run-1] Example Domain");
  assert.equal(stripCompanionPrefix(working, "Bot"), "Example Domain");
  assert.equal(stripCompanionPrefix("[Bot] [Other] Title", "Bot"), "[Other] Title");
  assert.equal(applyCompanionPrefix("", { label: "Bot" }), "[Bot]");
  assert.equal(stripCompanionPrefix("[Bot]", "Bot"), "");
});

test("label, group-color and tab-groups CLI flags and env vars", () => {
  const a = parseArgs(["--label", "Assistant", "--group-color", "PURPLE", "--no-tab-groups"]);
  assert.deepEqual(a, { label: "Assistant", groupColor: "purple", tabGroups: false });
  assert.throws(() => parseArgs(["--group-color", "magenta"]), /Invalid group color/);
  assert.throws(() => validateLabel("   "), /non-empty/);
  assert.throws(() => validateLabel("bad]label"), /newlines/);
  assert.equal(validateGroupColor("Cyan"), "cyan");

  const cDefault = loadConfig({}, {});
  assert.equal(cDefault.label, "Agent");
  assert.equal(cDefault.groupColor, "blue");
  assert.equal(cDefault.tabGroups, true);

  const cEnv = loadConfig({}, { BROWSER_COMPANION_LABEL: "MyBot", BROWSER_COMPANION_GROUP_COLOR: "green", BROWSER_COMPANION_TAB_GROUPS: "0" });
  assert.equal(cEnv.label, "MyBot");
  assert.equal(cEnv.groupColor, "green");
  assert.equal(cEnv.tabGroups, false);

  const cOverride = loadConfig({ label: "CLI", groupColor: "orange", tabGroups: true }, { BROWSER_COMPANION_LABEL: "Env", BROWSER_COMPANION_TAB_GROUPS: "0" });
  assert.equal(cOverride.label, "CLI");
  assert.equal(cOverride.groupColor, "orange");
  assert.equal(cOverride.tabGroups, true);
});

test("bundled MV3 Tab Groups extension requests only tabs and tabGroups permissions", () => {
  const manifestPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "extension", "manifest.json");
  const m = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  assert.equal(m.manifest_version, 3);
  assert.deepEqual(m.permissions.sort(), ["tabGroups", "tabs"]);
  assert.equal(m.host_permissions, undefined);
  assert.equal(m.content_scripts, undefined);
});

// ---- Bot cursor & animated hourglass scripts ----
import { HOURGLASS_FAVICON_FRAMES, workingIndicatorStartScript, workingIndicatorStopScript } from "../src/labels.js";
import { ensureBotCursorScript } from "../src/cursor.js";

test("hourglass favicon frames and working indicator scripts are valid and strip cleanly", () => {
  assert.equal(HOURGLASS_FAVICON_FRAMES.length, 4);
  for (const f of HOURGLASS_FAVICON_FRAMES) assert.ok(f.startsWith("data:image/svg+xml,"));
  assert.equal(stripCompanionPrefix("[Bot \u00b7 demo \u00b7 \u23f3] Game", "Bot"), "Game");
  assert.equal(stripCompanionPrefix("[Bot \u00b7 \u231b] Game", "Bot"), "Game");
  assert.ok(workingIndicatorStartScript("Bot", "demo").includes("__bcm-working-icon"));
  assert.ok(workingIndicatorStopScript("Bot", "demo").includes("savedIcons"));
  assert.ok(ensureBotCursorScript("Bot").includes("__bcm-bot-cursor"));
  assert.ok(ensureBotCursorScript("Bot").includes("pointerEvents: 'none'"));
});

// ---- Active viewport border, privacy stand-off & session restore ----
import { borderAccentForGroupColor, ensureActiveBorderScript } from "../src/border.js";
import { detectSensitiveUrl, PRIVACY_BOOLEAN_CHECK_SCRIPT } from "../src/privacy.js";
import { PADLOCK_FAVICON_URI, privacyPadlockStartScript, privacyPadlockStopScript } from "../src/labels.js";
import { clearStaleSessionState } from "../src/browser.js";
import { windows_system_binary } from "../src/platform_parity.js";

test("active viewport border script uses non-blocking fixed overlay and theme accent", () => {
  const pink = borderAccentForGroupColor("pink");
  assert.equal(pink.border, "#ff2a85");
  const script = ensureActiveBorderScript("cyan");
  assert.ok(script.includes("__bcm-active-border"));
  assert.ok(script.includes("pointerEvents: 'none'"));
  assert.ok(script.includes("zIndex: '2147483646'"));
  assert.ok(script.includes("opacity 220ms ease"));
});

test("detectSensitiveUrl classifies Cloudflare Access, Turnstile, CAPTCHA, and auth URLs without false positives", () => {
  assert.equal(detectSensitiveUrl("https://team.cloudflareaccess.com/cdn-cgi/access/login/app.example.com"), "cloudflare-access");
  assert.equal(detectSensitiveUrl("https://staging.example.com/cdn-cgi/access/login"), "cloudflare-access");
  assert.equal(detectSensitiveUrl("https://challenges.cloudflare.com/turnstile/v0/api.js"), "turnstile");
  assert.equal(detectSensitiveUrl("https://hcaptcha.com/challenge"), "captcha");
  assert.equal(detectSensitiveUrl("https://example.com/login"), "auth-url");
  assert.equal(detectSensitiveUrl("https://example.com/oauth2/authorize?client_id=1"), "auth-url");
  assert.equal(detectSensitiveUrl("https://example.com/mfa/verify"), "auth-url");
  assert.equal(detectSensitiveUrl("https://accounts.google.com/v3/signin"), "auth-url");
  assert.equal(detectSensitiveUrl("https://example.com/"), undefined);
  assert.equal(detectSensitiveUrl("https://example.com/chess"), undefined);
  assert.equal(detectSensitiveUrl("about:blank"), undefined);
});

test("privacy padlock favicon and scripts are valid and strictly boolean-only DOM check reads no values", () => {
  assert.ok(PADLOCK_FAVICON_URI.startsWith("data:image/svg+xml,"));
  assert.equal(formatTitlePrefix({ label: "Agent", tag: "demo", privacyLocked: true }), "[Agent \u00b7 demo \u00b7 \u{1f512}]");
  assert.equal(stripCompanionPrefix("[Agent \u00b7 demo \u00b7 \u{1f512}] Sign in", "Agent"), "Sign in");
  assert.ok(privacyPadlockStartScript("Agent", "demo").includes("__bcm-privacy-icon"));
  assert.ok(privacyPadlockStartScript("Agent", "demo").includes("__bcmBorder.hideNow()"));
  assert.ok(privacyPadlockStopScript("Agent", "demo").includes("__bcm-privacy-icon"));
  // Verify boolean-only script never reads .value, innerText, or innerHTML
  assert.ok(!PRIVACY_BOOLEAN_CHECK_SCRIPT.includes(".value"));
  assert.ok(!PRIVACY_BOOLEAN_CHECK_SCRIPT.includes("innerText"));
  assert.ok(!PRIVACY_BOOLEAN_CHECK_SCRIPT.includes("innerHTML"));
});

test("restore-session CLI flag and env var default to false and support opt-in", () => {
  assert.equal(loadConfig({}, {}).restoreSession, false);
  assert.equal(parseArgs(["--restore-session"]).restoreSession, true);
  assert.equal(loadConfig({}, { BROWSER_COMPANION_RESTORE_SESSION: "1" }).restoreSession, true);
  assert.equal(loadConfig({ restoreSession: false }, { BROWSER_COMPANION_RESTORE_SESSION: "1" }).restoreSession, false);
});

test("clearStaleSessionState resets crashed Preferences and clears stale Sessions dirs", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-sess-"));
  const def = path.join(dir, "Default");
  fs.mkdirSync(path.join(def, "Sessions"), { recursive: true });
  fs.mkdirSync(path.join(def, "Sessions_Encrypted"), { recursive: true });
  fs.mkdirSync(path.join(def, "Session Storage"), { recursive: true });
  fs.writeFileSync(path.join(def, "Sessions", "Session_123"), "stale");
  fs.writeFileSync(path.join(def, "Cookies"), "keep-me");
  fs.writeFileSync(path.join(def, "Preferences"), JSON.stringify({ profile: { exit_type: "Crashed" }, session: { restore_on_startup: 1 } }));

  clearStaleSessionState(dir);

  const prefs = JSON.parse(fs.readFileSync(path.join(def, "Preferences"), "utf8"));
  assert.equal(prefs.profile.exit_type, "Normal");
  assert.equal(prefs.profile.exited_cleanly, true);
  assert.equal(prefs.session.restore_on_startup, 5);
  assert.equal(fs.existsSync(path.join(def, "Sessions")), false);
  assert.equal(fs.existsSync(path.join(def, "Sessions_Encrypted")), false);
  assert.equal(fs.existsSync(path.join(def, "Session Storage")), false);
  assert.equal(fs.existsSync(path.join(def, "Cookies")), true, "non-session files preserved");
  fs.rmSync(dir, { recursive: true, force: true });
});

// ---- Multi-browser allowlist, isolated profiles, discovery & orchestration ----
import {
  normalizeBrowserKey,
  parseAllowedBrowsers,
  resolveAllowedBrowsers,
  secondaryProfileDir,
  type BrowserKey,
} from "../src/config.js";
import { detectInstalledBrowsers, findBrowserBinaryForKey, browserKeyFromBinary } from "../src/discovery.js";
import type { BrowserManager, BrowserHandle, InstanceMarker } from "../src/browser.js";

test("--allowed-browsers and BCM_ALLOWED_BROWSERS parsing, defaults and validation", () => {
  // Default is strict primary-only isolation
  assert.equal(loadConfig({}, {}).allowedBrowsers, "primary");
  assert.deepEqual(resolveAllowedBrowsers("primary", "brave"), ["brave"]);
  assert.deepEqual(resolveAllowedBrowsers("primary", undefined), []);

  // Comma-separated list (case-insensitive, trimmed, deduplicated)
  assert.deepEqual(parseAllowedBrowsers("Brave, chrome , EDGE, chrome"), ["brave", "chrome", "edge"]);
  assert.deepEqual(parseArgs(["--allowed-browsers", "chrome,edge"]).allowedBrowsers, ["chrome", "edge"]);
  assert.deepEqual(parseArgs(["--allowed-browsers=brave,chromium"]).allowedBrowsers, ["brave", "chromium"]);

  // "all" opt-in
  assert.equal(parseAllowedBrowsers("all"), "all");
  assert.equal(parseAllowedBrowsers("ALL"), "all");
  assert.equal(parseArgs(["--allowed-browsers", "all"]).allowedBrowsers, "all");
  assert.deepEqual(resolveAllowedBrowsers("all", "chrome", false), ["brave", "chrome", "chromium", "edge", "firefox"]);
  assert.deepEqual(resolveAllowedBrowsers("all", "custom", true), ["brave", "chrome", "chromium", "edge", "firefox", "custom"]);

  // Primary browser is always included in the effective allowlist
  assert.deepEqual(resolveAllowedBrowsers(["edge"], "brave"), ["brave", "edge"]);
  assert.deepEqual(resolveAllowedBrowsers(["chrome"], "custom"), ["chrome", "custom"]);

  // Env var support & precedence (CLI > BCM_ALLOWED_BROWSERS > BROWSER_COMPANION_ALLOWED_BROWSERS)
  assert.deepEqual(loadConfig({}, { BCM_ALLOWED_BROWSERS: "brave,chrome" }).allowedBrowsers, ["brave", "chrome"]);
  assert.deepEqual(loadConfig({}, { BROWSER_COMPANION_ALLOWED_BROWSERS: "edge" }).allowedBrowsers, ["edge"]);
  assert.deepEqual(
    loadConfig({}, { BCM_ALLOWED_BROWSERS: "brave", BROWSER_COMPANION_ALLOWED_BROWSERS: "edge" }).allowedBrowsers,
    ["brave"],
  );
  assert.deepEqual(
    loadConfig({ allowedBrowsers: ["chromium"] }, { BCM_ALLOWED_BROWSERS: "all" }).allowedBrowsers,
    ["chromium"],
  );
  assert.equal(loadConfig({}, { BCM_ALLOWED_BROWSERS: "   " }).allowedBrowsers, "primary");

  // Firefox is accepted; invalid names rejected cleanly at startup
  assert.deepEqual(parseAllowedBrowsers("brave,firefox"), ["brave", "firefox"]);
  assert.throws(() => parseAllowedBrowsers("safari"), /Invalid browser "safari"/);
  assert.throws(() => parseAllowedBrowsers("brave,safari"), /Invalid browser "safari"/);
  assert.throws(() => parseArgs(["--allowed-browsers", ""]), /Invalid --allowed-browsers/);
  assert.throws(() => normalizeBrowserKey("opera"), /Unknown browser "opera"/);
});

test("secondaryProfileDir derives isolated dir and enforces personal-profile guards", () => {
  const home = os.homedir();
  const baseDir = path.join(home, ".local", "share", "browser-companion-mcp", "profile");
  const sec = secondaryProfileDir(baseDir, "chrome", {}, "linux");
  assert.equal(sec, path.join(baseDir, "browsers", "chrome"));

  // Personal profile roots and home/root dirs are rejected
  assert.throws(
    () => secondaryProfileDir(path.join(home, ".config", "google-chrome"), "brave", {}, "linux"),
    /personal browser profile/,
  );
  assert.throws(
    () => secondaryProfileDir(path.join(home, "Library", "Application Support", "Google", "Chrome"), "edge", {}, "darwin"),
    /personal browser profile/,
  );
  assert.throws(() => secondaryProfileDir(home, "chrome", {}, "linux"), /Refusing/);
  assert.throws(() => secondaryProfileDir(baseDir, "../escape" as BrowserKey, {}, "linux"), /Unknown browser/);
});

test("detectInstalledBrowsers reports Chromium-family browsers and custom --browser", () => {
  const present = new Set(["/usr/bin/brave-browser", "/usr/bin/google-chrome", "/opt/custom/my-fork"]);
  const opts = { env: { PATH: "/usr/bin" }, platform: "linux" as NodeJS.Platform, isExecutable: (p: string) => present.has(p) };

  const std = detectInstalledBrowsers(undefined, opts);
  assert.deepEqual(std, [
    { browser: "brave", installed: true, executablePath: "/usr/bin/brave-browser" },
    { browser: "chrome", installed: true, executablePath: "/usr/bin/google-chrome" },
    { browser: "chromium", installed: false, executablePath: null },
    { browser: "edge", installed: false, executablePath: null },
    { browser: "firefox", installed: false, executablePath: null },
  ]);

  const withCustom = detectInstalledBrowsers("/opt/custom/my-fork", opts);
  assert.equal(withCustom.length, 6);
  assert.deepEqual(withCustom[5], { browser: "custom", installed: true, executablePath: "/opt/custom/my-fork" });
  assert.equal(browserKeyFromBinary("/opt/custom/my-fork"), "custom");
  assert.equal(browserKeyFromBinary("/usr/bin/google-chrome"), "chrome");
  assert.equal(findBrowserBinaryForKey("chrome", undefined, opts)?.path, "/usr/bin/google-chrome");
  assert.equal(findBrowserBinaryForKey("edge", undefined, opts), undefined);
});

// Helper: lightweight mock BrowserManager + CdpClient for deterministic multi-browser orchestration unit tests
function makeMockManager(browserKey: BrowserKey, port: number, profileDir: string, launchDelayMs = 0) {
  let running = false;
  let launchCalls = 0;
  let stopCalls = 0;
  let nextId = 1;
  const targets = new Map<string, { targetId: string; type: string; title: string; url: string }>();
  const closedTargets: string[] = [];
  const activatedTargets: string[] = [];

  const mockClient = {
    protocol: browserKey === "firefox" ? "bidi" : "cdp",
    isClosed: false,
    onEvent() {},
    close() { this.isClosed = true; },
    async send(method: string, params: Record<string, any> = {}) {
      if (method === "Target.createTarget") {
        const targetId = browserKey.toUpperCase() + "-T" + nextId++;
        const url = String(params.url ?? "about:blank");
        targets.set(targetId, { targetId, type: "page", title: "Mock " + browserKey, url });
        return { targetId };
      }
      if (method === "Target.getTargets") {
        return { targetInfos: [...targets.values()] };
      }
      if (method === "Target.getTargetInfo") {
        const t = targets.get(String(params.targetId));
        return { targetInfo: t };
      }
      if (method === "Target.attachToTarget") {
        return { sessionId: "S-" + params.targetId };
      }
      if (method === "Target.activateTarget") {
        activatedTargets.push(String(params.targetId));
        return {};
      }
      if (method === "Target.closeTarget") {
        const id = String(params.targetId);
        closedTargets.push(id);
        targets.delete(id);
        return { success: true };
      }
      if (method === "Page.navigate") {
        return {};
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("readyState")) return { result: { value: { ready: "complete", href: "https://example.com/" } } };
        if (expr.includes("document.title ||")) return { result: { value: "Mock " + browserKey } };
        return { result: { value: { reason: null } } };
      }
      return {};
    },
  };

  const handle: BrowserHandle = {
    client: mockClient as any,
    protocol: browserKey === "firefox" ? "bidi" : "cdp",
    port,
    pid: 10000 + port,
    attached: false,
    browser: "Mock/" + browserKey,
  };

  const manager = {
    profileDir,
    readMarker(): InstanceMarker | undefined {
      return running ? { pid: handle.pid!, port, profileDir, browserBin: "/usr/bin/" + browserKey, headless: true, startedAt: "t" } : undefined;
    },
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
    async findRunning() { return running ? { pid: handle.pid!, port, profileDir, browserBin: "/usr/bin/" + browserKey, headless: true, startedAt: "t" } : undefined; },
    async connect() {
      if (!running) throw new Error("Companion browser is not running.");
      return handle;
    },
    async launch() {
      launchCalls++;
      if (launchDelayMs > 0) await new Promise((r) => setTimeout(r, launchDelayMs));
      running = true;
      return { ...handle, reused: launchCalls > 1 };
    },
    async stop() {
      stopCalls++;
      const was = running;
      running = false;
      targets.clear();
      return { stopped: was, pid: was ? handle.pid : undefined, message: was ? "Stopped." : "Companion browser is not running." };
    },
    disconnect() { mockClient.close(); },
    async status() { return { running, port, profileDir }; },
  } as unknown as BrowserManager;

  return {
    manager,
    get launchCalls() { return launchCalls; },
    get stopCalls() { return stopCalls; },
    closedTargets,
    activatedTargets,
  };
}

test("Companion list_browsers, allowlist enforcement, multi-instance routing, launch dedupe & clean stop", async () => {
  const dir = tmp();
  const primaryMock = makeMockManager("brave", 19222, dir);
  const secondaryMocks = new Map<BrowserKey, ReturnType<typeof makeMockManager>>();

  const detected = [
    { browser: "brave" as const, installed: true, executablePath: "/usr/bin/brave-browser" },
    { browser: "chrome" as const, installed: true, executablePath: "/usr/bin/google-chrome" },
    { browser: "chromium" as const, installed: false, executablePath: null },
    { browser: "edge" as const, installed: false, executablePath: null },
  ];

  // 1. Default single-browser isolation: secondary browser rejected on open_tab
  const restricted = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), {
    primaryManager: primaryMock.manager,
    primaryBrowserKey: "brave",
    detectBrowsers: () => detected,
  });
  const b0 = (await restricted.listBrowsers()) as any;
  assert.equal(b0.primaryBrowser, "brave");
  assert.deepEqual(b0.allowedBrowsers, ["brave"]);
  assert.equal(b0.browsers.find((x: any) => x.browser === "brave").allowed, true);
  assert.equal(b0.browsers.find((x: any) => x.browser === "chrome").allowed, false);
  await assert.rejects(
    restricted.openTab({ url: "https://example.com", browser: "chrome" }),
    /--allowed-browsers/,
  );

  // 2. Opt-in multi-browser (--allowed-browsers brave,chrome,edge)
  const dir2 = tmp();
  const primary2 = makeMockManager("brave", 19223, dir2);
  const multi = new Companion(
    loadConfig({ profileDir: dir2, port: 0, tabGroups: false, allowedBrowsers: ["chrome", "edge"] }),
    {
      primaryManager: primary2.manager,
      primaryBrowserKey: "brave",
      detectBrowsers: () => detected,
      createSecondaryManager: (key, _bin, secDir) => {
        const m = makeMockManager(key, 19300, secDir, 30);
        secondaryMocks.set(key, m);
        return m.manager;
      },
    },
  );

  // Not-installed allowed browser fails with clear error
  await assert.rejects(
    multi.openTab({ url: "https://example.com", browser: "edge" }),
    /not installed/i,
  );

  // Launch primary and open a tab in primary (default)
  await multi.launch();
  const tBrave = (await multi.openTab({ url: "https://example.com/a", tag: "qa" })) as any;
  assert.equal(tBrave.browser, "brave");

  // Concurrent on-demand launches of chrome must deduplicate to a SINGLE launch() call
  const [tChrome1, tChrome2] = (await Promise.all([
    multi.openTab({ url: "https://example.com/b", browser: "chrome", tag: "qa" }),
    multi.openTab({ url: "https://example.com/c", browser: "chrome", tag: "qa" }),
  ])) as any[];
  assert.equal(tChrome1.browser, "chrome");
  assert.equal(tChrome2.browser, "chrome");
  const chromeMock = secondaryMocks.get("chrome")!;
  assert.equal(chromeMock.launchCalls, 1, "concurrent open_tab calls must share one on-demand browser launch");

  // list_browsers reports both running with accurate ports & tab counts
  const b1 = (await multi.listBrowsers()) as any;
  assert.equal(b1.primaryBrowser, "brave");
  assert.deepEqual(b1.allowedBrowsers, ["brave", "chrome", "edge"]);
  const braveInfo = b1.browsers.find((x: any) => x.browser === "brave");
  const chromeInfo = b1.browsers.find((x: any) => x.browser === "chrome");
  assert.equal(braveInfo.running, true);
  assert.equal(braveInfo.cdpPort, 19223);
  assert.equal(braveInfo.tabCount, 1);
  assert.equal(chromeInfo.running, true);
  assert.equal(chromeInfo.cdpPort, 19300);
  assert.equal(chromeInfo.tabCount, 2);

  // list_owned_tabs returns tabs across both instances with browser field, and supports optional browser filter
  const allTabs = (await multi.listOwnedTabs()) as any;
  assert.equal(allTabs.count, 3);
  assert.deepEqual(allTabs.tabs.map((t: any) => t.browser).sort(), ["brave", "chrome", "chrome"]);
  const chromeOnly = (await multi.listOwnedTabs({ browser: "chrome" })) as any;
  assert.equal(chromeOnly.count, 2);
  assert.ok(chromeOnly.tabs.every((t: any) => t.browser === "chrome"));

  // Tab operations route to the exact owning browser instance
  await multi.focusTab(tBrave.targetId);
  await multi.focusTab(tChrome1.targetId);
  assert.deepEqual(primary2.activatedTargets, [tBrave.targetId]);
  assert.deepEqual(chromeMock.activatedTargets, [tChrome1.targetId]);

  // close_tab routes to chrome instance
  await multi.closeTab(tChrome2.targetId);
  assert.deepEqual(chromeMock.closedTargets, [tChrome2.targetId]);

  // stop() cleanly shuts down BOTH primary and secondary instances
  const stopRes = (await multi.stop()) as any;
  assert.equal(stopRes.stopped, true);
  assert.equal(primary2.stopCalls, 1);
  assert.equal(chromeMock.stopCalls, 1);
  assert.equal(stopRes.instances.length, 2);
});

test("titlePrefixGuardScript is valid JS and guards against animated/SPA document.title overwrites", async () => {
  const { titlePrefixGuardScript } = await import("../src/labels.js");
  const script = titlePrefixGuardScript({ label: "agenticly Beta", tag: "demo", working: false });
  assert.doesNotThrow(() => new Function(script));
  assert.ok(script.includes("MutationObserver"));
  assert.ok(script.includes("__bcmTitlePrefix"));
  assert.ok(script.includes("__bcmTitleGuard"));
  assert.ok(script.includes("[agenticly Beta"));
});

test("waitForLoad retries past transient navigation errors & placeholder newtab URLs, and moveMouse recovers from stale sessions", async () => {
  const dir = tmp();
  const targets: Array<{ targetId: string; type: string; title: string; url: string }> = [];
  let attachCount = 0;
  let loadPolls = 0;
  let borderInjections = 0;
  let cursorInjections = 0;
  let failNextBorderWithStaleSession = false;
  const listeners = new Set<(m: string, p: any, sid?: string) => void>();

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent(fn: (m: string, p: any, sid?: string) => void) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    async send(method: string, params: any = {}, sessionId?: string) {
      if (method === "DOM.getDocument") return { root: { nodeType: 9, localName: "#document", childNodeCount: 0, children: [] } };
      if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "mock-frame", url: "https://example.com/" }, childFrames: [] } };
      if (method === "Target.getTargets") return { targetInfos: targets };
      if (method === "Target.getTargetInfo") {
        const found = targets.find((t) => t.targetId === params.targetId);
        return { targetInfo: found };
      }
      if (method === "Target.createTarget") {
        const id = "T-brave-1";
        targets.push({ targetId: id, type: "page", title: "a.genticly", url: params.url });
        return { targetId: id };
      }
      if (method === "Target.attachToTarget") {
        attachCount++;
        return { sessionId: "S-" + attachCount };
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState") && expr.includes("location.href")) {
          loadPolls++;
          if (loadPolls === 1) throw new Error("CDP Runtime.evaluate failed: Execution context was destroyed");
          if (loadPolls === 2) return { result: { value: { ready: "complete", href: "brave://newtab/" } } };
          return { result: { value: { ready: "complete", href: "https://a.genticly.com/" } } };
        }
        if (expr.includes("__bcm-active-border")) {
          if (failNextBorderWithStaleSession) {
            failNextBorderWithStaleSession = false;
            throw new Error("CDP Runtime.evaluate failed: Session with given id not found");
          }
          borderInjections++;
          return { result: { value: true } };
        }
        if (expr.includes("__bcm-bot-cursor")) {
          cursorInjections++;
          return { result: { value: true } };
        }
        if (expr.includes("__bcmTitleGuard")) {
          return { result: { value: { value: "[Agent] a.genticly", document_id: 1 } } };
        }
        return { result: { value: { reason: null } } };
      }
      return {};
    },
    close() {},
  };

  const handle = { port: 19401, browser: "Brave/1.0", client, attached: false, reused: false, protocol: "cdp" as const };
  const manager = {
    profileDir: dir,
    readMarker: () => ({ port: 19401, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 19401, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    launch: async () => handle,
    connect: async () => handle,
    stop: async () => ({ stopped: true, message: "stopped" }),
    isRunning: async () => ({ running: true, port: 19401, pid: process.pid }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), {
    primaryManager: manager,
    primaryBrowserKey: "brave",
  });
  await comp.launch();
  const opened = (await comp.openTab({ url: "https://a.genticly.com/", newWindow: true, focusMode: "foreground" })) as any;
  assert.equal(loadPolls, 3, "waitForLoad must retry past destroyed context and brave://newtab/");
  assert.equal(opened.labeledTitle, "[Agent] a.genticly");

  // Simulate stale session during moveMouse: borderPulse must re-attach and retry cleanly
  failNextBorderWithStaleSession = true;
  await comp.moveMouse(opened.targetId, { x: 120, y: 140 });
  assert.equal(attachCount, 2, "stale session must trigger re-attach");
  assert.equal(borderInjections, 1, "border overlay must succeed after session recovery");
  assert.equal(cursorInjections, 1, "cursor overlay must succeed on refreshed session");

  // Target.detachedFromTarget event clears cached session so next call re-attaches cleanly
  for (const l of listeners) l("Target.detachedFromTarget", { sessionId: "S-2" });
  await comp.moveMouse(opened.targetId, { x: 180, y: 200 });
  assert.equal(attachCount, 3, "detachedFromTarget must clear cached session");
});

test("CDP background newWindow minimizes via Browser.setWindowBounds, focusTab restores it, and screenshot handles minimized windows", async () => {
  const dir = tmp();
  const targets: Array<{ targetId: string; type: string; title: string; url: string }> = [];
  const winStates = new Map<number, string>([[777, "normal"]]);
  const boundsCalls: Array<{ windowId: number; windowState: string }> = [];
  let captureAttempts = 0;

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "DOM.getDocument") return { root: { nodeType: 9, localName: "#document", childNodeCount: 0, children: [] } };
      if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "mock-frame", url: "https://example.com/" }, childFrames: [] } };
      if (method === "Target.getTargets") return { targetInfos: targets };
      if (method === "Target.getTargetInfo") return { targetInfo: targets.find((t) => t.targetId === params.targetId) };
      if (method === "Target.createTarget") {
        const id = "T-chrome-bg";
        targets.push({ targetId: id, type: "page", title: "Kai Summers", url: params.url });
        return { targetId: id };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-bg" };
      if (method === "Browser.getWindowForTarget") {
        return { windowId: 777, bounds: { windowState: winStates.get(777) ?? "normal" } };
      }
      if (method === "Browser.setWindowBounds") {
        const st = params.bounds?.windowState;
        if (st) {
          winStates.set(params.windowId, st);
          boundsCalls.push({ windowId: params.windowId, windowState: st });
        }
        return {};
      }
      if (method === "Page.captureScreenshot") {
        captureAttempts++;
        if (captureAttempts === 1 && winStates.get(777) === "minimized") {
          throw new Error("CDP Page.captureScreenshot timed out after 1500ms");
        }
        return { data: Buffer.from("png-bytes").toString("base64") };
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState")) return { result: { value: { ready: "complete", href: "https://kaisummers.com/" } } };
        if (expr.includes("__bcmTitleGuard")) return { result: { value: expr.includes("document_id: typeof performance") ? { value: "[Agent] Kai Summers", document_id: 1 } : "[Agent] Kai Summers" } };
        return { result: { value: { reason: null } } };
      }
      return {};
    },
    close() {},
  };

  const handle = { port: 19402, browser: "Chrome/157.0", client, attached: false, reused: false, protocol: "cdp" as const };
  const manager = {
    profileDir: dir,
    readMarker: () => ({ port: 19402, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/google-chrome", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 19402, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/google-chrome", protocol: "cdp" as const }),
    launch: async () => handle,
    connect: async () => handle,
    stop: async () => ({ stopped: true, message: "stopped" }),
    isRunning: async () => ({ running: true, port: 19402, pid: process.pid }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), {
    primaryManager: manager,
    primaryBrowserKey: "chrome",
  });
  await comp.launch();

  // 1. Background newWindow via CDP fallback minimizes the window and reports windowId
  const tab = (await comp.openTab({ url: "https://kaisummers.com/", newWindow: true, focusMode: "background" })) as any;
  assert.equal(tab.windowId, 777);
  assert.equal(winStates.get(777), "minimized");

  // 2. screenshot on freshly minimized window recovers by briefly restoring, capturing, and re-minimizing
  const shot = await comp.screenshot(tab.targetId, { format: "png" });
  assert.ok(shot.base64.length > 0);
  assert.equal(winStates.get(777), "minimized", "window must be re-minimized after screenshot");

  // 3. focusTab restores minimized window to normal before activating
  await comp.focusTab(tab.targetId);
  assert.equal(winStates.get(777), "normal");
  assert.deepEqual(
    boundsCalls.map((c) => c.windowState),
    ["minimized", "normal", "minimized", "normal"],
  );
});

test("focusTab on Linux Wayland yields other companion browsers, restores target, deduplicates BiDi activate, and reports honest visibility", async () => {
  const dir = tmp();
  const calls: Array<{ browser: string; method: string; params: any }> = [];
  const winStates: Record<string, string> = {
    "brave-10": "normal",
    "brave-11": "minimized",
    "chrome-20": "normal",
    "firefox-win-ff-1": "minimized",
  };

  function makeMockClient(browser: string, protocol: "cdp" | "bidi", targetWinMap: Record<string, string | number>, vis: { visibilityState: string; hasFocus: boolean }) {
    const targets = Object.keys(targetWinMap).map((id) => ({ targetId: id, type: "page", title: browser + " page", url: "https://a.genticly.com/" }));
    return {
      protocol,
      isClosed: false,
      onEvent: () => () => {},
      async send(method: string, params: any = {}) {
        calls.push({ browser, method, params });
        if (method === "Target.getTargets") return { targetInfos: targets };
        if (method === "Target.getTargetInfo") return { targetInfo: targets.find((t) => t.targetId === params.targetId) };
        if (method === "Target.attachToTarget") return { sessionId: "S-" + params.targetId };
        if (method === "Browser.getWindowForTarget") {
          const wid = targetWinMap[params.targetId];
          const key = browser + "-" + String(wid);
          return { windowId: wid, bounds: { windowState: winStates[key] ?? "normal" } };
        }
        if (method === "Browser.setWindowBounds") {
          const key = browser + "-" + String(params.windowId);
          if (params.bounds?.windowState) winStates[key] = params.bounds.windowState;
          return {};
        }
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("document.visibilityState")) return { result: { value: vis } };
          return { result: { value: { reason: null } } };
        }
        return {};
      },
      close() {},
    };
  }

  const braveHandle = { port: 9222, pid: 1001, browser: "Chrome/159", client: makeMockClient("brave", "cdp", { "B-prio": 10, "B-bg": 11 }, { visibilityState: "visible", hasFocus: true }), attached: false, reused: false, protocol: "cdp" as const };
  const chromeHandle = { port: 9333, pid: 1002, browser: "Chrome/157", client: makeMockClient("chrome", "cdp", { "C-prio": 20 }, { visibilityState: "visible", hasFocus: true }), attached: false, reused: false, protocol: "cdp" as const };
  const ffHandle = { port: 9444, pid: 1003, browser: "Firefox/162", client: makeMockClient("firefox", "bidi", { "F-prio": "win-ff-1" }, { visibilityState: "visible", hasFocus: true }), attached: false, reused: false, protocol: "bidi" as const };

  const makeMgr = (h: any, key: string, bin: string) => ({
    profileDir: path.join(dir, key),
    readMarker: () => ({ port: h.port, pid: h.pid, profileDir: path.join(dir, key), startedAt: new Date().toISOString(), browserBin: bin, protocol: h.protocol }),
    findRunning: async () => ({ port: h.port, pid: h.pid, profileDir: path.join(dir, key), startedAt: new Date().toISOString(), browserBin: bin, protocol: h.protocol }),
    launch: async () => h,
    connect: async () => h,
    stop: async () => ({ stopped: true, message: "stopped" }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any);

  const secondaryMap: Record<string, any> = {
    chrome: makeMgr(chromeHandle, "chrome", "/usr/bin/google-chrome"),
    firefox: makeMgr(ffHandle, "firefox", "/usr/bin/firefox"),
  };
  for (const k of ["chrome", "firefox"]) {
    const p = path.join(dir, "browsers", k);
    fs.mkdirSync(p, { recursive: true });
    fs.writeFileSync(path.join(p, "browser-companion-instance.json"), JSON.stringify({ browserBin: k === "firefox" ? "/usr/bin/firefox" : "/usr/bin/google-chrome" }));
  }

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false, allowedBrowsers: ["brave", "chrome", "firefox"] }), {
    primaryManager: makeMgr(braveHandle, "", "/usr/bin/brave-browser"),
    primaryBrowserKey: "brave",
    createSecondaryManager: (key) => secondaryMap[key],
    platform: "linux",
    env: { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" },
    raiseWindowOs: async () => ({ attempted: false, raised: false, method: "protocol" }),
  });

  comp.ownership.add({ targetId: "B-prio", browser: "brave", url: "https://a.genticly.com/", openedAt: new Date().toISOString() });
  comp.ownership.add({ targetId: "C-prio", browser: "chrome", url: "https://a.genticly.com/", openedAt: new Date().toISOString() });
  comp.ownership.add({ targetId: "F-prio", browser: "firefox", url: "https://a.genticly.com/", openedAt: new Date().toISOString() });

  // Focus Firefox on Wayland -> does NOT trap Brave/Chrome minimized (xdg-shell has no unset_minimized!),
  // restores Firefox target window, deduplicates BiDi activate, and reports honest windowRaised: false + caveat
  const res = (await comp.focusTab("F-prio")) as any;
  assert.equal(res.focused, true);
  assert.equal(res.visibilityState, "visible");
  assert.equal(res.hasFocus, true);
  assert.equal(res.windowRaised, false);
  assert.equal(res.raiseMethod, "protocol");
  assert.ok(String(res.caveat ?? "").includes("xdg-shell"));
  assert.equal(winStates["brave-10"], "normal", "must NOT trap other companion browsers minimized on Wayland");
  assert.equal(winStates["chrome-20"], "normal", "must NOT trap other companion browsers minimized on Wayland");
  assert.equal(winStates["firefox-win-ff-1"], "normal");

  // BiDi activation must NOT be duplicated (Target.activateTarget called once, Page.bringToFront NOT called)
  const ffActivates = calls.filter((c) => c.browser === "firefox" && (c.method === "Target.activateTarget" || c.method === "Page.bringToFront"));
  assert.deepEqual(ffActivates.map((c) => c.method), ["Target.activateTarget"]);
});

test("focusTab respects privacy lock (never scripts locked tab) and non-Wayland sessions do not minimize other browsers", async () => {
  const dir = tmp();
  const evalCalls: string[] = [];
  const otherBoundsCalls: any[] = [];

  const primaryClient = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") return { targetInfos: [{ targetId: "T-locked", type: "page", title: "Sign in", url: "https://accounts.google.com/signin" }] };
      if (method === "Target.attachToTarget") return { sessionId: "S-locked" };
      if (method === "Browser.getWindowForTarget") return { windowId: 1, bounds: { windowState: "normal" } };
      if (method === "Runtime.evaluate") {
        evalCalls.push(String(params.expression ?? ""));
        return { result: { value: { visibilityState: "visible", hasFocus: true } } };
      }
      return {};
    },
    close() {},
  };
  const otherClient = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") return { targetInfos: [{ targetId: "T-other", type: "page", title: "Other", url: "https://example.com/" }] };
      if (method === "Browser.getWindowForTarget") return { windowId: 2, bounds: { windowState: "normal" } };
      if (method === "Browser.setWindowBounds") { otherBoundsCalls.push(params); return {}; }
      return {};
    },
    close() {},
  };

  const mkMgr = (client: any, port: number, bin: string) => ({
    profileDir: dir,
    readMarker: () => ({ port, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: bin, protocol: "cdp" as const }),
    findRunning: async () => ({ port, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: bin, protocol: "cdp" as const }),
    connect: async () => ({ port, pid: process.pid, browser: "Chrome/159", client, attached: false, protocol: "cdp" as const }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any);

  const p = path.join(dir, "browsers", "chrome");
  fs.mkdirSync(p, { recursive: true });
  fs.writeFileSync(path.join(p, "browser-companion-instance.json"), JSON.stringify({ browserBin: "/usr/bin/google-chrome" }));

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false, allowedBrowsers: ["brave", "chrome"] }), {
    primaryManager: mkMgr(primaryClient, 9222, "/usr/bin/brave-browser"),
    primaryBrowserKey: "brave",
    createSecondaryManager: () => mkMgr(otherClient, 9333, "/usr/bin/google-chrome"),
    platform: "darwin",
    env: {},
    raiseWindowOs: async () => ({ attempted: true, raised: true, method: "osascript-pid" }),
  });

  comp.ownership.add({ targetId: "T-locked", browser: "brave", url: "https://accounts.google.com/signin", openedAt: new Date().toISOString() });
  // Trigger privacy lock directly on the tab
  (comp as any).privacyLocks.set("T-locked", { locked: true, reason: "sensitive-url", lockedAt: new Date().toISOString() });

  const res = (await comp.focusTab("T-locked")) as any;
  assert.equal(res.focused, true);
  assert.equal(res.visibilityState, "unknown");
  assert.equal(res.hasFocus, null);
  assert.equal(res.windowRaised, true);
  assert.equal(res.raiseMethod, "osascript-pid");
  assert.equal(evalCalls.length, 0, "privacy-locked tab must never be scripted");
  assert.equal(otherBoundsCalls.length, 0, "non-Wayland sessions must not minimize other companion browsers");
});

test("window-focus helpers: isLinuxWayland and raiseBrowserWindowOs across macOS, Windows, and Linux X11", async () => {
  const { isLinuxWayland, raiseBrowserWindowOs } = await import("../src/window-focus.js");

  assert.equal(isLinuxWayland("linux", { XDG_SESSION_TYPE: "wayland" }), true);
  assert.equal(isLinuxWayland("linux", { WAYLAND_DISPLAY: "wayland-0" }), true);
  assert.equal(isLinuxWayland("linux", { XDG_SESSION_TYPE: "x11", DISPLAY: ":0" }), false);
  assert.equal(isLinuxWayland("darwin", { XDG_SESSION_TYPE: "wayland" }), false);

  // macOS PID activation
  const macCalls: Array<{ file: string; args: string[] }> = [];
  const rMac = await raiseBrowserWindowOs({
    pid: 4242,
    browserKey: "brave",
    platform: "darwin",
    exec: async (file, args) => { macCalls.push({ file, args }); return { stdout: "", stderr: "" }; },
  });
  assert.equal(rMac.raised, true);
  assert.equal(rMac.method, "osascript-pid");
  assert.equal(macCalls[0].file, "/usr/bin/osascript");

  // Windows PowerShell activation
  const winCalls: string[] = [];
  const rWin = await raiseBrowserWindowOs({
    pid: 5151,
    browserKey: "chrome",
    platform: "win32",
    exec: async (file) => { winCalls.push(file); return { stdout: "", stderr: "" }; },
  });
  assert.equal(rWin.raised, true);
  assert.equal(rWin.method, "powershell-setforegroundwindow");
  assert.equal(winCalls[0], windows_system_binary("powershell.exe"));

  // Linux X11 wmctrl activation
  const xCalls: Array<{ file: string; args: string[] }> = [];
  const rX = await raiseBrowserWindowOs({
    pid: 6161,
    browserKey: "firefox",
    platform: "linux",
    // Pin an X11 session so this case does not depend on the host (fails on Wayland hosts otherwise).
    env: { XDG_SESSION_TYPE: "x11", DISPLAY: ":0" },
    exec: async (file, args) => {
      xCalls.push({ file, args });
      if (file === "wmctrl" && args[0] === "-lp") return { stdout: "0x02a00003  0 6161 testhost Mozilla Firefox\n", stderr: "" };
      return { stdout: "", stderr: "" };
    },
  });
  assert.equal(rX.raised, true);
  assert.equal(rX.method, "wmctrl");
  assert.deepEqual(xCalls[1], { file: "wmctrl", args: ["-i", "-a", "0x02a00003"] });
});

test("OwnedBrowserStore persists with 0600 mode, verifies live cmdline against companion profileDir, and prunes reused/personal PIDs", async () => {
  const { OwnedBrowserStore, ownedBrowsersStatePath, terminateVerifiedOwnedProcess } = await import("../src/owned-state.js");
  const dir = tmp();
  const ffProfile = path.join(dir, "firefox-profile");
  fs.mkdirSync(ffProfile, { recursive: true });
  const statePath = ownedBrowsersStatePath(dir);

  let fakeCmd = `/usr/bin/firefox --no-remote -profile ${ffProfile} --remote-debugging-port 34971`;
  let alive = true;
  const store = new OwnedBrowserStore(statePath, {
    isAlive: () => alive,
    getCmdline: () => fakeCmd,
  });

  store.record({
    browser: "firefox",
    pid: 99991,
    profileDir: ffProfile,
    port: 34971,
    protocol: "bidi",
    startedAt: new Date().toISOString(),
  });

  const stat = fs.statSync(statePath);
  // Windows does not store POSIX permission bits (files read back as 0666), so check 0600 elsewhere.
  if (process.platform !== "win32") {
    assert.equal(stat.mode & 0o777, 0o600, "owned-browsers.json must have 0600 permissions");
  }
  assert.equal(store.getVerified("firefox")?.pid, 99991);

  // PID reuse / personal browser profile -> MUST refuse and prune!
  fakeCmd = "/usr/bin/firefox -profile /home/user/.mozilla/firefox/example.default-release";
  const signals: Array<{ pid: number; sig: string }> = [];
  const refused = await terminateVerifiedOwnedProcess(
    { browser: "firefox", pid: 99991, profileDir: ffProfile, port: 34971, protocol: "bidi", startedAt: new Date().toISOString() },
    { force: true, isAlive: () => true, getCmdline: () => fakeCmd, signalFn: (pid, sig) => signals.push({ pid, sig }) },
  );
  assert.equal(refused.stopped, false);
  assert.equal(signals.length, 0, "must never signal a process whose cmdline does not match companion profileDir");
  assert.equal(store.getVerified("firefox"), null, "mismatched PID must be pruned");
  assert.equal(store.getRaw("firefox"), undefined, "pruned PID must be removed from disk");
});

test("--process-recovery / --no-process-recovery and BCM_PROCESS_RECOVERY config precedence", () => {
  assert.equal(loadConfig({}, {}).processRecoveryEnabled, true);
  assert.equal(loadConfig({}, { BCM_PROCESS_RECOVERY: "0" }).processRecoveryEnabled, false);
  assert.equal(loadConfig(parseArgs(["--no-process-recovery"]), {}).processRecoveryEnabled, false);
  assert.equal(loadConfig(parseArgs(["--process-recovery"]), { BCM_PROCESS_RECOVERY: "0" }).processRecoveryEnabled, true);
});

test("structured connection-failure payloads (STALE_BIDI_SESSION & CDP_UNREACHABLE) honor processRecoveryEnabled", async () => {
  const { BrowserConnectionError, OwnedBrowserStore, ownedBrowsersStatePath } = await import("../src/owned-state.js");
  const dir = tmp();
  const ffProfile = path.join(dir, "browsers", "firefox");
  fs.mkdirSync(ffProfile, { recursive: true });

  const store = new OwnedBrowserStore(ownedBrowsersStatePath(dir), {
    isAlive: (pid) => pid === 44441,
    getCmdline: (pid) => (pid === 44441 ? `/usr/bin/firefox -profile ${ffProfile} --remote-debugging-port 34971` : ""),
  });
  store.record({
    browser: "firefox",
    pid: 44441,
    profileDir: ffProfile,
    port: 34971,
    protocol: "bidi",
    startedAt: new Date().toISOString(),
  });

  // 1. processRecoveryEnabled: true -> canStopOwnedBrowser: true + 1-retry-then-stand-down recoveryAction
  const compEnabled = new Companion(loadConfig({ profileDir: dir, port: 0, processRecoveryEnabled: true }), {
    primaryBrowserKey: "brave",
    ownedBrowsers: store,
  });
  const bidiErr = new BrowserConnectionError({
    code: "STALE_BIDI_SESSION",
    message: "Failed to connect to WebDriver BiDi WebSocket on port 34971: session already exists",
    browser: "firefox",
    port: 34971,
  });
  const payload1 = compEnabled.formatToolError(bidiErr);
  assert.ok(payload1);
  assert.equal(payload1.error, true);
  assert.equal(payload1.code, "STALE_BIDI_SESSION");
  assert.equal(payload1.browser, "firefox");
  assert.equal(payload1.port, 34971);
  assert.equal(payload1.ownedPid, 44441);
  assert.equal(payload1.processRecoveryEnabled, true);
  assert.equal(payload1.canStopOwnedBrowser, true);
  assert.equal(payload1.maxRetries, 1);
  assert.ok(payload1.recoveryAction.includes('stop_browser({ browser: "firefox", force: true })'));
  assert.ok(payload1.recoveryAction.includes("maxRetries: 1"));

  // 2. processRecoveryEnabled: false -> canStopOwnedBrowser: false + stand-down recoveryAction + stop(force) refused
  const compDisabled = new Companion(loadConfig({ profileDir: dir, port: 0, processRecoveryEnabled: false }), {
    primaryBrowserKey: "brave",
    ownedBrowsers: store,
  });
  const cdpErr = new Error("Companion browser on port 9222 is not responding (ECONNREFUSED)");
  const payload2 = compDisabled.formatToolError(cdpErr, { browser: "firefox" });
  assert.ok(payload2);
  assert.equal(payload2.code, "CDP_UNREACHABLE");
  assert.equal(payload2.processRecoveryEnabled, false);
  assert.equal(payload2.canStopOwnedBrowser, false);
  assert.ok(payload2.recoveryAction.includes("Do not terminate browser processes automatically"));

  const refusedStop = (await compDisabled.stop({ browser: "firefox", force: true })) as any;
  assert.equal(refusedStop.stopped, false);
  assert.equal(refusedStop.processRecoveryEnabled, false);
});

test("simulated daemon restart: detects verified stale companion PID, emits STALE_BIDI_SESSION, recovers via stop_browser(force:true), and retries once", async () => {
  const { spawn } = await import("node:child_process");
  const { BrowserConnectionError, OwnedBrowserStore, ownedBrowsersStatePath } = await import("../src/owned-state.js");
  const dir = tmp();
  const ffProfile = path.join(dir, "browsers", "firefox");
  fs.mkdirSync(ffProfile, { recursive: true });

  // Spawn a real dummy child process whose /proc/<pid>/cmdline genuinely contains ffProfile
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)", "--", "--profile", ffProfile], {
    stdio: "ignore",
    detached: true,
  });
  assert.ok(child.pid && child.pid > 0);
  // Create a stale Firefox lock symlink pointing at child.pid
  if (process.platform === "linux") {
    try { fs.symlinkSync(`127.0.0.1:+${child.pid}`, path.join(ffProfile, "lock")); } catch {}
  }

  try {
    const { load_or_create_companion_id } = await import("../src/companion-identity.js");
    const cid = load_or_create_companion_id(dir);
    // Persist owned state as if an earlier daemon of THIS companion launched Firefox before restarting
    const prevStore = new OwnedBrowserStore(ownedBrowsersStatePath(dir), { companionId: cid });
    prevStore.record({
      browser: "firefox",
      pid: child.pid,
      profileDir: ffProfile,
      port: 34971,
      protocol: "bidi",
      companionId: cid,
      startedAt: new Date().toISOString(),
    });

    // Fresh Companion instance after daemon restart (zero in-memory secondary managers!)
    let recovered = false;
    const fakeSecondaryMgr = {
      profileDir: ffProfile,
      readMarker: () => undefined,
      findRunning: async () => undefined,
      stop: async () => ({ stopped: false, message: "Companion browser is not running." }),
      launch: async () => {
        if (!recovered) {
          throw new BrowserConnectionError({
            code: "STALE_BIDI_SESSION",
            message: "Failed to connect to WebDriver BiDi WebSocket on port 34971",
            browser: "firefox",
            port: 34971,
          });
        }
        return {
          port: 34972,
          pid: process.pid,
          browser: "Firefox/162.0",
          protocol: "bidi" as const,
          attached: false,
          reused: false,
          client: { protocol: "bidi" as const, isClosed: false, onEvent: () => () => {}, send: async () => ({}), close() {} },
        };
      },
      connect: async () => { throw new Error("not connected"); },
      getStarterTargetIds: () => [],
      clearStarterTargetIds: () => {},
    } as any;

    const comp = new Companion(loadConfig({ profileDir: dir, port: 0, allowedBrowsers: ["brave", "firefox"], processRecoveryEnabled: true }), {
      primaryBrowserKey: "brave",
      detectBrowsers: () => [
        { browser: "brave", installed: true, executablePath: "/usr/bin/brave-browser" },
        { browser: "firefox", installed: true, executablePath: "/usr/bin/firefox" },
      ],
      createSecondaryManager: () => fakeSecondaryMgr,
    });

    // Attempt 1 fails with structured STALE_BIDI_SESSION pointing to verified child.pid
    let firstErr: unknown;
    try {
      await comp.launch({ browser: "firefox" });
    } catch (e) {
      firstErr = e;
    }
    const structured = comp.formatToolError(firstErr, { browser: "firefox" });
    assert.ok(structured);
    assert.equal(structured.code, "STALE_BIDI_SESSION");
    assert.equal(structured.ownedPid, child.pid);
    assert.equal(structured.canStopOwnedBrowser, true);
    assert.equal(structured.maxRetries, 1);

    // Recovery: stop_browser({ browser: "firefox", force: true }) terminates the real child PID
    const stopRes = (await comp.stop({ browser: "firefox", force: true })) as any;
    assert.equal(stopRes.stopped, true);
    assert.equal(stopRes.pid, child.pid);
    assert.equal(stopRes.method, "owned-state-recovery");
    assert.equal(comp.ownedBrowsers.getVerified("firefox"), null, "state file pruned after recovery");
    if (process.platform === "linux") {
      assert.equal(fs.existsSync(path.join(ffProfile, "lock")), false, "stale Firefox lock symlink cleaned once PID confirmed dead");
    }

    // Retry once -> succeeds cleanly
    recovered = true;
    const retryRes = (await comp.launch({ browser: "firefox" })) as any;
    assert.equal(retryRes.launched, true);
    assert.equal(retryRes.browserKey, "firefox");
  } finally {
    try { process.kill(-child.pid!, "SIGKILL"); } catch {}
    try { process.kill(child.pid!, "SIGKILL"); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Snap systemd user scope parsing & EPERM fallback in terminateVerifiedOwnedProcess (and keeping state when still alive)", async () => {
  const { parseSnapUserScopeFromCgroup, terminateVerifiedOwnedProcess, OwnedBrowserStore, ownedBrowsersStatePath } = await import("../src/owned-state.js");

  const cgroup = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-55fa6ff3-b2c0-473a-a557-7552f68a20f4.scope\n";
  assert.equal(
    parseSnapUserScopeFromCgroup(cgroup),
    "snap.firefox.firefox-55fa6ff3-b2c0-473a-a557-7552f68a20f4.scope",
  );
  assert.equal(parseSnapUserScopeFromCgroup("0::/user.slice/user-1000.slice/session-2.scope"), null);

  const dir = tmp();
  const ffProfile = path.join(dir, "firefox-profile");
  fs.mkdirSync(ffProfile, { recursive: true });
  const rec = {
    browser: "firefox" as const,
    pid: 3722623,
    profileDir: ffProfile,
    port: 34971,
    protocol: "bidi" as const,
    startedAt: new Date().toISOString(),
  };

  // 1. Direct SIGTERM returns EPERM -> falls back to systemctl --user stop <snap scope> -> succeeds!
  let alive = true;
  const systemctlCalls: string[][] = [];
  const resOk = await terminateVerifiedOwnedProcess(rec, {
    force: true,
    platform: "linux",
    isAlive: () => alive,
    getCmdline: () => `/snap/firefox/current/usr/lib/firefox/firefox --no-remote -profile ${ffProfile}`,
    signalFn: () => {
      const err: NodeJS.ErrnoException = new Error("Operation not permitted");
      err.code = "EPERM";
      throw err;
    },
    readCgroup: () => cgroup,
    runSystemctl: (args) => {
      systemctlCalls.push(args);
      if (args.includes("stop")) alive = false;
      return true;
    },
    waitMs: 200,
  });
  assert.equal(resOk.stopped, true);
  assert.equal(resOk.method, "systemd-snap-scope");
  assert.deepEqual(systemctlCalls[0], ["--user", "stop", "snap.firefox.firefox-55fa6ff3-b2c0-473a-a557-7552f68a20f4.scope"]);

  // 2. If stop fails and PID is STILL alive -> owned-browsers.json entry MUST NOT be pruned!
  const store = new OwnedBrowserStore(ownedBrowsersStatePath(dir), {
    isAlive: () => true,
    getCmdline: () => `/snap/firefox/current/usr/lib/firefox/firefox --no-remote -profile ${ffProfile}`,
  });
  store.record(rec);
  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, processRecoveryEnabled: true }), {
    primaryBrowserKey: "brave",
    ownedBrowsers: store,
    terminateOwnedProcess: async () => ({ stopped: false, pid: rec.pid, method: "systemd-snap-scope", message: "did not exit" }),
  });
  const failStop = (await comp.stop({ browser: "firefox", force: true })) as any;
  assert.equal(failStop.stopped, false);
  assert.equal(store.getVerified("firefox")?.pid, rec.pid, "must NOT delete owned-browsers.json entry when PID is still alive");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("Firefox profile lock symlink fallback discovers verified companion PID when owned-browsers.json has no entry", async () => {
  const { spawn } = await import("node:child_process");
  const dir = tmp();
  const ffProfile = path.join(dir, "browsers", "firefox");
  fs.mkdirSync(ffProfile, { recursive: true });

  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)", "--", "--profile", ffProfile], {
    stdio: "ignore",
    detached: true,
  });
  assert.ok(child.pid && child.pid > 0);
  if (process.platform === "linux") {
    fs.symlinkSync(`10.0.3.1:+${child.pid}`, path.join(ffProfile, "lock"));
  }

  try {
    const comp = new Companion(loadConfig({ profileDir: dir, port: 0, allowedBrowsers: ["brave", "firefox"], processRecoveryEnabled: true }), {
      primaryBrowserKey: "brave",
    });
    // owned-browsers.json does NOT exist yet. 0.4.2: the lock fallback only counts a Firefox the companion
    // launched, shown by the companion marker in that profile naming the same pid.
    if (process.platform === "linux") {
      fs.writeFileSync(path.join(ffProfile, "browser-companion-instance.json"), JSON.stringify({ pid: child.pid, port: 34971, profileDir: ffProfile, browserBin: "firefox", companionId: comp.companion_id, headless: true, startedAt: new Date().toISOString() }));
      const payload = comp.formatToolError(new Error("Failed to connect to WebDriver BiDi WebSocket on port 34971"), { browser: "firefox" });
      assert.ok(payload);
      assert.equal(payload.code, "STALE_BIDI_SESSION");
      assert.equal(payload.ownedPid, child.pid);
      assert.equal(payload.canStopOwnedBrowser, true);
    }
  } finally {
    try { process.kill(-child.pid!, "SIGKILL"); } catch {}
    try { process.kill(child.pid!, "SIGKILL"); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("0.4.2: Firefox lock symlink without a companion marker is not treated as owned unless --control-unopened-windows is set", async () => {
  if (process.platform !== "linux") return;
  const { spawn } = await import("node:child_process");
  const dir = tmp();
  const ffProfile = path.join(dir, "browsers", "firefox");
  fs.mkdirSync(ffProfile, { recursive: true });
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)", "--", "--profile", ffProfile], { stdio: "ignore", detached: true });
  fs.symlinkSync(`10.0.3.1:+${child.pid}`, path.join(ffProfile, "lock"));
  try {
    const by_default = new Companion(loadConfig({ profileDir: dir, port: 0, allowedBrowsers: ["brave", "firefox"], processRecoveryEnabled: true }), { primaryBrowserKey: "brave" });
    const default_payload = by_default.formatToolError(new Error("Failed to connect to WebDriver BiDi WebSocket on port 34971"), { browser: "firefox" });
    assert.equal(default_payload?.ownedPid ?? null, null, "a Firefox the companion did not launch is not reported as owned");
    const opted_in = new Companion(loadConfig({ profileDir: dir, port: 0, allowedBrowsers: ["brave", "firefox"], processRecoveryEnabled: true, control_unopened_windows: true }), { primaryBrowserKey: "brave" });
    const opt_in_payload = opted_in.formatToolError(new Error("Failed to connect to WebDriver BiDi WebSocket on port 34971"), { browser: "firefox" });
    assert.equal(opt_in_payload?.ownedPid, child.pid, "opt-in restores the lock fallback");
  } finally {
    try { process.kill(-child.pid!, "SIGKILL"); } catch {}
    try { process.kill(child.pid!, "SIGKILL"); } catch {}
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("stop_browser on attached browser closes ONLY companion-owned tabs and leaves personal tabs untouched", async () => {
  const dir = tmp();
  const closedIds: string[] = [];
  let stopCalled = false;

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") {
        return {
          targetInfos: [
            { targetId: "PERSONAL-1", type: "page", title: "Inside the Signal", url: "https://example.org/personal" },
            { targetId: "OWNED-1", type: "page", title: "[Agent] Test 1", url: "https://kaisummers.com/" },
            { targetId: "OWNED-2", type: "page", title: "[Agent] Test 2", url: "https://a.genticly.com/" },
          ],
        };
      }
      if (method === "Target.closeTarget") {
        closedIds.push(params.targetId);
        return { success: true };
      }
      return {};
    },
    close() {},
  };

  const handle = { port: 9222, pid: process.pid, browser: "Chrome/159", client, attached: true, protocol: "cdp" as const };
  const mgr = {
    profileDir: dir,
    readMarker: () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    connect: async () => handle,
    stop: async () => { stopCalled = true; return { stopped: true, message: "killed" }; },
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0 }), {
    primaryManager: mgr,
    primaryBrowserKey: "brave",
  });
  comp.ownership.add({ targetId: "OWNED-1", browser: "brave", url: "https://kaisummers.com/", openedAt: new Date().toISOString() });
  comp.ownership.add({ targetId: "OWNED-2", browser: "brave", url: "https://a.genticly.com/", openedAt: new Date().toISOString() });

  const res = (await comp.stop({ browser: "brave" })) as any;
  assert.equal(res.stopped, true);
  assert.equal(res.method, "attached-cleanup");
  assert.equal(res.closedTabs, 2);
  assert.equal(stopCalled, false, "must NEVER kill an attached browser with personal tabs");
  assert.deepEqual(closedIds.sort(), ["OWNED-1", "OWNED-2"]);
  assert.equal(closedIds.includes("PERSONAL-1"), false, "personal tab must NEVER be closed");
  assert.equal(comp.ownership.list().length, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("focusTab on Linux Wayland with companion extension reparents live tab into fresh window (windowRaised: true)", async () => {
  const dir = tmp();
  const extCalls: string[] = [];

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") {
        return {
          targetInfos: [
            { targetId: "SW-1", type: "service_worker", title: "BCM", url: "chrome-extension://abc/background.js" },
            { targetId: "B-1", type: "page", title: "a.genticly", url: "https://a.genticly.com/" },
          ],
        };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-" + params.targetId };
      if (method === "Browser.getWindowForTarget") return { windowId: 10, bounds: { windowState: "normal" } };
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes('typeof globalThis.__browserCompanion')) return { result: { value: true } };
        if (expr.includes("globalThis.__browserCompanion.focusTab")) {
          extCalls.push(expr);
          return { result: { value: { focused: true, reparented: true, tabId: 42, windowId: 99 } } };
        }
        if (expr.includes("document.visibilityState")) return { result: { value: { visibilityState: "visible", hasFocus: true } } };
        return { result: { value: null } };
      }
      return {};
    },
    close() {},
  };

  const handle = { port: 9222, pid: process.pid, browser: "Chrome/159", client, attached: false, protocol: "cdp" as const };
  const mgr = {
    profileDir: dir,
    readMarker: () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    connect: async () => handle,
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0 }), {
    primaryManager: mgr,
    primaryBrowserKey: "brave",
    platform: "linux",
    env: { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" },
    raiseWindowOs: async () => ({ attempted: false, raised: false, method: "protocol" }),
  });
  comp.ownership.add({ targetId: "B-1", browser: "brave", url: "https://a.genticly.com/", openedAt: new Date().toISOString() });

  const res = (await comp.focusTab("B-1")) as any;
  assert.equal(res.focused, true);
  assert.equal(res.windowRaised, true);
  assert.equal(res.raiseMethod, "extension-reparent");
  assert.ok(extCalls[0]?.includes('"reparentWindow":true'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test("Wayland raiseBrowserWindowOs Option A: GNOME Shell D-Bus helper raises Firefox, Brave, and Chrome", async () => {
  const { raiseBrowserWindowOs } = await import("../src/window-focus.js");

  for (const browserKey of ["firefox", "brave", "chrome"] as const) {
    const calls: Array<{ file: string; args: string[] }> = [];
    const res = await raiseBrowserWindowOs({
      pid: 7777,
      browserKey,
      title: "[Agent] a.genticly",
      platform: "linux",
      env: { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" },
      exec: async (file, args) => {
        calls.push({ file, args });
        return { stdout: "(true, '[Agent] a.genticly')\n", stderr: "" };
      },
    });
    assert.equal(res.raised, true);
    assert.equal(res.method, "gnome-shell-dbus");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].file, "/usr/bin/gdbus");
    assert.ok(calls[0].args.includes("org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow"));
    assert.ok(calls[0].args.includes("7777"));
  }
});

test("Wayland raiseBrowserWindowOs Option B: falls back to org.freedesktop.Notifications when GNOME helper is absent", async () => {
  const { raiseBrowserWindowOs } = await import("../src/window-focus.js");
  const calls: Array<{ file: string; args: string[] }> = [];

  const res = await raiseBrowserWindowOs({
    pid: 8888,
    browserKey: "chrome",
    title: "[Agent] Checkout Review",
    platform: "linux",
    env: { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" },
    exec: async (file, args) => {
      calls.push({ file, args });
      if (args.includes("org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow")) {
        throw new Error("GDBus.Error:org.freedesktop.DBus.Error.UnknownObject");
      }
      return { stdout: "(uint32 42,)\n", stderr: "" };
    },
  });

  assert.equal(res.raised, false);
  assert.equal(res.method, "protocol");
  assert.equal(res.notified, true);
  assert.equal(calls.length, 2);
  assert.ok(calls[1].args.includes("org.freedesktop.Notifications.Notify"));
  assert.ok(calls[1].args.includes("Priority task ready in Chrome"));
  assert.ok(calls[1].args.includes("[Agent] Checkout Review"));
});

test("installGnomeHelper & uninstallGnomeHelper copy bundled extension, emit clear UX message, and clean up cleanly", async () => {
  const { installGnomeHelper, uninstallGnomeHelper, GNOME_HELPER_UUID } = await import("../src/gnome-helper.js");
  const fakeHome = tmp();
  const execCalls: Array<{ file: string; args: string[] }> = [];
  let gsettingsState = "['ubuntu-dock@ubuntu.com']";

  const mockExec = async (file: string, args: string[]) => {
    execCalls.push({ file, args });
    if (file === "gsettings" && args[0] === "get") return { stdout: gsettingsState + "\n", stderr: "" };
    if (file === "gsettings" && args[0] === "set") {
      gsettingsState = args[3];
      return { stdout: "", stderr: "" };
    }
    if (file === "gdbus") throw new Error("Not active yet");
    return { stdout: "", stderr: "" };
  };

  try {
    const inst = await installGnomeHelper({ env: { HOME: fakeHome }, exec: mockExec });
    assert.equal(inst.installed, true);
    assert.equal(inst.activeInCurrentSession, false);
    assert.ok(fs.existsSync(path.join(inst.targetDir, "metadata.json")));
    assert.ok(fs.existsSync(path.join(inst.targetDir, "extension.js")));
    assert.ok(gsettingsState.includes(GNOME_HELPER_UUID), "gsettings enabled-extensions updated");
    assert.ok(inst.message.toLowerCase().includes("log out"), "explains one-time log out & log back in");
    assert.ok(inst.message.toLowerCase().includes("no reboot"), "explicitly reassures no reboot required");
    assert.ok(inst.message.toLowerCase().includes("desktop notifications"), "notes immediate desktop notifications");

    const uninst = await uninstallGnomeHelper({ env: { HOME: fakeHome }, exec: mockExec });
    assert.equal(uninst.uninstalled, true);
    assert.equal(fs.existsSync(inst.targetDir), false, "uninstall removes extension directory");
    assert.equal(gsettingsState.includes(GNOME_HELPER_UUID), false, "uninstall removes UUID from gsettings");
  } finally {
    fs.rmSync(fakeHome, { recursive: true, force: true });
  }
});

test("focusTab on privacy-locked tab NEVER leaks tab title to D-Bus ActivateWindow or desktop notification body", async () => {
  const { raiseBrowserWindowOs } = await import("../src/window-focus.js");
  const dir = tmp();
  const seenGdbusArgs: string[][] = [];

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") {
        return {
          targetInfos: [
            { targetId: "T-secret", type: "page", title: "SUPER SECRET BANK OTP 123456", url: "https://accounts.google.com/signin" },
          ],
        };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-secret" };
      if (method === "Browser.getWindowForTarget") return { windowId: 1, bounds: { windowState: "normal" } };
      return {};
    },
    close() {},
  };

  const mgr = {
    profileDir: dir,
    readMarker: () => ({ port: 9222, pid: 9001, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 9222, pid: 9001, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    connect: async () => ({ port: 9222, pid: 9001, browser: "Chrome/159", client, attached: false, protocol: "cdp" as const }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), {
    primaryManager: mgr,
    primaryBrowserKey: "brave",
    platform: "linux",
    env: { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" },
    raiseWindowOs: (opts) =>
      raiseBrowserWindowOs({
        ...opts,
        exec: async (_file, args) => {
          seenGdbusArgs.push(args);
          if (args.includes("org.gnome.Shell.Extensions.BrowserCompanionFocus.ActivateWindow")) {
            throw new Error("not installed");
          }
          return { stdout: "(uint32 1,)\n", stderr: "" };
        },
      }),
  });
  comp.ownership.add({ targetId: "T-secret", browser: "brave", url: "https://accounts.google.com/signin", openedAt: new Date().toISOString() });
  (comp as any).privacyLocks.set("T-secret", { locked: true, reason: "sensitive-url", lockedAt: new Date().toISOString() });

  const res = (await comp.focusTab("T-secret")) as any;
  assert.equal(res.focused, true);
  assert.equal(res.notified, true);
  const flatArgs = seenGdbusArgs.flat().join(" ");
  assert.equal(flatArgs.includes("SUPER SECRET BANK OTP"), false, "privacy-locked tab title must NEVER leak to D-Bus or notifications");
  assert.ok(flatArgs.includes("Protected browser tab"), "notification body uses safe generic placeholder");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("openTab background newWindow on an attached browser retries Wayland minimize race and never minimizes the personal window", async () => {
  const dir = tmp();
  const winOf: Record<string, number> = { "PERSONAL-1": 100, "PERSONAL-2": 100, "BG-NEW": 200 };
  const winStates: Record<number, string> = { 100: "normal", 200: "normal" };
  const targets = [
    { targetId: "PERSONAL-1", type: "page", title: "Inside the Signal", url: "https://example.org/personal" },
    { targetId: "PERSONAL-2", type: "page", title: "Personal 2", url: "https://example.org/two" },
  ];
  const setCalls: Array<{ windowId: number; state: string }> = [];
  let ignoredFirstMinimize = true;
  let sharedWindowMode = false;

  const client = {
    protocol: "cdp" as const,
    isClosed: false,
    onEvent: () => () => {},
    async send(method: string, params: any = {}) {
      if (method === "Target.getTargets") return { targetInfos: targets };
      if (method === "Target.createTarget") {
        targets.push({ targetId: "BG-NEW", type: "page", title: "Kai Summers", url: params.url });
        if (sharedWindowMode) winOf["BG-NEW"] = 100;
        return { targetId: "BG-NEW" };
      }
      if (method === "Target.attachToTarget") return { sessionId: "S-" + params.targetId };
      if (method === "Browser.getWindowForTarget") {
        const w = winOf[params.targetId];
        return { windowId: w, bounds: { windowState: winStates[w] } };
      }
      if (method === "Browser.getWindowBounds") return { bounds: { windowState: winStates[params.windowId] } };
      if (method === "Browser.setWindowBounds") {
        setCalls.push({ windowId: params.windowId, state: params.bounds?.windowState });
        // Simulate Wayland map race: first minimize on the new window is ignored by the compositor.
        if (params.windowId === 200 && ignoredFirstMinimize) { ignoredFirstMinimize = false; return {}; }
        if (params.bounds?.windowState) winStates[params.windowId] = params.bounds.windowState;
        return {};
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState")) return { result: { value: { ready: "complete", href: "https://kaisummers.com/" } } };
        if (expr.includes("__bcmTitleGuard")) return { result: { value: expr.includes("document_id: typeof performance") ? { value: "[Agent] Kai Summers", document_id: 1 } : "[Agent] Kai Summers" } };
        return { result: { value: { reason: null } } };
      }
      return {};
    },
    close() {},
  };
  const handle = { port: 9222, pid: process.pid, browser: "Chrome/159", client, attached: true, protocol: "cdp" as const };
  const mgr = {
    profileDir: dir,
    readMarker: () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    findRunning: async () => ({ port: 9222, pid: process.pid, profileDir: dir, startedAt: new Date().toISOString(), browserBin: "/usr/bin/brave-browser", protocol: "cdp" as const }),
    connect: async () => handle,
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
  } as any;

  const comp = new Companion(loadConfig({ profileDir: dir, port: 0, tabGroups: false }), { primaryManager: mgr, primaryBrowserKey: "brave" });
  const tab = (await comp.openTab({ url: "https://kaisummers.com/", newWindow: true, focusMode: "background" })) as any;
  assert.equal(tab.targetId, "BG-NEW");
  assert.equal(tab.windowId, 200);
  assert.equal(winStates[200], "minimized", "new background window must end minimized after retry");
  assert.ok(setCalls.filter((c) => c.windowId === 200 && c.state === "minimized").length >= 2, "retried minimize after ignored first attempt");
  assert.equal(winStates[100], "normal", "personal window must never be minimized");
  assert.equal(setCalls.some((c) => c.windowId === 100), false, "no setWindowBounds on personal window");

  // Safety: if createTarget ever lands the new tab inside the personal window, refuse to minimize it.
  targets.splice(targets.findIndex((t) => t.targetId === "BG-NEW"), 1);
  winStates[200] = "normal";
  sharedWindowMode = true;
  setCalls.length = 0;
  const shared = (await comp.openTab({ url: "https://kaisummers.com/", newWindow: true, focusMode: "background" })) as any;
  assert.equal(shared.windowId, undefined, "shared personal window is not reported as a minimized companion window");
  assert.equal(winStates[100], "normal");
  assert.equal(setCalls.some((c) => c.windowId === 100), false, "must never minimize a window holding personal tabs");
  fs.rmSync(dir, { recursive: true, force: true });
});

test("keepNewWindowsBehindOs: asks the GNOME helper on Wayland only, and reports false for old or missing helpers", async () => {
  const { keepNewWindowsBehindOs } = await import("../src/window-focus.js");
  const wayland = { XDG_SESSION_TYPE: "wayland", WAYLAND_DISPLAY: "wayland-0" };
  const calls: string[][] = [];
  const exec = (reply: string | Error) => async (_file: string, args: string[]) => {
    calls.push(args);
    if (reply instanceof Error) throw reply;
    return { stdout: reply, stderr: "" };
  };
  assert.equal(await keepNewWindowsBehindOs(4242, 10_000, { platform: "linux", env: wayland, exec: exec("(true,)") as any }), true);
  assert.deepEqual(calls[0].slice(-3), ["org.gnome.Shell.Extensions.BrowserCompanionFocus.KeepBehind", "4242", "10000"]);
  assert.equal(await keepNewWindowsBehindOs(4242, 10_000, { platform: "linux", env: wayland, exec: exec("(false,)") as any }), false);
  assert.equal(await keepNewWindowsBehindOs(4242, 10_000, { platform: "linux", env: wayland, exec: exec(new Error("UnknownMethod")) as any }), false);
  const before = calls.length;
  assert.equal(await keepNewWindowsBehindOs(undefined, 10_000, { platform: "linux", env: wayland, exec: exec("(true,)") as any }), false);
  assert.equal(await keepNewWindowsBehindOs(4242, 10_000, { platform: "linux", env: { XDG_SESSION_TYPE: "x11" }, exec: exec("(true,)") as any }), false);
  assert.equal(await keepNewWindowsBehindOs(4242, 10_000, { platform: "darwin", env: {}, exec: exec("(true,)") as any }), false);
  assert.equal(calls.length, before, "never calls the helper without a pid or off GNOME Wayland");
});

test("installGnomeHelper reports whether the bundled helper version is the one running", async () => {
  const { installGnomeHelper } = await import("../src/gnome-helper.js");
  const version = JSON.parse(fs.readFileSync(path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm", "metadata.json"), "utf8")).version as number;
  const install = async (ping: string | undefined) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-helper-"));
    try {
      const exec = async (file: string) => {
        if (file === "gdbus") { if (ping === undefined) throw new Error("not running"); return { stdout: `('${ping}',)`, stderr: "" }; }
        return { stdout: "[]", stderr: "" };
      };
      return await installGnomeHelper({ env: { HOME: dir, XDG_DATA_HOME: dir }, exec: exec as any });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  const current = await install(String(version));
  assert.equal(current.activeInCurrentSession, true);
  assert.match(current.message, /live now/);
  const upgraded = await install(String(version - 1));
  assert.equal(upgraded.activeInCurrentSession, false);
  assert.match(upgraded.message, /previous version keeps working/);
  const fresh = await install(undefined);
  assert.equal(fresh.activeInCurrentSession, false);
  assert.match(fresh.message, /log out/i);
});
