import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import vm from "node:vm";
import path from "node:path";
import { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { CdpClient } from "../src/cdp.js";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { findBrowserBinary, probeCdp } from "../src/discovery.js";
import { privacy_cleanup_script } from "../src/labels.js";
import { detectSensitiveUrl, privacy_watch_script } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

// AG-INC-046: BCM used to enable the CDP Runtime domain eagerly and inject main-world label scripts.
// These tests prove those changes are absent on verification pages while the privacy lock still blocks
// every AI read/input tool. Controlled browsers can still fail human verification (BCM-INC-036).

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let chrome_bin: string | undefined;
try { chrome_bin = findBrowserBinary("/usr/bin/google-chrome").path; } catch { chrome_bin = undefined; }
const firefox_bin = (() => {
  const from_env = process.env.BCM_TEST_FIREFOX;
  if (from_env) return fs.existsSync(from_env) ? from_env : undefined;
  for (const p of ["/workspace/bcsb-firefox-verify/ff/firefox/firefox", "/usr/bin/firefox"]) if (fs.existsSync(p)) return p;
  return undefined;
})();

const PAGE_SCRIPT = "<script>\n  console.log('early-046-marker');\n<\/script>";

function page(title: string, body: string): string {
  return "<!doctype html><html><head><meta charset='utf-8'><title>" + title + "</title>" + PAGE_SCRIPT + "</head><body>" + body + "</body></html>";
}

async function start_site(): Promise<{ base: string; close: () => void }> {
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    const url = req.url ?? "/";
    if (url.startsWith("/login")) return res.end(page("Login", "<h1>Login</h1><form><input name='user'><input type='password'></form>"));
    if (url.startsWith("/pw-page")) return res.end(page("Account Form", "<h1>Sign in</h1><form><input id='p' type='password' value='topsecret123'></form>"));
    if (url.startsWith("/turnstile-page")) return res.end(page("Check", "<h1>Verify</h1><div class='cf-turnstile' data-sitekey='demo'></div>"));
    if (url.startsWith("/cdn-cgi/challenge-platform")) return res.end(page("Just a moment", "<h1>Checking your browser</h1>"));
    if (url.startsWith("/cdn-cgi/access")) return res.end(page("Access Gate", "<h1>Sign in</h1><input id='email'>"));
    return res.end(page("Safe Dashboard", "<h1>Welcome back</h1>"));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  return { base: "http://127.0.0.1:" + (srv.address() as AddressInfo).port, close: () => srv.close() };
}

/**
 * Chromium wrapper that records every CDP command the companion sends over --remote-debugging-pipe
 * (fd 3) into a log file, then forwards it unchanged to the real browser.
 */
function write_cdp_logging_wrapper(dir: string, real_bin: string, log_path: string, inspect_port: number): string {
  const wrapper = path.join(dir, "chrome-cdp-logger");
  const lines = [
    "#!/usr/bin/env node",
    "const { spawn } = require('node:child_process');",
    "const fs = require('node:fs');",
    "const child = spawn(" + JSON.stringify(real_bin) + ", [...process.argv.slice(2), '--remote-debugging-port=" + inspect_port + "'], { stdio: ['ignore', 'inherit', 'inherit', 'pipe', 'pipe'] });",
    "const to_browser = child.stdio[3];",
    "const from_browser = child.stdio[4];",
    "let buf = '';",
    "const in3 = fs.createReadStream('', { fd: 3 });",
    "in3.on('data', (d) => {",
    "  to_browser.write(d);",
    "  buf += d.toString('utf8');",
    "  let i;",
    "  while ((i = buf.indexOf('\\0')) >= 0) {",
    "    const msg = buf.slice(0, i); buf = buf.slice(i + 1);",
    "    try { const m = JSON.parse(msg); if (m.method) fs.appendFileSync(" + JSON.stringify(log_path) + ", m.method + '\\n'); } catch {}",
    "  }",
    "});",
    "in3.on('end', () => to_browser.end());",
    "from_browser.on('data', (d) => fs.writeSync(4, d));",
    "child.on('exit', (code) => process.exit(code ?? 0));",
    "for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => child.kill(sig));",
    "",
  ];
  fs.writeFileSync(wrapper, lines.join("\n"), { mode: 0o755 });
  return wrapper;
}

function read_commands(log_path: string): string[] {
  if (!fs.existsSync(log_path)) return [];
  return fs.readFileSync(log_path, "utf8").split("\n").filter(Boolean);
}

const count = (cmds: string[], name: string) => cmds.filter((c) => c === name).length;

/** Read-only DOM inspection through a separate CDP client (Chromium port mode), never enabling Runtime. */
async function inspect_chromium(port: number, target_id: string, expression: string): Promise<any> {
  const info = await probeCdp(port);
  const cdp = await CdpClient.connect(info!.webSocketDebuggerUrl);
  try {
    const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId: target_id, flatten: true });
    const r = await cdp.send<any>("Runtime.evaluate", { expression, returnByValue: true }, sessionId);
    return r.result?.value;
  } finally {
    cdp.close();
  }
}

const DOM_STATE = "({" + [
  "title: document.title",
  "lock_icon: !!document.getElementById('__bcm-privacy-icon')",
  "work_icon: !!document.getElementById('__bcm-working-icon')",
  "title_guard: !!window.__bcmTitleGuard",
  "title_prefix: window.__bcmTitlePrefix === undefined ? null : window.__bcmTitlePrefix",
  "privacy_state: !!window.__bcmPrivacy",
  "priv_watch_global: '__bcmPrivWatch' in window",
  "bcm_slots: Object.getOwnPropertyNames(window).filter((k) => /^bcm_[0-9a-f]{32}$/.test(k)).length",
  "attach_shadow_native: /\\[native code\\]/.test(Function.prototype.toString.call(Element.prototype.attachShadow))",
  "webdriver: navigator.webdriver",
].join(", ") + "})";

async function assert_blocked(comp: Companion, target_id: string, label: string): Promise<void> {
  const attempts: Array<[string, () => Promise<unknown>]> = [
    ["extract_page", () => comp.extractPage(target_id, {})],
    ["evaluate_page", () => comp.evaluatePage(target_id, "document.title")],
    ["click", () => comp.click(target_id, { x: 10, y: 10 })],
    ["type_text", () => comp.typeText(target_id, { text: "nope" })],
    ["screenshot", () => comp.screenshot(target_id, {})],
  ];
  for (const [name, fn] of attempts) {
    await assert.rejects(fn, /privacy/i, label + ": " + name + " must stay blocked by the privacy lock");
  }
}

function assert_clean_locked_dom(dom: any, expected_title: string, label: string): void {
  assert.equal(dom.title, expected_title, label + ": no title prefix on locked page: " + dom.title);
  assert.equal(dom.lock_icon, false, label + ": no padlock favicon injected");
  assert.equal(dom.work_icon, false, label + ": no hourglass favicon left");
  assert.equal(dom.title_guard, false, label + ": no title MutationObserver");
  assert.equal(dom.title_prefix, null, label + ": no title prefix state");
  assert.equal(dom.privacy_state, false, label + ": no privacy badge state");
}

async function run_chromium(): Promise<void> {
  const site = await start_site();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-046-chrome-"));
  const log_path = path.join(dir, "cdp-commands.log");
  const port = 9300 + Math.floor(Math.random() * 500);
  const wrapper = write_cdp_logging_wrapper(dir, chrome_bin!, log_path, port);
  const env = { ...process.env };
  delete env.BCM_CDP_PORT;
  const comp = new Companion(loadConfig({ profileDir: path.join(dir, "profile"), headless: true, browser: wrapper, port: 0 }, env));
  try {
    await comp.launch({ headless: true });

    // 1. Normal page: attach + navigation must not enable Runtime.
    const safe = (await comp.openTab({ url: site.base + "/safe", tag: "inc-046" })) as any;
    const safe_id = safe.targetId as string;
    await sleep(500);
    let cmds = read_commands(log_path);
    assert.ok(cmds.includes("Target.attachToTarget"), "wrapper captured CDP commands: " + cmds.slice(0, 10).join(","));
    assert.equal(count(cmds, "Runtime.enable"), 0, "Runtime.enable must not be sent on attach/navigation");
    const safe_dom = await inspect_chromium(port, safe_id, DOM_STATE);
    // navigator.webdriver is true under --headless=new regardless of flags, so it is not asserted here.
    assert.match(safe_dom.title, /^\[/, "normal tabs still get the companion title label");

    // 2. Explicit console read still returns early page-load messages (lazy Runtime.enable + replay), without duplicates.
    const logs1 = (await comp.getConsoleLogs(safe_id, { limit: 50 })) as any;
    const texts1 = (logs1.entries ?? []).map((e: any) => String(e.text ?? ""));
    assert.ok(texts1.some((t: string) => t.includes("early-046-marker")), "early console captured: " + JSON.stringify(texts1));
    const logs2 = (await comp.getConsoleLogs(safe_id, { limit: 50 })) as any;
    const texts2 = (logs2.entries ?? []).map((e: any) => String(e.text ?? ""));
    assert.equal(texts2.filter((t: string) => t.includes("early-046-marker")).length, 1, "replay must not duplicate: " + JSON.stringify(texts2));
    cmds = read_commands(log_path);
    assert.ok(count(cmds, "Runtime.enable") >= 1, "explicit get_console_logs enables Runtime lazily");
    assert.equal(count(cmds, "Runtime.disable"), count(cmds, "Runtime.enable"), "Runtime is disabled again after each console read");

    // 3. Navigate the labelled tab to a Turnstile page: lock engages, Runtime stays off, no label artefacts.
    const before_nav = read_commands(log_path).length;
    const nav = (await comp.navigateTab(safe_id, site.base + "/turnstile-page")) as any;
    assert.equal(nav.privacyLocked, true, "turnstile page locks");
    await sleep(800);
    assert.equal(count(read_commands(log_path).slice(before_nav), "Runtime.enable"), 0, "Runtime.enable never sent on a verification page");
    assert_clean_locked_dom(await inspect_chromium(port, safe_id, DOM_STATE), "Check", "turnstile");
    await assert_blocked(comp, safe_id, "turnstile");
    const console_locked = (await comp.getConsoleLogs(safe_id, {})) as any;
    assert.equal(console_locked.privacyLocked, true);
    assert.equal(count(read_commands(log_path).slice(before_nav), "Runtime.enable"), 0, "console read on locked tab does not enable Runtime");

    // 4. Direct open of Cloudflare challenge-platform, Access, and password URLs.
    for (const [route, title] of [["/cdn-cgi/challenge-platform/h/b/orchestrate", "Just a moment"], ["/cdn-cgi/access/login", "Access Gate"], ["/pw-page", "Account Form"]]) {
      const before = read_commands(log_path).length;
      const opened = (await comp.openTab({ url: site.base + route, tag: "inc-046" })) as any;
      assert.equal(opened.privacyLocked, true, route + " locks");
      await sleep(600);
      assert.equal(count(read_commands(log_path).slice(before), "Runtime.enable"), 0, route + ": no Runtime.enable");
      const route_dom = await inspect_chromium(port, opened.targetId, DOM_STATE);
      assert_clean_locked_dom(route_dom, title, route);
      if (route.startsWith("/cdn-cgi/")) {
        assert.equal(route_dom.attach_shadow_native, true, route + ": Element.prototype.attachShadow stays native");
        assert.equal(route_dom.priv_watch_global, false, route + ": no __bcmPrivWatch global on verification page");
        assert.equal(route_dom.bcm_slots, 0, route + ": no bcm_* window slot on verification page");
      }
      await assert_blocked(comp, opened.targetId, route);
      await comp.closeTab(opened.targetId);
    }

    // 5. Same-document lock: a labelled page gains a Turnstile widget without navigating.
    const dyn = (await comp.openTab({ url: site.base + "/safe", tag: "inc-046" })) as any;
    const dyn_before = await inspect_chromium(port, dyn.targetId, DOM_STATE);
    assert.match(dyn_before.title, /^\[/, "dynamic tab labelled before lock");
    await comp.evaluatePage(dyn.targetId, "document.body.insertAdjacentHTML('beforeend', \"<div class='cf-turnstile' data-sitekey='x'></div>\"); true");
    // list_owned_tabs re-checks the DOM only when the URL changed; an explicit tool call forces the boolean DOM check.
    await comp.getConsoleLogs(dyn.targetId, {}).catch(() => undefined);
    const listed = ((await comp.listOwnedTabs()) as any).tabs.find((t: any) => t.targetId === dyn.targetId);
    assert.equal(listed.privacyLocked, true, "dynamic turnstile locks the tab");
    await sleep(400);
    assert_clean_locked_dom(await inspect_chromium(port, dyn.targetId, DOM_STATE), "Safe Dashboard", "same-document lock");
    await comp.closeTab(dyn.targetId);

    // 6. Release restores normal labelling on the safe page.
    const back = (await comp.navigateTab(safe_id, site.base + "/safe")) as any;
    assert.equal(back.privacyLocked, false);
    await sleep(600);
    const back_dom = await inspect_chromium(port, safe_id, DOM_STATE);
    assert.match(back_dom.title, /^\[/, "label restored after release: " + back_dom.title);
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    site.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function run_firefox(): Promise<void> {
  const site = await start_site();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-046-firefox-"));
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: firefox_bin!, port: 0 }, {}));
  try {
    await comp.launch({ headless: true });
    const safe = (await comp.openTab({ url: site.base + "/safe", tag: "inc-046" })) as any;
    const safe_id = safe.targetId as string;
    const logs = (await comp.getConsoleLogs(safe_id, { limit: 50 })) as any;
    const texts = (logs.entries ?? []).map((e: any) => String(e.text ?? ""));
    assert.ok(texts.some((t: string) => t.includes("early-046-marker")), "firefox early console captured: " + JSON.stringify(texts));

    const nav = (await comp.navigateTab(safe_id, site.base + "/turnstile-page")) as any;
    assert.equal(nav.privacyLocked, true, "firefox: turnstile page locks");
    await sleep(800);
    let listed = ((await comp.listOwnedTabs()) as any).tabs.find((t: any) => t.targetId === safe_id);
    assert.equal(listed.privacyLocked, true);
    await assert_blocked(comp, safe_id, "firefox turnstile");
    const console_locked = (await comp.getConsoleLogs(safe_id, {})) as any;
    assert.equal(console_locked.privacyLocked, true);

    for (const route of ["/cdn-cgi/challenge-platform/h/b/orchestrate", "/pw-page"]) {
      const opened = (await comp.openTab({ url: site.base + route, tag: "inc-046" })) as any;
      assert.equal(opened.privacyLocked, true, "firefox " + route + " locks");
      await assert_blocked(comp, opened.targetId, "firefox " + route);
      await comp.closeTab(opened.targetId);
    }

    const back = (await comp.navigateTab(safe_id, site.base + "/safe")) as any;
    assert.equal(back.privacyLocked, false, "firefox: lock releases on safe page");
    const read = (await comp.extractPage(safe_id, {})) as any;
    assert.match(String(read.text ?? ""), /Welcome back/);
    listed = ((await comp.listOwnedTabs()) as any).tabs.find((t: any) => t.targetId === safe_id);
    assert.equal(listed.privacyLocked, false);
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    site.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}


async function run_chromium_script_navigation(): Promise<void> {
  const site = await start_site();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-046-script-nav-"));
  const log_path = path.join(dir, "cdp-commands.log");
  const port = 9800 + Math.floor(Math.random() * 150);
  const wrapper = write_cdp_logging_wrapper(dir, chrome_bin!, log_path, port);
  const env = { ...process.env };
  delete env.BCM_CDP_PORT;
  const comp = new Companion(loadConfig({ profileDir: path.join(dir, "profile"), headless: true, browser: wrapper, port: 0 }, env));
  const cases: Array<[string, string]> = [
    ["/turnstile-page", "Check"],
    ["/pw-page", "Account Form"],
    ["/login", "Login"],
    ["/cdn-cgi/challenge-platform/h/b/orchestrate", "Just a moment"],
  ];
  try {
    await comp.launch({ headless: true });
    const opened = (await comp.openTab({ url: site.base + "/safe", tag: "inc-046" })) as any;
    const target_id = opened.targetId as string;
    for (const [route, title] of cases) {
      const back = (await comp.navigateTab(target_id, site.base + "/safe")) as any;
      assert.equal(back.privacyLocked, false, route + ": safe page unlocks before script navigation");
      await sleep(400);
      const before = await inspect_chromium(port, target_id, DOM_STATE);
      assert.match(before.title, /^\[/, route + ": safe page is labelled before script navigation: " + before.title);
      const dest = site.base + route;
      await comp.evaluatePage(target_id, "location.href = " + JSON.stringify(dest));
      let listed: any;
      for (let i = 0; i < 20; i++) {
        await sleep(250);
        listed = ((await comp.listOwnedTabs()) as any).tabs.find((tab: any) => tab.targetId === target_id);
        if (listed?.privacyLocked) break;
      }
      assert.equal(listed?.privacyLocked, true, route + ": privacyLocked after script navigation");
      await sleep(500);
      const dom = await inspect_chromium(port, target_id, DOM_STATE);
      assert.equal(dom.title, title, route + ": document.title has no [Agent · ...] prefix: " + dom.title);
      assert.doesNotMatch(String(dom.title), /\[Agent/);
      assert_clean_locked_dom(dom, title, "script-nav " + route);
    }
    await comp.closeTab(target_id);
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    site.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("AG-INC-046: privacy cleanup script removes BCM artefacts without adding any", () => {
  const script = privacy_cleanup_script("Agent", ["Bot"]);
  assert.ok(script.includes("__bcmTitleGuard"));
  assert.ok(script.includes("__bcm-privacy-icon"));
  assert.ok(!script.includes("appendChild"), "cleanup never adds DOM nodes");
  assert.ok(!script.includes("MutationObserver("), "cleanup never installs observers");
});

test("AG-INC-046 (Chromium): no eager Runtime.enable, verification pages get no Runtime.enable or main-world labels, privacy lock still blocks AI tools", { skip: !chrome_bin && "Chrome not installed", timeout: 120_000 }, run_chromium);

test("AG-INC-046 (Chromium): evaluatePage location.href to a sensitive page leaves no [Agent · tag] prefix and locks the tab", { skip: !chrome_bin && "Chrome not installed", timeout: 180_000 }, run_chromium_script_navigation);

test("AG-INC-046 (Firefox BiDi): verification pages lock, stay unlabelled, and privacy lock still blocks AI tools", { skip: !firefox_bin && "Firefox not installed", timeout: 120_000 }, run_firefox);

test("AG-INC-046: companion launch flags never include --enable-automation", () => {
  const src = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "browser.ts"), "utf8");
  assert.ok(!src.includes("--enable-automation"), "src/browser.ts must not pass --enable-automation");
});

test("AG-INC-046: privacy_watch_script fails closed on verification origins without mutating window or attachShadow", () => {
  const script = privacy_watch_script("bcm_0123456789abcdef0123456789abcdef", "bcm_brand", false, "tok");
  for (const [hostname, pathname, expected_reason] of [
    ["challenges.cloudflare.com", "/cdn-cgi/challenge-platform/h/b/turnstile", "turnstile"],
    ["example.com", "/cdn-cgi/challenge-platform/h/b/orchestrate", "turnstile"],
    ["team.cloudflareaccess.com", "/cdn-cgi/access/login/app", "cloudflare-access"],
    ["hcaptcha.com", "/1/api.js", "captcha"],
    ["www.google.com", "/recaptcha/api2/anchor", "captcha"],
  ] as const) {
    const orig_attach = function attachShadow() { return null; };
    const fake_window: Record<string, unknown> = {
      location: { hostname, pathname },
      Element: { prototype: { attachShadow: orig_attach } },
    };
    const res = new Function("window", "document", "return " + script)(fake_window, {});
    assert.equal(res.reason, expected_reason, hostname + pathname + " fails closed with " + expected_reason);
    assert.equal(res.seen, true);
    assert.equal("bcm_0123456789abcdef0123456789abcdef" in fake_window, false, "no state slot defined on window");
    assert.equal("__bcmPrivWatch" in fake_window, false, "no __bcmPrivWatch defined on window");
    assert.equal((fake_window.Element as any).prototype.attachShadow, orig_attach, "Element.prototype.attachShadow untouched");
  }
});

test("AG-INC-046: google.com reCAPTCHA host match is exact or a dot-suffix, not notgoogle.com", () => {
  assert.equal(detectSensitiveUrl("https://www.google.com/recaptcha/api2/anchor"), "captcha");
  assert.equal(detectSensitiveUrl("https://google.com/recaptcha/api2/anchor"), "captcha");
  assert.equal(detectSensitiveUrl("https://notgoogle.com/recaptcha/api2/anchor"), undefined);
  assert.equal(detectSensitiveUrl("https://evilgoogle.com/recaptcha/api2/anchor"), undefined);

  const script = privacy_watch_script("bcm_0123456789abcdef0123456789abcdef", "bcm_brand", false, "tok");
  const run = (hostname: string, pathname: string) => {
    const orig_attach = function attachShadow() { return null; };
    const fake_window: Record<string, unknown> = {
      location: { hostname, pathname },
      Element: { prototype: { attachShadow: orig_attach } },
    };
    const quiet_observer = class { observe() {} disconnect() {} };
    const res = new Function("window", "document", "MutationObserver", "return " + script)(fake_window, { querySelector: () => null, querySelectorAll: () => [], addEventListener() {} }, quiet_observer);
    return {
      reason: res?.reason ?? null,
      slot: "bcm_0123456789abcdef0123456789abcdef" in fake_window,
      patched: (fake_window.Element as any).prototype.attachShadow !== orig_attach,
    };
  };
  const real = run("www.google.com", "/recaptcha/api2/anchor");
  assert.equal(real.reason, "captcha");
  assert.equal(real.slot, false);
  assert.equal(real.patched, false);
  const lookalike = run("notgoogle.com", "/recaptcha/api2/anchor");
  assert.notEqual(lookalike.reason, "captcha", "notgoogle.com must not be treated as Google reCAPTCHA");
});

test("BCM-CR-043: privacy_watch_script strips one trailing dot from reCAPTCHA hosts", () => {
  const script = privacy_watch_script("bcm_0123456789abcdef0123456789abcdef", "bcm_brand", false, "tok");
  const run = (hostname: string) => {
    const orig_attach = function attachShadow() { return null; };
    const fake_window: Record<string, unknown> = {
      location: { hostname, pathname: "/recaptcha/api2/anchor" },
      Element: { prototype: { attachShadow: orig_attach } },
    };
    const quiet_observer = class { observe() {} disconnect() {} };
    const res = new Function("window", "document", "MutationObserver", "return " + script)(fake_window, { querySelector: () => null, querySelectorAll: () => [], addEventListener() {} }, quiet_observer);
    return {
      reason: res?.reason ?? null,
      patched: (fake_window.Element as any).prototype.attachShadow !== orig_attach,
    };
  };

  for (const hostname of ["www.google.com.", "google.com.", "www.google.com"]) {
    assert.deepEqual(run(hostname), { reason: "captcha", patched: false }, hostname);
  }
  for (const hostname of ["google.com.evil.test.", "evilgoogle.com.", "notgoogle.com", "www.google.com.."]) {
    assert.notEqual(run(hostname).reason, "captcha", hostname);
  }
});

test("AG-INC-046: a late title label never prefixes a locked /pw-page", async () => {
  for (const existing_observer of [false, true]) {
    const c: any = Object.create(Companion.prototype);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let entered!: () => void;
    const started = new Promise<void>((resolve) => { entered = resolve; });

    let password = !existing_observer;
    let title = "Account Form";
    const writes: string[] = [];
    const observers: Array<() => void> = [];
    class FakeObserver {
      private callback: () => void;
      private active = false;
      constructor(callback: () => void) {
        this.callback = callback;
        observers.push(() => { if (this.active) this.callback(); });
      }
      observe() { this.active = true; }
      disconnect() { this.active = false; }
    }
    const title_el = {};
    const matches = (selector: string): any[] => {
      if (selector === "title") return [title_el];
      if (password && selector.includes('input[type="password"]')) return [password_el];
      if (password && (selector === "*" || selector.startsWith("input"))) return [password_el];
      return [];
    };
    const password_el = {
      getAttribute(name: string) { return name === "type" ? "password" : null; },
      shadowRoot: null,
    };
    const document: any = {
      head: null,
      get title() { return title; },
      set title(value: string) { title = String(value); writes.push(title); },
      querySelector(selector: string) { return matches(selector)[0] ?? null; },
      querySelectorAll(selector: string) { return matches(selector); },
      getElementById() { return null; },
    };
    const window: any = {};
    window.window = window;
    const url = "http://127.0.0.1/pw-page";
    const ctx = vm.createContext({ window, document, location: { href: url }, URL, MutationObserver: FakeObserver });
    let delay_next = !existing_observer;
    Object.assign(c, {
      privacyLocks: new Map(),
      committed_doc_seq: new Map(),
      main_world_labelled: new Set(),
      appliedTitleLabels: new Set(),
      title_lock_epochs: new Map(),
      workingTabs: new Set(),
      observations: new Map(),
      sessions: new Map([["tab", "session"]]),
      ownership: { get() { return { url }; } },
      previousTitleLabels() { return []; },
      tabLabel() { return "Agent"; },
      titleLabelFor() { return "Agent"; },
      async getTargetUrl() { return url; },
      redact_stored_dialog() {},
      async disable_runtime_console() {},
      async evaluate(_h: unknown, _s: string, expression: string) {
        if (delay_next && expression.includes("window.__bcmTitlePrefix =")) {
          delay_next = false;
          entered();
          await gate;
        }
        return vm.runInContext(expression, ctx);
      },
    });
    const tab = { browserKey: "custom", targetId: "tab" };
    if (existing_observer) {
      // The page starts safe and receives a normal label and title observer.
      await c.setTabTitle({}, "session", "inc-046", false, tab);
      assert.equal(document.title, "[Agent · inc-046] Account Form");
      assert.ok(window.__bcmTitleGuard, "normal page installs a title observer");
      delay_next = true;
    }

    const pending = c.setTabTitle({}, "session", "inc-046", false, tab);
    await started;
    password = true;
    writes.length = 0;
    await c.engagePrivacyLock({}, "tab", "session", "password-field", url);
    assert.equal(document.title, "Account Form");
    writes.length = 0;

    // The held label now reaches the page after lock cleanup.
    release();
    await pending;

    // Fire any remaining title observer as the site changes its own title.
    for (const fire of observers) fire();
    assert.deepEqual(writes.filter((value) => value.includes("[Agent")), [], "locked page never receives the agent prefix");
    assert.equal(document.title, "Account Form");
    assert.equal(c.privacyLocks.get("tab")?.locked, true);
    assert.equal(window.__bcmTitleGuard, undefined);
    assert.equal(window.__bcmTitlePrefix, undefined);
    assert.equal(c.main_world_labelled.has("tab"), false);
  }
});

test("AG-INC-046: title observer removes its prefix and late labels are cleaned when the lock is not visible in the DOM", async () => {
  const c: any = Object.create(Companion.prototype);
  let title = "Safe Dashboard";
  let sensitive = false;
  const callbacks: Array<() => void> = [];
  class FakeObserver {
    active = false;
    constructor(private callback: () => void) { callbacks.push(() => { if (this.active) this.callback(); }); }
    observe() { this.active = true; }
    disconnect() { this.active = false; }
  }
  const password_el = { getAttribute(name: string) { return name === "type" ? "password" : null; }, shadowRoot: null };
  const find = (selector: string): any[] => {
    if (selector === "title") return [{}];
    if (sensitive && (selector === "*" || selector.includes("input"))) return [password_el];
    return [];
  };
  const document = {
    head: null,
    get title() { return title; },
    set title(value: string) { title = value; },
    querySelector(selector: string) { return find(selector)[0] ?? null; },
    querySelectorAll(selector: string) { return find(selector); },
    getElementById() { return null; },
  };
  const window: any = {};
  window.window = window;
  const ctx = vm.createContext({ window, document, location: { href: "http://127.0.0.1/safe" }, URL, MutationObserver: FakeObserver });
  let on_label: (() => Promise<void>) | undefined;
  Object.assign(c, {
    privacyLocks: new Map(),
    committed_doc_seq: new Map(),
    main_world_labelled: new Set(),
    appliedTitleLabels: new Set(),
    title_lock_epochs: new Map(),
    workingTabs: new Set(),
    observations: new Map(),
    sessions: new Map([["tab", "session"]]),
    ownership: { get() { return { url: "http://127.0.0.1/safe" }; } },
    previousTitleLabels() { return []; },
    tabLabel() { return "Agent"; },
    titleLabelFor() { return "Agent"; },
    async getTargetUrl() { return "http://127.0.0.1/safe"; },
    redact_stored_dialog() {},
    async disable_runtime_console() {},
    async evaluate(_h: unknown, _s: string, expression: string) {
      if (on_label && expression.includes("window.__bcmTitlePrefix =")) {
        const hook = on_label;
        on_label = undefined;
        await hook();
      }
      return vm.runInContext(expression, ctx);
    },
  });
  const tab = { browserKey: "custom", targetId: "tab" };
  await c.setTabTitle({}, "session", "inc-046", false, tab);
  assert.equal(document.title, "[Agent · inc-046] Safe Dashboard");

  // The site adds a password field before the companion notices; the existing observer must drop the prefix.
  sensitive = true;
  for (const fire of callbacks) fire();
  assert.equal(document.title, "Safe Dashboard");
  assert.equal(window.__bcmTitleGuard, undefined);

  // A cross-origin frame can lock the tab without a sensitive field in the top document.
  sensitive = false;
  on_label = async () => { await c.engagePrivacyLock({}, "tab", "session", "password-field", "http://127.0.0.1/safe"); };
  await c.setTabTitle({}, "session", "inc-046", false, tab);
  assert.equal(c.privacyLocks.get("tab")?.locked, true);
  assert.equal(document.title, "Safe Dashboard");
  assert.equal(window.__bcmTitleGuard, undefined);
  assert.equal(window.__bcmTitlePrefix, undefined);
});
