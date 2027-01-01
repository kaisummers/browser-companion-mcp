import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const firefox_bin = process.env.BCM_TEST_FIREFOX && fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const DIALOG_MESSAGE_TEXT = "DIALOG-TEXT-048";
const PROMPT_DEFAULT_TEXT = "PROMPT-DEFAULT-048";

function page(body: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>AG-INC-048</title></head><body>${body}</body></html>`;
}

// Dialogs open from a timer so navigation/open calls are never blocked by them.
const routes: Record<string, string> = {
  "/": page(`<p>normal page</p><button id="b">ok</button>`),
  "/dialog": page(`<p>normal dialog page</p><script>setTimeout(() => alert("${DIALOG_MESSAGE_TEXT}"), 300);</script>`),
  "/prompt": page(`<p>normal prompt page</p><script>setTimeout(() => prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"), 300);</script>`),
  "/login": page(`<h1>Sign in</h1><input type="password" id="pw"><script>setTimeout(() => alert("${DIALOG_MESSAGE_TEXT}"), 600);</script>`),
  "/account": page(`<h1>Account</h1><input type="password" id="pw">`),
  "/account-prompt": page(`<h1>Account</h1><input type="password" id="pw"><script>setTimeout(() => prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"), 600);</script>`),
  // Load-time dialogs: the prompt opens while the document is still parsing, before any DOM privacy check.
  "/acct-sync": page(`<h1>Account sync</h1><input type="password" id="pw"><script>prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}");</script>`),
  "/login-sync": page(`<h1>Login sync</h1><input type="password" id="pw"><script>alert("${DIALOG_MESSAGE_TEXT}");</script>`),
  "/login-load": page(`<h1>Sign in</h1><script>prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}");</script>`),
  // Clean host page whose iframe loads a password page that opens prompt() immediately.
  "/host-frame": page(`<p>clean host</p><iframe src="/frame-sync"></iframe>`),
  "/frame-sync": page(`<h1>Frame sync</h1><input type="password" id="pw"><script>prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}");</script>`),
  // Clean page that later injects a password field and opens prompt() without changing the URL.
  "/inject-later": page(`<p>clean page</p><script>setTimeout(() => { const i = document.createElement("input"); i.type = "password"; document.body.appendChild(i); prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"); }, 800);</script>`),
  // Delta #2: page overrides the DOM lookup methods, injects a password field, and prompts immediately.
  "/override-later": page(`<p>clean page</p><script>setTimeout(() => { Document.prototype.querySelector = function () { return null; }; Document.prototype.querySelectorAll = function () { return []; }; Element.prototype.getAttribute = function () { return null; }; const i = document.createElement("input"); i.type = "password"; document.body.appendChild(i); prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"); }, 800);</script>`),
  // Delta #2: password field inside a closed shadow root present at load.
  "/closed-shadow-load": page(`<div id="h"></div><script>const s = document.getElementById("h").attachShadow({ mode: "closed" }); const i = document.createElement("input"); i.type = "password"; s.appendChild(i); setTimeout(() => prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"), 800);</script>`),
  // Delta #2: closed shadow root with a password field created after load, then prompt() immediately.
  "/closed-shadow-later": page(`<div id="h"></div><script>setTimeout(() => { const s = document.getElementById("h").attachShadow({ mode: "closed" }); const i = document.createElement("input"); i.type = "password"; s.appendChild(i); prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"); }, 800);</script>`),
  // Delta #2: declarative closed shadow root.
  "/declarative-closed": page(`<div id="h"><template shadowrootmode="closed"><input type="password"></template></div><script>setTimeout(() => prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"), 800);</script>`),
  // Delta #2: declarative closed shadow root inserted after load, then prompt() immediately.
  "/declarative-closed-later": page(`<div id="h"></div><script>setTimeout(() => { document.getElementById("h").setHTMLUnsafe('<template shadowrootmode="closed"><input type="password"></template>'); prompt("${DIALOG_MESSAGE_TEXT}", "${PROMPT_DEFAULT_TEXT}"); }, 800);</script>`),
};

async function with_timeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<T>((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out: ${what}`)), ms); }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function wait_for_dialog(comp: Companion, tid: string, label: string): Promise<Record<string, unknown>> {
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    const r = (await with_timeout(comp.handleDialog(tid, {}), 5000, `${label} metadata`)) as { dialogOpen?: Record<string, unknown> | null };
    if (r.dialogOpen) return r.dialogOpen;
    await sleep(100);
  }
  throw new Error(`${label}: dialog never opened`);
}

/** Resolves to the error thrown by fn, or undefined when fn succeeds. */
async function error_of(fn: () => Promise<unknown>): Promise<unknown> {
  try { await fn(); return undefined; } catch (e) { return e ?? new Error("threw empty"); }
}

async function run_inc_048(browser_bin: string | undefined, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-ag-inc-048-${label}-`));
  const srv = http.createServer((req, res) => {
    const url = (req.url ?? "/").split("?")[0];
    if (url === "/favicon.ico") { res.writeHead(204); res.end(); return; }
    const body = routes[url];
    if (!body) { res.writeHead(404); res.end("nope"); return; }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, ...(browser_bin ? { browser: browser_bin } : {}), port: 0 }, {}));
  const previous_tabs = new Set<string>();
  const reusable_tabs = new Set<string>();
  const open = async (p: string) => {
    if (label === "firefox") {
      // Firefox can stall a new page while earlier tabs still have modal dialogs open.
      // The previous case has finished its privacy checks; closing its tab also removes its dialog.
      for (const id of previous_tabs) {
        if (reusable_tabs.has(id)) continue;
        const closed = await with_timeout(comp.closeTab(id, { force: true }), 8000, "close previous test tab");
        assert.equal(closed.count, 1, label + ": close previous test tab");
        previous_tabs.delete(id);
      }
    }
    const id = String(((await comp.openTab({ url: base_url + p })) as { targetId: string }).targetId);
    previous_tabs.add(id);
    return id;
  };
  const failures: string[] = [];
  const check = (ok: boolean, msg: string) => { if (!ok) failures.push(`${label}: ${msg}`); };
  try {
    await comp.launch({ headless: true });

    // ---- Unlocked tab: set_viewport and handle_dialog keep working ----
    const normal = await open("/");
    reusable_tabs.add(normal);
    const sized = (await comp.setViewport(normal, { width: 420, height: 760 })) as { viewport?: { width?: number } };
    assert.equal(sized.viewport?.width, 420, `${label}: set_viewport applies on an unlocked tab`);
    const reset = (await comp.setViewport(normal, { reset: true })) as { reset?: boolean };
    assert.equal(reset.reset, true, `${label}: set_viewport reset works on an unlocked tab`);

    const dlg = await open("/dialog");
    const meta = await wait_for_dialog(comp, dlg, label);
    assert.equal(meta.message, DIALOG_MESSAGE_TEXT, `${label}: unlocked metadata shows the dialog message`);
    const dismissed = (await with_timeout(comp.handleDialog(dlg, { action: "dismiss" }), 8000, "dismiss")) as { handled?: boolean };
    assert.equal(dismissed.handled, true, `${label}: dismiss works on an unlocked tab`);

    const prm = await open("/prompt");
    await wait_for_dialog(comp, prm, label);
    const accepted = (await with_timeout(comp.handleDialog(prm, { action: "accept", promptText: "typed" }), 8000, "accept")) as { handled?: boolean };
    assert.equal(accepted.handled, true, `${label}: accept works on an unlocked tab`);

    // ---- Privacy-locked tab with an open dialog: actions refused, dialog stays open, metadata redacted ----
    for (const route of ["/login", "/account-prompt"]) {
      const locked = await open(route);
      const locked_meta = await wait_for_dialog(comp, locked, `${label} ${route}`);
      const meta_json = JSON.stringify(locked_meta);
      check(!meta_json.includes(DIALOG_MESSAGE_TEXT) && !meta_json.includes(PROMPT_DEFAULT_TEXT), `${route} metadata leaked dialog text while locked: ${meta_json}`);
      check(typeof locked_meta.type === "string", `${route} metadata still reports the dialog type`);

      for (const action of ["accept", "dismiss"] as const) {
        const err = await error_of(() => with_timeout(comp.handleDialog(locked, { action, promptText: "x" }), 10000, `locked ${action}`));
        check(err instanceof PrivacyStandOffError, `handle_dialog ${action} must refuse a privacy-locked tab (${route}); got ${err === undefined ? "success" : String(err)}`);
        if (err === undefined) break; // dialog was handled; nothing left to probe
        const still = (await with_timeout(comp.handleDialog(locked, {}), 5000, "still open")) as { dialogOpen?: unknown };
        check(Boolean(still.dialogOpen), `${route} dialog must still be open after refused ${action}`);
        check(!JSON.stringify(still).includes(DIALOG_MESSAGE_TEXT), `${route} metadata leaked after refused ${action}`);
      }
    }

    // ---- Privacy-locked tab (password field): set_viewport refused, including reset ----
    const acct = await open("/account");
    reusable_tabs.add(acct);
    await assert.rejects(() => comp.evaluatePage(acct, "1+1"), (e: unknown) => e instanceof PrivacyStandOffError, `${label}: /account is privacy-locked`);
    const set_err = await error_of(() => with_timeout(comp.setViewport(acct, { width: 390, height: 844 }), 10000, "locked set_viewport"));
    check(set_err instanceof PrivacyStandOffError, `set_viewport must refuse a privacy-locked tab; got ${set_err === undefined ? "success" : String(set_err)}`);
    const reset_err = await error_of(() => with_timeout(comp.setViewport(acct, { reset: true }), 10000, "locked set_viewport reset"));
    check(reset_err instanceof PrivacyStandOffError, `set_viewport reset must refuse a privacy-locked tab; got ${reset_err === undefined ? "success" : String(reset_err)}`);

    // Locked sensitive URL too.
    const login_plain = await open("/login");
    await sleep(1200);
    const login_set_err = await error_of(() => with_timeout(comp.setViewport(login_plain, { preset: "iphone-14" }), 10000, "locked login set_viewport"));
    check(login_set_err instanceof PrivacyStandOffError, `set_viewport must refuse a privacy-locked /login tab (dialog open); got ${login_set_err === undefined ? "success" : String(login_set_err)}`);

    // ---- Load-time dialog on a password page whose URL is not an auth path: fail closed ----
    for (const route of ["/acct-sync", "/login-sync"]) {
      const tab = await open("/");
      // A load-time dialog blocks Chromium's load wait, so do not await navigation before probing the dialog.
      const nav_pending = comp.navigateTab(tab, base_url + route).catch((e) => ({ error: String(e) }));
      const load_meta = await wait_for_dialog(comp, tab, `${label} ${route}`);
      const load_json = JSON.stringify(load_meta);
      check(!load_json.includes(DIALOG_MESSAGE_TEXT) && !load_json.includes(PROMPT_DEFAULT_TEXT), `${route} handle_dialog metadata leaked dialog text: ${load_json}`);
      check(!("defaultPrompt" in load_meta), `${route} handle_dialog metadata included defaultPrompt while unverified`);

      const waited = await with_timeout(comp.waitFor(tab, { urlContains: route, timeoutMs: 1500 }), 10000, `wait_for ${route}`);
      const waited_json = JSON.stringify(waited);
      check(!waited_json.includes(DIALOG_MESSAGE_TEXT) && !waited_json.includes(PROMPT_DEFAULT_TEXT), `${route} wait_for leaked dialog text: ${waited_json}`);

      for (const action of ["dismiss", "accept"] as const) {
        const err = await error_of(() => with_timeout(comp.handleDialog(tab, { action, promptText: "x" }), 10000, `load ${action}`));
        check(err instanceof PrivacyStandOffError, `handle_dialog ${action} must refuse a load-time dialog on an unverified password page (${route}); got ${err === undefined ? "success" : String(err)}`);
      }
      const vp_err = await error_of(() => with_timeout(comp.setViewport(tab, { width: 390, height: 844 }), 10000, `load set_viewport ${route}`));
      check(vp_err instanceof PrivacyStandOffError, `set_viewport must refuse a load-time dialog on an unverified password page (${route}); got ${vp_err === undefined ? "success" : String(vp_err)}`);
      const wb_err = await error_of(() => with_timeout(comp.setWindowBounds(tab, { width: 800, height: 600 }), 10000, `load set_window_bounds ${route}`));
      check(wb_err instanceof PrivacyStandOffError, `set_window_bounds must refuse a load-time dialog on an unverified password page (${route}); got ${wb_err === undefined ? "success" : String(wb_err)}`);
      const still = (await with_timeout(comp.handleDialog(tab, {}), 5000, "still open")) as { dialogOpen?: unknown };
      check(Boolean(still.dialogOpen), `${route} dialog must still be open after refused actions`);
      check(!JSON.stringify(still).includes(DIALOG_MESSAGE_TEXT), `${route} metadata leaked after refused actions`);
      const nav = (await with_timeout(nav_pending, 90000, `navigate ${route}`)) as { pageStatus?: unknown };
      const nav_json = JSON.stringify(nav);
      check(!nav_json.includes(DIALOG_MESSAGE_TEXT) && !nav_json.includes(PROMPT_DEFAULT_TEXT), `${route} navigate pageStatus leaked dialog text: ${nav_json}`);
    }

    // ---- Dialog opened before the URL privacy lock engages: stored dialog must not leak via status or wait_for ----
    {
      const tab = await open("/");
      const nav_pending = comp.navigateTab(tab, base_url + "/login-load").catch((e) => ({ error: String(e) }));
      const meta = await wait_for_dialog(comp, tab, `${label} login-load`);
      const meta_json = JSON.stringify(meta);
      check(!meta_json.includes(DIALOG_MESSAGE_TEXT) && !meta_json.includes(PROMPT_DEFAULT_TEXT), `login-load handle_dialog metadata leaked dialog text: ${meta_json}`);
      check(!("defaultPrompt" in meta), `login-load metadata included defaultPrompt while locked`);
      const waited = await with_timeout(comp.waitFor(tab, { urlContains: "login-load", timeoutMs: 1500 }), 10000, "wait_for login-load");
      const waited_json = JSON.stringify(waited);
      check(!waited_json.includes(DIALOG_MESSAGE_TEXT) && !waited_json.includes(PROMPT_DEFAULT_TEXT), `login-load wait_for leaked dialog text: ${waited_json}`);
      const nav = await with_timeout(nav_pending, 90000, "navigate login-load");
      const nav_json = JSON.stringify(nav);
      check(!nav_json.includes(DIALOG_MESSAGE_TEXT) && !nav_json.includes(PROMPT_DEFAULT_TEXT), `login-load navigate pageStatus leaked dialog text: ${nav_json}`);
    }

    // ---- set_window_bounds on a locked /login tab is refused; unlocked tab still resizes ----
    const bounds_ok = (await comp.setWindowBounds(normal, { width: 820, height: 640 })) as { targetId?: string };
    assert.equal(bounds_ok.targetId, normal, `${label}: set_window_bounds works on an unlocked tab`);
    const login_bounds = await open("/login");
    await sleep(1200);
    const login_bounds_err = await error_of(() => with_timeout(comp.setWindowBounds(login_bounds, { width: 810, height: 620 }), 10000, "locked set_window_bounds"));
    check(login_bounds_err instanceof PrivacyStandOffError, `set_window_bounds must refuse a privacy-locked /login tab; got ${login_bounds_err === undefined ? "success" : String(login_bounds_err)}`);
    const acct_bounds_err = await error_of(() => with_timeout(comp.setWindowBounds(acct, { width: 810, height: 620 }), 10000, "locked account set_window_bounds"));
    check(acct_bounds_err instanceof PrivacyStandOffError, `set_window_bounds must refuse a privacy-locked password tab; got ${acct_bounds_err === undefined ? "success" : String(acct_bounds_err)}`);

    // ---- Subframe load-time dialog on a clean host page: fail closed ----
    {
      const tab = await open("/");
      const nav_pending = comp.navigateTab(tab, base_url + "/host-frame").catch((e) => ({ error: String(e) }));
      const meta = await wait_for_dialog(comp, tab, `${label} host-frame`);
      const meta_json = JSON.stringify(meta);
      check(!meta_json.includes(DIALOG_MESSAGE_TEXT) && !meta_json.includes(PROMPT_DEFAULT_TEXT), `host-frame handle_dialog metadata leaked dialog text: ${meta_json}`);
      const waited = await with_timeout(comp.waitFor(tab, { urlContains: "host-frame", timeoutMs: 1500 }), 10000, "wait_for host-frame");
      check(!JSON.stringify(waited).includes(DIALOG_MESSAGE_TEXT) && !JSON.stringify(waited).includes(PROMPT_DEFAULT_TEXT), `host-frame wait_for leaked dialog text: ${JSON.stringify(waited)}`);
      for (const action of ["dismiss", "accept"] as const) {
        const err = await error_of(() => with_timeout(comp.handleDialog(tab, { action, promptText: "x" }), 10000, `host-frame ${action}`));
        check(err instanceof PrivacyStandOffError, `handle_dialog ${action} must refuse a subframe load-time dialog on a password frame; got ${err === undefined ? "success" : String(err)}`);
      }
      const wb_err = await error_of(() => with_timeout(comp.setWindowBounds(tab, { width: 800, height: 600 }), 10000, "host-frame set_window_bounds"));
      check(wb_err instanceof PrivacyStandOffError, `set_window_bounds must refuse a subframe load-time password dialog; got ${wb_err === undefined ? "success" : String(wb_err)}`);
      const vp_err = await error_of(() => with_timeout(comp.setViewport(tab, { width: 390, height: 844 }), 10000, "host-frame set_viewport"));
      check(vp_err instanceof PrivacyStandOffError, `set_viewport must refuse a subframe load-time password dialog; got ${vp_err === undefined ? "success" : String(vp_err)}`);
      const still = (await with_timeout(comp.handleDialog(tab, {}), 5000, "host-frame still open")) as { dialogOpen?: unknown };
      check(Boolean(still.dialogOpen), "host-frame dialog must still be open after refused actions");
      check(!JSON.stringify(still).includes(DIALOG_MESSAGE_TEXT), "host-frame metadata leaked after refused actions");
      await with_timeout(nav_pending, 90000, "navigate host-frame").catch(() => undefined);
    }

    // ---- Password field injected after a clean check, same URL, then prompt(): fail closed ----
    {
      const tab = await open("/inject-later");
      await sleep(300);
      const meta = await wait_for_dialog(comp, tab, `${label} inject-later`);
      const meta_json = JSON.stringify(meta);
      check(!meta_json.includes(DIALOG_MESSAGE_TEXT) && !meta_json.includes(PROMPT_DEFAULT_TEXT), `inject-later handle_dialog metadata leaked dialog text: ${meta_json}`);
      const waited = await with_timeout(comp.waitFor(tab, { urlContains: "inject-later", timeoutMs: 1500 }), 10000, "wait_for inject-later");
      check(!JSON.stringify(waited).includes(DIALOG_MESSAGE_TEXT) && !JSON.stringify(waited).includes(PROMPT_DEFAULT_TEXT), `inject-later wait_for leaked dialog text: ${JSON.stringify(waited)}`);
      for (const action of ["dismiss", "accept"] as const) {
        const err = await error_of(() => with_timeout(comp.handleDialog(tab, { action, promptText: "x" }), 10000, `inject-later ${action}`));
        check(err instanceof PrivacyStandOffError, `handle_dialog ${action} must refuse a dialog opened right after a password field was injected; got ${err === undefined ? "success" : String(err)}`);
      }
      const wb_err = await error_of(() => with_timeout(comp.setWindowBounds(tab, { width: 800, height: 600 }), 10000, "inject-later set_window_bounds"));
      check(wb_err instanceof PrivacyStandOffError, `set_window_bounds must refuse a dialog opened right after a password field was injected; got ${wb_err === undefined ? "success" : String(wb_err)}`);
      const vp_err = await error_of(() => with_timeout(comp.setViewport(tab, { width: 390, height: 844 }), 10000, "inject-later set_viewport"));
      check(vp_err instanceof PrivacyStandOffError, `set_viewport must refuse a dialog opened right after a password field was injected; got ${vp_err === undefined ? "success" : String(vp_err)}`);
      const stack_err = await error_of(() => with_timeout(comp.set_window_stack(tab, { depth: "bottom" }), 10000, "inject-later set_window_stack"));
      check(stack_err instanceof PrivacyStandOffError, `set_window_stack must refuse a dialog opened right after a password field was injected; got ${stack_err === undefined ? "success" : String(stack_err)}`);
    }

    // ---- Delta #2 bypasses: DOM overrides, closed shadow roots, declarative closed shadow roots ----
    for (const route of ["/override-later", "/closed-shadow-load", "/closed-shadow-later", "/declarative-closed", "/declarative-closed-later"]) {
      const tab = await open(route);
      const meta = await wait_for_dialog(comp, tab, `${label} ${route}`);
      const meta_json = JSON.stringify(meta);
      check(!meta_json.includes(DIALOG_MESSAGE_TEXT) && !meta_json.includes(PROMPT_DEFAULT_TEXT), `${route} handle_dialog metadata leaked dialog text: ${meta_json}`);
      const full = (await with_timeout(comp.handleDialog(tab, {}), 5000, `${route} metadata`)) as { privacyLocked?: boolean };
      check(full.privacyLocked === true, `${route} handle_dialog metadata must report privacyLocked: true; got ${JSON.stringify(full)}`);
      for (const action of ["dismiss", "accept"] as const) {
        const err = await error_of(() => with_timeout(comp.handleDialog(tab, { action, promptText: "x" }), 10000, `${route} ${action}`));
        check(err instanceof PrivacyStandOffError, `handle_dialog ${action} must refuse ${route}; got ${err === undefined ? "success" : String(err)}`);
      }
      const still = (await with_timeout(comp.handleDialog(tab, {}), 5000, `${route} still open`)) as { dialogOpen?: unknown };
      check(Boolean(still.dialogOpen), `${route} dialog must still be open after refused actions`);
    }

    // ---- Delta #2: no page-observable dialog probe request on a clean page ----
    {
      const tab = await open("/dialog");
      const meta = await wait_for_dialog(comp, tab, `${label} probe-leak`);
      check(meta.message === DIALOG_MESSAGE_TEXT, `clean dialog message should be visible; got ${JSON.stringify(meta)}`);
      await with_timeout(comp.handleDialog(tab, { action: "dismiss" }), 8000, "probe-leak dismiss");
      const entries = await comp.evaluatePage(tab, "performance.getEntriesByType('resource').map((e) => e.name).join(' ')") as { value?: unknown; result?: unknown };
      const text = JSON.stringify(entries);
      check(!text.includes("bcm-dialog-probe"), `clean page exposed a dialog probe request: ${text}`);
    }

    // ---- set_window_stack refused on a privacy-locked tab; unlocked tab still works ----
    const stack_ok_err = await error_of(() => with_timeout(comp.set_window_stack(normal, { depth: "bottom" }), 15000, "unlocked set_window_stack"));
    check(!(stack_ok_err instanceof PrivacyStandOffError), `set_window_stack must not privacy-refuse an unlocked tab; got ${String(stack_ok_err)}`);
    const login_stack = await open("/login");
    await sleep(1200);
    const login_stack_err = await error_of(() => with_timeout(comp.set_window_stack(login_stack, { depth: "bottom" }), 15000, "locked set_window_stack"));
    check(login_stack_err instanceof PrivacyStandOffError, `set_window_stack must refuse a privacy-locked /login tab; got ${login_stack_err === undefined ? "success" : String(login_stack_err)}`);

    assert.deepEqual(failures, [], failures.join("\n"));
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test("AG-INC-048 (Chromium): handle_dialog actions and set_viewport refuse a privacy-locked tab", { timeout: 300_000 }, async () => {
  await run_inc_048("/usr/bin/google-chrome", "chrome");
});

test("AG-INC-048 (Firefox): handle_dialog actions and set_viewport refuse a privacy-locked tab", { skip: !firefox_bin && "Firefox not installed", timeout: 300_000 }, async () => {
  await run_inc_048(firefox_bin, "firefox");
});
