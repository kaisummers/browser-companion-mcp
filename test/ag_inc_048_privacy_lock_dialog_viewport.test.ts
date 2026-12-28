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
  const open = async (p: string) => String(((await comp.openTab({ url: base_url + p })) as { targetId: string }).targetId);
  const failures: string[] = [];
  const check = (ok: boolean, msg: string) => { if (!ok) failures.push(`${label}: ${msg}`); };
  try {
    await comp.launch({ headless: true });

    // ---- Unlocked tab: set_viewport and handle_dialog keep working ----
    const normal = await open("/");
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

    assert.deepEqual(failures, [], failures.join("\n"));
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test("AG-INC-048 (Chromium): handle_dialog actions and set_viewport refuse a privacy-locked tab", { timeout: 120_000 }, async () => {
  await run_inc_048("/usr/bin/google-chrome", "chrome");
});

test("AG-INC-048 (Firefox): handle_dialog actions and set_viewport refuse a privacy-locked tab", { skip: !firefox_bin && "Firefox not installed", timeout: 120_000 }, async () => {
  await run_inc_048(firefox_bin, "firefox");
});
