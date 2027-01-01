import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { PRIVACY_BOOLEAN_CHECK_SCRIPT, PrivacyStandOffError, inspect_privacy_snapshot, resolve_frame_snapshots } from "../src/privacy.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const firefox_bin = (() => {
  const from_env = process.env.BCM_TEST_FIREFOX;
  if (from_env) return fs.existsSync(from_env) ? from_env : undefined;
  for (const p of ["/workspace/bcsb-firefox-verify/ff/firefox/firefox", "/usr/bin/firefox"]) if (fs.existsSync(p)) return p;
  return undefined;
})();

function page(body: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><link rel="icon" href="data:,"><title>closed shadow</title></head><body>${body}</body></html>`;
}

const routes: Record<string, string> = {
  "/normal": page("<h1>Normal page</h1><p>No sensitive fields.</p><input type=\"text\" name=\"q\">"),
  "/closed-only": page(`<div id="h"><template shadowrootmode="closed"><input type="password" id="pw"></template></div><p>closed root only</p>`),
  "/iframe-clean": page('<p>host</p><iframe src="/normal"></iframe>'),
  "/iframe-password": page('<p>host</p><iframe src="/child-password"></iframe>'),
  "/child-password": page('<input type="password" id="pw">'),
  "/m2-hash": page(`<input type="password" id="pw" value="SECRET-HASH"><script>
    setTimeout(() => {
      const el = document.getElementById("pw");
      if (el) el.type = "text";
      location.hash = "#after-switch";
    }, 350);
  </script>`),
  "/m2-push": page(`<input type="password" id="pw" value="SECRET-PUSH"><script>
    setTimeout(() => {
      const el = document.getElementById("pw");
      if (el) el.type = "text";
      history.pushState({}, "", "/safe-pushed");
    }, 350);
  </script>`),
  "/m2-replace": page(`<input type="password" id="pw" value="SECRET-REPLACE"><script>
    setTimeout(() => {
      const el = document.getElementById("pw");
      if (el) el.type = "text";
      history.replaceState({}, "", "/safe-replaced");
    }, 350);
  </script>`),
  "/text-security-inline": page('<input id="pw" type="text" style="-webkit-text-security: disc" value="SECRET-TS-INLINE">'),
  "/text-security-css": page('<style>.masked { -webkit-text-security: disc; }</style><input id="pw" type="text" class="masked" value="SECRET-TS-CSS">'),
    "/dom-api-overridden": page(`<input type="password" id="pw" value="SECRET-DOM-OVERRIDE"><script>
    try {
      Document.prototype.querySelector = () => null;
      Document.prototype.querySelectorAll = () => [];
      Element.prototype.querySelector = () => null;
      Element.prototype.querySelectorAll = () => [];
      Document.prototype.getElementsByTagName = () => [];
      Element.prototype.getElementsByTagName = () => [];
      Object.defineProperty(HTMLInputElement.prototype, "type", { get: () => "text", set: () => {}, configurable: true });
      const orig_get_attr = Element.prototype.getAttribute;
      Element.prototype.getAttribute = function (name) {
        if (String(name).toLowerCase() === "type") return "text";
        return orig_get_attr.call(this, name);
      };
    } catch {}
  </script>`),
    "/closed-hook-removed": page(`<div id="h"></div><p>hook removed</p><script>
    const host = document.getElementById("h");
    const root = host.attachShadow({ mode: "closed" });
    const input = document.createElement("input");
    input.type = "password";
    root.appendChild(input);
    try { delete window.__bcmPrivWatch; } catch {}
    for (const key of Object.getOwnPropertyNames(window)) {
      if (/^bcm_[0-9a-f]{32}$/.test(key)) { try { delete window[key]; } catch {} }
    }
    try {
      const native_attach = Element.prototype.attachShadow;
      Element.prototype.attachShadow = function () { return native_attach.apply(this, arguments); };
    } catch {}
  </script>`),
};

async function error_of(fn: () => Promise<unknown>): Promise<unknown> {
  try { await fn(); return undefined; } catch (e) { return e ?? new Error("threw empty"); }
}

async function run_closed_shadow(browser_bin: string | undefined, label: string): Promise<void> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-closed-shadow-${label}-`));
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
  try {
    await comp.launch({ headless: true });

    const normal = await open("/normal");
    const extracted = await comp.extractPage(normal, {});
    assert.ok(extracted, `${label}: normal page extract should succeed`);
    const shot = await comp.screenshot(normal, {});
    assert.ok(shot.base64.length > 0, `${label}: normal page screenshot should succeed`);
    const listed = ((await comp.listOwnedTabs()) as { tabs: { targetId: string; privacyLocked?: boolean }[] }).tabs.find((t) => t.targetId === normal);
    assert.equal(listed?.privacyLocked ?? false, false, `${label}: normal page must stay unlocked`);

    const locked_routes = ["/closed-only", "/closed-hook-removed", "/dom-api-overridden", "/text-security-inline"];
    if (label === "chromium") locked_routes.push("/text-security-css");
    for (const route of locked_routes) {
      const tid = await open(route);
      const extract_err = await error_of(() => comp.extractPage(tid, {}));
      assert.ok(extract_err instanceof PrivacyStandOffError, `${label} ${route}: extract must be refused; got ${extract_err === undefined ? "success" : String(extract_err)}`);
      const shot_err = await error_of(() => comp.screenshot(tid, {}));
      assert.ok(shot_err instanceof PrivacyStandOffError, `${label} ${route}: screenshot must be refused; got ${shot_err === undefined ? "success" : String(shot_err)}`);
      const tab = ((await comp.listOwnedTabs()) as { tabs: { targetId: string; privacyLocked?: boolean }[] }).tabs.find((t) => t.targetId === tid);
      assert.equal(tab?.privacyLocked, true, `${label} ${route}: tab must be locked`);
    }


    const iframe_clean = await open("/iframe-clean");
    const iframe_extract = await comp.extractPage(iframe_clean, {});
    assert.ok(iframe_extract, `${label}: iframe page with a clean child should stay unlocked`);

    const iframe_pw = await open("/iframe-password");
    const iframe_pw_err = await error_of(() => comp.extractPage(iframe_pw, {}));
    assert.ok(iframe_pw_err instanceof PrivacyStandOffError, `${label}: iframe child password must lock extract; got ${iframe_pw_err === undefined ? "success" : String(iframe_pw_err)}`);

    if (label === "chromium") {
      const c = comp as any;
      const target = await open("/normal");
      await comp.extractPage(target, {});
      const instances = await c.getRunningInstances();
      let handle: any;
      for (const inst of instances) {
        if ((await c.liveTargets(inst.handle)).some((item: any) => item.targetId === target)) handle = inst.handle;
      }
      assert.ok(handle, "browser handle for rescan test");
      const sid = c.sessions.get(target);
      assert.ok(sid);

      const original_read = c.read_browser_snapshot_privacy;
      const original_eval = c.evaluate;
      // Isolate the browser snapshot: the page-script check cannot see the closed root.
      c.evaluate = async function (h: any, s: any, expression: string, ...rest: any[]) {
        if (s === sid && expression === PRIVACY_BOOLEAN_CHECK_SCRIPT) return { reason: null, crossOriginFrames: [] };
        return original_eval.call(this, h, s, expression, ...rest);
      };

      const run_rescans = async (mode: "raced-all" | "stable-last" | "password" | "navigation" | "document" | "unverified" | "error" | "missing-baseline") => {
        c.privacyLocks.delete(target);
        c.closed_shadow_lock_cache.delete(target);
        let calls = 0;
        c.read_browser_snapshot_privacy = async function (h: any, tid: string, s: string) {
          if (s !== sid) return original_read.call(this, h, tid, s);
          calls++;
          if (calls === 3 && mode === "unverified") {
            const truncated = { nodeType: 9, childNodeCount: 2, children: [] };
            return inspect_privacy_snapshot(truncated).status;
          }
          if (calls === 3 && mode === "error") throw new Error("snapshot unavailable");
          if (calls === 2 && mode === "password") {
            await original_eval.call(c, handle, sid, "(() => { const host = document.createElement('div'); const root = host.attachShadow({mode:'closed'}); const input = document.createElement('input'); input.type = 'password'; root.appendChild(input); document.body.appendChild(host); })()");
          }
          const result = await original_read.call(this, h, tid, s);
          if (!(mode === "stable-last" && calls === 4)) {
            c.dom_baseline.get(target).gen += 1;
          }
          if (calls === 1 && mode === "navigation") {
            c.privacy_doc_seq.set(target, (c.privacy_doc_seq.get(target) ?? 0) + 1);
          }
          if (calls === 1 && mode === "document") {
            c.note_dom_mutation(target, "DOM.documentUpdated", {});
          }
          if (calls === 2 && mode === "missing-baseline") {
            c.dom_baseline.delete(target);
          }
          return result;
        };
        try {
          const state = await c.reconcilePrivacy(handle, target, sid, { forceDomCheck: true });
          return { state, calls };
        } finally {
          c.read_browser_snapshot_privacy = original_read;
          if (!c.dom_baseline.has(target)) c.dom_baseline.set(target, { verified: false, dirty: true, gen: 0 });
        }
      };

      try {
        // L1: when all 4 reads keep racing, never accept on document identity alone — lock the tab.
        const raced = await run_rescans("raced-all");
        assert.equal(raced.calls, 4);
        assert.equal(raced.state.locked, true, "L1: four continuously-changing reads must fail closed");
        assert.equal(c.closed_shadow_lock_cache.has(target), false);

        // L1: when attempts 1..3 race but the 4th read is stable and clean, unlock and cache.
        const stable_last = await run_rescans("stable-last");
        assert.equal(stable_last.calls, 4);
        assert.equal(stable_last.state.locked, false, "L1: stable 4th read unlocks the tab");
        assert.equal(c.closed_shadow_lock_cache.has(target), true);

        for (const mode of ["navigation", "document", "missing-baseline"] as const) {
          const result = await run_rescans(mode);
          assert.equal(result.state.locked, true, mode + " during rescan must lock");
          assert.ok(result.calls < 4, mode + " stops rescanning immediately");
          assert.equal(c.closed_shadow_lock_cache.has(target), false);
        }
        // C2: transient unverified or error retries within the bounded limit and still locks if it never stabilizes clean.
        for (const mode of ["unverified", "error"] as const) {
          const result = await run_rescans(mode);
          assert.equal(result.state.locked, true, mode + " must lock after bounded retries");
          assert.equal(c.closed_shadow_lock_cache.has(target), false);
        }

        const password = await run_rescans("password");
        assert.equal(password.calls, 2, "second snapshot sees the password added mid-rescan");
        assert.equal(password.state.locked, true, "password added mid-rescan locks the tab");
        assert.equal(password.state.reason, "password-field");
        const err = await error_of(() => comp.extractPage(target, {}));
        assert.ok(err instanceof PrivacyStandOffError, "extract stays refused after mid-rescan password");
        const shot_err = await error_of(() => comp.screenshot(target, {}));
        assert.ok(shot_err instanceof PrivacyStandOffError, "screenshot stays refused after mid-rescan password");
      } finally {
        c.read_browser_snapshot_privacy = original_read;
        c.evaluate = original_eval;
      }
    }

    // M2: same-document URL changes (hash, pushState, replaceState) after switching a password field never release the lock.
    for (const route of ["/m2-hash", "/m2-push", "/m2-replace"]) {
      const tid = await open(route);
      // Confirm initial lock before the page script runs the switch + URL change.
      const before_err = await error_of(() => comp.extractPage(tid, {}));
      assert.ok(before_err instanceof PrivacyStandOffError, `${label} ${route}: initial extract must be refused`);
      // Wait for the page script to flip type="text" and mutate the URL in-place.
      await new Promise((r) => setTimeout(r, 700));
      const after_extract = await error_of(() => comp.extractPage(tid, {}));
      assert.ok(after_extract instanceof PrivacyStandOffError, `${label} ${route}: extract must stay locked after same-document URL change; got ${after_extract === undefined ? "success" : String(after_extract)}`);
      const after_shot = await error_of(() => comp.screenshot(tid, {}));
      assert.ok(after_shot instanceof PrivacyStandOffError, `${label} ${route}: screenshot must stay locked after same-document URL change; got ${after_shot === undefined ? "success" : String(after_shot)}`);
      // A real cross-document navigation to a clean page DOES release the lock.
      await comp.navigateTab(tid, base_url + "/normal");
      const released = await comp.extractPage(tid, {});
      assert.ok(released, `${label} ${route}: real cross-document navigation to /normal must release the lock`);
    }

    const stubbed = await open("/normal");
    const any_comp = comp as unknown as { browser_snapshot_privacy: () => Promise<"unverified"> };
    any_comp.browser_snapshot_privacy = async () => "unverified";
    const stub_extract = await error_of(() => comp.extractPage(stubbed, {}));
    assert.ok(stub_extract instanceof PrivacyStandOffError, `${label}: extract must stay locked when the snapshot is unavailable; got ${stub_extract === undefined ? "success" : String(stub_extract)}`);
    const stub_shot = await error_of(() => comp.screenshot(stubbed, {}));
    assert.ok(stub_shot instanceof PrivacyStandOffError, `${label}: screenshot must stay locked when the snapshot is unavailable; got ${stub_shot === undefined ? "success" : String(stub_shot)}`);
  } finally {
    try { await comp.stop(); } catch {}
    srv.close();
    if (label === "firefox") remove_snap_safe_firefox_profiles([dir]);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("F1 (Chromium): closed-shadow password locks extract and screenshot, including after the hook is removed", { timeout: 180_000 }, async () => {
  await run_closed_shadow(undefined, "chromium");
});

test("F1 (Firefox): closed-shadow password locks extract and screenshot, including after the hook is removed", { skip: !firefox_bin && "Firefox not installed", timeout: 240_000 }, async () => {
  await run_closed_shadow(firefox_bin, "firefox");
});

test("F1: frame resolution stays fail-closed unless every uninlined owner maps to a clean child", () => {
  const owner_only = {
    nodeType: 9,
    childNodeCount: 1,
    children: [{
      nodeType: 1,
      localName: "iframe",
      childNodeCount: 0,
      children: [],
      attributes: ["src", "/child"],
    }],
  };
  const clean_doc = { nodeType: 9, childNodeCount: 1, children: [{ nodeType: 1, localName: "p", childNodeCount: 0, children: [] }] };
  const password_doc = { nodeType: 9, childNodeCount: 1, children: [{ nodeType: 1, localName: "input", attributes: ["type", "password"], childNodeCount: 0, children: [] }] };
  const truncated = {
    nodeType: 9,
    childNodeCount: 2,
    children: [{
      nodeType: 1,
      localName: "iframe",
      childNodeCount: 0,
      children: [],
      attributes: ["src", "/child"],
    }],
  };

  const parent = inspect_privacy_snapshot(owner_only);
  assert.equal(parent.status, "unverified");
  assert.equal(parent.other_unverified, false);
  assert.equal(parent.frame_owners.length, 1);

  const frames = [
    { frame_id: "top", depth: 0 },
    { frame_id: "child", parent_id: "top", depth: 1 },
  ];
  assert.equal(resolve_frame_snapshots(frames, new Map([
    ["top", parent],
    ["child", inspect_privacy_snapshot(clean_doc)],
  ])), "clean");

  assert.equal(resolve_frame_snapshots(frames, new Map([
    ["top", parent],
    ["child", inspect_privacy_snapshot(password_doc)],
  ])), "sensitive");

  const truncated_info = inspect_privacy_snapshot(truncated);
  assert.equal(truncated_info.status, "unverified");
  assert.equal(truncated_info.other_unverified, true);
  assert.equal(resolve_frame_snapshots(frames, new Map([
    ["top", truncated_info],
    ["child", inspect_privacy_snapshot(clean_doc)],
  ])), "unverified");

  // Child frame missing from the scan: owner cannot be proven clean.
  assert.equal(resolve_frame_snapshots(frames, new Map([
    ["top", parent],
  ])), "unverified");

  // A deeper frame that is not a direct child must not clear the parent.
  assert.equal(resolve_frame_snapshots([
    { frame_id: "top", depth: 0 },
    { frame_id: "other", parent_id: "elsewhere", depth: 1 },
  ], new Map([
    ["top", parent],
    ["other", inspect_privacy_snapshot(clean_doc)],
  ])), "unverified");
});

const M1_ROUTES: Record<string, string> = {
  "/m1-plain": page('<input id="ok" type="text" value="VISIBLE-M1-PLAIN">'),
  "/m1-light-toggle": page(`<input id="pw" type="password" value="SECRET-M1-LIGHT">
    <script>setTimeout(() => { document.getElementById("pw").type = "text"; location.hash = "#m1-done"; }, 80);</script>`),
  "/m1-open-load-stay": page(`<div id="h"><template shadowrootmode="open"><input id="pw" type="password" value="SECRET-M1-OPEN-LOAD"></template></div>
    <script>setTimeout(() => { document.getElementById("h").shadowRoot.getElementById("pw").type = "text"; location.hash = "#m1-done"; }, 80);</script>`),
  "/m1-open-late-stay": page(`<div id="h"></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "open" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-OPEN-LATE";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-open-load-to-light": page(`<div id="h"><template shadowrootmode="open"><input id="pw" type="password" value="SECRET-M1-OPEN-LOAD-LIGHT"></template></div>
    <script>setTimeout(() => {
      const i = document.getElementById("h").shadowRoot.getElementById("pw");
      i.type = "text"; document.body.appendChild(i); location.hash = "#m1-done";
    }, 80);</script>`),
  "/m1-open-load-to-obs": page(`<div id="h"><template shadowrootmode="open"><input id="pw" type="password" value="SECRET-M1-OPEN-LOAD-OBS"></template></div>
    <div id="obs"><template shadowrootmode="open"><div id="slot"></div></template></div>
    <script>setTimeout(() => {
      const i = document.getElementById("h").shadowRoot.getElementById("pw");
      i.type = "text"; document.getElementById("obs").shadowRoot.getElementById("slot").appendChild(i); location.hash = "#m1-done";
    }, 80);</script>`),
  "/m1-open-late-to-light": page(`<div id="h"></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "open" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-OPEN-LATE-LIGHT";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.body.appendChild(i); location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-open-late-to-obs": page(`<div id="h"></div>
    <div id="obs"><template shadowrootmode="open"><div id="slot"></div></template></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "open" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-OPEN-LATE-OBS";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.getElementById("obs").shadowRoot.getElementById("slot").appendChild(i); location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-closed-load-stay": page(`<div id="h"></div>
    <script>
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LOAD";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; location.hash = "#m1-done"; }, 80);
    </script>`),
  "/m1-closed-late-stay": page(`<div id="h"></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LATE";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-closed-load-to-light": page(`<div id="h"></div>
    <script>
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LOAD-LIGHT";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.body.appendChild(i); location.hash = "#m1-done"; }, 80);
    </script>`),
  "/m1-closed-load-to-obs": page(`<div id="h"></div>
    <div id="obs"><template shadowrootmode="open"><div id="slot"></div></template></div>
    <script>
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LOAD-OBS";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.getElementById("obs").shadowRoot.getElementById("slot").appendChild(i); location.hash = "#m1-done"; }, 80);
    </script>`),
  "/m1-closed-late-to-light": page(`<div id="h"></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LATE-LIGHT";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.body.appendChild(i); location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-closed-late-to-obs": page(`<div id="h"></div>
    <div id="obs"><template shadowrootmode="open"><div id="slot"></div></template></div>
    <script>setTimeout(() => {
      const sr = document.getElementById("h").attachShadow({ mode: "closed" });
      const i = document.createElement("input"); i.type = "password"; i.value = "SECRET-M1-CLOSED-LATE-OBS";
      sr.appendChild(i);
      setTimeout(() => { i.type = "text"; document.getElementById("obs").shadowRoot.getElementById("slot").appendChild(i); location.hash = "#m1-done"; }, 60);
    }, 40);</script>`),
  "/m1-decl-closed-switch": page(`<div id="h"><template shadowrootmode="closed"><input id="pw" type="password" value="SECRET-M1-DECL"></template></div>`),
};

async function wait_for_m1_done(c: Companion, tab_id: string, timeout_ms = 5000): Promise<void> {
  const deadline = Date.now() + timeout_ms;
  while (Date.now() < deadline) {
    const res = await c.listOwnedTabs();
    const tabs = (res.tabs as Array<{ targetId?: string; url?: string }>) ?? [];
    const hit = tabs.find((t) => t.targetId === tab_id);
    if (hit?.url?.endsWith("#m1-done")) return;
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error("Timed out waiting for page script to finish switch/move");
}

async function run_m1_switched_and_moved(browser_path: string | undefined, label: string) {
  const server = http.createServer((req, res) => {
    const html = M1_ROUTES[req.url ?? "/"];
    if (!html) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-m1-${label}-`));
  const c = new Companion(loadConfig({
    profileDir: dir,
    headless: true,
    port: 0,
    ...(browser_path ? { browser: browser_path, allowedBrowsers: [label as "firefox"] } : {}),
  }, {}));
  try {
    await c.launch({ headless: true, ...(label === "firefox" ? { browser: "firefox" } : {}) });
    const tab = await c.openTab({ url: base + "/m1-plain", ...(label === "firefox" ? { browser: "firefox" } : {}) });
    const tab_id = String(tab.targetId);
    const plain = await c.extractPage(tab_id);
    assert.equal(plain.privacyLock, undefined, `${label} /m1-plain must stay readable`);

    const switched_routes = Object.keys(M1_ROUTES).filter((u) => u !== "/m1-plain" && u !== "/m1-decl-closed-switch");
    for (const route of switched_routes) {
      await c.navigateTab(tab_id, base + route);
      await wait_for_m1_done(c, tab_id);
      await assert.rejects(
        () => c.extractPage(tab_id),
        PrivacyStandOffError,
        `${label} ${route}: extractPage must stay locked after switch/move`,
      );
      await assert.rejects(
        () => c.screenshot(tab_id, {}),
        PrivacyStandOffError,
        `${label} ${route}: screenshot must stay locked after switch/move`,
      );
    }

    // Verify a swap made after the tab lock map entry is cleared still locks via shared field_history.
    await c.navigateTab(tab_id, base + "/m1-light-toggle");
    await wait_for_m1_done(c, tab_id);
    await assert.rejects(() => c.extractPage(tab_id), PrivacyStandOffError, `${label}: initial lock expected`);
    (c as unknown as { privacyLocks: Map<string, unknown> }).privacyLocks.delete(tab_id);
    await assert.rejects(() => c.extractPage(tab_id), PrivacyStandOffError, `${label}: extractPage must re-lock from field_history after lock release`);
    await assert.rejects(() => c.screenshot(tab_id, {}), PrivacyStandOffError, `${label}: screenshot must re-lock from field_history after lock release`);

    // Verify declarative closed-shadow password is recorded in browser-side field_history on snapshot.
    await c.navigateTab(tab_id, base + "/m1-decl-closed-switch");
    await assert.rejects(() => c.extractPage(tab_id), PrivacyStandOffError, `${label}: declarative closed-shadow password must lock`);
    const doc_id = c.field_history.current_document_id(tab_id);
    assert.equal(c.field_history.document_has_sensitive_field(doc_id).state, "password", `${label}: browser-side field_history must hold password for declarative closed shadow`);

    // Real cross-document navigation back to /m1-plain releases the lock cleanly.
    await c.navigateTab(tab_id, base + "/m1-plain");
    const unlocked = await c.extractPage(tab_id);
    assert.equal(unlocked.privacyLock, undefined, `${label}: real navigation to /m1-plain must unlock`);
  } finally {
    await c.stop().catch(() => undefined);
    await new Promise<void>((r) => server.close(() => r()));
    if (label === "firefox") remove_snap_safe_firefox_profiles([dir]);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("M1 (Chromium): switched and moved password fields stay locked for extract and screenshot via shared field_history", { timeout: 180_000 }, async () => {
  await run_m1_switched_and_moved(undefined, "chromium");
});

test("M1 (Firefox): switched and moved password fields stay locked for extract and screenshot via shared field_history", { skip: !firefox_bin && "Firefox not installed", timeout: 240_000 }, async () => {
  await run_m1_switched_and_moved(firefox_bin, "firefox");
});
