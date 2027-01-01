import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { AddressInfo } from "node:net";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";
import { findBrowserBinary } from "../src/discovery.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => { resolve = r; });
  return { promise, resolve };
}

async function until(check: () => Promise<boolean>, message: string): Promise<void> {
  for (let i = 0; i < 80; i++) {
    if (await check().catch(() => false)) return;
    await sleep(100);
  }
  throw new Error(message);
}

let chrome_bin: string | undefined;
try { chrome_bin = findBrowserBinary("/usr/bin/google-chrome").path; } catch { chrome_bin = undefined; }
const firefox_candidate = process.env.BCM_TEST_FIREFOX || "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
const firefox_bin = fs.existsSync(firefox_candidate) ? firefox_candidate : undefined;

const is_title = (e: string) => e.includes("const title_blocked =");
const is_start = (e: string) => e.includes("const tick = () =>") && e.includes("const frames =");

const TRACK_TIMERS = [
  "(() => {",
  "  const active = new Set();",
  "  const set = window.setInterval;",
  "  const clear = window.clearInterval;",
  "  const state = { active, started: 0 };",
  "  window.__test_timers = state;",
  "  window.setInterval = function(fn, ms, ...args) {",
  "    const id = set.call(window, fn, ms, ...args);",
  "    if (ms === 320) { active.add(id); state.started++; }",
  "    return id;",
  "  };",
  "  window.clearInterval = function(id) { active.delete(id); return clear.call(window, id); };",
  "  return true;",
  "})()",
].join("\n");

const READ_STATE = [
  "(() => {",
  "  const icon = document.getElementById('site-icon');",
  "  return {",
  "    title: document.title,",
  "    working: !!window.__bcmWorking,",
  "    working_icon: !!document.getElementById('__bcm-working-icon'),",
  "    guard: !!window.__bcmTitleGuard,",
  "    prefix: window.__bcmTitlePrefix ?? null,",
  "    icon_rel: icon ? icon.getAttribute('rel') : null,",
  "    icon_href: icon ? icon.getAttribute('href') : null,",
  "    active_timers: window.__test_timers ? window.__test_timers.active.size : 0,",
  "    started_timers: window.__test_timers ? window.__test_timers.started : 0",
  "  };",
  "})()",
].join("\n");

for (const engine of ["Chromium", "Firefox"] as const) {
  const binary = engine === "Chromium" ? chrome_bin : firefox_bin;
  test("BCM-CR-045 (" + engine + "): working indicators and stale cleanup respect privacy locks and documents", {
    skip: binary ? false : engine + " is not available",
    timeout: 120000,
  }, async (t) => {
    const srv = http.createServer((req, res) => {
      const url = req.url ?? "/";
      const title = url.startsWith("/new") ? "New Safe Page" : "Safe Dashboard";
      const body = url.startsWith("/child-private")
        ? "<input type='password'>"
        : "<h1>" + title + "</h1>";
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><head><meta charset='utf-8'><title>" + title +
        "</title><link id='site-icon' rel='icon' href='/site-icon.svg'></head><body>" + body + "</body></html>");
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const base = "http://127.0.0.1:" + (srv.address() as AddressInfo).port;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-045-"));
    const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: binary!, port: 0 }, {}));
    const c = comp as any;
    const original_evaluate = c.evaluate.bind(c);
    let id = "";
    let h: any;
    let browser_key: any;

    const sid = () => c.sessions.get(id) as string;
    const ev = (expression: string) => original_evaluate(h, sid(), expression);
    const label = () => c.setTabTitle(h, sid(), "bcm-045", false, { browserKey: browser_key, targetId: id });
    const start = () => c.setWorkingIndicator(h, sid(), "bcm-045", true, id);

    const reset = async () => {
      delete c.evaluate;
      if (id) await comp.navigateTab(id, base + "/safe");
      else {
        const opened = await comp.openTab({ url: base + "/safe", tag: "bcm-045" }) as any;
        id = opened.targetId;
      }
      const owned = await c.requireOwned(id, "test");
      h = owned.h;
      browser_key = owned.browserKey;
      await until(async () => (await ev("location.pathname === '/safe' && document.readyState === 'complete'")) === true, "safe page loaded");
      await sleep(250);
      await label();
      await c.setWorkingIndicator(h, sid(), "bcm-045", false, id);
      await ev(TRACK_TIMERS);
    };

    const child_lock = async (cross_origin = false) => {
      const frame_base = cross_origin ? base.replace("127.0.0.1", "localhost") : base;
      const src = frame_base + "/child-private";
      await ev("(() => { const f = document.createElement('iframe'); f.id = 'child'; f.src = " +
        JSON.stringify(src) + "; window.__test_child_loaded = false; f.onload = () => { window.__test_child_loaded = true; }; document.body.appendChild(f); return true; })()");
      await until(async () => (await ev("window.__test_child_loaded === true")) === true, "child frame loaded");
    };

    const hold = (match: (e: string) => boolean, after: boolean) => {
      const entered = deferred();
      const released = deferred();
      let armed = true;
      c.evaluate = async (hh: any, ss: string, expression: string) => {
        if (armed && match(expression)) {
          armed = false;
          const result = after ? await original_evaluate(hh, ss, expression) : undefined;
          entered.resolve();
          await released.promise;
          return after ? result : original_evaluate(hh, ss, expression);
        }
        return original_evaluate(hh, ss, expression);
      };
      return { entered: entered.promise, release: released.resolve };
    };

    const assert_clean = async (message: string) => {
      const state = await ev(READ_STATE);
      assert.deepEqual(
        {
          title: state.title,
          working: state.working,
          working_icon: state.working_icon,
          guard: state.guard,
          prefix: state.prefix,
          icon_rel: state.icon_rel,
          icon_href: state.icon_href,
          active_timers: state.active_timers,
        },
        {
          title: "Safe Dashboard",
          working: false,
          working_icon: false,
          guard: false,
          prefix: null,
          icon_rel: "icon",
          icon_href: "/site-icon.svg",
          active_timers: 0,
        },
        message + ": " + JSON.stringify(state),
      );
    };

    const start_and_check = async () => {
      await start();
      const state = await ev(READ_STATE);
      assert.equal(state.working, true, JSON.stringify(state));
      assert.equal(state.working_icon, true, JSON.stringify(state));
      assert.equal(state.active_timers, 1, JSON.stringify(state));
      assert.match(state.title, /Safe Dashboard$/);
      assert.notEqual(state.title, "Safe Dashboard");
    };

    try {
      await comp.launch({ headless: true });

      await t.test("a skipped label fully removes an active indicator after a child-frame load", async () => {
        await reset();
        await start_and_check();
        const held = hold(is_title, false);
        const pending = label();
        try {
          await held.entered;
          await child_lock();
        } finally { held.release(); }
        await pending;
        await assert_clean("skipped label");
        assert.equal(c.main_world_labelled.has(id), false);
        const privacy = await c.reconcilePrivacy(h, id, sid(), { forceDomCheck: true });
        assert.equal(privacy.locked, true);
        await sleep(700);
        await assert_clean("after lock and later ticks");
      });

      await t.test("the working-indicator timer stops itself on a child-frame lock", async () => {
        await reset();
        await start_and_check();
        await child_lock();
        await until(async () => {
          const state = await ev(READ_STATE);
          return !state.working && state.title === "Safe Dashboard";
        }, "timer should stop on child-frame privacy content");
        await assert_clean("timer tick");
        await sleep(700);
        await assert_clean("timer stays stopped");
      });

      await t.test("a cross-origin child-frame lock cleans up the active indicator", async () => {
        await reset();
        await start_and_check();
        await child_lock(true);
        await until(async () => {
          const privacy = await c.reconcilePrivacy(h, id, sid(), { forceDomCheck: true });
          return privacy.locked === true;
        }, "cross-origin child frame should lock the tab");
        await sleep(700);
        await assert_clean("cross-origin child lock");
      });

      await t.test("an indicator arriving after the lock does not start a timer", async () => {
        await reset();
        const held = hold(is_start, false);
        const pending = start();
        try {
          await held.entered;
          await child_lock();
          const privacy = await c.reconcilePrivacy(h, id, sid(), { forceDomCheck: true });
          assert.equal(privacy.locked, true);
        } finally { held.release(); }
        await pending;
        await sleep(700);
        await assert_clean("late indicator");
        assert.equal((await ev(READ_STATE)).started_timers, 0, "late indicator must never start a timer");
      });

      await t.test("the in-page indicator refuses to start before the companion notices the lock", async () => {
        await reset();
        const held = hold(is_start, false);
        const pending = start();
        try {
          await held.entered;
          await child_lock();
        } finally { held.release(); }
        await pending;
        await assert_clean("in-page late indicator");
        assert.equal((await ev(READ_STATE)).started_timers, 0);
      });

      await t.test("a lock during the indicator URL lookup prevents starting", async () => {
        await reset();
        const original_url = c.getTargetUrl.bind(c);
        c.getTargetUrl = async (...args: any[]) => {
          delete c.getTargetUrl;
          const url = await original_url(...args);
          await child_lock();
          await c.reconcilePrivacy(h, id, sid(), { forceDomCheck: true });
          return url;
        };
        try { await start(); } finally { delete c.getTargetUrl; }
        await assert_clean("lock during URL lookup");
        assert.equal((await ev(READ_STATE)).started_timers, 0);
      });

      for (const kind of ["title", "indicator"] as const) {
        await t.test("stale " + kind + " cleanup preserves a newer safe page's label", async () => {
          await reset();
          const held = hold(kind === "title" ? is_title : is_start, true);
          const pending = kind === "title" ? label() : start();
          try {
            await held.entered;
            await c.engagePrivacyLock(h, id, sid(), "password-field", base + "/safe");
            await comp.navigateTab(id, base + "/new");
            await until(async () => (await ev("location.pathname === '/new' && document.readyState === 'complete'")) === true, "new page loaded");
            const h_owned = await c.requireOwned(id, "test");
            h = h_owned.h;
            await until(async () => {
              await c.reconcilePrivacy(h, id, sid(), { forceDomCheck: true });
              return !c.is_privacy_sensitive(id);
            }, "new safe page is unlocked");
            await label();
            await start();
            const before = await ev(READ_STATE);
            assert.match(before.title, /^\[[^\]]+\] New Safe Page$/, JSON.stringify(before));
            assert.equal(before.working, true);
          } finally { held.release(); }
          await pending;
          delete c.evaluate;
          const after = await ev(READ_STATE);
          assert.match(after.title, /^\[[^\]]+\] New Safe Page$/, JSON.stringify(after));
          assert.equal(after.working, true);
          assert.equal(after.working_icon, true);
          assert.equal(c.main_world_labelled.has(id), true, "newer page remains tracked as labelled");
          await c.engagePrivacyLock(h, id, sid(), "password-field", base + "/new");
          assert.equal((await ev(READ_STATE)).title, "New Safe Page", "a later lock still cleans the newer page");
        });
      }
    } finally {
      try { delete c.evaluate; } catch { /* ignore */ }
      try { await comp.stop(); } catch { /* ignore */ }
      srv.close();
      fs.rmSync(dir, { recursive: true, force: true });
      remove_snap_safe_firefox_profiles([dir]);
    }
  });
}
