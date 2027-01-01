import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

// AG-CR-112 with AG-INC-046: recording must not change pages when nothing is being recorded,
// and single key presses are typed text too.
const CHROME = process.env.BCM_TEST_CHROME ?? "/usr/bin/google-chrome";
const FIREFOX = process.env.BCM_TEST_FIREFOX ?? "";

// Each page looks at itself, as a site's own code could, and reports what it found.
const LOOK = `<script>addEventListener("load", () => setTimeout(() => {
  const native = (f) => /\\[native code\\]/.test(Function.prototype.toString.call(f));
  const found = [];
  if (!native(Element.prototype.setAttribute)) found.push("setAttribute");
  if (!native(Element.prototype.removeAttribute)) found.push("removeAttribute");
  if (!native(Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type").set)) found.push("type");
  if (Object.getOwnPropertySymbols(window).some((s) => /bcm/.test(String(s)))) found.push("symbol");
  if (document.querySelector("[data-bcm-ever-password]")) found.push("attribute");
  fetch("/found?" + encodeURIComponent(location.pathname + location.search + " " + (found.join(",") || "clean")));
}, 300));</script>`;

function suite(label: string, browserPath: string, firefox: boolean) {
  const skip = browserPath && fs.existsSync(browserPath) ? false : `${label} not installed`;
  describe(`pages left alone (${label})`, () => {
    let base = "";
    let srv: http.Server;
    let dir = "";
    let comp: Companion;
    const found: string[] = [];
    const shadow_events: string[] = [];

    before(async () => {
      if (skip) return;
      srv = http.createServer((req, res) => {
        if (req.url?.startsWith("/found")) { found.push(decodeURIComponent(req.url.split("?")[1] ?? "")); res.end(); return; }
        res.writeHead(200, { "Content-Type": "text/html" });
        if (req.url?.startsWith("/frame-host")) {
          res.end(`<!doctype html><title>host</title><iframe id="same" src="/frame-inner"></iframe>`);
          return;
        }
        if (req.url?.startsWith("/frame-inner")) {
          res.end(`<!doctype html><title>inner</title><input id="frame_pw" type="password"><script>document.getElementById("frame_pw").type = "text";</script>`);
          return;
        }
        if (req.url?.startsWith("/shadow-event")) {
          shadow_events.push(decodeURIComponent(req.url.split("?")[1] ?? ""));
          res.end();
          return;
        }
        if (req.url?.startsWith("/shadow")) {
          res.end(`<!doctype html><title>shadow</title>
<div id="early"><template shadowrootmode="open"><input id="plain" type="text"></template></div>
<div id="late"></div>
<script>
addEventListener("load", () => setTimeout(() => {
  const sr = document.getElementById("late").attachShadow({ mode: "open" });
  const inp = document.createElement("input");
  inp.id = "late_field";
  inp.type = "password";
  sr.appendChild(inp);
  inp.type = "text";
  const send = (v) => fetch("/shadow-event?" + encodeURIComponent(v));
  const report = (name) => (ev) => send(name + ":" + ev.target.id + ":" + ev.target.value);
  sr.addEventListener("input", report("late"));
  document.getElementById("early").shadowRoot.addEventListener("input", report("early"));
  // An unrelated later mutation makes the watcher rescan; the late root's history is still unknown.
  document.body.appendChild(document.createElement("p"));
  const globals = Object.getOwnPropertySymbols(window).some((x) => /bcm/.test(String(x)));
  send("ready:" + globals);
}, 50));
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/srcdoc-host")) {
          res.end(`<!doctype html><title>srcdoc</title><iframe id="sd" srcdoc="<input id='late' type='text'>"></iframe>`);
          return;
        }
        res.end(`<title>t</title>${LOOK}<input id="note">${req.url?.startsWith("/login") ? '<input type="password">' : ""}`);
      });
      await new Promise<void>((done) => srv.listen(0, "127.0.0.1", done));
      base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-left-alone-"));
      comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browserPath, port: 0, ...(firefox ? { allowedBrowsers: ["firefox"] } : {}) }, {}));
      await comp.launch({ headless: true, ...(firefox ? { browser: "firefox" } : {}) });
    });
    after(async () => {
      if (skip) return;
      await comp.stop().catch(() => undefined);
      await comp.disconnectAll().catch(() => undefined);
      srv.close();
      fs.rmSync(dir, { recursive: true, force: true });
    });

    const open = (url: string) => comp.openTab({ url, ...(firefox ? { browser: "firefox" } : {}) });

    for (const page of ["/plain", "/login", "/cdn-cgi/challenge-platform/h/b/check"]) {
      test("nothing is being recorded, so the page is left alone: " + page, { skip }, async () => {
        await open(base + page);
        for (let n = 0; n < 40 && !found.some((f) => f.startsWith(page + " ")); n++) await new Promise((r) => setTimeout(r, 100));
        assert.deepEqual(found.filter((f) => f.startsWith(page + " ")), [page + " clean"]);
      });
    }

    // Changed from the starting patch: the finish keeps no page-visible mark, even while recording.
    // The page must stay clean during recording and after it stops. Ever-password memory stays in the isolated world.
    test("a page is marked while recording, and left alone again after it stops", { skip }, async () => {
      const tab = String((await open(base + "/plain?first")).targetId);
      const visit = async (word: string): Promise<string> => {
        const page = "/login?" + word;
        await comp.navigateTab(tab, base + page);
        for (let n = 0; n < 40 && !found.some((f) => f.startsWith(page + " ")); n++) await new Promise((r) => setTimeout(r, 100));
        return found.find((f) => f.startsWith(page + " ")) ?? "nothing came back";
      };
      await comp.record_script(tab, { action: "start" });
      assert.equal(await visit("during"), "/login?during clean", "a password box is not marked on the page while recording");
      await comp.record_script(tab, { action: "stop" });
      assert.equal(await visit("after"), "/login?after clean");
    });

    test("single letters and digits pressed while recording are not saved", { skip }, async () => {
      const tab = String((await open(base + "/plain?keys")).targetId);
      await comp.click(tab, { selector: "#note" });
      const started = await comp.record_script(tab, { action: "start" });
      assert.ok(started);
      for (const key of ["9", "1", "5", "Tab"]) await comp.pressKey(tab, key);
      const saved = JSON.stringify(await comp.record_script(tab, { action: "stop" }));
      assert.ok(!/"key":"[915]"/.test(saved), saved);
      assert.ok(/"key":"Tab"/.test(saved), "keys that only move are still saved");
    });

    test("a frame box switched from password before recording stays sensitive", { skip }, async () => {
      const tab = String((await open(base + "/frame-host")).targetId);
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "frame-ever" });
      const extracted = await comp.extractPage(tab);
      const frames = Array.isArray(extracted.frames) ? extracted.frames as Array<Record<string, unknown>> : [];
      const ref = frames.map((f) => String(f.ref ?? "")).find((r) => r.startsWith("frame="));
      assert.ok(ref, "same-site frame ref missing: " + JSON.stringify(frames));
      const fill = await comp.fillForm(tab, [{ selector: `${ref} >> #frame_pw`, value: "FrameEverSecret" }]);
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "frame-ever.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      assert.equal(saved.includes("FrameEverSecret"), false, saved);
      assert.equal(JSON.stringify(fill).includes("FrameEverSecret"), false, JSON.stringify(fill));
    });

    test("a post-load open shadow root fails closed while a root observed from the start stays fillable", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/shadow")).targetId);
      for (let n = 0; n < 50 && !shadow_events.some((e) => e.startsWith("ready:")); n++) await new Promise((r) => setTimeout(r, 100));
      assert.deepEqual(shadow_events.filter((e) => e.startsWith("ready:")), ["ready:false"], "no watcher globals are added to the page");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "shadow-history" });
      const late = await comp.fillForm(tab, [{ selector: "shadow=#late >> #late_field", value: "LateShadowSecret" }]);
      const early = await comp.fillForm(tab, [{ selector: "shadow=#early >> #plain", value: "OrdinaryShadowText" }]);
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "shadow-history.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      assert.equal(saved.includes("LateShadowSecret"), false, saved);
      assert.equal(JSON.stringify(late).includes("LateShadowSecret"), false, JSON.stringify(late));
      const late_field = (late.fields as Array<Record<string, unknown>>)[0];
      assert.equal(late_field?.sensitive, true, JSON.stringify(late));
      assert.equal(saved.includes("OrdinaryShadowText"), true, saved + JSON.stringify(early));

      const replay = (selector: string, value: string) => comp.replay_script(tab, {
        script: {
          schema_version: 1,
          recorded_at: new Date().toISOString(),
          start_url: base + "/shadow",
          steps: [{ step: 1, action: "fill_form", fields: [{ selector, value }] }],
        },
      });
      shadow_events.length = 0;
      const refused = await replay("shadow=#late >> #late_field", "ReplayShadowSecret");
      assert.equal(refused.status, "paused_for_person", refused.message);
      assert.match(refused.message, /shadow-history-unknown/);
      const allowed = await replay("shadow=#early >> #plain", "ReplayOrdinaryText");
      assert.equal(allowed.status, "completed", allowed.message);
      for (let n = 0; n < 20 && !shadow_events.some((e) => e.includes("ReplayOrdinaryText")); n++) await new Promise((r) => setTimeout(r, 100));
      assert.equal(shadow_events.some((e) => e.includes("ReplayShadowSecret")), false, JSON.stringify(shadow_events));
      assert.ok(shadow_events.some((e) => e.includes("ReplayOrdinaryText")), JSON.stringify(shadow_events));
      await comp.closeTab(tab);
    });

    test("a text box in a srcdoc frame is treated as sensitive when its history is unknown", { skip }, async () => {
      const tab = String((await open(base + "/srcdoc-host")).targetId);
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "srcdoc" });
      const extracted = await comp.extractPage(tab);
      const frames = Array.isArray(extracted.frames) ? extracted.frames as Array<Record<string, unknown>> : [];
      const ref = frames.map((f) => String(f.ref ?? "")).find((r) => r.startsWith("frame=") || r.startsWith("xframe="));
      assert.ok(ref, "srcdoc frame ref missing: " + JSON.stringify(frames));
      const fill = await comp.fillForm(tab, [{ selector: `${ref} >> #late`, value: "SrcdocSecret" }]);
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "srcdoc.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      assert.equal(saved.includes("SrcdocSecret"), false, saved);
      assert.equal(JSON.stringify(fill).includes("SrcdocSecret"), false, JSON.stringify(fill));
    });
  });
}

suite("Chromium", CHROME, false);
suite("Firefox", FIREFOX, true);
