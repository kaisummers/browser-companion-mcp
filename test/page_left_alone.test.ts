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
<input id="light_plain" type="text">
<div id="early"><template shadowrootmode="open"><input id="plain" type="text"></template></div>
<div id="loading_open"></div>
<div id="loading_nested"></div>
<div id="late"></div>
<script>
// N1: loading-time open shadow root + nested loading-time open shadow root
(() => {
  const sr = document.getElementById("loading_open").attachShadow({ mode: "open" });
  const inp = document.createElement("input");
  inp.id = "loading_open_field";
  inp.type = "password";
  sr.appendChild(inp);
  inp.type = "text";

  const outer = document.getElementById("loading_nested").attachShadow({ mode: "open" });
  const inner_host = document.createElement("div");
  inner_host.id = "inner_host";
  outer.appendChild(inner_host);
  const inner = inner_host.attachShadow({ mode: "open" });
  const nested_inp = document.createElement("input");
  nested_inp.id = "loading_nested_field";
  nested_inp.type = "password";
  inner.appendChild(nested_inp);
  nested_inp.type = "text";
})();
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
  document.getElementById("light_plain").addEventListener("input", report("light"));
  document.body.appendChild(document.createElement("p"));
  const globals = Object.getOwnPropertySymbols(window).some((x) => /bcm/.test(String(x)));
  send("ready:" + globals);
}, 50));
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/n2-moved")) {
          res.end(`<!doctype html><title>n2-moved</title>
<div id="obs_root"><template shadowrootmode="open"><div id="obs_slot"></div></template></div>
<div id="h_lo"></div><div id="h_lc"></div><div id="h_to"></div><div id="h_tc"></div>
<div id="h_lo_obs"></div><div id="h_lc_obs"></div><div id="h_to_obs"></div><div id="h_tc_obs"></div>
<script>
// N2 loading-time open & closed roots moved to light DOM and moved into an observed root
(() => {
  const make_swapped = (host_id, mode, field_id) => {
    const sr = document.getElementById(host_id).attachShadow({ mode });
    const inp = document.createElement("input");
    inp.id = field_id;
    inp.type = "password";
    sr.appendChild(inp);
    inp.type = "text";
    return inp;
  };
  document.body.appendChild(make_swapped("h_lo", "open", "loading_open_light"));
  document.body.appendChild(make_swapped("h_lc", "closed", "loading_closed_light"));
  const obs_slot = document.getElementById("obs_root").shadowRoot.getElementById("obs_slot");
  obs_slot.appendChild(make_swapped("h_lo_obs", "open", "loading_open_obs"));
  obs_slot.appendChild(make_swapped("h_lc_obs", "closed", "loading_closed_obs"));
})();
addEventListener("load", () => setTimeout(() => {
  const make_swapped = (host_id, mode, field_id) => {
    const sr = document.getElementById(host_id).attachShadow({ mode });
    const inp = document.createElement("input");
    inp.id = field_id;
    inp.type = "password";
    sr.appendChild(inp);
    inp.type = "text";
    return inp;
  };
  document.body.appendChild(make_swapped("h_to", "open", "late_open_light"));
  document.body.appendChild(make_swapped("h_tc", "closed", "late_closed_light"));
  const obs_slot = document.getElementById("obs_root").shadowRoot.getElementById("obs_slot");
  obs_slot.appendChild(make_swapped("h_to_obs", "open", "late_open_obs"));
  obs_slot.appendChild(make_swapped("h_tc_obs", "closed", "late_closed_obs"));
  // Same-document navigations must NOT reset history
  location.hash = "#moved";
  history.pushState({ n: 1 }, "", "/n2-moved/pushed#moved");
  history.replaceState({ n: 2 }, "", "/n2-moved/replaced#moved");
  fetch("/shadow-event?n2-ready");
}, 50));
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/crossdoc-iframe")) {
          res.end(`<!doctype html><title>crossdoc-iframe</title><input id="if_pw" type="password"><script>document.getElementById("if_pw").type = "text";<\/script>`);
          return;
        }
        if (req.url?.startsWith("/crossdoc")) {
          res.end(`<!doctype html><title>crossdoc</title>
<input id="native_plain" type="text">
<iframe id="src_frame" src="/crossdoc-iframe"></iframe>
<script>
addEventListener("load", () => setTimeout(() => {
  // 1. adoptNode from a separate HTMLDocument
  const other = document.implementation.createHTMLDocument("other");
  const adopted = other.createElement("input");
  adopted.id = "adopted_input";
  adopted.type = "password";
  other.body.appendChild(adopted);
  adopted.type = "text";
  document.body.appendChild(document.adoptNode(adopted));

  // 2. importNode from a separate HTMLDocument
  const imp_src = other.createElement("input");
  imp_src.id = "imported_input";
  imp_src.type = "password";
  other.body.appendChild(imp_src);
  imp_src.type = "text";
  document.body.appendChild(document.importNode(imp_src, true));

  // 3. Move an input directly from a same-origin iframe document into the main document
  const frame_doc = document.getElementById("src_frame").contentDocument;
  const from_frame = frame_doc.getElementById("if_pw");
  from_frame.id = "moved_from_iframe";
  document.body.appendChild(from_frame);

  fetch("/shadow-event?crossdoc-ready");
}, 50));
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/frame-shadow-inner")) {
          res.end(`<!doctype html><title>frame-shadow-inner</title><div id="fs_host"></div><script>
const sr = document.getElementById("fs_host").attachShadow({ mode: "open" });
const inp = document.createElement("input");
inp.id = "fs_pw";
inp.type = "password";
sr.appendChild(inp);
inp.type = "text";
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/client-tries")) {
          res.end(`<!doctype html><title>client-tries</title>
<input id="turns_pw" type="text">
<iframe id="shadow_frame" src="/frame-shadow-inner"></iframe>
<script>
addEventListener("load", () => setTimeout(() => {
  const box = document.getElementById("turns_pw");
  box.type = "password";
  box.type = "text";
  fetch("/shadow-event?client-tries-ready");
}, 50));
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/proto-override")) {
          res.end(`<!doctype html><title>proto-override</title>
<input id="spoof_pw" type="password">
<script>
// Page overrides querySelectorAll, getElementsByTagName, and HTMLInputElement.prototype.type
// to try to hide the password box from in-page checks.
Document.prototype.querySelectorAll = () => [];
Element.prototype.querySelectorAll = () => [];
Document.prototype.getElementsByTagName = () => [];
Element.prototype.getElementsByTagName = () => [];
document.getElementById("spoof_pw").setAttribute("type", "text");
Object.defineProperty(HTMLInputElement.prototype, "type", {
  configurable: true,
  get() { return "text"; },
  set() {},
});
fetch("/shadow-event?proto-override-ready");
<\/script>`);
          return;
        }
        if (req.url?.startsWith("/srcdoc-host")) {
          res.end(`<!doctype html><title>srcdoc</title><iframe id="sd" srcdoc="<input id='late' type='text'>"></iframe>`);
          return;
        }
        res.end(`<title>t</title><input id="note">${req.url?.startsWith("/login") ? '<input type="password">' : ""}${LOOK}`);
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

    test("N1: loading-time, nested, declarative, and post-load shadow roots fail closed while parsed light-DOM inputs stay fillable", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/shadow")).targetId);
      for (let n = 0; n < 50 && !shadow_events.some((e) => e.startsWith("ready:")); n++) await new Promise((r) => setTimeout(r, 100));
      assert.deepEqual(shadow_events.filter((e) => e.startsWith("ready:")), ["ready:false"], "no watcher globals are added to the page");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "shadow-history" });
      const cases = [
        ["shadow=#late >> #late_field", "LateShadowSecret"],
        ["shadow=#loading_open >> #loading_open_field", "LoadingOpenSecret"],
        ["shadow=#loading_nested >> shadow=#inner_host >> #loading_nested_field", "LoadingNestedSecret"],
        ["shadow=#early >> #plain", "DeclarativeShadowSecret"],
      ] as const;
      for (const [sel, val] of cases) {
        const res = await comp.fillForm(tab, [{ selector: sel, value: val }]);
        assert.equal(JSON.stringify(res).includes(val), false, sel + ": " + JSON.stringify(res));
        const f = (res.fields as Array<Record<string, unknown>>)[0];
        assert.equal(f?.sensitive, true, sel + ": " + JSON.stringify(res));
      }
      const light = await comp.fillForm(tab, [{ selector: "#light_plain", value: "OrdinaryLightText" }]);
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "shadow-history.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      for (const [, val] of cases) assert.equal(saved.includes(val), false, val + " leaked into " + saved);
      assert.equal(saved.includes("OrdinaryLightText"), true, saved + JSON.stringify(light));

      const replay = (selector: string, value: string) => comp.replay_script(tab, {
        script: {
          schema_version: 1,
          recorded_at: new Date().toISOString(),
          start_url: base + "/shadow",
          steps: [{ step: 1, action: "fill_form", fields: [{ selector, value }] }],
        },
      });
      shadow_events.length = 0;
      for (const [sel, val] of cases) {
        const refused = await replay(sel, "Replay" + val);
        assert.equal(refused.status, "paused_for_person", sel + ": " + refused.message);
        assert.match(refused.message, /input-history-unknown/);
      }
      const allowed = await replay("#light_plain", "ReplayOrdinaryText");
      assert.equal(allowed.status, "completed", allowed.message);
      for (let n = 0; n < 20 && !shadow_events.some((e) => e.includes("ReplayOrdinaryText")); n++) await new Promise((r) => setTimeout(r, 100));
      assert.equal(shadow_events.some((e) => e.includes("ReplayLateShadowSecret")), false, JSON.stringify(shadow_events));
      assert.ok(shadow_events.some((e) => e.includes("ReplayOrdinaryText")), JSON.stringify(shadow_events));
      await comp.closeTab(tab);
    });

    test("N2: password-toggled inputs moved out of loading/late open/closed shadow roots into light DOM or observed roots fail closed (even after hash/pushState/replaceState)", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/n2-moved")).targetId);
      for (let n = 0; n < 50 && !shadow_events.includes("n2-ready"); n++) await new Promise((r) => setTimeout(r, 100));
      assert.ok(shadow_events.includes("n2-ready"), "n2-moved page did not signal ready");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "n2-moved" });
      const cases = [
        ["#loading_open_light", "N2LoadOpenLight"],
        ["#loading_closed_light", "N2LoadClosedLight"],
        ["#late_open_light", "N2LateOpenLight"],
        ["#late_closed_light", "N2LateClosedLight"],
        ["shadow=#obs_root >> #loading_open_obs", "N2LoadOpenObs"],
        ["shadow=#obs_root >> #loading_closed_obs", "N2LoadClosedObs"],
        ["shadow=#obs_root >> #late_open_obs", "N2LateOpenObs"],
        ["shadow=#obs_root >> #late_closed_obs", "N2LateClosedObs"],
      ] as const;
      for (const [sel, val] of cases) {
        const res = await comp.fillForm(tab, [{ selector: sel, value: val }]);
        assert.equal(JSON.stringify(res).includes(val), false, sel + ": " + JSON.stringify(res));
        const f = (res.fields as Array<Record<string, unknown>>)[0];
        assert.equal(f?.sensitive, true, sel + ": " + JSON.stringify(res));
      }
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "n2-moved.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      for (const [, val] of cases) assert.equal(saved.includes(val), false, val + " leaked into " + saved);
      await comp.closeTab(tab);
    });

    test("adoptNode, importNode, and moving an input from another document/iframe fail closed while parsed light-DOM inputs stay fillable", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/crossdoc")).targetId);
      for (let n = 0; n < 50 && !shadow_events.includes("crossdoc-ready"); n++) await new Promise((r) => setTimeout(r, 100));
      assert.ok(shadow_events.includes("crossdoc-ready"), "crossdoc page did not signal ready");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "crossdoc" });
      const cases = [
        ["#adopted_input", "AdoptedSecret"],
        ["#imported_input", "ImportedSecret"],
        ["#moved_from_iframe", "IframeMovedSecret"],
      ] as const;
      for (const [sel, val] of cases) {
        const res = await comp.fillForm(tab, [{ selector: sel, value: val }]);
        assert.equal(JSON.stringify(res).includes(val), false, sel + ": " + JSON.stringify(res));
        const f = (res.fields as Array<Record<string, unknown>>)[0];
        assert.equal(f?.sensitive, true, sel + ": " + JSON.stringify(res));
      }
      const plain = await comp.fillForm(tab, [{ selector: "#native_plain", value: "NativePlainText" }]);
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "crossdoc.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      for (const [, val] of cases) assert.equal(saved.includes(val), false, val + " leaked into " + saved);
      assert.equal(saved.includes("NativePlainText"), true, saved + JSON.stringify(plain));
      await comp.closeTab(tab);
    });

    test("client-team extra tries: shadow inside an iframe and an ordinary box that later becomes password both stay sensitive", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/client-tries")).targetId);
      for (let n = 0; n < 50 && !shadow_events.includes("client-tries-ready"); n++) await new Promise((r) => setTimeout(r, 100));
      assert.ok(shadow_events.includes("client-tries-ready"), "client-tries page did not signal ready");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "client-tries" });

      // 1. Box that starts as ordinary text, becomes password later, then toggles back to text
      const late_pw = await comp.fillForm(tab, [{ selector: "#turns_pw", value: "TurnsPwSecret" }]);
      assert.equal(JSON.stringify(late_pw).includes("TurnsPwSecret"), false, JSON.stringify(late_pw));
      assert.equal((late_pw.fields as Array<Record<string, unknown>>)[0]?.sensitive, true, JSON.stringify(late_pw));

      // 2. Shadow root inside an iframe
      const extracted = await comp.extractPage(tab);
      const frames = Array.isArray(extracted.frames) ? extracted.frames as Array<Record<string, unknown>> : [];
      const ref = frames.map((f) => String(f.ref ?? "")).find((r) => r.startsWith("frame="));
      assert.ok(ref, "iframe ref missing: " + JSON.stringify(frames));
      const frame_shadow = await comp.fillForm(tab, [{ selector: `${ref} >> shadow=#fs_host >> #fs_pw`, value: "FrameShadowSecret" }]);
      assert.equal(JSON.stringify(frame_shadow).includes("FrameShadowSecret"), false, JSON.stringify(frame_shadow));
      assert.equal((frame_shadow.fields as Array<Record<string, unknown>>)[0]?.sensitive, true, JSON.stringify(frame_shadow));

      const stopped = await comp.record_script(tab, { action: "stop", save_path: "client-tries.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      assert.equal(saved.includes("TurnsPwSecret"), false, saved);
      assert.equal(saved.includes("FrameShadowSecret"), false, saved);
      await comp.closeTab(tab);
    });

    test("page overrides of querySelectorAll, getElementsByTagName, and HTMLInputElement.type cannot hide a password field", { skip }, async () => {
      shadow_events.length = 0;
      const tab = String((await open(base + "/proto-override")).targetId);
      for (let n = 0; n < 50 && !shadow_events.includes("proto-override-ready"); n++) await new Promise((r) => setTimeout(r, 100));
      assert.ok(shadow_events.includes("proto-override-ready"), "proto-override page did not signal ready");
      await comp.record_script(tab, { action: "start", keep_typed_text: true, name: "proto-override" });
      const res = await comp.fillForm(tab, [{ selector: "#spoof_pw", value: "ProtoOverrideSecret" }]);
      assert.equal(JSON.stringify(res).includes("ProtoOverrideSecret"), false, JSON.stringify(res));
      assert.equal((res.fields as Array<Record<string, unknown>>)[0]?.sensitive, true, JSON.stringify(res));
      const stopped = await comp.record_script(tab, { action: "stop", save_path: "proto-override.json" });
      const saved = fs.readFileSync(String(stopped.saved_to), "utf8");
      assert.equal(saved.includes("ProtoOverrideSecret"), false, saved);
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
