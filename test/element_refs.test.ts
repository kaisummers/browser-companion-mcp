/**
 * AG-CR-108 tests: element refs in every tool, stale-ref rejection, compact post-action
 * read-outs (full & diff), size caps, sensitive-field redaction, privacy lock, and
 * five-step refs-only form flow on both Chromium and Firefox.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadConfig, parseArgs } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { findBrowserBinaryForKey } from "../src/discovery.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import {
  DEFAULT_READOUT_MAX_CHARS,
  ElementRefStore,
  STALE_REF_ERROR,
  StaleElementRefError,
  assert_valid_element_ref,
  build_compact_readout,
  build_readout_diff,
  infer_element_role,
  is_sensitive_field_meta,
  is_valid_element_ref,
  parse_read_after_mode,
  type ElementRefEntry,
} from "../src/element_refs.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

function make_temp_profile(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function find_chromium_binary(): string | undefined {
  for (const key of ["brave", "chrome", "chromium", "edge"] as const) {
    const bin = findBrowserBinaryForKey(key);
    if (bin?.path) return bin.path;
  }
  return undefined;
}

function find_firefox_binary(): string | undefined {
  const from_env = process.env.BCM_TEST_FIREFOX;
  if (from_env && fs.existsSync(from_env)) return from_env;
  return findBrowserBinaryForKey("firefox")?.path;
}

function make_entry(idx: number, overrides: Partial<ElementRefEntry> = {}): ElementRefEntry {
  return {
    ref: `e${idx}`,
    selector: `#el-${idx}`,
    role: "button",
    name: `Action ${idx}`,
    tag: "button",
    states: [],
    ...overrides,
  };
}

// ===========================================================================
// 1. Unit tests: ref validation, lifetime, stale refs, size caps, redaction
// ===========================================================================

test("AG-CR-108 unit: element ref syntax validation", () => {
  assert.equal(is_valid_element_ref("e1"), true);
  assert.equal(is_valid_element_ref("e12"), true);
  assert.equal(is_valid_element_ref("e99999"), true);
  assert.equal(assert_valid_element_ref("e42"), "e42");

  for (const bad of ["", "e0", "e-1", "E1", "x1", "#btn", "e123456", "e1; alert(1)", " e1"]) {
    assert.equal(is_valid_element_ref(bad), false, `expected invalid: ${bad}`);
    assert.throws(() => assert_valid_element_ref(bad), /Invalid element ref/);
  }
});

test("AG-CR-108 unit: parse_read_after_mode and CLI/env config parsing", () => {
  assert.equal(parse_read_after_mode(undefined), "off");
  assert.equal(parse_read_after_mode(""), "off");
  assert.equal(parse_read_after_mode("off"), "off");
  assert.equal(parse_read_after_mode("full"), "full");
  assert.equal(parse_read_after_mode("diff"), "diff");
  assert.throws(() => parse_read_after_mode("verbose"), /Invalid read-after mode/);

  const parsed = parseArgs(["--read-after", "diff"]);
  assert.equal(parsed.read_after, "diff");
  const cfg_cli = loadConfig(parsed, {});
  assert.equal(cfg_cli.read_after, "diff");

  const cfg_env = loadConfig({}, { BCM_READ_AFTER: "full" });
  assert.equal(cfg_env.read_after, "full");
  assert.throws(() => parseArgs(["--read-after", "invalid"]), /Invalid read-after mode/);
});

test("AG-CR-108 unit: ElementRefStore lifetime, generations, and stale-ref errors", () => {
  const store = new ElementRefStore();
  assert.throws(
    () => store.get_ref("tab-1", "e1"),
    (err: unknown) => err instanceof StaleElementRefError && err.message.includes(STALE_REF_ERROR),
  );

  const snap1 = store.record_snapshot({
    target_id: "tab-1",
    token: "tok-1",
    url: "http://127.0.0.1/page1",
    title: "Page 1",
    dom_version: 1,
    entries: [make_entry(1), make_entry(2)],
  });
  assert.equal(snap1.generation, 1);
  assert.equal(store.get_ref("tab-1", "e2").entry.selector, "#el-2");
  assert.throws(
    () => store.get_ref("tab-1", "e9"),
    (err: unknown) => err instanceof StaleElementRefError && err.message.includes("page changed, read it again"),
  );

  const snap2 = store.record_snapshot({
    target_id: "tab-1",
    token: "tok-2",
    url: "http://127.0.0.1/page2",
    title: "Page 2",
    dom_version: 1,
    entries: [make_entry(1, { name: "New button" })],
  });
  assert.equal(snap2.generation, 2);
  assert.equal(store.get_ref("tab-1", "e1").entry.name, "New button");
  assert.throws(() => store.get_ref("tab-1", "e2"), /page changed, read it again/);

  store.clear_tab("tab-1");
  assert.throws(() => store.get_ref("tab-1", "e1"), /page changed, read it again/);
});

test("AG-CR-108 unit: compact read-out size cap and sensitive value redaction", () => {
  const many_entries: ElementRefEntry[] = [];
  for (let i = 1; i <= 150; i++) {
    many_entries.push(make_entry(i, { name: `Interactive control number ${i} with a descriptive label` }));
  }

  const capped = build_compact_readout({
    ref_generation: 3,
    url: "http://127.0.0.1/big",
    title: "Big Page",
    entries: many_entries,
    max_chars: 350,
    max_items: 100,
  });
  assert.equal(capped.truncated, true);
  assert.ok(capped.text.length <= 350, `text length ${capped.text.length} exceeded cap 350`);
  assert.ok(capped.elements.length > 0 && capped.elements.length < 150);
  assert.equal(capped.total_elements, 150);

  const default_capped = build_compact_readout({
    ref_generation: 4,
    url: "http://127.0.0.1/big",
    title: "Big Page",
    entries: many_entries,
  });
  assert.ok(default_capped.text.length <= DEFAULT_READOUT_MAX_CHARS);

  // Sensitive fields must NEVER leak values in full read-outs or diffs
  assert.equal(is_sensitive_field_meta({ type: "password" }), true);
  assert.equal(is_sensitive_field_meta({ name: "cc_number" }), true);
  assert.equal(is_sensitive_field_meta({ id: "card_cvv" }), true);
  assert.equal(is_sensitive_field_meta({ autocomplete: "one-time-code" }), true);
  assert.equal(is_sensitive_field_meta({ type: "text", name: "full_name" }), false);

  const secret_entries: ElementRefEntry[] = [
    make_entry(1, { tag: "input", type: "text", role: "textbox", name: "Full name", value: "Alice" }),
    make_entry(2, { tag: "input", type: "password", role: "textbox", name: "Password", value: "SuperSecret123!" }),
    make_entry(3, { tag: "input", type: "text", role: "textbox", name: "Card number", value: "4111111111111111" }),
    make_entry(4, { tag: "input", type: "text", role: "textbox", name: "CVV", value: "987" }),
  ];
  const ro = build_compact_readout({
    ref_generation: 1,
    url: "http://127.0.0.1/checkout",
    title: "Checkout",
    entries: secret_entries,
  });
  assert.ok(ro.text.includes("Alice"));
  assert.ok(!ro.text.includes("SuperSecret123!"));
  assert.ok(!ro.text.includes("4111111111111111"));
  assert.ok(!ro.text.includes("987"));
  for (const el of ro.elements) {
    if (el.ref !== "e1") assert.equal(el.value, undefined);
  }
});

test("AG-CR-108 unit: diff read-out reports added, updated, removed, and respects cap", () => {
  const store = new ElementRefStore();
  const s1 = store.record_snapshot({
    target_id: "t1",
    token: "tok1",
    url: "http://127.0.0.1/form",
    title: "Form",
    dom_version: 1,
    entries: [
      make_entry(1, { selector: "#name", role: "textbox", tag: "input", name: "Name", value: "" }),
      make_entry(2, { selector: "#old", role: "button", tag: "button", name: "Old" }),
    ],
  });
  const s2 = store.record_snapshot({
    target_id: "t1",
    token: "tok2",
    url: "http://127.0.0.1/form",
    title: "Form",
    dom_version: 2,
    entries: [
      make_entry(1, { selector: "#name", role: "textbox", tag: "input", name: "Name", value: "Bob" }),
      make_entry(2, { selector: "#next", role: "button", tag: "button", name: "Next" }),
    ],
  });

  const diff = build_readout_diff({ prev: s1, next: s2, max_chars: 1000 });
  assert.equal(diff.changed, true);
  assert.equal(diff.added.length, 1);
  assert.equal(diff.added[0].name, "Next");
  assert.equal(diff.updated.length, 1);
  assert.equal(diff.updated[0].value, "Bob");
  assert.equal(diff.removed.length, 1);
  assert.equal(diff.removed[0].name, "Old");
  assert.ok(diff.text.length <= 1000);

  const same = build_readout_diff({ prev: s2, next: s2 });
  assert.equal(same.changed, false);
  assert.equal(same.unchanged_count, 2);
  assert.equal(infer_element_role("select"), "combobox");
  assert.equal(infer_element_role("input", "checkbox"), "checkbox");
});

// ===========================================================================
// 2. Local test server for live Chromium & Firefox integration tests
// ===========================================================================

function start_test_server(): Promise<{ server: http.Server; base_url: string }> {
  const form_html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Refs Form Flow</title>
<style>
  body { font-family: sans-serif; padding: 16px; }
  label { display: block; margin: 8px 0; }
  #drag-zone { display: flex; gap: 40px; margin-top: 16px; }
  #drag-src, #drag-dst { width: 120px; height: 60px; border: 2px solid #333; display: flex; align-items: center; justify-content: center; user-select: none; }
</style>
</head>
<body>
  <h1 id="heading">Step 1: Details</h1>
  <div id="step1">
    <label>Full Name <input id="full_name" name="full_name" type="text" required /></label>
    <label>Email <input id="email" name="email" type="email" /></label>
    <label>Country
      <select id="country" name="country">
        <option value="">Choose</option>
        <option value="UK">United Kingdom</option>
        <option value="US">United States</option>
      </select>
    </label>
    <label><input id="agree" name="agree" type="checkbox" /> I agree</label>
    <button id="next_btn" type="button">Continue to Review</button>
    <button id="mutate_btn" type="button">Mutate DOM</button>
    <a id="go_locked" href="/locked">Go to Login</a>
  </div>
  <div id="step2" style="display:none">
    <p id="summary"></p>
    <button id="confirm_btn" type="button">Confirm Order</button>
  </div>
  <div id="done" style="display:none">
    <p id="done_msg">Order Confirmed!</p>
  </div>
  <div id="hover_status">idle</div>
  <div id="drag-zone">
    <button id="drag-src" type="button">Drag Source</button>
    <button id="drag-dst" type="button">Drop Target</button>
  </div>
  <div id="drag_status">not-dragged</div>
  <script>
    const nextBtn = document.getElementById("next_btn");
    nextBtn.addEventListener("mouseenter", () => {
      document.getElementById("hover_status").textContent = "hovered";
    });
    nextBtn.addEventListener("click", () => {
      const name = document.getElementById("full_name").value;
      const email = document.getElementById("email").value;
      const country = document.getElementById("country").value;
      const agree = document.getElementById("agree").checked;
      document.getElementById("summary").textContent = name + "|" + email + "|" + country + "|" + agree;
      document.getElementById("step1").style.display = "none";
      document.getElementById("step2").style.display = "block";
      document.getElementById("heading").textContent = "Step 2: Review";
    });
    document.getElementById("confirm_btn").addEventListener("click", () => {
      document.getElementById("step2").style.display = "none";
      document.getElementById("done").style.display = "block";
      document.getElementById("heading").textContent = "Done";
    });
    document.getElementById("mutate_btn").addEventListener("click", () => {
      const el = document.createElement("div");
      el.id = "injected";
      el.textContent = "DOM changed";
      document.body.appendChild(el);
    });
    let dragging = false;
    document.getElementById("drag-src").addEventListener("mousedown", () => { dragging = true; });
    document.getElementById("drag-dst").addEventListener("mouseup", () => {
      if (dragging) {
        dragging = false;
        document.getElementById("drag_status").textContent = "dragged-ok";
      }
    });
  </script>
</body>
</html>`;

  const locked_html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Sign In</title></head>
<body>
  <h1>Sign In</h1>
  <form>
    <label>Username <input id="user" name="username" type="text" value="alice" /></label>
    <label>Password <input id="pass" name="password" type="password" value="SecretPass999" /></label>
    <button id="login_btn" type="submit">Log in</button>
  </form>
</body>
</html>`;

  const page2_html = `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Page Two</title></head>
<body>
  <h1>Page Two</h1>
  <button id="p2_btn" type="button">Page Two Button</button>
</body>
</html>`;

  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.setHeader("content-type", "text/html; charset=utf-8");
      if (req.url === "/locked") { res.end(locked_html); return; }
      if (req.url === "/page2") { res.end(page2_html); return; }
      res.end(form_html);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({ server, base_url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function run_live_refs_suite(label: string, browser_bin: string, is_firefox: boolean): Promise<void> {
  const { server, base_url } = await start_test_server();
  const profile_dir = make_temp_profile(is_firefox ? "bcm-refs-ff-" : "bcm-refs-cr-");
  const config = loadConfig({
    browser: browser_bin,
    profileDir: profile_dir,
    port: 0,
    headless: true,
    tabGroups: false,
  }, {});
  const companion = new Companion(config);

  try {
    await companion.launch();
    const opened = await companion.openTab({ url: `${base_url}/form` });
    const tab_id = String(opened.targetId);

    // --- Step 1: extract_page assigns short refs (e1, e2, ...) ---
    const ext = await companion.extractPage(tab_id) as Record<string, any>;
    assert.equal(ext.ref_generation, 1);
    const fields = ext.formFields as Array<Record<string, any>>;
    const interactive = ext.interactive as Array<Record<string, any>>;
    assert.ok(fields.length >= 4, `${label}: expected >= 4 form fields`);
    for (const f of fields) {
      assert.ok(is_valid_element_ref(f.ref), `${label}: invalid ref on field: ${f.ref}`);
    }
    const name_ref = fields.find((f) => f.id === "full_name")?.ref as string;
    const email_ref = fields.find((f) => f.id === "email")?.ref as string;
    const country_ref = fields.find((f) => f.id === "country")?.ref as string;
    const agree_ref = fields.find((f) => f.id === "agree")?.ref as string;
    const next_ref = interactive.find((i) => i.text === "Continue to Review")?.ref as string;
    const mutate_ref = interactive.find((i) => i.text === "Mutate DOM")?.ref as string;
    const drag_src_ref = interactive.find((i) => i.text === "Drag Source")?.ref as string;
    const drag_dst_ref = interactive.find((i) => i.text === "Drop Target")?.ref as string;
    assert.ok(name_ref && email_ref && country_ref && agree_ref && next_ref && mutate_ref && drag_src_ref && drag_dst_ref);

    // --- Step 2: move_mouse + screenshot_tab + drag using refs ---
    await companion.moveMouse(tab_id, { ref: next_ref });
    const hover_res = await companion.evaluatePage(tab_id, 'document.getElementById("hover_status").textContent');
    assert.equal(hover_res.value, "hovered", `${label}: move_mouse by ref should trigger hover`);

    const shot = await companion.screenshot(tab_id, { ref: next_ref });
    assert.equal(shot.meta.ref, next_ref);
    assert.ok(shot.base64.length > 100, `${label}: element screenshot should return image data`);
    assert.ok((shot.meta.clip as any)?.width > 0 && (shot.meta.clip as any)?.height > 0);

    await companion.drag(tab_id, { from_ref: drag_src_ref, to_ref: drag_dst_ref, steps: 6, durationMs: 80 });
    const drag_res = await companion.evaluatePage(tab_id, 'document.getElementById("drag_status").textContent');
    assert.equal(drag_res.value, "dragged-ok", `${label}: drag by from_ref/to_ref should work`);

    // --- Step 3: type_text using ref + per-call diff read-out ---
    const typed = await companion.typeText(tab_id, { ref: name_ref, text: "Alex Rivera", read_after: "diff" }) as Record<string, any>;
    assert.equal(typed.ref, name_ref);
    assert.equal(typed.page_readout?.mode, "diff");
    assert.equal(typed.page_readout?.changed, true);
    assert.ok(String(typed.page_readout?.text).includes("Alex Rivera"), `${label}: readout was: ${JSON.stringify(typed.page_readout)}`);

    // --- Step 4: fill_form using refs ONLY + per-call full read-out ---
    const filled = await companion.fillForm(
      tab_id,
      [
        { ref: email_ref, value: "alex@example.com" },
        { ref: country_ref, value: "UK" },
        { ref: agree_ref, checked: true },
      ],
      { read_after: "full" },
    ) as Record<string, any>;
    assert.equal(filled.allSet, true, `${label}: fill_form by refs failed: ${JSON.stringify(filled.fields)}`);
    assert.equal(filled.page_readout?.mode, "full");
    assert.ok(Array.isArray(filled.page_readout?.elements));
    const fresh_next_ref = (filled.page_readout.elements as Array<Record<string, any>>).find((e) => e.name === "Continue to Review")?.ref as string;
    assert.ok(is_valid_element_ref(fresh_next_ref));

    // --- Step 5: click using fresh ref + diff read-out -> wait_for ref -> confirm click ---
    const clicked1 = await companion.click(tab_id, { ref: fresh_next_ref, read_after: "diff" }) as Record<string, any>;
    assert.equal(clicked1.page_readout?.mode, "diff");
    const confirm_ref = (clicked1.page_readout.added as Array<Record<string, any>>).find((e) => e.name === "Confirm Order")?.ref as string;
    assert.ok(is_valid_element_ref(confirm_ref), `${label}: Confirm Order ref should appear in diff readout`);

    const waited = await companion.waitFor(tab_id, { ref: confirm_ref, state: "visible", timeoutMs: 3000 }) as Record<string, any>;
    assert.equal(waited.met, true);

    await companion.click(tab_id, { ref: confirm_ref });
    const done_text = await companion.evaluatePage(tab_id, 'document.getElementById("done_msg").textContent');
    assert.equal(done_text.value, "Order Confirmed!");
    const summary_text = await companion.evaluatePage(tab_id, 'document.getElementById("summary").textContent');
    assert.equal(summary_text.value, "Alex Rivera|alex@example.com|UK|true");

    // --- Stale ref test 1: DOM mutation invalidates refs ("page changed, read it again") ---
    await companion.navigateTab(tab_id, `${base_url}/form?fresh=1`, { force: true });
    const ext2 = await companion.extractPage(tab_id) as Record<string, any>;
    const m_ref = (ext2.interactive as Array<Record<string, any>>).find((i) => i.text === "Mutate DOM")?.ref as string;
    const n_ref = (ext2.interactive as Array<Record<string, any>>).find((i) => i.text === "Continue to Review")?.ref as string;
    await companion.click(tab_id, { ref: m_ref }); // injects #injected into DOM, bumping dom_version!
    await assert.rejects(
      () => companion.click(tab_id, { ref: n_ref }),
      /page changed, read it again/i,
      `${label}: click with stale ref after DOM mutation must fail closed`,
    );

    // --- Stale ref test 2: navigation invalidates refs ---
    const ext3 = await companion.extractPage(tab_id) as Record<string, any>;
    const old_ref = (ext3.interactive as Array<Record<string, any>>)[0].ref as string;
    await companion.navigateTab(tab_id, `${base_url}/page2`, { force: true });
    await assert.rejects(
      () => companion.click(tab_id, { ref: old_ref }),
      /page changed, read it again/i,
      `${label}: click with stale ref after navigation must fail closed`,
    );

    // --- Privacy lock test: locked page refuses extract_page, clears refs, and omits read-out ---
    await companion.navigateTab(tab_id, `${base_url}/form?fresh=2`, { force: true });
    const ext4 = await companion.extractPage(tab_id) as Record<string, any>;
    const go_locked_ref = (ext4.links as Array<Record<string, any>>).find((l) => l.text === "Go to Login")?.ref as string;
    assert.ok(is_valid_element_ref(go_locked_ref));

    const nav_locked = await companion.navigateTab(tab_id, `${base_url}/locked`, { force: true, read_after: "full" }) as Record<string, any>;
    assert.equal(nav_locked.privacyLocked, true);
    assert.equal(nav_locked.page_readout?.locked, true);
    assert.ok(!JSON.stringify(nav_locked.page_readout).includes("SecretPass999"));

    await assert.rejects(
      () => companion.extractPage(tab_id),
      (err: unknown) => err instanceof PrivacyStandOffError,
      `${label}: extract_page must honour privacy lock`,
    );
    await assert.rejects(
      () => companion.click(tab_id, { ref: go_locked_ref }),
      (err: unknown) => err instanceof PrivacyStandOffError,
      `${label}: click with ref must honour privacy lock`,
    );
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    server.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
    if (is_firefox) remove_snap_safe_firefox_profiles([profile_dir]);
  }
}

test("AG-CR-108 live (Chromium): five-step refs-only flow, drag/screenshot/wait_for, stale refs, privacy lock", async (t) => {
  const bin = find_chromium_binary();
  if (!bin) { t.skip("No Chromium-family browser installed"); return; }
  await run_live_refs_suite("Chromium", bin, false);
});

test("AG-CR-108 live (Firefox): five-step refs-only flow, drag/screenshot/wait_for, stale refs, privacy lock", async (t) => {
  const bin = find_firefox_binary();
  if (!bin) { t.skip("No Firefox binary installed (set BCM_TEST_FIREFOX)"); return; }
  await run_live_refs_suite("Firefox", bin, true);
});

test("AG-CR-108 live (Chromium): startup --read-after default and per-call override", async (t) => {
  const bin = find_chromium_binary();
  if (!bin) { t.skip("No Chromium-family browser installed"); return; }
  const { server, base_url } = await start_test_server();
  const profile_dir = make_temp_profile("bcm-refs-cfg-");
  const config = loadConfig({
    browser: bin,
    profileDir: profile_dir,
    port: 0,
    headless: true,
    tabGroups: false,
    read_after: "diff",
  }, {});
  const companion = new Companion(config);
  try {
    await companion.launch();
    const opened = await companion.openTab({ url: `${base_url}/form` });
    const tab_id = String(opened.targetId);
    const ext = await companion.extractPage(tab_id) as Record<string, any>;
    const name_ref = (ext.formFields as Array<Record<string, any>>).find((f) => f.id === "full_name")?.ref as string;

    // Default startup read_after="diff" triggers automatically without per-call param
    const r1 = await companion.typeText(tab_id, { ref: name_ref, text: "Startup Mode" }) as Record<string, any>;
    assert.equal(r1.page_readout?.mode, "diff");
    assert.ok(String(r1.page_readout?.text).includes("Startup Mode"));

    // Per-call read_after="off" suppresses it
    const r2 = await companion.moveMouse(tab_id, { ref: name_ref, read_after: "off" }) as Record<string, any>;
    assert.equal(r2.page_readout, undefined);
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    server.close();
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
});
