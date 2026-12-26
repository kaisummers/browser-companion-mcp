/**
 * AG-CR-114 tests: save_pdf (Chromium CDP Page.printToPDF & Firefox WebDriver BiDi
 * browsingContext.print), single-element screenshot_tab by selector and ref, path
 * confinement, option validation, and privacy-lock refusal on both browsers.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { findBrowserBinaryForKey } from "../src/discovery.js";
import { PrivacyStandOffError } from "../src/privacy.js";
import {
  MAX_PDF_BYTES,
  build_bidi_print_params,
  build_cdp_print_params,
  default_pdf_dir,
  normalize_pdf_options,
  resolve_safe_pdf_path,
  validate_pdf_bytes,
} from "../src/pdf_export.js";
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

function parse_png_dimensions(base64_data: string): { width: number; height: number } {
  const buf = Buffer.from(base64_data, "base64");
  assert.ok(buf.length >= 24, "PNG buffer too short");
  const sig = buf.subarray(0, 8);
  assert.deepEqual(
    sig,
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    "Invalid PNG signature",
  );
  assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", "Missing PNG IHDR chunk");
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

async function start_test_server(): Promise<{ base_url: string; close: () => Promise<void> }> {
  const server = http.createServer((req, res) => {
    const url = req.url ?? "/";
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    if (url.startsWith("/locked")) {
      res.end(`<!doctype html>
<html><head><title>Locked Sign-In</title></head>
<body>
  <h1>Sign in</h1>
  <form>
    <input id="email" type="email" name="email" placeholder="you@example.com" />
    <input id="pw" type="password" name="password" placeholder="Password" />
    <button id="login-btn" type="submit">Log in</button>
  </form>
</body></html>`);
      return;
    }
    res.end(`<!doctype html>
<html>
<head>
  <title>AG-CR-114 Print & Element Shot Test</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 24px; font-family: sans-serif; background: #f8fafc; color: #0f172a; }
    #banner { background: #0f172a; color: #f8fafc; padding: 16px; border-radius: 6px; margin-bottom: 20px; }
    #card { width: 240px; height: 120px; background: #1e40af; color: #ffffff; padding: 16px; border-radius: 8px; }
    #action-btn { width: 160px; height: 48px; margin-top: 20px; background: #047857; color: #ffffff; border: none; border-radius: 6px; font-size: 16px; }
    #hidden-box { display: none; width: 100px; height: 50px; }
  </style>
</head>
<body>
  <div id="banner">Browser Companion PDF &amp; Element Screenshot Test Page</div>
  <div id="card">Target Card 240x120</div>
  <button id="action-btn" type="button">Run Action</button>
  <div id="hidden-box">Hidden</div>
</body>
</html>`);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    base_url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

// ===========================================================================
// 1. Unit tests: option validation, protocol param builders, path confinement
// ===========================================================================

test("AG-CR-114 unit: normalize_pdf_options defaults and presets", () => {
  const def = normalize_pdf_options();
  assert.equal(def.paper_size, "A4");
  assert.equal(def.landscape, false);
  assert.equal(def.background, true);
  assert.equal(def.scale, 1);
  assert.deepEqual(def.margins_cm, { top: 1, right: 1, bottom: 1, left: 1 });

  const letter = normalize_pdf_options({
    paper_size: "letter",
    landscape: true,
    background: false,
    margins: 0.5,
    margin_unit: "in",
    scale: 0.85,
  });
  assert.equal(letter.paper_size, "Letter");
  assert.equal(letter.landscape, true);
  assert.equal(letter.background, false);
  assert.equal(letter.margins_cm.top, 1.27);
  assert.equal(letter.scale, 0.85);

  const per_side = normalize_pdf_options({
    paper_size: "Legal",
    margins: { top: 2, bottom: 0.5 },
  });
  assert.deepEqual(per_side.margins_cm, { top: 2, right: 1, bottom: 0.5, left: 1 });

  assert.throws(() => normalize_pdf_options({ paper_size: "B99" }), /Invalid paper_size/);
  assert.throws(() => normalize_pdf_options({ margins: -1 }), /Invalid PDF margin/);
  assert.throws(() => normalize_pdf_options({ margins: 15 }), /Invalid PDF margin/);
  assert.throws(() => normalize_pdf_options({ paper_size: "A5", margins: { left: 8, right: 8 } }), /no printable width/);
  assert.throws(() => normalize_pdf_options({ scale: 0.05 }), /Invalid PDF scale/);
  assert.throws(() => normalize_pdf_options({ scale: 3 }), /Invalid PDF scale/);
});

test("AG-CR-114 unit: build_cdp_print_params and build_bidi_print_params", () => {
  const opts = normalize_pdf_options({
    paper_size: "Letter",
    landscape: true,
    background: false,
    margins: { top: 2.54, right: 1.27, bottom: 2.54, left: 1.27 },
    scale: 0.9,
  });

  const cdp = build_cdp_print_params(opts);
  assert.equal(cdp.landscape, true);
  assert.equal(cdp.printBackground, false);
  assert.equal(cdp.scale, 0.9);
  assert.equal(cdp.paperWidth, 8.5);
  assert.equal(cdp.paperHeight, 11);
  assert.equal(cdp.marginTop, 1);
  assert.equal(cdp.marginRight, 0.5);

  const bidi = build_bidi_print_params("ctx-1", opts) as Record<string, any>;
  assert.equal(bidi.context, "ctx-1");
  assert.equal(bidi.background, false);
  assert.equal(bidi.orientation, "landscape");
  assert.equal(bidi.scale, 0.9);
  assert.deepEqual(bidi.page, { width: 21.59, height: 27.94 });
  assert.deepEqual(bidi.margin, { top: 2.54, right: 1.27, bottom: 2.54, left: 1.27 });
});

test("AG-CR-114 unit: resolve_safe_pdf_path confinement, extension, and symlink refusal", () => {
  const base = make_temp_profile("bcm-pdf-path-");
  const root = default_pdf_dir(base);
  const outside = make_temp_profile("bcm-pdf-out-");
  try {
    const auto_path = resolve_safe_pdf_path(undefined, root);
    assert.ok(auto_path.startsWith(fs.realpathSync.native(root) + path.sep));
    assert.ok(auto_path.endsWith(".pdf"));

    const rel_path = resolve_safe_pdf_path("reports/q4.pdf", root);
    assert.equal(rel_path, path.join(fs.realpathSync.native(root), "reports", "q4.pdf"));

    const abs_ok = resolve_safe_pdf_path(path.join(root, "inside.pdf"), root);
    assert.equal(abs_ok, path.join(fs.realpathSync.native(root), "inside.pdf"));

    // Extension & traversal refusals
    assert.throws(() => resolve_safe_pdf_path("not-a-pdf.txt", root), /must end with .pdf/);
    assert.throws(() => resolve_safe_pdf_path("../escape.pdf", root), /outside the companion PDFs folder/);
    assert.throws(() => resolve_safe_pdf_path(path.join(outside, "leak.pdf"), root), /outside the companion PDFs folder/);
    assert.throws(() => resolve_safe_pdf_path("", root), /Invalid PDF save_path/);

    // Symlink leaf pointing outside
    const sym_leaf = path.join(root, "sym.pdf");
    fs.symlinkSync(path.join(outside, "target.pdf"), sym_leaf);
    assert.throws(() => resolve_safe_pdf_path("sym.pdf", root), /outside the companion PDFs folder|symbolic link/);

    // Symlink ancestor directory pointing outside
    const sym_dir = path.join(root, "linked-dir");
    fs.symlinkSync(outside, sym_dir);
    assert.throws(() => resolve_safe_pdf_path("linked-dir/sub.pdf", root), /outside the companion PDFs folder|symbolic link/);

    // Directory target
    const dir_as_pdf = path.join(root, "dir.pdf");
    fs.mkdirSync(dir_as_pdf, { recursive: true });
    assert.throws(() => resolve_safe_pdf_path("dir.pdf", root), /directory/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("AG-CR-114 unit: validate_pdf_bytes magic header and size cap", () => {
  const valid_b64 = Buffer.from("%PDF-1.4\n%test\n%%EOF\n", "ascii").toString("base64");
  const buf = validate_pdf_bytes(valid_b64);
  assert.equal(buf.subarray(0, 5).toString("ascii"), "%PDF-");

  assert.throws(() => validate_pdf_bytes(""), /empty PDF/);
  assert.throws(() => validate_pdf_bytes(Buffer.from("NOT A PDF", "ascii").toString("base64")), /missing %PDF-/);
  assert.throws(() => validate_pdf_bytes(valid_b64, 4), /exceeds size limit/);
  assert.equal(MAX_PDF_BYTES, 50 * 1024 * 1024);
});

// ===========================================================================
// 2. Live integration tests (Chromium & Firefox)
// ===========================================================================

async function run_live_pdf_and_element_flow(
  browser_bin: string,
  expected_protocol: "cdp" | "bidi",
  label: string,
): Promise<void> {
  const profile_dir = make_temp_profile(`bcm-cr114-${label}-`);
  const srv = await start_test_server();
  const cfg = loadConfig(
    {
      browser: browser_bin,
      profileDir: profile_dir,
      headless: true,
      allowedBrowsers: "all",
    },
    {},
  );
  const companion = new Companion(cfg);

  try {
    await companion.launch({});
    const opened = await companion.openTab({ url: `${srv.base_url}/report` });
    const tab_id = String(opened.targetId);

    // 1) Save PDF with explicit options
    const pdf1 = await companion.save_pdf(tab_id, {
      save_path: `${label}-report.pdf`,
      paper_size: "A4",
      background: true,
      margins: { top: 1.5, right: 1, bottom: 1.5, left: 1 },
    });
    assert.equal(pdf1.protocol, expected_protocol, `${label}: protocol mismatch`);
    assert.equal(pdf1.paper_size, "A4");
    assert.equal(pdf1.background, true);
    const saved_to_1 = String(pdf1.saved_to);
    const expected_pdf_root = path.dirname(saved_to_1);
    assert.equal(path.basename(expected_pdf_root), "pdfs");
    if (expected_protocol === "cdp") {
      assert.equal(expected_pdf_root, fs.realpathSync.native(default_pdf_dir(profile_dir)));
    }
    assert.ok(fs.existsSync(saved_to_1), `${label}: PDF file should exist`);
    const bytes_1 = fs.readFileSync(saved_to_1);
    assert.ok(bytes_1.length > 500, `${label}: PDF should be non-empty (${bytes_1.length} bytes)`);
    assert.equal(bytes_1.subarray(0, 5).toString("ascii"), "%PDF-", `${label}: PDF magic header`);

    // 2) Save PDF with background off, landscape Letter, auto-generated filename
    const pdf2 = await companion.save_pdf(tab_id, {
      paper_size: "Letter",
      landscape: true,
      background: false,
      margins: 0.5,
      margin_unit: "in",
    });
    const saved_to_2 = String(pdf2.saved_to);
    assert.ok(saved_to_2.endsWith(".pdf"));
    assert.ok(fs.existsSync(saved_to_2));
    assert.equal(fs.readFileSync(saved_to_2).subarray(0, 5).toString("ascii"), "%PDF-");

    // 3) Path traversal refusal via companion.save_pdf
    await assert.rejects(
      () => companion.save_pdf(tab_id, { save_path: "../outside.pdf" }),
      /outside the companion PDFs folder/,
    );

    // 4) Viewport screenshot baseline for dimension comparison
    const vp_shot = await companion.screenshot(tab_id, { format: "png" });
    const vp_dims = parse_png_dimensions(vp_shot.base64);

    // 5) Single-element screenshot by CSS selector (#card is 240x120)
    const card_shot = await companion.screenshot(tab_id, { selector: "#card", format: "png" });
    const card_dims = parse_png_dimensions(card_shot.base64);
    assert.equal(card_shot.meta.selector, "#card");
    const scale = Number(card_shot.meta.scale ?? 1);
    assert.ok(
      Math.abs(card_dims.width - Math.round(240 * scale)) <= 8,
      `${label}: expected card width ~240*scale (${Math.round(240 * scale)}), got ${card_dims.width}`,
    );
    assert.ok(
      Math.abs(card_dims.height - Math.round(120 * scale)) <= 8,
      `${label}: expected card height ~120*scale (${Math.round(120 * scale)}), got ${card_dims.height}`,
    );
    assert.ok(
      card_dims.width < vp_dims.width && card_dims.height < vp_dims.height,
      `${label}: element screenshot (${card_dims.width}x${card_dims.height}) should be smaller than viewport (${vp_dims.width}x${vp_dims.height})`,
    );

    // 6) Single-element screenshot by ref (#action-btn is 160x48)
    const extracted = await companion.extractPage(tab_id, {});
    const interactive = Array.isArray(extracted.interactive) ? (extracted.interactive as Array<Record<string, unknown>>) : [];
    const btn_item = interactive.find((it) => String(it.text ?? "").includes("Run Action") || String(it.selector ?? "").includes("action-btn"));
    assert.ok(btn_item && typeof btn_item.ref === "string", `${label}: expected #action-btn ref from extractPage`);

    const btn_shot = await companion.screenshot(tab_id, { ref: String(btn_item.ref), format: "png" });
    const btn_dims = parse_png_dimensions(btn_shot.base64);
    const btn_scale = Number(btn_shot.meta.scale ?? 1);
    assert.ok(
      Math.abs(btn_dims.width - Math.round(160 * btn_scale)) <= 8,
      `${label}: expected button width ~160*scale, got ${btn_dims.width}`,
    );
    assert.ok(
      Math.abs(btn_dims.height - Math.round(48 * btn_scale)) <= 8,
      `${label}: expected button height ~48*scale, got ${btn_dims.height}`,
    );

    // 7) Validation & sensitive-element refusals on screenshot_tab
    await assert.rejects(
      () => companion.screenshot(tab_id, { ref: String(btn_item.ref), selector: "#card" }),
      /not both/,
    );
    await assert.rejects(
      () => companion.screenshot(tab_id, { selector: "#card", fullPage: true }),
      /Cannot combine fullPage/,
    );
    await assert.rejects(
      () => companion.screenshot(tab_id, { selector: "#hidden-box" }),
      /zero size or is not visible/,
    );
    await assert.rejects(
      () => companion.screenshot(tab_id, { selector: "#does-not-exist" }),
      /Element not found/,
    );

    // 8) Privacy-locked page refuses both save_pdf and element screenshot
    await companion.navigateTab(tab_id, `${srv.base_url}/locked`);
    await assert.rejects(
      () => companion.save_pdf(tab_id, { save_path: "should-not-exist.pdf" }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );
    assert.equal(
      fs.existsSync(path.join(expected_pdf_root, "should-not-exist.pdf")),
      false,
      `${label}: locked page must never create a PDF file`,
    );
    await assert.rejects(
      () => companion.screenshot(tab_id, { selector: "#login-btn" }),
      (err: unknown) => err instanceof PrivacyStandOffError,
    );
  } finally {
    await companion.stop({ force: true }).catch(() => undefined);
    await srv.close();
    if (expected_protocol === "bidi") {
      remove_snap_safe_firefox_profiles([profile_dir]);
    }
    fs.rmSync(profile_dir, { recursive: true, force: true });
  }
}

test("AG-CR-114 live (Chromium): save_pdf, element screenshot by selector & ref, privacy lock refusal", async (t) => {
  const bin = find_chromium_binary();
  if (!bin) { t.skip("No Chromium-family binary found"); return; }
  await run_live_pdf_and_element_flow(bin, "cdp", "chromium");
});

test("AG-CR-114 live (Firefox): save_pdf, element screenshot by selector & ref, privacy lock refusal", async (t) => {
  const bin = find_firefox_binary();
  if (!bin) { t.skip("No Firefox binary found"); return; }
  await run_live_pdf_and_element_flow(bin, "bidi", "firefox");
});
