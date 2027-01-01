import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
// AG-CR-075: find elements by description and region zoom screenshots (GIF/MP4 export deferred: PH-AG-CR-075-GIF-MP4).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { collect_candidates, rank_candidates } from "../src/find_element.js";
import { decode_png, scale_png, png_size } from "../src/png_scale.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");

let server: http.Server;
let base: string;
let profile_dir: string;
let client: Client;

const PAGE = "<title>Shop</title><h1>Create account</h1><form onsubmit='return false'>" +
  "<label for=em>Email address</label><input id=em value='someone@example.test'>" +
  "" +
  "<label for=q>Search</label><input id=q placeholder='Search products'>" +
  "<button id=submit type=button>Sign up</button><button id=cancel type=button>Cancel</button></form>" +
  "<a id=help href='/help'>Help centre</a>";

test("AG-CR-075 (1) unit: ranking prefers the described element and reports no match", () => {
  const data = {
    interactive: [
      { tag: "button", text: "Sign up", selector: "#submit" },
      { tag: "button", text: "Cancel", selector: "#cancel" },
      { tag: "a", text: "Help centre", selector: "#help" },
    ],
    formFields: [
      { tag: "input", type: "email", label: "Email address", selector: "#em", value: "someone@example.test" },
      { tag: "input", type: "password", label: "Password", selector: "#pw", value: "[password set]" },
      { tag: "input", type: "text", label: "Search", placeholder: "Search products", selector: "#q" },
    ],
  };
  const c = collect_candidates(data);
  assert.equal(rank_candidates("the Sign up button", c)[0]?.selector, "#submit");
  assert.equal(rank_candidates("cancel button", c)[0]?.selector, "#cancel");
  assert.equal(rank_candidates("the search box", c)[0]?.selector, "#q");
  assert.equal(rank_candidates("email field", c)[0]?.selector, "#em");
  assert.equal(rank_candidates("help centre link", c)[0]?.selector, "#help");
  assert.deepEqual(rank_candidates("download the invoice pdf", c), []);
  assert.ok(!JSON.stringify(rank_candidates("password field", c)).includes("password set"), "field values are never returned");
  const email = rank_candidates("email field", c);
  assert.ok(email.length > 0, "email field matches");
  assert.ok(!JSON.stringify(email).includes("someone@example.test"), "field values are never returned");
});

const SECRETS = ["CARD-4111-SECRET", "TEXTAREA-SECRET-42", "UNLABELLED-SECRET-99", "UNLABELLED-TA-88"];
// Shaped like extract_page before the fix: interactive entries come first and carry the filled-in value as text.
const LEAKY = {
  interactive: [
    { tag: "input", type: "text", text: "CARD-4111-SECRET", selector: "#card" },
    { tag: "textarea", text: "TEXTAREA-SECRET-42", selector: "#notes" },
    { tag: "input", type: "text", text: "UNLABELLED-SECRET-99", selector: "#u1" },
    { tag: "textarea", text: "UNLABELLED-TA-88", selector: "#u2" },
    { tag: "input", type: "submit", text: "Pay now", selector: "#pay" },
  ],
  formFields: [
    { tag: "input", type: "text", label: "Card", selector: "#card", value: "CARD-4111-SECRET" },
    { tag: "textarea", label: "Notes", selector: "#notes", value: "TEXTAREA-SECRET-42" },
    { tag: "input", type: "text", label: "", selector: "#u1", value: "UNLABELLED-SECRET-99" },
    { tag: "textarea", label: "", selector: "#u2", value: "UNLABELLED-TA-88" },
    { tag: "input", type: "submit", label: "", selector: "#pay", value: "Pay now" },
  ],
};
function assert_no_secret(result: unknown, context: string): void {
  const text = JSON.stringify(result);
  for (const secret of SECRETS) assert.ok(!text.includes(secret), `${context}: secret value echoed: ${text}`);
}

test("AG-CR-075 HOLD-2 unit: find_element never matches or returns filled-in field values", () => {
  const c = collect_candidates(LEAKY);
  const card = rank_candidates("card", c);
  assert.ok(card.length > 0, "labelled card field matches");
  assert.equal(card[0].selector, "#card");
  assert.equal(card[0].label, "Card");
  assert_no_secret(card, "card");
  const notes = rank_candidates("textarea", c);
  assert.ok(notes.some((m) => m.selector === "#notes"), "labelled textarea matches: " + JSON.stringify(notes));
  assert.equal(notes.find((m) => m.selector === "#notes")?.label, "Notes");
  assert_no_secret(notes, "textarea");
  for (const secret of SECRETS) {
    const hit = rank_candidates(secret, c);
    assert.deepEqual(hit, [], `searching a field value finds nothing: ${secret}`);
  }
  const pay = rank_candidates("pay now button", c);
  assert.equal(pay[0]?.selector, "#pay", "submit input keeps its caption: " + JSON.stringify(pay));
});

async function call(name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string; json: any; image?: { data: string; mimeType: string } }> {
  const r = (await client.callTool({ name, arguments: args }, undefined, { timeout: 90000 })) as any;
  const content: any[] = r.content ?? [];
  const text = content.filter((c) => c.type === "text").map((c) => c.text).join("\n");
  const image = content.find((c) => c.type === "image");
  let json: any;
  try { json = JSON.parse(text); } catch { json = undefined; }
  return { isError: !!r.isError, text, json, image };
}

const FIELDS_PAGE = "<title>Fields</title><form onsubmit='return false'>" +
  "<label for=card>Card</label><input id=card value='CARD-4111-SECRET'>" +
  "<label for=notes>Notes</label><textarea id=notes>TEXTAREA-SECRET-42</textarea>" +
  "<input id=u1 value='UNLABELLED-SECRET-99'>" +
  "<textarea id=u2>UNLABELLED-TA-88</textarea>" +
  "<div id=ce contenteditable=true>CONTENTEDITABLE-SECRET-7</div></form>";

async function check_field_values_hidden(tab: string, engine: string): Promise<void> {
  const card = await call("find_element", { targetId: tab, description: "card" });
  assert.equal(card.isError, false, card.text);
  assert.ok(card.json.matches.length > 0, `${engine}: card matches: ${card.text}`);
  assert.equal(card.json.matches[0].selector, "#card", card.text);
  assert.equal(card.json.matches[0].label, "Card", `${engine}: real label returned: ${card.text}`);
  assert_no_secret(card.text, `${engine} card`);
  const notes = await call("find_element", { targetId: tab, description: "textarea" });
  assert.equal(notes.isError, false, notes.text);
  assert.ok(notes.json.matches.length > 0, `${engine}: textarea matches: ${notes.text}`);
  assert.ok(notes.json.matches.some((m: any) => m.selector === "#notes"), notes.text);
  assert_no_secret(notes.text, `${engine} textarea`);
  for (const q of [...SECRETS, "CONTENTEDITABLE-SECRET-7"]) {
    const hit = await call("find_element", { targetId: tab, description: q });
    assert.equal(hit.isError, false, hit.text);
    assert.equal(hit.json.matched, false, `${engine}: searching a value finds nothing (${q}): ${hit.text}`);
    assert.deepEqual(hit.json.matches, []);
    assert.ok(!hit.text.includes(q) || hit.json.description === q, `${engine}: value echoed`);
    for (const secret of [...SECRETS, "CONTENTEDITABLE-SECRET-7"]) if (secret !== q) assert.ok(!hit.text.includes(secret), hit.text);
  }
  // extract_page interactive text for editable fields carries label metadata, never the value.
  const page = await call("extract_page", { targetId: tab });
  assert.equal(page.isError, false, page.text);
  for (const e of page.json.interactive ?? []) {
    if (["#card", "#notes", "#u1", "#u2", "#ce"].includes(e.selector)) {
      for (const secret of [...SECRETS, "CONTENTEDITABLE-SECRET-7"]) assert.ok(!String(e.text ?? "").includes(secret), `${engine}: interactive ${e.selector} text leaks ${secret}`);
    }
  }
}


const WRAPPED_SELECT_PAGE = "<title>Wrapped</title><form onsubmit='return false'>" +
  "<label>Account <select id=tier><option value=s selected>SecretTier</option><option value=o>Other</option></select></label>" +
  "<div id=ce-lbl contenteditable=true>CeRootSecret</div><input id=ce-target type=text aria-labelledby=ce-lbl placeholder=SafeHint>" +
  "<div id=shadowhost></div></form>" +
  "<script>document.getElementById('shadowhost').attachShadow({mode:'open'}).innerHTML=" +
  "'<label>ShadowAccount <select id=shadowtier><option value=s selected>ShadowSecretTier</option><option value=o>Other</option></select></label>';</script>";

function field_label(fields: any[], id: string): string | undefined {
  const hit = (fields ?? []).find((f: any) => String(f.selector ?? f.ref ?? "").endsWith("#" + id) || String(f.selector ?? f.ref ?? "") === "#" + id);
  return hit ? String(hit.label ?? "") : undefined;
}

async function check_wrapped_select_label(tab: string, engine: string): Promise<void> {
  const page = await call("extract_page", { targetId: tab });
  assert.equal(page.isError, false, page.text);
  const tier_label = field_label(page.json.formFields, "tier");
  assert.ok(tier_label !== undefined, engine + ": #tier form field missing: " + page.text);
  assert.ok(tier_label!.includes("Account"), engine + ": #tier label should contain Account: " + tier_label);
  assert.ok(!tier_label!.includes("SecretTier"), engine + ": #tier label leaks selected option: " + tier_label);
  for (const e of page.json.interactive ?? []) {
    assert.ok(!String(e.text ?? "").includes("SecretTier"), engine + ": interactive " + e.selector + " leaks SecretTier");
    assert.ok(!String(e.text ?? "").includes("ShadowSecretTier"), engine + ": interactive leaks ShadowSecretTier");
  }
  const shadows = page.json.shadowHosts ?? [];
  const shadow_fields = shadows.flatMap((s: any) => s.formFields ?? []);
  const shadow_label = field_label(shadow_fields, "shadowtier");
  assert.ok(shadow_label !== undefined, engine + ": shadow #shadowtier missing: " + JSON.stringify(shadows));
  assert.ok(shadow_label!.includes("ShadowAccount"), engine + ": shadow label should contain ShadowAccount: " + shadow_label);
  assert.ok(!shadow_label!.includes("ShadowSecretTier"), engine + ": shadow label leaks selected option: " + shadow_label);
  for (const s of shadows) for (const e of s.interactive ?? []) {
    assert.ok(!String(e.text ?? "").includes("ShadowSecretTier"), engine + ": shadow interactive leaks ShadowSecretTier");
  }
  const account = await call("find_element", { targetId: tab, description: "Account" });
  assert.equal(account.isError, false, account.text);
  assert.ok(account.json.matches.length > 0, engine + ": Account matches: " + account.text);
  assert.ok(account.json.matches.some((m: any) => m.selector === "#tier"), engine + ": Account should match #tier: " + account.text);
  for (const m of account.json.matches) assert.ok(!String(m.label ?? "").includes("SecretTier"), engine + ": match label leaks SecretTier: " + account.text);
  const secret = await call("find_element", { targetId: tab, description: "SecretTier" });
  assert.equal(secret.isError, false, secret.text);
  assert.equal(secret.json.matches.length, 0, engine + ": SecretTier must not match: " + secret.text);
  const shadow_secret = await call("find_element", { targetId: tab, description: "ShadowSecretTier" });
  assert.equal(shadow_secret.json.matches.length, 0, engine + ": ShadowSecretTier must not match: " + shadow_secret.text);
  // aria-labelledby pointing straight at a contenteditable root must not use that element's typed text as the label.
  const ce_label = field_label(page.json.formFields, "ce-target");
  assert.ok(ce_label !== undefined, engine + ": #ce-target form field missing: " + page.text);
  assert.ok(!ce_label!.includes("CeRootSecret"), engine + ": #ce-target label leaks contenteditable root text: " + ce_label);
  for (const e of page.json.interactive ?? []) {
    assert.ok(!String(e.text ?? "").includes("CeRootSecret"), engine + ": interactive " + e.selector + " leaks CeRootSecret");
  }
  const ce_secret = await call("find_element", { targetId: tab, description: "CeRootSecret" });
  assert.equal(ce_secret.isError, false, ce_secret.text);
  assert.equal(ce_secret.json.matches.length, 0, engine + ": CeRootSecret must not match: " + ce_secret.text);
}

async function open(p: string): Promise<string> {
  const st = await call("browser_status");
  if (!st.json?.running) await call("launch_browser", { headless: true });
  const r = await call("open_tab", { url: base + p });
  assert.equal(r.isError, false, r.text);
  return r.json.targetId;
}

function png_size_of(b64: string): { w: number; h: number } {
  const b = Buffer.from(b64, "base64");
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}

before(async () => {
  server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    res.writeHead(200, { "content-type": "text/html" });
    if (u.pathname === "/shop") return res.end(PAGE);
    if (u.pathname === "/locked") return res.end("<title>Locked</title><button id=submit>Sign up</button><input type=password>");
    if (u.pathname === "/fields") return res.end(FIELDS_PAGE);
    if (u.pathname === "/wrapped-select") return res.end(WRAPPED_SELECT_PAGE);
    if (u.pathname === "/tall") return res.end("<title>tall</title><body style='margin:0'><div style='height:4000px'></div></body>");
    if (u.pathname === "/zoom") return res.end("<title>zoom</title><body style='margin:0'><div style='position:absolute;left:100px;top:50px;width:80px;height:40px;background:#000'></div></body>");
    res.end("<title>plain</title><h1>plain</h1>");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-cr075-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profile_dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  client = new Client({ name: "bcm-test", version: "0.0.0" });
  await client.connect(transport);
  const l = await call("launch_browser", { headless: true });
  assert.equal(l.isError, false, l.text);
});

after(async () => {
  try { await call("stop_browser"); } catch { /* ignore */ }
  try { await client.close(); } catch { /* ignore */ }
  server.close();
  fs.rmSync(profile_dir, { recursive: true, force: true });
});

test("AG-CR-075 (1): find_element returns ranked selectors, says when nothing matches, never returns values, and is refused on a locked page", async () => {
  const tab = await open("/shop");
  const btn = await call("find_element", { targetId: tab, description: "the Sign up button" });
  assert.equal(btn.isError, false, btn.text);
  assert.equal(btn.json.matched, true, btn.text);
  assert.equal(btn.json.matches[0].selector, "#submit", btn.text);
  const clicked = await call("click", { targetId: tab, selector: btn.json.matches[0].selector });
  assert.equal(clicked.isError, false, clicked.text);
  const box = await call("find_element", { targetId: tab, description: "search box" });
  assert.equal(box.json.matches[0].selector, "#q", box.text);
  const none = await call("find_element", { targetId: tab, description: "download the invoice pdf" });
  assert.equal(none.json.matched, false, none.text);
  assert.deepEqual(none.json.matches, []);
  const pw = await call("find_element", { targetId: tab, description: "password field" });
  const em = await call("find_element", { targetId: tab, description: "email address field" });
  assert.equal(em.json.matched, true, em.text);
  assert.ok(em.json.matches.length > 0, "email address field matches: " + em.text);
  assert.equal(em.json.matches[0].selector, "#em", em.text);
  assert.ok(!em.text.includes("someone@example.test"), "field value returned: " + em.text);
  await call("close_tab", { targetId: tab });

  const locked = await open("/locked");
  const f = await call("find_element", { targetId: locked, description: "sign up button" });
  assert.equal(f.isError, true, "find_element refused while locked: " + f.text);
  assert.ok(!f.text.includes("#submit"), f.text);
  await call("close_tab", { targetId: locked, force: true });
});

test("AG-CR-075 (2): screenshot_tab region returns a close-up at the requested scale, validates input, and is refused on a locked page", async () => {
  const tab = await open("/zoom");
  const full = await call("screenshot_tab", { targetId: tab });
  assert.equal(full.isError, false, full.text);
  const zoom = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 }, scale: 3 });
  assert.equal(zoom.isError, false, zoom.text);
  assert.ok(zoom.image, "image content returned");
  const size = png_size_of(zoom.image!.data);
  assert.deepEqual(size, { w: 240, h: 120 }, JSON.stringify({ size, meta: zoom.json }));
  assert.equal(zoom.json.scale, 3);
  const def = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 } });
  assert.deepEqual(png_size_of(def.image!.data), { w: 160, h: 80 });
  const bad = await call("screenshot_tab", { targetId: tab, region: { x: 0, y: 0, width: 10, height: 10 }, scale: 9 });
  assert.equal(bad.isError, true, "scale above 4 refused");
  const no_region = await call("screenshot_tab", { targetId: tab, scale: 2 });
  assert.equal(no_region.isError, true, "scale without region refused");
  await call("close_tab", { targetId: tab });

  const locked = await open("/locked");
  const s = await call("screenshot_tab", { targetId: locked, region: { x: 0, y: 0, width: 50, height: 50 } });
  assert.equal(s.isError, true, "region screenshot refused while locked: " + s.text);
  assert.equal(s.image, undefined);
  await call("close_tab", { targetId: locked, force: true });
});


test("AG-CR-075 HOLD-2 Chromium: find_element never matches or returns filled-in field values", async () => {
  const tab = await open("/fields");
  await check_field_values_hidden(tab, "Chromium");
  await call("close_tab", { targetId: tab });
});

test("AG-CR-075 HOLD-2 Chromium: label-wrapped select does not leak the selected option", async () => {
  const tab = await open("/wrapped-select");
  await check_wrapped_select_label(tab, "Chromium");
  await call("close_tab", { targetId: tab });
});

// Firefox for the BiDi check: BCM_TEST_FIREFOX if set, else a system firefox or the unpacked copy beside the checkouts.
function find_firefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  const on_path = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((d) => path.join(d, "firefox"));
  const beside = path.resolve(ROOT, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) => fs.existsSync(f));
}
const FF = find_firefox();
test("AG-CR-075 (2) Firefox BiDi: region zoom returns a close-up at the requested scale, and is refused on a locked page", { skip: !FF && "Firefox not installed" }, async () => {
  const ff_profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-cr075-ff-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", FF!],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: ff_profile, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const main = client;
  const ff = new Client({ name: "bcm-test", version: "0.0.0" });
  await ff.connect(transport);
  client = ff;
  try {
    const l = await call("launch_browser", { headless: true, browser: "firefox" });
    assert.equal(l.isError, false, l.text);
    const tab = await open("/zoom");
    const zoom = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 }, scale: 3 });
    assert.equal(zoom.isError, false, zoom.text);
    assert.ok(zoom.image, "image content returned");
    assert.deepEqual(png_size_of(zoom.image!.data), { w: 240, h: 120 }, JSON.stringify(zoom.json));
    const one = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 }, scale: 1 });
    assert.deepEqual(png_size_of(one.image!.data), { w: 80, h: 40 }, JSON.stringify(one.json));
    // The clip really is that region: the black box fills it.
    const decoded = decode_png(Buffer.from(one.image!.data, "base64"));
    let dark = 0;
    const pixels = decoded.width * decoded.height;
    for (let i = 0; i < pixels; i++) {
      const o = i * decoded.channels;
      if (decoded.pixels[o] < 40 && decoded.pixels[o + 1] < 40 && decoded.pixels[o + 2] < 40) dark++;
    }
    assert.ok(dark / pixels > 0.9, `region shows the black box (dark fraction ${dark / pixels})`);
    // find_element works over Firefox BiDi too, and is refused on a locked page.
    const shop = await open("/shop");
    const btn = await call("find_element", { targetId: shop, description: "the Sign up button" });
    assert.equal(btn.isError, false, btn.text);
    assert.equal(btn.json.matches[0]?.selector, "#submit", btn.text);
    await call("close_tab", { targetId: shop });
    const fields = await open("/fields");
    await check_field_values_hidden(fields, "Firefox");
    await call("close_tab", { targetId: fields });
    const wrapped = await open("/wrapped-select");
    await check_wrapped_select_label(wrapped, "Firefox");
    await call("close_tab", { targetId: wrapped });
    // Low nit: a region outside the viewport without fullPage gets a clear, actionable error.
    const tall = await open("/tall");
    const outside = await call("screenshot_tab", { targetId: tall, region: { x: 0, y: 3000, width: 100, height: 100 }, scale: 1 });
    assert.equal(outside.isError, true, outside.text);
    assert.match(outside.text, /Region is outside the current viewport on Firefox; pass fullPage: true or scroll the region into view\./);
    const inside_doc = await call("screenshot_tab", { targetId: tall, region: { x: 0, y: 3000, width: 100, height: 100 }, scale: 1, fullPage: true });
    assert.equal(inside_doc.isError, false, inside_doc.text);
    await call("close_tab", { targetId: tall });
    await call("close_tab", { targetId: tab });
    const locked = await open("/locked");
    const s = await call("screenshot_tab", { targetId: locked, region: { x: 0, y: 0, width: 50, height: 50 } });
    assert.equal(s.isError, true, "region screenshot refused while locked: " + s.text);
  } finally {
    try { await call("stop_browser", { browser: "firefox" }); } catch { /* ignore */ }
    await ff.close();
    client = main;
    fs.rmSync(ff_profile, { recursive: true, force: true });
  }
});

test("AG-CR-075 (2) unit: local PNG scaling changes the size and keeps the colours, with no external program", async () => {
  const tab = await open("/zoom");
  const shot = await call("screenshot_tab", { targetId: tab });
  assert.equal(shot.isError, false, shot.text);
  const src = Buffer.from(shot.image!.data, "base64");
  const before = png_size(src);
  const up = scale_png(src, 3);
  assert.deepEqual(png_size(up.png), { width: before.width * 3, height: before.height * 3 });
  const decoded_src = decode_png(src);
  const decoded = decode_png(up.png);
  const px = (img: typeof decoded, x: number, y: number) => Array.from(img.pixels.subarray((y * img.width + x) * img.channels, (y * img.width + x) * img.channels + 3));
  // Every sampled pixel maps back to the source pixel it came from, so colours (including the black box) are kept.
  let checked = 0, black = 0;
  for (let y = 1; y < decoded.height; y += 7) for (let x = 1; x < decoded.width; x += 7) {
    const a = px(decoded, x, y), b = px(decoded_src, Math.floor(x / 3), Math.floor(y / 3));
    assert.deepEqual(a, b, `pixel ${x},${y}`);
    checked++;
    if (b[0] < 40 && b[1] < 40 && b[2] < 40) black++;
  }
  assert.ok(checked > 100 && black > 0, `sampled ${checked} pixels, ${black} in the black box`);
  const down = scale_png(src, 0.5);
  assert.deepEqual(png_size(down.png), { width: Math.round(before.width / 2), height: Math.round(before.height / 2) });
  await call("close_tab", { targetId: tab });
});
