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
  assert.ok(!JSON.stringify(rank_candidates("email field", c)).includes("someone@example.test"), "field values are never returned");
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
