// AG-CR-075: find elements by description, region zoom screenshots, GIF/WebP export of recordings.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { collectCandidates, rankCandidates } from "../src/find-element.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let server: http.Server;
let base: string;
let profileDir: string;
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
  const c = collectCandidates(data);
  assert.equal(rankCandidates("the Sign up button", c)[0]?.selector, "#submit");
  assert.equal(rankCandidates("cancel button", c)[0]?.selector, "#cancel");
  assert.equal(rankCandidates("the search box", c)[0]?.selector, "#q");
  assert.equal(rankCandidates("email field", c)[0]?.selector, "#em");
  assert.equal(rankCandidates("help centre link", c)[0]?.selector, "#help");
  assert.deepEqual(rankCandidates("download the invoice pdf", c), []);
  assert.ok(!JSON.stringify(rankCandidates("password field", c)).includes("password set"), "field values are never returned");
  assert.ok(!JSON.stringify(rankCandidates("email field", c)).includes("someone@example.test"), "field values are never returned");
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

function pngSize(b64: string): { w: number; h: number } {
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
    if (u.pathname === "/steps") return res.end("<title>steps</title><h1 id=h>Step 1</h1><script>let n=1;setInterval(()=>{n=n%3+1;document.getElementById('h').textContent='Step '+n;document.body.style.background=['#fff','#def','#fed'][n-1];},300)<\/script>");
    res.end("<title>plain</title><h1>plain</h1>");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-cr075-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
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
  const size = pngSize(zoom.image!.data);
  assert.deepEqual(size, { w: 240, h: 120 }, JSON.stringify({ size, meta: zoom.json }));
  assert.equal(zoom.json.scale, 3);
  const def = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 } });
  assert.deepEqual(pngSize(def.image!.data), { w: 160, h: 80 });
  const bad = await call("screenshot_tab", { targetId: tab, region: { x: 0, y: 0, width: 10, height: 10 }, scale: 9 });
  assert.equal(bad.isError, true, "scale above 4 refused");
  const noRegion = await call("screenshot_tab", { targetId: tab, scale: 2 });
  assert.equal(noRegion.isError, true, "scale without region refused");
  await call("close_tab", { targetId: tab });

  const locked = await open("/locked");
  const s = await call("screenshot_tab", { targetId: locked, region: { x: 0, y: 0, width: 50, height: 50 } });
  assert.equal(s.isError, true, "region screenshot refused while locked: " + s.text);
  assert.equal(s.image, undefined);
  await call("close_tab", { targetId: locked, force: true });
});

test("AG-CR-075 (3): recording export writes a GIF and a WebP into the recording folder, honours max size, draws labels, and is refused on a locked page", async () => {
  const tab = await open("/steps");
  const early = await call("recording", { targetId: tab, action: "start", intervalMs: 300, maxSeconds: 20 });
  assert.equal(early.isError, false, early.text);
  const busy = await call("recording", { targetId: tab, action: "export" });
  assert.equal(busy.isError, true, "export while recording refused");
  await sleep(3000);
  const stop = await call("recording", { targetId: tab, action: "stop" });
  assert.ok(stop.json.frames >= 3, stop.text);
  const dir: string = stop.json.dir;

  const gif = await call("recording", { targetId: tab, action: "export", labels: ["Open", "Fill", "Submit"] });
  assert.equal(gif.isError, false, gif.text);
  assert.equal(gif.json.file, path.join(dir, "recording.gif"));
  const g = fs.readFileSync(gif.json.file);
  assert.equal(g.subarray(0, 4).toString("latin1"), "GIF8");
  assert.ok(g.includes(Buffer.from("NETSCAPE2.0")), "animated GIF");
  assert.equal(gif.json.frames, stop.json.frames);

  // Labels: the labelled GIF must differ from the plain GIF in the bottom label strip of the first frame.
  const plain = await call("recording", { targetId: tab, action: "export" });
  assert.equal(plain.isError, false, plain.text);
  const plainGif = fs.readFileSync(plain.json.file);
  const labelled = await call("recording", { targetId: tab, action: "export", labels: ["Open", "Fill", "Submit"] });
  assert.equal(labelled.json.labelsApplied, true, labelled.text);
  const labelledGif = fs.readFileSync(labelled.json.file);
  const strip = (buf: Buffer, name: string) => { const f = path.join(dir, name); fs.writeFileSync(f, buf); const raw = execFileSync("ffmpeg", ["-v", "error", "-i", f, "-frames:v", "1", "-vf", "crop=iw:60:0:ih-60", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"]); fs.rmSync(f); return raw; };
  const a = strip(plainGif, "plain-check.gif"), b = strip(labelledGif, "labelled-check.gif");
  assert.equal(a.length, b.length);
  let diff = 0; for (let i = 0; i < a.length; i++) if (Math.abs(a[i] - b[i]) > 40) diff++;
  assert.ok(diff > 200, `labels drawn in GIF label strip (changed bytes: ${diff})`);

  const webp = await call("recording", { targetId: tab, action: "export", format: "webp", fps: 4 });
  assert.equal(webp.isError, false, webp.text);
  const w = fs.readFileSync(webp.json.file);
  assert.equal(w.subarray(0, 4).toString("latin1"), "RIFF");
  assert.equal(w.subarray(8, 12).toString("latin1"), "WEBP");

  const small = await call("recording", { targetId: tab, action: "export", maxBytes: 50000 });
  assert.equal(small.isError, false, small.text);
  assert.ok(small.json.bytes <= Math.max(50000, small.json.maxBytes), small.text);
  assert.ok(!fs.readdirSync(dir).some((f) => f.startsWith(".export-")), "temporary export folder removed");

  await call("navigate_tab", { targetId: tab, url: base + "/locked" });
  await sleep(500);
  const locked = await call("recording", { targetId: tab, action: "export" });
  assert.equal(locked.isError, true, "export refused while locked: " + locked.text);
  await call("close_tab", { targetId: tab, force: true });
});

const FF = "/workspace/bcsb-firefox-verify/ff/firefox/firefox";
test("AG-CR-075 (2) Firefox BiDi: region zoom returns a close-up at the requested scale, and is refused on a locked page", { skip: !fs.existsSync(FF) && "Firefox not installed" }, async () => {
  const ffProfile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-cr075-ff-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", FF],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: ffProfile, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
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
    assert.deepEqual(pngSize(zoom.image!.data), { w: 240, h: 120 }, JSON.stringify(zoom.json));
    const one = await call("screenshot_tab", { targetId: tab, region: { x: 100, y: 50, width: 80, height: 40 }, scale: 1 });
    assert.deepEqual(pngSize(one.image!.data), { w: 80, h: 40 }, JSON.stringify(one.json));
    // The clip really is that region: the black box fills it.
    const raw = execFileSync("ffmpeg", ["-v", "error", "-i", "pipe:0", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"], { input: Buffer.from(one.image!.data, "base64") });
    let dark = 0; for (let i = 0; i < raw.length; i += 3) if (raw[i] < 40 && raw[i + 1] < 40 && raw[i + 2] < 40) dark++;
    assert.ok(dark / (raw.length / 3) > 0.9, `region shows the black box (dark fraction ${dark / (raw.length / 3)})`);
    await call("close_tab", { targetId: tab });
    const locked = await open("/locked");
    const s = await call("screenshot_tab", { targetId: locked, region: { x: 0, y: 0, width: 50, height: 50 } });
    assert.equal(s.isError, true, "region screenshot refused while locked: " + s.text);
  } finally {
    try { await call("stop_browser", { browser: "firefox" }); } catch { /* ignore */ }
    await ff.close();
    client = main;
    fs.rmSync(ffProfile, { recursive: true, force: true });
  }
});
