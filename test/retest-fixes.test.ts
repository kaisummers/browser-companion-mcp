// Regression tests for the Claude retest findings (AG-CR-024, AG-CR-026, AG-CR-027, stop_browser).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CdpClient } from "../src/cdp.js";
import { probeCdp } from "../src/discovery.js";
import { sanitizeText, sanitizeUrl } from "../src/observe.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let inner: http.Server;
let outer: http.Server;
let base: string; // outer origin (127.0.0.1)
let innerPort: number;
let profileDir: string;
let client: Client;

const INNER = `<title>inner</title><button id=b onclick="document.getElementById('o').textContent='clicked'">B</button><span id=o>idle</span><input id=t>`;

// Page that shows a password field for 1.5s, starting `at` ms after load. Body turns red while it is shown.
function privPage(at: number): string {
  return `<title>priv</title><h1>page</h1><div id=slot></div><script>
console.log('before-marker');
  // The private period starts at ms after load, but not before the test says recording has started
  // (window.__bcmRecGo), so a slow start cannot miss it.
  const arm = () => { if (location.search.includes("gate=1") && !window.__bcmRecGo) return setTimeout(arm, 50);
  setTimeout(() => { const i = document.createElement('input'); i.type = 'password'; i.id = 'pw';
  document.getElementById('slot').appendChild(i); document.body.style.background = 'rgb(255,0,0)';
  console.log('private-period-marker');
  fetch('/invite/Tok3nSecret99').catch(() => {});
  setTimeout(() => { i.remove(); document.body.style.background = ''; console.log('after-removed-marker'); fetch('/api/after-removed').catch(() => {}); }, 1500);
}, ${at}); };
  arm();
</script>`;
}

async function startMcp(): Promise<Client> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BCM_CDP_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const c = new Client({ name: "bcm-test", version: "0.0.0" });
  await c.connect(transport);
  return c;
}

async function call(name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string; json: any }> {
  const r = (await client.callTool({ name, arguments: args }, undefined, { timeout: 60000 })) as any;
  const text = (r.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
  let json: any;
  try { json = JSON.parse(text); } catch { json = undefined; }
  return { isError: !!r.isError, text, json };
}

// Items share one companion browser. When item 1 passes, its last step closes the only tab and the
// leftover-window fix stops the companion-launched browser, so later items must start it again.
async function ensureBrowserRunning(): Promise<void> {
  const st = await call("browser_status");
  if (st.json?.running) return;
  const l = await call("launch_browser", { headless: true });
  assert.equal(l.isError, false, l.text);
}

async function evaluate(targetId: string, expression: string): Promise<any> {
  return (await call("evaluate_page", { targetId, expression })).json?.value;
}

/** Fraction of sampled pixels that are red. */
function redFraction(file: string): number {
  const buf = fs.readFileSync(file);
  let p = 8, w = 0, h = 0, ct = 0;
  const idat: Buffer[] = [];
  while (p < buf.length) {
    const len = buf.readUInt32BE(p);
    const type = buf.toString("ascii", p + 4, p + 8);
    if (type === "IHDR") { w = buf.readUInt32BE(p + 8); h = buf.readUInt32BE(p + 12); ct = buf[p + 17]; assert.equal(buf[p + 16], 8); }
    if (type === "IDAT") idat.push(buf.subarray(p + 8, p + 8 + len));
    p += 12 + len;
  }
  const bpp = ct === 6 ? 4 : ct === 2 ? 3 : 1;
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = w * bpp;
  const out = Buffer.alloc(h * stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)];
    for (let x = 0; x < stride; x++) {
      const v = raw[y * (stride + 1) + 1 + x];
      const a = x >= bpp ? out[y * stride + x - bpp] : 0;
      const b = y > 0 ? out[(y - 1) * stride + x] : 0;
      const c = x >= bpp && y > 0 ? out[(y - 1) * stride + x - bpp] : 0;
      let val: number;
      if (f === 0) val = v;
      else if (f === 1) val = v + a;
      else if (f === 2) val = v + b;
      else if (f === 3) val = v + Math.floor((a + b) / 2);
      else {
        const pp = a + b - c, pa = Math.abs(pp - a), pb = Math.abs(pp - b), pc = Math.abs(pp - c);
        val = v + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c);
      }
      out[y * stride + x] = val & 255;
    }
  }
  let red = 0, n = 0;
  for (let y = 0; y < h; y += 4) for (let x = 0; x < w; x += 4) {
    const i = y * stride + x * bpp;
    n++;
    if (out[i] > 200 && out[i + 1] < 60 && out[i + 2] < 60) red++;
  }
  return red / n;
}

before(async () => {
  inner = http.createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(INNER); });
  await new Promise<void>((r) => inner.listen(0, "127.0.0.1", () => r()));
  innerPort = (inner.address() as AddressInfo).port;
  outer = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    if (u.pathname.startsWith("/api") || u.pathname.startsWith("/invite/")) { res.writeHead(200); return res.end("ok"); }
    res.writeHead(200, { "content-type": "text/html" });
    if (u.pathname === "/priv") return res.end(privPage(Number(u.searchParams.get("at") ?? "1500")));
    if (u.pathname === "/safe") return res.end("<title>safe</title><h1>safe</h1><script>console.log('safe-marker');fetch('/api/safe-req').catch(()=>{})</script>");
    if (u.pathname === "/frames") return res.end(`<title>outer</title><h1>outer</h1><iframe id=f src="http://localhost:${innerPort}/inner" width=400 height=300></iframe>`);
    res.end("<title>plain</title><h1>plain</h1>");
  });
  await new Promise<void>((r) => outer.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(outer.address() as AddressInfo).port}`;
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-retest-"));
  client = await startMcp();
  const l = await call("launch_browser", { headless: true });
  assert.equal(l.isError, false, l.text);
});

after(async () => {
  try { await call("stop_browser"); } catch { /* ignore */ }
  try { await client.close(); } catch { /* ignore */ }
  inner.close();
  outer.close();
});

test("item 1 (AG-CR-027): recording checks for private fields before each frame and saves none while one is showing", async () => {
  const tab = (await call("open_tab", { url: `${base}/priv?at=2500&gate=1` })).json.targetId;
  const start = await call("recording", { targetId: tab, action: "start", intervalMs: 400, maxSeconds: 20 });
  assert.equal(start.isError, false, start.text);
  // Start the private period only once frames are actually being saved: on a loaded machine the
  // first screenshots can take seconds, and a private period that ends before the first frame
  // leaves no "before" frames, so the pause cannot show up as a gap.
  const t0 = Date.now();
  while (((await call("recording", { targetId: tab, action: "status" })).json?.frames ?? 0) < 3 && Date.now() - t0 < 10000) await sleep(100);
  await evaluate(tab, "window.__bcmRecGo = true");
  // Watch the recorder's own status (no page script, so no privacy lock is engaged): time, saved
  // frames, discarded frames and paused flag.
  type Sample = { t: number; frames: number; discarded: number; paused: boolean };
  const samples: Sample[] = [];
  const tgo = Date.now();
  while (Date.now() - tgo < 6500) {
    const st = (await call("recording", { targetId: tab, action: "status" })).json;
    samples.push({ t: Date.now() - tgo, frames: st?.frames ?? 0, discarded: st?.discardedFrames ?? 0, paused: Boolean(st?.paused) });
    await sleep(200);
  }
  const stop = await call("recording", { targetId: tab, action: "stop" });
  const dir: string = start.json.dir;
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".png")).sort();
  assert.ok(files.length >= 3, `expected frames before/after the private period, got ${files.length}`);
  for (const f of files) assert.ok(redFraction(path.join(dir, f)) < 0.5, `${f} was captured while the password field was showing`);
  const times = files.map((f) => fs.statSync(path.join(dir, f)).mtimeMs);
  // The pause shows as a gap between saved frames only if recording saves frames again before stop.
  // Sometimes it does not: the recorder reports paused during the private period, then unpaused after
  // it, yet saves no further frame before stop, so every saved frame is from before the private period.
  // Accept that instead only when the saved-frame count stopped growing for at least 1s while the
  // recorder reported paused or discarded a frame, and no frame was saved after that stall.
  // A recording that keeps saving straight through the private period keeps growing its frame count,
  // so it has neither a gap nor such a stall and still fails. Frames captured while the password
  // field was showing are still rejected by the red-pixel check above.
  const gaps = times.slice(1).map((t, i) => t - times[i]);
  let stalledPause = false;
  for (let i = 0; i < samples.length && !stalledPause; i++) {
    let j = i;
    while (j + 1 < samples.length && samples[j + 1].frames === samples[i].frames) j++;
    if (samples[j].t - samples[i].t < 1000) continue;
    const span = samples.slice(i, j + 1);
    const pausedOrDiscarded = span.some((x) => x.paused || x.discarded > samples[i].discarded);
    const nothingSavedAfter = samples[samples.length - 1].frames === samples[i].frames;
    if (pausedOrDiscarded && nothingSavedAfter) stalledPause = true;
  }
  assert.ok(
    Math.max(...gaps) >= 1000 || stalledPause,
    `recording should pause during the private period (gaps: ${gaps.map((g) => Math.round(g)).join(",")}; stalled while paused or discarding: ${stalledPause})`,
  );
  assert.equal(stop.json.frames, files.length);
  await call("close_tab", { targetId: tab });
});

test("item 2 (AG-CR-024): console/network entries from while a private field was showing are not kept, and bare keys / path tokens are redacted", async () => {
  await ensureBrowserRunning();
  const tab = (await call("open_tab", { url: `${base}/priv?at=1500` })).json.targetId;
  await sleep(5500); // field appears, logs happen, field is removed again — no tool call in between
  await call("navigate_tab", { targetId: tab, url: `${base}/safe` });
  await sleep(800);
  const cl = await call("get_console_logs", { targetId: tab });
  const nl = await call("get_network_logs", { targetId: tab });
  const consoleTexts: string[] = (cl.json?.entries ?? []).map((e: any) => e.text);
  const netUrls: string[] = (nl.json?.entries ?? []).map((e: any) => e.url);
  assert.ok(consoleTexts.includes("safe-marker"), `safe entries are kept: ${JSON.stringify(consoleTexts)}`);
  assert.ok(!consoleTexts.some((t) => t.includes("private-period-marker")), `console entry from private period leaked: ${JSON.stringify(consoleTexts)}`);
  assert.ok(!netUrls.some((u) => u.includes("/invite/")), `network entry from private period leaked: ${JSON.stringify(netUrls)}`);
  assert.ok(!consoleTexts.some((t) => t.includes("after-removed-marker")), "entries logged after the field was removed but before the next check are not attributed as safe");
  await call("close_tab", { targetId: tab });

  assert.equal(sanitizeText("key sk_live_51H8xyzABC end"), "key [redacted-key] end");
  assert.equal(sanitizeText("itsm_Ab12Cd34"), "[redacted-key]");
  assert.equal(sanitizeUrl("https://x.test/invite/abc123XYZ"), "https://x.test/invite/[redacted]");
  assert.equal(sanitizeUrl("https://x.test/reset-password/9f8e7d6c5b4a"), "https://x.test/reset-password/[redacted]");
  assert.equal(sanitizeUrl("https://x.test/docs/getting-started"), "https://x.test/docs/getting-started");
  assert.ok(!sanitizeText("open https://x.test/invitations/accept/AbCdEf123456 now").includes("AbCdEf123456"));
});

test("item 3 (AG-CR-026): Chromium click/type in a cross-site frame works in later tabs, and a missing element is an error", async () => {
  await ensureBrowserRunning();
  const tabs: string[] = [];
  for (let i = 0; i < 3; i++) tabs.push((await call("open_tab", { url: `${base}/frames` })).json.targetId);
  await sleep(800);
  for (const [i, tab] of tabs.entries()) {
    const ex = await call("extract_page", { targetId: tab });
    const fr = (ex.json?.frames ?? [])[0];
    assert.ok(fr && String(fr.ref).startsWith("xframe="), `tab ${i + 1} should expose a cross-site frame: ${ex.text.slice(0, 300)}`);
    const btn = fr.interactive.find((e: any) => e.tag === "button").ref;
    const inp = fr.formFields.find((e: any) => e.tag === "input").ref;
    const ck = await call("click", { targetId: tab, selector: btn });
    assert.equal(ck.isError, false, ck.text);
    const ty = await call("type_text", { targetId: tab, selector: inp, text: "abc" });
    assert.equal(ty.isError, false, ty.text);
    const afterEx = (await call("extract_page", { targetId: tab })).json.frames[0];
    assert.match(afterEx.text, /clicked/, `tab ${i + 1}: click landed in the cross-site frame`);
    assert.equal(afterEx.formFields[0].value, "abc", `tab ${i + 1}: typing landed in the cross-site frame`);
    const miss = await call("click", { targetId: tab, selector: btn.replace("#b", "#missing") });
    assert.equal(miss.isError, true, `tab ${i + 1}: click on a missing frame element must not report success`);
  }
  for (const tab of tabs) await call("close_tab", { targetId: tab });
});

test("item 4 (AG-CR-027): set_viewport reset restores the real size on hidden later tabs and background newWindow tabs", async () => {
  await ensureBrowserRunning();
  const size = async (t: string) => String(await evaluate(t, "innerWidth + 'x' + innerHeight"));
  const fg = (await call("open_tab", { url: `${base}/plain` })).json.targetId;
  const bg = (await call("open_tab", { url: `${base}/plain`, background: true })).json.targetId;
  const bgInitial = await size(bg);
  assert.equal(await evaluate(bg, "document.visibilityState"), "hidden", "precondition: bg is a hidden later tab");
  await call("set_viewport", { targetId: bg, preset: "pixel-7" });
  assert.equal(await size(bg), "412x915");
  const r1 = await call("set_viewport", { targetId: bg, reset: true });
  assert.equal(r1.isError, false, r1.text);
  await sleep(300);
  assert.equal(await size(bg), bgInitial, "hidden later tab restored");
  assert.equal(await evaluate(bg, "document.visibilityState"), "hidden", "reset must not activate the hidden tab");

  const nw = (await call("open_tab", { url: `${base}/plain`, newWindow: true })).json.targetId;
  const nwInitial = await size(nw);
  await call("set_viewport", { targetId: nw, preset: "iphone-14" });
  assert.equal(await size(nw), "390x844");
  await call("set_viewport", { targetId: nw, reset: true });
  await sleep(300);
  assert.equal(await size(nw), nwInitial, "background newWindow tab restored");
  for (const t of [bg, fg, nw]) await call("close_tab", { targetId: t });
});

test("item 5: stop_browser stops a reconnected companion-owned browser even when it has a tab the companion does not own", async () => {
  await ensureBrowserRunning();
  const st = await call("browser_status");
  const pid: number = st.json.pid;
  const port: number = st.json.port;
  assert.ok(pid > 0 && port > 0, st.text);
  await call("open_tab", { url: `${base}/plain` });
  const v = await probeCdp(port);
  const raw = await CdpClient.connect(v!.webSocketDebuggerUrl);
  await raw.send("Target.createTarget", { url: `${base}/safe` }); // a tab the companion does not own
  raw.close();
  // Restart the MCP server so it reconnects (attaches) to the still-running companion browser.
  await client.close();
  client = await startMcp();
  const s = await call("stop_browser");
  assert.equal(s.json?.stopped, true, s.text);
  await sleep(700);
  let alive = true;
  try { process.kill(pid, 0); } catch { alive = false; }
  assert.equal(alive, false, "companion-owned browser process must exit");
  assert.equal(await probeCdp(port), undefined, "CDP port closed");
});
