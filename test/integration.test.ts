import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CdpClient } from "../src/cdp.js";
import { probeCdp } from "../src/discovery.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Companion Test Page</title></head>
<body style="height:3000px">
<h1>Companion Test Page</h1>
<h2>Forms</h2>
<p>Hello from the local test server.</p>
<a id="lnk" href="/other">Other page</a>
<form onsubmit="return false">
  <label for="name">Your name</label><input id="name" name="name" placeholder="Name here">
  <label for="note">Note</label><input id="note" name="note" value="hello">
  <select id="colour" name="colour"><option value="r">Red</option><option value="b">Blue</option></select>
  <button id="go" type="button" onclick="document.getElementById('out').textContent = 'Clicked: ' + document.getElementById('name').value">Go</button>
</form>
<div id="out">idle</div>
<div id="keys"></div>
<div id="hover">no-hover</div>
<script>
  document.addEventListener('keydown', (e) => { document.getElementById('keys').textContent += e.key + ';'; });
  document.getElementById('hover').addEventListener('mouseover', () => { document.getElementById('hover').textContent = 'hovered'; });
</script>
</body></html>`;

let server: http.Server;
let baseUrl: string;
let profileDir: string;
let client: Client;
let mcpProc: ChildProcess | undefined;

async function startMcp(): Promise<Client> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BCM_CDP_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const c = new Client({ name: "bcm-test", version: "0.0.0" });
  await c.connect(transport);
  mcpProc = (transport as unknown as { _process?: ChildProcess })._process;
  return c;
}

async function call(name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string; json: any; content: any[] }> {
  const r = (await client.callTool({ name, arguments: args })) as any;
  const text = (r.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
  let json: any;
  try { json = JSON.parse(text); } catch { json = undefined; }
  return { isError: !!r.isError, text, json, content: r.content ?? [] };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
function alive(pid: number) { try { process.kill(pid, 0); return true; } catch { return false; } }
function procsUsingProfile(): number[] {
  const out = execFileSync("ps", ["-eo", "pid=,args="], { encoding: "utf8" });
  return out.split("\n").filter((l) => l.includes(`--user-data-dir=${profileDir}`)).map((l) => Number(l.trim().split(/\s+/)[0]));
}

before(async () => {
  server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    if (req.url === "/other") return res.end("<title>Other</title><h1>Other page</h1>");
    if (req.url === "/safe") return res.end("<title>Safe Dashboard</title><h1>Welcome back</h1><button id='ok'>OK</button><a id='to-pw' href='/pw-page'>Go to login</a>");
    if (req.url === "/pw-page") return res.end("<title>Account Form</title><h1>Enter credentials</h1><form><input id='u' name='u'><input id='p' type='password' value='topsecret123'></form>");
    if (req.url === "/mfa-page") return res.end("<title>Two Step</title><h1>Enter code</h1><form><input id='code' autocomplete='one-time-code' value='999888'></form>");
    if (req.url === "/turnstile-page") return res.end("<title>Check</title><h1>Verify</h1><div class='cf-turnstile' data-sitekey='demo'></div>");
    if (req.url?.startsWith("/cdn-cgi/access")) return res.end("<title>Access Gate</title><h1>Sign in</h1><input id='email'>");
    res.end(HTML);
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-it-"));
  client = await startMcp();
});

after(async () => {
  try { await call("stop_browser"); } catch {}
  try { await client.close(); } catch {}
  server.close();
});

const ctx: { tab?: string; second?: string; userTab?: string; port?: number; pid?: number } = {};

test("MCP server exposes the expected tools", async () => {
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  // AG-CR-111: the default "all" loads the standard groups. Restricted network_mock and user_browser
  // tools are hidden unless named, except end_user_browser_session, which is always loaded.
  assert.deepEqual(names, [
    "browser_status", "click", "close_all_owned_tabs", "close_tab", "close_tabs_by_tag", "drag", "end_user_browser_session", "evaluate_page", "extract_page", "fill_form", "find_element", "focus_tab", "get_console_logs",
    "get_downloads", "get_network_logs", "handle_dialog", "hide_cursor", "launch_browser", "list_browsers", "list_owned_tabs", "move_mouse", "navigate_tab", "open_tab", "press_key",
    "record_script", "recording", "replay_script", "screenshot_tab", "scroll", "set_emulation", "set_handover", "set_tab_working", "set_viewport", "set_window_bounds", "set_window_stack", "stop_browser", "type_text", "upload_file", "wait_for", "wait_for_privacy_release",
    "wait_for_user",
  ]);
});

test("status before launch, then launch isolated headless browser on loopback", async () => {
  const s0 = await call("browser_status");
  assert.equal(s0.json.running, false);
  const l = await call("launch_browser");
  assert.equal(l.isError, false, l.text);
  assert.equal(l.json.launched, true);
  assert.equal(l.json.cdpHost, "127.0.0.1");
  assert.equal(l.json.profileDir, profileDir);
  ctx.port = l.json.port;
  ctx.pid = l.json.pid;
  const v = await probeCdp(ctx.port!);
  assert.ok(v, "CDP responds on loopback");
  const listeners = execFileSync("ss", ["-ltnH"], { encoding: "utf8" }).split("\n").filter((l) => l.includes(`:${ctx.port} `));
  assert.ok(listeners.length >= 1);
  for (const l of listeners) assert.match(l.trim().split(/\s+/)[3], /^127\.0\.0\.1:/, `CDP must listen on loopback only: ${l}`);
  const again = await call("launch_browser");
  assert.equal(again.json.reused, true, "second launch reuses the running companion");
  // launcher CLI reuses too
  const out = execFileSync(process.execPath, [path.join(ROOT, "bin", "browser-companion-launch"), "--json"], {
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir }, encoding: "utf8" });
  assert.equal(JSON.parse(out).reused, true);
});

test("open_tab with tag, and URL validation via MCP", async () => {
  const bad = await call("open_tab", { url: "file:///etc/passwd" });
  assert.equal(bad.isError, true);
  assert.match(bad.text, /not allowed/);
  const t = await call("open_tab", { url: `${baseUrl}/`, tag: "test-run-001", focus: true });
  assert.equal(t.isError, false, t.text);
  assert.equal(t.json.title, "Companion Test Page");
  ctx.tab = t.json.targetId;
  const t2 = await call("open_tab", { url: `${baseUrl}/other`, tag: "test-run-002" });
  ctx.second = t2.json.targetId;
  const list = await call("list_owned_tabs");
  assert.equal(list.json.count, 2);
  assert.deepEqual(list.json.tabs.map((x: any) => x.tag).sort(), ["test-run-001", "test-run-002"]);
});

test("ownership survives an MCP server restart", async () => {
  await client.close();
  client = await startMcp();
  const list = await call("list_owned_tabs");
  assert.equal(list.json.count, 2);
  assert.ok(list.json.tabs.some((x: any) => x.targetId === ctx.tab));
  const st = await call("browser_status");
  assert.equal(st.json.running, true, "browser keeps running across MCP restarts");
});

test("extract_page returns structured content with selectors and boxes", async () => {
  const e = await call("extract_page", { targetId: ctx.tab });
  assert.equal(e.isError, false, e.text);
  const p = e.json;
  assert.equal(p.title, "Companion Test Page");
  assert.equal(p.url, `${baseUrl}/`);
  assert.match(p.text, /Hello from the local test server/);
  assert.deepEqual(p.headings.map((h: any) => [h.level, h.text]), [[1, "Companion Test Page"], [2, "Forms"]]);
  assert.ok(p.links.some((l: any) => l.selector === "#lnk" && l.href === `${baseUrl}/other` && l.box.width > 0));
  const name = p.formFields.find((f: any) => f.selector === "#name");
  assert.equal(name.label, "Your name");
  assert.equal(name.placeholder, "Name here");
  const note = p.formFields.find((f: any) => f.selector === "#note");
  assert.equal(note.value, "hello");
  const sel = p.formFields.find((f: any) => f.selector === "#colour");
  assert.equal(sel.options.length, 2);
  const btn = p.interactive.find((i: any) => i.selector === "#go");
  assert.equal(btn.text, "Go");
  assert.ok(btn.box.width > 0 && btn.box.height > 0);
  // the selector returned by extract resolves back to the same element
  const link = p.links[0];
  assert.equal(typeof link.selector, "string");
});

test("type_text + click by selector update DOM state via CDP virtual input", async () => {
  const ty = await call("type_text", { targetId: ctx.tab, selector: "#name", text: "Ada Lovelace" });
  assert.equal(ty.isError, false, ty.text);
  let e = await call("extract_page", { targetId: ctx.tab });
  assert.equal(e.json.formFields.find((f: any) => f.selector === "#name").value, "Ada Lovelace");
  const cl = await call("click", { targetId: ctx.tab, selector: "#go" });
  assert.equal(cl.isError, false, cl.text);
  e = await call("extract_page", { targetId: ctx.tab });
  assert.match(e.json.text, /Clicked: Ada Lovelace/);
  // click by coordinates on the same button
  const btn = e.json.interactive.find((i: any) => i.selector === "#go");
  await call("type_text", { targetId: ctx.tab, selector: "#name", text: "Grace", clear: true });
  const cc = await call("click", { targetId: ctx.tab, x: btn.box.x + btn.box.width / 2, y: btn.box.y + btn.box.height / 2 });
  assert.equal(cc.isError, false, cc.text);
  e = await call("extract_page", { targetId: ctx.tab });
  assert.match(e.json.text, /Clicked: Grace/);
});

test("press_key, move_mouse and scroll", async () => {
  await call("click", { targetId: ctx.tab, selector: "#name" });
  const k = await call("press_key", { targetId: ctx.tab, key: "Escape" });
  assert.equal(k.isError, false, k.text);
  await call("press_key", { targetId: ctx.tab, key: "ArrowDown" });
  const hov = (await call("extract_page", { targetId: ctx.tab })).json.interactive.find((i: any) => i.selector === "#hover");
  const mv = await call("move_mouse", { targetId: ctx.tab, selector: "#hover" });
  assert.equal(mv.isError, false, mv.text);
  void hov;
  await sleep(100);
  let e = await call("extract_page", { targetId: ctx.tab });
  assert.match(e.json.text, /Escape;ArrowDown;/);
  assert.match(e.json.text, /hovered/);
  const sc = await call("scroll", { targetId: ctx.tab, deltaY: 800 });
  assert.equal(sc.isError, false, sc.text);
  await sleep(400);
  e = await call("extract_page", { targetId: ctx.tab });
  assert.ok(e.json.viewport.scrollY > 0, `expected scroll, got ${e.json.viewport.scrollY}`);
  await call("scroll", { targetId: ctx.tab, deltaY: -5000 });
});

test("screenshot_tab returns a valid PNG (viewport and full page) and can save", async () => {
  const s = await call("screenshot_tab", { targetId: ctx.tab });
  assert.equal(s.isError, false, s.text);
  const img = s.content.find((c: any) => c.type === "image");
  assert.equal(img.mimeType, "image/png");
  const buf = Buffer.from(img.data, "base64");
  assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const vh = buf.readUInt32BE(20);
  const save = path.join(profileDir, "screenshots", "shot.webp");
  const f = await call("screenshot_tab", { targetId: ctx.tab, fullPage: true, format: "webp", savePath: "shot.webp" });
  assert.equal(f.isError, false, f.text);
  const wb = fs.readFileSync(save);
  assert.equal(wb.subarray(0, 4).toString(), "RIFF");
  assert.equal(wb.subarray(8, 12).toString(), "WEBP");
  const full = await call("screenshot_tab", { targetId: ctx.tab, fullPage: true });
  const fb = Buffer.from(full.content.find((c: any) => c.type === "image").data, "base64");
  assert.ok(fb.readUInt32BE(20) > vh, "full-page screenshot is taller than viewport");
});

test("owned tabs get labeled titles, extract_page returns clean title, and working state restores on error", async () => {
  const list = await call("list_owned_tabs");
  const t = list.json.tabs.find((x: any) => x.targetId === ctx.tab);
  assert.equal(t.title, "Companion Test Page", "clean title reported");
  assert.equal(t.labeledTitle, "[bcm-test \u00b7 test-run-001] Companion Test Page", "document.title is prefixed with label and tag");
  // Failing an operation (bad selector) must still restore the idle prefix in finally.
  const failClick = await call("click", { targetId: ctx.tab, selector: "#does-not-exist" });
  assert.equal(failClick.isError, true);
  const listAfter = await call("list_owned_tabs");
  const tAfter = listAfter.json.tabs.find((x: any) => x.targetId === ctx.tab);
  assert.equal(tAfter.labeledTitle, "[bcm-test \u00b7 test-run-001] Companion Test Page", "working indicator cleared even after error");
  // Graceful fallback: open_tab always succeeds even when headless/extension is unavailable.
  const extra = await call("open_tab", { url: `${baseUrl}/other`, tag: "fallback-check" });
  assert.equal(extra.isError, false, extra.text);
  assert.equal(extra.json.title, "Other");
  assert.equal(extra.json.labeledTitle, "[bcm-test \u00b7 fallback-check] Other");
  assert.equal(typeof extra.json.tabGroup.grouped, "boolean");
  await call("close_tab", { targetId: extra.json.targetId });
});
test("drag, visible bot cursor show/hide on mouse vs keyboard, animated hourglass, and newWindow", async () => {
  // 1. drag dispatches smooth mouse events and shows the colored bot cursor
  const dg = await call("drag", { targetId: ctx.tab, fromX: 40, fromY: 40, toX: 160, toY: 80, steps: 6, durationMs: 60 });
  assert.equal(dg.isError, false, dg.text);
  assert.equal(dg.json.steps, 6);
  assert.equal(dg.json.mode, "mouse");
  const dt = await call("drag", { targetId: ctx.tab, fromX: 40, fromY: 40, toX: 120, toY: 40, steps: 4, durationMs: 30, mode: "touch" });
  assert.equal(dt.isError, false, dt.text);
  assert.equal(dt.json.mode, "touch");
  // Verify cursor exists and is visible right after mouse action, then hides immediately on keyboard action
  const v = await probeCdp(ctx.port!);
  const raw = await CdpClient.connect(v!.webSocketDebuggerUrl);
  const { sessionId } = await raw.send<{ sessionId: string }>("Target.attachToTarget", { targetId: ctx.tab, flatten: true });
  const visAfterMouse = await raw.send<any>("Runtime.evaluate", { expression: "Boolean(window.__bcmCursor && window.__bcmCursor.visible())", returnByValue: true }, sessionId);
  assert.equal(visAfterMouse.result.value, true, "bot cursor visible after mouse drag");
  await call("press_key", { targetId: ctx.tab, key: "ArrowRight" });
  const visAfterKey = await raw.send<any>("Runtime.evaluate", { expression: "Boolean(window.__bcmCursor && window.__bcmCursor.visible())", returnByValue: true }, sessionId);
  assert.equal(visAfterKey.result.value, false, "bot cursor hides immediately on keyboard input");
  await call("move_mouse", { targetId: ctx.tab, x: 50, y: 50 });
  await call("hide_cursor", { targetId: ctx.tab });
  const visAfterHide = await raw.send<any>("Runtime.evaluate", { expression: "Boolean(window.__bcmCursor && window.__bcmCursor.visible())", returnByValue: true }, sessionId);
  assert.equal(visAfterHide.result.value, false, "hide_cursor hides overlay");
  // 2. Persistent animated hourglass working session starts favicon animation and restores cleanly
  const wOn = await call("set_tab_working", { targetId: ctx.tab, active: true });
  assert.equal(wOn.isError, false, wOn.text);
  const hasIcon = await raw.send<any>("Runtime.evaluate", { expression: "Boolean(document.getElementById('__bcm-working-icon'))", returnByValue: true }, sessionId);
  assert.equal(hasIcon.result.value, true, "animated hourglass SVG favicon inserted");
  const wOff = await call("set_tab_working", { targetId: ctx.tab, active: false });
  assert.equal(wOff.isError, false, wOff.text);
  const iconGone = await raw.send<any>("Runtime.evaluate", { expression: "document.getElementById('__bcm-working-icon') === null", returnByValue: true }, sessionId);
  assert.equal(iconGone.result.value, true, "working favicon removed and original restored");
  raw.close();
  // 2b. evaluate_page works on owned tab and returns JSON value
  const ev = await call("evaluate_page", { targetId: ctx.tab, expression: "({ sum: 2 + 2, tag: document.body.tagName })" });
  assert.equal(ev.isError, false, ev.text);
  assert.deepEqual(ev.json.value, { sum: 4, tag: "BODY" });
  // 3. newWindow + focusMode registers ownership cleanly
  const nw = await call("open_tab", { url: `${baseUrl}/other`, tag: "win-test", newWindow: true, focusMode: "background" });
  assert.equal(nw.isError, false, nw.text);
  assert.equal(nw.json.newWindow, true);
  assert.equal(nw.json.focusMode, "background");
  await call("close_tabs_by_tag", { tag: "win-test" });
});
test("navigate_tab and focus_tab work on owned tabs", async () => {
  const n = await call("navigate_tab", { targetId: ctx.second, url: `${baseUrl}/` });
  assert.equal(n.isError, false, n.text);
  assert.equal(n.json.title, "Companion Test Page");
  const f = await call("focus_tab", { targetId: ctx.tab });
  assert.equal(f.json.focused, true);
});

test("tabs not opened by the companion cannot be closed, focused, read or controlled", async () => {
  // Simulate a tab the user opened: create a target directly over CDP, bypassing open_tab.
  const v = await probeCdp(ctx.port!);
  const raw = await CdpClient.connect(v!.webSocketDebuggerUrl);
  const { targetId } = await raw.send<{ targetId: string }>("Target.createTarget", { url: `${baseUrl}/other` });
  raw.close();
  ctx.userTab = targetId;
  for (const [tool, args] of [
    ["close_tab", { targetId }], ["focus_tab", { targetId }], ["navigate_tab", { targetId, url: `${baseUrl}/` }],
    ["evaluate_page", { targetId, expression: "1+1" }], ["extract_page", { targetId }], ["screenshot_tab", { targetId }], ["click", { targetId, x: 5, y: 5 }],
    ["type_text", { targetId, text: "x" }], ["press_key", { targetId, key: "Enter" }], ["scroll", { targetId }], ["move_mouse", { targetId, x: 1, y: 1 }],
  ] as [string, Record<string, unknown>][]) {
    const r = await call(tool, args);
    assert.equal(r.isError, true, `${tool} should refuse unowned tab`);
    assert.match(r.text, /not owned by this companion/, tool);
  }
  const list = await call("list_owned_tabs");
  assert.ok(!list.json.tabs.some((t: any) => t.targetId === targetId));
  await call("close_all_owned_tabs");
  const v2 = await probeCdp(ctx.port!);
  const raw2 = await CdpClient.connect(v2!.webSocketDebuggerUrl);
  const { targetInfos } = await raw2.send<{ targetInfos: { targetId: string }[] }>("Target.getTargets");
  raw2.close();
  assert.ok(targetInfos.some((t) => t.targetId === targetId), "user tab survives close_all_owned_tabs");
});

test("close_tabs_by_tag and close_all_owned_tabs only close owned tabs", async () => {
  const a = await call("open_tab", { url: `${baseUrl}/`, tag: "grp-a" });
  const b = await call("open_tab", { url: `${baseUrl}/`, tag: "grp-a" });
  const c = await call("open_tab", { url: `${baseUrl}/`, tag: "grp-b" });
  assert.ok(a.json.targetId && b.json.targetId && c.json.targetId);
  const g = await call("close_tabs_by_tag", { tag: "grp-a" });
  assert.equal(g.json.count, 2);
  let list = await call("list_owned_tabs");
  assert.deepEqual(list.json.tabs.map((t: any) => t.targetId), [c.json.targetId]);
  const all = await call("close_all_owned_tabs");
  assert.equal(all.json.count, 1);
  list = await call("list_owned_tabs");
  assert.equal(list.json.count, 0);
  const v = await probeCdp(ctx.port!);
  const raw = await CdpClient.connect(v!.webSocketDebuggerUrl);
  const { targetInfos } = await raw.send<{ targetInfos: { targetId: string }[] }>("Target.getTargets");
  raw.close();
  assert.ok(targetInfos.some((t) => t.targetId === ctx.userTab), "user tab still open");
});

test("no stray about:blank starter window remains after open_tab with newWindow", async () => {
  const st = await call("browser_status");
  const cdp = await CdpClient.connect((await probeCdp(st.json.port))!.webSocketDebuggerUrl);
  const { targetInfos } = await cdp.send<{ targetInfos: { targetId: string; type: string; url: string }[] }>("Target.getTargets");
  cdp.close();
  const ownedIds = new Set((await call("list_owned_tabs")).json.tabs.map((t: any) => t.targetId));
  const strayBlanks = targetInfos.filter((t) => t.type === "page" && !ownedIds.has(t.targetId) && (!t.url || t.url === "about:blank"));
  assert.equal(strayBlanks.length, 0, "no stray unowned about:blank starter window remains");
});

test("active-action fading viewport border fades in during actions, fades out when idle, and isolates across tabs", async () => {
  const tabA = (await call("open_tab", { url: `${baseUrl}/`, tag: "border-test" })).json.targetId;
  const tabB = (await call("open_tab", { url: `${baseUrl}/safe`, tag: "border-test" })).json.targetId;

  // Trigger a discrete click on tabA -> border should be created and active (opacity=1).
  // Record border state changes inside the page: on a hidden tab the click can take several seconds,
  // longer than the 450ms the border stays lit, so reading the state after the call races the fade.
  await call("evaluate_page", {
    targetId: tabA,
    expression: "(() => { window.__bcmBorderLog = []; const root = document.documentElement; new MutationObserver(() => { const el = document.getElementById('__bcm-active-border'); if (el) window.__bcmBorderLog.push(el.dataset.active + '/' + el.style.opacity); }).observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ['data-active', 'style'] }); return true; })()",
  });
  await call("click", { targetId: tabA, selector: "#go" });
  const clickLog = await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorderLog" });
  assert.ok(Array.isArray(clickLog.json.value) && clickLog.json.value.includes("true/1"), `border became active during click: ${JSON.stringify(clickLog.json.value)}`);
  const duringClick = await call("evaluate_page", {
    targetId: tabA,
    expression: "(() => { const el = document.getElementById('__bcm-active-border'); return el ? { opacity: el.style.opacity, active: el.dataset.active, pe: el.style.pointerEvents, z: el.style.zIndex } : null; })()",
  });
  assert.equal(duringClick.json.value.pe, "none");
  assert.equal(duringClick.json.value.z, "2147483646");

  // Wait past the 450ms grace window -> border fades out cleanly
  await sleep(600);
  const afterIdle = await call("evaluate_page", {
    targetId: tabA,
    expression: "(() => { const el = document.getElementById('__bcm-active-border'); return el ? { opacity: el.style.opacity, active: el.dataset.active } : null; })()",
  });
  assert.equal(afterIdle.json.value.opacity, "0");
  assert.equal(afterIdle.json.value.active, "false");

  // type_text also pulses the border (checked from the in-page log for the same reason)
  await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorderLog = []" });
  await call("type_text", { targetId: tabA, selector: "#name", text: "BorderCheck" });
  const duringType = await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorderLog" });
  assert.ok(Array.isArray(duringType.json.value) && duringType.json.value.includes("true/1"), `border active during type_text: ${JSON.stringify(duringType.json.value)}`);
  await sleep(600);
  // Tab A is a hidden tab here, and Chrome throttles timers in hidden tabs, so its 450ms fade timer can
  // fire well after the 600ms wait. Wait (bounded) until Tab A's own pulse has faded before Tab B is
  // marked working, so the isolation check below only fails if Tab B's working state lights Tab A.
  const fadeDeadline = Date.now() + 10000;
  let aIdle = (await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorder && window.__bcmBorder.isVisible()" })).json.value;
  while (aIdle !== false && Date.now() < fadeDeadline) {
    await sleep(100);
    aIdle = (await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorder && window.__bcmBorder.isVisible()" })).json.value;
  }
  assert.equal(aIdle, false, "Tab A border fades out after its own type_text pulse");

  // set_tab_working(true) on Tab B holds Tab B's border visible while Tab A stays idle (independent tabs)
  await call("set_tab_working", { targetId: tabB, active: true });
  const bState = await call("evaluate_page", { targetId: tabB, expression: "window.__bcmBorder && window.__bcmBorder.isVisible()" });
  const aState = await call("evaluate_page", { targetId: tabA, expression: "window.__bcmBorder && window.__bcmBorder.isVisible()" });
  assert.equal(bState.json.value, true, "Tab B border is active while working");
  assert.equal(aState.json.value, false, "Tab A border stays idle independently");

  // set_tab_working(false) fades out Tab B's border immediately
  await call("set_tab_working", { targetId: tabB, active: false });
  const bAfter = await call("evaluate_page", { targetId: tabB, expression: "window.__bcmBorder && window.__bcmBorder.isVisible()" });
  assert.equal(bAfter.json.value, false);
  await call("close_tab", { targetId: tabA });
  await call("close_tab", { targetId: tabB });
});

test("privacy stand-off locks password, MFA/OTP, Turnstile, and Cloudflare Access tabs, shows padlock, blocks all read/input tools, and releases on navigation away", async () => {
  const st = await call("browser_status");
  const cdp = await CdpClient.connect((await probeCdp(st.json.port))!.webSocketDebuggerUrl);

  async function inspectDomDirectly(targetId: string, expr: string) {
    const { sessionId } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
    const r = await cdp.send<{ result: { value?: any } }>("Runtime.evaluate", { expression: expr, returnByValue: true }, sessionId);
    return r.result.value;
  }

  // (a) Password field page
  const pwOpen = await call("open_tab", { url: `${baseUrl}/pw-page`, tag: "priv-pw" });
  assert.equal(pwOpen.isError, false, pwOpen.text);
  assert.equal(pwOpen.json.privacyLocked, true);
  assert.equal(pwOpen.json.privacyReason, "password-field");
  const pwId = pwOpen.json.targetId;

  // Verify list_owned_tabs exposes metadata-only privacyLocked + privacyReason
  const listed = (await call("list_owned_tabs")).json.tabs.find((t: any) => t.targetId === pwId);
  assert.equal(listed.privacyLocked, true);
  assert.equal(listed.privacyReason, "password-field");

  // Verify ALL read & input tools are hard-blocked at the MCP server layer
  for (const [tool, args] of [
    ["extract_page", { targetId: pwId }],
    ["screenshot_tab", { targetId: pwId }],
    ["evaluate_page", { targetId: pwId, expression: "document.getElementById('p').value" }],
    ["click", { targetId: pwId, x: 10, y: 10 }],
    ["drag", { targetId: pwId, fromX: 5, fromY: 5, toX: 20, toY: 20 }],
    ["type_text", { targetId: pwId, text: "nope" }],
    ["press_key", { targetId: pwId, key: "Enter" }],
    ["scroll", { targetId: pwId, deltaY: 100 }],
    ["set_tab_working", { targetId: pwId, active: true }],
  ] as [string, Record<string, unknown>][]) {
    const res = await call(tool, args);
    assert.equal(res.isError, true, `${tool} must be hard-blocked during privacy stand-off`);
    assert.match(res.text, /Privacy stand-off active/i, `${tool} error explains privacy stand-off`);
    assert.ok(!res.text.includes("topsecret123"), `${tool} must never leak password value`);
  }

  // AG-INC-046: locked pages get zero main-world injection: no padlock title/favicon, no hourglass, no active border
  const cues = await inspectDomDirectly(
    pwId,
    "({ title: document.title, hasLockIcon: !!document.getElementById('__bcm-privacy-icon'), hasWorkIcon: !!document.getElementById('__bcm-working-icon'), borderVisible: !!(window.__bcmBorder && window.__bcmBorder.isVisible()) })"
  );
  assert.equal(cues.title, "Account Form", `no companion title prefix or padlock on locked page: ${cues.title}`);
  assert.equal(cues.hasLockIcon, false, "no padlock favicon injected into locked page");
  assert.equal(cues.hasWorkIcon, false, "hourglass favicon not active");
  assert.equal(cues.borderVisible, false, "active border hidden during privacy stand-off");

  // Test wait_for_privacy_release while simulating user navigating away via CDP Page.navigate
  const waitPromise = call("wait_for_privacy_release", { targetId: pwId, timeoutMs: 10000, pollMs: 150 });
  await sleep(300);
  const { sessionId: pwSid } = await cdp.send<{ sessionId: string }>("Target.attachToTarget", { targetId: pwId, flatten: true });
  await cdp.send("Page.navigate", { url: `${baseUrl}/safe` }, pwSid);
  const released = await waitPromise;
  assert.equal(released.isError, false, released.text);
  assert.equal(released.json.released, true);
  assert.equal(released.json.wasLocked, true);
  assert.equal(released.json.url, `${baseUrl}/safe`);

  // After release: padlock gone and normal bot tools work again
  const afterCues = await inspectDomDirectly(pwId, "({ title: document.title, hasLockIcon: !!document.getElementById('__bcm-privacy-icon') })");
  assert.ok(!afterCues.title.includes("\u{1f512}"), "padlock removed from title after release");
  assert.equal(afterCues.hasLockIcon, false, "padlock favicon removed after release");
  const extAfter = await call("extract_page", { targetId: pwId });
  assert.equal(extAfter.isError, false, extAfter.text);
  assert.match(extAfter.json.text, /Welcome back/);

  // (b) MFA/OTP, (c) Turnstile, (d) Cloudflare Access URL pattern
  for (const [route, expectedReason] of [
    ["/mfa-page", "mfa-otp"],
    ["/turnstile-page", "turnstile"],
    ["/cdn-cgi/access/login", "cloudflare-access"],
  ] as [string, string][]) {
    const nav = await call("navigate_tab", { targetId: pwId, url: `${baseUrl}${route}` });
    assert.equal(nav.isError, false, nav.text);
    assert.equal(nav.json.privacyLocked, true, `${route} must lock`);
    assert.equal(nav.json.privacyReason, expectedReason, `${route} reason`);
    const blocked = await call("extract_page", { targetId: pwId });
    assert.equal(blocked.isError, true, `extract_page blocked on ${route}`);
  }

  // navigate_tab away to /safe cleanly releases the lock
  const navSafe = await call("navigate_tab", { targetId: pwId, url: `${baseUrl}/safe` });
  assert.equal(navSafe.isError, false, navSafe.text);
  assert.equal(navSafe.json.privacyLocked, false);
  assert.equal((await call("extract_page", { targetId: pwId })).isError, false);

  await call("close_tab", { targetId: pwId });
  cdp.close();
});

test("eager page-load privacy detection locks link-navigated password pages before any read tool runs", async () => {
  const open = await call("open_tab", { url: `${baseUrl}/safe`, tag: "eager-priv" });
  assert.equal(open.isError, false, open.text);
  assert.equal(open.json.privacyLocked, false);
  const id = open.json.targetId;

  // Click a link to /pw-page (simulating navigating via an in-page link, not navigate_tab)
  const clk = await call("click", { targetId: id, selector: "#to-pw" });
  assert.equal(clk.isError, false, clk.text);
  await sleep(600);

  // BEFORE calling extract_page or any other read/input tool, list_owned_tabs must already report privacyLocked: true
  const listed = (await call("list_owned_tabs")).json.tabs.find((t: any) => t.targetId === id);
  assert.equal(listed.privacyLocked, true, "list_owned_tabs reports privacyLocked: true eagerly on link navigation");
  assert.equal(listed.privacyReason, "password-field");
  assert.ok(!String(listed.labeledTitle ?? "").includes("\u{1f512}") && !String(listed.labeledTitle ?? "").startsWith("["), `no padlock or label prefix injected into locked page title: ${listed.labeledTitle}`);

  // Confirm extract_page is hard-refused
  const blocked = await call("extract_page", { targetId: id });
  assert.equal(blocked.isError, true);
  assert.match(blocked.text, /Privacy stand-off active/i);

  await call("close_tab", { targetId: id });
});

test("stop_browser exits cleanly with no orphan processes", async () => {
  const s = await call("stop_browser");
  assert.equal(s.isError, false, s.text);
  assert.equal(s.json.stopped, true, s.text);
  await sleep(500);
  assert.equal(alive(ctx.pid!), false, "browser pid gone");
  assert.deepEqual(procsUsingProfile(), [], "no chrome processes left using the companion profile");
  assert.equal(await probeCdp(ctx.port!), undefined, "CDP port closed");
  const st = await call("browser_status");
  assert.equal(st.json.running, false);
  const again = await call("stop_browser");
  assert.equal(again.json.stopped, false);

  // Verify clean stop did not leave exit_type Crashed
  const prefsPath = path.join(profileDir, "Default", "Preferences");
  if (fs.existsSync(prefsPath)) {
    const prefs = JSON.parse(fs.readFileSync(prefsPath, "utf8"));
    assert.notEqual(prefs?.profile?.exit_type, "Crashed", "clean stop must not leave exit_type Crashed");
  }

  // Simulate a stale crashed session and verify default restart clears it & opens no old windows
  const sessDir = path.join(profileDir, "Default", "Sessions");
  fs.mkdirSync(sessDir, { recursive: true });
  fs.writeFileSync(path.join(sessDir, "Session_stale"), "dummy");
  if (fs.existsSync(prefsPath)) {
    const prefs = JSON.parse(fs.readFileSync(prefsPath, "utf8"));
    prefs.profile = { ...(prefs.profile || {}), exit_type: "Crashed" };
    fs.writeFileSync(prefsPath, JSON.stringify(prefs));
  }

  const relaunch = await call("launch_browser", { headless: true });
  assert.equal(relaunch.isError, false, relaunch.text);
  assert.equal(fs.existsSync(path.join(sessDir, "Session_stale")), false, "default launch clears stale Sessions");
  await call("stop_browser");

  // Verify opt-in restoreSession: true preserves Sessions directory
  fs.mkdirSync(sessDir, { recursive: true });
  fs.writeFileSync(path.join(sessDir, "Session_keep"), "keep");
  const restored = await call("launch_browser", { headless: true, restoreSession: true });
  assert.equal(restored.isError, false, restored.text);
  assert.equal(fs.existsSync(path.join(sessDir, "Session_keep")), true, "restoreSession preserves Sessions");
  await call("stop_browser");
});

void spawn;

test("multi-browser E2E: list_browsers, allowlist enforcement, on-demand secondary browser, cross-instance parity & clean teardown", async () => {
  // Use two distinct system-installed browsers without changing any launch checks.
  const chromeBin = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => fs.existsSync(p));
  assert.ok(chromeBin, "expected a Chromium-family binary on this machine");
  const secondaryKey = chromeBin!.includes("chromium") ? "chromium" : "chrome";
  const primary = [
    ["/usr/bin/brave-browser", "brave"],
    ["/usr/bin/brave-browser-stable", "brave"],
    ["/usr/bin/microsoft-edge", "edge"],
    ["/usr/bin/google-chrome", "chrome"],
    ["/usr/bin/google-chrome-stable", "chrome"],
    ["/usr/bin/chromium", "chromium"],
    ["/usr/bin/chromium-browser", "chromium"],
  ].find(([binary, key]) => key !== secondaryKey && fs.existsSync(binary!));
  assert.ok(primary, "expected a second Chromium-family browser on this machine");
  const primary_browser = primary![0]!;
  const primary_key = primary![1]!;
  const mbDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-mb-it-"));

  const mbProfile = path.join(mbDir, "profile");

  const startMbClient = async (extraArgs: string[]) => {
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", primary_browser, ...extraArgs],
      env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: mbProfile, BROWSER_COMPANION_PORT: "0", BCM_CDP_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
      stderr: "pipe",
    });
    const c = new Client({ name: "bcm-mb-test", version: "0.0.0" });
    await c.connect(transport);
    return c;
  };
  const callOn = async (c: Client, name: string, args: Record<string, unknown> = {}) => {
    const r = (await c.callTool({ name, arguments: args })) as any;
    const text = (r.content ?? []).filter((x: any) => x.type === "text").map((x: any) => x.text).join("\n");
    let json: any;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { isError: !!r.isError, text, json };
  };

  // Part A: default (no --allowed-browsers) refuses secondary browser
  const restrictedClient = await startMbClient([]);
  try {
    const lb0 = await callOn(restrictedClient, "list_browsers");
    assert.equal(lb0.isError, false, lb0.text);
    assert.equal(lb0.json.primaryBrowser, primary_key);
    assert.deepEqual(lb0.json.allowedBrowsers, [primary_key]);
    const denied = await callOn(restrictedClient, "open_tab", { url: baseUrl + "/safe", browser: secondaryKey });
    assert.equal(denied.isError, true);
    assert.match(denied.text, /--allowed-browsers/);
  } finally {
    await restrictedClient.close();
  }

  // Part B: opt-in with --allowed-browsers all
  const mbClient = await startMbClient(["--allowed-browsers", "all"]);
  try {
    const launched = await callOn(mbClient, "launch_browser", { headless: true });
    assert.equal(launched.isError, false, launched.text);
    const primaryPort = launched.json.port;

    const tPrimary = await callOn(mbClient, "open_tab", { url: baseUrl + "/safe", tag: "mb-primary" });
    assert.equal(tPrimary.isError, false, tPrimary.text);
    assert.equal(tPrimary.json.browser, primary_key);

    // Launch secondary browser on demand via open_tab({ browser: secondaryKey })
    const tSecondary = await callOn(mbClient, "open_tab", { url: baseUrl + "/other", browser: secondaryKey, tag: "mb-secondary" });
    assert.equal(tSecondary.isError, false, tSecondary.text);
    assert.equal(tSecondary.json.browser, secondaryKey);

    // list_browsers shows both running on distinct loopback CDP ports with tabCount: 1 each
    const lb = await callOn(mbClient, "list_browsers");
    assert.equal(lb.isError, false, lb.text);
    const customRow = lb.json.browsers.find((b: any) => b.browser === primary_key);
    const secRow = lb.json.browsers.find((b: any) => b.browser === secondaryKey);
    assert.equal(customRow.running, true);
    assert.equal(customRow.cdpPort, primaryPort);
    assert.equal(customRow.tabCount, 1);
    assert.equal(secRow.running, true);
    assert.ok(typeof secRow.cdpPort === "number" && secRow.cdpPort !== primaryPort, "secondary must use its own loopback CDP port");
    assert.equal(secRow.tabCount, 1);
    assert.ok(fs.existsSync(path.join(mbProfile, "browsers", secondaryKey)), "secondary browser has isolated profile dir");

    // list_owned_tabs returns tabs across both instances with browser field
    const tabsAll = await callOn(mbClient, "list_owned_tabs");
    assert.equal(tabsAll.json.count, 2);
    assert.deepEqual(tabsAll.json.tabs.map((t: any) => t.browser).sort(), [primary_key, secondaryKey].sort());
    const tabsSecOnly = await callOn(mbClient, "list_owned_tabs", { browser: secondaryKey });
    assert.equal(tabsSecOnly.json.count, 1);
    assert.equal(tabsSecOnly.json.tabs[0].targetId, tSecondary.json.targetId);

    // Cross-instance tab operations route cleanly to each browser
    const exPrimary = await callOn(mbClient, "extract_page", { targetId: tPrimary.json.targetId });
    assert.equal(exPrimary.isError, false, exPrimary.text);
    assert.match(exPrimary.json.text, /Welcome back/);
    const exSec = await callOn(mbClient, "extract_page", { targetId: tSecondary.json.targetId });
    assert.equal(exSec.isError, false, exSec.text);
    assert.match(exSec.json.text, /Other page/);

    // Privacy stand-off works identically on the secondary browser instance
    const navPw = await callOn(mbClient, "navigate_tab", { targetId: tSecondary.json.targetId, url: baseUrl + "/pw-page" });
    assert.equal(navPw.isError, false, navPw.text);
    assert.equal(navPw.json.privacyLocked, true);
    assert.equal(navPw.json.privacyReason, "password-field");
    const blocked = await callOn(mbClient, "extract_page", { targetId: tSecondary.json.targetId });
    assert.equal(blocked.isError, true);
    assert.match(blocked.text, /Privacy stand-off active/i);

    // Navigate secondary tab back to /safe and verify privacy release
    const navSafe = await callOn(mbClient, "navigate_tab", { targetId: tSecondary.json.targetId, url: baseUrl + "/safe" });
    assert.equal(navSafe.json.privacyLocked, false);
    const released = await callOn(mbClient, "wait_for_privacy_release", { targetId: tSecondary.json.targetId, timeoutMs: 2000 });
    assert.equal(released.json.released, true);

    // stop_browser cleanly shuts down BOTH primary and secondary instances
    const stopped = await callOn(mbClient, "stop_browser");
    assert.equal(stopped.isError, false, stopped.text);
    assert.equal(stopped.json.stopped, true, stopped.text);
    await sleep(500);

    // Confirm zero orphaned processes for both primary and secondary profiles
    const psOut = execFileSync("ps", ["-eo", "pid=,args="], { encoding: "utf8" });
    const orphans = psOut.split("\n").filter((l) => l.includes("--user-data-dir=" + mbProfile));
    assert.deepEqual(orphans, [], "no browser processes left using primary or secondary companion profiles");
    assert.equal(await probeCdp(primaryPort), undefined);
    assert.equal(await probeCdp(secRow.cdpPort), undefined);
  } finally {
    try { await callOn(mbClient, "stop_browser"); } catch {}
    await mbClient.close();
    fs.rmSync(mbDir, { recursive: true, force: true });
  }
});
