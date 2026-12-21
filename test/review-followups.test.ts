// Security-review follow-up tests for AG-CR-020..027.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { cleanDownloadName, stripUrlQuery, urlOriginOnly } from "../src/observe.js";

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let server: http.Server;
let pay: http.Server;
let base: string;
let payPort: number;
let profileDir: string;
let client: Client;

const FORM = `<title>Form</title><h1>Sign up</h1>
<form onsubmit="return false">
<label for=n>Name</label><input id=n>
<label for=e1>Email</label><input id=e1>
<label for=e2>Email</label><input id=e2>
<label for=hid style="display:none">Hidden label</label><input id=hid style="display:none">
</form>
<div role=alert>Could not save. token=abc123secret</div>`;

test("helpers: stripUrlQuery, urlOriginOnly and cleanDownloadName", () => {
  assert.equal(stripUrlQuery("https://a.example/p?token=x#frag"), "https://a.example/p");
  assert.equal(stripUrlQuery("https://u:p@a.example/p?x=1"), "https://a.example/p");
  assert.equal(urlOriginOnly("https://a.example/secret/path?x=1"), "https://a.example");
  assert.equal(cleanDownloadName("../../etc/passwd"), "passwd");
  assert.equal(cleanDownloadName("..\\..\\evil.exe"), "evil.exe");
  assert.equal(cleanDownloadName(".hidden"), "hidden");
  assert.equal(cleanDownloadName("re\u202egnp.exe\u0007"), "regnp.exe");
  assert.equal(cleanDownloadName("..."), "download");
});

async function startMcp(extra: Record<string, string> = {}): Promise<void> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", ...extra } as Record<string, string>,
    stderr: "pipe",
  });
  client = new Client({ name: "bcm-test", version: "0.0.0" });
  await client.connect(transport);
}

async function call(name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string; json: any }> {
  const r = (await client.callTool({ name, arguments: args }, undefined, { timeout: 60000 })) as any;
  const text = (r.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
  let json: any;
  try { json = JSON.parse(text); } catch { json = undefined; }
  return { isError: !!r.isError, text, json };
}

async function open(p: string): Promise<string> {
  const st = await call("browser_status");
  if (!st.json?.running) await call("launch_browser", { headless: true });
  const r = await call("open_tab", { url: base + p });
  assert.equal(r.isError, false, r.text);
  return r.json.targetId;
}

async function evaluate(targetId: string, expression: string): Promise<any> {
  return (await call("evaluate_page", { targetId, expression })).json?.value;
}

before(async () => {
  pay = http.createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<title>pay</title><input autocomplete=cc-number>"); });
  await new Promise<void>((r) => pay.listen(0, "localhost", () => r()));
  payPort = (pay.address() as AddressInfo).port;
  server = http.createServer((req, res) => {
    const u = new URL(req.url ?? "/", "http://x");
    res.writeHead(200, { "content-type": "text/html" });
    if (u.pathname === "/form") return res.end(FORM);
    if (u.pathname === "/sensitive") return res.end('<title>Sensitive</title><label for=otp>Code</label><input id=otp autocomplete="one-time-code"><label for=card>Card</label><input id=card autocomplete="cc-number"><label for=pw>Secret</label><input id=pw type=password>');
    if (u.pathname === "/locked") return res.end("<title>Locked title</title><input type=password>");
    if (u.pathname === "/prompt") return res.end("<title>prompt</title><button id=b onclick=\"window.answer = prompt('Enter your password')\">b</button><button id=c onclick=\"window.answer2 = prompt('Your name?')\">c</button>");
    if (u.pathname === "/late") return res.end(`<title>late</title><h1>late</h1><div id=s></div><script>setTimeout(() => { const f = document.createElement('iframe'); f.src = 'http://localhost:PPPP/pay?session=abc'; document.getElementById('s').appendChild(f); }, 5000);<\/script>`.replace("PPPP", String(payPort)));
    if (u.pathname === "/rec") return res.end(`<title>rec</title><canvas id=c width=600 height=400></canvas><script>let i=0;setInterval(()=>{const x=document.getElementById('c').getContext('2d');for(let k=0;k<400;k++){x.fillStyle='rgb('+((Math.random()*256)|0)+','+((Math.random()*256)|0)+','+((Math.random()*256)|0)+')';x.fillRect((Math.random()*600)|0,(Math.random()*400)|0,30,30);}document.title='rec'+(i++);},200)<\/script>`);
    res.end("<title>plain</title><h1>plain</h1>");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-followups-"));
  await startMcp({ BCM_RECORDING_MAX_BYTES: "1048576" });
  const l = await call("launch_browser", { headless: true });
  assert.equal(l.isError, false, l.text);
});

after(async () => {
  try { await call("stop_browser"); } catch { /* ignore */ }
  try { await client.close(); } catch { /* ignore */ }
  server.close();
  pay.close();
});

test("AG-CR-023/020: status and wait_for URLs drop query and fragment; locked status shows only the origin", async () => {
  const tab = await open("/form?token=querysecret#fragsecret");
  const c = await call("click", { targetId: tab, selector: "#n" });
  assert.equal(c.isError, false, c.text);
  const st = c.json.pageStatus;
  assert.ok(st, c.text);
  assert.ok(!JSON.stringify(st).includes("querysecret") && !JSON.stringify(st).includes("fragsecret"), JSON.stringify(st));
  assert.ok(String(st.url).endsWith("/form"), st.url);
  const msgs = JSON.stringify(st.messages ?? []);
  assert.ok(!msgs.includes("abc123secret"), msgs);
  const w = await call("wait_for", { targetId: tab, urlContains: "/form", timeoutMs: 2000 });
  assert.ok(!w.text.includes("querysecret"), w.text);
  await call("close_tab", { targetId: tab });

  const locked = await open("/plain");
  const nav = await call("navigate_tab", { targetId: locked, url: base + "/locked?token=lockedsecret#frag" });
  assert.ok(!nav.text.includes("lockedsecret"), nav.text);
  const ls = nav.json?.pageStatus;
  if (ls) {
    assert.equal(ls.privacyLocked, true, JSON.stringify(ls));
    assert.equal(ls.url, undefined, JSON.stringify(ls));
    assert.equal(ls.title, undefined, JSON.stringify(ls));
    assert.ok(!JSON.stringify(ls).includes("/locked"), JSON.stringify(ls));
  }
  await call("close_tab", { targetId: locked, force: true });
});

test("AG-CR-022: fill_form refuses sensitive, ambiguous and hidden fields and fills a normal one", async () => {
  const tab = await open("/form");
  const r = await call("fill_form", { targetId: tab, fields: [
    { label: "Name", value: "Kai" },
    { label: "Email", value: "a@example.com" },
    { selector: "#hid", value: "x" },
  ] });
  assert.equal(r.isError, false, r.text);
  const f = r.json.fields ?? r.json.results;
  assert.ok(Array.isArray(f), r.text);
  assert.equal(f[0].status, "set", JSON.stringify(f[0]));
  assert.equal(f[1].status, "rejected", JSON.stringify(f[1]));
  assert.equal((f[1].matches ?? []).length, 2, JSON.stringify(f[1]));
  assert.equal(f[2].status, "rejected", JSON.stringify(f[2]));
  assert.match(String(f[2].reason), /hidden/);
  const vals = await evaluate(tab, "({ n: document.getElementById('n').value, e1: document.getElementById('e1').value, e2: document.getElementById('e2').value, hid: document.getElementById('hid').value })");
  assert.deepEqual(vals, { n: "Kai", e1: "", e2: "", hid: "" });
  await call("close_tab", { targetId: tab });

  // Sensitive fields lock the tab, so fill_form is refused by the privacy stand-off before any field is touched.
  const sens = await open("/sensitive");
  const sr = await call("fill_form", { targetId: sens, fields: [{ selector: "#otp", value: "123456" }, { selector: "#card", value: "4111111111111111" }] });
  assert.equal(sr.isError, true, sr.text);
  assert.match(sr.text, /Privacy stand-off/);
  assert.ok(!sr.text.includes("123456") && !sr.text.includes("4111111111111111"), sr.text);
  await call("close_tab", { targetId: sens, force: true });
});

test("AG-CR-025: handle_dialog refuses prompt text when the prompt asks for a password", async () => {
  const tab = await open("/prompt");
  await call("evaluate_page", { targetId: tab, expression: "setTimeout(() => document.getElementById('b').click(), 0); true" }).catch(() => undefined);
  let d: any;
  for (let i = 0; i < 30; i++) { d = await call("handle_dialog", { targetId: tab }); if (d.json?.dialogOpen) break; await sleep(200); }
  assert.ok(d.json?.dialogOpen, d.text);
  const a = await call("handle_dialog", { targetId: tab, action: "accept", promptText: "hunter2" });
  assert.equal(a.json?.refused, true, a.text);
  assert.equal(a.json?.handled, false);
  await call("handle_dialog", { targetId: tab, action: "dismiss" });
  await sleep(300);
  assert.notEqual(await evaluate(tab, "window.answer"), "hunter2");
  await call("evaluate_page", { targetId: tab, expression: "setTimeout(() => document.getElementById('c').click(), 0); true" }).catch(() => undefined);
  for (let i = 0; i < 30; i++) { d = await call("handle_dialog", { targetId: tab }); if (d.json?.dialogOpen) break; await sleep(200); }
  const b = await call("handle_dialog", { targetId: tab, action: "accept", promptText: "Sam" });
  assert.equal(b.json?.handled, true, b.text);
  await sleep(300);
  assert.equal(await evaluate(tab, "window.answer2"), "Sam");
  await call("close_tab", { targetId: tab });
});

test("AG-CR-025: upload_file refuses a symbolic link inside the uploads folder that points outside it", async () => {
  const up = path.join(profileDir, "companion-uploads");
  fs.mkdirSync(up, { recursive: true });
  const outside = path.join(profileDir, "outside-secret.txt");
  fs.writeFileSync(outside, "outside");
  fs.writeFileSync(path.join(up, "ok.txt"), "ok");
  try { fs.unlinkSync(path.join(up, "link.txt")); } catch { /* none */ }
  fs.symlinkSync(outside, path.join(up, "link.txt"));
  const tab = await open("/plain");
  await call("evaluate_page", { targetId: tab, expression: "document.body.innerHTML = '<input type=file id=f>'; true" });
  const ok = await call("upload_file", { targetId: tab, selector: "#f", files: [path.join(up, "ok.txt")] });
  assert.equal(ok.isError, false, ok.text);
  const bad = await call("upload_file", { targetId: tab, selector: "#f", files: [path.join(up, "link.txt")] });
  assert.equal(bad.isError, true, bad.text);
  assert.match(bad.text, /outside the allowed upload folders/);
  await call("close_tab", { targetId: tab });
});

test("AG-CR-026: a payment frame inserted 5 s after load locks the whole tab", async () => {
  const tab = await open("/late");
  const before = await call("extract_page", { targetId: tab });
  assert.equal(before.isError, false, before.text);
  await sleep(6500);
  const shot = await call("screenshot_tab", { targetId: tab });
  assert.equal(shot.isError, true, "screenshot refused while locked: " + shot.text);
  const ex = await call("extract_page", { targetId: tab });
  assert.equal(ex.isError, true, ex.text);
  await call("close_tab", { targetId: tab, force: true });
});

test("AG-CR-021: the handover banner clears by itself after the agent disconnects", async () => {
  const tab = await open("/plain");
  const s = await call("set_handover", { targetId: tab, state: "your_turn", message: "Please review" });
  assert.equal(s.isError, false, s.text);
  assert.equal(await evaluate(tab, "Boolean(document.getElementById('__bcm_handover'))"), true);
  // Disconnect the agent: closing the MCP stdio connection ends the companion process.
  await client.close();
  await sleep(11000);
  await startMcp({ BCM_RECORDING_MAX_BYTES: "1048576" });
  const v = await evaluate(tab, "Boolean(document.getElementById('__bcm_handover'))");
  assert.equal(v, false, "banner should be gone after disconnect");
  await call("close_tab", { targetId: tab });
});

test("AG-CR-027: recording stops at the size cap", async () => {
  const tab = await open("/rec");
  const s = await call("recording", { targetId: tab, action: "start", intervalMs: 250, maxSeconds: 60 });
  assert.equal(s.isError, false, s.text);
  let st: any;
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    st = await call("recording", { targetId: tab, action: "status" });
    if (st.json?.recording === false) break;
  }
  if (st.json?.recording) st = await call("recording", { targetId: tab, action: "stop" });
  const dir = st.json?.dir ?? s.json.dir;
  const bytes = fs.readdirSync(dir).reduce((n, f) => n + fs.statSync(path.join(dir, f)).size, 0);
  assert.ok(bytes <= 1048576, "recording stayed within the 1 MiB cap: " + bytes + " " + JSON.stringify(st.json));
  await call("close_tab", { targetId: tab });
});
