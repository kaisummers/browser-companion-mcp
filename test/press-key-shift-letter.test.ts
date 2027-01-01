import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
// v0.4.1: press_key with Shift alone types the shifted character (shift+k types K) into a text field,
// while Ctrl, Alt or Meta held with or without Shift still type nothing, so ctrl+a keeps selecting all.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const HTML = "<!doctype html><html><head><meta charset='utf-8'><title>shift keys</title></head><body><input id='f' autofocus><script>" +
  "window.__log=[];for(const t of ['keydown','keyup'])document.addEventListener(t,(e)=>{window.__log.push({type:t,key:e.key,code:e.code,ctrl:e.ctrlKey,shift:e.shiftKey,alt:e.altKey,meta:e.metaKey});},true);" +
  "<\/script></body></html>";

let server: http.Server;
let base = "";
before(async () => {
  server = http.createServer((_q, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(HTML); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as { port: number }).port + "/";
});
after(() => { server.close(); });

type Key_event = { type: string; key: string; code: string; ctrl: boolean; shift: boolean; alt: boolean; meta: boolean };
type Field_state = { value: string; start: number; end: number; keys: Key_event[] };

async function start_mcp(args: string[]) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-shift-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--allowed-browsers", "all", ...args],
    env: { ...process.env, HOME: home, XDG_DATA_HOME: path.join(home, ".local", "share"), BROWSER_COMPANION_PROFILE_DIR: path.join(home, "profile"), BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-shift-test", version: "0.0.0" });
  await client.connect(transport);
  const call = async (n: string, a: Record<string, unknown> = {}) => {
    const r = (await client.callTool({ name: n, arguments: a }, undefined, { timeout: 60000 })) as any;
    const text = (r.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
    let json: any;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { isError: !!r.isError, text, json };
  };
  return { client, home, call };
}

async function exercise(m: Awaited<ReturnType<typeof start_mcp>>, browser: string) {
  const l = await m.call("launch_browser", { browser });
  assert.equal(l.isError, false, l.text);
  const t = await m.call("open_tab", { url: base, browser });
  assert.equal(t.isError, false, t.text);
  const id = t.json.targetId as string;
  const value_of = async (expr: string) => {
    const e = await m.call("evaluate_page", { targetId: id, expression: expr });
    const v = e.json?.value ?? e.json?.result ?? e.text;
    return typeof v === "string" ? v : JSON.stringify(v);
  };
  // Reset the field to "hello world" with the caret at the end, press the keys in order, then read the field.
  const press = async (steps: Array<[string, string[]]>): Promise<Field_state> => {
    await value_of("(() => { const f = document.getElementById('f'); f.value = 'hello world'; f.focus(); f.setSelectionRange(11, 11); window.__log = []; return true; })()");
    for (const [key, modifiers] of steps) {
      const p = await m.call("press_key", { targetId: id, key, modifiers });
      assert.equal(p.isError, false, p.text);
    }
    await new Promise((r) => setTimeout(r, 150));
    return JSON.parse(await value_of("JSON.stringify((() => { const f = document.getElementById('f'); return { value: f.value, start: f.selectionStart, end: f.selectionEnd, keys: window.__log }; })())"));
  };
  const keydowns = (s: Field_state) => s.keys.filter((e) => e.type === "keydown");

  const shift_k = await press([["k", ["shift"]]]);
  assert.equal(shift_k.value, "hello worldK", browser + " shift+k types K: " + JSON.stringify(shift_k));
  assert.ok(keydowns(shift_k).some((e) => e.key.toLowerCase() === "k" && e.shift && !e.ctrl), browser + " shift+k keydown has Shift held: " + JSON.stringify(shift_k.keys));

  const shift_upper_k = await press([["K", ["Shift"]]]);
  assert.equal(shift_upper_k.value, "hello worldK", browser + " shift with uppercase K types K: " + JSON.stringify(shift_upper_k));

  const symbols = await press([["1", ["shift"]], ["/", ["shift"]], ["a", []]]);
  assert.equal(symbols.value, "hello world!?a", browser + " shift+1 types !, shift+/ types ?, plain a unchanged: " + JSON.stringify(symbols));

  const shift_space = await press([["Space", ["shift"]]]);
  assert.equal(shift_space.value, "hello world ", browser + " shift+Space types a space: " + JSON.stringify(shift_space));

  const ctrl_a = await press([["a", ["ctrl"]]]);
  assert.deepEqual({ value: ctrl_a.value, start: ctrl_a.start, end: ctrl_a.end }, { value: "hello world", start: 0, end: 11 }, browser + " ctrl+a selects all and types nothing: " + JSON.stringify(ctrl_a));

  const ctrl_shift_k = await press([["k", ["ctrl", "shift"]]]);
  assert.equal(ctrl_shift_k.value, "hello world", browser + " ctrl+shift+k types nothing: " + JSON.stringify(ctrl_shift_k));
}

test("v0.4.1 Chromium: press_key shift+letter types the uppercase letter; ctrl+a unchanged", async () => {
  const m = await start_mcp(["--browser", "/usr/bin/google-chrome"]);
  try { await exercise(m, "chrome"); } finally {
    try { await m.call("stop_browser", { browser: "chrome" }); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.home, { recursive: true, force: true });
  }
});

function find_firefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  const on_path = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((d) => path.join(d, "firefox"));
  const beside = path.resolve(ROOT, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) => fs.existsSync(f));
}
const firefox_bin = find_firefox();
test("v0.4.1 Firefox BiDi: press_key shift+letter types the uppercase letter; ctrl+a unchanged", { skip: !firefox_bin && "Firefox not installed" }, async () => {
  const m = await start_mcp(["--browser", firefox_bin!]);
  try { await exercise(m, "firefox"); } finally {
    try { await m.call("stop_browser", { browser: "firefox" }); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.home, { recursive: true, force: true });
  }
});
