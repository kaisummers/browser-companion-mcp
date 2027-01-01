import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
// AG-INC-016: press_key with modifiers (Ctrl, Shift, Alt, Meta) must reach the page's keydown/keyup handlers
// with the right modifier flags, key and code, on Chromium-family browsers (CDP) and Firefox (BiDi). Plain keys unchanged.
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
const HTML = "<!doctype html><html><head><meta charset='utf-8'><title>keys</title></head><body><input id='f' autofocus><script>" +
  "window.__log=[];for(const t of ['keydown','keyup'])document.addEventListener(t,(e)=>{window.__log.push({type:t,key:e.key,code:e.code,ctrl:e.ctrlKey,shift:e.shiftKey,alt:e.altKey,meta:e.metaKey});if(e.key==='Tab')e.preventDefault();},true);" +
  "<\/script></body></html>";

let server: http.Server;
let base = "";
before(async () => {
  server = http.createServer((_q, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end(HTML); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as { port: number }).port + "/";
});
after(() => { server.close(); });

type Ev = { type: string; key: string; code: string; ctrl: boolean; shift: boolean; alt: boolean; meta: boolean };

async function startMcp(args: string[]) {
  // Own HOME so a Firefox profile is never redirected into the shared ~/browser-companion-mcp folder.
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-keys-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--allowed-browsers", "all", ...args],
    env: { ...process.env, HOME: home, XDG_DATA_HOME: path.join(home, ".local", "share"), BROWSER_COMPANION_PROFILE_DIR: path.join(home, "profile"), BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-keys-test", version: "0.0.0" });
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

async function exercise(m: Awaited<ReturnType<typeof startMcp>>, browser: string) {
  const l = await m.call("launch_browser", { browser });
  assert.equal(l.isError, false, l.text);
  const t = await m.call("open_tab", { url: base, browser });
  assert.equal(t.isError, false, t.text);
  const id = t.json.targetId as string;
  const log = async (key: string, modifiers: string[]): Promise<Ev[]> => {
    await m.call("evaluate_page", { targetId: id, expression: "window.__log=[]; document.getElementById('f').focus(); true" });
    const p = await m.call("press_key", { targetId: id, key, modifiers });
    assert.equal(p.isError, false, p.text);
    await new Promise((r) => setTimeout(r, 150));
    const e = await m.call("evaluate_page", { targetId: id, expression: "JSON.stringify(window.__log)" });
    const v = e.json?.value ?? e.json?.result ?? e.text;
    return JSON.parse(typeof v === "string" ? v : JSON.stringify(v));
  };
  const main = (evs: Ev[], type: string, key: string) => {
    const hit = evs.find((e) => e.type === type && e.key.toLowerCase() === key.toLowerCase());
    assert.ok(hit, type + " for " + key + " missing: " + JSON.stringify(evs));
    return hit!;
  };
  const combos: Array<[string, string, string[], Partial<Ev>, string]> = [
    ["Ctrl+Shift+K", "K", ["ctrl", "shift"], { ctrl: true, shift: true, alt: false, meta: false }, "KeyK"],
    ["Control+Shift+K", "K", ["Control", "Shift"], { ctrl: true, shift: true, alt: false, meta: false }, "KeyK"],
    ["Alt+ArrowDown", "ArrowDown", ["alt"], { ctrl: false, shift: false, alt: true, meta: false }, "ArrowDown"],
    ["Shift+Tab", "Tab", ["shift"], { ctrl: false, shift: true, alt: false, meta: false }, "Tab"],
    ["Meta+A", "a", ["meta"], { ctrl: false, shift: false, alt: false, meta: true }, "KeyA"],
  ];
  for (const [label, key, mods, flags, code] of combos) {
    const evs = await log(key, mods);
    for (const type of ["keydown", "keyup"]) {
      const e = main(evs, type, key);
      assert.deepEqual({ ctrl: e.ctrl, shift: e.shift, alt: e.alt, meta: e.meta }, flags, browser + " " + label + " " + type + " flags: " + JSON.stringify(evs));
      assert.equal(e.code, code, browser + " " + label + " " + type + " code: " + JSON.stringify(evs));
    }
  }
  const plains: Array<[string, string, string]> = [["k", "k", "KeyK"], ["Enter", "Enter", browser === "firefox" ? "NumpadEnter" : "Enter"], ["Tab", "Tab", "Tab"], ["ArrowDown", "ArrowDown", "ArrowDown"]];
  for (const [key, evKey, code] of plains) {
    const evs = await log(key, []);
    for (const type of ["keydown", "keyup"]) {
      const e = main(evs, type, evKey);
      assert.deepEqual({ ctrl: e.ctrl, shift: e.shift, alt: e.alt, meta: e.meta }, { ctrl: false, shift: false, alt: false, meta: false }, browser + " plain " + key + " " + type);
      assert.equal(e.key, evKey, browser + " plain " + key + " key");
      assert.equal(e.code, code, browser + " plain " + key + " code");
    }
  }
}

test("AG-INC-016 Chromium: press_key modifiers reach the page; plain keys unchanged", async () => {
  const m = await startMcp(["--browser", "/usr/bin/google-chrome"]);
  try { await exercise(m, "chrome"); } finally {
    try { await m.call("stop_browser", { browser: "chrome" }); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.home, { recursive: true, force: true });
  }
});

// Firefox for the BiDi check: BCM_TEST_FIREFOX if set, else a system firefox on PATH or in a usual location.
// No absolute install path, so the test also runs (or skips cleanly) on another machine or checkout.
function findFirefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  const onPath = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((d) => path.join(d, "firefox"));
  // Last resort: a Firefox unpacked beside the checkouts' parent folder (kept so this machine still runs the BiDi checks).
  const beside = path.resolve(ROOT, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...onPath, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) => fs.existsSync(f));
}
const FF = findFirefox();
const ffInstalled = !!FF;
test("AG-INC-016 Firefox BiDi: press_key modifiers reach the page; plain keys unchanged", { skip: !ffInstalled && "Firefox not installed" }, async () => {
  const m = await startMcp(["--browser", FF!]);
  try { await exercise(m, "firefox"); } finally {
    try { await m.call("stop_browser", { browser: "firefox" }); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.home, { recursive: true, force: true });
  }
});
