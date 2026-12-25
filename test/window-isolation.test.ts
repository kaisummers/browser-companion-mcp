// Window isolation default: open_tab opens a new bot-owned window unless --tack / tack is opted in,
// extra tabs may join only a window owned by the calling agent, and the result says whether the open was confirmed.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AddressInfo } from "node:net";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { CdpClient } from "../src/cdp.js";
import { probeCdp } from "../src/discovery.js";
import { loadConfig, parseArgs } from "../src/config.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let server: http.Server;
let base: string;

interface Mcp { client: Client; profileDir: string; call: (n: string, a?: Record<string, unknown>) => Promise<{ isError: boolean; text: string; json: any }> }

async function startMcp(extraEnv: Record<string, string> = {}, name = "grok-bot-test"): Promise<Mcp> {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-winiso-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp")],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BCM_CDP_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BCM_TACK: "", ...extraEnv } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name, version: "0.0.0" });
  await client.connect(transport);
  const call = async (n: string, a: Record<string, unknown> = {}) => {
    const r = (await client.callTool({ name: n, arguments: a }, undefined, { timeout: 60000 })) as any;
    const text = (r.content ?? []).filter((c: any) => c.type === "text").map((c: any) => c.text).join("\n");
    let json: any;
    try { json = JSON.parse(text); } catch { json = undefined; }
    return { isError: !!r.isError, text, json };
  };
  return { client, profileDir, call };
}

async function stopMcp(m: Mcp): Promise<void> {
  try { await m.call("stop_browser"); } catch { /* ignore */ }
  try { await m.client.close(); } catch { /* ignore */ }
  fs.rmSync(m.profileDir, { recursive: true, force: true });
}

/** Map of live page targetId -> CDP windowId, read straight from the browser. */
async function pageWindows(port: number): Promise<Map<string, string>> {
  const v = await probeCdp(port);
  const cdp = await CdpClient.connect(v!.webSocketDebuggerUrl);
  try {
    const { targetInfos } = await cdp.send<{ targetInfos: { targetId: string; type: string }[] }>("Target.getTargets");
    const out = new Map<string, string>();
    for (const t of targetInfos.filter((x) => x.type === "page")) {
      const w = await cdp.send<{ windowId: number }>("Browser.getWindowForTarget", { targetId: t.targetId }).catch(() => ({ windowId: -1 }));
      out.set(t.targetId, String(w.windowId));
    }
    return out;
  } finally {
    cdp.close();
  }
}

before(async () => {
  server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<title>" + req.url + "</title><h1>page</h1>");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as AddressInfo).port;
});

after(() => { server.close(); });

test("--tack flag and BCM_TACK env are off by default", () => {
  assert.equal(parseArgs([]).tack, undefined);
  assert.equal(parseArgs(["--tack"]).tack, true);
  assert.equal(loadConfig({}, {}).tack, false);
  assert.equal(loadConfig({}, { BCM_TACK: "1" }).tack, true);
  assert.equal(loadConfig({ tack: true }, {}).tack, true);
});

test("default isolation: every open_tab opens its own new window, background and priority alike, and reports a confirmed open", async () => {
  const m = await startMcp();
  try {
    const l = await m.call("launch_browser");
    assert.equal(l.isError, false, l.text);
    const port = l.json.port as number;
    const bg = await m.call("open_tab", { url: base + "/bg", focusMode: "background" });
    assert.equal(bg.isError, false, bg.text);
    const fg = await m.call("open_tab", { url: base + "/fg", focusMode: "foreground" });
    assert.equal(fg.isError, false, fg.text);
    const plain = await m.call("open_tab", { url: base + "/plain", newWindow: false });
    assert.equal(plain.isError, false, plain.text);
    for (const r of [bg, fg, plain]) {
      assert.equal(r.json.newWindow, true, "default open is a new window, even when newWindow:false is passed without --tack");
      assert.equal(r.json.opened, true, JSON.stringify(r.json));
      assert.equal(r.json.status, "opened");
      assert.equal(r.json.windowConfirmed, true);
      assert.equal(r.json.windowCreated, true);
      assert.equal(r.json.isolation, "isolated");
      assert.equal(r.json.tack, false);
      assert.equal(r.json.owner, "Grok");
      assert.ok(r.json.confirmedWindowId !== undefined);
    }
    assert.equal(bg.json.focusMode, "background");
    assert.equal(fg.json.focusMode, "foreground");
    const wins = await pageWindows(port);
    const ids = [bg, fg, plain].map((r) => wins.get(r.json.targetId));
    assert.equal(new Set(ids).size, 3, "each open is in its own window: " + ids.join(","));
    const opened = [bg, fg, plain].map((r) => r.json.targetId);
    for (const [tid, w] of wins) if (!opened.includes(tid)) assert.ok(!ids.includes(w), "no new tab shares a window with a pre-existing tab");
  } finally {
    await stopMcp(m);
  }
});

test("--tack opt-in: a plain open_tab adds a tab to the existing window, and the result says --tack was used", async () => {
  const m = await startMcp({ BCM_TACK: "1" });
  try {
    const l = await m.call("launch_browser");
    const port = l.json.port as number;
    const a = await m.call("open_tab", { url: base + "/t1" });
    const b = await m.call("open_tab", { url: base + "/t2" });
    assert.equal(a.isError || b.isError, false, a.text + b.text);
    assert.equal(a.json.newWindow, false);
    assert.equal(b.json.newWindow, false);
    assert.equal(b.json.tack, true);
    assert.equal(b.json.isolation, "tack");
    assert.equal(b.json.opened, true);
    const wins = await pageWindows(port);
    assert.equal(wins.get(a.json.targetId), wins.get(b.json.targetId), "with --tack plain opens share one window");
    const w = await m.call("open_tab", { url: base + "/t3", newWindow: true });
    assert.equal(w.json.newWindow, true);
    assert.notEqual(wins.get(a.json.targetId), (await pageWindows(port)).get(w.json.targetId), "newWindow:true still opens a separate window with --tack");
  } finally {
    await stopMcp(m);
  }
});

test("per-call tack:true opts in for one call only", async () => {
  const m = await startMcp();
  try {
    const l = await m.call("launch_browser");
    const port = l.json.port as number;
    const a = await m.call("open_tab", { url: base + "/p1" });
    const b = await m.call("open_tab", { url: base + "/p2", tack: true });
    const c = await m.call("open_tab", { url: base + "/p3" });
    assert.equal(b.json.tack, true);
    assert.equal(b.json.newWindow, false);
    assert.equal(c.json.tack, false);
    assert.equal(c.json.newWindow, true);
    const wins = await pageWindows(port);
    assert.notEqual(wins.get(a.json.targetId), wins.get(c.json.targetId));
    void b;
  } finally {
    await stopMcp(m);
  }
});

test("windowTargetId adds a tab only inside a window owned by the calling agent", async () => {
  const m = await startMcp();
  try {
    const l = await m.call("launch_browser");
    const port = l.json.port as number;
    const root = await m.call("open_tab", { url: base + "/root" });
    assert.equal(root.json.windowCreated, true);
    const joined = await m.call("open_tab", { url: base + "/second", windowTargetId: root.json.targetId });
    assert.equal(joined.isError, false, "windowTargetId must add the tab: " + joined.text);
    assert.equal(joined.json.newWindow, false);
    assert.equal(joined.json.opened, true);
    assert.equal(joined.json.windowCreated, false, "joining does not create a window");
    let wins = await pageWindows(port);
    assert.equal(wins.get(joined.json.targetId), wins.get(root.json.targetId), "joined tab is in the owned window");
    const joinedFg = await m.call("open_tab", { url: base + "/third", windowTargetId: joined.json.targetId, focusMode: "foreground" });
    assert.equal(joinedFg.isError, false, joinedFg.text);
    wins = await pageWindows(port);
    assert.equal(wins.get(joinedFg.json.targetId), wins.get(root.json.targetId), "priority join stays in the owned window");
    const winsUsed = new Set([root, joined, joinedFg].map((r) => wins.get(r.json.targetId)));
    assert.equal(winsUsed.size, 1);
    const tabCount = [...wins.values()].filter((w) => w === wins.get(root.json.targetId)).length;
    assert.equal(tabCount, 3, "the owned window holds the root tab and both joined tabs");
    const other = await m.call("open_tab", { url: base + "/other-agent", windowTargetId: root.json.targetId, agentName: "Claude" });
    assert.equal(other.isError, true, "another agent must not add tabs to this agent's window: " + other.text);
    assert.match(other.text, /owned by another agent/);
    const missing = await m.call("open_tab", { url: base + "/missing", windowTargetId: "NOT-OWNED" });
    assert.equal(missing.isError, true);
  } finally {
    await stopMcp(m);
  }
});

test("open result reports confirmation fields, and a stopped browser does not report an opened window", async () => {
  const m = await startMcp();
  try {
    await m.call("launch_browser");
    const ok = await m.call("open_tab", { url: base + "/ok" });
    assert.equal(ok.json.status, "opened");
    assert.equal(ok.json.opened, true);
    await m.call("stop_browser");
    await sleep(300);
    const bad = await m.call("open_tab", { url: base + "/after-stop" });
    if (!bad.isError) {
      assert.equal(bad.json.opened, false, "must not claim opened when no window was confirmed: " + bad.text);
    } else {
      assert.match(bad.text, /not running|launch_browser/);
    }
  } finally {
    await stopMcp(m);
  }
});
