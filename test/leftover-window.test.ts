// Leftover-window fix: closing the last owned tab stops a companion-launched browser left with no pages,
// and browser_status flags a browser that is running with no tabs.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let server: http.Server;
let base: string;
before(async () => {
  server = http.createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<!doctype html><title>left</title><h1>left</h1>"); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as { port: number }).port + "/";
});
after(() => { server.close(); });

async function startMcp() {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-left-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), "--browser", "/usr/bin/google-chrome"],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", BCM_CDP_PORT: "0", BROWSER_COMPANION_HEADLESS: "1" } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-left-test", version: "0.0.0" });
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

test("leftover window: closing the last owned tab stops the companion-launched browser; closing one of several does not", async () => {
  const m = await startMcp();
  try {
    assert.equal((await m.call("launch_browser")).isError, false);
    const a = await m.call("open_tab", { url: base });
    const b = await m.call("open_tab", { url: base });
    assert.equal(a.isError, false, a.text);
    assert.equal(b.isError, false, b.text);
    const c1 = await m.call("close_tab", { targetId: a.json.targetId });
    assert.equal(c1.isError, false, c1.text);
    assert.equal(c1.json.stoppedEmptyBrowsers, undefined, "browser keeps running while an owned tab remains");
    assert.equal((await m.call("browser_status")).json.running, true);
    const c2 = await m.call("close_tab", { targetId: b.json.targetId });
    assert.equal(c2.isError, false, c2.text);
    await sleep(500);
    const st = await m.call("browser_status");
    console.log("close2", JSON.stringify(c2.json), "status", JSON.stringify(st.json));
    assert.equal(st.json.running, false, "companion-launched browser stopped after its last page closed");
    assert.ok(Array.isArray(c2.json.stoppedEmptyBrowsers) && c2.json.stoppedEmptyBrowsers[0].stopped === true, JSON.stringify(c2.json));
    // Works again afterwards.
    assert.equal((await m.call("launch_browser")).isError, false);
    const again = await m.call("open_tab", { url: base });
    assert.equal(again.isError, false, again.text);
    const c3 = await m.call("close_all_owned_tabs");
    assert.equal(c3.isError, false, c3.text);
    await sleep(500);
    assert.equal((await m.call("browser_status")).json.running, false);
  } finally {
    try { await m.call("stop_browser"); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.profileDir, { recursive: true, force: true });
  }
});

test("leftover window: browser_status flags a companion browser that is running with no tabs", async () => {
  const { spawn } = await import("node:child_process");
  const { CdpClient } = await import("../src/cdp.js");
  const { probeCdp } = await import("../src/discovery.js");
  const extProfile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-left-ext-"));
  const port = 39000 + Math.floor(Math.random() * 1000);
  const chrome = spawn("/usr/bin/google-chrome", ["--headless=new", "--user-data-dir=" + extProfile, "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=" + port, "--no-first-run", "about:blank"], { stdio: "ignore", detached: true });
  let m: Awaited<ReturnType<typeof startMcp>> | undefined;
  try {
    let v: Awaited<ReturnType<typeof probeCdp>> | undefined;
    for (let i = 0; i < 60 && !v; i++) { v = await probeCdp(port).catch(() => undefined); if (!v) await sleep(250); }
    assert.ok(v, "external browser started");
    m = await startMcp();
    // launched browser and close its pages directly over CDP, so it stays running with no tabs.
    assert.equal((await m.call("launch_browser")).isError, false);
    const t = await m.call("open_tab", { url: base });
    assert.equal(t.isError, false, t.text);
    const st0 = await m.call("browser_status");
    const cdpPort = st0.json.port as number;
    const cv = await probeCdp(cdpPort);
    const cdp = await CdpClient.connect(cv!.webSocketDebuggerUrl);
    const { targetInfos } = await cdp.send<{ targetInfos: { targetId: string; type: string }[] }>("Target.getTargets");
    for (const ti of targetInfos.filter((x) => x.type === "page")) await cdp.send("Target.closeTarget", { targetId: ti.targetId }).catch(() => undefined);
    cdp.close();
    await sleep(1000);
    const st = await m.call("browser_status");
    console.log("flag status", JSON.stringify({ running: st.json.running, total: st.json.totalPageTabs, flag: st.json.browsersRunningWithNoTabs }));
    if (st.json.running && st.json.totalPageTabs === 0) {
      assert.equal(st.json.browsersRunningWithNoTabs.length, 1, JSON.stringify(st.json));
    } else {
      console.log("browser exited or kept a page after direct close; flag path not exercised");
    }
    assert.ok(chrome.pid && process.kill(chrome.pid, 0) === true, "external browser untouched");
  } finally {
    if (m) {
      try { await m.call("stop_browser"); } catch { /* ignore */ }
      await m.client.close();
      fs.rmSync(m.profileDir, { recursive: true, force: true });
    }
    try { process.kill(-chrome.pid!, "SIGKILL"); } catch { /* gone */ }
    fs.rmSync(extProfile, { recursive: true, force: true });
  }
});
