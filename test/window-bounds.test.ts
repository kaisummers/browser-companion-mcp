import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
// AG-REQ-005: set_window_bounds maximises, sizes and fullscreens the window of an owned tab (CDP and Firefox BiDi).
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { fileURLToPath } from "node:url";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let server: http.Server;
let base: string;
before(async () => {
  server = http.createServer((_req, res) => { res.writeHead(200, { "content-type": "text/html" }); res.end("<!doctype html><title>bounds</title><h1>bounds</h1>"); });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  base = "http://127.0.0.1:" + (server.address() as { port: number }).port + "/";
});
after(() => { server.close(); });

async function startMcp(args: string[], env: Record<string, string>) {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-bounds-"));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(ROOT, "bin", "browser-companion-mcp"), ...args],
    env: { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir, BROWSER_COMPANION_PORT: "0", ...env } as Record<string, string>,
    stderr: "pipe",
  });
  const client = new Client({ name: "bcm-bounds-test", version: "0.0.0" });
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

async function exercise(m: Awaited<ReturnType<typeof startMcp>>, label: string) {
  const l = await m.call("launch_browser");
  assert.equal(l.isError, false, l.text);
  const t = await m.call("open_tab", { url: base, focusMode: "foreground" });
  assert.equal(t.isError, false, t.text);
  const id = t.json.targetId;
  const sized = await m.call("set_window_bounds", { targetId: id, width: 900, height: 650 });
  assert.equal(sized.isError, false, sized.text);
  console.log(label, "sized", JSON.stringify(sized.json.bounds));
  assert.ok(Math.abs(sized.json.bounds.width - 900) <= 20, label + " width " + sized.json.bounds.width);
  assert.ok(Math.abs(sized.json.bounds.height - 650) <= 40, label + " height " + sized.json.bounds.height);
  const max = await m.call("set_window_bounds", { targetId: id, windowState: "maximized" });
  assert.equal(max.isError, false, max.text);
  console.log(label, "maximized", JSON.stringify(max.json.bounds), max.json.applied);
  assert.equal(max.json.bounds.windowState, "maximized", label + " maximized");
  const full = await m.call("set_window_bounds", { targetId: id, windowState: "fullscreen" });
  assert.equal(full.isError, false, full.text);
  console.log(label, "fullscreen", JSON.stringify(full.json.bounds), full.json.applied);
  assert.equal(full.json.bounds.windowState, "fullscreen", label + " fullscreen");
  const back = await m.call("set_window_bounds", { targetId: id, windowState: "normal", });
  assert.equal(back.isError, false, back.text);
  const again = await m.call("set_window_bounds", { targetId: id, width: 800, height: 600 });
  assert.equal(again.isError, false, again.text);
  assert.ok(Math.abs(again.json.bounds.width - 800) <= 20, label + " width after restore " + again.json.bounds.width);
  const bad = await m.call("set_window_bounds", { targetId: id, width: 800 });
  assert.equal(bad.isError, true, "width without height is refused");
  const opened = await m.call("open_tab", { url: base, width: 700, height: 500 });
  assert.equal(opened.isError, false, opened.text);
  assert.equal(opened.json.windowBounds?.applied, true, JSON.stringify(opened.json.windowBounds));
  assert.ok(Math.abs(opened.json.windowBounds.bounds.width - 700) <= 20, label + " open_tab width");
  assert.equal(opened.json.newWindow, true, "default isolation still opens a new window");
}

test("AG-REQ-005 CDP: set_window_bounds sizes, maximises and fullscreens an owned window; open_tab accepts width/height", async () => {
  const m = await startMcp(["--browser", "/usr/bin/google-chrome"], { BROWSER_COMPANION_HEADLESS: "0" });
  try { await exercise(m, "chrome"); } finally {
    try { await m.call("stop_browser"); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.profileDir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([m.profileDir]);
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
test("AG-REQ-005 Firefox BiDi: set_window_bounds sizes, maximises and fullscreens an owned window", { skip: !FF && "Firefox not installed" }, async () => {
  const m = await startMcp(["--browser", FF!], { BROWSER_COMPANION_HEADLESS: "0" });
  try { await exercise(m, "firefox"); } finally {
    try { await m.call("stop_browser"); } catch { /* ignore */ }
    await m.client.close();
    fs.rmSync(m.profileDir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([m.profileDir]);
  }
});
