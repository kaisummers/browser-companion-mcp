import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { AddressInfo } from "node:net";
import { CdpClient } from "../src/cdp.js";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { findBrowserBinary } from "../src/discovery.js";

test("AG-INC-024 (unit): PipeCdpClient speaks NUL-delimited JSON-RPC over fds 3/4, handles chunked frames and events", async () => {
  const toBrowser = new PassThrough();
  const fromBrowser = new PassThrough();
  const client = CdpClient.fromPipe(toBrowser, fromBrowser);
  assert.equal(client.transport, "pipe");

  const received: any[] = [];
  let buf = "";
  toBrowser.on("data", (chunk: Buffer) => {
    buf += chunk.toString("utf8");
    const parts = buf.split("\0");
    buf = parts.pop()!;
    for (const p of parts) {
      const msg = JSON.parse(p);
      received.push(msg);
      // Reply in two chunks to verify partial-frame buffering
      const reply = JSON.stringify({ id: msg.id, result: { product: "MockChrome/1.0", echo: msg.params } }) + "\0";
      fromBrowser.write(reply.slice(0, 12));
      fromBrowser.write(reply.slice(12));
    }
  });

  const events: any[] = [];
  client.onEvent((method, params, sessionId) => events.push({ method, params, sessionId }));

  const res = await client.send("Browser.getVersion", { a: 1 });
  assert.equal(res.product, "MockChrome/1.0");
  assert.deepEqual(res.echo, { a: 1 });
  assert.equal(received[0].method, "Browser.getVersion");

  fromBrowser.write(JSON.stringify({ method: "Target.targetCreated", params: { targetId: "T1" }, sessionId: "S1" }) + "\0");
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(events.length, 1);
  assert.equal(events[0].method, "Target.targetCreated");
  assert.equal(events[0].sessionId, "S1");

  client.close();
  assert.equal(client.isClosed, true);
  await assert.rejects(() => client.send("Browser.getVersion"), /closed/i);
});

let hasChrome = false;
try { findBrowserBinary("/usr/bin/google-chrome"); hasChrome = true; } catch { hasChrome = false; }

test("AG-INC-024 (live Chrome E2E): default Chromium launch uses --remote-debugging-pipe with ZERO TCP debugging port", { skip: !hasChrome && "Chrome not installed", timeout: 60_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-pipe-e2e-"));
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head><title>Pipe E2E</title></head><body><h1>Hello over CDP pipe</h1></body></html>");
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  // Note: NO cdpPort / BCM_CDP_PORT -> defaults to --remote-debugging-pipe!
  const cfg = loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {});
  const comp = new Companion(cfg);

  try {
    const launched = await comp.launch({ headless: true });
    assert.equal(launched.launched, true);
    assert.equal(launched.transport, "pipe", "Chromium must default to pipe transport");
    assert.equal(launched.port, 0, "pipe mode must not bind a TCP port");
    assert.equal(launched.cdpHost, null);
    assert.equal(launched.companionId, comp.companion_id);

    const pid = launched.pid as number;
    assert.ok(pid > 0);
    if (process.platform === "linux") {
      const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").join(" ");
      assert.ok(cmdline.includes("--remote-debugging-pipe"), "browser must be launched with --remote-debugging-pipe");
      assert.ok(!cmdline.includes("--remote-debugging-port"), "browser must NOT have --remote-debugging-port");
    }

    const st = await comp.status();
    assert.equal(st.running, true);
    assert.equal(st.transport, "pipe");
    assert.equal(st.companionId, comp.companion_id);

    const tab = (await comp.openTab({ url: baseUrl, tag: "pipe-test" })) as any;
    assert.ok(tab.targetId);

    const page = (await comp.extractPage(tab.targetId, {})) as any;
    assert.equal(page.title, "Pipe E2E");
    assert.ok(String(page.text).includes("Hello over CDP pipe"));

    // AG-INC-025 via live screenshot_tab: valid relative path saves in <profileDir>/screenshots, traversal refused
    const shot = await comp.screenshot(tab.targetId, { savePath: "pipe-shot.png" });
    assert.equal(shot.meta.savedTo, path.join(fs.realpathSync(path.join(dir, "screenshots")), "pipe-shot.png"));
    assert.ok(fs.existsSync(shot.meta.savedTo as string));
    await assert.rejects(() => comp.screenshot(tab.targetId, { savePath: "../escape.png" }), /outside the companion screenshots folder/i);

    const stopped = (await comp.stop()) as any;
    assert.equal(stopped.stopped, true);
    await new Promise((r) => setTimeout(r, 400));
    let stillAlive = true;
    try { process.kill(pid, 0); } catch { stillAlive = false; }
    assert.equal(stillAlive, false, "pipe-mode browser must exit cleanly on stop_browser");
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
