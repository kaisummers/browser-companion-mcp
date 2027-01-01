// Relay displacement (close 4003 "Replaced by newer companion session"): the displaced companion
// reconnects only once the relay reports that no companion is connected, and never takes the slot
// back from a companion that is still connected. A 4003 without that reason stays permanent.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import type { Socket } from "node:net";
import { loadConfig } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let profileDir: string;
before(() => { profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-displace-")); });
after(() => { fs.rmSync(profileDir, { recursive: true, force: true }); });

interface Conn { id: number; close: (code: number, reason: string) => void; open: boolean }

/**
 * Mock relay with the real relay's rule: one companion per key; a new companion connection
 * closes the previous one with 4003 "Replaced by newer companion session".
 * GET <path>/status returns 200 while a companion is connected, otherwise 503 COMPANION_OFFLINE.
 */
async function createRelay() {
  const conns: Conn[] = [];
  let current: Conn | undefined;
  let nextId = 1;
  let statusCalls = 0;
  const sockets = new Set<Socket>();
  const evictions: number[] = [];
  const srv = http.createServer((req, res) => {
    if (req.url?.endsWith("/status")) {
      statusCalls++;
      if (current?.open) { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ connected: true })); }
      else { res.writeHead(503, { "content-type": "application/json" }); res.end(JSON.stringify({ code: "COMPANION_OFFLINE" })); }
      return;
    }
    res.writeHead(426); res.end();
  });
  const frame = (opcode: number, payload: Buffer) => {
    const h = Buffer.alloc(2); h[0] = 0x80 | opcode; h[1] = payload.length; return Buffer.concat([h, payload]);
  };
  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    const accept = crypto.createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    s.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: " + RELAY_SUBPROTOCOL, "", ""].join("\r\n"));
    const conn: Conn = {
      id: nextId++,
      open: true,
      close(code, reason) {
        if (!conn.open) return;
        conn.open = false;
        const r = Buffer.from(reason);
        const p = Buffer.alloc(2 + r.length); p.writeUInt16BE(code, 0); r.copy(p, 2);
        try { s.write(frame(0x8, p)); s.end(); } catch { /* gone */ }
        if (current === conn) current = undefined;
      },
    };
    if (current?.open) { evictions.push(current.id); current.close(4003, "Replaced by newer companion session"); }
    current = conn;
    conns.push(conn);
    s.on("data", (chunk: Buffer) => {
      if ((chunk[0] & 0x0f) === 0x8) { conn.open = false; if (current === conn) current = undefined; }
    });
    s.on("close", () => { conn.open = false; if (current === conn) current = undefined; sockets.delete(s); });
    s.on("error", () => {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  return {
    url: "ws://127.0.0.1:" + port + "/relay",
    conns,
    evictions,
    get current() { return current; },
    get statusCalls() { return statusCalls; },
    async close() { for (const s of sockets) s.destroy(); await new Promise<void>((r) => srv.close(() => r())); },
  };
}

test("4003 replaced: displaced companion waits while another companion is connected, then reconnects once the relay is offline", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  let permanent = 0;
  const a = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: () => {}, onPermanentClose: () => { permanent++; } });
  try {
    await a.waitForOpen();
    assert.equal(relay.conns.length, 1);
    // A second companion-role connection takes the slot and displaces A.
    const b = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key", takeover: true, e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: () => {}, onPermanentClose: () => { permanent++; } });
    try {
      await b.waitForOpen();
      await sleep(500);
      assert.equal(relay.conns.length, 2, "A was displaced");
      const bId = relay.current?.id;
      // While B stays connected, A must not reconnect (which would displace B and start a loop).
      await sleep(12000);
      assert.equal(relay.conns.length, 2, "A did not reconnect while B holds the slot; connections=" + relay.conns.length);
      assert.equal(relay.current?.id, bId, "B still holds the slot");
      assert.equal(permanent, 0, "displacement is not treated as permanent");
      assert.ok(relay.statusCalls >= 1, "A checked the relay status over HTTP");
      assert.equal(a.connected, false);
    } finally {
      await b.close();
    }
    // B has left: the relay reports offline and A reconnects.
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline && relay.conns.length < 3) await sleep(200);
    assert.equal(relay.conns.length, 3, "A reconnected after the slot became free");
    await sleep(300);
    assert.equal(a.connected, true);
    assert.equal(relay.current?.id, 3);
  } finally {
    await a.close();
    await relay.close();
  }
});

test("4003 without a replaced reason stays permanent and does not reconnect", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  let permanentCode: number | undefined;
  const a = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: () => {}, onPermanentClose: (code) => { permanentCode = code; } });
  try {
    await a.waitForOpen();
    relay.conns[0].close(4003, "Forbidden");
    await sleep(7000);
    assert.equal(relay.conns.length, 1, "no reconnect after a non-replacement 4003");
    assert.equal(permanentCode, 4003);
    assert.equal(a.permanentCloseCode, 4003);
  } finally {
    await a.close();
    await relay.close();
  }
});

test("two companions with the fix do not keep displacing each other", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  const opts = { relayUrl: relay.url, token: "test-key", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: () => {} };
  const a = await startRelayClient(cfg, opts);
  let b: Awaited<ReturnType<typeof startRelayClient>> | undefined;
  try {
    await a.waitForOpen();
    b = await startRelayClient(cfg, { ...opts, takeover: true });
    await b.waitForOpen();
    await sleep(15000);
    assert.ok(relay.conns.length <= 3, "no displacement loop; connections=" + relay.conns.length);
    assert.equal(relay.evictions.length, 1, "only the initial displacement happened");
    assert.equal(b.connected, true, "the newer companion keeps the slot");
  } finally {
    await a.close();
    if (b) await b.close();
    await relay.close();
  }
});
