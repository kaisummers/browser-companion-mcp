// Relay e2ee_v1 session checks: a pinned client key is required, a different key offered by the relay is
// refused, and the record of used messages survives repeated or changed key exchanges.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { Socket } from "node:net";
import { loadConfig } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession, isE2eeEnvelope } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let profileDir: string;
before(() => { profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-e2ee-session-")); });
after(() => { fs.rmSync(profileDir, { recursive: true, force: true }); });

interface Conn {
  frames: any[];
  sendText: (text: string) => void;
}

async function createRelay() {
  const sockets = new Set<Socket>();
  let conn: Conn | undefined;
  let waiter: ((c: Conn) => void) | undefined;
  const encode = (text: string) => {
    const payload = Buffer.from(text);
    let header: Buffer;
    if (payload.length < 126) header = Buffer.from([0x81, payload.length]);
    else { header = Buffer.alloc(4); header[0] = 0x81; header[1] = 126; header.writeUInt16BE(payload.length, 2); }
    return Buffer.concat([header, payload]);
  };
  const srv = http.createServer((_req, res) => { res.writeHead(426); res.end(); });
  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    const accept = crypto.createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    s.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: " + RELAY_SUBPROTOCOL, "", ""].join("\r\n"));
    const c: Conn = { frames: [], sendText: (t) => { try { s.write(encode(t)); } catch { /* gone */ } } };
    let buf = Buffer.alloc(0);
    s.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        const masked = (buf[1] & 0x80) !== 0;
        const total = off + (masked ? 4 : 0) + len;
        if (buf.length < total) return;
        let payload = buf.subarray(off + (masked ? 4 : 0), total);
        if (masked) {
          const mask = buf.subarray(off, off + 4);
          payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]));
        }
        buf = buf.subarray(total);
        if (opcode === 1) { try { c.frames.push(JSON.parse(payload.toString())); } catch { /* ignore */ } }
      }
    });
    s.on("error", () => {});
    conn = c;
    waiter?.(c);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  return {
    url: `ws://127.0.0.1:${port}/connect`,
    async waitForConnection() {
      if (conn) return conn;
      return new Promise<Conn>((r) => { waiter = r; });
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

async function waitFor(conn: Conn, pred: (f: any) => boolean, timeoutMs = 5000): Promise<any> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const f = conn.frames.find(pred);
    if (f) return f;
    await sleep(20);
  }
  throw new Error("timed out waiting for relay frame");
}

async function startPinned(relayUrl: string, clientPub: string) {
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  const client = await startRelayClient(cfg, {
    relayUrl,
    token: "local-test-key",
    e2ee: true,
    e2eePeerPubKey: clientPub,
    pingIntervalMs: 0,
    log: () => {},
  });
  await client.waitForOpen();
  return client;
}

test("relay e2ee_v1: --e2ee without a pinned client key is refused before connecting", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  try {
    await assert.rejects(
      startRelayClient(cfg, { relayUrl: relay.url, token: "local-test-key", e2ee: true, pingIntervalMs: 0, log: () => {} }),
      /requires the client's pinned public key.*--e2ee-peer-pubkey/,
    );
    await sleep(100);
    const connected = await Promise.race([relay.waitForConnection().then(() => true), sleep(300).then(() => false)]);
    assert.equal(connected, false, "no companion connection should reach the relay");
  } finally {
    await relay.close();
  }
});

test("relay e2ee_v1: a key_exchange carrying a different client key is refused and changes nothing", async () => {
  const relay = await createRelay();
  const client = new E2eeSession();
  const other = new E2eeSession();
  const companion = await startPinned(relay.url, client.publicKeyBase64Url);
  try {
    const conn = await relay.waitForConnection();
    conn.sendText(JSON.stringify({ type: "ready", sessionId: "s1", e2eeSupported: true }));
    const kx = await waitFor(conn, (f) => f.type === "key_exchange");
    client.setPeerPublicKey(kx.pubKey);
    other.setPeerPublicKey(kx.pubKey);

    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: client.publicKeyBase64Url }));
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: other.publicKeyBase64Url }));
    const err = await waitFor(conn, (f) => f.type === "error" && f.code === "E2EE_KEY_EXCHANGE_FAILED");
    assert.match(err.message, /does not match pinned/);

    // A request encrypted by the other key is not accepted.
    const foreign = other.encrypt({ jsonrpc: "2.0", id: 7, method: "tools/list", params: {} }, "x-1");
    conn.sendText(JSON.stringify({ type: "mcp_request", id: "x-1", e2ee: foreign }));
    const failed = await waitFor(conn, (f) => f.type === "error" && f.id === "x-1");
    assert.equal(failed.code, "E2EE_DECRYPT_FAILED");

    // The pinned client still works.
    conn.sendText(JSON.stringify({ type: "mcp_request", id: "ok-1", e2ee: client.encrypt({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }, "ok-1") }));
    const resp = await waitFor(conn, (f) => f.type === "mcp_response" && f.id === "ok-1");
    assert.ok(isE2eeEnvelope(resp.e2ee));
    assert.ok(Array.isArray(JSON.parse(client.decrypt(resp.e2ee, "ok-1")).result.tools));
  } finally {
    await companion.close();
    await relay.close();
  }
});

test("relay e2ee_v1: an earlier encrypted request is still refused after the key exchange is repeated", async () => {
  const relay = await createRelay();
  const client = new E2eeSession();
  const companion = await startPinned(relay.url, client.publicKeyBase64Url);
  try {
    const conn = await relay.waitForConnection();
    conn.sendText(JSON.stringify({ type: "ready", sessionId: "s2", e2eeSupported: true }));
    const kx = await waitFor(conn, (f) => f.type === "key_exchange");
    client.setPeerPublicKey(kx.pubKey);
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: client.publicKeyBase64Url }));

    const env = client.encrypt({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, "r-1");
    conn.sendText(JSON.stringify({ type: "mcp_request", id: "r-1", e2ee: env }));
    await waitFor(conn, (f) => f.type === "mcp_response" && f.id === "r-1");

    // Repeat the same key exchange, and also with a different salt and back again.
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: client.publicKeyBase64Url }));
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: client.publicKeyBase64Url, salt: "c2FsdC1i" }));
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: client.publicKeyBase64Url }));
    await sleep(150);

    conn.sendText(JSON.stringify({ type: "mcp_request", id: "r-1", e2ee: env }));
    const again = await waitFor(conn, (f) => (f.type === "error" || f.type === "mcp_response") && f.id === "r-1" && f !== conn.frames.find((g) => g.type === "mcp_response" && g.id === "r-1"));
    assert.equal(again.type, "error");
    assert.equal(again.code, "E2EE_DECRYPT_FAILED");
    assert.deepEqual(again, { type: "error", id: "r-1", code: "E2EE_DECRYPT_FAILED" });
    assert.equal(conn.frames.filter((f) => f.type === "mcp_response" && f.id === "r-1").length, 1, "the earlier request must not run twice");
  } finally {
    await companion.close();
    await relay.close();
  }
});

test("E2eeSession: used-message record is kept across repeated key exchange, salt changes, and key changes and back", () => {
  const companion = new E2eeSession();
  const client = new E2eeSession();
  const other = new E2eeSession();
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  client.setPeerPublicKey(companion.publicKeyBase64Url);
  const env = client.encrypt("command", "a");
  assert.equal(companion.decrypt(env, "a"), "command");

  companion.setPeerPublicKey(client.publicKeyBase64Url);
  assert.throws(() => companion.decrypt(env, "a"), /Replayed/);

  companion.setPeerPublicKey(client.publicKeyBase64Url, "c2FsdC1i");
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  assert.throws(() => companion.decrypt(env, "a"), /Replayed/);

  companion.setPeerPublicKey(other.publicKeyBase64Url);
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  assert.throws(() => companion.decrypt(env, "a"), /Replayed/);

  // A fresh message still works after all of that.
  const fresh = client.encrypt("next", "b");
  assert.equal(companion.decrypt(fresh, "b"), "next");
});

test("E2eeSession: pinned session refuses a substituted key and keeps accepting the pinned client", () => {
  const client = generateClient();
  const substitute = generateClient();
  const companion = new E2eeSession({ pinnedPeerPubKey: client.publicKeyBase64Url });
  assert.throws(() => companion.setPeerPublicKey(substitute.publicKeyBase64Url), /does not match pinned/);
  assert.equal(companion.peerPublicKeyBase64Url, client.publicKeyBase64Url);
  client.setPeerPublicKey(companion.publicKeyBase64Url);
  assert.equal(companion.decrypt(client.encrypt("hello", "h"), "h"), "hello");
});

function generateClient(): E2eeSession { return new E2eeSession(); }
