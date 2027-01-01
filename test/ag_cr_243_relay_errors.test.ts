// AG-CR-243 C1/C3: errors after relay decryption carry only fixed codes; legacy e2ee_v1 still works with a local warning.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { Socket } from "node:net";
import { Protocol } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { loadConfig } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession, E2EE_VERSION, E2EE_V2_VERSION, E2eeEnvelope, E2eeVersion, build_e2ee_v2_aad } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
let profile_dir: string;
before(() => { profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-relay-errors-")); });
after(() => { fs.rmSync(profile_dir, { recursive: true, force: true }); });

interface MockConn {
  raw: string[];
  frames: Record<string, unknown>[];
  send_text: (text: string) => void;
}

async function create_mock_relay() {
  const sockets = new Set<Socket>();
  let conn: MockConn | undefined;
  let waiter: ((c: MockConn) => void) | undefined;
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
    const accept = crypto.createHash("sha1")
      .update(String(req.headers["sec-websocket-key"]) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    s.write([
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      "Sec-WebSocket-Accept: " + accept,
      "Sec-WebSocket-Protocol: " + RELAY_SUBPROTOCOL,
      "",
      "",
    ].join("\r\n"));
    const c: MockConn = { frames: [], raw: [], send_text: (t) => { try { s.write(encode(t)); } catch { /* gone */ } } };
    let buf = Buffer.alloc(0);
    s.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const op = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        const mask_len = masked ? 4 : 0;
        if (buf.length < off + mask_len + len) return;
        const mask = masked ? buf.subarray(off, off + 4) : undefined;
        const data = Buffer.from(buf.subarray(off + mask_len, off + mask_len + len));
        if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
        buf = buf.subarray(off + mask_len + len);
        if (op === 8) { s.end(); return; }
        c.raw.push(data.toString("utf8"));
          if (op === 1) {
          try { c.frames.push(JSON.parse(data.toString("utf8")) as Record<string, unknown>); } catch { /* ignore */ }
        }
      }
    });
    conn = c;
    if (waiter) { waiter(c); waiter = undefined; }
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  return {
    url: `ws://127.0.0.1:${port}`,
    wait_conn: () => conn ? Promise.resolve(conn) : new Promise<MockConn>((r) => { waiter = r; }),
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => srv.close(() => r()));
    },
  };
}

async function wait_frame(conn: MockConn, pred: (f: Record<string, unknown>) => boolean, timeout_ms = 3000) {
  const deadline = Date.now() + timeout_ms;
  while (Date.now() < deadline) {
    const hit = conn.frames.find(pred);
    if (hit) return hit;
    await sleep(20);
  }
  throw new Error("Timed out waiting for relay frame");
}


const marker = "QZJX#4815%WVUY";

async function start_session(version: E2eeVersion) {
  const relay = await create_mock_relay();
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  const logs: string[] = [];
  let transport: Transport | undefined;
  const original_connect = Protocol.prototype.connect;
  let handle: Awaited<ReturnType<typeof startRelayClient>>;
  Protocol.prototype.connect = async function (t: Transport) {
    transport = t;
    return await original_connect.call(this, t);
  };
  try {
    const cfg = loadConfig({ profileDir: profile_dir, headless: true });
    handle = await startRelayClient(cfg, {
      relayUrl: relay.url,
      token: "test-token",
      e2eePeerPubKey: client.publicKeyBase64Url,
      pingIntervalMs: 0,
      log: (line) => { logs.push(line); },
    });
  } finally {
    Protocol.prototype.connect = original_connect;
  }
  const conn = await relay.wait_conn();
  conn.send_text(JSON.stringify({ type: "ready", sessionId: "s-errors" }));
  const kx = await wait_frame(conn, (f) => f.type === "key_exchange");
  client.setPeerPublicKey(kx.pubKey as string);

  let counter = 0;
  async function send_envelope(env: E2eeEnvelope, id: string) {
    conn.send_text(JSON.stringify({ type: "mcp_request", id, e2ee: env }));
    return await wait_frame(conn, (f) => (f.type === "mcp_response" || f.type === "mcp_ack" || f.type === "error") && f.id === id);
  }
  async function request(plaintext: string) {
    const id = "c-" + String(++counter);
    const env = version === E2EE_V2_VERSION
      ? client.encrypt(plaintext, build_e2ee_v2_aad("c2s", "mcp_request", id), E2EE_V2_VERSION)
      : client.encrypt(plaintext, id, E2EE_VERSION);
    const frame = await send_envelope(env, id);
    return { id, env, frame };
  }
  function open_frame(frame: Record<string, unknown>): string {
    const id = String(frame.id);
    const env = frame.e2ee as E2eeEnvelope;
    return client.decrypt(env, env.v === E2EE_V2_VERSION ? build_e2ee_v2_aad("s2c", "mcp_response", id) : id);
  }
  function assert_no_leak(plaintext: string): void {
    const outer = conn.frames.map((f) => {
      const rest = { ...f };
      delete rest.e2ee;
      return rest;
    });
    const readable = JSON.stringify(outer);
    const local = logs.join("\n");
    for (let length = 4; length <= marker.length; length++) {
      for (let i = 0; i + length <= marker.length; i++) {
        const part = marker.slice(i, i + length);
        assert.equal(readable.includes(part), false, "relay frame leaked a substring: " + part);
        assert.equal(local.includes(part), false, "local log leaked a substring: " + part);
      }
    }
    const wire = conn.raw.join("\n");
    assert.equal(wire.includes(marker), false);
    assert.equal(wire.includes(plaintext), false);
    for (const f of conn.frames) {
      const env = f.e2ee as E2eeEnvelope | undefined;
      if (env) {
        const decoded = Buffer.from(env.ciphertext, "base64url").toString("latin1");
        assert.equal(decoded.includes(marker.slice(0, 4)), false);
      }
    }
  }
  return {
    conn, logs, handle, request, send_envelope, open_frame, assert_no_leak,
    get transport(): Transport {
      assert.ok(transport);
      return transport;
    },
    close: async () => { await handle.close(); await relay.close(); },
  };
}

for (const version of [E2EE_VERSION, E2EE_V2_VERSION] as const) {
  test("AG-CR-243 C1 " + version + ": errors after decryption send only fixed codes and encrypted details", async () => {
    const s = await start_session(version);
    try {
      const cases: Array<{ name: string; plaintext: string; code: string }> = [
        { name: "parse error", plaintext: marker + " is not json", code: "invalid_request" },
        { name: "malformed object", plaintext: JSON.stringify({ payload: marker }), code: "invalid_request" },
        { name: "malformed primitive", plaintext: JSON.stringify(marker), code: "invalid_request" },
        { name: "handler throw", plaintext: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: { note: marker } }), code: "internal_error" },
        { name: "notification handler throw", plaintext: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: { note: marker } }), code: "internal_error" },
      ];
      const original = s.transport.onmessage;
      for (const c of cases) {
        if (c.code === "internal_error") {
          s.transport.onmessage = (message) => { throw new Error("handler failed: " + JSON.stringify(message)); };
        }
        const { frame } = await s.request(c.plaintext);
        s.transport.onmessage = original;
        assert.equal(frame.type, "error", c.name);
        assert.equal(frame.code, c.code, c.name);
        assert.deepEqual(Object.keys(frame).sort(), ["code", "e2ee", "id", "type"], c.name);
        const inner = s.open_frame(frame);
        assert.equal((JSON.parse(inner) as { code: string }).code, c.code);
        assert.equal(inner.includes(marker), false);
        s.assert_no_leak(c.plaintext);
      }

      // If encrypting the response fails, the error still contains only a fixed code.
      const companion = s.handle.e2ee;
      assert.ok(companion);
      const original_encrypt = companion.encrypt.bind(companion);
      let failures = 1;
      companion.encrypt = (...args: Parameters<E2eeSession["encrypt"]>) => {
        if (failures > 0) {
          failures--;
          throw new Error("encryption failed: " + marker);
        }
        return original_encrypt(...args);
      };
      const ping = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping", params: { note: marker } });
      try {
        const once = await s.request(ping);
        assert.equal(once.frame.code, "internal_error");
        assert.equal((JSON.parse(s.open_frame(once.frame)) as { code: string }).code, "internal_error");

        failures = 2;
        const twice = await s.request(ping);
        assert.deepEqual(twice.frame, { type: "error", id: twice.id, code: "internal_error" });
      } finally {
        companion.encrypt = original_encrypt;
      }
      s.assert_no_leak(ping);

      // A replay cannot be decrypted again and returns the fixed decryption code without a message.
      const ok = await s.request(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }));
      assert.equal(ok.frame.type, "mcp_response");
      s.conn.frames.length = 0;
      const replay = await s.send_envelope(ok.env, ok.id);
      assert.deepEqual(replay, { type: "error", id: ok.id, code: "E2EE_DECRYPT_FAILED" });
      s.assert_no_leak(ping);
      assert.ok(s.logs.some((line) => line.includes("invalid_request")));
      assert.ok(s.logs.some((line) => line.includes("internal_error")));
    } finally {
      await s.close();
    }
  });

  test("AG-CR-243 C3 " + version + ": local deprecation warning only for legacy e2ee_v1", async () => {
    const s = await start_session(version);
    try {
      for (let i = 0; i < 2; i++) {
        const { frame } = await s.request(JSON.stringify({ jsonrpc: "2.0", id: i + 1, method: "ping" }));
        assert.equal(frame.type, "mcp_response");
      }
      const warnings = s.logs.filter((line) => line.includes("deprecated"));
      if (version === E2EE_VERSION) {
        assert.equal(warnings.length, 1);
        assert.match(warnings[0], /e2ee_v1.*2027-03-31 \(P\)/);
      } else {
        assert.equal(warnings.length, 0);
      }
      assert.equal(JSON.stringify(s.conn.frames).includes("deprecated"), false);
    } finally {
      await s.close();
    }
  });
}
