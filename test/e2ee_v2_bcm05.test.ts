// AG-CR-169 / BCM-05 tests: directional E2EE keys, non-forgetting monotonic replay counter floor,
// encrypted inner agent_name (ignoring plaintext outer agentName), low-order X25519 rejection,
// mandatory structured AAD, bounded counter exhaustion, and e2ee_v1 backward compatibility.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { Socket } from "node:net";
import { loadConfig } from "../src/config.js";
import {
  startRelayClient,
  RELAY_SUBPROTOCOL,
  pack_encrypted_mcp_request,
  unpack_encrypted_mcp_request,
  resolve_e2ee_request_agent_name,
} from "../src/relay.js";
import {
  E2eeSession,
  E2EE_VERSION,
  E2EE_V2_VERSION,
  MAX_NONCE_COUNTER,
  build_e2ee_v2_aad,
  importPeerPublicKey,
} from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let profile_dir: string;
before(() => { profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-e2ee-v2-")); });
after(() => { fs.rmSync(profile_dir, { recursive: true, force: true }); });

interface MockConn {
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
    const c: MockConn = { frames: [], send_text: (t) => { try { s.write(encode(t)); } catch { /* gone */ } } };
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

test("BCM-05 (1): directional keys reject reflected own ciphertext in both directions", () => {
  const companion = new E2eeSession({ role: "companion", version: E2EE_V2_VERSION });
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  client.setPeerPublicKey(companion.publicKeyBase64Url);

  const s2c_aad = build_e2ee_v2_aad("s2c", "mcp_response", "req-1");
  const companion_env = companion.encrypt({ ok: true }, s2c_aad);
  assert.equal(companion_env.v, E2EE_V2_VERSION);
  assert.equal(client.decrypt(companion_env, s2c_aad), JSON.stringify({ ok: true }));
  assert.throws(() => companion.decrypt(companion_env, s2c_aad), "Companion must reject its own reflected ciphertext");

  const c2s_aad = build_e2ee_v2_aad("c2s", "mcp_request", "req-2");
  const client_env = client.encrypt({ method: "ping" }, c2s_aad);
  assert.equal(companion.decrypt(client_env, c2s_aad), JSON.stringify({ method: "ping" }));
  assert.throws(() => client.decrypt(client_env, c2s_aad), "Client must reject its own reflected ciphertext");
});

test("BCM-05 (2): replay of message #1 is still rejected after 10,005 newer messages (v2 and v1)", () => {
  for (const version of [E2EE_V2_VERSION, E2EE_VERSION] as const) {
    const companion = new E2eeSession({ role: "companion", version });
    const client = new E2eeSession({ role: "client", version });
    companion.setPeerPublicKey(client.publicKeyBase64Url);
    client.setPeerPublicKey(companion.publicKeyBase64Url);

    const make_aad = (i: number) =>
      version === E2EE_V2_VERSION ? build_e2ee_v2_aad("c2s", "mcp_request", `m-${i}`) : `m-${i}`;

    const first_aad = make_aad(1);
    const first_env = client.encrypt("m-1", first_aad);
    assert.equal(companion.decrypt(first_env, first_aad), "m-1");

    // Out-of-order within window: encrypt #2 and #3, deliver #3 then #2
    const env2 = client.encrypt("m-2", make_aad(2));
    const env3 = client.encrypt("m-3", make_aad(3));
    assert.equal(companion.decrypt(env3, make_aad(3)), "m-3");
    assert.equal(companion.decrypt(env2, make_aad(2)), "m-2");
    assert.throws(() => companion.decrypt(env2, make_aad(2)), /Replayed/);

    for (let i = 4; i <= 10_006; i++) {
      const aad = make_aad(i);
      const env = client.encrypt(`m-${i}`, aad);
      assert.equal(companion.decrypt(env, aad), `m-${i}`);
    }

    // Message #1 MUST still be rejected even after 10,005 subsequent messages.
    assert.throws(
      () => companion.decrypt(first_env, first_aad),
      /Replayed|stale/i,
      `${version}: message #1 must not become replayable after 10,000+ messages`,
    );
  }
});

test("BCM-05 (2b): forged high-counter ciphertext does not advance replay floor, and prefix switch is rejected on v2", () => {
  const companion = new E2eeSession({ role: "companion", version: E2EE_V2_VERSION });
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  client.setPeerPublicKey(companion.publicKeyBase64Url);

  const aad1 = build_e2ee_v2_aad("c2s", "mcp_request", "r-1");
  const env1 = client.encrypt("first", aad1);
  assert.equal(companion.decrypt(env1, aad1), "first");

  // Forged ciphertext with counter = 50000 must fail AEAD and must NOT advance highest_counter.
  const forged_nonce = Buffer.from(env1.nonce, "base64url");
  forged_nonce.writeBigUInt64BE(50_000n, 4);
  assert.throws(() => companion.decrypt({ ...env1, nonce: forged_nonce.toString("base64url") }, aad1));

  // Legitimate message #2 must still succeed!
  const aad2 = build_e2ee_v2_aad("c2s", "mcp_request", "r-2");
  const env2 = client.encrypt("second", aad2);
  assert.equal(companion.decrypt(env2, aad2), "second");

  // A different 4-byte nonce prefix on e2ee_v2 must be rejected even with a valid counter.
  const switched_nonce = Buffer.from(env2.nonce, "base64url");
  switched_nonce[0] ^= 0xff;
  switched_nonce.writeBigUInt64BE(3n, 4);
  assert.throws(
    () => companion.decrypt({ ...env2, nonce: switched_nonce.toString("base64url") }, aad2),
    /Mismatched e2ee_v2 nonce prefix/,
  );
});

test("BCM-05 (3): encrypted agent_name helpers and e2ee_v2 relay ignore spoofed plaintext outer agentName", async () => {
  // Unit checks for pack/unpack and agent_name resolution policy
  const packed = pack_encrypted_mcp_request(
    { jsonrpc: "2.0", id: 7, method: "tools/list", params: {} } as never,
    "EncryptedAgent",
  );
  const unpacked = unpack_encrypted_mcp_request(JSON.stringify(packed));
  assert.equal(unpacked.agent_name, "EncryptedAgent");
  assert.equal(resolve_e2ee_request_agent_name(E2EE_V2_VERSION, "EncryptedAgent", "SpoofedOuter"), "EncryptedAgent");
  assert.equal(resolve_e2ee_request_agent_name(E2EE_V2_VERSION, undefined, "SpoofedOuter"), undefined);
  assert.equal(resolve_e2ee_request_agent_name(E2EE_VERSION, undefined, "LegacyOuter"), "LegacyOuter");
  assert.equal(resolve_e2ee_request_agent_name(E2EE_VERSION, "InnerV1", "LegacyOuter"), "InnerV1");

  // Live mock-relay test for e2ee_v2 + reflected response rejection + e2ee_v1 backward compat
  const relay = await create_mock_relay();
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  const cfg = loadConfig({ profileDir: profile_dir, headless: true });
  const handle = await startRelayClient(cfg, {
    relayUrl: relay.url,
    token: "test-token",
    e2ee: true,
    e2eePeerPubKey: client.publicKeyBase64Url,
    pingIntervalMs: 0,
    log: () => {},
  });
  try {
    const conn = await relay.wait_conn();
    conn.send_text(JSON.stringify({ type: "ready", sessionId: "s-v2" }));
    const kx = await wait_frame(conn, (f) => f.type === "key_exchange");
    assert.equal(typeof kx.pubKey, "string");
    assert.equal(kx.v, E2EE_V2_VERSION);
    client.setPeerPublicKey(kx.pubKey as string);

    // Legacy e2ee_v1 client request still succeeds during transitional rollout, before any e2ee_v2 frame.
    const v1_id = "r-v1-compat";
    const v1_env = client.encrypt(
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      v1_id,
      E2EE_VERSION,
    );
    assert.equal(v1_env.v, E2EE_VERSION);
    conn.send_text(JSON.stringify({ type: "mcp_request", id: v1_id, e2ee: v1_env }));
    const v1_resp = await wait_frame(conn, (f) => (f.type === "mcp_response" || f.type === "error") && f.id === v1_id);
    assert.equal(v1_resp.type, "mcp_response");
    assert.equal((v1_resp.e2ee as { v: string }).v, E2EE_VERSION);
    const v1_plain = JSON.parse(client.decrypt(v1_resp.e2ee as never, v1_id)) as { id: number };
    assert.equal(v1_plain.id, 2);

    const corr_id = "r-v2-1";
    const req_aad = build_e2ee_v2_aad("c2s", "mcp_request", corr_id);
    const inner_req = pack_encrypted_mcp_request(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "fallback-client", version: "1.0.0" } },
      } as never,
      "EncryptedAgent",
    );
    const env = client.encrypt(inner_req, req_aad);
    assert.equal(env.v, E2EE_V2_VERSION);

    conn.send_text(JSON.stringify({
      type: "mcp_request",
      id: corr_id,
      agentName: "SpoofedOuterAgent",
      e2ee: env,
    }));

    const resp_frame = await wait_frame(conn, (f) => (f.type === "mcp_response" || f.type === "error") && f.id === corr_id);
    assert.equal(resp_frame.type, "mcp_response", `Expected mcp_response, got ${JSON.stringify(resp_frame)}`);
    const resp_env = resp_frame.e2ee as { v: string };
    assert.equal(resp_env.v, E2EE_V2_VERSION);
    const resp_plain = client.decrypt(resp_env as never, build_e2ee_v2_aad("s2c", "mcp_response", corr_id));
    const resp_json = JSON.parse(resp_plain) as { id: number };
    assert.equal(resp_json.id, 1);

    // Reflecting companion's own mcp_response back as an mcp_request must fail with E2EE_DECRYPT_FAILED.
    conn.send_text(JSON.stringify({ type: "mcp_request", id: corr_id, e2ee: resp_env }));
    const reflect_err = await wait_frame(conn, (f) => f.type === "error" && f.id === corr_id);
    assert.equal(reflect_err.code, "E2EE_DECRYPT_FAILED");

    // After e2ee_v2 authenticated, the session is pinned: a later e2ee_v1 request is rejected.
    const v1_late_id = "r-v1-after-v2";
    const legacy_sender = new E2eeSession({ keyPair: client.localKeyPair, role: "client", version: E2EE_V2_VERSION });
    legacy_sender.setPeerPublicKey(client.peerPublicKeyBase64Url as string);
    const v1_late_env = legacy_sender.encrypt({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }, v1_late_id, E2EE_VERSION);
    conn.send_text(JSON.stringify({ type: "mcp_request", id: v1_late_id, e2ee: v1_late_env }));
    const v1_late = await wait_frame(conn, (f) => (f.type === "mcp_response" || f.type === "error") && f.id === v1_late_id);
    assert.equal(v1_late.type, "error");
    assert.equal(v1_late.code, "E2EE_DECRYPT_FAILED");
  } finally {
    await handle.close();
    await relay.close();
  }
});

test("AG-CR-169: all-zero/low-order X25519 rejection, mandatory delimiter-safe AAD, and counter bound", () => {
  const all_zero_b64 = Buffer.alloc(32, 0).toString("base64url");
  assert.throws(() => importPeerPublicKey(all_zero_b64), /low-order|all-zero/i);

  const low_order = Buffer.alloc(32, 0);
  low_order[0] = 1;
  const sess = new E2eeSession({ role: "companion", version: E2EE_V2_VERSION });
  assert.throws(() => sess.setPeerPublicKey(low_order.toString("base64url")), /low-order|all-zero/i);

  // Delimiter injection in AAD is rejected
  assert.throws(() => build_e2ee_v2_aad("c2s", "mcp|request", "r-1"), /Invalid e2ee_v2 AAD/);
  assert.throws(() => build_e2ee_v2_aad("c2s", "mcp_request", "r-1|extra"), /Invalid e2ee_v2 AAD/);

  // Mandatory AAD on e2ee_v2
  const peer = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  sess.setPeerPublicKey(peer.publicKeyBase64Url);
  peer.setPeerPublicKey(sess.publicKeyBase64Url);
  assert.throws(() => sess.encrypt("hi"), /requires non-empty AAD/);
  const ok_env = peer.encrypt("hi", build_e2ee_v2_aad("c2s", "mcp_request", "id-1"));
  assert.throws(() => sess.decrypt(ok_env), /requires non-empty AAD/);

  // Bounded send counter fails closed past MAX_NONCE_COUNTER (2^32)
  (sess as unknown as { sendCounter: bigint }).sendCounter = MAX_NONCE_COUNTER + 1n;
  assert.throws(
    () => sess.encrypt("overflow", build_e2ee_v2_aad("s2c", "mcp_response", "id-1")),
    /exhausted/,
  );

  // Strict e2ee_v2-only session rejects e2ee_v1 envelopes
  const strict = new E2eeSession({ role: "companion", version: E2EE_V2_VERSION, allow_v1_fallback: false });
  strict.setPeerPublicKey(peer.publicKeyBase64Url);
  const v1_env = peer.encrypt("legacy", "id-1", E2EE_VERSION);
  assert.throws(() => strict.decrypt(v1_env, "id-1"), /disabled/);
});
