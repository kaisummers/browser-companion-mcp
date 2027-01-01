// AG-CR-169 / BCM-05 HOLD follow-up: session-level e2ee_v2 ratchet (no mid-session downgrade to
// e2ee_v1, including across re-key) and --e2ee-require-v2 / BCM_E2EE_REQUIRE_V2 wiring.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { Socket } from "node:net";
import { loadConfig, loadTransportConfig, parseArgs } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession, E2EE_VERSION, E2EE_V2_VERSION, build_e2ee_v2_aad } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
let profile_dir: string;
before(() => { profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-e2ee-ratchet-")); });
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

const ping_req = (id: number) => ({ jsonrpc: "2.0", id, method: "ping" });

function v2_request(client: E2eeSession, id: string) {
  return { type: "mcp_request", id, e2ee: client.encrypt(ping_req(1), build_e2ee_v2_aad("c2s", "mcp_request", id)) };
}
// A peer that has authenticated e2ee_v2 is itself pinned and will not emit e2ee_v1, so craft the
// downgrade frame from a fresh session holding the same client key pair (as a downgrading relay/peer could).
function v1_request(client: E2eeSession, id: string) {
  const legacy = new E2eeSession({ keyPair: client.localKeyPair, role: "client", version: E2EE_V2_VERSION });
  legacy.setPeerPublicKey(client.peerPublicKeyBase64Url as string);
  return { type: "mcp_request", id, agentName: "LegacyOuter", e2ee: legacy.encrypt(ping_req(2), id, E2EE_VERSION) };
}
const reply_to = (id: string) => (f: Record<string, unknown>) =>
  (f.type === "mcp_response" || f.type === "mcp_ack" || f.type === "error") && f.id === id;

async function expect_v2_ok(conn: MockConn, client: E2eeSession, id: string) {
  conn.send_text(JSON.stringify(v2_request(client, id)));
  const f = await wait_frame(conn, reply_to(id));
  assert.equal(f.type, "mcp_response", `v2 ${id}: ${JSON.stringify(f)}`);
  assert.equal((f.e2ee as { v: string }).v, E2EE_V2_VERSION);
}

async function expect_v1_rejected(conn: MockConn, client: E2eeSession, id: string) {
  conn.send_text(JSON.stringify(v1_request(client, id)));
  const f = await wait_frame(conn, reply_to(id));
  assert.equal(f.type, "error", `e2ee_v1 ${id} must be rejected, got ${JSON.stringify(f)}`);
  assert.equal(f.code, "E2EE_DECRYPT_FAILED");
  assert.equal(f.e2ee, undefined, "rejection must not carry an e2ee_v1 envelope");
  // Nothing answered as e2ee_v1 for this id, so there is no v1 response to reflect.
  assert.equal(conn.frames.filter((x) => x.id === id && x.type !== "error").length, 0);
}

async function start_session(require_v2: boolean | undefined) {
  const relay = await create_mock_relay();
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  const cfg = loadConfig({ profileDir: profile_dir, headless: true });
  const handle = await startRelayClient(cfg, {
    relayUrl: relay.url,
    token: "test-token",
    e2ee: true,
    e2eePeerPubKey: client.publicKeyBase64Url,
    ...(require_v2 === undefined ? {} : { e2eeRequireV2: require_v2 }),
    pingIntervalMs: 0,
    log: () => {},
  });
  const conn = await relay.wait_conn();
  conn.send_text(JSON.stringify({ type: "ready", sessionId: "s-ratchet" }));
  const kx = await wait_frame(conn, (f) => f.type === "key_exchange");
  client.setPeerPublicKey(kx.pubKey as string);
  return { relay, client, conn, kx, close: async () => { await handle.close(); await relay.close(); } };
}

test("ratchet (1): default session rejects e2ee_v1 after a successful e2ee_v2 frame", async () => {
  const s = await start_session(undefined);
  try {
    // Before any v2 frame, legacy v1 still works during the transition (P).
    s.conn.send_text(JSON.stringify(v1_request(s.client, "pre-v1")));
    const pre = await wait_frame(s.conn, reply_to("pre-v1"));
    assert.equal(pre.type, "mcp_response");
    assert.equal((pre.e2ee as { v: string }).v, E2EE_VERSION);

    await expect_v2_ok(s.conn, s.client, "v2-1");
    await expect_v1_rejected(s.conn, s.client, "post-v1");
    await expect_v2_ok(s.conn, s.client, "v2-2");
  } finally { await s.close(); }
});

test("ratchet (1b): a failed (unauthenticated) e2ee_v2 frame does not pin the session", async () => {
  const s = await start_session(undefined);
  try {
    const bad = v2_request(s.client, "bad-v2");
    const env = bad.e2ee as { tag: string };
    const tag = Buffer.from(env.tag, "base64url"); tag[0] ^= 0xff;
    env.tag = tag.toString("base64url");
    s.conn.send_text(JSON.stringify(bad));
    const f = await wait_frame(s.conn, reply_to("bad-v2"));
    assert.equal(f.type, "error");
    s.conn.send_text(JSON.stringify(v1_request(s.client, "v1-after-bad")));
    const v1 = await wait_frame(s.conn, reply_to("v1-after-bad"));
    assert.equal(v1.type, "mcp_response");
  } finally { await s.close(); }
});

test("ratchet (2): re-key after e2ee_v2 keeps the session pinned to e2ee_v2", async () => {
  const s = await start_session(undefined);
  try {
    await expect_v2_ok(s.conn, s.client, "v2-rk");
    // Repeat key exchange (same pinned peer key) and advertise v1 only.
    s.conn.send_text(JSON.stringify({ type: "key_exchange", pubKey: s.client.publicKeyBase64Url, v: E2EE_VERSION, supportedVersions: [E2EE_VERSION] }));
    await sleep(150);
    s.client.setPeerPublicKey(s.kx.pubKey as string);
    await expect_v1_rejected(s.conn, s.client, "v1-after-rekey");
    await expect_v2_ok(s.conn, s.client, "v2-after-rekey");
  } finally { await s.close(); }
});

test("ratchet (2b): E2eeSession stays pinned to e2ee_v2 across setPeerPublicKey re-key", () => {
  const companion = new E2eeSession({ role: "companion", version: E2EE_V2_VERSION });
  const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  client.setPeerPublicKey(companion.publicKeyBase64Url);
  const aad = build_e2ee_v2_aad("c2s", "mcp_request", "u-1");
  assert.equal(companion.decrypt(client.encrypt("x", aad), aad), "x");
  assert.equal(companion.seen_v2, true);
  companion.setPeerPublicKey(client.publicKeyBase64Url);
  assert.equal(companion.seen_v2, true);
  assert.throws(() => companion.decrypt(client.encrypt("legacy", "u-2", E2EE_VERSION), "u-2"), /e2ee_v2/);
  assert.throws(() => companion.encrypt("legacy-out", "u-3", E2EE_VERSION), /e2ee_v2/);
});

test("ratchet (3): --e2ee-require-v2 and BCM_E2EE_REQUIRE_V2 wire through and reject e2ee_v1 from the first frame", async () => {
  assert.equal(loadTransportConfig(parseArgs(["--e2ee-require-v2"]), {}).e2ee_require_v2, true);
  for (const v of ["1", "true", "yes", "TRUE"]) {
    assert.equal(loadTransportConfig({}, { BCM_E2EE_REQUIRE_V2: v }).e2ee_require_v2, true, v);
  }
  for (const v of ["0", "false", "no", ""]) {
    assert.equal(loadTransportConfig({}, { BCM_E2EE_REQUIRE_V2: v }).e2ee_require_v2, false, v);
  }
  assert.equal(loadTransportConfig({}, {}).e2ee_require_v2, false);

  {
    const s = await start_session(true);
    try {
      assert.deepEqual(s.kx.supportedVersions, [E2EE_V2_VERSION]);
      await expect_v1_rejected(s.conn, s.client, "first-v1");
      await expect_v2_ok(s.conn, s.client, "first-v2");
    } finally { await s.close(); }
  }

  // End-to-end through the CLI: flag and env var each make the spawned companion v2-only.
  const cli = fileURLToPath(new URL("../src/index.js", import.meta.url));
  for (const mode of ["flag", "env"] as const) {
    const relay = await create_mock_relay();
    const client = new E2eeSession({ role: "client", version: E2EE_V2_VERSION });
    const args = [cli, "--relay", relay.url, "--relay-token", "test-only-key", "--profile-dir", profile_dir,
      "--e2ee", "--e2ee-peer-pubkey", client.publicKeyBase64Url];
    if (mode === "flag") args.push("--e2ee-require-v2");
    const env = { ...process.env, BCM_E2EE_REQUIRE_V2: mode === "env" ? "1" : "" };
    const child = spawn(process.execPath, args, { env, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += String(d); });
    try {
      const conn = await relay.wait_conn();
      conn.send_text(JSON.stringify({ type: "ready", sessionId: "s-cli" }));
      const kx = await wait_frame(conn, (f) => f.type === "key_exchange", 8000);
      assert.deepEqual(kx.supportedVersions, [E2EE_V2_VERSION], `${mode}: ${stderr}`);
      client.setPeerPublicKey(kx.pubKey as string);
      await expect_v1_rejected(conn, client, `cli-${mode}-v1`);
      await expect_v2_ok(conn, client, `cli-${mode}-v2`);
    } finally {
      child.kill("SIGTERM");
      await relay.close();
    }
  }
  const help = await new Promise<string>((resolve) => {
    const c = spawn(process.execPath, [cli, "--help"], { stdio: ["ignore", "pipe", "ignore"] });
    let out = ""; c.stdout.on("data", (d) => { out += String(d); }); c.on("close", () => resolve(out));
  });
  assert.match(help, /--e2ee-require-v2/);
  assert.match(help, /BCM_E2EE_REQUIRE_V2/);
});
