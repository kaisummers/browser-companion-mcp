// v0.4.2: sessions continue after an idle pause longer than the old 5 s keep-alive timeout,
// and a request that carries a session id the server no longer knows is recovered instead of failing.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { startHttpServer, IDLE_KEEP_ALIVE_MS } from "../src/http.js";
import { E2eeSession } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function start_test_server(require_auth: boolean) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-session-recovery-"));
  const handle = await startHttpServer(
    loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BROWSER_COMPANION_BIN: "/usr/bin/google-chrome" }),
    { host: "127.0.0.1", port: 0, authToken: "test-session-recovery-token-0123456789", requireAuth: require_auth, log: () => {} },
  );
  return handle;
}

type Reply = { status: number; session_id: string | null; json: any };

function parse_body(text: string, content_type: string): any {
  if (!text) return null;
  if (content_type.includes("text/event-stream")) {
    const line = text.split("\n").find((l) => l.startsWith("data:"));
    return line ? JSON.parse(line.slice(5)) : null;
  }
  try { return JSON.parse(text); } catch { return text; }
}

/** POST on one fixed keep-alive socket, the way a pooled HTTP client reuses its connection. */
function post_on(agent: http.Agent, port: number, body: unknown, headers: Record<string, string> = {}): Promise<Reply> {
  const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === "authorization");
  const authDefault: Record<string, string> = hasAuth ? {} : { authorization: "Bearer test-session-recovery-token-0123456789" };
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request({
      host: "127.0.0.1", port, path: "/mcp", method: "POST", agent,
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "content-length": Buffer.byteLength(payload), ...authDefault, ...headers },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({
        status: res.statusCode ?? 0,
        session_id: (res.headers["mcp-session-id"] as string | undefined) ?? null,
        json: parse_body(Buffer.concat(chunks).toString("utf8"), String(res.headers["content-type"] ?? "")),
      }));
    });
    req.on("error", reject);
    req.end(payload);
  });
}

const init_body = (id: number) => ({ jsonrpc: "2.0", id, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "session-recovery-test", version: "0" } } });
const tool_body = (id: number, name: string) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });

async function open_session(port: number, auth: Record<string, string>): Promise<string> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    const init = await post_on(agent, port, init_body(1), auth);
    assert.equal(init.status, 200);
    assert.ok(init.session_id);
    await post_on(agent, port, { jsonrpc: "2.0", method: "notifications/initialized" }, { ...auth, "mcp-session-id": init.session_id! });
    return init.session_id!;
  } finally {
    agent.destroy();
  }
}

test("idle pause longer than 5 s: the next call on the same kept-alive connection still works", { timeout: 60_000 }, async () => {
  const handle = await start_test_server(false);
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    assert.ok(handle.httpServer.keepAliveTimeout >= IDLE_KEEP_ALIVE_MS);
    assert.ok(handle.httpServer.headersTimeout > handle.httpServer.keepAliveTimeout);
    const init = await post_on(agent, handle.port, init_body(1));
    assert.equal(init.status, 200);
    const sid = init.session_id!;
    await post_on(agent, handle.port, { jsonrpc: "2.0", method: "notifications/initialized" }, { "mcp-session-id": sid });
    const before = agent.sockets["127.0.0.1:" + handle.port] ?? Object.values(agent.freeSockets).flat();
    const socket_before = (before ?? [])[0];

    await sleep(8000); // longer than Node's default 5 s keep-alive timeout

    const free_after = Object.values(agent.freeSockets).flat();
    assert.ok(socket_before && free_after.includes(socket_before) && !socket_before.destroyed, "the idle connection should still be open after 8 s");
    const call = await post_on(agent, handle.port, tool_body(2, "browser_status"), { "mcp-session-id": sid });
    assert.equal(call.status, 200);
    assert.equal(call.json?.id, 2);
    assert.ok(call.json?.result, JSON.stringify(call.json));
    assert.notEqual(call.json?.result?.isError, true);
    const used = Object.values(agent.sockets).flat();
    assert.ok(used.includes(socket_before) || free_after.includes(socket_before), "the call should reuse the same connection");
  } finally {
    agent.destroy();
    await handle.close();
  }
});

test("stale session id: a tool call is served on a recovered session and the new id is returned", { timeout: 60_000 }, async () => {
  const handle = await start_test_server(true);
  const auth = { authorization: `Bearer ${handle.authToken}` };
  const agent = new http.Agent({ keepAlive: true });
  try {
    const sid = await open_session(handle.port, auth);
    const del = await fetch(handle.url, { method: "DELETE", headers: { ...auth, "mcp-session-id": sid } });
    assert.ok(del.status < 300, `delete status ${del.status}`);

    const stale = await post_on(agent, handle.port, tool_body(3, "browser_status"), { ...auth, "mcp-session-id": sid });
    assert.equal(stale.status, 200, JSON.stringify(stale.json));
    assert.equal(stale.json?.id, 3);
    assert.ok(stale.json?.result && stale.json.result.isError !== true, JSON.stringify(stale.json));
    assert.ok(stale.session_id && stale.session_id !== sid, "a new session id should be returned");

    // The caller keeps sending the old id: it stays on the same recovered session.
    const again = await post_on(agent, handle.port, tool_body(4, "browser_status"), { ...auth, "mcp-session-id": sid });
    assert.equal(again.status, 200);
    assert.equal(again.session_id, stale.session_id);

    // The caller adopts the new id: it works too.
    const adopted = await post_on(agent, handle.port, tool_body(5, "browser_status"), { ...auth, "mcp-session-id": stale.session_id! });
    assert.equal(adopted.status, 200);
    assert.ok(adopted.json?.result);
  } finally {
    agent.destroy();
    await handle.close();
  }
});

test("stale session id: initialize with an old id starts a new session", { timeout: 60_000 }, async () => {
  const handle = await start_test_server(false);
  const agent = new http.Agent({ keepAlive: true });
  try {
    const sid = await open_session(handle.port, {});
    const reinit = await post_on(agent, handle.port, init_body(6), { "mcp-session-id": sid + "-gone" });
    assert.equal(reinit.status, 200, JSON.stringify(reinit.json));
    assert.equal(reinit.json?.result?.serverInfo?.version, "0.6.0-beta.1");
    assert.ok(reinit.session_id && reinit.session_id !== sid);
  } finally {
    agent.destroy();
    await handle.close();
  }
});

test("session recovery does not weaken auth: wrong or missing bearer token is still refused", { timeout: 60_000 }, async () => {
  const handle = await start_test_server(true);
  const auth = { authorization: `Bearer ${handle.authToken}` };
  const agent = new http.Agent({ keepAlive: true });
  try {
    const sid = await open_session(handle.port, auth);
    const wrong = await post_on(agent, handle.port, tool_body(7, "browser_status"), { authorization: "Bearer wrong-token", "mcp-session-id": "unknown-session" });
    assert.equal(wrong.status, 401);
    const missing = await post_on(agent, handle.port, tool_body(8, "browser_status"), { authorization: "", "mcp-session-id": "unknown-session" });
    assert.equal(missing.status, 401);
    const origin = await post_on(agent, handle.port, tool_body(9, "browser_status"), { ...auth, origin: "https://evil.example", "mcp-session-id": "unknown-session" });
    assert.equal(origin.status, 403);
    const still = await post_on(agent, handle.port, tool_body(10, "browser_status"), { ...auth, "mcp-session-id": sid });
    assert.equal(still.status, 200);
    assert.equal(still.session_id, sid);
    const del = await fetch(handle.url, { method: "DELETE", headers: { ...auth, "mcp-session-id": "unknown-session" } });
    assert.equal(del.status, 404);
  } finally {
    agent.destroy();
    await handle.close();
  }
});

test("server restart: a call with the session id from before the restart is served", { timeout: 60_000 }, async () => {
  const first = await start_test_server(false);
  const port = first.port;
  const sid = await open_session(port, {});
  await first.close();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-session-restart-"));
  const second = await startHttpServer(
    loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BROWSER_COMPANION_BIN: "/usr/bin/google-chrome" }),
    { host: "127.0.0.1", port, authToken: "test-session-recovery-token-0123456789", log: () => {} },
  );
  const agent = new http.Agent({ keepAlive: true });
  try {
    const call = await post_on(agent, port, tool_body(11, "browser_status"), { "mcp-session-id": sid });
    assert.equal(call.status, 200, JSON.stringify(call.json));
    assert.ok(call.json?.result && call.json.result.isError !== true);
    assert.ok(call.session_id && call.session_id !== sid);
  } finally {
    agent.destroy();
    await second.close();
  }
});

// ---------- relay path ----------
import crypto from "node:crypto";
import type { AddressInfo, Socket } from "node:net";
import { startRelayClient } from "../src/relay.js";

function ws_frame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  const h = Buffer.alloc(4); h[0] = 0x81; h[1] = 126; h.writeUInt16BE(payload.length, 2);
  return Buffer.concat([h, payload]);
}

/** Minimal mock relay that records each companion connection and the frames it sends. */
async function mock_relay() {
  const conns: { socket: Socket; frames: any[]; send: (o: unknown) => void; drop: () => void }[] = [];
  const waiters: { index: number; resolve: (c: any) => void }[] = [];
  const srv = http.createServer((req, res) => {
    if (req.url?.endsWith("/status")) { res.writeHead(503, { "content-type": "application/json" }); res.end(JSON.stringify({ code: "COMPANION_OFFLINE" })); return; }
    res.writeHead(426); res.end();
  });
  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    const accept = crypto.createHash("sha1").update(String(req.headers["sec-websocket-key"]) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    s.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: mcp-relay-v1", "", ""].join("\r\n"));
    const conn = { socket: s, frames: [] as any[], send: (o: unknown) => s.write(ws_frame(JSON.stringify(o))), drop: () => s.destroy() };
    let buf = Buffer.alloc(0);
    s.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f; let offset = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); offset = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); offset = 10; }
        const masked = (buf[1] & 0x80) !== 0;
        if (buf.length < offset + (masked ? 4 : 0) + len) return;
        const mask = masked ? buf.subarray(offset, offset + 4) : null;
        const data = Buffer.from(buf.subarray(offset + (masked ? 4 : 0), offset + (masked ? 4 : 0) + len));
        if (mask) for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
        buf = buf.subarray(offset + (masked ? 4 : 0) + len);
        if (opcode === 1) { try { conn.frames.push(JSON.parse(data.toString("utf8"))); } catch { /* ignore */ } }
      }
    });
    s.on("error", () => {});
    conns.push(conn);
    for (let i = waiters.length - 1; i >= 0; i--) if (waiters[i].index === conns.length - 1) waiters.splice(i, 1)[0].resolve(conn);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return {
    url: `ws://127.0.0.1:${(srv.address() as AddressInfo).port}/connect`,
    conns,
    wait_for: (index: number) => conns[index] ? Promise.resolve(conns[index]) : new Promise<any>((resolve) => waiters.push({ index, resolve })),
    close: async () => { for (const c of conns) c.socket.destroy(); await new Promise<void>((r) => srv.close(() => r())); },
  };
}

async function wait_until(fn: () => boolean, ms: number): Promise<boolean> {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (fn()) return true; await sleep(50); }
  return fn();
}

test("relay: after a relay drop and reconnect with a new relay session id, calls continue without a new initialize", { timeout: 60_000 }, async () => {
  const relay = await mock_relay();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-relay-recovery-"));
  const agent_e2ee = new E2eeSession();
  const client = await startRelayClient(
    loadConfig({}, { BROWSER_COMPANION_PROFILE_DIR: dir, BROWSER_COMPANION_PORT: "0", BROWSER_COMPANION_HEADLESS: "1", BROWSER_COMPANION_BIN: "/usr/bin/google-chrome" }),
    { relayUrl: relay.url, token: "relay-test-key", e2eePeerPubKey: agent_e2ee.publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 100, log: () => {} },
  );
  try {
    const first = await relay.wait_for(0);
    await client.waitForOpen();
    first.send({ type: "ready", sessionId: "relay-session-1" });
    assert.ok(await wait_until(() => first.frames.some((f: any) => f.type === "key_exchange"), 5000), JSON.stringify(first.frames));
    agent_e2ee.setPeerPublicKey(first.frames.find((f: any) => f.type === "key_exchange").pubKey);
    first.send({ type: "key_exchange", pubKey: agent_e2ee.publicKeyBase64Url });
    first.send({ type: "mcp_request", id: "r-1", e2ee: agent_e2ee.encrypt(init_body(1), "r-1") });
    first.send({ type: "mcp_request", id: "r-2", e2ee: agent_e2ee.encrypt({ jsonrpc: "2.0", method: "notifications/initialized" }, "r-2") });
    first.send({ type: "mcp_request", id: "r-3", e2ee: agent_e2ee.encrypt(tool_body(3, "browser_status"), "r-3") });
    assert.ok(await wait_until(() => first.frames.some((f: any) => f.type === "mcp_response" && f.id === "r-3"), 10000), JSON.stringify(first.frames));

    first.drop();
    const second = await relay.wait_for(1);
    second.send({ type: "ready", sessionId: "relay-session-2" });
    assert.ok(await wait_until(() => client.sessionId === "relay-session-2", 5000), "companion should record the new relay session id");
    assert.ok(await wait_until(() => second.frames.some((f: any) => f.type === "key_exchange"), 5000), JSON.stringify(second.frames));
    agent_e2ee.setPeerPublicKey(second.frames.find((f: any) => f.type === "key_exchange").pubKey);
    second.send({ type: "key_exchange", pubKey: agent_e2ee.publicKeyBase64Url });

    // The caller does not initialize again after the relay reconnect.
    second.send({ type: "mcp_request", id: "r-4", e2ee: agent_e2ee.encrypt(tool_body(4, "browser_status"), "r-4") });
    assert.ok(await wait_until(() => second.frames.some((f: any) => f.type === "mcp_response" && f.id === "r-4"), 10000), JSON.stringify(second.frames));
    const resp = second.frames.find((f: any) => f.type === "mcp_response" && f.id === "r-4");
    const payload = JSON.parse(agent_e2ee.decrypt(resp.e2ee, "r-4"));
    assert.ok(payload?.result && !payload?.error, JSON.stringify(payload));
    assert.notEqual(payload.result.isError, true, JSON.stringify(payload));
  } finally {
    await client.close();
    await relay.close();
  }
});
