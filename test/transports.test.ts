import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { loadConfig, loadTransportConfig, parseArgs } from "../src/config.js";
import { startHttpServer, verifyBearerToken, isOriginAllowed } from "../src/http.js";
import { startRelayClient, validateRelayUrl, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession, isE2eeEnvelope } from "../src/e2ee.js";
import { fileURLToPath } from "node:url";

// ---------- Minimal zero-dependency RFC 6455 mock WebSocket relay server ----------
interface MockWsConn {
  sendText: (text: string) => void;
  close: (code?: number, reason?: string) => void;
  onText: (cb: (text: string) => void) => void;
  headers: http.IncomingHttpHeaders;
}

function encodeWsFrame(opcode: number, payload: Buffer): Buffer {
  const len = payload.length;
  let header: Buffer;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

async function createMockRelayServer(): Promise<{
  url: string;
  connections: MockWsConn[];
  waitForConnection: (index?: number) => Promise<MockWsConn>;
  close: () => Promise<void>;
}> {
  const connections: MockWsConn[] = [];
  const waiters: Array<{ index: number; resolve: (c: MockWsConn) => void }> = [];
  const sockets = new Set<Socket>();

  const srv = http.createServer((_req, res) => {
    res.writeHead(426);
    res.end("Upgrade Required");
  });

  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    s.on("close", () => sockets.delete(s));

    const key = req.headers["sec-websocket-key"];
    const proto = req.headers["sec-websocket-protocol"];
    const accept = crypto
      .createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");

    const respHeaders = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
    ];
    if (proto && String(proto).includes(RELAY_SUBPROTOCOL)) {
      respHeaders.push(`Sec-WebSocket-Protocol: ${RELAY_SUBPROTOCOL}`);
    }
    respHeaders.push("", "");
    s.write(respHeaders.join("\r\n"));

    const textListeners: Array<(t: string) => void> = [];
    let buf = Buffer.alloc(0);

    const conn: MockWsConn = {
      headers: req.headers,
      sendText(text: string) {
        if (!s.destroyed) s.write(encodeWsFrame(0x1, Buffer.from(text, "utf8")));
      },
      close(code = 1000, reason = "") {
        if (s.destroyed) return;
        const r = Buffer.from(reason, "utf8");
        const p = Buffer.alloc(2 + r.length);
        p.writeUInt16BE(code, 0);
        r.copy(p, 2);
        s.write(encodeWsFrame(0x8, p));
        s.end();
      },
      onText(cb) {
        textListeners.push(cb);
      },
    };

    s.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + len) return;
        const maskKey = masked ? buf.subarray(offset, offset + 4) : null;
        const data = Buffer.from(buf.subarray(offset + maskLen, offset + maskLen + len));
        buf = buf.subarray(offset + maskLen + len);
        if (maskKey) {
          for (let i = 0; i < data.length; i++) data[i] ^= maskKey[i % 4];
        }
        if (opcode === 0x1) {
          const text = data.toString("utf8");
          for (const cb of textListeners) cb(text);
        } else if (opcode === 0x8) {
          s.end();
        } else if (opcode === 0x9) {
          s.write(encodeWsFrame(0xa, data));
        }
      }
    });

    connections.push(conn);
    const idx = connections.length - 1;
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].index === idx) {
        const w = waiters.splice(i, 1)[0];
        w.resolve(conn);
      }
    }
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address() as AddressInfo;

  return {
    url: `ws://127.0.0.1:${port}/connect`,
    connections,
    waitForConnection(index = 0) {
      if (connections[index]) return Promise.resolve(connections[index]);
      return new Promise((resolve) => waiters.push({ index, resolve }));
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

// Parse Streamable HTTP response (either application/json or text/event-stream)
async function parseMcpHttpResponse(res: Response): Promise<any> {
  const ct = res.headers.get("content-type") || "";
  const text = await res.text();
  if (ct.includes("text/event-stream")) {
    const dataLines = text
      .split("\n")
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim())
      .filter(Boolean);
    return JSON.parse(dataLines[dataLines.length - 1]);
  }
  return JSON.parse(text);
}

// ---------- Test fixtures: local HTTP test page (with /login password page) ----------
let fixtureServer: http.Server;
let fixtureBaseUrl: string;
let profileDir: string;

before(async () => {
  profileDir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-transports-test-"));
  fixtureServer = http.createServer((req, res) => {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    if (req.url === "/login") {
      res.end(`<!doctype html><html><head><title>Sign In</title></head><body><h1>Sign In</h1><form><input type="password" name="pw"></form></body></html>`);
      return;
    }
    res.end(`<!doctype html><html><head><title>Public Page</title></head><body><h1>Hello</h1></body></html>`);
  });
  await new Promise<void>((resolve) => fixtureServer.listen(0, "127.0.0.1", resolve));
  const { port } = fixtureServer.address() as AddressInfo;
  fixtureBaseUrl = `http://127.0.0.1:${port}`;
});

after(async () => {
  await new Promise<void>((resolve) => fixtureServer.close(() => resolve()));
  fs.rmSync(profileDir, { recursive: true, force: true });
});

// ---------- Unit tests for CLI parsing & security helpers ----------
test("parseArgs and loadTransportConfig parse --http and --relay flags cleanly", () => {
  const httpArgs = parseArgs([
    "--http",
    "--http-port", "4000",
    "--host", "127.0.0.1",
    "--auth-token", "tok-1-0123456789abcdef0123456789abcd",
    "--require-auth",
    "--allowed-origins", "https://app.example,http://localhost:3000",
  ]);
  const httpCfg = loadTransportConfig(httpArgs, {});
  assert.equal(httpCfg.mode, "http");
  assert.equal(httpCfg.httpPort, 4000);
  assert.equal(httpCfg.httpHost, "127.0.0.1");
  assert.equal(httpCfg.authToken, "tok-1-0123456789abcdef0123456789abcd");
  assert.equal(httpCfg.requireAuth, true);
  assert.deepEqual(httpCfg.allowedOrigins, ["https://app.example", "http://localhost:3000"]);

  const relayArgs = parseArgs(["--relay", "wss://relay.example/mcp/connect", "--relay-token", "r-tok", "--e2ee"]);
  const relayCfg = loadTransportConfig(relayArgs, {});
  assert.equal(relayCfg.mode, "relay");
  assert.equal(relayCfg.relayUrl, "wss://relay.example/mcp/connect");
  assert.equal(relayCfg.relayToken, "r-tok");
  assert.equal(relayCfg.e2ee, true);

  assert.throws(() => loadTransportConfig(parseArgs(["--http", "--relay", "wss://relay.example"]), {}), /Cannot use --http and --relay/);
});

test("validateRelayUrl enforces wss:// except loopback ws://", () => {
  assert.equal(validateRelayUrl("wss://relay.example/connect").protocol, "wss:");
  assert.equal(validateRelayUrl("ws://127.0.0.1:8787/connect").protocol, "ws:");
  assert.equal(validateRelayUrl("ws://localhost:8787/connect").protocol, "ws:");
  assert.throws(() => validateRelayUrl("ws://relay.example/connect"), /insecure relay URL/i);
  // AG-INC-008: https:// is accepted and treated as wss://; plain http:// is still refused.
  assert.equal(validateRelayUrl("https://relay.example/connect").href, "wss://relay.example/connect");
  assert.throws(() => validateRelayUrl("http://relay.example/connect"), /insecure relay URL/i);
  assert.throws(() => validateRelayUrl("http://127.0.0.1:8787/connect"), /insecure relay URL/i);
});

test("verifyBearerToken and isOriginAllowed enforce auth and CSRF guards", () => {
  assert.equal(verifyBearerToken("Bearer secret-123", "secret-123"), true);
  assert.equal(verifyBearerToken("Bearer wrong", "secret-123"), false);
  assert.equal(verifyBearerToken("Basic secret-123", "secret-123"), false);
  assert.equal(verifyBearerToken(undefined, "secret-123"), false);

  assert.equal(isOriginAllowed(undefined), true);
  assert.equal(isOriginAllowed("http://127.0.0.1:3000"), true);
  assert.equal(isOriginAllowed("http://localhost:5173"), true);
  assert.equal(isOriginAllowed("https://evil.example"), false);
  assert.equal(isOriginAllowed("https://trusted.example", ["https://trusted.example"]), true);
});

// ---------- Integration tests for --http Streamable HTTP transport ----------
test("--http transport: healthz, bearer auth, Origin CSRF guard, MCP round-trip, and privacy stand-off", async () => {
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  await assert.rejects(
    () => startHttpServer(cfg, { host: "127.0.0.1", port: 0, log: () => {} }),
    /requires an auth token/i,
  );
  const handle = await startHttpServer(cfg, {
    host: "127.0.0.1",
    port: 0,
    authToken: "test-http-bearer-token-0123456789abcdef",
    log: () => {},
  });

  try {
    assert.ok(handle.authToken && handle.authToken.length >= 32);
    assert.equal(handle.generatedAuthToken, false);

    const base = `http://127.0.0.1:${handle.port}`;

    // 1. /healthz
    const hz = await fetch(`${base}/healthz`);
    assert.equal(hz.status, 200);
    const hzJson = (await hz.json()) as any;
    assert.equal(hzJson.ok, true);
    assert.equal(hzJson.transport, "streamable-http");
    assert.equal(hzJson.authRequired, true);

    // 2. Missing bearer token -> 401
    const unauth = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(unauth.status, 401);

    // 3. Cross-origin request -> 403
    const evilOrigin = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${handle.authToken}`,
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(evilOrigin.status, 403);

    // 4. Valid MCP initialize + tools/list + browser_status + privacy stand-off
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${handle.authToken}`,
    };

    const initRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "http-test", version: "0.0.1" },
        },
      }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get("mcp-session-id");
    assert.ok(sessionId);
    const initBody = await parseMcpHttpResponse(initRes);
    assert.equal(initBody.result.serverInfo.name, "browser-companion-mcp");

    const authedSessionHeaders = { ...headers, "mcp-session-id": sessionId };

    // Send initialized notification
    await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authedSessionHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });

    // tools/list
    const listRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authedSessionHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(listRes.status, 200);
    const listBody = await parseMcpHttpResponse(listRes);
    assert.ok(listBody.result.tools.some((t: any) => t.name === "browser_status"));

    // Launch browser, open /login page, verify privacy stand-off blocks extract_page
    const launchRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authedSessionHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "launch_browser", arguments: { headless: true } } }),
    });
    assert.equal(launchRes.status, 200);
    const launchBody = await parseMcpHttpResponse(launchRes);
    assert.equal(launchBody.result.isError, undefined);

    const openRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authedSessionHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "open_tab", arguments: { url: `${fixtureBaseUrl}/login` } },
      }),
    });
    const openBody = await parseMcpHttpResponse(openRes);
    const opened = JSON.parse(openBody.result.content[0].text);
    assert.ok(opened.targetId);

    const extractRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: authedSessionHeaders,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "extract_page", arguments: { targetId: opened.targetId } },
      }),
    });
    const extractBody = await parseMcpHttpResponse(extractRes);
    assert.equal(extractBody.result.isError, true);
    assert.match(extractBody.result.content[0].text, /Privacy stand-off active/);

    await handle.companion.stop();
  } finally {
    await handle.close();
  }
});

// ---------- Integration tests for --relay WebSocket transport ----------
test("--relay transport (pinned E2EE): auth headers, MCP round-trip, and 4001 permanent close stops reconnect", async () => {
  const mockRelay = await createMockRelayServer();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  let permanentClose: { code: number; reason: string } | undefined;
  const agentE2ee = new E2eeSession();

  const client = await startRelayClient(cfg, {
    relayUrl: mockRelay.url,
    token: "relay-test-key",
    e2eePeerPubKey: agentE2ee.publicKeyBase64Url,
    pingIntervalMs: 0,
    initialBackoffMs: 50,
    maxBackoffMs: 100,
    log: () => {},
    onPermanentClose: (code, reason) => { permanentClose = { code, reason }; },
  });

  try {
    const conn = await mockRelay.waitForConnection(0);
    await client.waitForOpen();

    assert.equal(conn.headers.authorization, "Bearer relay-test-key");
    assert.ok(String(conn.headers["sec-websocket-protocol"]).includes(RELAY_SUBPROTOCOL));

    const received: any[] = [];
    const waitForFrame = (predicate: (f: any) => boolean) =>
      new Promise<any>((resolve) => {
        const existing = received.find(predicate);
        if (existing) { resolve(existing); return; }
        conn.onText((t) => {
          const parsed = JSON.parse(t);
          if (predicate(parsed)) resolve(parsed);
        });
      });
    conn.onText((t) => received.push(JSON.parse(t)));

    conn.sendText(JSON.stringify({ type: "ready", sessionId: "sess-plain-1", e2eeSupported: true }));
    const compKx = await waitForFrame((f) => f.type === "key_exchange");
    agentE2ee.setPeerPublicKey(compKx.pubKey);
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: agentE2ee.publicKeyBase64Url }));

    const sendEncrypted = async (corrId: string, msg: unknown): Promise<any> => {
      conn.sendText(JSON.stringify({ type: "mcp_request", id: corrId, e2ee: agentE2ee.encrypt(msg, corrId) }));
      const respFrame = await waitForFrame((f) => f.type === "mcp_response" && f.id === corrId);
      assert.ok(isE2eeEnvelope(respFrame.e2ee));
      assert.equal(respFrame.payload, undefined);
      return JSON.parse(agentE2ee.decrypt(respFrame.e2ee, corrId));
    };

    const initResp = await sendEncrypted("c-1", {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "relay-test", version: "0.0.1" } },
    });
    assert.equal(initResp.result.serverInfo.name, "browser-companion-mcp");

    const statusResp = await sendEncrypted("c-2", { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "browser_status", arguments: {} } });
    assert.ok(statusResp.result.content[0].text.includes("running"));

    // Simulate 4001 Key Revoked from relay -> must NOT reconnect
    conn.close(4001, "Key Revoked");
    await new Promise((r) => setTimeout(r, 250));
    assert.equal(mockRelay.connections.length, 1);
    assert.equal(client.permanentCloseCode, 4001);
    assert.equal(permanentClose?.code, 4001);
  } finally {
    await client.close();
    await mockRelay.close();
  }
});

test("--relay transport (e2ee_v1 mode): opaque ciphertext, plaintext rejected, and privacy stand-off enforced locally", async () => {
  const mockRelay = await createMockRelayServer();
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  const agentE2ee = new E2eeSession();

  const client = await startRelayClient(cfg, {
    relayUrl: mockRelay.url,
    token: "relay-e2ee-key",
    e2ee: true,
    e2eePeerPubKey: agentE2ee.publicKeyBase64Url,
    pingIntervalMs: 0,
    log: () => {},
  });

  try {
    const conn = await mockRelay.waitForConnection(0);
    await client.waitForOpen();

    const received: any[] = [];
    const waitForFrame = (predicate: (f: any) => boolean) =>
      new Promise<any>((resolve) => {
        const existing = received.find(predicate);
        if (existing) { resolve(existing); return; }
        conn.onText((t) => {
          const parsed = JSON.parse(t);
          if (predicate(parsed)) resolve(parsed);
        });
      });
    conn.onText((t) => received.push(JSON.parse(t)));

    // Relay sends ready -> companion emits key_exchange
    conn.sendText(JSON.stringify({ type: "ready", sessionId: "sess-e2ee-1", e2eeSupported: true }));
    const compKx = await waitForFrame((f) => f.type === "key_exchange");
    assert.equal(typeof compKx.pubKey, "string");
    agentE2ee.setPeerPublicKey(compKx.pubKey);

    // Agent sends its pubKey through relay
    conn.sendText(JSON.stringify({ type: "key_exchange", pubKey: agentE2ee.publicKeyBase64Url }));

    // Plaintext mcp_request must be rejected with E2EE_REQUIRED
    conn.sendText(JSON.stringify({
      type: "mcp_request",
      id: "plain-attempt",
      payload: { jsonrpc: "2.0", id: 99, method: "tools/list", params: {} },
    }));
    const errFrame = await waitForFrame((f) => f.type === "error" && f.id === "plain-attempt");
    assert.equal(errFrame.code, "E2EE_REQUIRED");

    const sendEncryptedMcp = async (corrId: string, msg: unknown): Promise<any> => {
      const env = agentE2ee.encrypt(msg, corrId);
      conn.sendText(JSON.stringify({ type: "mcp_request", id: corrId, e2ee: env }));
      const respFrame = await waitForFrame((f) => f.type === "mcp_response" && f.id === corrId);
      assert.ok(isE2eeEnvelope(respFrame.e2ee));
      assert.equal(respFrame.payload, undefined); // relay never sees plaintext payload
      return JSON.parse(agentE2ee.decrypt(respFrame.e2ee, corrId));
    };

    const init = await sendEncryptedMcp("e-1", {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "e2ee-agent", version: "0.0.1" } },
    });
    assert.equal(init.result.serverInfo.name, "browser-companion-mcp");

    await sendEncryptedMcp("e-2", {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "launch_browser", arguments: { headless: true } },
    });

    const openedResp = await sendEncryptedMcp("e-3", {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "open_tab", arguments: { url: `${fixtureBaseUrl}/login` } },
    });
    const opened = JSON.parse(openedResp.result.content[0].text);

    const extractResp = await sendEncryptedMcp("e-4", {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "extract_page", arguments: { targetId: opened.targetId } },
    });
    assert.equal(extractResp.result.isError, true);
    assert.match(extractResp.result.content[0].text, /Privacy stand-off active/);

    await client.companion.stop();
  } finally {
    await client.close();
    await mockRelay.close();
  }
});

// AG-INC-008: missing or rejected relay keys stop with a clear message instead of reconnecting forever.
test("relay: missing API key stops with a clear message; rejected key is reported plainly (AG-INC-008)", async () => {
  const http = await import("node:http");
  let seenAuth: string | undefined;
  const srv = http.createServer((req, res) => {
    seenAuth = req.headers.authorization;
    if (seenAuth === "Bearer good-test-key") { res.writeHead(405); res.end(); }
    else { res.writeHead(401); res.end(); }
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  const cfg = loadConfig({ profileDir, port: 0, headless: true }, {});
  try {
    await assert.rejects(
      startRelayClient(cfg, { relayUrl: `ws://127.0.0.1:${port}/relay`, pingIntervalMs: 0, log: () => {} }),
      /No relay API key is set/,
    );
    await assert.rejects(
      startRelayClient(cfg, { relayUrl: `ws://127.0.0.1:${port}/relay`, token: "wrong-test-key", pingIntervalMs: 0, log: () => {} }),
      /rejected the API key \(HTTP 401\)/,
    );
    assert.equal(seenAuth, "Bearer wrong-test-key");
  } finally {
    srv.close();
  }
});

test("relay: CLI accepts the https:// relay address and reports a missing key (AG-INC-008)", async () => {
  const { spawnSync } = await import("node:child_process");
  const bin = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "bin", "browser-companion-mcp");
  const env = { ...process.env, BROWSER_COMPANION_PROFILE_DIR: profileDir } as Record<string, string>;
  delete env.BCM_RELAY_TOKEN; delete env.BROWSER_COMPANION_RELAY_TOKEN; delete env.BCM_AUTH_TOKEN; delete env.BROWSER_COMPANION_AUTH_TOKEN;
  const r = spawnSync(process.execPath, [bin, "--relay", "https://127.0.0.1:9/api/v1/relay"], { env, encoding: "utf8", timeout: 20000 });
  assert.equal(r.status, 1);
  assert.doesNotMatch(r.stderr, /Refusing insecure relay URL/);
  assert.match(r.stderr, /No relay API key is set/);
});
