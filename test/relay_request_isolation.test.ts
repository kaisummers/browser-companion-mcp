import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession, isE2eeEnvelope } from "../src/e2ee.js";

// AG-CR-190: regression tests proving concurrent relay callers using the same JSON-RPC id
// (e.g. two agents both starting at id: 1) never receive each other's responses or time out.

interface MockWsConn {
  send_text: (text: string) => void;
  close: (code?: number, reason?: string) => void;
  on_text: (cb: (text: string) => void) => void;
}

function encode_ws_frame(opcode: number, payload: Buffer): Buffer {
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

async function create_mock_relay(): Promise<{
  url: string;
  wait_for_connection: (index?: number) => Promise<MockWsConn>;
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

    const resp_headers = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
    ];
    if (proto && String(proto).includes(RELAY_SUBPROTOCOL)) {
      resp_headers.push(`Sec-WebSocket-Protocol: ${RELAY_SUBPROTOCOL}`);
    }
    resp_headers.push("", "");
    s.write(resp_headers.join("\r\n"));

    const text_listeners: Array<(t: string) => void> = [];
    let buf = Buffer.alloc(0);

    const conn: MockWsConn = {
      send_text(text: string) {
        if (!s.destroyed) s.write(encode_ws_frame(0x1, Buffer.from(text, "utf8")));
      },
      close(code = 1000, reason = "") {
        if (s.destroyed) return;
        const r = Buffer.from(reason, "utf8");
        const p = Buffer.alloc(2 + r.length);
        p.writeUInt16BE(code, 0);
        r.copy(p, 2);
        s.write(encode_ws_frame(0x8, p));
        s.end();
      },
      on_text(cb) {
        text_listeners.push(cb);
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
        const mask_len = masked ? 4 : 0;
        if (buf.length < offset + mask_len + len) return;
        const mask_key = masked ? buf.subarray(offset, offset + 4) : null;
        const data = Buffer.from(buf.subarray(offset + mask_len, offset + mask_len + len));
        buf = buf.subarray(offset + mask_len + len);
        if (mask_key) {
          for (let i = 0; i < data.length; i++) data[i] ^= mask_key[i % 4];
        }
        if (opcode === 0x1) {
          const text = data.toString("utf8");
          for (const cb of text_listeners) cb(text);
        } else if (opcode === 0x8) {
          s.end();
        } else if (opcode === 0x9) {
          s.write(encode_ws_frame(0xa, data));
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
    url: `ws://127.0.0.1:${port}/relay`,
    wait_for_connection(index = 0) {
      if (connections[index]) return Promise.resolve(connections[index]);
      return new Promise((resolve) => waiters.push({ index, resolve }));
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

function make_frame_waiter(conn: MockWsConn): {
  received: any[];
  wait_for_frame: (predicate: (f: any) => boolean, timeout_ms?: number) => Promise<any>;
} {
  const received: any[] = [];
  conn.on_text((t) => received.push(JSON.parse(t)));
  const wait_for_frame = (predicate: (f: any) => boolean, timeout_ms = 5_000) =>
    new Promise<any>((resolve, reject) => {
      const existing = received.find(predicate);
      if (existing) { resolve(existing); return; }
      const timer = setTimeout(() => {
        reject(new Error(`Timed out after ${timeout_ms}ms waiting for relay frame (received ${received.length} frames)`));
      }, timeout_ms);
      conn.on_text((t) => {
        const parsed = JSON.parse(t);
        if (predicate(parsed)) {
          clearTimeout(timer);
          resolve(parsed);
        }
      });
    });
  return { received, wait_for_frame };
}


async function relay_e2ee_handshake(conn: { send_text: (t: string) => void }, agent: E2eeSession, wait_for_frame: (pred: (f: any) => boolean, timeoutMs?: number) => Promise<any>, session_id: string) {
  conn.send_text(JSON.stringify({ type: "ready", sessionId: session_id, e2eeSupported: true }));
  const kx = await wait_for_frame((f) => f.type === "key_exchange");
  agent.setPeerPublicKey(kx.pubKey);
  conn.send_text(JSON.stringify({ type: "key_exchange", pubKey: agent.publicKeyBase64Url }));
}

function send_e2ee_request(conn: { send_text: (t: string) => void }, agent: E2eeSession, id: string, payload: unknown, agentName?: string) {
  const frame: Record<string, unknown> = { type: "mcp_request", id, e2ee: agent.encrypt(payload, id) };
  if (agentName) frame.agentName = agentName;
  conn.send_text(JSON.stringify(frame));
}

function decrypt_response(agent: E2eeSession, frame: any, id: string) {
  return { ...frame, payload: JSON.parse(agent.decrypt(frame.e2ee, id)) };
}

let profile_dir = "";

before(() => {
  profile_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-190-"));
});

after(() => {
  if (profile_dir) fs.rmSync(profile_dir, { recursive: true, force: true });
});

test("AG-CR-190: concurrent relay requests sharing JSON-RPC id: 1 receive their own responses without cross-delivery or timeout", async () => {
  const mock_relay = await create_mock_relay();
  const cfg = loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {});
  const agent_e2ee = new E2eeSession();
  const client = await startRelayClient(cfg, {
    relayUrl: mock_relay.url,
    token: "relay-isolation-test-key",
    e2eePeerPubKey: agent_e2ee.publicKeyBase64Url,
    pingIntervalMs: 0,
    log: () => {},
  });

  try {
    const conn = await mock_relay.wait_for_connection(0);
    await client.waitForOpen();
    const { received, wait_for_frame } = make_frame_waiter(conn);

    await relay_e2ee_handshake(conn, agent_e2ee, wait_for_frame, "sess-iso-1");

    // Initialize MCP session
    send_e2ee_request(conn, agent_e2ee, "corr-init", {
        jsonrpc: "2.0",
        id: 0,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "iso-test", version: "0.0.1" } },
      });
    await wait_for_frame((f) => f.type === "mcp_response" && f.id === "corr-init");

    // Send TWO concurrent requests with identical caller JSON-RPC id: 1 (and numeric vs string "1")
    const p_alpha = wait_for_frame((f) => f.type === "mcp_response" && f.id === "corr-alpha", 4_000);
    const p_beta = wait_for_frame((f) => f.type === "mcp_response" && f.id === "corr-beta", 4_000);
    const p_gamma = wait_for_frame((f) => f.type === "mcp_response" && f.id === "corr-gamma", 4_000);

    send_e2ee_request(conn, agent_e2ee, "corr-alpha", { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }, "AgentAlpha");
    send_e2ee_request(conn, agent_e2ee, "corr-beta", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "browser_status", arguments: {} } }, "AgentBeta");
    send_e2ee_request(conn, agent_e2ee, "corr-gamma", { jsonrpc: "2.0", id: "1", method: "ping", params: {} }, "AgentGamma");

    const [raw_alpha, raw_beta, raw_gamma] = await Promise.all([p_alpha, p_beta, p_gamma]);
    const resp_alpha = decrypt_response(agent_e2ee, raw_alpha, "corr-alpha");
    const resp_beta = decrypt_response(agent_e2ee, raw_beta, "corr-beta");
    const resp_gamma = decrypt_response(agent_e2ee, raw_gamma, "corr-gamma");

    // Original caller ids (including number vs string type) must be restored
    assert.strictEqual(resp_alpha.payload.id, 1);
    assert.strictEqual(resp_beta.payload.id, 1);
    assert.strictEqual(resp_gamma.payload.id, "1");

    // Each caller must receive its own response, never another caller's
    assert.ok(Array.isArray(resp_alpha.payload.result?.tools), "AgentAlpha must receive tools/list result");
    assert.ok(
      resp_beta.payload.result?.content?.[0]?.text?.includes("running"),
      "AgentBeta must receive browser_status result",
    );
    assert.deepEqual(resp_gamma.payload.result, {}, "AgentGamma must receive ping result");

    // No orphaned responses leaked as mcp_notification
    const leaked_notifications = received.filter((f) => f.type === "mcp_notification");
    assert.equal(leaked_notifications.length, 0, "No response should leak via mcp_notification");
  } finally {
    await client.close();
    await mock_relay.close();
  }
});

test("AG-CR-190: two concurrent agents fetching distinct pages with JSON-RPC id: 1 never receive each other's page data", async () => {
  const site = http.createServer((req, res) => {
    if (req.url === "/alpha") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Alpha Vault</title></head><body><h1>ALPHA_ONLY_PAGE_DATA_9911</h1></body></html>");
      return;
    }
    if (req.url === "/beta") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><head><title>Beta Vault</title></head><body><h1>BETA_ONLY_PAGE_DATA_2288</h1></body></html>");
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });
  await new Promise<void>((resolve) => site.listen(0, "127.0.0.1", resolve));
  const site_port = (site.address() as AddressInfo).port;
  const alpha_url = `http://127.0.0.1:${site_port}/alpha`;
  const beta_url = `http://127.0.0.1:${site_port}/beta`;

  const mock_relay = await create_mock_relay();
  const cfg = loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {});
  const agent_e2ee = new E2eeSession();
  const client = await startRelayClient(cfg, {
    relayUrl: mock_relay.url,
    token: "relay-page-isolation-key",
    e2eePeerPubKey: agent_e2ee.publicKeyBase64Url,
    pingIntervalMs: 0,
    log: () => {},
  });

  try {
    const conn = await mock_relay.wait_for_connection(0);
    await client.waitForOpen();
    const { wait_for_frame } = make_frame_waiter(conn);

    await relay_e2ee_handshake(conn, agent_e2ee, wait_for_frame, "sess-page-iso");
    send_e2ee_request(conn, agent_e2ee, "init", {
        jsonrpc: "2.0",
        id: 0,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "page-iso", version: "0.0.1" } },
      });
    await wait_for_frame((f) => f.type === "mcp_response" && f.id === "init");

    // Launch browser once before the concurrent open_tab + extract_page race
    send_e2ee_request(conn, agent_e2ee, "launch", { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "launch_browser", arguments: {} } });
    await wait_for_frame((f) => f.type === "mcp_response" && f.id === "launch", 20_000);

    // Open two distinct tabs (one per agent), then concurrently extract both using JSON-RPC id: 1
    send_e2ee_request(conn, agent_e2ee, "open-a", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "open_tab", arguments: { url: alpha_url } } }, "AgentAlpha");
    const open_a = decrypt_response(agent_e2ee, await wait_for_frame((f) => f.type === "mcp_response" && f.id === "open-a", 15_000), "open-a");

    send_e2ee_request(conn, agent_e2ee, "open-b", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "open_tab", arguments: { url: beta_url } } }, "AgentBeta");
    const open_b = decrypt_response(agent_e2ee, await wait_for_frame((f) => f.type === "mcp_response" && f.id === "open-b", 15_000), "open-b");
    assert.strictEqual(open_a.payload.id, 1);
    assert.strictEqual(open_b.payload.id, 1);

    const tab_a = JSON.parse(open_a.payload.result.content[0].text);
    const tab_b = JSON.parse(open_b.payload.result.content[0].text);
    assert.equal(tab_a.url, alpha_url, "AgentAlpha must receive Alpha tab");
    assert.equal(tab_b.url, beta_url, "AgentBeta must receive Beta tab");

    // Both agents concurrently extract their own page using JSON-RPC id: 1
    const ext_a_p = wait_for_frame((f) => f.type === "mcp_response" && f.id === "ext-a", 10_000);
    const ext_b_p = wait_for_frame((f) => f.type === "mcp_response" && f.id === "ext-b", 10_000);

    send_e2ee_request(conn, agent_e2ee, "ext-a", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "extract_page", arguments: { targetId: tab_a.targetId } } }, "AgentAlpha");
    send_e2ee_request(conn, agent_e2ee, "ext-b", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "extract_page", arguments: { targetId: tab_b.targetId } } }, "AgentBeta");

    const [raw_ext_a, raw_ext_b] = await Promise.all([ext_a_p, ext_b_p]);
    const ext_a = decrypt_response(agent_e2ee, raw_ext_a, "ext-a");
    const ext_b = decrypt_response(agent_e2ee, raw_ext_b, "ext-b");
    assert.strictEqual(ext_a.payload.id, 1);
    assert.strictEqual(ext_b.payload.id, 1);

    const text_a = ext_a.payload.result.content[0].text;
    const text_b = ext_b.payload.result.content[0].text;
    assert.ok(text_a.includes("ALPHA_ONLY_PAGE_DATA_9911"), "AgentAlpha must receive Alpha page data");
    assert.ok(!text_a.includes("BETA_ONLY_PAGE_DATA_2288"), "AgentAlpha must NOT receive Beta page data");
    assert.ok(text_b.includes("BETA_ONLY_PAGE_DATA_2288"), "AgentBeta must receive Beta page data");
    assert.ok(!text_b.includes("ALPHA_ONLY_PAGE_DATA_9911"), "AgentBeta must NOT receive Alpha page data");
  } finally {
    await client.companion.stop().catch(() => {});
    await client.close();
    await mock_relay.close();
    await new Promise<void>((resolve) => site.close(() => resolve()));
  }
});

test("AG-CR-190: e2ee_v1 concurrent relay requests sharing JSON-RPC id: 1 stay isolated and preserve caller id", async () => {
  const mock_relay = await create_mock_relay();
  const cfg = loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {});
  const agent_e2ee = new E2eeSession();
  const client = await startRelayClient(cfg, {
    relayUrl: mock_relay.url,
    token: "relay-e2ee-iso-key",
    e2ee: true,
    e2eePeerPubKey: agent_e2ee.publicKeyBase64Url,
    pingIntervalMs: 0,
    log: () => {},
  });

  try {
    const conn = await mock_relay.wait_for_connection(0);
    await client.waitForOpen();
    const { wait_for_frame } = make_frame_waiter(conn);

    conn.send_text(JSON.stringify({ type: "ready", sessionId: "sess-e2ee-iso", e2eeSupported: true }));
    const comp_kx = await wait_for_frame((f) => f.type === "key_exchange");
    agent_e2ee.setPeerPublicKey(comp_kx.pubKey);
    conn.send_text(JSON.stringify({ type: "key_exchange", pubKey: agent_e2ee.publicKeyBase64Url }));

    const send_e2ee = (corr_id: string, msg: unknown) => {
      const env = agent_e2ee.encrypt(msg, corr_id);
      conn.send_text(JSON.stringify({ type: "mcp_request", id: corr_id, e2ee: env }));
    };

    send_e2ee("e-init", {
      jsonrpc: "2.0",
      id: 0,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "e2ee-iso", version: "0.0.1" } },
    });
    await wait_for_frame((f) => f.type === "mcp_response" && f.id === "e-init");

    const p_a = wait_for_frame((f) => f.type === "mcp_response" && f.id === "e-alpha", 4_000);
    const p_b = wait_for_frame((f) => f.type === "mcp_response" && f.id === "e-beta", 4_000);

    send_e2ee("e-alpha", { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
    send_e2ee("e-beta", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "browser_status", arguments: {} } });

    const [frame_a, frame_b] = await Promise.all([p_a, p_b]);
    assert.ok(isE2eeEnvelope(frame_a.e2ee));
    assert.ok(isE2eeEnvelope(frame_b.e2ee));

    const resp_a = JSON.parse(agent_e2ee.decrypt(frame_a.e2ee, "e-alpha"));
    const resp_b = JSON.parse(agent_e2ee.decrypt(frame_b.e2ee, "e-beta"));

    assert.strictEqual(resp_a.id, 1);
    assert.strictEqual(resp_b.id, 1);
    assert.ok(Array.isArray(resp_a.result?.tools));
    assert.ok(resp_b.result?.content?.[0]?.text?.includes("running"));
  } finally {
    await client.close();
    await mock_relay.close();
  }
});
