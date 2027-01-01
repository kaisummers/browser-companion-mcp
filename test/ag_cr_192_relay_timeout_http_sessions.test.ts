// AG-CR-192: BCM-03 (relay timeout vs long tool waits) & BCM-04 (HTTP session cleanup + post-body cap check)
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { loadConfig } from "../src/config.js";
import { startHttpServer } from "../src/http.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { E2eeSession } from "../src/e2ee.js";

const TEST_TOKEN = "ag-cr-192-test-token-0123456789abcdef";

function make_temp_config() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-192-"));
  const cfg = loadConfig(
    {},
    {
      BROWSER_COMPANION_PROFILE_DIR: dir,
      BROWSER_COMPANION_PORT: "0",
      BROWSER_COMPANION_HEADLESS: "1",
      BROWSER_COMPANION_BIN: "/usr/bin/google-chrome",
    },
  );
  return { dir, cfg };
}

// ---------- Minimal RFC 6455 mock WebSocket relay server ----------
interface MockWsConn {
  send_text: (text: string) => void;
  on_text: (cb: (text: string) => void) => void;
  close: () => void;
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
  wait_for_conn: () => Promise<MockWsConn>;
  close: () => Promise<void>;
}> {
  const sockets = new Set<Socket>();
  let conn_resolver: ((c: MockWsConn) => void) | undefined;
  let accepted_conn: MockWsConn | undefined;

  const srv = http.createServer((_req, res) => {
    res.writeHead(426);
    res.end("Upgrade Required");
  });

  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    s.on("close", () => sockets.delete(s));

    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(String(key) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    const headers = [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      "Sec-WebSocket-Accept: " + accept,
      "Sec-WebSocket-Protocol: " + RELAY_SUBPROTOCOL,
      "",
      "",
    ];
    s.write(headers.join("\r\n"));

    const listeners: Array<(t: string) => void> = [];
    let buf = Buffer.alloc(0);
    s.on("data", (chunk: Buffer) => {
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
        const mask = masked ? buf.subarray(offset, offset + 4) : undefined;
        const payload = Buffer.from(buf.subarray(offset + mask_len, offset + mask_len + len));
        if (mask) {
          for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i % 4];
        }
        buf = buf.subarray(offset + mask_len + len);
        if (opcode === 0x1) {
          const text = payload.toString("utf8");
          for (const cb of listeners) cb(text);
        } else if (opcode === 0x8) {
          s.end();
        }
      }
    });

    const conn: MockWsConn = {
      send_text: (text) => s.write(encode_ws_frame(0x1, Buffer.from(text, "utf8"))),
      on_text: (cb) => listeners.push(cb),
      close: () => s.destroy(),
    };
    accepted_conn = conn;
    conn_resolver?.(conn);
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address() as AddressInfo;
  return {
    url: "ws://127.0.0.1:" + addr.port + "/relay",
    wait_for_conn: () =>
      accepted_conn
        ? Promise.resolve(accepted_conn)
        : new Promise<MockWsConn>((resolve) => {
            conn_resolver = resolve;
          }),
    close: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

const bcm03_agent = new E2eeSession();

function send_relay_rpc(conn: MockWsConn, corr_id: string, rpc: Record<string, unknown>): Promise<any> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("No relay response for " + corr_id)), 5000);
    conn.on_text((raw) => {
      let frame: any;
      try { frame = JSON.parse(raw); } catch { return; }
      if (frame?.type === "mcp_response" && frame.id === corr_id) {
        clearTimeout(timer);
        resolve(JSON.parse(bcm03_agent.decrypt(frame.e2ee, corr_id)));
      }
    });
    conn.send_text(JSON.stringify({ type: "mcp_request", id: corr_id, e2ee: bcm03_agent.encrypt(rpc, corr_id) }));
  });
}

test("BCM-03: relay mode caps long tool waits safely below the 60 s relay dispatch timeout", async () => {
  const { dir, cfg } = make_temp_config();
  const relay = await create_mock_relay();
  let client: Awaited<ReturnType<typeof startRelayClient>> | undefined;

  try {
    client = await startRelayClient(cfg, {
      relayUrl: relay.url,
      token: TEST_TOKEN,
      e2eePeerPubKey: bcm03_agent.publicKeyBase64Url,
      pingIntervalMs: 60_000,
      log: () => {},
    });
    const conn = await relay.wait_for_conn();
    const kx_wait = new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no key_exchange")), 5000);
      conn.on_text((raw) => {
        let frame: any;
        try { frame = JSON.parse(raw); } catch { return; }
        if (frame?.type === "key_exchange") { clearTimeout(timer); resolve(frame); }
      });
    });
    conn.send_text(JSON.stringify({ type: "ready", sessionId: "s-bcm-03" }));
    const kx = await kx_wait;
    bcm03_agent.setPeerPublicKey(kx.pubKey);
    conn.send_text(JSON.stringify({ type: "key_exchange", pubKey: bcm03_agent.publicKeyBase64Url }));
    await client.waitForOpen(5000);

    const seen: Record<string, number | undefined> = {};
    (client.companion as any).waitForPrivacyRelease = async (_tid: unknown, opts?: { timeoutMs?: number }) => {
      seen["privacy_" + Object.keys(seen).length] = opts?.timeoutMs;
      return { released: false, timedOut: true, waitedMs: 0 };
    };
    (client.companion as any).waitFor = async (_tid: unknown, p?: { timeoutMs?: number }) => {
      seen.wait_for = p?.timeoutMs;
      return { met: false, timedOut: true, waitedMs: 0 };
    };
    (client.companion as any).waitForUser = async (_tid: unknown, p?: { timeoutMs?: number }) => {
      seen["user_" + Object.keys(seen).length] = p?.timeoutMs;
      return { met: false, userFinished: false, timedOut: true, waitedMs: 0 };
    };

    // 1. wait_for_privacy_release with 600_000 ms (explicit max)
    const r1 = await send_relay_rpc(conn, "c1", {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "wait_for_privacy_release", arguments: { timeoutMs: 600_000 } },
    });
    assert.ok(!r1.error, "unexpected error: " + JSON.stringify(r1.error));

    // 2. wait_for_privacy_release with omitted timeoutMs (default 240_000 ms)
    const r2 = await send_relay_rpc(conn, "c2", {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "wait_for_privacy_release", arguments: {} },
    });
    assert.ok(!r2.error);

    // 3. wait_for with 120_000 ms
    const r3 = await send_relay_rpc(conn, "c3", {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "wait_for", arguments: { selector: "#never", timeoutMs: 120_000 } },
    });
    assert.ok(!r3.error);

    // 4. wait_for_user with 120_000 ms and default (60_000 ms)
    const r4 = await send_relay_rpc(conn, "c4", {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "wait_for_user", arguments: { timeoutMs: 120_000 } },
    });
    assert.ok(!r4.error);

    const r5 = await send_relay_rpc(conn, "c5", {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "wait_for_user", arguments: {} },
    });
    assert.ok(!r5.error);

    const RELAY_TIMEOUT_MS = 60_000;
    for (const [label, timeout_ms] of Object.entries(seen)) {
      assert.equal(typeof timeout_ms, "number", label + " must pass an explicit capped timeoutMs over relay");
      assert.ok(
        (timeout_ms as number) > 0 && (timeout_ms as number) < RELAY_TIMEOUT_MS,
        label + " timeoutMs=" + timeout_ms + " must be strictly below relay timeout " + RELAY_TIMEOUT_MS,
      );
    }
  } finally {
    if (client) await client.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function delayed_post(
  port: number,
  body: unknown,
  delay_ms: number,
  extra_headers: Record<string, string> = {},
): Promise<{ status: number; session_id: string | null }> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path: "/mcp",
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: "Bearer " + TEST_TOKEN,
          "content-length": Buffer.byteLength(payload),
          ...extra_headers,
        },
      },
      (res) => {
        res.resume();
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            session_id: (res.headers["mcp-session-id"] as string | undefined) ?? null,
          }),
        );
      },
    );
    req.on("error", reject);
    // Flush headers first so the server reaches readJsonBody() before the body arrives.
    req.flushHeaders();
    setTimeout(() => {
      req.end(payload);
    }, delay_ms);
  });
}

test("BCM-04a: concurrent first requests without mcp-session-id cannot race past maxSessions", async () => {
  const { dir, cfg } = make_temp_config();
  const handle = await startHttpServer(cfg, {
    host: "127.0.0.1",
    port: 0,
    authToken: TEST_TOKEN,
    maxSessions: 2,
    log: () => {},
  });

  try {
    const init_body = (id: number) => ({
      jsonrpc: "2.0",
      id,
      method: "initialize",
      params: {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "bcm-04-race", version: "0" },
      },
    });

    const replies = await Promise.all([
      delayed_post(handle.port, init_body(1), 50),
      delayed_post(handle.port, init_body(2), 50),
      delayed_post(handle.port, init_body(3), 50),
      delayed_post(handle.port, init_body(4), 50),
      delayed_post(handle.port, init_body(5), 50),
    ]);

    const ok = replies.filter((r) => r.status === 200);
    const capped = replies.filter((r) => r.status === 429);
    assert.equal(ok.length, 2, "expected at most 2 sessions opened, got " + ok.length + " (statuses: " + replies.map((r) => r.status).join(",") + ")");
    assert.equal(capped.length, 3, "expected 3 requests rejected with 429, got " + capped.length);
  } finally {
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("BCM-04b: first request without mcp-session-id that fails to initialize closes its McpServer", async () => {
  const { dir, cfg } = make_temp_config();
  const handle = await startHttpServer(cfg, {
    host: "127.0.0.1",
    port: 0,
    authToken: TEST_TOKEN,
    maxSessions: 4,
    log: () => {},
  });

  const orig_close = McpServer.prototype.close;
  let server_close_calls = 0;
  McpServer.prototype.close = async function (this: McpServer) {
    server_close_calls += 1;
    return orig_close.call(this);
  };

  try {
    // Non-initialize POST without mcp-session-id: StreamableHTTPServerTransport returns 400 and never initializes a session.
    const reply = await delayed_post(
      handle.port,
      { jsonrpc: "2.0", id: 99, method: "tools/list", params: {} },
      0,
    );
    assert.equal(reply.status, 400);
    assert.equal(reply.session_id, null);
    assert.ok(
      server_close_calls >= 1,
      "expected uninitialized McpServer to be closed in finally, but close() was called " + server_close_calls + " times",
    );
  } finally {
    McpServer.prototype.close = orig_close;
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("BCM-03 non-relay parity: HTTP transport preserves full 600_000 ms wait_for_privacy_release bound", async () => {
  const { dir, cfg } = make_temp_config();
  const handle = await startHttpServer(cfg, {
    host: "127.0.0.1",
    port: 0,
    authToken: TEST_TOKEN,
    maxSessions: 4,
    log: () => {},
  });

  try {
    let seen_timeout: number | undefined;
    (handle.companion as any).waitForPrivacyRelease = async (_tid: unknown, opts?: { timeoutMs?: number }) => {
      seen_timeout = opts?.timeoutMs;
      return { released: false, timedOut: true, waitedMs: 0 };
    };

    const init_reply = await delayed_post(
      handle.port,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "bcm-03-http-parity", version: "0" },
        },
      },
      0,
    );
    assert.equal(init_reply.status, 200);
    assert.ok(init_reply.session_id);

    const call_reply = await delayed_post(
      handle.port,
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "wait_for_privacy_release", arguments: { timeoutMs: 600_000 } },
      },
      0,
      { "mcp-session-id": init_reply.session_id! },
    );
    assert.equal(call_reply.status, 200);
    assert.equal(seen_timeout, 600_000);
  } finally {
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
