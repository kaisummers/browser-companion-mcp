/**
 * AG-CR-243: lasting per-instance companion identity key + pinned local stdio MCP bridge.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo, Socket } from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { loadConfig } from "../src/config.js";
import {
  E2EE_V2_VERSION,
  E2eeSession,
  build_e2ee_v2_aad,
  generateKeyPair,
} from "../src/e2ee.js";
import {
  E2EE_KX_V2,
  IDENTITY_KEY_FILE,
  load_or_create_identity_key,
  rotate_identity_key,
  sign_ephemeral_key_exchange,
  derive_kx_v2_salt,
  validate_identity_instance,
  verify_ephemeral_key_exchange,
} from "../src/identity_key_store.js";
import {
  PIN_FILE_NAME,
  load_saved_pin,
  parse_pin_input,
  pin_file_path,
} from "../src/pin_store.js";
import { start_relay_bridge } from "../src/bridge.js";
import { RELAY_SUBPROTOCOL, RelayMcpTransport, startRelayClient } from "../src/relay.js";
import {
  reset_locked_keyring_memory_for_tests,
  type runner,
} from "../src/relay-key-store.js";

const cli = fileURLToPath(new URL("../src/index.js", import.meta.url));

function make_temp_dir(prefix = "bcm-ag243-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  if (process.platform !== "win32") fs.chmodSync(dir, 0o700);
  return dir;
}

// ---------- Minimal zero-dependency RFC 6455 mock WebSocket relay ----------
interface MockWsConn {
  path: string;
  send_text: (text: string) => void;
  close: (code?: number, reason?: string) => void;
  on_text: (cb: (text: string) => void) => void;
  received: string[];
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

async function create_mock_relay(options: {
  /** Automatically pair /companion and /client sockets and forward frames between them. */
  auto_forward?: boolean;
  /** Optional fake companionPubKey injected into ready/status frames (must be ignored by bridge). */
  inject_status_companion_pub_key?: string;
} = {}): Promise<{
  base_ws_url: string;
  companion_url: string;
  client_url: string;
  connections: MockWsConn[];
  forwarded_client_frames: Record<string, unknown>[];
  wait_for_conn: (pred: (c: MockWsConn) => boolean, timeout_ms?: number) => Promise<MockWsConn>;
  close: () => Promise<void>;
}> {
  const connections: MockWsConn[] = [];
  const forwarded_client_frames: Record<string, unknown>[] = [];
  const sockets = new Set<Socket>();
  let companion_conn: MockWsConn | undefined;
  let client_conn: MockWsConn | undefined;
  const waiters: Array<{ pred: (c: MockWsConn) => boolean; resolve: (c: MockWsConn) => void }> = [];

  const srv = http.createServer((req, res) => {
    if (req.url?.includes("/status")) {
      if (!companion_conn) {
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "COMPANION_OFFLINE",
            ...(options.inject_status_companion_pub_key
              ? { companionPubKey: options.inject_status_companion_pub_key }
              : {}),
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          connected: true,
          ...(options.inject_status_companion_pub_key
            ? { companionPubKey: options.inject_status_companion_pub_key }
            : {}),
        }),
      );
      return;
    }
    res.writeHead(200);
    res.end("ok");
  });

  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    s.on("close", () => {
      sockets.delete(s);
      if (companion_conn === conn) companion_conn = undefined;
      if (client_conn === conn) client_conn = undefined;
    });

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

    const listeners: Array<(t: string) => void> = [];
    const received: string[] = [];
    let buf = Buffer.alloc(0);

    const conn: MockWsConn = {
      path: req.url || "/",
      received,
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
        listeners.push(cb);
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
        const mask = masked ? buf.subarray(offset, offset + 4) : undefined;
        const payload = Buffer.from(buf.subarray(offset + mask_len, offset + mask_len + len));
        buf = buf.subarray(offset + mask_len + len);
        if (mask) {
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
        }
        if (opcode === 0x8) {
          s.end();
          return;
        }
        if (opcode === 0x9) {
          s.write(encode_ws_frame(0xa, payload));
          continue;
        }
        if (opcode === 0x1) {
          const txt = payload.toString("utf8");
          received.push(txt);
          for (const cb of listeners) cb(txt);
        }
      }
    });

    connections.push(conn);
    if (conn.path.includes("/companion")) {
      companion_conn = conn;
      if (options.auto_forward) {
        conn.on_text((txt) => {
          client_conn?.send_text(txt);
        });
        conn.send_text(JSON.stringify({ type: "ready", sessionId: "sess-test-1", e2eeSupported: true }));
      }
    } else if (conn.path.includes("/client")) {
      client_conn = conn;
      if (options.auto_forward) {
        conn.on_text((txt) => {
          try { forwarded_client_frames.push(JSON.parse(txt) as Record<string, unknown>); } catch { /* ignore */ }
          companion_conn?.send_text(txt);
        });
        conn.send_text(
          JSON.stringify({
            type: "ready",
            sessionId: "sess-test-1",
            e2eeSupported: true,
            ...(options.inject_status_companion_pub_key
              ? { companionPubKey: options.inject_status_companion_pub_key }
              : {}),
          }),
        );
      }
    }

    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].pred(conn)) {
        const w = waiters.splice(i, 1)[0];
        w.resolve(conn);
      }
    }
  });

  await new Promise<void>((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const port = (srv.address() as AddressInfo).port;
  const base_ws_url = `ws://127.0.0.1:${port}`;

  return {
    base_ws_url,
    companion_url: `${base_ws_url}/companion`,
    client_url: `${base_ws_url}/client`,
    connections,
    forwarded_client_frames,
    wait_for_conn(pred, timeout_ms = 5000) {
      const existing = connections.find(pred);
      if (existing) return Promise.resolve(existing);
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("Timed out waiting for mock relay connection")), timeout_ms);
        waiters.push({
          pred,
          resolve: (c) => { clearTimeout(timer); resolve(c); },
        });
      });
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

function make_mock_keyring_runner(store = new Map<string, string>(), locked = false): runner {
  return async (cmd, args, stdin) => {
    if (cmd === "/usr/bin/busctl") {
      if (args.includes("ReadAlias")) return { code: 0, stdout: 'o "/org/freedesktop/secrets/collection/login"\n', stderr: "", missing: false };
      if (args.includes("Locked")) return { code: 0, stdout: `v b ${locked ? "true" : "false"}\n`, stderr: "", missing: false };
      if (args.includes("SearchItems")) return { code: 0, stdout: "aoao 0 0\n", stderr: "", missing: false };
      return { code: 1, stdout: "", stderr: "unexpected busctl call", missing: false };
    }
    if (cmd !== "/usr/bin/secret-tool") return { code: null, stdout: "", stderr: "", missing: true };
    if (args[0] === "--version") return { code: 0, stdout: "secret-tool 0.21", stderr: "", missing: false };
    if (locked) return { code: 1, stdout: "", stderr: "Cannot unlock keyring: collection is locked", missing: false };
    const op = args[0];
    if (op === "store") {
      const attr_start = args.indexOf("service");
      const key = args.slice(attr_start).join("|");
      store.set(key, stdin ?? "");
      return { code: 0, stdout: "", stderr: "", missing: false };
    }
    if (op === "lookup") {
      const attr_start = args.indexOf("service");
      const key = args.slice(attr_start).join("|");
      const val = store.get(key);
      if (val === undefined) return { code: 1, stdout: "", stderr: "", missing: false };
      return { code: 0, stdout: val + "\n", stderr: "", missing: false };
    }
    if (op === "clear") {
      const attr_start = args.indexOf("service");
      const key = args.slice(attr_start).join("|");
      store.delete(key);
      return { code: 0, stdout: "", stderr: "", missing: false };
    }
    return { code: 1, stdout: "", stderr: "unknown", missing: false };
  };
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function world() {
  const dir = make_temp_dir(); const relay = await create_mock_relay({ auto_forward: true }); const client_kp = generateKeyPair(); const profile = path.join(dir, "p"); fs.mkdirSync(profile, { mode: 0o700 });
  const logs: string[] = [];
  const comp = await startRelayClient(loadConfig({ profileDir: profile, port: 0, headless: true }, {}), { relayUrl: relay.companion_url, token: "t", e2eePeerPubKey: client_kp.publicKeyBase64Url, pingIntervalMs: 0, instance: "pb", identity_key_store_options: { instance: "pb", data_dir: path.join(dir, "id"), disable_keyring: true }, log: (m) => logs.push(m) });
  await comp.waitForOpen();
  const bridge = async (more: Record<string, unknown> = {}) => {
    const input = new PassThrough(), output = new PassThrough(), lines: string[] = [], log: string[] = []; let buf = "", fatal = "";
    output.on("data", (d) => { buf += d.toString("utf8"); let at; while ((at = buf.indexOf("\n")) >= 0) { if (buf.slice(0, at).trim()) lines.push(buf.slice(0, at)); buf = buf.slice(at + 1); } });
    const handle = await start_relay_bridge({ relay_url: relay.client_url, token: "t", instance: "pb", pin: comp.identity_key!.fingerprint_grouped, data_dir: path.join(dir, "b"), client_key_pair: client_kp, input, output, ping_interval_ms: 0, log: (m) => log.push(m), on_fatal_error: (e) => { fatal = e.message; }, ...more });
    const ask = (id: number, method = "ping", params: unknown = {}) => input.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    const got = async (id: number, ms = 4000) => { for (const end = Date.now() + ms; Date.now() < end; await wait(20)) { const one = lines.map((l) => JSON.parse(l)).find((m) => m.id === id); if (one) return one; } return null; };
    return { handle, input, lines, log, ask, got, fatal: () => fatal };
  };
  return { dir, relay, comp, logs, client_kp, bridge, end: async (...some: Array<{ handle: { close: () => Promise<void> } }>) => { for (const one of some) await one.handle.close(); await comp.close(); await relay.close(); fs.rmSync(dir, { recursive: true, force: true }); } };
}
const init = { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "pb", version: "1" } };


const kr = { platform: "linux" as const, is_executable: (p: string) => p === "/usr/bin/secret-tool" || p === "/usr/bin/busctl" };
const gone = async () => ({ code: null, stdout: "", stderr: "", missing: true });
test("PC1: a slow answer for the old bridge isn't taken by the new one", async () => {
  const real = RelayMcpTransport.prototype.dispatch; const slow: Record<string, number> = { "tools/list": 700, ping: 1500 };
  (RelayMcpTransport.prototype as any).dispatch = async function (msg: any, ...more: any[]) { await wait(slow[msg.method] ?? 0); return (real as any).call(this, msg, ...more); };
  try {
    const w = await world(); const one = await w.bridge(); await one.handle.wait_for_verified(); one.ask(1, "initialize", init); assert.ok(await one.got(1)); one.ask(2, "tools/list"); await wait(100); await one.handle.close();
    const two = await w.bridge(); await two.handle.wait_for_verified(); two.ask(2, "ping"); const taken = await two.got(2, 3000); await w.end(two); assert.ok(taken); assert.equal((taken as any).result?.tools, undefined, "it asked for a ping and got the old list of tools");
  } finally { (RelayMcpTransport.prototype as any).dispatch = real; }
});
test("PC2: the same signed greeting again, in the same connection", async () => {
  const w = await world(); const one = await w.bridge(); await one.handle.wait_for_verified(); one.ask(1, "initialize", init); assert.ok(await one.got(1));
  const comp = w.relay.connections.find((c) => c.path.includes("/companion"))!, hello = comp.received.map((t) => JSON.parse(t)).filter((f) => f.type === "key_exchange" && f.clientNonce).at(-1); assert.ok(hello);
  w.relay.connections.filter((c) => c.path.includes("/client")).at(-1)!.send_text(JSON.stringify(hello)); await wait(200); one.ask(2, "tools/list"); const answer = await one.got(2);
  const nonces = w.relay.forwarded_client_frames.filter((f) => f.type === "mcp_request").map((f: any) => f.e2ee.nonce); await w.end(one); assert.ok(answer); assert.equal(new Set(nonces).size, nonces.length, "a nonce was used twice");
});
test("PC3: a request the relay held back is brought back to life after a restart", async () => {
  const w = await world(); const one = await w.bridge(); await one.handle.wait_for_verified(); one.ask(1, "initialize", init); assert.ok(await one.got(1));
  const held = (one.handle.e2ee as E2eeSession).encrypt(JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list", params: {} }), build_e2ee_v2_aad("c2s", "mcp_request", "9"), E2EE_V2_VERSION);
  const comp = w.relay.connections.find((c) => c.path.includes("/companion"))!, hello = comp.received.map((t) => JSON.parse(t)).filter((f) => f.type === "key_exchange" && f.clientNonce).at(-1); await one.handle.close(); await wait(100);
  const two = await w.bridge(); await two.handle.wait_for_verified(); two.ask(1, "initialize", init); assert.ok(await two.got(1));
  comp.send_text(JSON.stringify({ type: "mcp_request", id: "9", e2ee: held })); await wait(200); const before = comp.received.map((t) => JSON.parse(t)).some((f) => f.type === "mcp_response" && f.id === "9");
  comp.send_text(JSON.stringify({ type: "key_exchange", pubKey: w.client_kp.publicKeyBase64Url, v: "e2ee_v2", supportedVersions: ["e2ee_v2"], salt: derive_kx_v2_salt(hello.clientNonce, hello.companionNonce).toString("base64url") }));
  comp.send_text(JSON.stringify({ type: "mcp_request", id: "9", e2ee: held })); await wait(400); const after = comp.received.map((t) => JSON.parse(t)).some((f) => f.type === "mcp_response" && f.id === "9"); await w.end(two); assert.equal(before, false, "taken even without the old salt"); assert.equal(after, false, "the old request ran, after the relay sent the old salt");
});
test("PC4: a key that was in the keyring before the note existed", async () => {
  const dir = make_temp_dir(); reset_locked_keyring_memory_for_tests(); const o = { instance: "x", data_dir: path.join(dir, "x"), ...kr }, run = make_mock_keyring_runner(new Map());
  const a = await load_or_create_identity_key({ ...o, run }); const find = (at: string): string[] => fs.readdirSync(at, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? find(path.join(at, e.name)) : [path.join(at, e.name)]); for (const one of find(dir).filter((n) => n.endsWith(".keyring"))) fs.unlinkSync(one); await load_or_create_identity_key({ ...o, run });
  let b = ""; try { b = (await load_or_create_identity_key({ ...o, run: gone })).fingerprint_hex; } catch { b = "refused"; } fs.rmSync(dir, { recursive: true, force: true }); assert.ok(b === "refused" || b === a.fingerprint_hex, "a second identity was made without a word");
});
test("PC5: the key is changed while the keyring is away, and then the keyring is back", async () => {
  const dir = make_temp_dir(); reset_locked_keyring_memory_for_tests(); const o = { instance: "x", data_dir: path.join(dir, "x"), ...kr }, run = make_mock_keyring_runner(new Map());
  const a = await load_or_create_identity_key({ ...o, run }); let changed = ""; try { changed = (await rotate_identity_key({ ...o, run: gone, confirm: true } as any)).identity.fingerprint_hex; } catch (e) { changed = "refused: " + (e as Error).message; }
  const now = await load_or_create_identity_key({ ...o, run }); fs.rmSync(dir, { recursive: true, force: true }); assert.ok(changed.startsWith("refused") || now.fingerprint_hex === changed, now.fingerprint_hex === a.fingerprint_hex ? "the old key, the one that was replaced, is in use again" : "another key");
});
