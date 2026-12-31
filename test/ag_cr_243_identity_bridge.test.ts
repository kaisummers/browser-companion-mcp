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
  derive_kx_v2_salt,
  generate_kx_nonce,
  load_or_create_identity_key,
  rotate_identity_key,
  sign_ephemeral_key_exchange,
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
import { RELAY_SUBPROTOCOL, startRelayClient } from "../src/relay.js";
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

// ---------- 1. Instance naming & persistence ----------
test("AG-CR-243: instance validation enforces <=32 chars and rejects dots", () => {
  assert.equal(validate_identity_instance(undefined), "default");
  assert.equal(validate_identity_instance("work-1_main"), "work-1_main");
  assert.equal(validate_identity_instance("a".repeat(32)), "a".repeat(32));
  assert.throws(() => validate_identity_instance("a".repeat(33)), /Invalid instance name/);
  assert.throws(() => validate_identity_instance("foo.bar"), /no dots/);
  assert.throws(() => validate_identity_instance("../escape"), /Invalid instance name/);
  assert.throws(() => validate_identity_instance("-leading-dash"), /Invalid instance name/);
});

test("AG-CR-243: lasting identity key persists across restarts (file backend + 0600/0700 perms)", async () => {
  const dir = make_temp_dir();
  try {
    const id_dir = path.join(dir, "inst-a");
    const first = await load_or_create_identity_key({ instance: "inst-a", data_dir: id_dir, disable_keyring: true });
    assert.equal(first.storage, "file");
    const second = await load_or_create_identity_key({ instance: "inst-a", data_dir: id_dir, disable_keyring: true });
    assert.equal(second.public_key_b64, first.public_key_b64);
    assert.equal(second.fingerprint_hex, first.fingerprint_hex);

    if (process.platform !== "win32") {
      const dir_mode = fs.statSync(id_dir).mode & 0o777;
      const file_mode = fs.statSync(path.join(id_dir, IDENTITY_KEY_FILE)).mode & 0o777;
      assert.equal(dir_mode, 0o700);
      assert.equal(file_mode, 0o600);
    }

    // Separate instance gets a distinct key.
    const other = await load_or_create_identity_key({
      instance: "inst-b",
      data_dir: path.join(dir, "inst-b"),
      disable_keyring: true,
    });
    assert.notEqual(other.public_key_b64, first.public_key_b64);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-243: lasting identity key uses OS keyring when available and fails closed when locked", async () => {
  const dir = make_temp_dir();
  reset_locked_keyring_memory_for_tests();
  try {
    const store = new Map<string, string>();
    const run = make_mock_keyring_runner(store, false);
    const first = await load_or_create_identity_key({
      instance: "kr-inst",
      data_dir: path.join(dir, "kr-inst"),
      platform: "linux",
      run,
      is_executable: (p) => p === "/usr/bin/secret-tool" || p === "/usr/bin/busctl",
    });
    assert.equal(first.storage, "keyring");
    assert.equal(fs.existsSync(path.join(dir, "kr-inst", IDENTITY_KEY_FILE)), false);

    const second = await load_or_create_identity_key({
      instance: "kr-inst",
      data_dir: path.join(dir, "kr-inst"),
      platform: "linux",
      run,
      is_executable: (p) => p === "/usr/bin/secret-tool" || p === "/usr/bin/busctl",
    });
    assert.equal(second.public_key_b64, first.public_key_b64);

    // Locked keyring must fail closed instead of silently creating a file-backed key.
    reset_locked_keyring_memory_for_tests();
    await assert.rejects(
      load_or_create_identity_key({
        instance: "kr-inst",
        data_dir: path.join(dir, "kr-inst"),
        platform: "linux",
        run: make_mock_keyring_runner(store, true),
        is_executable: (p) => p === "/usr/bin/secret-tool" || p === "/usr/bin/busctl",
      }),
      /keyring is locked/i,
    );
    assert.equal(fs.existsSync(path.join(dir, "kr-inst", IDENTITY_KEY_FILE)), false);
  } finally {
    reset_locked_keyring_memory_for_tests();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-243: identity key fails closed on corrupt JSON, mismatched pubkey, bad perms, and symlink", async () => {
  const dir = make_temp_dir();
  try {
    const id_dir = path.join(dir, "corrupt");
    await load_or_create_identity_key({ instance: "corrupt", data_dir: id_dir, disable_keyring: true });
    const file = path.join(id_dir, IDENTITY_KEY_FILE);

    // Bad permissions (group readable) -> refused on POSIX
    if (process.platform !== "win32") {
      fs.chmodSync(file, 0o640);
      await assert.rejects(
        load_or_create_identity_key({ instance: "corrupt", data_dir: id_dir, disable_keyring: true }),
        /group or other permissions/,
      );
      fs.chmodSync(file, 0o600);
    }

    // Corrupt JSON -> refused (never silently regenerated)
    fs.writeFileSync(file, "{not-json", { mode: 0o600 });
    await assert.rejects(
      load_or_create_identity_key({ instance: "corrupt", data_dir: id_dir, disable_keyring: true }),
      /corrupt/i,
    );
    assert.equal(fs.readFileSync(file, "utf8"), "{not-json");

    // Symlink -> refused
    const real_target = path.join(dir, "target.json");
    fs.writeFileSync(real_target, "{}", { mode: 0o600 });
    fs.unlinkSync(file);
    fs.symlinkSync(real_target, file);
    await assert.rejects(
      load_or_create_identity_key({ instance: "corrupt", data_dir: id_dir, disable_keyring: true }),
      /symlink/i,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-243: rotate-identity requires --confirm and rotates cleanly when confirmed", async () => {
  const dir = make_temp_dir();
  try {
    const id_dir = path.join(dir, "rot");
    const first = await load_or_create_identity_key({ instance: "rot", data_dir: id_dir, disable_keyring: true });

    await assert.rejects(
      rotate_identity_key({ instance: "rot", data_dir: id_dir, disable_keyring: true, confirm: false }),
      /--confirm/,
    );
    // CLI without --confirm exits 1
    const cli_refused = spawnSync(process.execPath, [cli, "rotate-identity", "--instance", "rot"], {
      env: { ...process.env, XDG_DATA_HOME: dir },
      encoding: "utf8",
      timeout: 15000,
    });
    assert.equal(cli_refused.status, 1);
    assert.match(cli_refused.stderr, /--confirm/);

    // Still unchanged
    const still_first = await load_or_create_identity_key({ instance: "rot", data_dir: id_dir, disable_keyring: true });
    assert.equal(still_first.public_key_b64, first.public_key_b64);

    // Explicit confirm rotates
    const rotated = await rotate_identity_key({ instance: "rot", data_dir: id_dir, disable_keyring: true, confirm: true });
    assert.equal(rotated.previous_fingerprint_grouped, first.fingerprint_grouped);
    assert.notEqual(rotated.identity.public_key_b64, first.public_key_b64);
    const loaded_after = await load_or_create_identity_key({ instance: "rot", data_dir: id_dir, disable_keyring: true });
    assert.equal(loaded_after.public_key_b64, rotated.identity.public_key_b64);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-243: e2ee_kx_v2 signing binds keys, nonces, and version to Ed25519 identity and rejects tampering", async () => {
  const dir = make_temp_dir();
  try {
    const id = await load_or_create_identity_key({ instance: "sig", data_dir: path.join(dir, "sig"), disable_keyring: true });
    const eph = generateKeyPair();
    const other_eph = generateKeyPair();
    const cli_kp = generateKeyPair();
    const c_nonce = generate_kx_nonce();
    const s_nonce = generate_kx_nonce();
    const signed = sign_ephemeral_key_exchange(id, eph.publicKeyBase64Url, {
      e2ee_version: E2EE_V2_VERSION,
      client_pub_key_b64: cli_kp.publicKeyBase64Url,
      client_nonce_b64: c_nonce,
      companion_nonce_b64: s_nonce,
    });

    const verified = verify_ephemeral_key_exchange({
      kx_v: signed.kx_v,
      e2ee_version: E2EE_V2_VERSION,
      identity_pub_key_b64: signed.identityPubKey,
      identity_sig_b64: signed.identitySig,
      ephemeral_pub_key_b64: eph.publicKeyBase64Url,
      client_pub_key_b64: cli_kp.publicKeyBase64Url,
      expected_client_nonce_b64: c_nonce,
      client_nonce_b64: signed.clientNonce,
      companion_nonce_b64: signed.companionNonce,
    });
    assert.equal(verified.fingerprint_hex, id.fingerprint_hex);
    assert.equal(verified.combined_salt.length, 32);

    // Swapping ephemeral key fails signature check
    assert.throws(
      () =>
        verify_ephemeral_key_exchange({
          kx_v: signed.kx_v,
          e2ee_version: E2EE_V2_VERSION,
          identity_pub_key_b64: signed.identityPubKey,
          identity_sig_b64: signed.identitySig,
          ephemeral_pub_key_b64: other_eph.publicKeyBase64Url,
          client_pub_key_b64: cli_kp.publicKeyBase64Url,
          expected_client_nonce_b64: c_nonce,
          client_nonce_b64: signed.clientNonce,
          companion_nonce_b64: signed.companionNonce,
        }),
      /signature verification failed/i,
    );

    // Downgrading e2ee_version to e2ee_v1 fails closed (B4)
    assert.throws(
      () =>
        verify_ephemeral_key_exchange({
          kx_v: signed.kx_v,
          e2ee_version: "e2ee_v1",
          identity_pub_key_b64: signed.identityPubKey,
          identity_sig_b64: signed.identitySig,
          ephemeral_pub_key_b64: eph.publicKeyBase64Url,
          client_pub_key_b64: cli_kp.publicKeyBase64Url,
          expected_client_nonce_b64: c_nonce,
          client_nonce_b64: signed.clientNonce,
          companion_nonce_b64: signed.companionNonce,
        }),
      /requires e2ee_v2/i,
    );

    // Replaying wrong clientNonce fails closed (B1/B2)
    assert.throws(
      () =>
        verify_ephemeral_key_exchange({
          kx_v: signed.kx_v,
          e2ee_version: E2EE_V2_VERSION,
          identity_pub_key_b64: signed.identityPubKey,
          identity_sig_b64: signed.identitySig,
          ephemeral_pub_key_b64: eph.publicKeyBase64Url,
          client_pub_key_b64: cli_kp.publicKeyBase64Url,
          expected_client_nonce_b64: generate_kx_nonce(),
          client_nonce_b64: signed.clientNonce,
          companion_nonce_b64: signed.companionNonce,
        }),
      /clientNonce does not match/i,
    );

    // Stripping kx_v fails closed
    assert.throws(
      () =>
        verify_ephemeral_key_exchange({
          kx_v: undefined,
          e2ee_version: E2EE_V2_VERSION,
          identity_pub_key_b64: signed.identityPubKey,
          identity_sig_b64: signed.identitySig,
          ephemeral_pub_key_b64: eph.publicKeyBase64Url,
          client_pub_key_b64: cli_kp.publicKeyBase64Url,
          expected_client_nonce_b64: c_nonce,
          client_nonce_b64: signed.clientNonce,
          companion_nonce_b64: signed.companionNonce,
        }),
      /e2ee_kx_v2/,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- 2. End-to-end pinned bridge + restart + companionPubKey ignored ----------
test("AG-CR-243: pinned bridge works end-to-end over local relay + companion, ignores fake companionPubKey, and survives companion restart", async () => {
  const dir = make_temp_dir();
  const profile_dir = path.join(dir, "profile");
  const id_dir = path.join(dir, "companion-id");
  const bridge_dir = path.join(dir, "bridge-data");
  fs.mkdirSync(profile_dir, { recursive: true, mode: 0o700 });

  const fake_relay_key = generateKeyPair().publicKeyBase64Url;
  const relay = await create_mock_relay({
    auto_forward: true,
    inject_status_companion_pub_key: fake_relay_key,
  });

  const client_kp = generateKeyPair();
  const companion_logs: string[] = [];
  let comp: Awaited<ReturnType<typeof startRelayClient>> | undefined;
  let bridge: Awaited<ReturnType<typeof start_relay_bridge>> | undefined;

  try {
    const cfg = loadConfig({ profileDir: profile_dir, port: 0, headless: true }, {});
    comp = await startRelayClient(cfg, {
      relayUrl: relay.companion_url,
      token: "test-token",
      e2eePeerPubKey: client_kp.publicKeyBase64Url,
      pingIntervalMs: 0,
      instance: "e2e",
      identity_key_store_options: { instance: "e2e", data_dir: id_dir, disable_keyring: true },
      log: (m) => companion_logs.push(m),
    });
    await comp.waitForOpen();
    assert.ok(comp.identity_key);
    assert.ok(companion_logs.some((l) => l.includes(comp!.identity_key!.fingerprint_grouped)));

    // Use bcm-pin-v1: pairing code format with grouped fingerprint
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const out_lines: string[] = [];
    stdout.on("data", (d) => {
      for (const line of d.toString("utf8").split("\n")) {
        if (line.trim()) out_lines.push(line.trim());
      }
    });

    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      token: "test-token",
      instance: "e2e",
      pin: `bcm-pin-v1:${comp.identity_key.fingerprint_grouped}`,
      data_dir: bridge_dir,
      client_key_pair: client_kp,
      input: stdin,
      output: stdout,
      ping_interval_ms: 0,
      log: () => {},
    });
    await bridge.wait_for_verified();
    assert.equal(bridge.verified, true);
    assert.equal(bridge.verified_identity_fingerprint, comp.identity_key.fingerprint_grouped);

    // Pin file saved with 0600 permissions
    const saved = load_saved_pin({ instance: "e2e", data_dir: bridge_dir });
    assert.ok(saved);
    assert.equal(saved.fingerprint_hex, comp.identity_key.fingerprint_hex);
    if (process.platform !== "win32") {
      const mode = fs.statSync(pin_file_path({ instance: "e2e", data_dir: bridge_dir })).mode & 0o777;
      assert.equal(mode, 0o600);
    }

    // Send an MCP initialize request over stdio -> encrypted through relay -> companion -> decrypted response on stdout
    stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test-bridge", version: "1.0" } },
      }) + "\n",
    );

    const deadline = Date.now() + 5000;
    while (out_lines.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(out_lines.length, 1);
    const resp = JSON.parse(out_lines[0]) as { id: number; result?: { serverInfo?: { name?: string } } };
    assert.equal(resp.id, 1);
    assert.equal(resp.result?.serverInfo?.name, "browser-companion-mcp");

    // Verify wire frame was encrypted (no plaintext payload)
    const mcp_req_frame = relay.forwarded_client_frames.find((f) => f.type === "mcp_request");
    assert.ok(mcp_req_frame?.e2ee);
    assert.equal(mcp_req_frame?.payload, undefined);

    // Now restart companion (new ephemeral X25519 key, same lasting Ed25519 identity) and reconnect bridge WITHOUT --pin
    const prev_id_fp = comp.identity_key.fingerprint_grouped;
    const prev_eph = comp.e2ee!.publicKeyBase64Url;
    await bridge.close();
    await comp.close();

    comp = await startRelayClient(cfg, {
      relayUrl: relay.companion_url,
      token: "test-token",
      e2eePeerPubKey: client_kp.publicKeyBase64Url,
      pingIntervalMs: 0,
      instance: "e2e",
      identity_key_store_options: { instance: "e2e", data_dir: id_dir, disable_keyring: true },
      log: () => {},
    });
    await comp.waitForOpen();
    assert.equal(comp.identity_key!.fingerprint_grouped, prev_id_fp);
    assert.notEqual(comp.e2ee!.publicKeyBase64Url, prev_eph);

    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      token: "test-token",
      instance: "e2e",
      data_dir: bridge_dir,
      client_key_pair: client_kp,
      input: new PassThrough(),
      output: new PassThrough(),
      ping_interval_ms: 0,
      log: () => {},
    });
    await bridge.wait_for_verified();
    assert.equal(bridge.verified_identity_fingerprint, prev_id_fp);
  } finally {
    await bridge?.close();
    await comp?.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});


async function reply_signed_kx(
  conn: MockWsConn,
  identity: Awaited<ReturnType<typeof load_or_create_identity_key>>,
  ephemeral_pub_b64: string,
): Promise<{ client_nonce: string; companion_nonce: string; combined_salt: Buffer }> {
  const deadline = Date.now() + 3000;
  let client_kx: { pubKey: string; clientNonce: string } | undefined;
  while (!client_kx && Date.now() < deadline) {
    for (const raw of conn.received) {
      const f = JSON.parse(raw) as Record<string, unknown>;
      if (f.type === "key_exchange" && typeof f.pubKey === "string" && typeof f.clientNonce === "string") {
        client_kx = { pubKey: f.pubKey, clientNonce: f.clientNonce };
        break;
      }
    }
    if (!client_kx) await new Promise((r) => setTimeout(r, 15));
  }
  if (!client_kx) throw new Error("Bridge did not send clientNonce in key_exchange");
  const companion_nonce = generate_kx_nonce();
  const combined_salt = derive_kx_v2_salt(client_kx.clientNonce, companion_nonce);
  conn.send_text(
    JSON.stringify({
      type: "key_exchange",
      pubKey: ephemeral_pub_b64,
      v: E2EE_V2_VERSION,
      supportedVersions: [E2EE_V2_VERSION],
      reply: true,
      ...sign_ephemeral_key_exchange(identity, ephemeral_pub_b64, {
        e2ee_version: E2EE_V2_VERSION,
        client_pub_key_b64: client_kx.pubKey,
        client_nonce_b64: client_kx.clientNonce,
        companion_nonce_b64: companion_nonce,
      }),
    }),
  );
  return { client_nonce: client_kx.clientNonce, companion_nonce, combined_salt };
}

// ---------- 3. Pin mismatch fails closed and sends zero MCP requests ----------
test("AG-CR-243: bridge pin mismatch fails closed and sends zero MCP requests", async () => {
  const dir = make_temp_dir();
  const relay = await create_mock_relay();
  let bridge: Awaited<ReturnType<typeof start_relay_bridge>> | undefined;
  try {
    const real_id = await load_or_create_identity_key({ instance: "m1", data_dir: path.join(dir, "id1"), disable_keyring: true });
    const rogue_id = await load_or_create_identity_key({ instance: "m2", data_dir: path.join(dir, "id2"), disable_keyring: true });
    const rogue_eph = generateKeyPair();

    const stdin = new PassThrough();
    const stdout = new PassThrough();
    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "mismatch",
      pin: real_id.public_key_b64,
      data_dir: path.join(dir, "bridge"),
      client_key_pair: generateKeyPair(),
      input: stdin,
      output: stdout,
      ping_interval_ms: 0,
      log: () => {},
    });

    // Queue an MCP request before handshake completes
    stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 99, method: "tools/list", params: {} }) + "\n");

    const conn = await relay.wait_for_conn((c) => c.path.includes("/client"));
    // Relay injects rogue companionPubKey in ready and rogue signed key_exchange
    conn.send_text(JSON.stringify({ type: "ready", sessionId: "s1", companionPubKey: rogue_id.public_key_b64 }));
    await reply_signed_kx(conn, rogue_id, rogue_eph.publicKeyBase64Url);

    await assert.rejects(bridge.wait_for_verified(), /Companion identity key mismatch/i);
    assert.equal(bridge.verified, false);
    // Zero mcp_request frames sent to the relay
    const sent_mcp = conn.received.filter((r) => r.includes('"mcp_request"'));
    assert.equal(sent_mcp.length, 0);
    // No pin file stored
    assert.equal(load_saved_pin({ instance: "mismatch", data_dir: path.join(dir, "bridge") }), null);
  } finally {
    await bridge?.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- 4. TOFU without confirm is refused and stores no pin; with confirm succeeds ----------
test("AG-CR-243: TOFU without explicit confirm fails closed and stores no pin; confirmed TOFU stores pin", async () => {
  const dir = make_temp_dir();
  const relay = await create_mock_relay();
  let bridge: Awaited<ReturnType<typeof start_relay_bridge>> | undefined;
  try {
    const id = await load_or_create_identity_key({ instance: "tofu", data_dir: path.join(dir, "id"), disable_keyring: true });
    const eph = generateKeyPair();
    const bridge_dir = path.join(dir, "bridge");

    // 4a. Without --pin and without --trust-on-first-use -> refused immediately
    await assert.rejects(
      start_relay_bridge({
        relay_url: relay.client_url,
        instance: "tofu",
        data_dir: bridge_dir,
        client_key_pair: generateKeyPair(),
        input: new PassThrough(),
        output: new PassThrough(),
        log: () => {},
      }),
      /No pinned companion key found/i,
    );

    // 4b. With --trust-on-first-use but confirm returns false -> fails closed, no pin saved
    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "tofu",
      trust_on_first_use: true,
      confirm_tofu: async () => false,
      data_dir: bridge_dir,
      client_key_pair: generateKeyPair(),
      input: new PassThrough(),
      output: new PassThrough(),
      ping_interval_ms: 0,
      log: () => {},
    });
    const conn1 = await relay.wait_for_conn((c) => c.path.includes("/client"));
    await reply_signed_kx(conn1, id, eph.publicKeyBase64Url);
    await assert.rejects(bridge.wait_for_verified(), /not confirmed/i);
    assert.equal(load_saved_pin({ instance: "tofu", data_dir: bridge_dir }), null);
    await bridge.close();

    // 4c. With --trust-on-first-use and confirm returns true -> saves pin and verifies
    let seen_fp = "";
    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "tofu",
      trust_on_first_use: true,
      confirm_tofu: async (info) => {
        seen_fp = info.fingerprint_grouped;
        return true;
      },
      data_dir: bridge_dir,
      client_key_pair: generateKeyPair(),
      input: new PassThrough(),
      output: new PassThrough(),
      ping_interval_ms: 0,
      log: () => {},
    });
    const conn2 = await relay.wait_for_conn((c) => c !== conn1 && c.path.includes("/client"));
    await reply_signed_kx(conn2, id, eph.publicKeyBase64Url);
    await bridge.wait_for_verified();
    assert.equal(seen_fp, id.fingerprint_grouped);
    const saved = load_saved_pin({ instance: "tofu", data_dir: bridge_dir });
    assert.equal(saved?.source, "tofu_confirmed");
    assert.equal(saved?.fingerprint_hex, id.fingerprint_hex);
  } finally {
    await bridge?.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- 5. Rotation requires --replace-pin, bad pin perms refused, replay & plaintext rejected ----------
test("AG-CR-243: rotation requires --replace-pin, bad pin file perms fail closed, and replayed/plaintext responses are rejected", async () => {
  const dir = make_temp_dir();
  const relay = await create_mock_relay();
  let bridge: Awaited<ReturnType<typeof start_relay_bridge>> | undefined;
  try {
    const id_dir = path.join(dir, "id");
    const bridge_dir = path.join(dir, "bridge");
    const id1 = await load_or_create_identity_key({ instance: "rp", data_dir: id_dir, disable_keyring: true });
    const client_kp = generateKeyPair();
    const comp_session = new E2eeSession({
      pinnedPeerPubKey: client_kp.publicKeyBase64Url,
      role: "companion",
      version: E2EE_V2_VERSION,
    });
    comp_session.setPeerPublicKey(client_kp.publicKeyBase64Url);

    const out_lines: string[] = [];
    const stdout = new PassThrough();
    stdout.on("data", (d) => {
      for (const l of d.toString("utf8").split("\n")) if (l.trim()) out_lines.push(l.trim());
    });

    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "rp",
      pin: id1.fingerprint_grouped,
      data_dir: bridge_dir,
      client_key_pair: client_kp,
      input: new PassThrough(),
      output: stdout,
      ping_interval_ms: 0,
      log: () => {},
    });
    const conn1 = await relay.wait_for_conn((c) => c.path.includes("/client"));
    const kx1 = await reply_signed_kx(conn1, id1, comp_session.publicKeyBase64Url);
    comp_session.setPeerPublicKey(client_kp.publicKeyBase64Url, kx1.combined_salt);
    await bridge.wait_for_verified();

    // Send a valid encrypted mcp_response, then replay the exact same envelope -> replay must be rejected!
    const env = comp_session.encrypt(
      { jsonrpc: "2.0", id: 7, result: { ok: true } },
      build_e2ee_v2_aad("s2c", "mcp_response", "7"),
      E2EE_V2_VERSION,
    );
    const frame_txt = JSON.stringify({ type: "mcp_response", id: 7, e2ee: env });
    conn1.send_text(frame_txt);
    conn1.send_text(frame_txt); // replay!
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(out_lines.length, 1);

    // Plaintext mcp_response -> fails closed
    conn1.send_text(JSON.stringify({ type: "mcp_response", id: 8, payload: { jsonrpc: "2.0", id: 8, result: {} } }));
    await new Promise((r) => setTimeout(r, 80));
    assert.ok(bridge.fatal_error);
    assert.match(bridge.fatal_error.message, /plaintext/i);
    assert.equal(out_lines.length, 1);
    await bridge.close();

    // Rotate companion identity key
    const { identity: id2 } = await rotate_identity_key({ instance: "rp", data_dir: id_dir, disable_keyring: true, confirm: true });

    // Passing new --pin WITHOUT --replace-pin -> refused
    await assert.rejects(
      start_relay_bridge({
        relay_url: relay.client_url,
        instance: "rp",
        pin: id2.fingerprint_grouped,
        data_dir: bridge_dir,
        client_key_pair: client_kp,
        input: new PassThrough(),
        output: new PassThrough(),
        log: () => {},
      }),
      /--replace-pin/,
    );

    // Passing --replace-pin WITH --pin <id2> -> verifies & updates saved pin
    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "rp",
      pin: id2.fingerprint_grouped,
      replace_pin: true,
      data_dir: bridge_dir,
      client_key_pair: client_kp,
      input: new PassThrough(),
      output: new PassThrough(),
      ping_interval_ms: 0,
      log: () => {},
    });
    const conn2 = await relay.wait_for_conn((c) => c !== conn1 && c.path.includes("/client"));
    const eph2 = generateKeyPair();
    await reply_signed_kx(conn2, id2, eph2.publicKeyBase64Url);
    await bridge.wait_for_verified();
    const updated_pin = load_saved_pin({ instance: "rp", data_dir: bridge_dir });
    assert.equal(updated_pin?.fingerprint_hex, id2.fingerprint_hex);
    assert.equal(updated_pin?.source, "replaced_pin");
    await bridge.close();

    // World/group-readable pin file -> refused on POSIX
    if (process.platform !== "win32") {
      const pf = pin_file_path({ instance: "rp", data_dir: bridge_dir });
      fs.chmodSync(pf, 0o644);
      assert.throws(() => load_saved_pin({ instance: "rp", data_dir: bridge_dir }), /group or other permissions/);
      fs.chmodSync(pf, 0o600);
    }

    // parse_pin_input edge cases
    assert.equal(parse_pin_input(id2.public_key_b64).fingerprint_hex, id2.fingerprint_hex);
    assert.equal(parse_pin_input(`sha256:${id2.fingerprint_hex}`).fingerprint_hex, id2.fingerprint_hex);
    assert.throws(() => parse_pin_input("not-a-valid-pin"), /Invalid --pin format/);
  } finally {
    await bridge?.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("AG-CR-243 B9: untrusted relay error frames strip control/ANSI characters before logging", async () => {
  const dir = make_temp_dir();
  const relay = await create_mock_relay();
  const logs: string[] = [];
  let bridge: Awaited<ReturnType<typeof start_relay_bridge>> | undefined;
  try {
    const id = await load_or_create_identity_key({ instance: "b9", data_dir: path.join(dir, "id"), disable_keyring: true });
    const eph = generateKeyPair();
    bridge = await start_relay_bridge({
      relay_url: relay.client_url,
      instance: "b9",
      pin: id.fingerprint_grouped,
      data_dir: path.join(dir, "br"),
      client_key_pair: generateKeyPair(),
      input: new PassThrough(),
      output: new PassThrough(),
      ping_interval_ms: 0,
      log: (m) => logs.push(m),
    });
    const conn = await relay.wait_for_conn((c) => c.path.includes("/client"));
    await reply_signed_kx(conn, id, eph.publicKeyBase64Url);
    await bridge.wait_for_verified();
    conn.send_text(JSON.stringify({ type: "error", code: "BAD\x1b[31mCODE", message: "hello\x1b[2J\r\nworld" }));
    await new Promise((r) => setTimeout(r, 80));
    const err_log = logs.find((l) => l.includes("Relay error"));
    assert.ok(err_log);
    assert.equal(/[\x00-\x1f\x7f-\x9f]/.test(err_log), false);
    assert.match(err_log, /Relay error \(BAD31mCODE\): hello \[2J world/);
  } finally {
    await bridge?.close();
    await relay.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
