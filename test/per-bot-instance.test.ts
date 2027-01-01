// AG-CR-057 (companion side): each bot owns its own companion instance.
// Local mock relays only, with test-only keys; never a working bot's key or the beta relay.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import type { Socket } from "node:net";
import { loadConfig, parseArgs, instanceProfileDir } from "../src/config.js";
import { startRelayClient, RELAY_SUBPROTOCOL } from "../src/relay.js";
import { acquireInstanceLock, INSTANCE_LOCK_FILE } from "../src/instance-lock.js";
import { fileURLToPath } from "node:url";
import { E2eeSession } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
let tmpRoot: string;
before(() => { tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-perbot-")); });
after(() => { fs.rmSync(tmpRoot, { recursive: true, force: true }); });

interface Conn { id: number; close: (code: number, reason: string) => void; open: boolean }

/** Mock relay: one companion per key; a new companion connection closes the previous one with 4003 "Replaced...". */
async function createRelay() {
  const conns: Conn[] = [];
  let current: Conn | undefined;
  let nextId = 1;
  const sockets = new Set<Socket>();
  const srv = http.createServer((req, res) => {
    if (req.url?.endsWith("/status")) {
      if (current?.open) { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ connected: true })); }
      else { res.writeHead(503, { "content-type": "application/json" }); res.end(JSON.stringify({ code: "COMPANION_OFFLINE" })); }
      return;
    }
    res.writeHead(426); res.end();
  });
  const frame = (opcode: number, payload: Buffer) => { const h = Buffer.alloc(2); h[0] = 0x80 | opcode; h[1] = payload.length; return Buffer.concat([h, payload]); };
  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    const accept = crypto.createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    s.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: " + RELAY_SUBPROTOCOL, "", ""].join("\r\n"));
    const conn: Conn = {
      id: nextId++,
      open: true,
      close(code, reason) {
        if (!conn.open) return;
        conn.open = false;
        const r = Buffer.from(reason);
        const p = Buffer.alloc(2 + r.length); p.writeUInt16BE(code, 0); r.copy(p, 2);
        try { s.write(frame(0x8, p)); s.end(); } catch { /* gone */ }
        if (current === conn) current = undefined;
      },
    };
    if (current?.open) current.close(4003, "Replaced by newer companion session");
    current = conn;
    conns.push(conn);
    s.on("data", (chunk: Buffer) => {
      if ((chunk[0] & 0x0f) === 0x8) { conn.open = false; if (current === conn) current = undefined; }
    });
    s.on("close", () => { conn.open = false; if (current === conn) current = undefined; sockets.delete(s); });
    s.on("error", () => {});
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as { port: number }).port;
  return {
    url: "ws://127.0.0.1:" + port + "/relay",
    conns,
    get current() { return current; },
    async close() { for (const s of sockets) s.destroy(); await new Promise<void>((r) => srv.close(() => r())); },
  };
}

test("AG-CR-057: a second companion does not connect while another companion holds the slot, and connects once it is free", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir: fs.mkdtempSync(path.join(tmpRoot, "p-")), port: 0, headless: true }, {});
  const logs: string[] = [];
  const a = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key-a", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: () => {} });
  let b: Awaited<ReturnType<typeof startRelayClient>> | undefined;
  try {
    await a.waitForOpen();
    b = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key-a", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: (l) => logs.push(l) });
    await sleep(8000);
    assert.equal(relay.conns.length, 1, "B did not open a companion socket while A holds the slot");
    assert.equal(a.connected, true, "A was not displaced");
    assert.equal(b.waitingForSlot, true);
    assert.ok(logs.some((l) => /slot is in use/.test(l)), logs.join("\n"));
    await a.close();
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline && !b.connected) await sleep(200);
    assert.equal(b.connected, true, "B connected after the slot became free");
    assert.equal(relay.conns.length, 2);
  } finally {
    await a.close();
    if (b) await b.close();
    await relay.close();
  }
});

test("AG-CR-057: --relay-takeover takes the slot deliberately and every takeover is logged", async () => {
  const relay = await createRelay();
  const cfg = loadConfig({ profileDir: fs.mkdtempSync(path.join(tmpRoot, "p-")), port: 0, headless: true }, {});
  const logs: string[] = [];
  const aLogs: string[] = [];
  const a = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key-b", e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: (l) => aLogs.push(l) });
  let b: Awaited<ReturnType<typeof startRelayClient>> | undefined;
  try {
    await a.waitForOpen();
    b = await startRelayClient(cfg, { relayUrl: relay.url, token: "test-key-b", takeover: true, e2eePeerPubKey: new E2eeSession().publicKeyBase64Url, pingIntervalMs: 0, initialBackoffMs: 50, maxBackoffMs: 200, log: (l) => logs.push(l) });
    await b.waitForOpen();
    await sleep(500);
    assert.equal(relay.conns.length, 2);
    assert.equal(a.connected, false, "A was replaced by the explicit takeover");
    assert.equal(b.connected, true);
    assert.ok(logs.some((l) => /Relay takeover requested/.test(l) && /replacing/.test(l)), logs.join("\n"));
    await sleep(300);
    assert.equal(a.replaced, true);
    assert.ok(aLogs.some((l) => /was replaced on the relay/.test(l) && /retry with backoff/.test(l)), aLogs.join("\n"));
  } finally {
    await a.close();
    if (b) await b.close();
    await relay.close();
  }
});

test("AG-CR-057: --instance gives each companion its own profile folder and an automatic port; --relay-takeover parses", () => {
  const env = { XDG_DATA_HOME: path.join(tmpRoot, "xdg") } as NodeJS.ProcessEnv;
  const one = loadConfig(parseArgs(["--instance", "bot-one"]), env);
  const two = loadConfig(parseArgs(["--instance=bot-two"]), env);
  const plain = loadConfig({}, env);
  assert.equal(one.profileDir, instanceProfileDir("bot-one", env));
  assert.notEqual(one.profileDir, two.profileDir);
  assert.notEqual(one.profileDir, plain.profileDir);
  assert.equal(one.port, 0, "named instance uses an automatic free port");
  assert.equal(plain.port, 9222);
  assert.equal(loadConfig(parseArgs(["--instance", "bot-one", "--port", "9333"]), env).port, 9333);
  assert.equal(loadConfig({}, { ...env, BCM_INSTANCE: "bot-three" }).instance, "bot-three");
  assert.throws(() => parseArgs(["--instance", "../escape"]));
  assert.throws(() => parseArgs(["--instance", "a/b"]));
  assert.equal(parseArgs(["--relay-takeover"]).relayTakeover, true);
});

test("AG-CR-057: a second companion server on the same profile is refused while the first is alive; a stale lock is replaced", async () => {
  const dir = fs.mkdtempSync(path.join(tmpRoot, "lock-"));
  const holder = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
  try {
    fs.writeFileSync(path.join(dir, INSTANCE_LOCK_FILE), JSON.stringify({ pid: holder.pid, instance: "other-bot" }));
    // 0.4.3 (BCM-CR-013): with fallback disabled the second server is still refused; by default it moves to slot -001.
    assert.throws(() => acquireInstanceLock(dir, undefined, { max_profile_slots: 0 }), /already running with the profile/);
    const fallback = acquireInstanceLock(dir);
    assert.equal(fallback.profileDir, path.resolve(dir + "-001"));
    fallback.release();
    const bin = path.join(ROOT, "bin", "browser-companion-mcp");
    const r = spawnSync(process.execPath, [bin, "--profile-dir", dir, "--port", "0"], { env: { ...process.env, BCM_MAX_PROFILE_SLOTS: "0" }, encoding: "utf8", timeout: 15000, input: "" });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /already running with the profile/);
    assert.match(r.stderr, /--instance/);
    holder.kill("SIGKILL");
    await sleep(300);
    const lock = acquireInstanceLock(dir, "mine");
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, INSTANCE_LOCK_FILE), "utf8")).pid, process.pid);
    lock.release();
    assert.equal(fs.existsSync(path.join(dir, INSTANCE_LOCK_FILE)), false);
  } finally {
    try { holder.kill("SIGKILL"); } catch { /* gone */ }
  }
});
