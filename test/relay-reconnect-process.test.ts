// Reconnect timers must keep the companion process alive while it waits to reconnect.
// These tests run the real CLI (dist/bin) as a child process with no browser open and no stdio
// client attached, because inside the node:test runner the runner itself keeps the event loop
// alive and would hide an early exit. Local mock relay and a test-only key only.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { Socket } from "node:net";
import { E2eeSession } from "../src/e2ee.js";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.resolve(here, "..", "..", "bin", "browser-companion-mcp");
let tmpRoot: string;
const children: ChildProcess[] = [];
before(() => { tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-reconnect-proc-")); });
after(() => { for (const c of children) { try { c.kill("SIGKILL"); } catch { /* gone */ } } fs.rmSync(tmpRoot, { recursive: true, force: true }); });

interface Conn { id: number; open: boolean; close: (code: number, reason: string) => void }

/** Mock relay: one companion per key; a new companion closes the previous one with 4003 "Replaced by newer companion session". */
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
  const frame = (opcode: number, payload: Buffer) => {
    const h = Buffer.alloc(2); h[0] = 0x80 | opcode; h[1] = payload.length; return Buffer.concat([h, payload]);
  };
  srv.on("upgrade", (req, socket) => {
    const s = socket as Socket;
    sockets.add(s);
    const accept = crypto.createHash("sha1").update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    s.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: mcp-relay-v1", "", ""].join("\r\n"));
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

function startCompanion(relayUrl: string) {
  const profileDir = fs.mkdtempSync(path.join(tmpRoot, "profile-"));
  const env: NodeJS.ProcessEnv = { ...process.env, XDG_DATA_HOME: profileDir };
  for (const k of Object.keys(env)) if (/^(BCM_|BROWSER_COMPANION)/.test(k)) delete env[k];
  const child = spawn(process.execPath, [cli, "--relay", relayUrl, "--relay-token", "test-only-key", "--e2ee-peer-pubkey", new E2eeSession().publicKeyBase64Url, "--profile-dir", profileDir, "--port", "0"], { env, stdio: ["ignore", "ignore", "pipe"] });
  children.push(child);
  const state = { log: "", exited: undefined as undefined | { code: number | null; signal: string | null }, at: 0 };
  child.stderr?.on("data", (d: Buffer) => { state.log += d.toString(); });
  child.on("exit", (code, signal) => { state.exited = { code, signal }; state.at = Date.now(); });
  return { child, state };
}

async function waitFor(cond: () => boolean, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) { if (cond()) return true; await sleep(50); }
  return cond();
}

async function stopAndExpectCleanExit(child: ChildProcess, state: { exited?: unknown; log: string }): Promise<void> {
  const t = Date.now();
  child.kill("SIGTERM");
  assert.ok(await waitFor(() => state.exited !== undefined, 5000), "companion exited within 5 s of SIGTERM; log:\n" + state.log);
  assert.ok(Date.now() - t < 5000);
  assert.deepEqual(state.exited, { code: 0, signal: null }, "clean exit on SIGTERM");
}

test("companion with no browser open survives a relay disconnect and reconnects", async () => {
  const relay = await createRelay();
  const { child, state } = startCompanion(relay.url);
  try {
    assert.ok(await waitFor(() => relay.conns.length >= 1 && Boolean(relay.current?.open), 10000), "companion connected; log:\n" + state.log);
    await sleep(300);
    relay.current!.close(1001, "relay restart");
    // Well past the 1 s first backoff: the process must still be alive and have reconnected.
    await sleep(4000);
    assert.equal(state.exited, undefined, "companion did not exit after the disconnect; log:\n" + state.log);
    assert.equal(relay.conns.length, 2, "companion reconnected; connections=" + relay.conns.length);
    assert.equal(relay.current?.id, 2);
    await stopAndExpectCleanExit(child, state);
  } finally {
    await relay.close();
  }
});

test("displaced companion with no browser open stays alive and reconnects once the slot is free", async () => {
  const relay = await createRelay();
  const { child, state } = startCompanion(relay.url);
  let other: WebSocket | undefined;
  try {
    assert.ok(await waitFor(() => relay.conns.length >= 1 && Boolean(relay.current?.open), 10000), "companion connected; log:\n" + state.log);
    await sleep(300);
    other = new WebSocket(relay.url, ["mcp-relay-v1"]);
    await new Promise<void>((resolve, reject) => { other!.addEventListener("open", () => resolve()); other!.addEventListener("error", () => reject(new Error("other companion failed"))); });
    assert.ok(await waitFor(() => /replaced on the relay/.test(state.log), 5000), "companion saw the displacement; log:\n" + state.log);
    // The first displacement retry waits at least 5 s; stay displaced past it.
    await sleep(8000);
    assert.equal(state.exited, undefined, "displaced companion did not exit; log:\n" + state.log);
    assert.equal(relay.conns.length, 2, "displaced companion did not take the slot back; connections=" + relay.conns.length);
    other.close();
    other = undefined;
    assert.ok(await waitFor(() => relay.conns.length >= 3, 70000), "displaced companion reconnected once the slot was free; log:\n" + state.log);
    assert.equal(state.exited, undefined);
    await sleep(300);
    assert.equal(relay.current?.id, 3);
    await stopAndExpectCleanExit(child, state);
  } finally {
    if (other) other.close();
    await relay.close();
  }
});

test("companion waiting for a busy relay slot stays alive, and SIGTERM while waiting to reconnect exits cleanly", async () => {
  const relay = await createRelay();
  // Another companion already holds the slot, so the new companion waits on the slot-check timer.
  const holder = new WebSocket(relay.url, ["mcp-relay-v1"]);
  await new Promise<void>((resolve, reject) => { holder.addEventListener("open", () => resolve()); holder.addEventListener("error", () => reject(new Error("holder failed"))); });
  const { child, state } = startCompanion(relay.url);
  try {
    assert.ok(await waitFor(() => /slot is in use/.test(state.log), 10000), "companion is waiting for the slot; log:\n" + state.log);
    await sleep(3000);
    assert.equal(state.exited, undefined, "waiting companion did not exit; log:\n" + state.log);
    assert.equal(relay.conns.length, 1, "waiting companion did not connect while the slot was held");
    // Stop it while its slot-check timer is pending: it must exit rather than hang.
    await stopAndExpectCleanExit(child, state);
  } finally {
    holder.close();
    await relay.close();
  }
});

test("SIGTERM while a reconnect is pending exits cleanly", async () => {
  const relay = await createRelay();
  const { child, state } = startCompanion(relay.url);
  try {
    assert.ok(await waitFor(() => relay.conns.length >= 1 && Boolean(relay.current?.open), 10000), "companion connected; log:\n" + state.log);
    await sleep(300);
    // Take the relay down entirely so reconnect attempts keep failing and a retry timer stays pending.
    await relay.close();
    assert.ok(await waitFor(() => /reconnecting/.test(state.log), 5000), "companion scheduled a reconnect; log:\n" + state.log);
    await sleep(200);
    await stopAndExpectCleanExit(child, state);
  } finally {
    await relay.close();
  }
});
