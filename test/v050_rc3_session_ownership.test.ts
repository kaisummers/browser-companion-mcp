import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { BidiClient } from "../src/bidi.js";
import { loadConfig } from "../src/config.js";
import { Companion } from "../src/companion.js";
import { resolveBrowserBinary } from "../src/discovery.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";
import {
  bidi_session_ownership_error,
  is_bidi_session_lost_reply,
  is_holder_owned_bidi_session_command,
  read_holder_token,
  spawn_pipe_holder,
} from "../src/pipe-holder.js";

function find_firefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  const on_path = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((d) => path.join(d, "firefox"));
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const beside = path.resolve(root, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) => fs.existsSync(f));
}
const firefox_bin = find_firefox();

function pid_alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

test("0.5.0-rc.3 unit: holder owns session.end and session.new, and detects a lost BiDi session", () => {
  assert.equal(is_holder_owned_bidi_session_command("session.end"), true);
  assert.equal(is_holder_owned_bidi_session_command("session.new"), true);
  assert.equal(is_holder_owned_bidi_session_command("session.subscribe"), false);
  assert.equal(is_holder_owned_bidi_session_command("session.unsubscribe"), false);
  assert.equal(is_holder_owned_bidi_session_command("session.status"), false);
  assert.equal(is_holder_owned_bidi_session_command("browser.close"), false);
  const err = bidi_session_ownership_error(77);
  assert.equal(err.type, "error");
  assert.equal(err.id, 77);
  assert.equal(err.error, "unsupported operation");
  assert.match(String(err.message), /holder owns the BiDi session/);
  assert.equal(is_bidi_session_lost_reply({ type: "error", error: "invalid session id", id: 3 }), true);
  assert.equal(is_bidi_session_lost_reply({ type: "success", id: 3 }), false);
});

test("0.5.0-rc.3 unit: fresh default prefers Chromium over an OS-default Firefox, and Firefox only when no Chromium is installed", () => {
  const both = resolveBrowserBinary(undefined, {
    env: { PATH: "" },
    platform: "linux",
    isExecutable: (p) => p === "/usr/bin/google-chrome" || p === "/usr/bin/firefox" || p === "/snap/bin/firefox",
    detectDefault: () => "firefox_firefox.desktop",
  });
  assert.equal(both.path, "/usr/bin/google-chrome");

  const brave_first = resolveBrowserBinary(undefined, {
    env: { PATH: "" },
    platform: "linux",
    isExecutable: (p) => ["/usr/bin/brave-browser", "/usr/bin/google-chrome", "/usr/bin/chromium", "/snap/bin/firefox"].includes(p),
    detectDefault: () => "firefox.desktop",
  });
  assert.equal(brave_first.path, "/usr/bin/brave-browser");

  const firefox_only = resolveBrowserBinary(undefined, {
    env: { PATH: "" },
    platform: "linux",
    isExecutable: (p) => p === "/snap/bin/firefox",
    detectDefault: () => "firefox.desktop",
  });
  assert.equal(firefox_only.path, "/snap/bin/firefox");

  const named = resolveBrowserBinary("/snap/bin/firefox", {
    env: { PATH: "" },
    platform: "linux",
    isExecutable: (p) => p === "/usr/bin/google-chrome" || p === "/snap/bin/firefox",
    detectDefault: () => "google-chrome.desktop",
  });
  assert.equal(named.path, "/snap/bin/firefox");
  assert.equal(named.source, "explicit");
});

function connect_holder(socket_path: string, token: string): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection(socket_path);
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { sock.destroy(); reject(new Error("holder auth timeout")); }, 4000);
    sock.once("connect", () => sock.write(token + "\0"));
    const on_data = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const nul = buf.indexOf(0);
      if (nul < 0) return;
      clearTimeout(timer);
      sock.off("data", on_data);
      const reply = JSON.parse(buf.subarray(0, nul).toString("utf8"));
      if (reply.bcmHolder !== "ok") {
        sock.destroy();
        reject(new Error("holder auth failed: " + JSON.stringify(reply)));
        return;
      }
      resolve(sock);
    };
    sock.on("data", on_data);
    sock.once("error", (err) => { clearTimeout(timer); reject(err); });
  });
}

function read_frame(sock: net.Socket, timeout_ms = 4000): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { sock.off("data", on_data); reject(new Error("frame timeout")); }, timeout_ms);
    const on_data = (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const nul = buf.indexOf(0);
      if (nul < 0) return;
      clearTimeout(timer);
      sock.off("data", on_data);
      resolve(JSON.parse(buf.subarray(0, nul).toString("utf8")) as Record<string, unknown>);
    };
    sock.on("data", on_data);
  });
}

test("0.5.0-rc.3 live Firefox E2E: holder refuses client session.end and session.new, stays healthy, and still locks out outside session.new", { skip: (process.platform === "win32" && "Unix-socket holder is not used on Windows") || (!firefox_bin && "Firefox not installed"), timeout: 90_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ff-session-own-"));
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: firefox_bin!, port: 0 }, {}));
  let holder_pid: number | undefined;
  let browser_pid: number | undefined;
  let sock: net.Socket | undefined;
  try {
    await comp.launch({ headless: true });
    const marker = comp.browser.readMarker()!;
    holder_pid = marker.holderPid;
    browser_pid = marker.pid;
    assert.ok(marker.socketPath && marker.tokenPath && marker.port);
    comp.disconnectAll();
    await new Promise((r) => setTimeout(r, 300));

    const token = read_holder_token(marker.tokenPath!);
    sock = await connect_holder(marker.socketPath!, token);
    sock.write(JSON.stringify({ id: 77, method: "session.end", params: {} }) + "\0");
    const end_reply = await read_frame(sock);
    assert.equal(end_reply.id, 77);
    assert.equal(end_reply.type, "error");
    assert.equal(end_reply.error, "unsupported operation");
    assert.match(String(end_reply.message), /holder owns the BiDi session/);

    sock.write(JSON.stringify({ id: 78, method: "session.new", params: {} }) + "\0");
    const new_reply = await read_frame(sock);
    assert.equal(new_reply.id, 78);
    assert.equal(new_reply.type, "error");
    assert.equal(new_reply.error, "unsupported operation");

    sock.write(JSON.stringify({ id: 79, method: "session.status", params: {} }) + "\0");
    const status = await read_frame(sock);
    assert.equal(status.id, 79);
    assert.notEqual(status.type, "error");

    assert.equal(pid_alive(browser_pid!), true, "Firefox stays alive after refused session commands");
    assert.equal(pid_alive(holder_pid!), true, "holder stays alive after refused session commands");

    const intruder = await BidiClient.connect("ws://127.0.0.1:" + marker.port + "/session", 3000);
    try {
      await assert.rejects(
        () => intruder.send("session.new", { capabilities: {} }, 3000),
        /maximum number of active sessions|session not created/i,
      );
    } finally {
      intruder.close();
    }
    sock.destroy();
    sock = undefined;

    const stopped = await comp.stop();
    assert.equal(stopped.stopped, true);
  } finally {
    try { sock?.destroy(); } catch { /* ignore */ }
    try { await comp.stop(); } catch { /* ignore */ }
    if (holder_pid && pid_alive(holder_pid)) { try { process.kill(holder_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (browser_pid && pid_alive(browser_pid)) { try { process.kill(browser_pid, "SIGKILL"); } catch { /* ignore */ } }
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
});

test("0.5.0-rc.3 session-loss kill path: holder terminates its browser when the BiDi WebSocket closes while the browser stays alive", { skip: process.platform === "win32" && "Unix-socket holder is not used on Windows", timeout: 30_000 }, async () => {
  const dir = fs.mkdtempSync("/tmp/bcm-loss-");
  const fake = path.join(dir, "fake-firefox.mjs");
  const port = await new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const pnum = (srv.address() as net.AddressInfo).port;
      srv.close(() => resolve(pnum));
    });
    srv.on("error", reject);
  });
  fs.writeFileSync(fake, [
    "import crypto from 'node:crypto';",
    "import http from 'node:http';",
    "const port = Number(process.argv.find((a) => a.startsWith('--remote-debugging-port='))?.split('=')[1]);",
    "const server = http.createServer();",
    "const sockets = new Set();",
    "server.on('upgrade', (req, socket) => {",
    "  const key = req.headers['sec-websocket-key'];",
    "  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');",
    "  socket.write('HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: ' + accept + '\\r\\n\\r\\n');",
    "  sockets.add(socket);",
    "  let buf = Buffer.alloc(0);",
    "  socket.on('data', (chunk) => {",
    "    buf = Buffer.concat([buf, chunk]);",
    "    while (buf.length >= 2) {",
    "      const opcode = buf[0] & 0x0f;",
    "      let len = buf[1] & 0x7f;",
    "      let off = 2;",
    "      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }",
    "      const masked = (buf[1] & 0x80) !== 0;",
    "      const maskLen = masked ? 4 : 0;",
    "      if (buf.length < off + maskLen + len) return;",
    "      const mask = masked ? buf.subarray(off, off + 4) : null;",
    "      const payload = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));",
    "      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];",
    "      buf = buf.subarray(off + maskLen + len);",
    "      if (opcode === 8) { socket.end(); continue; }",
    "      if (opcode !== 1) continue;",
    "      let msg; try { msg = JSON.parse(payload.toString('utf8')); } catch { continue; }",
    "      if (msg.method === 'session.new') {",
    "        const body = Buffer.from(JSON.stringify({ type: 'success', id: msg.id, result: { sessionId: 'held-session', capabilities: { browserName: 'firefox', browserVersion: '0' } } }));",
    "        const header = Buffer.alloc(2); header[0] = 0x81; header[1] = body.length;",
    "        socket.write(Buffer.concat([header, body]));",
    "        setTimeout(() => { for (const s of sockets) s.destroy(); }, 400);",
    "      }",
    "    }",
    "  });",
    "});",
    "server.listen(port, '127.0.0.1');",
    "setInterval(() => {}, 1000);",
    "",
  ].join("\n"));

  const socket_dir = path.join(dir, "holder");
  fs.mkdirSync(socket_dir, { mode: 0o700 });
  let ready;
  try {
    ready = await spawn_pipe_holder({
      protocol: "bidi",
      browser_key: "firefox",
      browser_bin: process.execPath,
      args: [fake, "--remote-debugging-port=" + port],
      log_path: path.join(dir, "browser.log"),
      socket_dir,
      companion_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      bidi_port: port,
    });
    const browser_pid = ready.browser_pid;
    const holder_pid = ready.holder_pid;
    const deadline = Date.now() + 12_000;
    while (Date.now() < deadline && (pid_alive(browser_pid) || pid_alive(holder_pid))) {
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(pid_alive(browser_pid), false, "browser must be terminated when the holder BiDi socket closes unexpectedly");
    assert.equal(pid_alive(holder_pid), false, "holder must exit after unexpected BiDi socket loss");
    assert.equal(fs.existsSync(ready.socket_path), false);
    assert.equal(fs.existsSync(ready.token_path), false);
  } finally {
    if (ready?.holder_pid && pid_alive(ready.holder_pid)) { try { process.kill(ready.holder_pid, "SIGKILL"); } catch {} }
    if (ready?.browser_pid && pid_alive(ready.browser_pid)) { try { process.kill(ready.browser_pid, "SIGKILL"); } catch {} }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
