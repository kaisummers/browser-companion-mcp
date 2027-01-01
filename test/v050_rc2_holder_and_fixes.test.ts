import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net, { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { BidiClient } from "../src/bidi.js";
import { BrowserManager } from "../src/browser.js";
import { loadConfig } from "../src/config.js";
import { Companion, parse_press_key } from "../src/companion.js";
import { findBrowserBinary } from "../src/discovery.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";
import {
  HolderFrameRelay,
  ensure_and_verify_holder_dir,
  is_holder_process_alive,
  pipe_holder_paths,
} from "../src/pipe-holder.js";

function find_firefox(): string | undefined {
  if (process.env.BCM_TEST_FIREFOX) return fs.existsSync(process.env.BCM_TEST_FIREFOX) ? process.env.BCM_TEST_FIREFOX : undefined;
  const on_path = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map((d) => path.join(d, "firefox"));
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
  const beside = path.resolve(root, "..", "bcsb-firefox-verify", "ff", "firefox", "firefox");
  return [...on_path, "/usr/bin/firefox", "/usr/local/bin/firefox", "/snap/bin/firefox", beside].find((f) => fs.existsSync(f));
}

let has_chrome = false;
try { findBrowserBinary("/usr/bin/google-chrome"); has_chrome = true; } catch { has_chrome = false; }
const firefox_bin = find_firefox();

function pid_alive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

// =================================================================================================
// Bug 1: Holder directory keyed by companionId + browserKey (no collision between two browsers)
// =================================================================================================

test("0.5.0-rc.2 Bug 1 (unit): pipe_holder_paths separates browsers under <companionId>/<browserKey> and enforces 0700 on both", { skip: process.platform === "win32" && "Unix-socket holder is not used on Windows" }, () => {
  const runtime = fs.mkdtempSync("/tmp/bcm-t-");
  fs.chmodSync(runtime, 0o700);
  try {
    const cid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const brave_paths = pipe_holder_paths(cid, "brave", "cdp", { XDG_RUNTIME_DIR: runtime });
    const chrome_paths = pipe_holder_paths(cid, "chrome", "cdp", { XDG_RUNTIME_DIR: runtime });
    const ff_paths = pipe_holder_paths(cid, "firefox", "bidi", { XDG_RUNTIME_DIR: runtime });

    assert.notEqual(brave_paths.socket_path, chrome_paths.socket_path);
    assert.notEqual(chrome_paths.socket_path, ff_paths.socket_path);
    assert.ok(brave_paths.socket_path.endsWith("cdp.sock"));
    assert.ok(ff_paths.socket_path.endsWith("bidi.sock"));

    ensure_and_verify_holder_dir(brave_paths.dir);
    ensure_and_verify_holder_dir(chrome_paths.dir);
    assert.equal(fs.lstatSync(brave_paths.dir).mode & 0o777, 0o700);
    assert.equal(fs.lstatSync(path.dirname(brave_paths.dir)).mode & 0o777, 0o700);

    // Tampering with <companionId> parent dir mode (0755) must be refused
    fs.chmodSync(path.dirname(brave_paths.dir), 0o755);
    assert.throws(() => ensure_and_verify_holder_dir(chrome_paths.dir), /mode 0755/);
  } finally {
    fs.rmSync(runtime, { recursive: true, force: true });
  }
});

test("0.5.0-rc.3 small item: hashed fallback holder directory refuses mode 0755", { skip: process.platform === "win32" && "Unix-socket holder is not used on Windows" }, () => {
  const long_runtime = fs.mkdtempSync("/tmp/bcm-long-runtime-directory-name-");
  fs.chmodSync(long_runtime, 0o700);
  const cid = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  try {
    const paths = pipe_holder_paths(cid, "chrome", "cdp", { XDG_RUNTIME_DIR: long_runtime });
    assert.ok(paths.dir.includes("/bcm-"), "long runtime dir should use the hashed fallback layout: " + paths.dir);
    ensure_and_verify_holder_dir(paths.dir);
    fs.chmodSync(paths.dir, 0o755);
    assert.throws(() => ensure_and_verify_holder_dir(paths.dir), /mode 0755/);
  } finally {
    fs.rmSync(long_runtime, { recursive: true, force: true });
    const fallback = pipe_holder_paths(cid, "chrome", "cdp", { XDG_RUNTIME_DIR: long_runtime });
    fs.rmSync(fallback.dir, { recursive: true, force: true });
  }
});

test("0.5.0-rc.2 Bug 1 (live Chrome E2E): one companionId launches TWO Chromium browser keys simultaneously with distinct 0600 sockets/tokens", { skip: (process.platform === "win32" && "Unix-socket holder is not used on Windows") || (!has_chrome && "Chrome not installed"), timeout: 60_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-two-chromium-"));
  const shared_cid = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const bin_dir = path.join(dir, "bin");
  fs.mkdirSync(bin_dir, { mode: 0o700 });
  const custom_chrome = path.join(bin_dir, "custom-chromium-bin");
  fs.symlinkSync("/usr/bin/google-chrome", custom_chrome);

  const mgr1 = new BrowserManager(loadConfig({ profileDir: path.join(dir, "p1"), headless: true, browser: "/usr/bin/google-chrome", companionId: shared_cid }, {}));
  const mgr2 = new BrowserManager(loadConfig({ profileDir: path.join(dir, "p2"), headless: true, browser: custom_chrome, companionId: shared_cid }, {}));

  try {
    const h1 = await mgr1.launch({ headless: true });
    const h2 = await mgr2.launch({ headless: true });
    assert.equal(h1.transport, "pipe");
    assert.equal(h2.transport, "pipe");
    assert.notEqual(h1.pid, h2.pid);

    const m1 = mgr1.readMarker()!;
    const m2 = mgr2.readMarker()!;
    assert.equal(m1.companionId, shared_cid);
    assert.equal(m2.companionId, shared_cid);
    assert.notEqual(m1.socketPath, m2.socketPath, "two Chromium browsers under one companionId must have distinct sockets");
    assert.notEqual(m1.tokenPath, m2.tokenPath, "two Chromium browsers under one companionId must have distinct tokens");
    assert.equal(fs.lstatSync(m1.socketPath!).mode & 0o777, 0o600);
    assert.equal(fs.lstatSync(m2.socketPath!).mode & 0o777, 0o600);

    const s1 = await mgr1.stop();
    const s2 = await mgr2.stop();
    assert.equal(s1.stopped, true);
    assert.equal(s2.stopped, true);
    assert.equal(fs.existsSync(m1.socketPath!), false);
    assert.equal(fs.existsSync(m2.socketPath!), false);
  } finally {
    try { await mgr1.stop(); } catch { /* ignore */ }
    try { await mgr2.stop(); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Bug 2: Monotonic proxy ID rewriting prevents stale replies reaching a new client
// =================================================================================================

test("0.5.0-rc.2 Bug 2 (deterministic unit): delayed reply for Client 1 id:1 is dropped and Client 2 receives its own reply for id:1", () => {
  const relay = new HolderFrameRelay();

  // Client 1 connects (epoch 1) and sends a slow request with id: 1
  relay.next_epoch();
  const c1_out = relay.rewrite_client_message({ id: 1, method: "Runtime.evaluate", params: { expression: "slow" } });
  assert.equal(c1_out.id, 1);

  // Client 1 disconnects before the slow reply arrives -> epoch advances
  relay.next_epoch();

  // Client 2 connects (new epoch) and also starts its local IDs at id: 1!
  relay.next_epoch();
  const c2_out = relay.rewrite_client_message({ id: 1, method: "Browser.getVersion", params: {} });
  assert.equal(c2_out.id, 2, "monotonic holder ID must NOT reset across client switches");

  // Slow reply for Client 1 (holder_id: 1) arrives FIRST -> MUST BE DROPPED!
  const stale_reply = relay.rewrite_browser_message({ id: 1, result: { value: "FROM_CLIENT_1_STALE" } });
  assert.equal(stale_reply, null, "stale reply for disconnected Client 1 must be dropped");

  // Real reply for Client 2 (holder_id: 2) arrives -> rewritten back to Client 2's id: 1!
  const real_reply = relay.rewrite_browser_message({ id: 2, result: { product: "Chrome/Client2" } });
  assert.deepEqual(real_reply, { id: 1, result: { product: "Chrome/Client2" } });
});

// =================================================================================================
// Option A: Firefox BiDi detached holder (persistence, single-session lockout, origin refusal)
// =================================================================================================

test("0.5.0-rc.2 Option A (live Firefox BiDi E2E): detached BiDi holder survives restart, locks out other local BiDi clients even when disconnected, refuses web Origin, and cleans up with zero orphans", { skip: (process.platform === "win32" && "Unix-socket holder is not used on Windows") || (!firefox_bin && "Firefox not installed"), timeout: 90_000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ff-holder-e2e-"));
  const srv = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    if (req.url === "/two") {
      res.end("<!doctype html><html><head><title>FF Page Two</title></head><body><h1>Firefox reconnected!</h1></body></html>");
    } else {
      res.end("<!doctype html><html><head><title>FF Holder E2E</title></head><body><h1>Hello over Firefox BiDi holder</h1></body></html>");
    }
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  const comp1 = new Companion(loadConfig({ profileDir: dir, headless: true, browser: firefox_bin!, port: 0 }, {}));
  let holder_pid: number | undefined;
  let browser_pid: number | undefined;
  let socket_path: string | undefined;
  let token_path: string | undefined;

  try {
    // 1. Launch Firefox via detached BiDi holder
    const launched = await comp1.launch({ headless: true });
    assert.equal(launched.launched, true);
    assert.equal(launched.protocol, "bidi");

    const marker = comp1.browser.readMarker()!;
    assert.ok(marker, "Firefox instance marker must exist");
    browser_pid = marker.pid;
    holder_pid = marker.holderPid;
    socket_path = marker.socketPath;
    token_path = marker.tokenPath;
    assert.ok(holder_pid && holder_pid > 0, "Firefox marker must record holderPid");
    assert.ok(marker.holderStartTime, "Firefox marker must record holderStartTime");
    assert.ok(marker.bidiSessionId, "Firefox marker must record claimed bidiSessionId");
    assert.ok(socket_path && fs.existsSync(socket_path), "bidi.sock must exist");
    assert.ok(token_path && fs.existsSync(token_path), "bidi.token must exist");

    // Verify 0700 folder and 0600 socket + token
    assert.equal(fs.lstatSync(path.dirname(socket_path)).mode & 0o777, 0o700);
    assert.equal(fs.lstatSync(socket_path).mode & 0o777, 0o600);
    assert.equal(fs.lstatSync(token_path).mode & 0o777, 0o600);

    // 2. Open a tab and read it
    const tab = (await comp1.openTab({ url: base_url, tag: "ff-holder" })) as any;
    assert.ok(tab.targetId);
    const page1 = (await comp1.extractPage(tab.targetId, {})) as any;
    assert.equal(page1.title, "FF Holder E2E");

    // 3. Loopback lockout while attached: another local client trying session.new MUST be refused!
    const intruder1 = await BidiClient.connect(`ws://127.0.0.1:${marker.port}/session`, 3000);
    try {
      await assert.rejects(
        () => intruder1.send("session.new", { capabilities: {} }, 3000),
        /maximum number of active sessions|session not created/i,
        "Firefox single-session rule must reject a second local BiDi client while attached",
      );
    } finally {
      intruder1.close();
    }

    // 4. Web-origin refusal: raw WebSocket upgrade with Origin: https://evil.example MUST be refused by Firefox!
    const origin_status = await new Promise<string>((resolve, reject) => {
      const sock = net.createConnection({ host: "127.0.0.1", port: marker.port });
      let resp = "";
      const t = setTimeout(() => { sock.destroy(); resolve(resp || "CLOSED"); }, 3000);
      sock.once("connect", () => {
        sock.write(
          `GET /session HTTP/1.1\r\nHost: 127.0.0.1:${marker.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: https://evil.example\r\n\r\n`,
        );
      });
      sock.on("data", (c) => {
        resp += c.toString("utf8");
        if (resp.includes("\r\n")) {
          clearTimeout(t);
          sock.destroy();
          resolve(resp.split("\r\n")[0]);
        }
      });
      sock.once("close", () => { clearTimeout(t); resolve(resp.split("\r\n")[0] || "CLOSED"); });
      sock.once("error", (e) => { clearTimeout(t); reject(e); });
    });
    assert.ok(!origin_status.includes("101"), `Firefox BiDi must refuse cross-origin WebSocket upgrade, got: ${origin_status}`);

    // 5. Companion 1 disconnects -> Firefox AND holder stay alive AND single-session lockout STILL holds!
    comp1.disconnectAll();
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(pid_alive(browser_pid), true, "Firefox must survive companion disconnect");
    assert.equal(is_holder_process_alive(holder_pid, marker.holderStartTime, comp1.companion_id, "firefox"), true, "Firefox holder must stay alive");

    const intruder2 = await BidiClient.connect(`ws://127.0.0.1:${marker.port}/session`, 3000);
    try {
      await assert.rejects(
        () => intruder2.send("session.new", { capabilities: {} }, 3000),
        /maximum number of active sessions|session not created/i,
        "Firefox holder must STILL lock out other local clients while no companion is attached",
      );
    } finally {
      intruder2.close();
    }

    // 6. Foreign companionId cannot see, adopt, or stop the Firefox holder
    const foreign = new Companion(loadConfig({ profileDir: dir, headless: true, browser: firefox_bin!, port: 0, companionId: "22222222-2222-4222-8222-222222222222" }, {}));
    assert.equal(await foreign.browser.findRunning(), undefined);
    const fstop = (await foreign.stop()) as any;
    assert.equal(fstop.stopped, false);
    assert.equal(pid_alive(browser_pid), true);

    // 7. Companion 2 reconnects -> same Firefox PID, same owned tab, tab actions work on FIRST try!
    const comp2 = new Companion(loadConfig({ profileDir: dir, headless: true, browser: firefox_bin!, port: 0 }, {}));
    const relaunched = await comp2.launch({ headless: true });
    assert.equal(relaunched.reused, true, "Companion 2 must reuse the running Firefox BiDi holder");
    assert.equal(relaunched.pid, browser_pid);

    const tabs = (await comp2.listOwnedTabs()) as any;
    assert.ok((tabs.tabs ?? []).some((t: any) => t.targetId === tab.targetId), "owned Firefox tab must survive reconnect");

    const after_rec = (await comp2.extractPage(tab.targetId, {})) as any;
    assert.equal(after_rec.title, "FF Holder E2E");
    await comp2.navigateTab(tab.targetId, base_url + "two");
    const page2 = (await comp2.extractPage(tab.targetId, {})) as any;
    assert.equal(page2.title, "FF Page Two");
    assert.ok(String(page2.text).includes("Firefox reconnected!"));

    // 8. stop_browser closes BOTH Firefox and holder and removes bidi.sock + bidi.token
    const stopped = (await comp2.stop()) as any;
    assert.equal(stopped.stopped, true);
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(pid_alive(browser_pid), false, "Firefox must exit on stop_browser");
    assert.equal(pid_alive(holder_pid), false, "Firefox holder must exit on stop_browser");
    assert.equal(fs.existsSync(socket_path), false, "bidi.sock must be removed");
    assert.equal(fs.existsSync(token_path), false, "bidi.token must be removed");
  } finally {
    try { await comp1.stop(); } catch { /* ignore */ }
    if (holder_pid && pid_alive(holder_pid)) { try { process.kill(holder_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (browser_pid && pid_alive(browser_pid)) { try { process.kill(browser_pid, "SIGKILL"); } catch { /* ignore */ } }
    if (socket_path) { try { fs.rmSync(socket_path, { force: true }); } catch { /* ignore */ } }
    if (token_path) { try { fs.rmSync(token_path, { force: true }); } catch { /* ignore */ } }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
});

// =================================================================================================
// Small item: press_key reports applied modifiers for combined names ("Shift+k", "Ctrl+A")
// =================================================================================================

test("0.5.0-rc.2 small item (unit + live Chrome): press_key reports applied modifiers on combined key names", { skip: !has_chrome && "Chrome not installed", timeout: 60_000 }, async () => {
  assert.deepEqual(parse_press_key("Shift+k").modifiers, ["Shift"]);
  assert.deepEqual(parse_press_key("Ctrl+A").modifiers, ["Control"]);
  assert.deepEqual(parse_press_key("Control+Shift+Z").modifiers, ["Control", "Shift"]);
  assert.deepEqual(parse_press_key("Enter").modifiers, []);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-press-mod-report-"));
  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: "/usr/bin/google-chrome" }, {}));
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ tag: "mod-report" })) as any;
    const r1 = (await comp.pressKey(tab.targetId, "Shift+k")) as any;
    assert.deepEqual(r1.modifiers, ["Shift"]);
    assert.equal(r1.key, "k");

    const r2 = (await comp.pressKey(tab.targetId, "Ctrl+A")) as any;
    assert.deepEqual(r2.modifiers, ["Control"]);
    assert.equal(r2.key, "a");
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
