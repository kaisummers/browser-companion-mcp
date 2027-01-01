import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net, { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { CdpClient } from "../src/cdp.js";
import { loadConfig, loadTransportConfig, MIN_AUTH_TOKEN_LENGTH, parseArgs } from "../src/config.js";
import { Companion, parse_press_key } from "../src/companion.js";
import { findBrowserBinary } from "../src/discovery.js";
import { startHttpServer } from "../src/http.js";
import { acquireInstanceLock } from "../src/instance-lock.js";
import { fileURLToPath } from "node:url";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";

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

// =================================================================================================
// Item 1: CdpClient.connect enforces assertLoopbackWsUrl and closes WebSocket on timeout
// =================================================================================================

test("0.5.0 review item 1: CdpClient.connect refuses non-loopback hosts and wss:// URLs", async () => {
  await assert.rejects(
    () => CdpClient.connect("ws://10.0.0.5:9222/devtools/browser/1", 1000),
    /loopback/i,
    "must refuse ws://10.0.0.5",
  );
  await assert.rejects(
    () => CdpClient.connect("wss://127.0.0.1:9222/devtools/browser/1", 1000),
    /ws:|loopback|protocol/i,
    "must refuse wss://",
  );
  await assert.rejects(
    () => CdpClient.connect("ws://example.com:9222/devtools/browser/1", 1000),
    /loopback/i,
    "must refuse remote hostname",
  );
});

test("0.5.0 review small item: CdpClient.connect timeout closes the opened WebSocket", async () => {
  const sockets: net.Socket[] = [];
  const srv = net.createServer((sock) => {
    sockets.push(sock);
    // Intentionally never send HTTP 101 upgrade response so connect times out.
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const port = (srv.address() as AddressInfo).port;
  let close_called = 0;
  const orig_close = WebSocket.prototype.close;
  WebSocket.prototype.close = function (...args: Parameters<WebSocket["close"]>) {
    close_called += 1;
    return orig_close.apply(this, args);
  };
  try {
    await assert.rejects(
      () => CdpClient.connect(`ws://127.0.0.1:${port}/devtools/browser/timeout`, 120),
      /timed out/i,
    );
    assert.ok(close_called >= 1, "CdpClient.connect timeout must call ws.close()");
  } finally {
    WebSocket.prototype.close = orig_close;
    for (const s of sockets) s.destroy();
    srv.close();
  }
});

// =================================================================================================
// Item 3: Two companions started on the same profile folder are kept apart
// =================================================================================================

test("0.5.0 review item 3: two companions started on the same profile folder are kept apart by instance lock / profile slots", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-two-comp-"));
  const base = path.join(dir, "profile");
  try {
    // Write a lock held by a live external PID (our parent PID) to simulate companion 1 holding base
    fs.mkdirSync(base, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      path.join(base, "browser-companion-server.lock"),
      JSON.stringify({ pid: process.ppid, instance: "comp-1", startedAt: new Date().toISOString() }),
      { mode: 0o600 },
    );

    // With --max-profile-slots 0, a second companion on the same folder is refused cleanly
    assert.throws(
      () => acquireInstanceLock(base, "comp-2", { max_profile_slots: 0 }),
      /already running with the profile/i,
    );

    // With default profile slots, the second companion moves to <profile>-001 and gets its own companionId
    const lock2 = acquireInstanceLock(base, "comp-2", { max_profile_slots: 3 });
    try {
      assert.equal(path.resolve(lock2.profileDir), path.resolve(`${base}-001`));
      const c1 = new Companion(loadConfig({ profileDir: base }, {}));
      const c2 = new Companion(loadConfig({ profileDir: lock2.profileDir }, {}));
      assert.notEqual(c1.companion_id, c2.companion_id, "slot 0 and slot 1 must have distinct per-folder companion IDs");
    } finally {
      lock2.release();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Small items: --auth-token >= 32 chars, HTTP idle prune skips in-flight requests
// =================================================================================================

test("0.5.0 review small item: --auth-token / BCM_AUTH_TOKEN shorter than 32 characters is refused", async () => {
  const short_token = "a".repeat(MIN_AUTH_TOKEN_LENGTH - 1);
  assert.throws(
    () => loadTransportConfig(parseArgs(["--http", "--auth-token", short_token]), {}),
    /at least 32 characters/i,
  );
  assert.throws(
    () => loadTransportConfig({}, { BCM_HTTP: "1", BCM_AUTH_TOKEN: "too-short" }),
    /at least 32 characters/i,
  );
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-short-tok-"));
  try {
    await assert.rejects(
      () => startHttpServer(loadConfig({ profileDir: dir }, {}), { port: 0, authToken: short_token, log: () => {} }),
      /at least 32 characters/i,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("0.5.0 review small item: HTTP idle session prune does not expire a session while a request is in flight and refreshes last_active_at on completion", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-http-inflight-"));
  const token = "0123456789abcdef0123456789abcdef01234567";
  const handle = await startHttpServer(
    loadConfig({ profileDir: dir, headless: true }, {}),
    { port: 0, authToken: token, sessionTtlMs: 300, log: () => {} },
  );
  try {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
    };
    const init_res = await fetch(handle.url, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "ttl-test", version: "1.0" } },
      }),
    });
    assert.equal(init_res.status, 200);
    const sid = init_res.headers.get("mcp-session-id")!;
    assert.ok(sid);

    // Wait 180ms (< 300ms TTL), send a request so last_active_at refreshes on start and finish.
    await new Promise((r) => setTimeout(r, 180));
    const list_res = await fetch(handle.url, {
      method: "POST",
      headers: { ...headers, "mcp-session-id": sid },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    assert.equal(list_res.status, 200);

    // Wait another 180ms (360ms since initialize, but only 180ms since tools/list finished) -> session must still be alive!
    await new Promise((r) => setTimeout(r, 180));
    const still_res = await fetch(handle.url, {
      method: "POST",
      headers: { ...headers, "mcp-session-id": sid },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }),
    });
    assert.equal(still_res.status, 200);
  } finally {
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// AG-INC-026: press_key combined forms, F1-F12, Insert, and strict unknown key/modifier rejection
// =================================================================================================

test("AG-INC-026 (unit): parse_press_key handles combos, F1-F12, Insert, literal '+', and rejects unknown keys/modifiers", () => {
  const shift_k = parse_press_key("Shift+k");
  assert.equal(shift_k.key, "k");
  assert.equal(shift_k.code, "KeyK");
  assert.equal(shift_k.mod_mask, 8);
  assert.equal(shift_k.text, "K");

  const ctrl_a = parse_press_key("Ctrl+A");
  assert.equal(ctrl_a.key, "a");
  assert.equal(ctrl_a.code, "KeyA");
  assert.equal(ctrl_a.vk, 65);
  assert.equal(ctrl_a.mod_mask, 2);
  assert.equal(ctrl_a.text, undefined);

  const ctrl_shift_z = parse_press_key("Control+Shift+Z");
  assert.equal(ctrl_shift_z.key, "Z");
  assert.equal(ctrl_shift_z.code, "KeyZ");
  assert.equal(ctrl_shift_z.mod_mask, 2 | 8);
  assert.equal(ctrl_shift_z.text, undefined);

  const alt_f4 = parse_press_key("Alt+F4");
  assert.equal(alt_f4.key, "F4");
  assert.equal(alt_f4.code, "F4");
  assert.equal(alt_f4.vk, 115);
  assert.equal(alt_f4.mod_mask, 1);

  const f5 = parse_press_key("F5");
  assert.equal(f5.key, "F5");
  assert.equal(f5.code, "F5");
  assert.equal(f5.vk, 116);
  assert.equal(f5.mod_mask, 0);

  const f12 = parse_press_key("f12");
  assert.equal(f12.key, "F12");
  assert.equal(f12.vk, 123);

  const ins = parse_press_key("Insert");
  assert.equal(ins.key, "Insert");
  assert.equal(ins.code, "Insert");
  assert.equal(ins.vk, 45);

  const plus = parse_press_key("+");
  assert.equal(plus.key, "+");
  assert.equal(plus.text, "+");
  assert.equal(plus.mod_mask, 0);

  const ctrl_plus = parse_press_key("Ctrl++");
  assert.equal(ctrl_plus.key, "+");
  assert.equal(ctrl_plus.mod_mask, 2);
  assert.equal(ctrl_plus.text, undefined);

  // Merge combo modifiers with explicit modifiers
  const merged = parse_press_key("Ctrl+a", ["shift"]);
  assert.equal(merged.mod_mask, 2 | 8);

  // Reject unknown keys and unknown modifiers cleanly
  assert.throws(() => parse_press_key("BogusKey"), /Unknown key/i);
  assert.throws(() => parse_press_key("F13"), /Unknown key/i);
  assert.throws(() => parse_press_key("a", ["super"]), /Unknown modifier "super"/i);
  assert.throws(() => parse_press_key("Super+a"), /Unknown modifier "Super"/i);
  assert.throws(() => parse_press_key(""), /non-empty key/i);
});

async function run_key_and_console_e2e(browser_bin: string, label: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `bcm-026-027-${label}-`));
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>026-027</title></head><body>
    <input id="box" value="hello" autofocus>
    <script>
      console.log("early-load-msg-027");
      console.warn("early-warn-027");
      window.__keys = [];
      document.addEventListener("keydown", (e) => {
        window.__keys.push({ key: e.key, code: e.code, ctrl: e.ctrlKey, shift: e.shiftKey, alt: e.altKey });
        if (e.key === "F5") e.preventDefault();
      }, true);
    </script>
  </body></html>`;
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(html);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  const base_url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/`;

  const comp = new Companion(loadConfig({ profileDir: dir, headless: true, browser: browser_bin, port: 0 }, {}));
  try {
    await comp.launch({ headless: true });
    const tab = (await comp.openTab({ url: base_url, tag: "inc-026-027" })) as any;
    const tid = tab.targetId as string;

    // AG-INC-027: console messages logged during initial page load MUST appear immediately
    const logs = (await comp.getConsoleLogs(tid, { limit: 50 })) as any;
    const texts = (logs.entries ?? []).map((e: any) => String(e.text ?? ""));
    assert.ok(texts.some((t: string) => t.includes("early-load-msg-027")), `${label}: missing early console.log: ${JSON.stringify(texts)}`);
    assert.ok(texts.some((t: string) => t.includes("early-warn-027")), `${label}: missing early console.warn: ${JSON.stringify(texts)}`);

    // AG-INC-026: "Shift+k" types K
    await comp.evaluatePage(tid, "const el=document.getElementById('box'); el.focus(); el.setSelectionRange(5,5); true");
    await comp.pressKey(tid, "Shift+k");
    const after_shift_k = (await comp.evaluatePage(tid, "document.getElementById('box').value")) as any;
    assert.equal(after_shift_k.value, "helloK", `${label}: Shift+k must type K`);

    // AG-INC-026: select-all. On macOS Control+A moves to the start of the line; Meta+A selects all.
    const select_all = process.platform === "darwin" ? "Meta+a" : "Control+a";
    await comp.pressKey(tid, select_all);
    const after_ctrl_a = (await comp.evaluatePage(tid, "JSON.stringify({v:document.getElementById('box').value,s:document.getElementById('box').selectionStart,e:document.getElementById('box').selectionEnd})")) as any;
    assert.deepEqual(JSON.parse(after_ctrl_a.value), { v: "helloK", s: 0, e: 6 }, `${label}: ${select_all} must select all`);

    // AG-INC-026: "F5" dispatches F5 keydown
    await comp.evaluatePage(tid, "window.__keys = []; true");
    await comp.pressKey(tid, "F5");
    const keys_res = (await comp.evaluatePage(tid, "JSON.stringify(window.__keys)")) as any;
    const keys = JSON.parse(keys_res.value) as Array<{ key: string }>;
    assert.ok(keys.some((k) => k.key === "F5"), `${label}: F5 must dispatch F5 keydown, got ${JSON.stringify(keys)}`);

    // AG-INC-026: unknown key and unknown modifier reject with clear errors
    await assert.rejects(() => comp.pressKey(tid, "NotARealKey"), /Unknown key/i);
    await assert.rejects(() => comp.pressKey(tid, "a", ["super"]), /Unknown modifier/i);
    await assert.rejects(() => comp.pressKey(tid, "Super+a"), /Unknown modifier/i);
  } finally {
    try { await comp.stop(); } catch { /* ignore */ }
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([dir]);
  }
}

test("AG-INC-026 & AG-INC-027 (live Chrome E2E): Shift+k, Ctrl+A, F5, unknown key/mod errors, and early page-load console capture", { skip: !has_chrome && "Chrome not installed", timeout: 60_000 }, async () => {
  await run_key_and_console_e2e("/usr/bin/google-chrome", "chrome");
});

test("AG-INC-026 & AG-INC-027 (live Firefox BiDi E2E): Shift+k, Ctrl+A, F5, unknown key/mod errors, and early page-load console capture", { skip: !firefox_bin && "Firefox not installed", timeout: 60_000 }, async () => {
  await run_key_and_console_e2e(firefox_bin!, "firefox");
});
