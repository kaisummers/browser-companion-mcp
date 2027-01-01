import "./stub_launch_identity_gate.js";
import { fileURLToPath as stub_file_url } from "node:url";
process.env.NODE_OPTIONS = [process.env.NODE_OPTIONS, "--import=" + stub_file_url(new URL("./stub_launch_identity_gate.js", import.meta.url))].filter(Boolean).join(" ");
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BrowserManager,
  LegacyBrowserHoldingProfileError,
  cmdlineHasExactProfileArg,
  firefoxIsolatedEnv,
  resolve_browser_transport,
} from "../src/browser.js";
import type { ProtocolClient } from "../src/cdp.js";
import { Companion } from "../src/companion.js";
import {
  WINDOWS_START_TIME_PS_EXPR,
  check_process_start_time,
  get_process_start_time,
  parse_macos_lstart_to_epoch_sec,
  verify_process_start_time,
} from "../src/companion-identity.js";
import { MARKER_FILE, loadConfig, loadTransportConfig, type CompanionConfig } from "../src/config.js";
import { OwnedBrowserStore } from "../src/owned-state.js";
import { OwnershipStore } from "../src/ownership.js";
import { remove_snap_safe_firefox_profiles } from "./firefox_profile_cleanup.js";
import {
  HOLDER_BIDI_CLAIM_TIMEOUT_MS,
  HOLDER_PARENT_STARTUP_TIMEOUT_MS,
  PipeHolderStartupError,
  ensure_and_verify_holder_dir,
  pipe_holder_paths,
  request_holder_shutdown,
  read_holder_token,
  spawn_pipe_holder,
} from "../src/pipe-holder.js";

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `bcm-rc4-${prefix}-`));
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

/**
 * Minimal pure-Node RFC 6455 WebSocket helper script for fake Firefox BiDi tests (no external deps).
 */
function writeFakeFirefoxScript(dir: string, filename: string, bodyJs: string): string {
  const scriptPath = path.join(dir, filename);
  fs.writeFileSync(scriptPath, `#!/usr/bin/env node
${bodyJs}
`, { mode: 0o755 });
  return scriptPath;
}

const WS_HANDSHAKE_SNIPPET = `
const crypto = require("node:crypto");
const http = require("node:http");
function encodeWsText(str) {
  const payload = Buffer.from(str, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x81; hdr[1] = 126; hdr.writeUInt16BE(payload.length, 2);
  return Buffer.concat([hdr, payload]);
}
function decodeWsFrames(buf) {
  const msgs = [];
  let off = 0;
  while (off + 2 <= buf.length) {
    const masked = (buf[off + 1] & 0x80) !== 0;
    let len = buf[off + 1] & 0x7f;
    let pos = off + 2;
    if (len === 126) { if (pos + 2 > buf.length) break; len = buf.readUInt16BE(pos); pos += 2; }
    else if (len === 127) { if (pos + 8 > buf.length) break; len = Number(buf.readBigUInt64BE(pos)); pos += 8; }
    const maskKey = masked ? buf.subarray(pos, pos + 4) : null;
    if (masked) pos += 4;
    if (pos + len > buf.length) break;
    const data = Buffer.from(buf.subarray(pos, pos + len));
    if (maskKey) for (let i = 0; i < data.length; i++) data[i] ^= maskKey[i % 4];
    msgs.push(data.toString("utf8"));
    off = pos + len;
  }
  return { msgs, rest: buf.subarray(off) };
}
function startWsServer(port, onMessage) {
  const srv = http.createServer((_req, res) => { res.statusCode = 426; res.end(); });
  srv.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    const CRLF = String.fromCharCode(13, 10);
    socket.write([
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      "Sec-WebSocket-Accept: " + accept,
      "",
      "",
    ].join(CRLF));
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const dec = decodeWsFrames(buf);
      buf = dec.rest;
      for (const raw of dec.msgs) {
        onMessage(raw, (replyObj) => socket.write(encodeWsText(JSON.stringify(replyObj))));
      }
    });
  });
  srv.listen(port, "127.0.0.1");
  return srv;
}
`;

// =================================================================================================
// Item 1 (AG-INC-028): Firefox snap variables must NOT be restored by pipe-holder
// =================================================================================================

test("Item 1 (AG-INC-028): pipe-holder does not restore SNAP_NAME / SNAP_INSTANCE_NAME removed by firefoxIsolatedEnv", { skip: process.platform === "win32" }, async () => {
  const dir = tmpDir("item1");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const envOut = path.join(dir, "child-env.json");
  const port = await freePort();

  const fakeFirefox = writeFakeFirefoxScript(dir, "firefox", `
    const fs = require("node:fs");
    ${WS_HANDSHAKE_SNIPPET}
    fs.writeFileSync(${JSON.stringify(envOut)}, JSON.stringify({
      SNAP_NAME: process.env.SNAP_NAME ?? null,
      SNAP_INSTANCE_NAME: process.env.SNAP_INSTANCE_NAME ?? null,
      MOZ_NO_REMOTE: process.env.MOZ_NO_REMOTE ?? null,
    }));
    startWsServer(${port}, (raw, send) => {
      const msg = JSON.parse(raw);
      if (msg.method === "session.new") {
        send({ id: msg.id, type: "success", result: { sessionId: "s-1", capabilities: { browserName: "firefox", browserVersion: "130.0" } } });
      }
    });
    setInterval(() => {}, 10000);
  `);

  const prevSnap = process.env.SNAP_NAME;
  const prevSnapInst = process.env.SNAP_INSTANCE_NAME;
  process.env.SNAP_NAME = "snap-from-companion";
  process.env.SNAP_INSTANCE_NAME = "snap-from-companion_1";
  const companionId = crypto.randomUUID();
  const holderPaths = pipe_holder_paths(companionId, "firefox", "bidi");
  let ready: Awaited<ReturnType<typeof spawn_pipe_holder>> | undefined;
  try {
    ensure_and_verify_holder_dir(holderPaths.dir);
    const isolated = firefoxIsolatedEnv(profileDir, process.env) as Record<string, string>;
    assert.equal(isolated.SNAP_NAME, undefined);
    assert.equal(isolated.SNAP_INSTANCE_NAME, undefined);
    ready = await spawn_pipe_holder({
      protocol: "bidi",
      browser_key: "firefox",
      browser_bin: fakeFirefox,
      args: ["-profile", profileDir],
      log_path: path.join(profileDir, "browser.log"),
      socket_dir: holderPaths.dir,
      companion_id: companionId,
      bidi_port: port,
      startup_timeout_ms: 5_000,
      env: isolated,
    });
    const childEnv = JSON.parse(fs.readFileSync(envOut, "utf8")) as Record<string, string | null>;
    assert.equal(childEnv.SNAP_NAME, null, "SNAP_NAME must be absent from Firefox child env");
    assert.equal(childEnv.SNAP_INSTANCE_NAME, null, "SNAP_INSTANCE_NAME must be absent from Firefox child env");
    assert.equal(childEnv.MOZ_NO_REMOTE, "1");
  } finally {
    if (prevSnap === undefined) delete process.env.SNAP_NAME; else process.env.SNAP_NAME = prevSnap;
    if (prevSnapInst === undefined) delete process.env.SNAP_INSTANCE_NAME; else process.env.SNAP_INSTANCE_NAME = prevSnapInst;
    if (ready) {
      try {
        const tok = read_holder_token(ready.token_path);
        await request_holder_shutdown(ready.socket_path, tok, 2000);
      } catch { /* ignore */ }
      try { process.kill(ready.holder_pid, "SIGKILL"); } catch { /* ignore */ }
      try { process.kill(-ready.browser_pid, "SIGKILL"); } catch { /* ignore */ }
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 2 (AG-INC-029): Orphaned Firefox after slow start (never opens port / never answers session.new)
// =================================================================================================

test("Item 2 (AG-INC-029): deadlines derived from one constant; fake browser that never opens port leaves 0 orphans", { skip: process.platform === "win32" }, async () => {
  assert.ok(HOLDER_PARENT_STARTUP_TIMEOUT_MS > HOLDER_BIDI_CLAIM_TIMEOUT_MS + 3_000);

  const dir = tmpDir("item2-noport");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const pidFile = path.join(dir, "browser.pid");
  const port = await freePort();

  const fakeFirefox = writeFakeFirefoxScript(dir, "firefox", `
    const fs = require("node:fs");
    fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
    // Never opens control port; stays alive until killed.
    setInterval(() => {}, 10000);
  `);

  const companionId = crypto.randomUUID();
  const holderPaths = pipe_holder_paths(companionId, "firefox", "bidi");
  try {
    ensure_and_verify_holder_dir(holderPaths.dir);
    await assert.rejects(
      () => spawn_pipe_holder({
        protocol: "bidi",
        browser_key: "firefox",
        browser_bin: fakeFirefox,
        args: ["-profile", profileDir],
        log_path: path.join(profileDir, "browser.log"),
        socket_dir: holderPaths.dir,
        companion_id: companionId,
        bidi_port: port,
        startup_timeout_ms: 1_200,
      }),
      /Timed out waiting for Firefox WebDriver BiDi|Timed out waiting for pipe holder/i,
    );
    const bpid = Number(fs.readFileSync(pidFile, "utf8").trim());
    assert.ok(bpid > 0);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(pidAlive(bpid), false, "fake browser must not be left alive after timeout");
    assert.equal(fs.existsSync(path.join(profileDir, MARKER_FILE)), false, "no marker should exist");
    assert.equal(fs.existsSync(holderPaths.socket_path), false, "holder socket should be cleaned up");
  } finally {
    try {
      const bpid = Number(fs.readFileSync(pidFile, "utf8").trim());
      if (bpid > 0) process.kill(-bpid, "SIGKILL");
    } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Item 2 (AG-INC-029): fake browser that accepts WS but never answers session.new leaves 0 orphans", { skip: process.platform === "win32" }, async () => {
  const dir = tmpDir("item2-nosession");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const pidFile = path.join(dir, "browser.pid");
  const port = await freePort();

  const fakeFirefox = writeFakeFirefoxScript(dir, "firefox", `
    const fs = require("node:fs");
    ${WS_HANDSHAKE_SNIPPET}
    fs.writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
    // Accepts WebSocket connection, receives session.new, but never replies.
    startWsServer(${port}, (_raw, _send) => {});
    setInterval(() => {}, 10000);
  `);

  const companionId = crypto.randomUUID();
  const holderPaths = pipe_holder_paths(companionId, "firefox", "bidi");
  try {
    ensure_and_verify_holder_dir(holderPaths.dir);
    const t0 = Date.now();
    await assert.rejects(
      () => spawn_pipe_holder({
        protocol: "bidi",
        browser_key: "firefox",
        browser_bin: fakeFirefox,
        args: ["-profile", profileDir],
        log_path: path.join(profileDir, "browser.log"),
        socket_dir: holderPaths.dir,
        companion_id: companionId,
        bidi_port: port,
        startup_timeout_ms: 1_500,
      }),
      /Timed out waiting for Firefox WebDriver BiDi|Timed out waiting for pipe holder/i,
    );
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 5_500, `claim should cap session.new timeout at remaining deadline (took ${elapsed}ms)`);
    const bpid = Number(fs.readFileSync(pidFile, "utf8").trim());
    assert.ok(bpid > 0);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(pidAlive(bpid), false, "fake browser must not be left alive after session.new timeout");
    assert.equal(fs.existsSync(path.join(profileDir, MARKER_FILE)), false, "no marker should exist");
  } finally {
    try {
      const bpid = Number(fs.readFileSync(pidFile, "utf8").trim());
      if (bpid > 0) process.kill(-bpid, "SIGKILL");
    } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 3 (AG-INC-030): Locked Firefox profile fallback + stale log must NOT cause false retry
// =================================================================================================

test("Item 3 (AG-INC-030): fresh 'already running' in Firefox log falls back to slot -001", { skip: process.platform === "win32" }, async () => {
  const dir = tmpDir("item3-fresh");
  const profileBase = path.join(dir, "ff-profile");
  fs.mkdirSync(profileBase, { recursive: true, mode: 0o700 });

  // Fake Firefox: if -profile is slot 0 (no -001), print "already running" and exit 1; on -001, start BiDi server & write prefs.js.
  const fakeFirefox = writeFakeFirefoxScript(dir, "firefox", `
    const fs = require("node:fs");
    const path = require("node:path");
    ${WS_HANDSHAKE_SNIPPET}
    const idx = process.argv.indexOf("-profile");
    const prof = idx >= 0 ? process.argv[idx + 1] : "";
    const pArg = process.argv.find((a) => a.startsWith("--remote-debugging-port="));
    const pIdx = process.argv.indexOf("--remote-debugging-port");
    const port = pArg ? Number(pArg.split("=")[1]) : (pIdx >= 0 ? Number(process.argv[pIdx + 1]) : 0);
    if (!prof.endsWith("-001")) {
      console.error("Error: Firefox is already running, but is not responding.");
      process.exit(1);
    }
    fs.writeFileSync(path.join(prof, "prefs.js"), "// ok");
    startWsServer(port, (raw, send) => {
      const msg = JSON.parse(raw);
      if (msg.method === "session.new") {
        send({ id: msg.id, type: "success", result: { sessionId: "ff-s1", capabilities: { browserName: "firefox", browserVersion: "130.0" } } });
      } else if (msg.method === "browsingContext.getTree") {
        send({ id: msg.id, type: "success", result: { contexts: [] } });
      } else if (msg.method === "session.subscribe") {
        send({ id: msg.id, type: "success", result: {} });
      } else {
        send({ id: msg.id, type: "success", result: {} });
      }
    });
    setInterval(() => {}, 10000);
  `);

  const cfg = loadConfig({ profileDir: profileBase, browser: fakeFirefox, headless: true, port: 0 }, {});
  const mgr = new BrowserManager(cfg);
  try {
    const h = await mgr.launch();
    assert.ok(mgr.profileDir.endsWith("-001"), `expected fallback to -001, got ${mgr.profileDir}`);
    assert.equal(h.protocol, "bidi");
  } finally {
    await mgr.stop().catch(() => undefined);
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profileBase]);
  }
});

test("Item 3 (AG-INC-030): stale 'already running' in old log + unrelated crash does NOT retry and includes new log", { skip: process.platform === "win32" }, async () => {
  const dir = tmpDir("item3-stale");
  const profileBase = path.join(dir, "ff-profile");
  fs.mkdirSync(profileBase, { recursive: true, mode: 0o700 });
  // Write a stale "already running" line BEFORE this launch.
  fs.writeFileSync(
    path.join(profileBase, "browser-companion-browser.log"),
    "Old run: Firefox is already running, but is not responding.\n",
    "utf8",
  );

  const fakeFirefox = writeFakeFirefoxScript(dir, "firefox", `
    console.error("FATAL_UNRELATED_CRASH_XYZ: GPU process failed to initialize");
    process.exit(1);
  `);

  const cfg = loadConfig({ profileDir: profileBase, browser: fakeFirefox, headless: true, port: 0 }, {});
  const mgr = new BrowserManager(cfg);
  try {
    await assert.rejects(
      () => mgr.launch(),
      (err: Error) => {
        assert.match(err.message, /FATAL_UNRELATED_CRASH_XYZ/);
        return true;
      },
    );
    assert.equal(mgr.profile_slot, 0, "must NOT fall back to slot -001 on stale log line");
    assert.equal(fs.existsSync(profileBase + "-001"), false, "slot -001 must not have been created");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    remove_snap_safe_firefox_profiles([profileBase]);
  }
});

// =================================================================================================
// Item 4 (AG-INC-031): open_tab slow sites, delayed headers, label/privacy on late load, closed conn
// =================================================================================================

function makeSlowNavCompanion(opts: {
  navigateBehavior: "timeout" | "closed" | "errorText";
  keepBehindCalls: number[];
}) {
  const dir = tmpDir("item4");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
  const cfg = loadConfig({ profileDir, headless: true, port: 0 }, {});

  const listeners = new Set<(method: string, params: any, sessionId?: string) => void>();
  let closed = false;
  let currentUrl = "about:blank";
  let currentTitle = "";
  let navigateTimeoutPassed: number | undefined;
  let starterClosed = false;

  const mockClient: ProtocolClient = {
    protocol: "cdp",
    transport: "pipe",
    get isClosed() { return closed; },
    onEvent(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    async send<T = any>(method: string, params: Record<string, unknown> = {}, _sessionId?: string, timeoutMs?: number): Promise<T> {
      if (method === "Target.getTargets") {
        const targets = [
          { targetId: "t-new", type: "page", title: currentTitle, url: currentUrl },
          ...(starterClosed ? [] : [{ targetId: "t-starter", type: "page", title: "", url: "about:blank" }]),
        ];
        return { targetInfos: targets } as T;
      }
      if (method === "Target.createTarget") {
        return { targetId: "t-new" } as T;
      }
      if (method === "Target.closeTarget") {
        if (params.targetId === "t-starter") starterClosed = true;
        return { success: true } as T;
      }
      if (method === "Target.attachToTarget") {
        return { sessionId: "sid-1" } as T;
      }
      if (method === "Target.getTargetInfo") {
        return { targetInfo: { targetId: "t-new", url: currentUrl, title: currentTitle } } as T;
      }
      if (method === "Browser.getWindowForTarget") {
        return { windowId: 42 } as T;
      }
      if (method === "Browser.setWindowBounds") {
        return {} as T;
      }
      if (method === "Page.navigate") {
        navigateTimeoutPassed = timeoutMs;
        if (opts.navigateBehavior === "timeout") {
          throw new Error(`CDP Page.navigate timed out after ${timeoutMs ?? 5000}ms`);
        }
        if (opts.navigateBehavior === "closed") {
          closed = true;
          throw new Error("CDP pipe connection closed");
        }
        if (opts.navigateBehavior === "errorText") {
          return { frameId: "f1", errorText: "net::ERR_NAME_NOT_RESOLVED" } as T;
        }
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        if (expr.includes("document.readyState")) {
          return { result: { value: currentUrl === "about:blank" ? "complete" : "complete" } } as T;
        }
        if (expr.includes("document.title")) {
          if (expr.includes("Grok") || expr.includes("__bcmTitleGuard")) {
            currentTitle = "[Grok] " + (currentUrl === "about:blank" ? "" : "Loaded Page");
            return { result: { value: expr.includes("document_id: typeof performance") ? { value: currentTitle, document_id: 1 } : currentTitle } } as T;
          }
          return { result: { value: currentTitle } } as T;
        }
        if (expr.includes("password") || expr.includes("querySelector")) {
          // Simulate a password form once the real sensitive page loads
          const hasPw = currentUrl.includes("/login");
          return { result: { value: hasPw ? { sensitive: true, reason: "password field detected" } : { sensitive: false } } } as T;
        }
        return { result: { value: undefined } } as T;
      }
      return {} as T;
    },
    close() { closed = true; },
  };

  const handle = { client: mockClient, protocol: "cdp" as const, transport: "pipe" as const, port: 0, pid: process.pid, attached: false, browser: "Chromium" };
  const fakeMgr = {
    profileDir,
    companionId: "cid-test",
    config: cfg,
    readMarker: () => ({ pid: process.pid, port: 0, profileDir, browserBin: "/usr/bin/chrome", headless: true, startedAt: new Date().toISOString(), starterTargetIds: ["t-starter"] }),
    getStarterTargetIds: () => (starterClosed ? [] : ["t-starter"]),
    clearStarterTargetIds: () => { starterClosed = true; },
    connect: async () => handle,
    findRunning: async () => ({ pid: process.pid, port: 0, profileDir, browserBin: "/usr/bin/chrome", headless: true, startedAt: new Date().toISOString() }),
    status: async () => ({ running: true, profileDir }),
    disconnect: () => {},
  } as unknown as BrowserManager;

  const companion = new Companion(cfg, {
    primaryManager: fakeMgr,
    keep_windows_behind_os: async (_pid, durationMs) => {
      opts.keepBehindCalls.push(durationMs);
      return true;
    },
  });

  // Speed up waitForLoad in unit test so we don't sit for 15s on about:blank
  (companion as unknown as { waitForLoad: () => Promise<void> }).waitForLoad = async () => undefined;

  return {
    dir,
    companion,
    getNavigateTimeout: () => navigateTimeoutPassed,
    getCurrentTitle: () => currentTitle,
    isStarterClosed: () => starterClosed,
    emitLateLoad(url: string) {
      currentUrl = url;
      currentTitle = "Slow Page";
      for (const fn of listeners) {
        fn("Page.frameNavigated", { frame: { url } }, "sid-1");
        fn("Page.loadEventFired", {}, "sid-1");
      }
    },
  };
}

test("Item 4 (AG-INC-031): slow Page.navigate timeout preserves requested URL, labels tab, releases keep-behind, and reconciles on late load", async () => {
  const keepBehindCalls: number[] = [];
  const ctx = makeSlowNavCompanion({ navigateBehavior: "timeout", keepBehindCalls });
  try {
    const res = await ctx.companion.openTab({ url: "https://slow.example.test/login", focusMode: "background" });
    assert.equal(ctx.getNavigateTimeout(), 5_000, "Page.navigate should use ~5s timeout");
    assert.equal(res.url, "https://slow.example.test/login", "uncommitted page must preserve requested URL");
    assert.equal(res.loadPending, true);
    assert.equal(ctx.isStarterClosed(), true, "starter window cleanup must run");
    assert.deepEqual(keepBehindCalls, [10_000, 0], "keep-behind must be engaged and then released");
    assert.equal(ctx.companion.ownership.get("t-new")?.url, "https://slow.example.test/login");

    // Now the slow page finally loads (a /login URL -> privacy lock should engage on the real page!).
    ctx.emitLateLoad("https://slow.example.test/login");
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(ctx.companion.ownership.get("t-new")?.url, "https://slow.example.test/login");
    const tabs = await ctx.companion.listOwnedTabs();
    const list = tabs.tabs as Array<{ targetId: string; privacyLocked?: boolean }>;
    assert.equal(list.find((t) => t.targetId === "t-new")?.privacyLocked, true, "privacy rules must apply when slow page finally loads");
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Item 4 (AG-INC-031): navigation errorText reported as warning", async () => {
  const keepBehindCalls: number[] = [];
  const ctx = makeSlowNavCompanion({ navigateBehavior: "errorText", keepBehindCalls });
  try {
    const res = await ctx.companion.openTab({ url: "https://nonexistent.invalid/" });
    assert.match(String(res.warning ?? ""), /ERR_NAME_NOT_RESOLVED/);
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

test("Item 4 (AG-INC-031): closed connection during Page.navigate still throws connection error and releases keep-behind in finally", async () => {
  const keepBehindCalls: number[] = [];
  const ctx = makeSlowNavCompanion({ navigateBehavior: "closed", keepBehindCalls });
  try {
    await assert.rejects(
      () => ctx.companion.openTab({ url: "https://example.test/", focusMode: "background" }),
      /CDP pipe connection closed/,
    );
    assert.deepEqual(keepBehindCalls, [10_000, 0], "finally must still release keep-behind without masking connection error");
  } finally {
    fs.rmSync(ctx.dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 5 (AG-INC-032): Tabs preserved across fallback slot switch (both orders + secondary browser)
// =================================================================================================

test("Item 5 (AG-INC-032): OwnershipStore carries live entries across slot switch while rejecting foreign companionId", () => {
  const dir = tmpDir("item5-store");
  const slot0 = path.join(dir, "profile");
  const slot1 = path.join(dir, "profile-001");
  const slotForeign = path.join(dir, "profile-foreign");
  fs.mkdirSync(slot0, { recursive: true });
  fs.mkdirSync(slot1, { recursive: true });
  fs.mkdirSync(slotForeign, { recursive: true });
  try {
    const store = new OwnershipStore(slot0, { companionId: "cid-A" });
    store.add({ targetId: "tab-sec", browser: "firefox", url: "https://sec.test", openedAt: new Date().toISOString() });
    store.setProfileDir(slot1);
    assert.equal(store.isOwned("tab-sec"), true, "secondary tab must survive primary fallback to -001");
    assert.equal(path.dirname(store.file), slot1);

    // Foreign companionId file in another slot must not be adopted.
    fs.writeFileSync(
      path.join(slotForeign, "browser-companion-owned-tabs.json"),
      JSON.stringify({ version: 1, companionId: "cid-OTHER", owned: [{ targetId: "foreign-tab", openedAt: "t" }] }),
    );
    const store2 = new OwnershipStore(slotForeign, { companionId: "cid-A" });
    assert.equal(store2.isOwned("foreign-tab"), false, "foreign companionId entries must never be loaded");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Item 5 (AG-INC-032): open_tab -> launch_browser -> read_page on fallback slot -001 AND secondary tab survives primary fallback", async () => {
  const dir = tmpDir("item5-comp");
  const slot0 = path.join(dir, "profile");
  const slot1 = path.join(dir, "profile-001");
  fs.mkdirSync(slot0, { recursive: true });
  fs.mkdirSync(slot1, { recursive: true });
  const cfg = loadConfig({ profileDir: slot0, headless: true, port: 0, allowedBrowsers: ["chrome", "firefox"] }, {});

  function makeMockHandle(browserKey: string, initialTargets: Map<string, { url: string; title: string }>) {
    let seq = 1;
    const client: ProtocolClient = {
      protocol: "cdp",
      transport: "pipe",
      isClosed: false,
      onEvent: () => () => {},
      async send<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
        if (method === "Target.createTarget") {
          const id = `${browserKey}-tab-${seq++}`;
          initialTargets.set(id, { url: String(params.url ?? "about:blank"), title: "Hello " + browserKey });
          return { targetId: id } as T;
        }
        if (method === "Target.getTargets") {
          return { targetInfos: [...initialTargets.entries()].map(([targetId, t]) => ({ targetId, type: "page", url: t.url, title: t.title })) } as T;
        }
        if (method === "Target.getTargetInfo") {
          const id = String(params.targetId);
          const t = initialTargets.get(id);
          return { targetInfo: { targetId: id, url: t?.url ?? "about:blank", title: t?.title ?? "" } } as T;
        }
        if (method === "DOM.getDocument") return { root: { nodeType: 9, localName: "#document", childNodeCount: 0, children: [] } } as T;
        if (method === "Page.getFrameTree") return { frameTree: { frame: { id: "f1", url: "https://ok.test/" }, childFrames: [] } } as T;
        if (method === "Target.attachToTarget") return { sessionId: `sid-${params.targetId}` } as T;
        if (method === "Page.navigate") {
          const url = String(params.url ?? "about:blank");
          for (const [k, v] of initialTargets.entries()) {
            if (v.url === "about:blank") { initialTargets.set(k, { ...v, url }); break; }
          }
          return { frameId: "f1" } as T;
        }
        if (method === "Browser.getWindowForTarget") return { windowId: Number(String(params.targetId).split("-").pop()) || 1 } as T;
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("document.readyState")) return { result: { value: "complete" } } as T;
          if (expr.includes("innerText")) return { result: { value: { title: "Title " + browserKey, text: "Body from " + browserKey, url: "https://ok.test/" } } } as T;
          if (expr.includes("password")) return { result: { value: { sensitive: false } } } as T;
          return { result: { value: "Title " + browserKey } } as T;
        }
        return {} as T;
      },
      close() {},
    };
    return { client, protocol: "cdp" as const, transport: "pipe" as const, port: 0, pid: process.pid, attached: false, browser: browserKey };
  }

  const primaryTargets = new Map<string, { url: string; title: string }>();
  const primaryHandle = makeMockHandle("chrome", primaryTargets);
  let primaryLaunched = false;
  const primaryMgr = {
    profileDir: slot0,
    companionId: "cid-item5",
    config: cfg,
    readMarker: () => primaryLaunched ? { pid: process.pid, port: 0, profileDir: slot1, browserBin: "/usr/bin/chrome", headless: true, startedAt: new Date().toISOString() } : undefined,
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
    launch: async () => {
      // Simulate slot 0 held -> primary moves onto slot -001
      primaryMgr.profileDir = slot1;
      const reused = primaryLaunched;
      primaryLaunched = true;
      return { ...primaryHandle, reused };
    },
    connect: async () => {
      if (!primaryLaunched) throw new Error("not running");
      return primaryHandle;
    },
    findRunning: async () => primaryLaunched ? { pid: process.pid, port: 0, profileDir: slot1, browserBin: "/usr/bin/chrome", headless: true, startedAt: new Date().toISOString() } : undefined,
    status: async () => ({ running: primaryLaunched, profileDir: primaryMgr.profileDir }),
    disconnect: () => {},
  } as unknown as BrowserManager;

  const secTargets = new Map<string, { url: string; title: string }>();
  const secHandle = makeMockHandle("firefox", secTargets);
  const secDir = path.join(dir, "firefox-profile");
  fs.mkdirSync(secDir, { recursive: true });
  const secMgr = {
    profileDir: secDir,
    companionId: "cid-item5",
    config: cfg,
    readMarker: () => ({ pid: process.pid, port: 0, profileDir: secDir, browserBin: "/usr/bin/firefox", headless: true, startedAt: new Date().toISOString() }),
    getStarterTargetIds: () => [],
    clearStarterTargetIds: () => {},
    launch: async () => ({ ...secHandle, reused: false }),
    connect: async () => secHandle,
    findRunning: async () => ({ pid: process.pid, port: 0, profileDir: secDir, browserBin: "/usr/bin/firefox", headless: true, startedAt: new Date().toISOString() }),
    status: async () => ({ running: true, profileDir: secDir }),
    disconnect: () => {},
  } as unknown as BrowserManager;

  const companion = new Companion(cfg, {
    primaryManager: primaryMgr,
    detectBrowsers: () => [
      { browser: "chrome", installed: true, executablePath: "/usr/bin/chrome", label: "Chrome" } as any,
      { browser: "firefox", installed: true, executablePath: "/usr/bin/firefox", label: "Firefox" } as any,
    ],
    keep_windows_behind_os: async () => false,
  });
  // Inject primaryKeyCache and secondary manager
  (companion as any).primaryKeyCache = "chrome";
  (companion as any).secondaryManagers.set("firefox", secMgr);
  (companion as any).waitForLoad = async () => undefined;

  try {
    // Order B: open a tab in secondary browser FIRST, then launch primary onto -001, then read first tab
    const secTab = await companion.openTab({ url: "https://sec.test/", browser: "firefox" });
    const secId = String(secTab.targetId);
    assert.ok(secId.startsWith("firefox-tab-"));

    // Order A: open_tab on primary (which falls back to -001) -> launch_browser -> read_page on BOTH tabs
    const priTab = await companion.openTab({ url: "https://pri.test/", browser: "chrome" });
    const priId = String(priTab.targetId);
    assert.equal(primaryMgr.profileDir, slot1);

    await companion.launch();
    assert.equal(companion.ownership.isOwned(priId), true, "primary tab on fallback slot must not be lost after launch_browser");
    assert.equal(companion.ownership.isOwned(secId), true, "secondary tab must not be lost after primary fallback to -001");

    const priRead = await companion.extractPage(priId);
    assert.equal(priRead.targetId, priId);
    const secRead = await companion.extractPage(secId);
    assert.equal(secRead.targetId, secId);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 6 (AG-INC-033): HTTP-only settings checked ONLY in HTTP mode
// =================================================================================================

test("Item 6 (AG-INC-033): short BCM_AUTH_TOKEN and invalid HTTP session limits allowed in stdio & relay, refused in HTTP", () => {
  const badEnv = {
    BCM_AUTH_TOKEN: "short",
    BCM_HTTP_MAX_SESSIONS: "0",
    BCM_HTTP_SESSION_TTL_MS: "50",
  };
  // stdio starts cleanly
  const stdio = loadTransportConfig({}, badEnv);
  assert.equal(stdio.mode, "stdio");

  // relay starts cleanly (and short relay token still works)
  const relay = loadTransportConfig({ relay: "ws://127.0.0.1:9876", relayToken: "short-tok" }, badEnv);
  assert.equal(relay.mode, "relay");
  assert.equal(relay.relayToken, "short-tok");

  // HTTP refuses short auth token
  assert.throws(
    () => loadTransportConfig({ http: true }, { BCM_AUTH_TOKEN: "short" }),
    /Auth token must be at least/,
  );
  // HTTP refuses invalid BCM_HTTP_MAX_SESSIONS
  assert.throws(
    () => loadTransportConfig({ http: true }, { BCM_HTTP_MAX_SESSIONS: "0" }),
    /BCM_HTTP_MAX_SESSIONS/,
  );
  // HTTP refuses invalid BCM_HTTP_SESSION_TTL_MS
  assert.throws(
    () => loadTransportConfig({ http: true }, { BCM_HTTP_SESSION_TTL_MS: "50" }),
    /BCM_HTTP_SESSION_TTL_MS/,
  );
});

test("Item 6 leftover (AG-INC-033): BCM_HTTP_PORT=notaport is ignored in stdio and relay, refused in HTTP", () => {
  const bad_port_env = { BCM_HTTP_PORT: "notaport" };
  const stdio = loadTransportConfig({}, bad_port_env);
  assert.equal(stdio.mode, "stdio");
  assert.equal(stdio.httpPort, 3847);

  const relay = loadTransportConfig({ relay: "ws://127.0.0.1:9876", relayToken: "short-tok" }, bad_port_env);
  assert.equal(relay.mode, "relay");
  assert.equal(relay.httpPort, 3847);

  assert.throws(
    () => loadTransportConfig({ http: true }, bad_port_env),
    /HTTP port must be an integer 0-65535/,
  );
  assert.throws(
    () => loadTransportConfig({ http: true }, { BROWSER_COMPANION_HTTP_PORT: "notaport" }),
    /HTTP port must be an integer 0-65535/,
  );
  const http_ok = loadTransportConfig({ http: true }, { BCM_HTTP_PORT: "4001" });
  assert.equal(http_ok.httpPort, 4001);
});

// =================================================================================================
// Item 7 (AG-INC-034): 0.4.x legacy browser upgrade handling
// =================================================================================================

test("Item 7 (AG-INC-034): cmdlineHasExactProfileArg enforces exact argument boundary", () => {
  assert.equal(cmdlineHasExactProfileArg("/usr/bin/chrome --user-data-dir=/tmp/prof --no-first-run", "/tmp/prof", "cdp", "linux"), true);
  assert.equal(cmdlineHasExactProfileArg("/usr/bin/chrome --user-data-dir=/tmp/prof-001 --no-first-run", "/tmp/prof", "cdp", "linux"), false);
  assert.equal(cmdlineHasExactProfileArg("/usr/bin/firefox -profile /tmp/ff --remote-debugging-port=9222", "/tmp/ff", "bidi", "linux"), true);
  assert.equal(cmdlineHasExactProfileArg("/usr/bin/firefox -profile /tmp/ff-001", "/tmp/ff", "bidi", "linux"), false);
});

test("Item 7 (AG-INC-034): verified 0.4.x browser stops launch_browser & open_tab with clear message, supports legacy stop & useNewSlot", { skip: process.platform === "win32" }, async () => {
  const dir = tmpDir("item7");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

  // Spawn a real dummy sleeper process to act as the 0.4.3 browser process
  const sleeper: ChildProcess = spawn(process.execPath, ["-e", "setInterval(()=>{}, 10000)", `--user-data-dir=${profileDir}`], {
    detached: true,
    stdio: "ignore",
  });
  sleeper.unref();
  const legacyPid = sleeper.pid!;
  assert.ok(legacyPid > 0);

  // Write a 0.4.3-format marker (NO companionId, NO processStartTime, only startedAt)
  const startedAt = new Date().toISOString();
  fs.writeFileSync(
    path.join(profileDir, MARKER_FILE),
    JSON.stringify({
      pid: legacyPid,
      port: 9222,
      profileDir,
      browserBin: "/usr/bin/google-chrome",
      headless: true,
      startedAt,
    }),
  );

  // Fake browser binary for slot -001 when useNewSlot: true is tested
  const port = await freePort();
  const fakeChrome = writeFakeFirefoxScript(dir, "google-chrome", `
    // Minimal fake Chrome port mode (not used unless --cdp-port)
    setInterval(() => {}, 10000);
  `);

  const cfg = loadConfig({ profileDir, browser: fakeChrome, headless: true, port }, {});
  const mgr = new BrowserManager(cfg, {
    getCmdline: (p) => (p === legacyPid ? `/usr/bin/google-chrome --user-data-dir=${profileDir}` : ""),
    getStartEpochMs: (p) => (p === legacyPid ? Date.parse(startedAt) + 500 : null),
  });
  const companion = new Companion(cfg, { primaryManager: mgr });

  try {
    // 1. browser_status plainly reports the legacy 0.4.x browser
    const st = await companion.status();
    const lb = st.legacyBrowser as { pid: number; message: string } | undefined;
    assert.ok(lb, "browser_status must report legacyBrowser");
    assert.equal(lb.pid, legacyPid);
    assert.ok(lb.message.includes("stop_browser({ legacy: true })"));
    assert.match(lb.message, /useNewSlot: true/);

    // 2. launch_browser without useNewSlot STOPS with clear message and opens NO second window
    await assert.rejects(
      () => companion.launch(),
      (err: Error) => {
        assert.ok(err instanceof LegacyBrowserHoldingProfileError);
        assert.ok(err.message.includes("stop_browser({ legacy: true })"));
        assert.match(err.message, /useNewSlot: true/);
        return true;
      },
    );
    assert.equal(fs.existsSync(profileDir + "-001"), false, "no fallback slot should be created without useNewSlot");

    // 3. open_tab without useNewSlot ALSO stops with the same clear message
    await assert.rejects(
      () => companion.openTab({ url: "https://example.test/" }),
      (err: Error) => {
        assert.ok(err instanceof LegacyBrowserHoldingProfileError);
        assert.ok(err.message.includes("stop_browser({ legacy: true })"));
        assert.match(err.message, /useNewSlot: true/);
        return true;
      },
    );

    // 3b. Explicitly passing useNewSlot: true bypasses the legacy guard and selects slot -001
    let newSlotDir = "";
    const fakeNewSlotMgr = new BrowserManager(cfg, {
      getCmdline: (p) => (p === legacyPid ? `/usr/bin/google-chrome --user-data-dir=${profileDir}` : ""),
      getStartEpochMs: (p) => (p === legacyPid ? Date.parse(startedAt) + 500 : null),
    });
    (fakeNewSlotMgr as any).launchOnSelectedProfile = async () => {
      newSlotDir = fakeNewSlotMgr.profileDir;
      return { client: { protocol: "cdp", isClosed: false, onEvent: () => () => {}, send: async () => ({}), close() {} }, protocol: "cdp", transport: "pipe", port: 0, pid: process.pid, attached: false, browser: "Chromium", reused: false };
    };
    const newSlotCompanion = new Companion(cfg, { primaryManager: fakeNewSlotMgr });
    await newSlotCompanion.launch({ useNewSlot: true });
    assert.ok(newSlotDir.endsWith("-001"), `useNewSlot: true should launch on -001, got ${newSlotDir}`);

    // 4. Unverifiable legacy browser (mismatched start time) -> legacy stop REFUSES and normal launch falls back to -001
    const badMgr = new BrowserManager(cfg, {
      getCmdline: (p) => (p === legacyPid ? `/usr/bin/google-chrome --user-data-dir=${profileDir}` : ""),
      getStartEpochMs: () => Date.parse(startedAt) + 600_000, // 10 minutes off -> outside tolerance
    });
    const badStop = await badMgr.stopLegacyBrowser();
    assert.equal(badStop.stopped, false, "unverifiable legacy browser must be refused");
    assert.equal(pidAlive(legacyPid), true, "process must still be alive after refused legacy stop");

    // 5. Verified legacy stop works and cleans up marker
    const okStop = await companion.stop({ legacy: true });
    assert.equal(okStop.stopped, true);
    assert.equal(okStop.pid, legacyPid);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(pidAlive(legacyPid), false, "verified legacy browser must be stopped");
    assert.equal(fs.existsSync(path.join(profileDir, MARKER_FILE)), false, "legacy marker must be removed");
  } finally {
    try { process.kill(-legacyPid, "SIGKILL"); } catch { /* ignore */ }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 8 (AG-INC-035): Windows Chrome/Edge default launch falls back to port mode
// =================================================================================================

test("Item 8 (AG-INC-035): resolve_browser_transport and status() fall back to port mode on win32", async () => {
  assert.deepEqual(resolve_browser_transport({ is_firefox: false, platform: "win32" }), { use_pipe: false, transport: "websocket" });
  assert.deepEqual(resolve_browser_transport({ is_firefox: false, platform: "linux" }), { use_pipe: true, transport: "pipe" });
  assert.deepEqual(resolve_browser_transport({ is_firefox: false, platform: "darwin" }), { use_pipe: true, transport: "pipe" });
  assert.deepEqual(resolve_browser_transport({ is_firefox: false, cdp_port: 9222, platform: "linux" }), { use_pipe: false, transport: "websocket" });
  assert.deepEqual(resolve_browser_transport({ is_firefox: true, platform: "linux" }), { use_pipe: false, transport: "websocket" });

  const dir = tmpDir("item8");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true });
  try {
    const cfg = loadConfig({ profileDir, browser: "/usr/bin/google-chrome", port: 9222 }, {});
    const winMgr = new BrowserManager(cfg, { platform: "win32" });
    const st = await winMgr.status();
    assert.equal(st.transport, "websocket", "Windows status() must report websocket port mode, not pipe");
    assert.equal(st.cdpHost, "127.0.0.1");
    assert.equal(st.port, 9222);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 9 (AG-INC-036): Timezone/locale-independent start times + unreadable != mismatch
// =================================================================================================

test("Item 9 (AG-INC-036): macOS lstart uses LC_ALL=C TZ=UTC epoch seconds; Windows uses ToUniversalTime().Ticks; unreadable != mismatch", () => {
  // macOS parser
  assert.equal(parse_macos_lstart_to_epoch_sec("Fri Dec 25 01:57:00 2026"), String(Math.floor(Date.parse("2026-12-25T01:57:00Z") / 1000)));
  assert.equal(parse_macos_lstart_to_epoch_sec("not a date"), null);

  // TZ/LANG changed between recording and checking on macOS -> exec_sync always receives LC_ALL=C & TZ=UTC
  const seenEnvs: Array<Record<string, string | undefined>> = [];
  const fakeExec = (_file: string, _args: string[], opts: Record<string, unknown>) => {
    const env = opts.env as Record<string, string | undefined>;
    seenEnvs.push({ LC_ALL: env?.LC_ALL, TZ: env?.TZ });
    return "Fri Dec 25 01:57:00 2026\n";
  };
  const recorded = get_process_start_time(1234, "darwin", { exec_sync: fakeExec, env: { TZ: "America/New_York", LANG: "fr_FR.UTF-8" } });
  const checked = get_process_start_time(1234, "darwin", { exec_sync: fakeExec, env: { TZ: "Asia/Tokyo", LANG: "ja_JP.UTF-8" } });
  assert.equal(recorded, checked);
  assert.deepEqual(seenEnvs, [
    { LC_ALL: "C", TZ: "UTC" },
    { LC_ALL: "C", TZ: "UTC" },
  ]);

  // Windows expression uses .ToUniversalTime().Ticks
  assert.match(WINDOWS_START_TIME_PS_EXPR(42), /\.ToUniversalTime\(\)\.Ticks/);

  // Same, different, unreadable
  assert.equal(check_process_start_time(100, "999", { get_start_time: () => "999" }), "match");
  assert.equal(check_process_start_time(100, "999", { get_start_time: () => "888" }), "mismatch");
  assert.equal(check_process_start_time(100, "999", { get_start_time: () => null }), "unreadable");
  // Strict verify returns false on unreadable (must NEVER allow stopping/signalling)
  assert.equal(verify_process_start_time(100, "999", { get_start_time: () => null }), false);

  // OwnedBrowserStore keeps record on disk when unreadable, prunes on mismatch
  const dir = tmpDir("item9");
  try {
    const storePath = path.join(dir, "owned-browsers.json");
    const storeUnreadable = new OwnedBrowserStore(storePath, {
      companionId: "cid-9",
      isAlive: () => true,
      getCmdline: () => `/usr/bin/chrome --user-data-dir=${dir}`,
      getStartTime: () => null,
    });
    storeUnreadable.record({
      browser: "chrome",
      pid: 12345,
      profileDir: dir,
      port: 9222,
      protocol: "cdp",
      companionId: "cid-9",
      processStartTime: "1766627820",
      startedAt: new Date().toISOString(),
    });
    assert.equal(storeUnreadable.getVerified("chrome"), null, "unreadable must not return verifiable record for signalling");
    assert.ok(storeUnreadable.getRaw("chrome"), "unreadable must NOT delete the record from disk");

    const storeMismatch = new OwnedBrowserStore(storePath, {
      companionId: "cid-9",
      isAlive: () => true,
      getCmdline: () => `/usr/bin/chrome --user-data-dir=${dir}`,
      getStartTime: () => "9999999999",
    });
    assert.equal(storeMismatch.getVerified("chrome"), null);
    assert.equal(storeMismatch.getRaw("chrome"), undefined, "mismatch MUST prune the reused PID record");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// =================================================================================================
// Item 10 (AG-INC-037): Start-time check cached per live connection (1 check over 20 calls; never drops live browser)
// =================================================================================================

test("Item 10 (AG-INC-037): start-time reader called once on attach across 20 connect() calls; failing reader never drops live browser", async () => {
  const dir = tmpDir("item10");
  const profileDir = path.join(dir, "profile");
  fs.mkdirSync(profileDir, { recursive: true });
  const port = await freePort();

  // Minimal mock HTTP + WS CDP server on loopback so attach() actually connects and stays live!
  const upgradedSockets = new Set<net.Socket>();
  const srv = http.createServer((req, res) => {
    if (req.url === "/json/version") {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ Browser: "Chrome/130.0", webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/browser/1` }));
      return;
    }
    res.statusCode = 404;
    res.end();
  });
  srv.on("upgrade", (req, socket) => {
    upgradedSockets.add(socket as net.Socket);
    socket.once("close", () => upgradedSockets.delete(socket as net.Socket));
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    const CRLF = String.fromCharCode(13, 10);
    socket.write([
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      "Sec-WebSocket-Accept: " + accept,
      "",
      "",
    ].join(CRLF));
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      // Simple frame decoder for Target.setDiscoverTargets
      if (buf.length >= 6) {
        const len = buf[1] & 0x7f;
        if (len < 126 && buf.length >= 6 + len) {
          const mask = buf.subarray(2, 6);
          const data = Buffer.from(buf.subarray(6, 6 + len));
          for (let i = 0; i < data.length; i++) data[i] ^= mask[i % 4];
          buf = buf.subarray(6 + len);
          try {
            const msg = JSON.parse(data.toString("utf8")) as { id?: number };
            if (typeof msg.id === "number") {
              const payload = Buffer.from(JSON.stringify({ id: msg.id, result: {} }), "utf8");
              socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]));
            }
          } catch { /* ignore */ }
        }
      }
    });
  });

  await new Promise<void>((r) => srv.listen(port, "127.0.0.1", r));

  try {
    const cfg = loadConfig({ profileDir, cdpPort: port, port }, {});
    let readerCalls = 0;
    let readerShouldFail = false;

    const mgr = new BrowserManager(cfg, {
      isAlive: () => true,
      getCmdline: () => `/usr/bin/chrome --user-data-dir=${profileDir}`,
      getStartTime: async () => {
        readerCalls++;
        if (readerShouldFail) return null;
        return "start-12345";
      },
    });

    // Write valid marker belonging to this companion
    fs.writeFileSync(
      path.join(profileDir, MARKER_FILE),
      JSON.stringify({
        pid: process.pid,
        port,
        profileDir,
        browserBin: "/usr/bin/google-chrome",
        protocol: "cdp",
        transport: "websocket",
        companionId: mgr.companionId,
        processStartTime: "start-12345",
        headless: true,
        startedAt: new Date().toISOString(),
      }),
    );

    // 20 consecutive connect() calls -> reader should only be invoked ONCE (on initial attach)!
    const first = await mgr.connect();
    for (let i = 0; i < 19; i++) {
      const h = await mgr.connect();
      assert.equal(h, first);
    }
    assert.equal(readerCalls, 1, `expected 1 start-time check across 20 connect() calls, got ${readerCalls}`);

    // Even if reader now fails/becomes slow, live connection must NOT be dropped!
    readerShouldFail = true;
    for (let i = 0; i < 5; i++) {
      const h = await mgr.connect();
      assert.equal(h, first, "failing reader must never drop an already-attached live browser");
    }
    assert.equal(readerCalls, 1);

    // On disconnect, cache clears and next findRunning/connect re-verifies
    mgr.disconnect();
    readerShouldFail = false;
    await mgr.connect();
    assert.equal(readerCalls, 2, "disconnect must clear verification cache so next attach re-verifies");
    mgr.disconnect();
  } finally {
    for (const sock of upgradedSockets) { try { sock.destroy(); } catch {} }
    srv.closeAllConnections?.();
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
