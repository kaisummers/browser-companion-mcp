import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig, MARKER_FILE, parseArgs, loadTransportConfig } from "../src/config.js";
import {
  COMPANION_ID_FILE,
  get_process_start_time,
  load_or_create_companion_id,
  verify_process_start_time,
} from "../src/companion-identity.js";
import {
  OwnedBrowserStore,
  ownedBrowsersStatePath,
  terminateVerifiedOwnedProcess,
} from "../src/owned-state.js";
import { Companion } from "../src/companion.js";
import {
  argv_uses_profile_as_browser,
  inspect_profile_slot,
  is_browser_executable,
} from "../src/profile-slots.js";
import { startHttpServer } from "../src/http.js";
import {
  default_screenshot_dir,
  resolve_safe_screenshot_path,
} from "../src/screenshot-path.js";

function tmp(prefix = "bcm-v050-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// ---------- AG-PRB-008: Unique companion ID & OS process start-time identity ----------

test("AG-PRB-008: load_or_create_companion_id persists stable UUID v4 with 0600 mode and isolates separate profiles", () => {
  const dirA = tmp("bcm-id-a-");
  const dirB = tmp("bcm-id-b-");
  try {
    const idA1 = load_or_create_companion_id(dirA);
    const idA2 = load_or_create_companion_id(dirA);
    const idB = load_or_create_companion_id(dirB);
    assert.match(idA1, /^[0-9a-f-]{36}$/i);
    assert.equal(idA1, idA2, "same profile dir reloads the exact same companionId");
    assert.notEqual(idA1, idB, "separate profile dirs get distinct companionIds");
    if (process.platform !== "win32") {
      const mode = fs.statSync(path.join(dirA, COMPANION_ID_FILE)).mode & 0o777;
      assert.equal(mode, 0o600);
    }
  } finally {
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test("AG-PRB-008: process start time detects recycled PIDs", () => {
  const liveStart = get_process_start_time(process.pid);
  if (process.platform === "linux") {
    assert.ok(liveStart && /^\d+$/.test(liveStart), "Linux /proc/<pid>/stat starttime is numeric");
  }
  assert.equal(
    verify_process_start_time(process.pid, "999999999999", {
      get_start_time: () => "123456",
    }),
    false,
    "mismatched start time (recycled PID) must be rejected",
  );
  assert.equal(
    verify_process_start_time(process.pid, "123456", {
      get_start_time: () => "123456",
    }),
    true,
  );
});

// ---------- AG-INC-019: Companion B must never stop Companion A's Firefox or a recycled PID ----------

test("AG-INC-019: Companion B stop_browser/recovery NEVER touches Companion A's Firefox or a missing-ID marker", async () => {
  if (process.platform !== "linux") return;
  const dirA = tmp("bcm-compA-");
  const dirB = tmp("bcm-compB-");
  const ffProfile = path.join(dirB, "browsers", "firefox");
  fs.mkdirSync(ffProfile, { recursive: true });

  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)", "--", "-profile", ffProfile], {
    stdio: "ignore",
    detached: true,
  });
  assert.ok(child.pid && child.pid > 0);
  fs.symlinkSync(`127.0.0.1:+${child.pid}`, path.join(ffProfile, "lock"));

  try {
    const compA = new Companion(loadConfig({ profileDir: dirA, port: 0, allowedBrowsers: ["brave", "firefox"] }), {
      primaryBrowserKey: "brave",
    });
    const compB = new Companion(loadConfig({ profileDir: dirB, port: 0, allowedBrowsers: ["brave", "firefox"] }), {
      primaryBrowserKey: "brave",
    });
    assert.notEqual(compA.companion_id, compB.companion_id);

    // Case 1: marker carries Companion A's companionId -> Companion B must NOT touch it.
    fs.writeFileSync(
      path.join(ffProfile, MARKER_FILE),
      JSON.stringify({
        pid: child.pid,
        port: 39111,
        profileDir: ffProfile,
        browserBin: "firefox",
        companionId: compA.companion_id,
        processStartTime: get_process_start_time(child.pid) ?? undefined,
        headless: true,
        startedAt: new Date().toISOString(),
      }),
    );

    const errPayloadA = compB.formatToolError(new Error("Failed to connect to WebDriver BiDi WebSocket on port 39111"), { browser: "firefox" });
    assert.equal(errPayloadA?.ownedPid ?? null, null, "Companion B must not claim Companion A's Firefox");
    const stopResA = (await compB.stop({ browser: "firefox", force: true })) as any;
    assert.equal(stopResA.stopped, false, "Companion B stop_browser must not stop Companion A's Firefox");
    // Child must still be alive!
    assert.doesNotThrow(() => process.kill(child.pid!, 0), "Companion A's Firefox process must still be alive");

    // Case 2: marker has NO companionId (legacy/unknown) -> NOT MINE.
    fs.writeFileSync(
      path.join(ffProfile, MARKER_FILE),
      JSON.stringify({
        pid: child.pid,
        port: 39111,
        profileDir: ffProfile,
        browserBin: "firefox",
        headless: true,
        startedAt: new Date().toISOString(),
      }),
    );
    const errPayloadMissing = compB.formatToolError(new Error("Failed to connect to WebDriver BiDi WebSocket on port 39111"), { browser: "firefox" });
    assert.equal(errPayloadMissing?.ownedPid ?? null, null, "Marker without companionId must be treated as not mine");

    // Case 3: recycled PID (wrong processStartTime) -> refused by OwnedBrowserStore & terminateVerifiedOwnedProcess.
    const store = new OwnedBrowserStore(ownedBrowsersStatePath(dirB), {
      companionId: compB.companion_id,
      isAlive: () => true,
      getCmdline: () => `firefox -profile ${ffProfile}`,
      getStartTime: () => "777777",
    });
    store.record({
      browser: "firefox",
      pid: child.pid,
      profileDir: ffProfile,
      port: 39111,
      protocol: "bidi",
      companionId: compB.companion_id,
      processStartTime: "111111", // different start time -> PID recycled!
      startedAt: new Date().toISOString(),
    });
    assert.equal(store.getVerified("firefox"), null, "recycled PID must not verify");
    const termRes = await terminateVerifiedOwnedProcess(
      {
        browser: "firefox",
        pid: child.pid,
        profileDir: ffProfile,
        port: 39111,
        protocol: "bidi",
        companionId: compB.companion_id,
        processStartTime: "111111",
        startedAt: new Date().toISOString(),
      },
      {
        isAlive: () => true,
        getCmdline: () => `firefox -profile ${ffProfile}`,
        getStartTime: () => "777777",
      },
    );
    assert.equal(termRes.stopped, false, "terminateVerifiedOwnedProcess must refuse recycled PID");
  } finally {
    try { process.kill(-child.pid!, "SIGKILL"); } catch { /* ignore */ }
    try { process.kill(child.pid!, "SIGKILL"); } catch { /* ignore */ }
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

// ---------- AG-INC-020 & AG-INC-021: GNOME Shell Focus Helper v4 behavior ----------

test("AG-INC-020 & AG-INC-021: GNOME helper v4 rejects title-only matches, unpins on user focus, and disarms KeepBehind after 1 window", () => {
  const extPath = path.join(process.cwd(), "gnome-extension", "browser-companion-focus@ksdm", "extension.js");
  const src = fs.readFileSync(extPath, "utf8");

  // Extract class body and run against a minimal mock GNOME Shell environment to test real runtime behavior.
  const body = src
    .replace(/^import .*$/gm, "")
    .replace("export default class BrowserCompanionFocusExtension extends Extension", "class BrowserCompanionFocusExtension");

  const listeners = new Map<string, ((...args: any[]) => void)[]>();
  const emit = (sig: string, ...args: any[]) => {
    for (const fn of [...(listeners.get(sig) ?? [])]) fn(...args);
  };
  let focus_window: any = null;
  const timers: { idle?: () => void; timeout?: () => void } = {};
  const makeWin = (pid: number, title: string) => {
    let lowered = 0;
    let raised = 0;
    const wListeners = new Map<string, ((...a: any[]) => void)[]>();
    return {
      pid,
      title,
      minimized: false,
      get lowered() { return lowered; },
      get raised() { return raised; },
      get_pid: () => pid,
      get_title: () => title,
      get_window_type: () => 0, // NORMAL
      is_override_redirect: () => false,
      is_on_all_workspaces: () => false,
      get_workspace: () => ({ id: 1 }),
      lower: () => { lowered++; },
      raise: () => { raised++; },
      unminimize: () => {},
      focus: () => {},
      connect: (s: string, cb: any) => {
        const list = wListeners.get(s) ?? [];
        list.push(cb);
        wListeners.set(s, list);
        return list.length;
      },
      disconnect: () => {},
    };
  };

  const otherAppWin = makeWin(5555, "Secret Page Title");
  const browserWin1 = makeWin(7777, "Companion Page 1");
  const browserWin2 = makeWin(7777, "User Opened Window");
  const actors = [otherAppWin, browserWin1, browserWin2].map((meta_window) => ({ meta_window }));

  let monotonic = 1_000_000;

  const factory = new Function(
    "Gio",
    "GLib",
    "Meta",
    "Main",
    "global",
    `${body}; return new BrowserCompanionFocusExtension();`,
  );
  const ext = factory(
    { DBus: { session: {} }, DBusExportedObject: { wrapJSObject: (_i: any, obj: any) => ({ export() {}, unexport() {}, obj }) } },
    {
      PRIORITY_DEFAULT: 0,
      PRIORITY_DEFAULT_IDLE: 200,
      SOURCE_REMOVE: false,
      get_monotonic_time: () => monotonic,
      file_get_contents: () => { throw new Error("no proc"); },
      idle_add: (_p: number, cb: () => void) => { timers.idle = cb; return 42; },
      timeout_add: (_p: number, _ms: number, cb: () => void) => { timers.timeout = cb; return 43; },
      source_remove: () => {},
    },
    { WindowType: { NORMAL: 0, DESKTOP: 1 } },
    { activateWindow: (w: any) => { focus_window = w; } },
    {
      display: {
        get focus_window() { return focus_window; },
        connect: (s: string, cb: any) => {
          const list = listeners.get(s) ?? [];
          list.push(cb);
          listeners.set(s, list);
          return list.length;
        },
        disconnect: () => {},
        sort_windows_by_stacking: (list: any[]) => [...list],
      },
      workspace_manager: { get_active_workspace: () => ({ id: 1 }) },
      get_window_actors: () => actors,
      get_current_time: () => 0,
    },
  );

  ext.enable();
  assert.equal(ext.Ping(), "4");

  // AG-INC-020: PID 9999 does NOT match otherAppWin (PID 5555) even with exact title!
  assert.deepEqual(ext.SetWindowStack(9999, "Secret Page Title", "bottom"), [false, -1, 0, ""]);
  assert.deepEqual(ext.ActivateWindow(9999, "Secret Page Title"), [false, ""]);
  // PID 7777 matches browserWin1
  assert.equal(ext.SetWindowStack(7777, "Companion Page 1", "bottom")[0], true);
  assert.equal(ext._pinned_bottom.has(browserWin1), true);

  // AG-INC-021: User focuses browserWin1 -> immediately unpinned & NOT re-lowered on restack!
  const loweredBefore = browserWin1.lowered;
  focus_window = browserWin1;
  emit("restacked");
  emit("notify::focus-window");
  if (timers.idle) {
    const fn = timers.idle;
    timers.idle = undefined;
    fn();
  }
  assert.equal(ext._pinned_bottom.has(browserWin1), false, "focusing a pinned window unpins it");
  assert.equal(browserWin1.lowered, loweredBefore, "clicked window must NOT be pushed back underneath");

  // AG-INC-021: KeepBehind arms for ONLY 1 window; a second window opened right after is NOT pinned!
  ext.KeepBehind(7777, 10000);
  emit("window-created", null, browserWin1);
  if (timers.timeout) { const fn = timers.timeout; timers.timeout = undefined; fn(); }
  assert.equal(ext._pinned_bottom.has(browserWin1), true, "first companion window is pinned");
  emit("window-created", null, browserWin2);
  assert.equal(ext._pinned_bottom.has(browserWin2), false, "second window opened right after is NOT pinned");

  ext.disable();
});

// ---------- AG-INC-022: Browser-only profile check + state files inside chosen slot ----------

test("AG-INC-022: is_browser_executable and argv_uses_profile_as_browser ignore non-browser processes", () => {
  assert.equal(is_browser_executable("/usr/bin/google-chrome"), true);
  assert.equal(is_browser_executable("/usr/bin/brave-browser"), true);
  assert.equal(is_browser_executable("/snap/firefox/current/usr/lib/firefox/firefox"), true);
  assert.equal(is_browser_executable("/usr/bin/node"), false);
  assert.equal(is_browser_executable("/bin/bash"), false);
  assert.equal(is_browser_executable("npx"), false);

  assert.equal(
    argv_uses_profile_as_browser(["/usr/bin/google-chrome", "--user-data-dir=/tmp/prof"], "/tmp/prof"),
    true,
  );
  assert.equal(
    argv_uses_profile_as_browser(["/usr/bin/firefox", "--no-remote", "-profile", "/tmp/prof"], "/tmp/prof"),
    true,
  );
  assert.equal(
    argv_uses_profile_as_browser(["/usr/bin/node", "runner.js", "--user-data-dir=/tmp/prof"], "/tmp/prof"),
    false,
  );
  assert.equal(
    argv_uses_profile_as_browser(["/usr/bin/google-chrome", "--user-data-dir=/tmp/prof-001"], "/tmp/prof"),
    false,
  );
  assert.equal(
    argv_uses_profile_as_browser(["/usr/bin/google-chrome", "https://example.com/?path=/tmp/prof"], "/tmp/prof"),
    false,
  );
});

// ---------- AG-INC-023: HTTP mode always requires auth token + session cap & idle expiry ----------

test("AG-INC-023: HTTP mode refuses to start without auth token, caps sessions (including recovered), and expires idle sessions", async () => {
  const dir = tmp("bcm-http-cap-");
  const cfg = loadConfig({ profileDir: dir, port: 0, headless: true }, {});

  // 1. Refuses to start on loopback without token
  await assert.rejects(
    () => startHttpServer(cfg, { host: "127.0.0.1", port: 0, log: () => {} }),
    /requires an auth token/i,
  );

  // 2. CLI flags parse cleanly
  const parsed = parseArgs(["--http", "--auth-token", "tok123-0123456789abcdef0123456789ab", "--http-max-sessions", "4", "--http-session-ttl-ms", "5000", "--cdp-port", "0"]);
  assert.equal(parsed.httpMaxSessions, 4);
  assert.equal(parsed.httpSessionTtlMs, 5000);
  assert.equal(parsed.cdpPort, 0);
  const tc = loadTransportConfig(parsed, {});
  assert.equal(tc.httpMaxSessions, 4);
  assert.equal(tc.httpSessionTtlMs, 5000);
  assert.equal(tc.requireAuth, true);

  // 3. Session cap + idle expiry
  const token = "ag-inc-023-secret-token-0123456789";
  const handle = await startHttpServer(cfg, {
    host: "127.0.0.1",
    port: 0,
    authToken: token,
    maxSessions: 2,
    sessionTtlMs: 300,
    log: () => {},
  });

  const post = async (body: unknown, extra: Record<string, string> = {}) =>
    fetch(handle.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${token}`,
        ...extra,
      },
      body: JSON.stringify(body),
    });

  const initBody = (id: number) => ({
    jsonrpc: "2.0",
    id,
    method: "initialize",
    params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "cap-test", version: "0" } },
  });

  try {
    // Unauthenticated call on loopback -> 401
    const unauth = await fetch(handle.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify(initBody(0)),
    });
    assert.equal(unauth.status, 401);

    // Open 2 sessions (fills cap = 2)
    const r1 = await post(initBody(1));
    assert.equal(r1.status, 200);
    const r2 = await post(initBody(2));
    assert.equal(r2.status, 200);

    // 3rd fresh session -> 429
    const r3 = await post(initBody(3));
    assert.equal(r3.status, 429);

    // Unknown session id recovery when at cap -> 429
    const rRec = await post(
      { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "browser_status", arguments: {} } },
      { "mcp-session-id": "unknown-stale-session-id" },
    );
    assert.equal(rRec.status, 429);

    // Wait past sessionTtlMs (300ms) -> idle sessions expire and new session succeeds!
    await new Promise((r) => setTimeout(r, 400));
    const rAfter = await post(initBody(5));
    assert.equal(rAfter.status, 200, "expired idle sessions must free capacity");
  } finally {
    await handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- AG-INC-025: screenshot_tab savePath confinement ----------

test("AG-INC-025: resolve_safe_screenshot_path confines saves to screenshots dir and blocks traversal & symlinks", () => {
  const dir = tmp("bcm-shot-");
  const outside = tmp("bcm-outside-");
  try {
    const root = default_screenshot_dir(dir, {});
    assert.equal(root, path.join(path.resolve(dir), "screenshots"));

    // Valid relative filename and nested path
    const ok1 = resolve_safe_screenshot_path("page.png", root);
    assert.equal(ok1, path.join(fs.realpathSync.native(root), "page.png"));
    const ok2 = resolve_safe_screenshot_path("nested/shot.webp", root);
    assert.equal(ok2, path.join(fs.realpathSync.native(root), "nested", "shot.webp"));

    // Valid absolute path inside root
    const ok3 = resolve_safe_screenshot_path(path.join(root, "abs.png"), root);
    assert.equal(ok3, path.join(fs.realpathSync.native(root), "abs.png"));

    // Path traversal refused
    assert.throws(() => resolve_safe_screenshot_path("../escape.png", root), /outside the companion screenshots folder/i);
    assert.throws(() => resolve_safe_screenshot_path("sub/../../escape.png", root), /outside the companion screenshots folder/i);

    // Absolute paths outside root refused
    assert.throws(() => resolve_safe_screenshot_path("/etc/passwd", root), /outside the companion screenshots folder/i);
    assert.throws(() => resolve_safe_screenshot_path(path.join(os.homedir(), ".bashrc"), root), /outside the companion screenshots folder/i);
    assert.throws(() => resolve_safe_screenshot_path(path.join(outside, "evil.png"), root), /outside the companion screenshots folder/i);

    // Symlink at destination pointing outside root refused
    const symDest = path.join(root, "link.png");
    fs.symlinkSync(path.join(outside, "target.png"), symDest);
    assert.throws(() => resolve_safe_screenshot_path("link.png", root), /symbolic link/i);

    // Symlinked subdirectory pointing outside root refused
    const symDir = path.join(root, "escape-dir");
    fs.symlinkSync(outside, symDir);
    assert.throws(() => resolve_safe_screenshot_path("escape-dir/evil.png", root), /outside the companion screenshots folder/i);

    // Verify nothing was written outside
    assert.deepEqual(fs.readdirSync(outside), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});
