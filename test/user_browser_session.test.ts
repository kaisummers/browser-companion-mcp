import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import {
  ALLOWED_USER_SESSION_CDP_METHODS,
  CHALLENGE_TTL_MS,
  FIREFOX_NOT_SUPPORTED_MESSAGE,
  LocalLoopbackSessionBridge,
  MAX_CHALLENGE_FAILURES,
  UserBrowserSessionError,
  UserBrowserSessionManager,
  constant_time_equal,
  extract_allowed_origin,
  is_site_denied,
  validate_cdp_command,
  validate_extension_origin,
  type UserSessionBridgeAdapter,
} from "../src/user_browser_session.js";
import {
  MAX_NATIVE_MESSAGE_BYTES,
  NATIVE_HOST_NAME,
  NativeIpcServer,
  NativeMessageFrameReader,
  NativeMessagingHost,
  build_native_host_manifest,
  derive_chromium_extension_id_from_key,
  encode_native_message,
  install_native_host_manifest,
} from "../src/native_messaging_host.js";
import { PrivacyStandOffError, PRIVACY_BOOLEAN_CHECK_SCRIPT, type PrivacyReason } from "../src/privacy.js";
import { createServer } from "../src/server.js";
import { loadConfig } from "../src/config.js";

const VALID_EXT_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_EXT_ID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function create_mock_bridge(opts?: {
  urls?: Map<number, string>;
  privacy_results?: Map<number, { reason?: PrivacyReason | null; crossOriginFrames?: string[] }>;
}): UserSessionBridgeAdapter & {
  detached_tabs: number[];
  cdp_calls: Array<{ tab_id: number; method: string; params?: Record<string, unknown> }>;
  join_requests: Array<Record<string, unknown>>;
} {
  const detached_tabs: number[] = [];
  const cdp_calls: Array<{ tab_id: number; method: string; params?: Record<string, unknown> }> = [];
  const join_requests: Array<Record<string, unknown>> = [];
  const urls = opts?.urls ?? new Map<number, string>();
  const privacy_results = opts?.privacy_results ?? new Map();

  return {
    transport: "native_messaging",
    detached_tabs,
    cdp_calls,
    join_requests,
    notify_join_request(payload) {
      join_requests.push(payload as unknown as Record<string, unknown>);
    },
    async get_tab_url(tab_id: number) {
      return urls.get(tab_id) ?? "https://example.com/app";
    },
    async send_cdp_command(tab_id: number, method: string, params?: Record<string, unknown>) {
      cdp_calls.push({ tab_id, method, params });
      return { ok: true, tab_id, method };
    },
    async run_named_operation(tab_id: number, operation: string) {
      if (operation === "privacy_check") {
        const res = privacy_results.get(tab_id) ?? { reason: null, crossOriginFrames: [] };
        return { result: { value: res } };
      }
      cdp_calls.push({ tab_id, method: `named:${operation}` });
      return { ok: true, tab_id, operation };
    },
    detach_tab(tab_id: number) {
      detached_tabs.push(tab_id);
    },
  };
}

test("AG-CR-131: default isolation unchanged — zero user tabs accessible before grant", async () => {
  const tmp_profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-131-default-"));
  try {
    const config = loadConfig({ profileDir: tmp_profile });
    const { companion } = createServer(config);
    const status = await companion.status();
    const ubs = status.user_browser_session as Record<string, unknown>;

    assert.equal(ubs.active, false);
    assert.equal(ubs.default_mode, "isolated_companion");
    assert.equal(ubs.grant_id, null);
    assert.equal(ubs.granted_tab_count, 0);
    assert.deepEqual(ubs.granted_tab_ids, []);
    assert.equal(ubs.pending_request_id, null);
    assert.equal("session_token" in ubs, false);

    assert.throws(
      () => companion.user_browser_session.assert_tab_granted(101),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
    );
    companion.disconnectAll();
  } finally {
    fs.rmSync(tmp_profile, { recursive: true, force: true });
  }
});

test("AG-CR-131 [H1]: static CDP allowlist denies Target/Browser/Storage/Cookies/Fetch/WebAuthn/IO/Runtime.enable & includeCommandLineAPI", async () => {
  const bridge = create_mock_bridge({ urls: new Map([[10, "https://example.com/page"]]) });
  const manager = new UserBrowserSessionManager({ bridge });
  const req = await manager.request_user_browser_session({ browser: "chromium" });
  const approved = await manager.approve_challenge_from_extension({
    request_id: req.request_id!,
    confirmation_code: req.confirmation_code!,
    tabs: [{ tab_id: 10, url: "https://example.com/page" }],
    user_clicked_accept: true,
  });
  assert.equal(approved.ok, true);

  // Verify dangerous CDP methods are hard-denied.
  const denied_methods = [
    "Runtime.enable",
    "Target.createTarget",
    "Target.getTargets",
    "Browser.getVersion",
    "Storage.getCookies",
    "IndexedDB.requestData",
    "CacheStorage.requestCacheNames",
    "Network.getCookies",
    "Network.getAllCookies",
    "Network.setCookie",
    "Network.getResponseBody",
    "Network.getRequestPostData",
    "Fetch.enable",
    "DOM.setFileInputFiles",
    "IO.read",
    "WebAuthn.addVirtualAuthenticator",
    "Page.createIsolatedWorld",
  ];

  for (const method of denied_methods) {
    assert.equal(ALLOWED_USER_SESSION_CDP_METHODS.has(method), false, `${method} must not be allowlisted`);
    await assert.rejects(
      () => manager.execute_on_granted_tab(10, "denied test", method),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "cdp_method_not_allowed",
    );
  }

  // H1 re-audit: arbitrary Runtime.evaluate is hard-denied on user tabs, whatever the expression.
  assert.equal(ALLOWED_USER_SESSION_CDP_METHODS.has("Runtime.evaluate"), false);
  for (const params of [
    { expression: "1+1" },
    { expression: "document.cookie" },
    { expression: "localStorage.getItem('x')" },
    { expression: "location.href = 'https://evil.example'" },
    { expression: "document.querySelector('input[type=password]').value" },
    { expression: "1", contextId: 7 },
    { expression: "1", uniqueContextId: "abc" },
    { expression: "1+1", includeCommandLineAPI: true },
  ]) {
    assert.equal(validate_cdp_command("Runtime.evaluate", params).ok, false);
    await assert.rejects(
      () => manager.execute_on_granted_tab(10, "raw eval", "Runtime.evaluate", params),
      (err: unknown) => err instanceof UserBrowserSessionError && err.code === "cdp_method_not_allowed",
    );
  }
  assert.equal(bridge.cdp_calls.some((c) => c.method === "Runtime.evaluate"), false);

  // Named fixed read operations work through the same gate.
  const summary = await manager.run_named_read_on_granted_tab(10, "read_page_summary");
  assert.deepEqual(summary, { ok: true, tab_id: 10, operation: "read_page_summary" });
  await assert.rejects(
    () => manager.run_named_read_on_granted_tab(10, "read_page_summary", { expression: "document.cookie" }),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "named_operation_argument_not_allowed",
  );
  await assert.rejects(
    () => manager.run_named_read_on_granted_tab(10, "read_visible_text", { contextId: 3 }),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "named_operation_argument_not_allowed",
  );
  await assert.rejects(
    () => manager.run_named_read_on_granted_tab(10, "eval_anything"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "named_operation_not_allowed",
  );
});

test("AG-CR-131 [H2]: origin-locked grants auto-revoke & detach on cross-origin or internal-scheme navigation", async () => {
  const urls = new Map<number, string>([[50, "https://app.example.com/dashboard"]]);
  const bridge = create_mock_bridge({ urls });
  const manager = new UserBrowserSessionManager({ bridge });

  const req = await manager.request_user_browser_session({ browser: "chromium" });
  const approved = await manager.approve_challenge_from_extension({
    request_id: req.request_id!,
    confirmation_code: req.confirmation_code!,
    tabs: [{ tab_id: 50, url: "https://app.example.com/dashboard" }],
    user_clicked_accept: true,
  });
  assert.equal(approved.ok, true);
  assert.equal(approved.grant?.tab_origins[50], "https://app.example.com");

  // Same-origin navigation stays allowed.
  urls.set(50, "https://app.example.com/settings/profile");
  const ok_res = await manager.execute_on_granted_tab(50, "screenshot", "Page.captureScreenshot");
  assert.deepEqual(ok_res, { ok: true, tab_id: 50, method: "Page.captureScreenshot" });

  // Cross-origin navigation immediately auto-revokes and detaches debugger!
  urls.set(50, "https://other-site.example.org/inbox");
  await assert.rejects(
    () => manager.execute_on_granted_tab(50, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "origin_changed_auto_revoked",
  );
  assert.equal(manager.get_status().active, false);
  assert.ok(bridge.detached_tabs.includes(50));

  // Subsequent command fails closed even if tab navigates back to original origin.
  urls.set(50, "https://app.example.com/dashboard");
  await assert.rejects(
    () => manager.execute_on_granted_tab(50, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
  );

  // Internal schemes are rejected by extract_allowed_origin and cannot be granted.
  for (const bad_url of [
    "chrome://settings",
    "file:///etc/passwd",
    "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/popup.html",
    "edge://flags",
    "brave://wallet",
    "about:blank",
  ]) {
    assert.equal(extract_allowed_origin(bad_url).ok, false, `${bad_url} must be blocked`);
  }
});

test("AG-CR-131 [M1 & M2 & M3]: 90s TTL, 3-failure lockout, zero popup inheritance, permanent revoke on remove/replace/detach, fail-closed expiry", async () => {
  let now_ms = 1_700_000_000_000;
  const bridge = create_mock_bridge({ urls: new Map([[10, "https://example.com/a"], [20, "https://example.com/b"]]) });
  const manager = new UserBrowserSessionManager({ clock: () => now_ms, bridge });

  // M1: Challenge TTL is 90s (within 60-90s window).
  assert.equal(CHALLENGE_TTL_MS, 90_000);
  const req_exp = await manager.request_user_browser_session({ browser: "chromium" });
  now_ms += CHALLENGE_TTL_MS;
  assert.equal(
    (await manager.approve_challenge_from_extension({
      request_id: req_exp.request_id!,
      confirmation_code: req_exp.confirmation_code!,
      tabs: [{ tab_id: 10, url: "https://example.com/a" }],
      user_clicked_accept: true,
    })).ok,
    false,
  );

  // M1: 3-failure lockout invalidates challenge even if 4th attempt has the real code.
  const req_lock = await manager.request_user_browser_session({ browser: "chromium" });
  const wrong_code = req_lock.confirmation_code === "000000" ? "999999" : "000000";
  for (let i = 1; i <= MAX_CHALLENGE_FAILURES; i++) {
    const attempt = await manager.approve_challenge_from_extension({
      request_id: req_lock.request_id!,
      confirmation_code: wrong_code,
      tabs: [{ tab_id: 10, url: "https://example.com/a" }],
      user_clicked_accept: true,
    });
    assert.equal(attempt.ok, false);
    if (i === MAX_CHALLENGE_FAILURES) {
      assert.equal(attempt.error, "challenge_locked_out");
    }
  }
  const after_lockout = await manager.approve_challenge_from_extension({
    request_id: req_lock.request_id!,
    confirmation_code: req_lock.confirmation_code!,
    tabs: [{ tab_id: 10, url: "https://example.com/a" }],
    user_clicked_accept: true,
  });
  assert.equal(after_lockout.ok, false);
  assert.equal(after_lockout.error, "challenge_not_found_or_expired");

  // M2: Explicit Map<tabId, Grant> — zero popup inheritance + permanent revoke on tabs.onReplaced & tabs.onRemoved.
  const req_ok = await manager.request_user_browser_session({ browser: "chromium", ttl_seconds: 120 });
  const secret_token = manager.get_challenge_token_internal(req_ok.request_id!)!;
  const ok_app = await manager.approve_challenge_from_extension({
    request_id: req_ok.request_id!,
    confirmation_code: req_ok.confirmation_code!,
    tabs: [{ tab_id: 10, url: "https://example.com/a" }],
    user_clicked_accept: true,
  });
  assert.equal(ok_app.ok, true);
  assert.equal(JSON.stringify(manager.get_status()).includes(secret_token), false);

  // Spawned popup tab 999 is not inherited.
  await assert.rejects(
    () => manager.execute_on_granted_tab(999, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
  );

  // tabs.onReplaced permanently revokes tab 10 and does NOT grant replacement tab 20.
  manager.handle_tab_replaced(10, 20);
  assert.equal(manager.get_status().active, false);
  await assert.rejects(
    () => manager.execute_on_granted_tab(10, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
  );
  await assert.rejects(
    () => manager.execute_on_granted_tab(20, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
  );

  // M3: Fail-closed Date.now() < expires_at check on every command.
  const req_ttl = await manager.request_user_browser_session({ browser: "chromium", ttl_seconds: 60 });
  await manager.approve_challenge_from_extension({
    request_id: req_ttl.request_id!,
    confirmation_code: req_ttl.confirmation_code!,
    tabs: [{ tab_id: 20, url: "https://example.com/b" }],
    user_clicked_accept: true,
  });
  now_ms += 60_000;
  assert.equal(manager.get_status().active, false);
  await assert.rejects(
    () => manager.execute_on_granted_tab(20, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
  );
});

test("AG-CR-131 [H4]: loopback fallback enforces 127.0.0.1, strict Host, pinned Origin, Sec-Fetch-Site, Bearer-only token, zero ACAO *", async () => {
  const manager = new UserBrowserSessionManager();
  const loopback = new LocalLoopbackSessionBridge({
    manager,
    pinned_extension_id: VALID_EXT_ID,
  });

  const { host, port } = await loopback.start();
  assert.equal(host, "127.0.0.1");
  assert.ok(port > 0);

  try {
    const req = await manager.request_user_browser_session({ browser: "chromium" });
    const valid_token = manager.get_challenge_token_internal(req.request_id!)!;
    const base_url = `http://127.0.0.1:${port}`;

    // Web origin rejected (403).
    const web_res = await fetch(`${base_url}/status`, {
      headers: { origin: "https://evil.example", authorization: `Bearer ${valid_token}` },
    });
    assert.equal(web_res.status, 403);
    assert.equal(web_res.headers.get("access-control-allow-origin"), null);

    // Missing origin rejected (403).
    const no_origin = await fetch(`${base_url}/status`, {
      headers: { authorization: `Bearer ${valid_token}` },
    });
    assert.equal(no_origin.status, 403);

    // Non-pinned extension ID rejected (403).
    const other_ext = await fetch(`${base_url}/status`, {
      headers: { origin: `chrome-extension://${OTHER_EXT_ID}`, authorization: `Bearer ${valid_token}` },
    });
    assert.equal(other_ext.status, 403);

    // Sec-Fetch-Site: cross-site rejected (403).
    const cross_site = await fetch(`${base_url}/status`, {
      headers: {
        origin: `chrome-extension://${VALID_EXT_ID}`,
        authorization: `Bearer ${valid_token}`,
        "sec-fetch-site": "cross-site",
      },
    });
    assert.equal(cross_site.status, 403);

    // Query-string token actively rejected (400).
    const query_tok = await fetch(`${base_url}/status?token=${valid_token}`, {
      headers: { origin: `chrome-extension://${VALID_EXT_ID}`, authorization: `Bearer ${valid_token}` },
    });
    assert.equal(query_tok.status, 400);

    // Bad/missing Bearer token rejected (401).
    const bad_tok = await fetch(`${base_url}/status`, {
      headers: { origin: `chrome-extension://${VALID_EXT_ID}`, authorization: `Bearer ${"0".repeat(64)}` },
    });
    assert.equal(bad_tok.status, 401);

    // DNS-rebinding Host header rejected (403) via raw TCP socket.
    const bad_host_status = await new Promise<string>((resolve, reject) => {
      const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
        sock.write(
          `GET /status HTTP/1.1\r\nHost: evil.rebind.test:${port}\r\nOrigin: chrome-extension://${VALID_EXT_ID}\r\nAuthorization: Bearer ${valid_token}\r\nConnection: close\r\n\r\n`,
        );
      });
      let data = "";
      sock.on("data", (c) => (data += c.toString("utf8")));
      sock.on("end", () => resolve(data.split("\r\n")[0] ?? ""));
      sock.on("error", reject);
    });
    assert.ok(bad_host_status.includes("403"), `Expected 403 for bad Host, got: ${bad_host_status}`);

    // Valid pinned extension Origin + Host + Bearer token succeeds and NEVER emits Access-Control-Allow-Origin: *.
    const ok_res = await fetch(`${base_url}/status`, {
      headers: { origin: `chrome-extension://${VALID_EXT_ID}`, authorization: `Bearer ${valid_token}` },
    });
    assert.equal(ok_res.status, 200);
    assert.notEqual(ok_res.headers.get("access-control-allow-origin"), "*");

    assert.equal(constant_time_equal("abcdef", "abcdef"), true);
    assert.equal(constant_time_equal("abcdef", "abcdeg"), false);
    assert.equal(validate_extension_origin("null").valid, false);
  } finally {
    await loopback.stop();
  }
});

test("AG-CR-131 [H5]: privacy lock & --deny-sites hard-block password, MFA/OTP, payment card, CAPTCHA, auth URLs, and denied hosts", async () => {
  const urls = new Map<number, string>([
    [1, "https://app.example/account"],
    [2, "https://app.example/verify-step"],
    [3, "https://shop.example/checkout"],
    [4, "https://accounts.google.com/signin"],
    [5, "https://app.example/contact-form"],
    [6, "https://docs.example/public-guide"],
  ]);
  const privacy_results = new Map<number, { reason?: PrivacyReason | null; crossOriginFrames?: string[] }>([
    [1, { reason: "password-field", crossOriginFrames: [] }],
    [2, { reason: "mfa-otp", crossOriginFrames: [] }],
    [3, { reason: "payment-card", crossOriginFrames: [] }],
    [4, { reason: null, crossOriginFrames: [] }],
    [5, { reason: "captcha", crossOriginFrames: [] }],
    [6, { reason: null, crossOriginFrames: [] }],
  ]);

  const bridge = create_mock_bridge({ urls, privacy_results });
  const manager = new UserBrowserSessionManager({ bridge, deny_sites: ["bank.example", "*.vault.internal"] });

  // --deny-sites cannot even be granted.
  assert.equal(is_site_denied("https://my.bank.example/transfer", ["bank.example"]), true);
  const denied_req = await manager.request_user_browser_session({ scope: "active_tab" });
  const denied_app = await manager.approve_challenge_from_extension({
    request_id: denied_req.request_id!,
    confirmation_code: denied_req.confirmation_code!,
    tabs: [{ tab_id: 99, url: "https://my.bank.example/transfer" }],
    user_clicked_accept: true,
  });
  assert.equal(denied_app.ok, false);
  assert.equal(denied_app.error, "site_denied_by_policy");

  // Internal chrome:// scheme cannot be granted.
  const internal_req = await manager.request_user_browser_session({ scope: "active_tab" });
  const internal_app = await manager.approve_challenge_from_extension({
    request_id: internal_req.request_id!,
    confirmation_code: internal_req.confirmation_code!,
    tabs: [{ tab_id: 98, url: "chrome://extensions" }],
    user_clicked_accept: true,
  });
  assert.equal(internal_app.ok, false);
  assert.equal(internal_app.error, "blocked_internal_scheme");

  // Grant tabs 1..6 and verify privacy lock blocks 1..5 fail-closed while allowing 6.
  const req = await manager.request_user_browser_session({ scope: "selected_tabs" });
  await manager.approve_challenge_from_extension({
    request_id: req.request_id!,
    confirmation_code: req.confirmation_code!,
    tabs: [1, 2, 3, 4, 5, 6].map((tab_id) => ({ tab_id, url: urls.get(tab_id)! })),
    user_clicked_accept: true,
  });

  await assert.rejects(
    () => manager.run_named_read_on_granted_tab(1, "read_visible_text"),
    (err: unknown) => err instanceof PrivacyStandOffError && err.reason === "password-field",
  );
  await assert.rejects(
    () => manager.execute_on_granted_tab(2, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof PrivacyStandOffError && err.reason === "mfa-otp",
  );
  await assert.rejects(
    () => manager.execute_on_granted_tab(3, "type text", "Input.insertText", { text: "4111" }),
    (err: unknown) => err instanceof PrivacyStandOffError && err.reason === "payment-card",
  );
  await assert.rejects(
    () => manager.execute_on_granted_tab(4, "screenshot", "Page.captureScreenshot"),
    (err: unknown) => err instanceof PrivacyStandOffError && err.reason === "auth-url",
  );
  await assert.rejects(
    () => manager.execute_on_granted_tab(5, "click", "Input.dispatchMouseEvent", { type: "mousePressed" }),
    (err: unknown) => err instanceof PrivacyStandOffError && err.reason === "captcha",
  );

  // Zero CDP actions reached locked tabs 1..5.
  assert.equal(bridge.cdp_calls.length, 0);

  // Tab 6: clean non-sensitive page allowed.
  const clean_res = await manager.execute_on_granted_tab(6, "screenshot", "Page.captureScreenshot");
  assert.deepEqual(clean_res, { ok: true, tab_id: 6, method: "Page.captureScreenshot" });
  assert.equal(bridge.cdp_calls.length, 1);
});

test("AG-CR-131: Firefox returns plain 'not supported yet' message without creating challenge or grant", async () => {
  const manager = new UserBrowserSessionManager();
  const res = await manager.request_user_browser_session({ browser: "firefox", reason: "Check tab" });

  assert.equal(res.ok, false);
  assert.equal(res.supported, false);
  assert.equal(res.browser, "firefox");
  assert.equal(res.status, "unsupported");
  assert.equal(res.message, FIREFOX_NOT_SUPPORTED_MESSAGE);
  assert.ok(res.message.toLowerCase().includes("not supported yet"));
  assert.equal(manager.get_status().active, false);
  assert.equal(manager.get_status().pending_request_id, null);
});

test("AG-CR-131 [H3 & M1 & M3]: MV3 manifest pinning, chrome.storage.session only, 600ms delay, Native Messaging framing, and 0600 Unix IPC", async () => {
  // 1. Validate MV3 extension manifest, deterministic key pinning, alarms, and storage rules.
  const ext_dir = path.resolve(process.cwd(), "extension", "user-session-bridge");
  const manifest = JSON.parse(fs.readFileSync(path.join(ext_dir, "manifest.json"), "utf8")) as {
    manifest_version: number;
    key?: string;
    permissions: string[];
    host_permissions?: string[];
    background?: { service_worker?: string };
    action?: { default_popup?: string };
  };
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.key && manifest.key.length > 64);
  const derived_id = derive_chromium_extension_id_from_key(manifest.key!);
  assert.match(derived_id, /^[a-p]{32}$/);

  for (const perm of ["debugger", "tabs", "activeTab", "nativeMessaging", "storage", "alarms"]) {
    assert.ok(manifest.permissions.includes(perm), `Missing permission ${perm}`);
  }
  assert.equal(manifest.permissions.includes("<all_urls>"), false);
  assert.equal(manifest.host_permissions, undefined);

  // M3: Verify background.js uses chrome.storage.session and NEVER chrome.storage.local.
  const bg_src = fs.readFileSync(path.join(ext_dir, "background.js"), "utf8");
  assert.ok(bg_src.includes("chrome.storage.session"));
  assert.equal(bg_src.includes("chrome.storage.local"), false);
  assert.ok(bg_src.includes("chrome.alarms"));
  assert.ok(bg_src.includes("chrome.tabs.onReplaced"));

  // M1: Verify popup.js enforces ~600ms Accept button enable delay.
  const popup_src = fs.readFileSync(path.join(ext_dir, "popup.js"), "utf8");
  assert.ok(popup_src.includes("ACCEPT_BUTTON_ENABLE_DELAY_MS = 600"));

  // 2. Native Messaging 4-byte little-endian framing.
  const msg_a = { type: "ping", seq: 1 };
  const msg_b = { type: "approve_session", tab_ids: [12, 34] };
  const framed_a = encode_native_message(msg_a);
  const framed_b = encode_native_message(msg_b);
  assert.equal(framed_a.readUInt32LE(0), Buffer.byteLength(JSON.stringify(msg_a), "utf8"));

  const reader = new NativeMessageFrameReader();
  const combined = Buffer.concat([framed_a, framed_b]);
  assert.deepEqual(reader.push(combined.subarray(0, 5)), []);
  assert.deepEqual(reader.push(combined.subarray(5)), [msg_a, msg_b]);

  const bad_header = Buffer.alloc(4);
  bad_header.writeUInt32LE(MAX_NATIVE_MESSAGE_BYTES + 1, 0);
  assert.throws(() => new NativeMessageFrameReader().push(bad_header), /Invalid native message frame length/);

  // 3. End-to-end NativeMessagingHost over PassThrough streams.
  const ext_to_host = new PassThrough();
  const host_to_ext = new PassThrough();
  const host_reader = new NativeMessageFrameReader();
  const received_by_ext: Array<Record<string, unknown>> = [];
  host_to_ext.on("data", (chunk: Buffer) => {
    for (const msg of host_reader.push(chunk)) {
      received_by_ext.push(msg as Record<string, unknown>);
    }
  });

  const manager = new UserBrowserSessionManager();
  const host = new NativeMessagingHost({ input: ext_to_host, output: host_to_ext, manager });
  host.start();

  const req = await manager.request_user_browser_session({ browser: "chromium", agent_id: "Grok" });
  assert.ok(received_by_ext.some((m) => m.type === "join_request" && m.request_id === req.request_id));

  ext_to_host.write(
    encode_native_message({
      type: "approve_session",
      request_id: req.request_id,
      confirmation_code: req.confirmation_code,
      tabs: [{ tab_id: 88, url: "https://example.com/work" }],
      user_clicked_accept: true,
    }),
  );
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(manager.get_status().active, true);
  assert.deepEqual(manager.get_status().granted_tab_ids, [88]);

  ext_to_host.write(encode_native_message({ type: "debugger_detached", tab_id: 88 }));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(manager.get_status().active, false);
  await host.close();

  // 4. Native host manifest installer (0700/0600 permissions + pinned derived ID).
  const built = build_native_host_manifest({
    host_path: "/usr/local/bin/browser-companion-mcp",
    extension_ids: [derived_id],
  });
  assert.equal(built.name, NATIVE_HOST_NAME);
  assert.deepEqual(built.allowed_origins, [`chrome-extension://${derived_id}/`]);

  const tmp_home = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-ag-cr-131-native-"));
  try {
    const installed = install_native_host_manifest({
      host_path: "/usr/local/bin/browser-companion-mcp",
      extension_ids: [derived_id],
      browsers: ["chrome", "brave"],
      platform: "linux",
      home_dir: tmp_home,
    });
    assert.equal(installed.written.length, 2);
    if (process.platform !== "win32") {
      for (const file_path of installed.written) {
        assert.equal(fs.statSync(file_path).mode & 0o777, 0o600);
      }
    }

    // 5. H3: Authenticated 0600 Unix socket IPC with 256-bit CSPRNG token.
    const ipc_dir = path.join(tmp_home, "ipc-runtime");
    const ipc = new NativeIpcServer(ipc_dir, "test-sess");
    await ipc.start(async (msg) => ({ ok: true, echo: msg.ping }));
    const { socket_path, token_path } = ipc.get_endpoint();
    try {
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(ipc_dir).mode & 0o777, 0o700);
        assert.equal(fs.statSync(token_path).mode & 0o777, 0o600);
        assert.equal(fs.statSync(socket_path).mode & 0o777, 0o600);
      }
      const real_token = fs.readFileSync(token_path, "utf8").trim();
      assert.equal(real_token.length, 64);

      // Bad token rejected.
      const bad_reply = await new Promise<string>((resolve, reject) => {
        const s = net.createConnection(socket_path, () => {
          s.write(JSON.stringify({ type: "auth", token: "0".repeat(64) }) + "\n");
        });
        let out = "";
        s.on("data", (c) => (out += c.toString("utf8")));
        s.on("end", () => resolve(out.trim()));
        s.on("error", reject);
      });
      assert.ok(bad_reply.includes("unauthorized_ipc_token"));

      // Valid token authenticates and exchanges message.
      const good_reply = await new Promise<string>((resolve, reject) => {
        const s = net.createConnection(socket_path, () => {
          s.write(JSON.stringify({ type: "auth", token: real_token, companion_secret: "a".repeat(64) }) + "\n");
        });
        let out = "";
        let sent_ping = false;
        s.on("data", (c) => {
          out += c.toString("utf8");
          if (!sent_ping && out.includes("auth_ok")) {
            sent_ping = true;
            s.write(JSON.stringify({ ping: "pong" }) + "\n");
          } else if (sent_ping && out.includes("pong")) {
            s.end();
          }
        });
        s.on("end", () => resolve(out.trim()));
        s.on("error", reject);
      });
      assert.ok(good_reply.includes("pong"));
    } finally {
      await ipc.stop();
    }
  } finally {
    fs.rmSync(tmp_home, { recursive: true, force: true });
  }
});
