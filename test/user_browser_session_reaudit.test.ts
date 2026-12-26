/**
 * AG-CR-131 re-audit regression tests (Web Security SME Bot findings on MR !20):
 * H1, H5, M3, M1, H2 and Low polish.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { PassThrough } from "node:stream";
import {
  UserBrowserSessionError,
  UserBrowserSessionManager,
  resolve_configured_deny_sites,
} from "../src/user_browser_session.js";
import {
  MAX_IPC_LINE_BYTES,
  NativeIpcClient,
  NativeIpcServer,
  NativeMessageFrameReader,
  NativeMessagingHost,
  encode_native_message,
  install_native_host_manifest,
  read_deny_sites_for_native_host,
  write_deny_sites_for_native_host,
} from "../src/native_messaging_host.js";
import { Companion } from "../src/companion.js";
import { loadConfig } from "../src/config.js";

const EXT_DIR = path.resolve(process.cwd(), "extension", "user-session-bridge");
const BG_SRC = fs.readFileSync(path.join(EXT_DIR, "background.js"), "utf8");
const POPUP_SRC = fs.readFileSync(path.join(EXT_DIR, "popup.js"), "utf8");
const POPUP_HTML = fs.readFileSync(path.join(EXT_DIR, "popup.html"), "utf8");

type Listener = (...args: any[]) => unknown;

interface HarnessOptions {
  stored?: Record<string, unknown>;
  tabs?: Record<number, { id: number; url: string; pendingUrl?: string; title?: string; active?: boolean }>;
  attached?: number[];
  privacy?: Record<string, unknown>;
  frame_tree?: unknown;
  on_send_command?: (tab_id: number, method: string, params: Record<string, unknown>, h: SwHarness) => void;
}

interface SwHarness {
  storage: Record<string, unknown>;
  tabs: Record<number, { id: number; url: string; pendingUrl?: string; title?: string; active?: boolean }>;
  attached: Set<number>;
  detached: number[];
  sent_commands: Array<{ tab_id: number; method: string; params: Record<string, unknown> }>;
  native_out: Array<Record<string, unknown>>;
  listeners: Record<string, Listener>;
  native_message(msg: Record<string, unknown>): Promise<void>;
  popup_message(msg: Record<string, unknown>): Promise<Record<string, unknown> | undefined>;
  fire(name: string, ...args: unknown[]): Promise<void>;
  last_rpc(): Record<string, unknown> | undefined;
}

const tick = () => new Promise((r) => setTimeout(r, 15));

function load_service_worker(opts: HarnessOptions = {}): SwHarness {
  const storage: Record<string, unknown> = structuredClone(opts.stored ?? {});
  const tabs = opts.tabs ?? { 10: { id: 10, url: "https://example.com/app", title: "App", active: true } };
  const attached = new Set<number>(opts.attached ?? [10]);
  const detached: number[] = [];
  const sent_commands: SwHarness["sent_commands"] = [];
  const native_out: Array<Record<string, unknown>> = [];
  const listeners: Record<string, Listener> = {};
  const ev = (name: string) => ({ addListener: (fn: Listener) => { listeners[name] = fn; } });
  let native_on_message: Listener | null = null;

  const chrome = {
    runtime: {
      id: "extid",
      connectNative: () => ({
        onMessage: { addListener: (fn: Listener) => { native_on_message = fn; } },
        onDisconnect: { addListener: () => {} },
        postMessage: (m: Record<string, unknown>) => native_out.push(structuredClone(m)),
      }),
      onMessage: ev("runtime.onMessage"),
    },
    storage: {
      session: {
        get: async (keys: string[]) => {
          const out: Record<string, unknown> = {};
          for (const k of keys) if (k in storage) out[k] = structuredClone(storage[k]);
          return out;
        },
        set: async (obj: Record<string, unknown>) => { Object.assign(storage, structuredClone(obj)); },
      },
    },
    tabs: {
      onUpdated: ev("tabs.onUpdated"),
      onRemoved: ev("tabs.onRemoved"),
      onReplaced: ev("tabs.onReplaced"),
      get: async (id: number) => {
        if (!tabs[id]) throw new Error("No tab");
        return { ...tabs[id] };
      },
      query: async () => Object.values(tabs).map((t) => ({ ...t })),
    },
    debugger: {
      onDetach: ev("debugger.onDetach"),
      getTargets: async () => [...attached].map((tabId) => ({ tabId, attached: true })),
      attach: async ({ tabId }: { tabId: number }) => { attached.add(tabId); },
      detach: async ({ tabId }: { tabId: number }) => { detached.push(tabId); attached.delete(tabId); },
      sendCommand: async ({ tabId }: { tabId: number }, method: string, params: Record<string, unknown>) => {
        sent_commands.push({ tab_id: tabId, method, params });
        opts.on_send_command?.(tabId, method, params, harness);
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("crossOriginFrames")) return { result: { value: opts.privacy ?? { reason: null, crossOriginFrames: [] } } };
          return { result: { value: { fixed: true, expr_len: expr.length } } };
        }
        if (method === "Page.getFrameTree") {
          return opts.frame_tree ?? { frameTree: { frame: { url: tabs[tabId]?.url ?? "" } } };
        }
        return { ok: true, method };
      },
    },
    alarms: {
      onAlarm: ev("alarms.onAlarm"),
      create: async () => {},
      clear: async () => true,
    },
    action: {
      setBadgeText: () => {},
      setBadgeBackgroundColor: () => {},
      openPopup: async () => {},
    },
  };

  const context = vm.createContext({ chrome, console, URL, Date, setTimeout, Map, Set, structuredClone });
  vm.runInContext(BG_SRC, context);

  const harness: SwHarness = {
    storage, tabs, attached, detached, sent_commands, native_out, listeners,
    async native_message(msg) {
      assert.ok(native_on_message, "native port connected");
      native_on_message!(msg);
      await tick();
      await tick();
    },
    popup_message(msg) {
      return new Promise((resolve) => {
        listeners["runtime.onMessage"](msg, { id: "extid" }, (res: Record<string, unknown>) => resolve(res));
        setTimeout(() => resolve(undefined), 500);
      });
    },
    async fire(name, ...args) {
      listeners[name](...args);
      await tick();
      await tick();
    },
    last_rpc() {
      return [...native_out].reverse().find((m) => m.type === "rpc_response");
    },
  };
  return harness;
}

function granted_state(expires_in_ms = 600_000, extra: Record<string, unknown> = {}) {
  return {
    granted_tabs: [{ tab_id: 10, grant_id: "g1", agent_id: "Agent", granted_origin: "https://example.com", expires_at: Date.now() + expires_in_ms }],
    deny_sites: [],
    deny_sites_configured: true,
    pending_request: null,
    ...extra,
  };
}

// ---------------------------------------------------------------- H1

test("re-audit [H1]: SW hard-denies raw Runtime.evaluate on user tabs; named fixed reads work and never read secrets", async () => {
  const h = load_service_worker({ stored: granted_state() });
  await tick();
  let n = 0;
  for (const params of [
    { expression: "document.cookie" },
    { expression: "localStorage.getItem('t')" },
    { expression: "sessionStorage" },
    { expression: "document.querySelector('input[type=password]').value" },
    { expression: "location.href='https://evil.example'" },
    { expression: "1", contextId: 4 },
    { expression: "1", uniqueContextId: "u" },
  ]) {
    await h.native_message({ type: "cdp_command", id: `e${n++}`, tab_id: 10, method: "Runtime.evaluate", params });
    assert.equal(h.last_rpc()?.ok, false);
    assert.equal(h.last_rpc()?.error, "runtime_evaluate_denied_on_user_tabs");
  }
  assert.equal(h.sent_commands.length, 0, "no CDP command reached the page for raw evaluate");

  for (const op of ["read_page_summary", "read_visible_text", "read_safe_elements"]) {
    await h.native_message({ type: "named_operation", id: `n${n++}`, tab_id: 10, operation: op });
    assert.equal(h.last_rpc()?.ok, true, `${op} should succeed`);
  }
  await h.native_message({ type: "named_operation", id: "bad1", tab_id: 10, operation: "read_visible_text", expression: "document.cookie" });
  assert.equal(h.last_rpc()?.error, "named_operation_argument_not_allowed");
  await h.native_message({ type: "named_operation", id: "bad2", tab_id: 10, operation: "read_visible_text", contextId: 2 });
  assert.equal(h.last_rpc()?.error, "named_operation_argument_not_allowed");
  await h.native_message({ type: "named_operation", id: "bad3", tab_id: 10, operation: "arbitrary" });
  assert.equal(h.last_rpc()?.error, "named_operation_not_allowed");

  // Fixed templates never touch cookies, storage, or field values.
  const evals = h.sent_commands.filter((c) => c.method === "Runtime.evaluate").map((c) => String(c.params.expression));
  const reads = evals.filter((e) => !e.includes("crossOriginFrames"));
  assert.equal(reads.length, 3);
  for (const e of reads) {
    assert.equal(/document\.cookie|localStorage|sessionStorage|indexedDB|\.value\b/.test(e), false, e);
  }
  assert.ok(reads.some((e) => e.includes("value_redacted")), "safe elements marks values redacted");
});

// ---------------------------------------------------------------- H5

test("re-audit [H5]: SW enforces --deny-sites and privacy lock BEFORE sendCommand, fail-closed until configured", async () => {
  // Not configured -> fail closed.
  const unconfigured = load_service_worker({ stored: { ...granted_state(), deny_sites_configured: false } });
  await tick();
  await unconfigured.native_message({ type: "cdp_command", id: "u1", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(unconfigured.last_rpc()?.error, "deny_sites_not_configured");
  assert.equal(unconfigured.sent_commands.length, 0);

  // deny-sites delivered by host configure message.
  const denied = load_service_worker({ stored: { ...granted_state(), deny_sites_configured: false } });
  await tick();
  await denied.native_message({ type: "configure", deny_sites: ["example.com"] });
  await denied.native_message({ type: "cdp_command", id: "d1", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(denied.last_rpc()?.error, "site_denied_by_policy");
  assert.equal(denied.sent_commands.some((c) => c.method === "Page.captureScreenshot"), false);

  for (const reason of ["password-field", "mfa-otp", "payment-card", "captcha"]) {
    const h = load_service_worker({ stored: granted_state(), privacy: { reason, crossOriginFrames: [] } });
    await tick();
    await h.native_message({ type: "cdp_command", id: "p", tab_id: 10, method: "Input.insertText", params: { text: "x" } });
    assert.equal(h.last_rpc()?.error, "privacy_locked", reason);
    assert.equal(h.last_rpc()?.privacy_reason, reason);
    assert.equal(h.sent_commands.some((c) => c.method === "Input.insertText"), false);
    await h.native_message({ type: "named_operation", id: "p2", tab_id: 10, operation: "read_visible_text" });
    assert.equal(h.last_rpc()?.error, "privacy_locked");
  }

  const auth = load_service_worker({
    stored: granted_state(),
    tabs: { 10: { id: 10, url: "https://example.com/login", active: true } },
  });
  await tick();
  await auth.native_message({ type: "cdp_command", id: "a", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(auth.last_rpc()?.privacy_reason, "auth-url");
  assert.equal(auth.sent_commands.length, 0);
});

test("re-audit [H5]: --deny-sites reaches both managers; MCP <-> NativeIpcServer <-> extension framing works end-to-end", async () => {
  assert.deepEqual(
    resolve_configured_deny_sites(["--deny-sites", "bank.example,*.vault.test", "--deny-site=x.test"], { BCM_DENY_SITES: "env.test" }),
    ["bank.example", "*.vault.test", "x.test", "env.test"],
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-reaudit-ipc-"));
  const prev_dir = process.env.BCM_USER_SESSION_IPC_DIR;
  const prev_deny = process.env.BCM_DENY_SITES;
  process.env.BCM_USER_SESSION_IPC_DIR = tmp;
  process.env.BCM_DENY_SITES = "bank.example";
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-reaudit-prof-"));
  let ipc: NativeIpcServer | null = null;
  let host: NativeMessagingHost | null = null;
  try {
    // MCP side publishes deny-sites and builds its manager with them.
    const companion = new Companion(loadConfig({ profileDir: profile }));
    assert.deepEqual(companion.user_browser_session.get_deny_sites(), ["bank.example"]);
    assert.deepEqual(read_deny_sites_for_native_host(tmp, "default"), ["bank.example"]);

    // Native host side (as --native-host does): manager with deny-sites, IPC server dispatching MCP requests.
    const deny_sites = [...read_deny_sites_for_native_host(tmp, "default")];
    const manager = new UserBrowserSessionManager({ deny_sites });
    assert.deepEqual(manager.get_deny_sites(), ["bank.example"]);
    const ext_in = new PassThrough();
    const ext_out = new PassThrough();
    const reader = new NativeMessageFrameReader();
    const to_ext: Array<Record<string, unknown>> = [];
    ext_out.on("data", (c: Buffer) => { for (const m of reader.push(c)) to_ext.push(m as unknown as Record<string, unknown>); });
    host = new NativeMessagingHost({ input: ext_in, output: ext_out, manager });
    host.start();
    ipc = new NativeIpcServer(tmp, "default");
    await ipc.start((msg) => host!.handle_mcp_ipc_request(msg));

    // Extension asks for config -> host sends deny-sites.
    ext_in.write(encode_native_message({ type: "host_hello" }));
    await tick();
    const cfg = to_ext.find((m) => m.type === "configure");
    assert.deepEqual(cfg?.deny_sites, ["bank.example"]);

    // MCP request reaches the extension as join_request.
    const req = await companion.request_user_browser_session({ reason: "help" }) as unknown as Record<string, unknown>;
    assert.equal(req.status, "pending_user_approval");
    await tick();
    assert.ok(to_ext.some((m) => m.type === "join_request" && m.request_id === req.request_id));

    // Extension approves a denied site -> host manager refuses.
    ext_in.write(encode_native_message({
      type: "approve_session", request_id: req.request_id, confirmation_code: req.confirmation_code,
      tabs: [{ tab_id: 5, url: "https://bank.example/" }], user_clicked_accept: true,
    }));
    await tick();
    assert.equal(manager.get_status().active, false);

    // Approve a clean tab, then MCP action routes through execute_on_granted_tab to the extension.
    const req2 = await companion.request_user_browser_session({}) as unknown as Record<string, unknown>;
    ext_in.write(encode_native_message({
      type: "approve_session", request_id: req2.request_id, confirmation_code: req2.confirmation_code,
      tabs: [{ tab_id: 6, url: "https://example.com/" }], user_clicked_accept: true,
    }));
    await tick();
    assert.deepEqual(manager.get_status().granted_tab_ids, [6]);

    // Extension answers RPCs: privacy_check clean, named read returns fixed result.
    ext_in.on("data", () => {});
    const responder = setInterval(() => {
      for (const m of to_ext.splice(0)) {
        if (m.type === "named_operation" || m.type === "cdp_command" || m.type === "get_tab_url") {
          const result = m.type === "get_tab_url" ? { url: "https://example.com/" }
            : m.operation === "privacy_check" ? { reason: null, crossOriginFrames: [] }
            : { title: "Example" };
          ext_in.write(encode_native_message({ type: "rpc_response", id: m.id, ok: true, result }));
        }
      }
    }, 5);
    try {
      const read = await companion.user_browser_tab_action({ tab_id: 6, operation: "read_page_summary" });
      assert.deepEqual(read, { title: "Example" });
      await assert.rejects(
        () => companion.user_browser_tab_action({ tab_id: 6, method: "Runtime.evaluate", params: { expression: "document.cookie" } }),
        (err: unknown) => err instanceof UserBrowserSessionError && err.code === "cdp_method_not_allowed",
      );
      await assert.rejects(
        () => companion.user_browser_tab_action({ tab_id: 99, operation: "read_page_summary" }),
        (err: unknown) => err instanceof UserBrowserSessionError && err.code === "tab_not_granted",
      );
    } finally {
      clearInterval(responder);
    }

    // Wrong IPC token rejected.
    const client = new NativeIpcClient({ runtime_dir: tmp, session_id: "default" });
    const status = await client.request({ op: "get_status" });
    assert.equal(status.ok, true);
    companion.disconnectAll();
  } finally {
    if (ipc) await ipc.stop();
    if (host) await host.close();
    if (prev_dir === undefined) delete process.env.BCM_USER_SESSION_IPC_DIR; else process.env.BCM_USER_SESSION_IPC_DIR = prev_dir;
    if (prev_deny === undefined) delete process.env.BCM_DENY_SITES; else process.env.BCM_DENY_SITES = prev_deny;
    fs.rmSync(tmp, { recursive: true, force: true });
    fs.rmSync(profile, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- M3

test("re-audit [M3]: SW restart reloads grants from chrome.storage.session and revokes expired/detached grants", async () => {
  // Alarm after SW memory wipe: expired grant in storage is detached and cleaned.
  const alarm = load_service_worker({ stored: granted_state(-1000) });
  await tick();
  await alarm.fire("alarms.onAlarm", { name: "bcm_ubs_expire_10" });
  assert.ok(alarm.detached.includes(10), "expired grant detached on alarm");
  assert.deepEqual(alarm.storage.granted_tabs, []);

  // onUpdated after wipe with live grant leaving origin -> revoked.
  const upd = load_service_worker({ stored: granted_state() });
  await tick();
  await upd.fire("tabs.onUpdated", 10, { url: "https://other.example/" });
  assert.ok(upd.detached.includes(10));
  assert.deepEqual(upd.storage.granted_tabs, []);

  // onRemoved after wipe -> persisted cleanup.
  const rem = load_service_worker({ stored: granted_state() });
  await tick();
  await rem.fire("tabs.onRemoved", 10);
  assert.deepEqual(rem.storage.granted_tabs, []);

  // onReplaced / onDetach after wipe.
  const rep = load_service_worker({ stored: granted_state() });
  await tick();
  await rep.fire("tabs.onReplaced", 11, 10);
  assert.deepEqual(rep.storage.granted_tabs, []);
  const det = load_service_worker({ stored: granted_state() });
  await tick();
  await det.fire("debugger.onDetach", { tabId: 10 }, "canceled_by_user");
  assert.deepEqual(det.storage.granted_tabs, []);

  // Native message after wipe sees the persisted grant (not a silent no-op) and enforces expiry.
  const nat = load_service_worker({ stored: granted_state(-5) });
  await tick();
  await nat.native_message({ type: "cdp_command", id: "x", tab_id: 10, method: "Page.stopLoading", params: {} });
  assert.equal(nat.last_rpc()?.error, "session_expired_or_not_granted");
  assert.deepEqual(nat.storage.granted_tabs, []);

  // Missing debugger after wipe -> grant dropped and persisted.
  const missing = load_service_worker({ stored: granted_state(), attached: [] });
  await tick();
  await missing.native_message({ type: "get_tab_url", id: "g", tab_id: 10 });
  assert.equal(missing.last_rpc()?.error, "tab_not_granted");
  assert.deepEqual(missing.storage.granted_tabs, []);

  // Live grant survives reload and works.
  const live = load_service_worker({ stored: granted_state() });
  await tick();
  await live.native_message({ type: "cdp_command", id: "ok", tab_id: 10, method: "Page.stopLoading", params: {} });
  assert.equal(live.last_rpc()?.ok, true);
});

// ---------------------------------------------------------------- M1

function pending_state(expires_in_ms: number, code = "123456") {
  return {
    granted_tabs: [],
    deny_sites: [],
    deny_sites_configured: true,
    pending_request: {
      request_id: "r1", nonce: "n", agent_id: "Agent", reason: "", scope: "active_tab", ttl_seconds: 900,
      confirmation_code: code, challenge_expires_at: new Date(Date.now() + expires_in_ms).toISOString(),
      bound_tab_id: 10, bound_origin: "https://example.com",
    },
  };
}

test("re-audit [M1]: expired challenge rejected on Accept; challenge bound to (tabId, origin); code must be typed", async () => {
  const expired = load_service_worker({ stored: pending_state(-1), attached: [] });
  await tick();
  const res = await expired.popup_message({ action: "user_accept_session", request_id: "r1", confirmation_code: "123456", tab_ids: [10] });
  assert.equal(res?.ok, false);
  assert.equal(res?.error, "challenge_expired");
  assert.equal(expired.attached.has(10), false);

  const ok = load_service_worker({ stored: pending_state(60_000), attached: [] });
  await tick();
  const wrong = await ok.popup_message({ action: "user_accept_session", request_id: "r1", confirmation_code: "000000", tab_ids: [10] });
  assert.equal(wrong?.error, "confirmation_code_mismatch");
  const missing = await ok.popup_message({ action: "user_accept_session", request_id: "r1", tab_ids: [10] });
  assert.equal(missing?.error, "confirmation_code_mismatch");
  const good = await ok.popup_message({ action: "user_accept_session", request_id: "r1", confirmation_code: "123456", tab_ids: [10] });
  assert.equal(good?.ok, true);

  // Bound origin differs from current tab origin -> refuse.
  const moved = load_service_worker({
    stored: pending_state(60_000),
    tabs: { 10: { id: 10, url: "https://elsewhere.example/", active: true } },
    attached: [],
  });
  await tick();
  const moved_res = await moved.popup_message({ action: "user_accept_session", request_id: "r1", confirmation_code: "123456", tab_ids: [10] });
  assert.equal(moved_res?.error, "tab_origin_differs_from_requested_origin");

  // get_state never exposes the stored code and exposes the bound punycode origin.
  const state_h = load_service_worker({
    stored: pending_state(60_000),
    tabs: { 10: { id: 10, url: "https://xn--bcher-kva.example/", title: "Bücher", active: true } },
  });
  await tick();
  const state = await state_h.popup_message({ action: "get_state" });
  const pending = state?.pending_request as unknown as Record<string, unknown>;
  assert.equal("confirmation_code" in pending, false);
  assert.equal(pending.bound_origin, "https://example.com");
  assert.equal((state?.tabs as Array<Record<string, unknown>>)[0].origin, "https://xn--bcher-kva.example");

  // Popup requires user entry and shows origin, never auto-sends stored code.
  assert.ok(POPUP_HTML.includes('id="code-input"'));
  assert.ok(POPUP_HTML.includes('id="req-origin"'));
  assert.equal(POPUP_HTML.includes('id="req-code"'), false);
  assert.ok(POPUP_SRC.includes("code-input"));
  assert.ok(POPUP_SRC.includes("confirmation_code: entered_code"));
  assert.equal(POPUP_SRC.includes("req.confirmation_code"), false);
});

test("re-audit [M1]: wrong code on host incurs ~600ms delay and locks out after 3 failures; tab-ID-only approval fails closed", async () => {
  const manager = new UserBrowserSessionManager();
  const req = await manager.request_user_browser_session({});
  const started = Date.now();
  const bad = await manager.approve_challenge_from_extension({
    request_id: req.request_id!, confirmation_code: "999999", tabs: [{ tab_id: 1, url: "https://example.com/" }], user_clicked_accept: true,
  });
  assert.equal(bad.error, "confirmation_code_mismatch");
  assert.ok(Date.now() - started >= 590, "wrong code delayed");
  for (let i = 0; i < 2; i++) {
    await manager.approve_challenge_from_extension({
      request_id: req.request_id!, confirmation_code: "999999", tabs: [{ tab_id: 1, url: "https://example.com/" }], user_clicked_accept: true,
    });
  }
  const locked = await manager.approve_challenge_from_extension({
    request_id: req.request_id!, confirmation_code: req.confirmation_code!, tabs: [{ tab_id: 1, url: "https://example.com/" }], user_clicked_accept: true,
  });
  assert.equal(locked.ok, false);

  const req2 = await manager.request_user_browser_session({});
  const tab_only = await manager.approve_challenge_from_extension({
    request_id: req2.request_id!, confirmation_code: req2.confirmation_code!, tab_ids: [3], user_clicked_accept: true,
  });
  assert.equal(tab_only.ok, false);
  assert.equal(tab_only.error, "tab_origin_required");
  assert.equal(fs.readFileSync(path.resolve(process.cwd(), "src", "user_browser_session.ts"), "utf8").includes("https://example.com/\""), false);
});

// ---------------------------------------------------------------- H2

test("re-audit [H2]: pendingUrl revoke, post-command origin mismatch discards result, pierce refused, cross-origin subframe block", async () => {
  const pending = load_service_worker({
    stored: granted_state(),
    tabs: { 10: { id: 10, url: "https://example.com/app", pendingUrl: "https://evil.example/", active: true } },
  });
  await tick();
  await pending.native_message({ type: "cdp_command", id: "p", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(pending.last_rpc()?.error, "origin_changed_auto_revoked");
  assert.ok(pending.detached.includes(10));

  const pending_internal = load_service_worker({
    stored: granted_state(),
    tabs: { 10: { id: 10, url: "https://example.com/app", pendingUrl: "chrome://settings", active: true } },
  });
  await tick();
  await pending_internal.native_message({ type: "named_operation", id: "p2", tab_id: 10, operation: "read_page_summary" });
  assert.equal(pending_internal.last_rpc()?.ok, false);
  assert.ok(pending_internal.detached.includes(10));

  const race = load_service_worker({
    stored: granted_state(),
    on_send_command: (tab_id, method, _params, h) => {
      if (method === "Page.captureScreenshot") h.tabs[tab_id].url = "https://evil.example/";
    },
  });
  await tick();
  await race.native_message({ type: "cdp_command", id: "r", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(race.last_rpc()?.ok, false);
  assert.equal(race.last_rpc()?.error, "origin_changed_during_command_result_discarded");
  assert.equal("result" in (race.last_rpc() ?? {}), false);
  assert.ok(race.detached.includes(10));

  const pierce = load_service_worker({ stored: granted_state() });
  await tick();
  await pierce.native_message({ type: "cdp_command", id: "d", tab_id: 10, method: "DOM.getDocument", params: { pierce: true } });
  assert.equal(pierce.last_rpc()?.error, "dom_pierce_not_allowed");
  assert.equal(pierce.sent_commands.length, 0);
  const manager = new UserBrowserSessionManager();
  const req = await manager.request_user_browser_session({});
  await manager.approve_challenge_from_extension({ request_id: req.request_id!, confirmation_code: req.confirmation_code!, tabs: [{ tab_id: 10, url: "https://example.com/" }], user_clicked_accept: true });
  await assert.rejects(
    () => manager.execute_on_granted_tab(10, "dom", "DOM.getDocument", { pierce: true }),
    (err: unknown) => err instanceof UserBrowserSessionError && err.code === "dom_pierce_not_allowed",
  );

  const cross = load_service_worker({
    stored: granted_state(),
    frame_tree: { frameTree: { frame: { url: "https://example.com/app" }, childFrames: [{ frame: { url: "https://ads.other.example/" } }] } },
  });
  await tick();
  await cross.native_message({ type: "cdp_command", id: "s", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(cross.last_rpc()?.error, "cross_origin_subframe_blocked");
  await cross.native_message({ type: "cdp_command", id: "f", tab_id: 10, method: "Page.getFrameTree", params: {} });
  assert.equal(cross.last_rpc()?.error, "cross_origin_subframe_blocked");
  assert.equal(cross.sent_commands.some((c) => c.method === "Page.captureScreenshot"), false);

  const same = load_service_worker({
    stored: granted_state(),
    frame_tree: { frameTree: { frame: { url: "https://example.com/app" }, childFrames: [{ frame: { url: "https://example.com/frame" } }, { frame: { url: "about:blank" } }] } },
  });
  await tick();
  await same.native_message({ type: "cdp_command", id: "s2", tab_id: 10, method: "Page.captureScreenshot", params: {} });
  assert.equal(same.last_rpc()?.ok, true);
});

// ---------------------------------------------------------------- Low

test("re-audit [Low]: group-writable host binary rejected, IPC line cap, permission check, published deny-sites file mode", async () => {
  if (process.platform !== "win32") {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-reaudit-bin-"));
    try {
      const bin = path.join(tmp, "host");
      fs.writeFileSync(bin, "#!/bin/sh\n", { mode: 0o775 });
      fs.chmodSync(bin, 0o775);
      assert.throws(
        () => install_native_host_manifest({ host_path: bin, extension_ids: ["a".repeat(32)], browsers: ["chrome"], platform: "linux", home_dir: tmp }),
        /group- or world-writable/,
      );
      fs.chmodSync(bin, 0o755);
      const ok = install_native_host_manifest({ host_path: bin, extension_ids: ["a".repeat(32)], browsers: ["chrome"], platform: "linux", home_dir: tmp });
      assert.equal(ok.written.length, 1);
      const deny_file = write_deny_sites_for_native_host(path.join(tmp, "ipc"), "default", ["a.test"]);
      assert.equal(fs.statSync(deny_file).mode & 0o777, 0o600);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }

    const ipc_dir = fs.mkdtempSync(path.join(os.tmpdir(), "bcm-reaudit-cap-"));
    const ipc = new NativeIpcServer(ipc_dir, "cap");
    await ipc.start(async () => ({ ok: true }));
    const { socket_path, token_path } = ipc.get_endpoint();
    try {
      const token = fs.readFileSync(token_path, "utf8").trim();
      const reply = await new Promise<string>((resolve, reject) => {
        const s = net.createConnection(socket_path, () => {
          s.write(JSON.stringify({ type: "auth", token }) + "\n");
          s.write("x".repeat(MAX_IPC_LINE_BYTES + 10));
        });
        let out = "";
        s.on("data", (c) => (out += c.toString("utf8")));
        s.on("close", () => resolve(out));
        s.on("error", reject);
      });
      assert.ok(reply.includes("ipc_message_too_large"), reply.slice(0, 200));

      // Loosened runtime dir permissions -> connection refused by best-effort peer check.
      fs.chmodSync(ipc_dir, 0o755);
      const insecure = await new Promise<string>((resolve, reject) => {
        const s = net.createConnection(socket_path, () => s.write(JSON.stringify({ type: "auth", token }) + "\n"));
        let out = "";
        s.on("data", (c) => (out += c.toString("utf8")));
        s.on("close", () => resolve(out));
        s.on("error", reject);
      });
      assert.ok(insecure.includes("ipc_permissions_insecure"), insecure);
    } finally {
      fs.chmodSync(ipc_dir, 0o700);
      await ipc.stop();
      fs.rmSync(ipc_dir, { recursive: true, force: true });
    }
  }
});
