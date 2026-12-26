/**
 * AG-CR-131: Opt-in Chromium MV3 User Session Bridge background service worker.
 *
 * Security invariants (H1-H5, M1-M3):
 * - H1: Static, deny-by-default CDP allowlist; Runtime.evaluate strictly forbids includeCommandLineAPI;
 *   Runtime.enable is omitted (AG-INC-046); Target/Browser/Storage/Cookies/Fetch/WebAuthn/IO hard-denied.
 * - H2: Origin-locked grants — Map<tabId, { grant_id, agent_id, granted_origin, expires_at }>.
 *   Any navigation leaving granted_origin or entering an internal scheme auto-revokes & detaches immediately.
 * - M2: Zero popup/new-tab inheritance; permanent revoke on tabs.onRemoved, tabs.onReplaced, debugger.onDetach.
 * - M3: Ephemeral chrome.storage.session ONLY (never persistent local storage) + chrome.alarms TTL cleanup +
 *   fail-closed Date.now() < expires_at check on every command.
 */

const NATIVE_HOST_NAME = "com.kaisummers.browser_companion_mcp";
const EXPIRY_ALARM_PREFIX = "bcm_ubs_expire_";

const BLOCKED_SCHEMES = new Set([
  "chrome:",
  "chrome-extension:",
  "chrome-untrusted:",
  "edge:",
  "brave:",
  "vivaldi:",
  "opera:",
  "file:",
  "about:",
  "javascript:",
  "data:",
  "view-source:",
  "devtools:",
]);

/** H1: Static deny-by-default CDP method allowlist. */
const ALLOWED_CDP_METHODS = new Set([
  "Page.captureScreenshot",
  "Page.getLayoutMetrics",
  "Page.getFrameTree",
  "Page.handleJavaScriptDialog",
  "Page.stopLoading",
  "Page.enable",
  "Runtime.evaluate",
  "Input.dispatchMouseEvent",
  "Input.dispatchKeyEvent",
  "Input.insertText",
  "Input.dispatchTouchEvent",
  "DOM.getDocument",
  "DOM.describeNode",
  "DOM.querySelector",
  "Log.enable",
  "Network.enable",
]);

let native_port = null;
let pending_request = null;
/** M2: Explicit Map<number, { grant_id, agent_id, granted_origin, expires_at }> — zero popup inheritance. */
const granted_tabs = new Map();

function extract_allowed_origin(raw_url) {
  if (!raw_url || typeof raw_url !== "string") return null;
  let parsed;
  try {
    parsed = new URL(raw_url);
  } catch {
    return null;
  }
  const proto = parsed.protocol.toLowerCase();
  if (BLOCKED_SCHEMES.has(proto)) return null;
  if (proto !== "http:" && proto !== "https:") return null;
  if (!parsed.origin || parsed.origin === "null") return null;
  return parsed.origin;
}

function set_badge(text, color) {
  chrome.action.setBadgeText({ text });
  if (color) {
    chrome.action.setBadgeBackgroundColor({ color });
  }
}

/** M3: Ephemeral chrome.storage.session ONLY — never persistent local storage. */
async function persist_session_state() {
  const grants_arr = [];
  for (const [tab_id, entry] of granted_tabs.entries()) {
    grants_arr.push({ tab_id, ...entry });
  }
  await chrome.storage.session.set({
    pending_request,
    granted_tabs: grants_arr,
  });
}

async function restore_session_state() {
  const stored = await chrome.storage.session.get(["pending_request", "granted_tabs"]);
  pending_request = stored.pending_request || null;
  granted_tabs.clear();
  const now = Date.now();
  for (const item of stored.granted_tabs || []) {
    if (item && typeof item.tab_id === "number" && now < item.expires_at) {
      granted_tabs.set(item.tab_id, {
        grant_id: item.grant_id,
        agent_id: item.agent_id,
        granted_origin: item.granted_origin,
        expires_at: item.expires_at,
      });
    }
  }
}

function connect_native_host() {
  if (native_port) return native_port;
  try {
    native_port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  } catch {
    native_port = null;
    return null;
  }

  native_port.onMessage.addListener((msg) => {
    void handle_native_message(msg);
  });

  native_port.onDisconnect.addListener(() => {
    native_port = null;
    void revoke_all_tabs("native_host_disconnected");
  });

  return native_port;
}

function send_native(payload) {
  if (!native_port) return;
  try {
    native_port.postMessage(payload);
  } catch {
    // Ignore if disconnected.
  }
}

async function detach_tab_safely(tab_id) {
  try {
    await chrome.debugger.detach({ tabId: tab_id });
  } catch {
    // Already detached or tab closed.
  }
}

async function revoke_single_tab(tab_id, reason) {
  const existed = granted_tabs.delete(tab_id);
  await chrome.alarms.clear(EXPIRY_ALARM_PREFIX + tab_id);
  await detach_tab_safely(tab_id);
  if (existed) {
    send_native({ type: "debugger_detached", tab_id, reason });
  }
  if (granted_tabs.size === 0) {
    set_badge("", "#4b5563");
  }
  await persist_session_state();
}

async function revoke_all_tabs(reason) {
  const tab_ids = [...granted_tabs.keys()];
  granted_tabs.clear();
  for (const tab_id of tab_ids) {
    await chrome.alarms.clear(EXPIRY_ALARM_PREFIX + tab_id);
    await detach_tab_safely(tab_id);
  }
  if (tab_ids.length > 0) {
    send_native({ type: "revoke_session", reason });
  }
  set_badge("", "#4b5563");
  await persist_session_state();
}

async function handle_native_message(msg) {
  if (!msg || typeof msg !== "object") return;

  if (msg.type === "join_request") {
    pending_request = {
      request_id: msg.request_id,
      nonce: msg.nonce || "",
      agent_id: msg.agent_id || "Agent",
      reason: msg.reason || "",
      scope: msg.scope || "active_tab",
      ttl_seconds: msg.ttl_seconds || 900,
      confirmation_code: msg.confirmation_code,
      challenge_expires_at: msg.challenge_expires_at,
    };
    set_badge("AI?", "#d97706");
    await persist_session_state();
    try {
      await chrome.action.openPopup();
    } catch {
      // User can click toolbar icon with amber "AI?" badge.
    }
    return;
  }

  if (msg.type === "detach_tab" && typeof msg.tab_id === "number") {
    await revoke_single_tab(msg.tab_id, "host_detach");
    return;
  }

  if (msg.type === "get_tab_url" && typeof msg.id === "string") {
    const entry = granted_tabs.get(msg.tab_id);
    if (!entry || !(Date.now() < entry.expires_at)) {
      if (entry) await revoke_single_tab(msg.tab_id, "expired");
      send_native({ type: "rpc_response", id: msg.id, ok: false, error: "tab_not_granted" });
      return;
    }
    try {
      const tab = await chrome.tabs.get(msg.tab_id);
      const cur_origin = extract_allowed_origin(tab.url || "");
      if (!cur_origin || cur_origin !== entry.granted_origin) {
        await revoke_single_tab(msg.tab_id, "origin_changed");
        send_native({ type: "rpc_response", id: msg.id, ok: false, error: "origin_changed_auto_revoked" });
        return;
      }
      send_native({ type: "rpc_response", id: msg.id, ok: true, result: { url: tab.url || "" } });
    } catch (err) {
      send_native({ type: "rpc_response", id: msg.id, ok: false, error: String(err) });
    }
    return;
  }

  if (msg.type === "cdp_command" && typeof msg.id === "string") {
    const entry = granted_tabs.get(msg.tab_id);
    // M3: Fail-closed Date.now() < expires_at check on EVERY command.
    if (!entry || !(Date.now() < entry.expires_at)) {
      if (entry) await revoke_single_tab(msg.tab_id, "expired");
      send_native({ type: "rpc_response", id: msg.id, ok: false, error: "session_expired_or_not_granted" });
      return;
    }
    // H1: Static CDP allowlist + Runtime.evaluate includeCommandLineAPI forbidden.
    if (!ALLOWED_CDP_METHODS.has(msg.method)) {
      send_native({ type: "rpc_response", id: msg.id, ok: false, error: "cdp_method_not_allowed" });
      return;
    }
    const params = msg.params && typeof msg.params === "object" ? { ...msg.params } : {};
    if (msg.method === "Runtime.evaluate") {
      if (params.includeCommandLineAPI) {
        send_native({ type: "rpc_response", id: msg.id, ok: false, error: "cdp_param_not_allowed" });
        return;
      }
      params.includeCommandLineAPI = false;
    }
    // H2: Verify current tab URL still matches granted_origin before executing.
    try {
      const tab = await chrome.tabs.get(msg.tab_id);
      const cur_origin = extract_allowed_origin(tab.url || "");
      if (!cur_origin || cur_origin !== entry.granted_origin) {
        await revoke_single_tab(msg.tab_id, "origin_changed");
        send_native({ type: "rpc_response", id: msg.id, ok: false, error: "origin_changed_auto_revoked" });
        return;
      }
      const result = await chrome.debugger.sendCommand({ tabId: msg.tab_id }, msg.method, params);
      send_native({ type: "rpc_response", id: msg.id, ok: true, result });
    } catch (err) {
      send_native({ type: "rpc_response", id: msg.id, ok: false, error: String(err) });
    }
  }
}

// H2: Auto-revoke immediately if a granted tab navigates away from granted_origin or to an internal scheme.
chrome.tabs.onUpdated.addListener((tab_id, change_info) => {
  if (!change_info.url || !granted_tabs.has(tab_id)) return;
  const entry = granted_tabs.get(tab_id);
  const new_origin = extract_allowed_origin(change_info.url);
  if (!new_origin || new_origin !== entry.granted_origin) {
    send_native({ type: "tab_navigated", tab_id, url: change_info.url });
    void revoke_single_tab(tab_id, "origin_changed");
  }
});

// M2: Permanent revoke on debugger.onDetach (e.g., user dismissing Chrome's native debugger infobar).
chrome.debugger.onDetach.addListener((source) => {
  if (typeof source.tabId !== "number" || !granted_tabs.has(source.tabId)) return;
  void revoke_single_tab(source.tabId, "debugger_detached");
});

// M2: Permanent revoke on tabs.onRemoved.
chrome.tabs.onRemoved.addListener((tab_id) => {
  if (!granted_tabs.has(tab_id)) return;
  granted_tabs.delete(tab_id);
  void chrome.alarms.clear(EXPIRY_ALARM_PREFIX + tab_id);
  send_native({ type: "tab_removed", tab_id });
  if (granted_tabs.size === 0) set_badge("", "#4b5563");
  void persist_session_state();
});

// M2: Permanent revoke on tabs.onReplaced (no inheritance to replacement tab).
chrome.tabs.onReplaced.addListener((added_tab_id, removed_tab_id) => {
  if (!granted_tabs.has(removed_tab_id)) return;
  send_native({ type: "tab_replaced", removed_tab_id, added_tab_id });
  void revoke_single_tab(removed_tab_id, "tab_replaced");
});

// M3: Alarm-based fail-closed TTL cleanup (survives MV3 service worker suspension).
chrome.alarms.onAlarm.addListener((alarm) => {
  if (!alarm.name.startsWith(EXPIRY_ALARM_PREFIX)) return;
  const tab_id = Number(alarm.name.slice(EXPIRY_ALARM_PREFIX.length));
  if (Number.isInteger(tab_id) && granted_tabs.has(tab_id)) {
    void revoke_single_tab(tab_id, "ttl_expired");
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, send_response) => {
  if (!msg || typeof msg !== "object") return false;

  if (msg.action === "get_state") {
    void (async () => {
      await restore_session_state();
      connect_native_host();
      const tabs = await chrome.tabs.query({ currentWindow: true });
      const active_grants = [];
      for (const [tab_id, entry] of granted_tabs.entries()) {
        if (Date.now() < entry.expires_at) {
          active_grants.push({ tab_id, ...entry });
        }
      }
      send_response({
        connected: Boolean(native_port),
        pending_request,
        active_session:
          active_grants.length > 0
            ? {
                grant_id: active_grants[0].grant_id,
                agent_id: active_grants[0].agent_id,
                tab_ids: active_grants.map((g) => g.tab_id),
                expires_at: active_grants[0].expires_at,
              }
            : null,
        tabs: tabs.map((t) => ({
          id: t.id,
          title: t.title || "(untitled)",
          url: t.url || "",
          active: Boolean(t.active),
          grantable: Boolean(extract_allowed_origin(t.url || "")),
        })),
      });
    })();
    return true;
  }

  if (msg.action === "user_accept_session") {
    void (async () => {
      if (!pending_request || msg.request_id !== pending_request.request_id) {
        send_response({ ok: false, error: "no_matching_pending_request" });
        return;
      }
      if (String(msg.confirmation_code || "").trim() !== String(pending_request.confirmation_code)) {
        send_response({ ok: false, error: "confirmation_code_mismatch" });
        return;
      }
      const tab_ids = Array.isArray(msg.tab_ids) ? msg.tab_ids.filter((id) => Number.isInteger(id) && id > 0) : [];
      if (tab_ids.length === 0) {
        send_response({ ok: false, error: "no_tabs_selected" });
        return;
      }

      // H2 + H5: Verify every selected tab has an allowed http(s) origin (never internal schemes).
      const resolved_tabs = [];
      for (const tab_id of tab_ids) {
        const tab = await chrome.tabs.get(tab_id);
        const origin = extract_allowed_origin(tab.url || "");
        if (!origin) {
          send_response({ ok: false, error: "blocked_internal_scheme" });
          return;
        }
        resolved_tabs.push({ tab_id, url: tab.url || "", origin });
      }

      const attached = [];
      try {
        for (const item of resolved_tabs) {
          await chrome.debugger.attach({ tabId: item.tab_id }, "1.3");
          attached.push(item);
        }
      } catch (err) {
        for (const item of attached) await detach_tab_safely(item.tab_id);
        send_response({ ok: false, error: "debugger_attach_failed: " + String(err) });
        return;
      }

      const ttl_seconds = Math.min(3600, Math.max(60, Number(msg.ttl_seconds || pending_request.ttl_seconds || 900)));
      const expires_at = Date.now() + ttl_seconds * 1000;
      const approved_req = pending_request;
      pending_request = null;

      for (const item of attached) {
        granted_tabs.set(item.tab_id, {
          grant_id: approved_req.request_id,
          agent_id: approved_req.agent_id,
          granted_origin: item.origin,
          expires_at,
        });
        await chrome.alarms.create(EXPIRY_ALARM_PREFIX + item.tab_id, { when: expires_at });
      }

      send_native({
        type: "approve_session",
        request_id: approved_req.request_id,
        confirmation_code: approved_req.confirmation_code,
        tabs: attached.map((t) => ({ tab_id: t.tab_id, url: t.url })),
        user_clicked_accept: true,
      });

      set_badge("ON", "#16a34a");
      await persist_session_state();
      send_response({ ok: true, tab_ids: attached.map((t) => t.tab_id), expires_at });
    })();
    return true;
  }

  if (msg.action === "user_deny_session") {
    void (async () => {
      const req_id = pending_request ? pending_request.request_id : null;
      pending_request = null;
      if (req_id) send_native({ type: "deny_session", request_id: req_id });
      set_badge("", "#4b5563");
      await persist_session_state();
      send_response({ ok: true });
    })();
    return true;
  }

  if (msg.action === "user_revoke_session") {
    void (async () => {
      await revoke_all_tabs("user_revoked");
      send_response({ ok: true });
    })();
    return true;
  }

  return false;
});
