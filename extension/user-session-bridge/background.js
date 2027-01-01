/**
 * AG-CR-131: Opt-in Chromium MV3 User Session Bridge background service worker.
 *
 * Security invariants (H1-H5, M1-M3, incl. Web Security SME re-audit fixes):
 * - H1: Static, deny-by-default CDP allowlist. Arbitrary agent-supplied Runtime.evaluate is HARD-DENIED on
 *   user tabs (any expression, contextId, uniqueContextId). Page reads use named, fixed operations
 *   (read_page_summary / read_visible_text / read_safe_elements) whose non-interpolated script templates
 *   live only here and never read document.cookie, localStorage, sessionStorage, or input values.
 *   Runtime.enable is omitted (AG-INC-046); Target/Browser/Storage/Cookies/Fetch/WebAuthn/IO hard-denied.
 * - H2: Origin-locked grants. tab.url AND tab.pendingUrl are checked before every command; origin is
 *   re-checked immediately after sendCommand and results are discarded + grant revoked on mismatch.
 *   DOM.getDocument pierce:true refused. Screenshots / frame-tree reads refused with cross-origin subframes.
 * - H5: Privacy lock (password / MFA / payment / CAPTCHA / auth URLs) and --deny-sites enforced here,
 *   fail-closed, BEFORE chrome.debugger.sendCommand. Commands refused until the host configures deny-sites.
 * - M1: Accept requires the user-entered 6-digit code, enforces challenge_expires_at, and is bound to the
 *   requested (tabId, origin).
 * - M2: Zero popup/new-tab inheritance; permanent revoke on tabs.onRemoved, tabs.onReplaced, debugger.onDetach.
 * - M3: Ephemeral chrome.storage.session ONLY + chrome.alarms TTL cleanup. Grants are reloaded from
 *   chrome.storage.session at the entry of the alarm handler, every lifecycle listener, and every message
 *   handler; expired or missing-debugger grants are detached and the cleaned state persisted.
 */

const NATIVE_HOST_NAME = "com.kaisummers.browser_companion_mcp";
const EXTENSION_VERSION =
  typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.getManifest === "function"
    ? String(chrome.runtime.getManifest().version || "0.5.0")
    : "0.5.0";
let native_host_version = null;
const EXPIRY_ALARM_PREFIX = "bcm_ubs_expire_";
const MAX_READ_TEXT_CHARS = 20000;

const BLOCKED_SCHEMES = new Set([
  "chrome:", "chrome-extension:", "chrome-untrusted:", "edge:", "brave:", "vivaldi:", "opera:",
  "file:", "about:", "javascript:", "data:", "view-source:", "devtools:",
]);

/** H1: Static deny-by-default CDP method allowlist. Runtime.evaluate is deliberately absent. */
const ALLOWED_CDP_METHODS = new Set([
  "Page.captureScreenshot",
  "Page.getLayoutMetrics",
  "Page.getFrameTree",
  "Page.handleJavaScriptDialog",
  "Page.stopLoading",
  "Page.enable",
  "Input.dispatchMouseEvent",
  "Input.dispatchKeyEvent",
  "Input.insertText",
  "Input.dispatchTouchEvent",
  "Log.enable",
  "Network.enable",
]);

/** Methods whose results expose pixels or frame URLs; refused when cross-origin subframes exist. */
const FRAME_SENSITIVE_METHODS = new Set(["Page.captureScreenshot", "Page.getFrameTree"]);

/**
 * H1: Fixed, non-interpolated read-only script templates. They never read document.cookie,
 * localStorage, sessionStorage, indexedDB, or any input/textarea/select value.
 */
const READ_PAGE_SUMMARY_SCRIPT = `(() => {
  const headings = [];
  for (const h of document.querySelectorAll("h1, h2, h3")) {
    const t = (h.textContent || "").replace(/\\s+/g, " ").trim();
    if (t) headings.push(t.slice(0, 200));
    if (headings.length >= 30) break;
  }
  return {
    title: String(document.title || "").slice(0, 300),
    origin: location.origin,
    path: location.pathname,
    headings,
    link_count: document.querySelectorAll("a[href]").length,
    button_count: document.querySelectorAll("button, [role=button]").length,
  };
})()`;

const READ_VISIBLE_TEXT_SCRIPT = `(() => {
  const clone = document.body ? document.body.cloneNode(true) : null;
  if (!clone) return { text: "" };
  for (const el of clone.querySelectorAll("script, style, noscript, template, input, textarea, select, option")) el.remove();
  const text = (clone.textContent || "").replace(/[ \\t]+/g, " ").replace(/\\n\\s*\\n+/g, "\\n").trim();
  return { text: text.slice(0, 20000), truncated: text.length > 20000 };
})()`;

const READ_SAFE_ELEMENTS_SCRIPT = `(() => {
  const sensitive_re = /(password|passcode|otp|totp|mfa|2fa|one-time|card|cc-|cvv|cvc|csc|secret|token)/i;
  const out = [];
  for (const el of document.querySelectorAll("a[href], button, input, textarea, select, [role=button], [role=link]")) {
    if (out.length >= 200) break;
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute("type") || "").toLowerCase();
    const hint = [el.getAttribute("name"), el.getAttribute("id"), el.getAttribute("autocomplete"), type].filter(Boolean).join(" ");
    const is_field = tag === "input" || tag === "textarea" || tag === "select";
    const item = {
      tag,
      type: type || undefined,
      role: el.getAttribute("role") || undefined,
      label: ((is_field ? (el.getAttribute("aria-label") || el.getAttribute("placeholder") || "") : (el.textContent || "")) || "").replace(/\\s+/g, " ").trim().slice(0, 120),
      disabled: Boolean(el.disabled),
    };
    if (is_field) {
      // Never return field values; flag sensitive fields so callers know they were redacted.
      item.sensitive = type === "password" || type === "hidden" || sensitive_re.test(hint);
      item.value_redacted = true;
    }
    if (tag === "a") {
      try { item.href_origin = new URL(el.getAttribute("href") || "", location.href).origin; } catch { item.href_origin = undefined; }
    }
    out.push(item);
  }
  return { elements: out };
})()`;

/** H5: Boolean-only privacy check (mirrors privacy.ts). Never reads input values or page text. */
const PRIVACY_CHECK_SCRIPT = `(() => {
  const otp_re = /(^|[-_.\\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\\s])/i;
  const card_re = /(^|[-_.\\s])(cc|card)[-_]?(number|num|no)|cardnumber|credit[-_]?card|cc[-_]?(csc|cvv|cvc)|(^|[-_.\\s])(cvv|cvc|csc)($|[-_.\\s])/i;
  const crossOriginFrames = [];
  const check_root = (root) => {
    if (root.querySelector('.cf-turnstile, [data-sitekey][class*="turnstile" i], input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"]')) return 'turnstile';
    if (root.querySelector('.h-captcha, iframe[src*="hcaptcha.com"], .g-recaptcha, iframe[src*="recaptcha"]')) return 'captcha';
    if (root.querySelector('input[type="password"]:not([disabled])')) return 'password-field';
    for (const inp of root.querySelectorAll('input:not([disabled])')) {
      const t = (inp.getAttribute('type') || 'text').toLowerCase();
      if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file') continue;
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      if (ac === 'one-time-code') return 'mfa-otp';
      const name = inp.getAttribute('name') || '';
      const id = inp.getAttribute('id') || '';
      if (otp_re.test(name) || otp_re.test(id) || otp_re.test(ac)) return 'mfa-otp';
      const acLast = ac.split(/\\s+/).pop() || '';
      if (/^cc-(number|csc|exp|exp-month|exp-year)$/.test(acLast) || card_re.test(name) || card_re.test(id)) return 'payment-card';
    }
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) { const r = check_root(el.shadowRoot); if (r) return r; }
    }
    return null;
  };
  const check_doc = (doc) => {
    const r = check_root(doc);
    if (r) return r;
    for (const f of doc.querySelectorAll('iframe, frame')) {
      let cd = null;
      try { cd = f.contentDocument; } catch { cd = null; }
      if (cd) { const rr = check_doc(cd); if (rr) return rr; }
      else { try { crossOriginFrames.push(f.src || ''); } catch { crossOriginFrames.push(''); } }
    }
    return null;
  };
  const reason = check_doc(document);
  return { reason, crossOriginFrames };
})()`;

const NAMED_READ_OPERATIONS = new Map([
  ["read_page_summary", READ_PAGE_SUMMARY_SCRIPT],
  ["read_visible_text", READ_VISIBLE_TEXT_SCRIPT],
  ["read_safe_elements", READ_SAFE_ELEMENTS_SCRIPT],
]);

const KNOWN_IDP_HOSTS = new Set(["accounts.google.com", "login.microsoftonline.com", "login.live.com", "appleid.apple.com"]);
const AUTH_PATH_RE = /(^|\/)(login|log-in|signin|sign-in|sign_in|auth|oauth|oauth2|sso|saml|mfa|2fa|otp|verify-otp|webauthn|passkey)(\/|$|\?)/i;

/** H5: URL-based sensitive page detection (mirrors privacy.ts detectSensitiveUrl). */
function detect_sensitive_url(raw_url) {
  if (!raw_url || raw_url === "about:blank") return null;
  let u;
  try {
    u = new URL(raw_url);
  } catch {
    return null;
  }
  const parsed_host = u.hostname.toLowerCase();
  const host = parsed_host.endsWith(".") ? parsed_host.slice(0, -1) : parsed_host;
  const pathname = u.pathname.toLowerCase();
  if (host === "cloudflareaccess.com" || host.endsWith(".cloudflareaccess.com") || pathname.includes("/cdn-cgi/access")) return "cloudflare-access";
  if (host === "challenges.cloudflare.com" || pathname.includes("/cdn-cgi/challenge-platform")) return "turnstile";
  if (
    host === "hcaptcha.com" || host.endsWith(".hcaptcha.com") ||
    host === "recaptcha.net" || host.endsWith(".recaptcha.net") ||
    ((host === "google.com" || host.endsWith(".google.com")) && pathname.startsWith("/recaptcha"))
  ) return "captcha";
  if (
    KNOWN_IDP_HOSTS.has(host) ||
    host.endsWith(".auth0.com") ||
    host.endsWith(".okta.com") ||
    host.endsWith(".onelogin.com") ||
    AUTH_PATH_RE.test(pathname)
  ) return "auth-url";
  return null;
}

let native_port = null;
let pending_request = null;
/** H5: deny-sites configured by the native host; commands fail closed until configured. */
let deny_sites = [];
let deny_sites_configured = false;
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

/** H5: Canonical form of a --deny-sites rule; throws when the rule cannot be made canonical. */
function canonical_deny_rule(raw_rule) {
  const fail = (reason) => {
    let shown = typeof raw_rule === "string" ? raw_rule.trim() : String(typeof raw_rule);
    const userinfo_end = [...shown.matchAll(/@|%40/gi)].reduce((end, match) => (match.index ?? 0) + match[0].length, 0);
    if (userinfo_end > 0) {
      const scheme = /^[a-z*][a-z0-9+.*-]*:\/\//i.exec(shown)?.[0] ?? "";
      const userinfo = shown.slice(scheme.length, userinfo_end - (shown[userinfo_end - 1] === "@" ? 1 : 3));
      const colon = userinfo.indexOf(":");
      shown = scheme + (colon >= 0 ? userinfo.slice(0, colon) + ":***" : userinfo) + "@" + shown.slice(userinfo_end);
    }
    throw new Error("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": " + reason + ". Use a hostname, *.domain, or an HTTP(S) URL without user information.");
  };
  if (typeof raw_rule !== "string")
    return fail("expected a string");
  const rule = raw_rule.trim().toLowerCase();
  if (!rule)
    return "";
  const canonical_host = (value, scheme) => {
    let decoded = value;
    try {
      decoded = decodeURIComponent(value);
    }
    catch {
      return fail("invalid percent-encoding in the host");
    }
    const host_reason = () => {
      if (!decoded) return "host is empty";
      if (rule.includes("://") && !rule.startsWith("http://") && !rule.startsWith("https://")) return "unsupported URL scheme; use http:// or https://";
      if (decoded.includes("@")) return "rules must not contain user information; remove the user:pass@ part and keep the host, for example change https://user:x@bank.com/ to https://bank.com/";
      if (/[/\\?#]/.test(decoded)) return "host contains a path, query, fragment or encoded separator; put paths only after the host in an http:// or https:// URL";
      if (decoded.includes("%")) return "host contains repeated or invalid percent-encoding";
      if (!decoded.startsWith("[") && decoded.includes("*")) return "wildcards are only supported as a leading *.";
      if (!decoded.startsWith("[") && decoded.includes(":")) return "host rules cannot include a port; use an http:// or https:// URL to specify a port";
      return "host contains invalid characters or is not a valid hostname";
    };
    if (!decoded || /[\/\\?#@,\s%\u0000-\u001f\u007f]/.test(decoded))
      return fail(host_reason());
    if (!decoded.startsWith("[") && (decoded.match(/:/g) || []).length > 1)
      decoded = "[" + decoded + "]";
    const ipv6 = decoded.startsWith("[") && decoded.endsWith("]");
    if (!ipv6 && /[:\[\]*]/.test(decoded))
      return fail(host_reason());
    let hostname;
    try {
      hostname = new URL(scheme + "//" + decoded).hostname.toLowerCase();
    }
    catch {
      return fail(host_reason());
    }
    if (hostname.endsWith("."))
      hostname = hostname.slice(0, -1);
    if (!hostname || hostname.split(".").includes(""))
      return fail("host contains an empty label");
    return hostname;
  };
  if (rule.startsWith("http://") || rule.startsWith("https://")) {
    const scheme_end = rule.indexOf("://") + 3;
    const scheme = rule.slice(0, scheme_end);
    const rest = rule.slice(scheme_end);
    const boundary = rest.search(/[/?#]/);
    const authority = boundary < 0 ? rest : rest.slice(0, boundary);
    const suffix = boundary < 0 ? "" : rest.slice(boundary);
    if (authority.includes("@"))
      return fail("URL rules must not contain user information; remove the user:pass@ part and keep the host, for example change https://user:x@bank.com/ to https://bank.com/");
    const parts = /^(\[[^\]]*\]|[^:]*)(?::(.*))?$/.exec(authority);
    if (!parts)
      return fail("URL authority is invalid; check the host and port");
    const hostname = canonical_host(parts[1], scheme);
    let port = "";
    if (parts[2] !== undefined && parts[2] !== "") {
      if (!/^\d+$/.test(parts[2]) || Number(parts[2]) > 65535)
        return fail("invalid port");
      const port_number = Number(parts[2]);
      if (!((scheme === "http://" && port_number === 80) || (scheme === "https://" && port_number === 443))) {
        port = ":" + String(port_number);
      }
    }
    return scheme + hostname + port + suffix;
  }
  // Malformed wildcard rules retain their previous behaviour for now.
  if (rule === "*" || (!rule.startsWith("*.") && rule.includes("*") && !rule.includes("://")))
    return rule;
  if (rule.startsWith("*.")) {
    const suffix = rule.slice(2);
    if (!suffix || suffix.includes("*"))
      return rule;
    return "*." + canonical_host(suffix, "https:");
  }
  return canonical_host(rule, "https:");
}
/** H5: Match URL against deny-sites entries (host + subdomains, *.domain suffix, or origin prefix). */
function is_site_denied(raw_url) {
  if (!deny_sites || deny_sites.length === 0)
    return false;
  let parsed;
  try {
    parsed = new URL(raw_url);
  }
  catch {
    return true;
  }
  // A name with one dot on the end is the same site, so both sides are compared without it.
  const without_dot = (name) => (name.endsWith(".") ? name.slice(0, -1) : name);
  const original_host = parsed.hostname.toLowerCase();
  const host = without_dot(original_host);
  if (original_host && (!host || host.split(".").includes("")))
    return true;
  if (parsed.protocol === "http:" || parsed.protocol === "https:") {
    parsed.username = "";
    parsed.password = "";
    if (parsed.hostname.endsWith("."))
      parsed.hostname = host;
  }
  const full = parsed.href.toLowerCase();
  for (const raw_rule of deny_sites) {
    let rule;
    try {
      rule = canonical_deny_rule(raw_rule);
    }
    catch {
      return true;
    }
    if (!rule)
      continue;
    if (rule.startsWith("http://") || rule.startsWith("https://")) {
      if (full.startsWith(rule))
        return true;
      continue;
    }
    const site = rule.startsWith("*.") ? without_dot(rule.slice(2)) : rule;
    if (host === site || host.endsWith("." + site))
      return true;
  }
  return false;
}

function set_badge(text, color) {
  try {
    chrome.action.setBadgeText({ text });
    if (color) chrome.action.setBadgeBackgroundColor({ color });
  } catch {
    // Badge is cosmetic.
  }
}

/** M3: Ephemeral chrome.storage.session ONLY — never persistent local storage. */
async function persist_session_state() {
  const grants_arr = [];
  for (const [tab_id, entry] of granted_tabs.entries()) grants_arr.push({ tab_id, ...entry });
  await chrome.storage.session.set({ pending_request, granted_tabs: grants_arr, deny_sites, deny_sites_configured });
}

async function list_attached_tab_ids() {
  try {
    const targets = await chrome.debugger.getTargets();
    const attached = new Set();
    for (const t of targets || []) {
      if (t && t.attached && typeof t.tabId === "number") attached.add(t.tabId);
    }
    return attached;
  } catch {
    return null;
  }
}

/**
 * M3: Reload grants (and pending request / deny-sites) from chrome.storage.session, then drop and detach
 * any grant that has expired or whose debugger is no longer attached, persisting the cleaned state.
 * Called at the entry of every alarm, lifecycle listener, native message, and popup message.
 */
async function reload_grants_from_session() {
  const stored = await chrome.storage.session.get(["pending_request", "granted_tabs", "deny_sites", "deny_sites_configured"]);
  pending_request = stored.pending_request || null;
  if (stored.deny_sites_configured === true) {
    try {
      deny_sites = Array.isArray(stored.deny_sites) ? stored.deny_sites.map(canonical_deny_rule) : [];
      deny_sites_configured = true;
    } catch {
      deny_sites = [];
      deny_sites_configured = false;
    }
  } else if (stored.deny_sites_configured === false) {
    deny_sites = [];
    deny_sites_configured = false;
  }
  granted_tabs.clear();
  const now = Date.now();
  const attached = await list_attached_tab_ids();
  let cleaned = false;
  for (const item of stored.granted_tabs || []) {
    if (!item || typeof item.tab_id !== "number") continue;
    const expired = !(now < item.expires_at);
    const missing_debugger = attached !== null && !attached.has(item.tab_id);
    if (expired || missing_debugger) {
      cleaned = true;
      await chrome.alarms.clear(EXPIRY_ALARM_PREFIX + item.tab_id);
      if (!missing_debugger) await detach_tab_safely(item.tab_id);
      send_native({ type: "debugger_detached", tab_id: item.tab_id, reason: expired ? "expired" : "debugger_missing" });
      continue;
    }
    granted_tabs.set(item.tab_id, {
      grant_id: item.grant_id,
      agent_id: item.agent_id,
      granted_origin: item.granted_origin,
      expires_at: item.expires_at,
    });
  }
  if (cleaned) {
    if (granted_tabs.size === 0) set_badge("", "#4b5563");
    await persist_session_state();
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
    void (async () => {
      await reload_grants_from_session();
      await revoke_all_tabs("native_host_disconnected");
    })();
  });
  // Ask the host for the configured --deny-sites list.
  send_native({ type: "host_hello", extension_version: EXTENSION_VERSION });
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
  if (existed) send_native({ type: "debugger_detached", tab_id, reason });
  if (granted_tabs.size === 0) set_badge("", "#4b5563");
  await persist_session_state();
}

async function revoke_all_tabs(reason) {
  const tab_ids = [...granted_tabs.keys()];
  granted_tabs.clear();
  for (const tab_id of tab_ids) {
    await chrome.alarms.clear(EXPIRY_ALARM_PREFIX + tab_id);
    await detach_tab_safely(tab_id);
  }
  if (tab_ids.length > 0) send_native({ type: "revoke_session", reason });
  set_badge("", "#4b5563");
  await persist_session_state();
}

/**
 * H2: Check tab.url and tab.pendingUrl against the grant.
 * A pending navigation to another origin or an internal scheme revokes immediately.
 */
async function check_tab_origin(tab_id, entry) {
  let tab;
  try {
    tab = await chrome.tabs.get(tab_id);
  } catch {
    await revoke_single_tab(tab_id, "tab_missing");
    return { ok: false, reason: "tab_missing_auto_revoked" };
  }
  if (typeof tab.pendingUrl === "string" && tab.pendingUrl) {
    const pending_origin = extract_allowed_origin(tab.pendingUrl);
    if (!pending_origin || pending_origin !== entry.granted_origin || is_site_denied(tab.pendingUrl)) {
      await revoke_single_tab(tab_id, "pending_navigation_origin_changed");
      return { ok: false, reason: "origin_changed_auto_revoked" };
    }
  }
  const cur_origin = extract_allowed_origin(tab.url || "");
  if (!cur_origin || cur_origin !== entry.granted_origin) {
    await revoke_single_tab(tab_id, "origin_changed");
    return { ok: false, reason: "origin_changed_auto_revoked" };
  }
  return { ok: true, tab };
}

/** Run a fixed internal script in the tab's main world. Never accepts agent input. */
async function run_fixed_script(tab_id, script) {
  const res = await chrome.debugger.sendCommand({ tabId: tab_id }, "Runtime.evaluate", {
    expression: script,
    returnByValue: true,
    includeCommandLineAPI: false,
  });
  if (res && res.exceptionDetails) throw new Error("fixed_script_failed");
  return res && res.result ? res.result.value : undefined;
}

/** H5: Privacy lock + deny-sites, fail-closed, before any command reaches the page. */
async function check_privacy_and_policy(tab_id, tab, entry) {
  if (!deny_sites_configured) return { ok: false, reason: "deny_sites_not_configured" };
  if (is_site_denied(tab.url || "") || is_site_denied(entry.granted_origin + "/")) {
    await revoke_single_tab(tab_id, "site_denied_by_policy");
    return { ok: false, reason: "site_denied_by_policy" };
  }
  const url_reason = detect_sensitive_url(tab.url || "");
  if (url_reason) return { ok: false, reason: "privacy_locked", privacy_reason: url_reason };
  let check;
  try {
    check = await run_fixed_script(tab_id, PRIVACY_CHECK_SCRIPT);
  } catch {
    return { ok: false, reason: "privacy_locked", privacy_reason: "check-failed" };
  }
  if (!check || typeof check !== "object") return { ok: false, reason: "privacy_locked", privacy_reason: "check-failed" };
  if (check.reason) return { ok: false, reason: "privacy_locked", privacy_reason: check.reason };
  for (const frame_url of Array.isArray(check.crossOriginFrames) ? check.crossOriginFrames : []) {
    const frame_reason = detect_sensitive_url(frame_url);
    if (frame_reason) return { ok: false, reason: "privacy_locked", privacy_reason: frame_reason };
  }
  return { ok: true };
}

function frame_origin(url) {
  if (typeof url !== "string") return null;
  // about:blank / about:srcdoc inherit the parent's origin.
  if (url === "about:blank" || url === "about:srcdoc" || url === "") return "inherited";
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/** H2: True if any descendant frame is cross-origin to granted_origin (fail-closed on errors). */
async function has_cross_origin_subframes(tab_id, granted_origin) {
  let tree;
  try {
    tree = await chrome.debugger.sendCommand({ tabId: tab_id }, "Page.getFrameTree", {});
  } catch {
    return true;
  }
  const root = tree && tree.frameTree;
  if (!root) return true;
  const stack = [...(root.childFrames || [])];
  while (stack.length > 0) {
    const node = stack.pop();
    const origin = frame_origin(node && node.frame ? node.frame.url : undefined);
    if (origin !== "inherited" && origin !== granted_origin) return true;
    for (const child of (node && node.childFrames) || []) stack.push(child);
  }
  return false;
}

function reply_rpc(id, ok, extra) {
  const { ok: _ignored, ...rest } = extra || {};
  send_native({ type: "rpc_response", id, ok, ...rest });
}

/** Shared gate for cdp_command and named_operation. */
async function gate_granted_tab(msg) {
  const entry = granted_tabs.get(msg.tab_id);
  // M3: Fail-closed Date.now() < expires_at check on EVERY command.
  if (!entry || !(Date.now() < entry.expires_at)) {
    if (entry) await revoke_single_tab(msg.tab_id, "expired");
    return { ok: false, error: "session_expired_or_not_granted" };
  }
  const origin_check = await check_tab_origin(msg.tab_id, entry);
  if (!origin_check.ok) return { ok: false, error: origin_check.reason };
  const policy = await check_privacy_and_policy(msg.tab_id, origin_check.tab, entry);
  if (!policy.ok) {
    return policy.privacy_reason
      ? { ok: false, error: policy.reason, privacy_reason: policy.privacy_reason }
      : { ok: false, error: policy.reason };
  }
  return { ok: true, entry };
}

/** H2 TOCTOU: re-check origin after the command; discard result and revoke on mismatch. */
async function finish_with_origin_recheck(msg, entry, result) {
  const after = await check_tab_origin(msg.tab_id, entry);
  if (!after.ok) {
    reply_rpc(msg.id, false, { error: "origin_changed_during_command_result_discarded" });
    return;
  }
  reply_rpc(msg.id, true, { result });
}

async function handle_cdp_command(msg) {
  // H1: Arbitrary Runtime.evaluate is hard-denied on user tabs.
  if (msg.method === "Runtime.evaluate" || msg.method === "Runtime.callFunctionOn") {
    reply_rpc(msg.id, false, { error: "runtime_evaluate_denied_on_user_tabs" });
    return;
  }
  if (!ALLOWED_CDP_METHODS.has(msg.method)) {
    reply_rpc(msg.id, false, { error: "cdp_method_not_allowed" });
    return;
  }
  const params = msg.params && typeof msg.params === "object" ? { ...msg.params } : {};
  if ("contextId" in params || "uniqueContextId" in params || "expression" in params) {
    reply_rpc(msg.id, false, { error: "cdp_param_not_allowed" });
    return;
  }
  // DOM.* is not allowlisted on user tabs (hidden input value attributes can leak tokens).

  const gate = await gate_granted_tab(msg);
  if (!gate.ok) {
    reply_rpc(msg.id, false, gate);
    return;
  }
  if (FRAME_SENSITIVE_METHODS.has(msg.method) && (await has_cross_origin_subframes(msg.tab_id, gate.entry.granted_origin))) {
    reply_rpc(msg.id, false, { error: "cross_origin_subframe_blocked" });
    return;
  }
  try {
    const result = await chrome.debugger.sendCommand({ tabId: msg.tab_id }, msg.method, params);
    await finish_with_origin_recheck(msg, gate.entry, result);
  } catch (err) {
    reply_rpc(msg.id, false, { error: String(err) });
  }
}

/**
 * Internal fixed privacy_check requested by the host manager before user-tab actions.
 * Returns the boolean-only privacy result; does not run the privacy gate on itself (no recursion),
 * but still enforces grant, expiry, origin-lock, deny-sites configuration, and deny-sites.
 */
async function handle_privacy_check(msg) {
  for (const forbidden of ["expression", "script", "function", "contextId", "uniqueContextId", "params"]) {
    if (forbidden in msg) {
      reply_rpc(msg.id, false, { error: "named_operation_argument_not_allowed" });
      return;
    }
  }
  const entry = granted_tabs.get(msg.tab_id);
  if (!entry || !(Date.now() < entry.expires_at)) {
    if (entry) await revoke_single_tab(msg.tab_id, "expired");
    reply_rpc(msg.id, false, { error: "session_expired_or_not_granted" });
    return;
  }
  const origin_check = await check_tab_origin(msg.tab_id, entry);
  if (!origin_check.ok) {
    reply_rpc(msg.id, false, { error: origin_check.reason });
    return;
  }
  if (!deny_sites_configured) {
    reply_rpc(msg.id, false, { error: "deny_sites_not_configured" });
    return;
  }
  if (is_site_denied(origin_check.tab.url || "")) {
    await revoke_single_tab(msg.tab_id, "site_denied_by_policy");
    reply_rpc(msg.id, false, { error: "site_denied_by_policy" });
    return;
  }
  try {
    const value = await run_fixed_script(msg.tab_id, PRIVACY_CHECK_SCRIPT);
    const url_reason = detect_sensitive_url(origin_check.tab.url || "");
    const result = value && typeof value === "object" ? { ...value } : { reason: "check-failed", crossOriginFrames: [] };
    if (!result.reason && url_reason) result.reason = url_reason;
    await finish_with_origin_recheck(msg, entry, result);
  } catch {
    reply_rpc(msg.id, false, { error: "privacy_locked", privacy_reason: "check-failed" });
  }
}

async function handle_named_operation(msg) {
  if (msg.operation === "privacy_check") {
    await handle_privacy_check(msg);
    return;
  }
  const script = NAMED_READ_OPERATIONS.get(msg.operation);
  if (!script) {
    reply_rpc(msg.id, false, { error: "named_operation_not_allowed" });
    return;
  }
  // H1: Named operations accept no script, expression, or execution-context selectors.
  for (const forbidden of ["expression", "script", "function", "contextId", "uniqueContextId", "params"]) {
    if (forbidden in msg) {
      reply_rpc(msg.id, false, { error: "named_operation_argument_not_allowed" });
      return;
    }
  }
  const gate = await gate_granted_tab(msg);
  if (!gate.ok) {
    reply_rpc(msg.id, false, gate);
    return;
  }
  try {
    const value = await run_fixed_script(msg.tab_id, script);
    await finish_with_origin_recheck(msg, gate.entry, value);
  } catch (err) {
    reply_rpc(msg.id, false, { error: String(err) });
  }
}

async function handle_native_message(msg) {
  if (!msg || typeof msg !== "object") return;
  // M3: Always reload persisted grants first (SW may have been restarted).
  await reload_grants_from_session();

  if (msg.type === "approve_session_result") {
    const resolver = pending_host_approvals.get(msg.request_id);
    if (resolver) {
      pending_host_approvals.delete(msg.request_id);
      resolver({ ok: msg.ok === true, error: msg.error, expires_at: msg.expires_at ?? (msg.grant && msg.grant.expires_at) });
    }
    return;
  }

  if (msg.type === "configure") {
    if (typeof msg.host_version === "string" && msg.host_version.trim()) {
      native_host_version = msg.host_version.trim();
    }
    // H5: only an explicit policy_loaded === true marks deny-sites configured. Anything else
    // (missing marker, policy_loaded false) resets to fail-closed so user-tab commands stay blocked.
    if (msg.policy_loaded !== true) {
      deny_sites = [];
      deny_sites_configured = false;
      await persist_session_state();
      send_native({ type: "configure_ack", deny_sites_count: 0, policy_loaded: false });
      return;
    }
    try {
      deny_sites = Array.isArray(msg.deny_sites) ? msg.deny_sites.map(canonical_deny_rule) : [];
      deny_sites_configured = true;
    } catch (error) {
      deny_sites = [];
      deny_sites_configured = false;
      await persist_session_state();
      send_native({ type: "configure_ack", deny_sites_count: 0, policy_loaded: false, error: error instanceof Error ? error.message : String(error) });
      return;
    }
    await persist_session_state();
    send_native({ type: "configure_ack", deny_sites_count: deny_sites.length });
    return;
  }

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
      bound_tab_id: null,
      bound_origin: null,
    };
    // M1: Bind the challenge to the requested (tabId, origin) — the active tab when the request arrives.
    try {
      const active = (await chrome.tabs.query({ active: true, lastFocusedWindow: true }))[0];
      const origin = active ? extract_allowed_origin(active.pendingUrl || active.url || "") : null;
      if (active && typeof active.id === "number" && origin && !is_site_denied(active.url || "")) {
        pending_request.bound_tab_id = active.id;
        pending_request.bound_origin = origin;
      }
    } catch {
      // Leave unbound; Accept fails closed when unbound.
    }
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
      reply_rpc(msg.id, false, { error: "tab_not_granted" });
      return;
    }
    const check = await check_tab_origin(msg.tab_id, entry);
    if (!check.ok) {
      reply_rpc(msg.id, false, { error: check.reason });
      return;
    }
    reply_rpc(msg.id, true, { result: { url: strip_url_query_and_fragment(check.tab.url || "") } });
    return;
  }

  if (msg.type === "cdp_command" && typeof msg.id === "string") {
    await handle_cdp_command(msg);
    return;
  }

  if (msg.type === "named_operation" && typeof msg.id === "string") {
    await handle_named_operation(msg);
  }
}

/** Report only origin + path for tab URL metadata (query strings and fragments can carry tokens). */
function strip_url_query_and_fragment(raw_url) {
  try {
    const u = new URL(raw_url);
    return u.origin + u.pathname;
  } catch {
    return "";
  }
}

const HOST_APPROVAL_TIMEOUT_MS = 15000;
const pending_host_approvals = new Map();

/** Low: wait for the host's approve_session_result before attaching chrome.debugger. */
function wait_for_host_approval(request_id) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      pending_host_approvals.delete(request_id);
      resolve({ ok: false, error: "host_approval_timeout" });
    }, HOST_APPROVAL_TIMEOUT_MS);
    pending_host_approvals.set(request_id, (result) => {
      clearTimeout(timer);
      resolve(result);
    });
  });
}

/** Low: parse the host-approved expires_at (epoch ms or ISO string). Returns null when missing or invalid. */
function parse_host_expires_at(raw) {
  if (typeof raw === "number") return Number.isFinite(raw) && raw > 0 ? raw : null;
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

function challenge_expired(req) {
  const expires_ms = typeof req.challenge_expires_at === "number" ? req.challenge_expires_at : Date.parse(String(req.challenge_expires_at || ""));
  return !Number.isFinite(expires_ms) || !(Date.now() < expires_ms);
}

// H2: Auto-revoke immediately if a granted tab navigates away from granted_origin or to an internal scheme.
chrome.tabs.onUpdated.addListener((tab_id, change_info) => {
  void (async () => {
    await reload_grants_from_session();
    if (!granted_tabs.has(tab_id)) return;
    const entry = granted_tabs.get(tab_id);
    const candidate_urls = [change_info.url, change_info.pendingUrl].filter((u) => typeof u === "string" && u);
    if (candidate_urls.length === 0) {
      if (change_info.status === "complete" || change_info.status === "loading") await check_tab_origin(tab_id, entry);
      return;
    }
    for (const url of candidate_urls) {
      const new_origin = extract_allowed_origin(url);
      if (!new_origin || new_origin !== entry.granted_origin || is_site_denied(url)) {
        send_native({ type: "tab_navigated", tab_id, url });
        await revoke_single_tab(tab_id, "origin_changed");
        return;
      }
    }
  })();
});

// M2: Permanent revoke on debugger.onDetach (e.g., user dismissing Chrome's native debugger infobar).
chrome.debugger.onDetach.addListener((source) => {
  void (async () => {
    await reload_grants_from_session();
    if (typeof source.tabId !== "number" || !granted_tabs.has(source.tabId)) return;
    await revoke_single_tab(source.tabId, "debugger_detached");
  })();
});

// M2: Permanent revoke on tabs.onRemoved.
chrome.tabs.onRemoved.addListener((tab_id) => {
  void (async () => {
    await reload_grants_from_session();
    if (!granted_tabs.has(tab_id)) return;
    granted_tabs.delete(tab_id);
    await chrome.alarms.clear(EXPIRY_ALARM_PREFIX + tab_id);
    send_native({ type: "tab_removed", tab_id });
    if (granted_tabs.size === 0) set_badge("", "#4b5563");
    await persist_session_state();
  })();
});

// M2: Permanent revoke on tabs.onReplaced (no inheritance to replacement tab).
chrome.tabs.onReplaced.addListener((added_tab_id, removed_tab_id) => {
  void (async () => {
    await reload_grants_from_session();
    if (!granted_tabs.has(removed_tab_id)) return;
    send_native({ type: "tab_replaced", removed_tab_id, added_tab_id });
    await revoke_single_tab(removed_tab_id, "tab_replaced");
  })();
});

// M3: Alarm-based fail-closed TTL cleanup (survives MV3 service worker suspension).
chrome.alarms.onAlarm.addListener((alarm) => {
  void (async () => {
    await reload_grants_from_session();
    if (!alarm.name.startsWith(EXPIRY_ALARM_PREFIX)) return;
    const tab_id = Number(alarm.name.slice(EXPIRY_ALARM_PREFIX.length));
    if (Number.isInteger(tab_id) && granted_tabs.has(tab_id)) {
      const entry = granted_tabs.get(tab_id);
      if (!(Date.now() < entry.expires_at)) await revoke_single_tab(tab_id, "ttl_expired");
    }
  })();
});

chrome.runtime.onMessage.addListener((msg, sender, send_response) => {
  if (!msg || typeof msg !== "object") return false;
  // M1: Only the extension's own pages may drive consent.
  if (sender && sender.id && sender.id !== chrome.runtime.id) return false;

  if (msg.action === "get_state") {
    void (async () => {
      await reload_grants_from_session();
      connect_native_host();
      const tabs = await chrome.tabs.query({ currentWindow: true });
      const active_grants = [];
      for (const [tab_id, entry] of granted_tabs.entries()) {
        if (Date.now() < entry.expires_at) active_grants.push({ tab_id, ...entry });
      }
      if (pending_request && challenge_expired(pending_request)) {
        pending_request = null;
        await persist_session_state();
      }
      send_response({
        connected: Boolean(native_port),
        extension_version: EXTENSION_VERSION,
        host_version: native_host_version,
        version_mismatch: Boolean(native_host_version && native_host_version !== EXTENSION_VERSION),
        // M1: Never expose the stored confirmation code to the popup; the user must type the code shown by the AI.
        pending_request: pending_request
          ? {
              request_id: pending_request.request_id,
              agent_id: pending_request.agent_id,
              reason: pending_request.reason,
              scope: pending_request.scope,
              ttl_seconds: pending_request.ttl_seconds,
              challenge_expires_at: pending_request.challenge_expires_at,
              bound_tab_id: pending_request.bound_tab_id,
              bound_origin: pending_request.bound_origin,
            }
          : null,
        active_session:
          active_grants.length > 0
            ? {
                grant_id: active_grants[0].grant_id,
                agent_id: active_grants[0].agent_id,
                tab_ids: active_grants.map((g) => g.tab_id),
                expires_at: active_grants[0].expires_at,
              }
            : null,
        tabs: tabs.map((t) => {
          const origin = extract_allowed_origin(t.url || "");
          return {
            id: t.id,
            title: t.title || "(untitled)",
            // Punycode/ASCII-safe origin from URL.origin.
            origin: origin || "",
            active: Boolean(t.active),
            grantable: Boolean(origin) && !is_site_denied(t.url || ""),
          };
        }),
      });
    })();
    return true;
  }

  if (msg.action === "user_accept_session") {
    void (async () => {
      await reload_grants_from_session();
      if (!pending_request || msg.request_id !== pending_request.request_id) {
        send_response({ ok: false, error: "no_matching_pending_request" });
        return;
      }
      // M1: Enforce challenge expiry on Accept, fail-closed.
      if (challenge_expired(pending_request)) {
        const expired_id = pending_request.request_id;
        pending_request = null;
        await persist_session_state();
        send_native({ type: "deny_session", request_id: expired_id });
        send_response({ ok: false, error: "challenge_expired" });
        return;
      }
      // M1: Challenge must be bound to a requested (tabId, origin).
      if (typeof pending_request.bound_tab_id !== "number" || !pending_request.bound_origin) {
        send_response({ ok: false, error: "challenge_not_bound_to_tab_origin" });
        return;
      }
      // M1: The code must be typed by the user in the popup.
      const entered_code = String(msg.confirmation_code || "").trim();
      if (!/^\d{6}$/.test(entered_code) || entered_code !== String(pending_request.confirmation_code)) {
        // Forward the failed attempt so the host applies its delay + 3-failure lockout.
        send_native({
          type: "approve_session",
          request_id: pending_request.request_id,
          confirmation_code: entered_code,
          tabs: [],
          user_clicked_accept: true,
        });
        send_response({ ok: false, error: "confirmation_code_mismatch" });
        return;
      }
      let tab_ids = Array.isArray(msg.tab_ids) ? msg.tab_ids.filter((id) => Number.isInteger(id) && id > 0) : [];
      if (pending_request.scope !== "selected_tabs") tab_ids = [pending_request.bound_tab_id];
      if (tab_ids.length === 0) {
        send_response({ ok: false, error: "no_tabs_selected" });
        return;
      }

      // H2 + H5 + M1: Every selected tab must be on the bound origin, http(s), and not deny-listed.
      const resolved_tabs = [];
      for (const tab_id of tab_ids) {
        const tab = await chrome.tabs.get(tab_id);
        const origin = extract_allowed_origin(tab.pendingUrl || tab.url || "");
        if (!origin) {
          send_response({ ok: false, error: "blocked_internal_scheme" });
          return;
        }
        if (origin !== pending_request.bound_origin) {
          send_response({ ok: false, error: "tab_origin_differs_from_requested_origin" });
          return;
        }
        if (is_site_denied(tab.url || "")) {
          send_response({ ok: false, error: "site_denied_by_policy" });
          return;
        }
        resolved_tabs.push({ tab_id, url: tab.url || "", origin });
      }

      const approved_req = pending_request;

      // Low: ask the host first; attach chrome.debugger only after the host confirms approval.
      const host_decision = wait_for_host_approval(approved_req.request_id);
      send_native({
        type: "approve_session",
        request_id: approved_req.request_id,
        confirmation_code: entered_code,
        tabs: resolved_tabs.map((t) => ({ tab_id: t.tab_id, url: t.url })),
        bound_tab_id: approved_req.bound_tab_id,
        bound_origin: approved_req.bound_origin,
        user_clicked_accept: true,
      });
      const decision = await host_decision;
      if (!decision.ok) {
        pending_request = null;
        await persist_session_state();
        send_response({ ok: false, error: "host_rejected_approval: " + String(decision.error || "unknown") });
        return;
      }

      const attached = [];
      try {
        for (const item of resolved_tabs) {
          await chrome.debugger.attach({ tabId: item.tab_id }, "1.3");
          attached.push(item);
        }
      } catch (err) {
        for (const item of attached) await detach_tab_safely(item.tab_id);
        send_native({ type: "revoke_session", reason: "debugger_attach_failed" });
        pending_request = null;
        await persist_session_state();
        send_response({ ok: false, error: "debugger_attach_failed: " + String(err) });
        return;
      }

      // Low: use the host-approved expiry, never the popup's ttl_seconds. Missing/invalid expiry fails closed.
      const expires_at = parse_host_expires_at(decision.expires_at);
      if (expires_at === null || !(Date.now() < expires_at)) {
        for (const item of attached) await detach_tab_safely(item.tab_id);
        send_native({ type: "revoke_session", reason: "host_expires_at_invalid" });
        pending_request = null;
        await persist_session_state();
        send_response({ ok: false, error: "host_expires_at_invalid" });
        return;
      }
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

      set_badge("ON", "#16a34a");
      await persist_session_state();
      send_response({ ok: true, tab_ids: attached.map((t) => t.tab_id), expires_at });
    })();
    return true;
  }

  if (msg.action === "user_deny_session") {
    void (async () => {
      await reload_grants_from_session();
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
      await reload_grants_from_session();
      await revoke_all_tabs("user_revoked");
      send_response({ ok: true });
    })();
    return true;
  }

  return false;
});

connect_native_host();
