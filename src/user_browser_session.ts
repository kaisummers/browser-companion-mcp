/**
 * AG-CR-131: Opt-in runtime user-browser session manager.
 *
 * Security model (aligned with Web Security SME Bot threat model H1-H5, M1-M3):
 * - Default isolation unchanged: isolated companion profiles + owned-tabs-only remain the default.
 * - H1: Static, deny-by-default CDP command allowlist; arbitrary Runtime.evaluate is hard-denied and replaced
 *   by named, fixed extension-side read operations (read_page_summary / read_visible_text / read_safe_elements);
 *   Runtime.enable is omitted (AG-INC-046); Target/Browser/Storage/Cookies/Fetch/WebAuthn/IO/etc. hard-denied.
 * - H2: Origin-locked grants — every granted tab is bound to (tab_id, granted_origin) and auto-revoked
 *   immediately on any navigation leaving granted_origin or entering an internal scheme.
 * - H3: Native Messaging pinning + 0600/0700 Unix socket / named-pipe IPC with 256-bit CSPRNG token.
 * - H4: Opt-in loopback fallback strictly bound to 127.0.0.1 ephemeral port with 256-bit Bearer header
 *   (never query param or argv), strict Host + pinned chrome-extension:// Origin + Sec-Fetch-Site check,
 *   and zero Access-Control-Allow-Origin: * headers.
 * - H5: Privacy lock (privacy.ts) enforced identically on granted user tabs; internal schemes and
 *   --deny-sites are hard-blocked from ever being granted or accessed.
 * - M1: Unbiased crypto.randomInt 6-digit code bound to (request_id, nonce, expires_at) with 90s TTL
 *   and 3-failure lockout.
 * - M2: Explicit Map<tab_id, TabGrantEntry> with zero popup/new-tab inheritance and permanent revoke
 *   on tabs.onRemoved, tabs.onReplaced, and debugger.onDetach.
 * - M3: Ephemeral chrome.storage.session persistence + fail-closed Date.now() < expires_at check on
 *   every command.
 *
 * Grant shape is forward-compatible with BCM-CR-014 (multi-agent tab grants).
 */

import crypto from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  detectSensitiveUrl,
  PrivacyStandOffError,
  type PrivacyReason,
} from "./privacy.js";

export type UserBrowserKind = "chromium" | "firefox";
export type UserSessionScope = "active_tab" | "selected_tabs";
export type UserSessionTransport = "native_messaging" | "loopback_bridge";

export const DEFAULT_SESSION_TTL_SECONDS = 900; // 15 minutes
export const MIN_SESSION_TTL_SECONDS = 60;
export const MAX_SESSION_TTL_SECONDS = 3600; // 60 minutes
export const CHALLENGE_TTL_MS = 90_000; // M1: 90s challenge TTL (within 60-90s window)
export const MAX_CHALLENGE_FAILURES = 3; // M1: 3-failure lockout
export const WRONG_CODE_DELAY_MS = 600; // M1: throttle delay after every wrong confirmation code
/** H1: Named, fixed extension-side read operations that replace arbitrary Runtime.evaluate on user tabs. */
export const NAMED_USER_TAB_READ_OPERATIONS: ReadonlySet<string> = new Set([
  "read_page_summary",
  "read_visible_text",
  "read_safe_elements",
]);
export const CHROME_EXTENSION_ORIGIN_RE = /^chrome-extension:\/\/([a-p]{32})$/;
export const OPAQUE_TAB_HANDLE_RE = /^utab_[0-9a-f]{32}$/;

/** AG-INC-049: Validate an unguessable opaque user-tab handle (utab_<32 hex chars>). */
export function is_opaque_tab_handle(value: unknown): value is string {
  return typeof value === "string" && OPAQUE_TAB_HANDLE_RE.test(value);
}

export const FIREFOX_NOT_SUPPORTED_MESSAGE =
  "not supported yet — Firefox does not allow an extension to attach a debugger to an existing personal tab without restarting Firefox; use the isolated companion Firefox window instead";

/** Internal browser schemes hard-blocked from ever being granted or navigated into (H2, H5). */
export const BLOCKED_INTERNAL_SCHEMES: ReadonlySet<string> = new Set([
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

/**
 * H1: Static, deny-by-default CDP method allowlist for user-browser sessions.
 * Deliberately excludes Runtime.enable (AG-INC-046), Target.*, Browser.*, Storage.*,
 * IndexedDB.*, CacheStorage.*, Network.*Cookies*, Network.getResponseBody,
 * Network.getRequestPostData, Fetch.*, DOM.setFileInputFiles, IO.*, WebAuthn.*,
 * and Page.createIsolatedWorld.
 */
export const ALLOWED_USER_SESSION_CDP_METHODS: ReadonlySet<string> = new Set([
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

/** AG-INC-049: Verified requester identity passed by authenticated IPC / companion. */
export interface UserSessionCallerIdentity {
  companion_id?: string;
  agent_id?: string;
  grant_id?: string;
}

export interface GrantedTabHandleInfo {
  tab_handle: string;
  origin: string;
}

export interface WaitForApprovalResult {
  ok: boolean;
  status: "approved" | "denied" | "expired" | "pending" | "not_found";
  request_id: string;
  grant_id?: string;
  agent_id?: string;
  scope?: UserSessionScope;
  expires_at?: string;
  granted_tab_handles?: string[];
  granted_tabs?: GrantedTabHandleInfo[];
}

/** H2 + M2 + AG-INC-049: Per-tab origin-locked grant entry bound to owning companion/agent and opaque handle. */
export interface TabGrantEntry {
  grant_id: string;
  companion_id?: string;
  agent_id: string;
  tab_id: number;
  tab_handle: string;
  granted_origin: string;
  scope: UserSessionScope;
  transport: UserSessionTransport;
  created_at: number;
  expires_at: number;
  revoked_at?: number;
  reason?: string;
}

/** Forward-compatible with BCM-CR-014 grant records. */
export interface UserSessionGrant {
  grant_id: string;
  companion_id?: string;
  agent_id: string;
  tab_ids: number[];
  tab_handles: string[];
  tab_origins: Record<number, string>;
  tab_handle_origins: Record<string, string>;
  scope: UserSessionScope;
  transport: UserSessionTransport;
  created_at: number;
  expires_at: number;
  revoked_at?: number;
  reason?: string;
}

export interface PendingSessionChallenge {
  request_id: string;
  nonce: string;
  companion_id?: string;
  agent_id: string;
  reason?: string;
  scope: UserSessionScope;
  ttl_seconds: number;
  confirmation_code: string;
  session_token: string; // 256-bit (32-byte) CSPRNG hex, NEVER exposed in status or MCP responses
  bound_tab_id?: number;
  bound_origin?: string;
  failed_attempts: number;
  created_at: number;
  expires_at: number;
  transport: UserSessionTransport;
}

export interface UserBrowserSessionStatus {
  active: boolean;
  default_mode: "isolated_companion";
  native_host_connected?: boolean;
  host_version?: string;
  extension_version?: string | null;
  version_match?: boolean | null;
  version_warning?: string;
  grant_id: string | null;
  agent_id: string | null;
  scope: UserSessionScope | null;
  granted_tab_count: number;
  granted_tab_ids: number[];
  granted_tab_handles: string[];
  granted_tabs: GrantedTabHandleInfo[];
  expires_at: string | null;
  transport: UserSessionTransport | null;
  pending_request_id: string | null;
  pending_expires_at: string | null;
}

export interface RequestUserBrowserSessionInput {
  reason?: string;
  scope?: UserSessionScope;
  ttl_seconds?: number;
  browser?: UserBrowserKind;
  agent_id?: string;
  companion_id?: string;
  wait_for_approval?: boolean;
  wait_timeout_seconds?: number;
}

export interface RequestUserBrowserSessionResult {
  ok: boolean;
  supported: boolean;
  browser: UserBrowserKind;
  status: "pending_user_approval" | "approved" | "denied" | "expired" | "unsupported";
  message: string;
  request_id?: string;
  confirmation_code?: string;
  scope?: UserSessionScope;
  ttl_seconds?: number;
  challenge_expires_at?: string;
  transport?: UserSessionTransport;
  grant_id?: string;
  expires_at?: string;
  granted_tab_handles?: string[];
  granted_tabs?: GrantedTabHandleInfo[];
}

export interface ApprovedTabDescriptor {
  tab_id: number;
  url: string;
}

export interface ExtensionApprovalInput {
  request_id: string;
  confirmation_code: string;
  tab_ids?: number[];
  tabs?: ApprovedTabDescriptor[];
  user_clicked_accept: boolean;
  session_token?: string;
  require_token?: boolean;
}

export interface ExtensionApprovalResult {
  ok: boolean;
  error?: string;
  grant?: Omit<UserSessionGrant, "created_at" | "expires_at" | "revoked_at"> & {
    created_at: string;
    expires_at: string;
  };
}

export interface EndUserBrowserSessionResult {
  ok: boolean;
  error?: string;
  revoked_grant_ids: string[];
  detached_tab_handles: string[];
  detached_tab_count: number;
  cleared_pending_requests: number;
}

export interface PrivacyCheckEvalResult {
  reason?: PrivacyReason | null;
  crossOriginFrames?: string[];
}

export interface UserSessionBridgeAdapter {
  readonly transport: UserSessionTransport;
  notify_join_request?(payload: {
    request_id: string;
    nonce: string;
    agent_id: string;
    reason?: string;
    scope: UserSessionScope;
    ttl_seconds: number;
    confirmation_code: string;
    challenge_expires_at: string;
  }): Promise<void> | void;
  send_cdp_command(tab_id: number, method: string, params?: Record<string, unknown>): Promise<unknown>;
  /** H1: Run a named, fixed extension-side operation (read_* or internal privacy_check). */
  run_named_operation?(tab_id: number, operation: string): Promise<unknown>;
  get_tab_url?(tab_id: number): Promise<string | undefined>;
  detach_tab(tab_id: number): Promise<void> | void;
}

export class UserBrowserSessionError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
    this.name = "UserBrowserSessionError";
  }
}

/** Constant-time string equality using crypto.timingSafeEqual. */
export function constant_time_equal(left: string, right: string): boolean {
  const left_buf = Buffer.from(left, "utf8");
  const right_buf = Buffer.from(right, "utf8");
  if (left_buf.length !== right_buf.length) {
    crypto.timingSafeEqual(left_buf, left_buf);
    return false;
  }
  return crypto.timingSafeEqual(left_buf, right_buf);
}

/**
 * H2 + H5: Extract an allowed http(s) origin from a URL.
 * Rejects all internal browser schemes (chrome://, file://, chrome-extension://, edge://, brave://, about:, etc.).
 */
export function extract_allowed_origin(raw_url: string | undefined): { ok: true; origin: string; hostname: string } | { ok: false; reason: string } {
  if (!raw_url || typeof raw_url !== "string") {
    return { ok: false, reason: "missing_url" };
  }
  let parsed: URL;
  try {
    parsed = new URL(raw_url);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }
  const proto = parsed.protocol.toLowerCase();
  if (BLOCKED_INTERNAL_SCHEMES.has(proto)) {
    return { ok: false, reason: "blocked_internal_scheme" };
  }
  if (proto !== "http:" && proto !== "https:") {
    return { ok: false, reason: "unsupported_scheme" };
  }
  if (!parsed.origin || parsed.origin === "null") {
    return { ok: false, reason: "opaque_origin" };
  }
  return { ok: true, origin: parsed.origin, hostname: parsed.hostname.toLowerCase() };
}

/** H5: Canonical form of a --deny-sites rule; throws when the rule cannot be made canonical. */
export function canonical_deny_rule(raw_rule: unknown): string {
  const fail = (reason: string): never => {
    let shown = typeof raw_rule === "string" ? raw_rule.trim() : String(typeof raw_rule);
    const userinfo_end = [...shown.matchAll(/@|%(?:25)*40|%25/gi)].reduce((end, match) => (match.index ?? 0) + match[0].length, 0);
    if (userinfo_end > 0) shown = shown.slice(userinfo_end);
    const query = shown.indexOf("?");
    if (query >= 0) shown = shown.slice(0, query);
    throw new Error("Invalid --deny-sites rule: " + JSON.stringify(shown) + ": " + reason + ". Use a hostname, *.domain, or an HTTP(S) URL without user information.");
  };
  if (typeof raw_rule !== "string") return fail("expected a string");
  const rule = raw_rule.trim().toLowerCase();
  if (!rule) return "";
  const canonical_host = (value: string, scheme: string): string => {
    let decoded = value;
    try {
      decoded = decodeURIComponent(value);
    } catch {
      return fail("invalid percent-encoding in the host");
    }
    const host_reason = (): string => {
      if (!decoded) return "host is empty";
      if (rule.includes("://") && !rule.startsWith("http://") && !rule.startsWith("https://")) return "unsupported URL scheme; use http:// or https://";
      if (decoded.includes("@")) return "rules must not contain user information; remove the userinfo@ part and keep the host, for example change https://***@bank.com/ to https://bank.com/";
      if (/[/\\?#]/.test(decoded)) return "host contains a path, query, fragment or encoded separator; put paths only after the host in an http:// or https:// URL";
      if (decoded.includes("%")) return "host contains repeated or invalid percent-encoding";
      if (!decoded.startsWith("[") && decoded.includes("*")) return "wildcards are only supported as a leading *.";
      if (!decoded.startsWith("[") && decoded.includes(":")) return "host rules cannot include a port; use an http:// or https:// URL to specify a port";
      return "host contains invalid characters or is not a valid hostname";
    };
    if (!decoded || /[\/\\?#@,\s%\u0000-\u001f\u007f]/.test(decoded)) return fail(host_reason());
    if (!decoded.startsWith("[") && (decoded.match(/:/g) || []).length > 1) decoded = "[" + decoded + "]";
    const ipv6 = decoded.startsWith("[") && decoded.endsWith("]");
    if (!ipv6 && /[:\[\]*]/.test(decoded)) return fail(host_reason());
    let hostname: string;
    try {
      hostname = new URL(scheme + "//" + decoded).hostname.toLowerCase();
    } catch {
      return fail(host_reason());
    }
    if (hostname.endsWith(".")) hostname = hostname.slice(0, -1);
    if (!hostname || hostname.split(".").includes("")) return fail("host contains an empty label");
    return hostname;
  };

  if (rule.startsWith("http://") || rule.startsWith("https://")) {
    const scheme_end = rule.indexOf("://") + 3;
    const scheme = rule.slice(0, scheme_end);
    const rest = rule.slice(scheme_end);
    const boundary = rest.search(/[/?#]/);
    const authority = boundary < 0 ? rest : rest.slice(0, boundary);
    const suffix = boundary < 0 ? "" : rest.slice(boundary);
    if (authority.includes("@")) return fail("URL rules must not contain user information; remove the userinfo@ part and keep the host, for example change https://***@bank.com/ to https://bank.com/");
    const parts = /^(\[[^\]]*\]|[^:]*)(?::(.*))?$/.exec(authority);
    if (!parts) return fail("URL authority is invalid; check the host and port");
    const hostname = canonical_host(parts[1], scheme);
    let port = "";
    if (parts[2] !== undefined && parts[2] !== "") {
      if (!/^\d+$/.test(parts[2]) || Number(parts[2]) > 65535) return fail("invalid port");
      const port_number = Number(parts[2]);
      if (!((scheme === "http://" && port_number === 80) || (scheme === "https://" && port_number === 443))) {
        port = ":" + String(port_number);
      }
    }
    return scheme + hostname + port + suffix;
  }

  // Malformed wildcard rules retain their previous behaviour for now.
  if (rule === "*" || (!rule.startsWith("*.") && rule.includes("*") && !rule.includes("://"))) return rule;
  if (rule.startsWith("*.")) {
    const suffix = rule.slice(2);
    if (!suffix || suffix.includes("*")) return rule;
    return "*." + canonical_host(suffix, "https:");
  }
  return canonical_host(rule, "https:");
}

/** H5: Match a hostname/URL against --deny-sites entries (exact host, *.domain suffix, or origin prefix). */
export function is_site_denied(raw_url: string, deny_sites: ReadonlyArray<string>): boolean {
  if (!deny_sites || deny_sites.length === 0) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw_url);
  } catch {
    return true;
  }
  // A name with one dot on the end is the same site, so both sides are compared without it.
  const without_dot = (name: string): string => (name.endsWith(".") ? name.slice(0, -1) : name);
  const original_host = parsed.hostname.toLowerCase();
  const host = without_dot(original_host);
  if (original_host && (!host || host.split(".").includes(""))) return true;
  if (parsed.protocol === "http:" || parsed.protocol === "https:") {
    parsed.username = "";
    parsed.password = "";
    if (parsed.hostname.endsWith(".")) parsed.hostname = host;
  }
  const full = parsed.href.toLowerCase();
  for (const raw_rule of deny_sites) {
    let rule: string;
    try {
      rule = canonical_deny_rule(raw_rule);
    } catch {
      return true;
    }
    if (!rule) continue;
    if (rule.startsWith("http://") || rule.startsWith("https://")) {
      if (full.startsWith(rule)) return true;
      continue;
    }
    const site = rule.startsWith("*.") ? without_dot(rule.slice(2)) : rule;
    if (host === site || host.endsWith("." + site)) return true;
  }
  return false;
}

/**
 * H1: Static CDP command + parameter validator (deny-by-default).
 * Arbitrary agent-supplied Runtime.evaluate is hard-denied on user tabs (use named read operations).
 * H2: DOM.getDocument({ pierce: true }) and any contextId / uniqueContextId / expression param are refused.
 */
export function validate_cdp_command(
  method: string,
  params?: Record<string, unknown>,
): { ok: true } | { ok: false; code: string; message: string } {
  if (!ALLOWED_USER_SESSION_CDP_METHODS.has(method)) {
    return {
      ok: false,
      code: "cdp_method_not_allowed",
      message: `Refusing CDP method "${method}" on user-browser session tab (deny-by-default allowlist).`,
    };
  }
  if (params) {
    if (method === "DOM.getDocument" && params.pierce === true) {
      return { ok: false, code: "dom_pierce_not_allowed", message: "Refusing DOM.getDocument with pierce: true on user-browser session tab." };
    }
    for (const forbidden of ["contextId", "uniqueContextId", "expression"]) {
      if (forbidden in params) {
        return { ok: false, code: "cdp_param_not_allowed", message: `Refusing CDP parameter "${forbidden}" on user-browser session tab.` };
      }
    }
  }
  return { ok: true };
}

/** H4: Validate an Origin header for the optional local loopback fallback bridge (must match pinned extension ID). */
export function validate_extension_origin(
  origin: string | undefined,
  allowed_extension_ids?: ReadonlySet<string>,
): { valid: boolean; extension_id?: string; reason?: string } {
  if (!origin || typeof origin !== "string") {
    return { valid: false, reason: "missing_origin" };
  }
  const match = CHROME_EXTENSION_ORIGIN_RE.exec(origin.trim());
  if (!match) {
    return { valid: false, reason: "invalid_origin" };
  }
  const extension_id = match[1];
  if (allowed_extension_ids && allowed_extension_ids.size > 0 && !allowed_extension_ids.has(extension_id)) {
    return { valid: false, reason: "extension_not_allowlisted" };
  }
  return { valid: true, extension_id };
}

function normalize_ttl_seconds(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) return DEFAULT_SESSION_TTL_SECONDS;
  const rounded = Math.floor(raw);
  if (rounded < MIN_SESSION_TTL_SECONDS) return MIN_SESSION_TTL_SECONDS;
  if (rounded > MAX_SESSION_TTL_SECONDS) return MAX_SESSION_TTL_SECONDS;
  return rounded;
}

export interface UserBrowserSessionManagerOptions {
  clock?: () => number;
  bridge?: UserSessionBridgeAdapter | null;
  default_transport?: UserSessionTransport;
  deny_sites?: string[];
}

function user_browser_stand_off(tab_label: string, reason: PrivacyReason, action: string): PrivacyStandOffError {
  const error = new PrivacyStandOffError(tab_label, reason, action);
  if (reason === "turnstile" || reason === "captcha") {
    error.message = "Privacy stand-off active on tab " + tab_label + " (reason: " + reason + "): refusing to " + action +
      ". This check is for a person. Complete it yourself, then ask me to carry on.";
    Error.captureStackTrace(error, user_browser_stand_off);
  }
  return error;
}

export class UserBrowserSessionManager {
  private readonly clock: () => number;
  private bridge: UserSessionBridgeAdapter | null;
  private readonly default_transport: UserSessionTransport;
  private readonly deny_sites: string[];
  private readonly pending_challenges = new Map<string, PendingSessionChallenge>();
  /** M2: Explicit Map<tab_id, TabGrantEntry> — zero popup or new-tab inheritance. */
  private readonly tab_grants = new Map<number, TabGrantEntry>();
  private readonly handle_grants = new Map<string, TabGrantEntry>();
  private readonly active_grants = new Map<string, UserSessionGrant>();
  private readonly grant_tokens = new Map<string, string>();
  private readonly approval_waiters = new Map<string, Array<(res: WaitForApprovalResult) => void>>();
  private readonly recent_resolutions = new Map<string, { companion_id?: string; agent_id?: string; recorded_at: number; result: WaitForApprovalResult }>();

  constructor(options: UserBrowserSessionManagerOptions = {}) {
    this.clock = options.clock ?? (() => Date.now());
    this.bridge = options.bridge ?? null;
    this.default_transport = options.default_transport ?? "native_messaging";
    this.deny_sites = (options.deny_sites ?? []).map(canonical_deny_rule);
  }

  set_bridge(bridge: UserSessionBridgeAdapter | null): void {
    this.bridge = bridge;
  }

  get_bridge(): UserSessionBridgeAdapter | null {
    return this.bridge;
  }

  private notify_approval_waiters(request_id: string, companion_id: string | undefined, result: WaitForApprovalResult, agent_id?: string): void {
    const now = this.clock();
    this.recent_resolutions.set(request_id, { companion_id, agent_id, recorded_at: now, result });
    if (this.recent_resolutions.size > 128) {
      for (const [k, v] of this.recent_resolutions.entries()) {
        if (now - v.recorded_at > 5 * 60_000) this.recent_resolutions.delete(k);
      }
    }
    const waiters = this.approval_waiters.get(request_id);
    if (waiters) {
      this.approval_waiters.delete(request_id);
      for (const resolve of waiters) {
        try { resolve(result); } catch { /* ignore */ }
      }
    }
  }

  /** M3: Purge expired pending challenges and expired grants (fail closed: now < expires_at required). */
  purge_expired(): void {
    const now = this.clock();
    for (const [req_id, challenge] of this.pending_challenges.entries()) {
      if (now >= challenge.expires_at) {
        this.pending_challenges.delete(req_id);
        this.notify_approval_waiters(req_id, challenge.companion_id, {
          ok: false,
          status: "expired",
          request_id: req_id,
        }, challenge.agent_id);
      }
    }
    for (const [grant_id, grant] of this.active_grants.entries()) {
      if (grant.revoked_at !== undefined || now >= grant.expires_at) {
        this.active_grants.delete(grant_id);
        this.grant_tokens.delete(grant_id);
        for (const tab_id of grant.tab_ids) {
          const entry = this.tab_grants.get(tab_id);
          if (entry?.grant_id === grant_id) {
            this.tab_grants.delete(tab_id);
            this.handle_grants.delete(entry.tab_handle);
          }
          if (this.bridge) {
            void Promise.resolve(this.bridge.detach_tab(tab_id)).catch(() => {});
          }
        }
        for (const tab_handle of grant.tab_handles) {
          if (this.handle_grants.get(tab_handle)?.grant_id === grant_id) {
            this.handle_grants.delete(tab_handle);
          }
        }
      }
    }
    for (const [tab_id, entry] of this.tab_grants.entries()) {
      if (entry.revoked_at !== undefined || now >= entry.expires_at) {
        this.tab_grants.delete(tab_id);
        this.handle_grants.delete(entry.tab_handle);
      }
    }
    for (const [tab_handle, entry] of this.handle_grants.entries()) {
      if (entry.revoked_at !== undefined || now >= entry.expires_at) {
        this.handle_grants.delete(tab_handle);
      }
    }
    for (const [req_id, rec] of this.recent_resolutions.entries()) {
      if (now - rec.recorded_at > 5 * 60_000) {
        this.recent_resolutions.delete(req_id);
      }
    }
  }

  /**
   * AI-callable request to join the user's running browser.
   * Never auto-approves; only issues a single-use challenge and unbiased 6-digit visual confirmation code.
   */
  async request_user_browser_session(
    input: RequestUserBrowserSessionInput = {},
  ): Promise<RequestUserBrowserSessionResult> {
    this.purge_expired();

    const browser: UserBrowserKind = input.browser ?? "chromium";
    if (browser === "firefox") {
      return {
        ok: false,
        supported: false,
        browser: "firefox",
        status: "unsupported",
        message: FIREFOX_NOT_SUPPORTED_MESSAGE,
      };
    }

    const scope: UserSessionScope = input.scope === "selected_tabs" ? "selected_tabs" : "active_tab";
    const ttl_seconds = normalize_ttl_seconds(input.ttl_seconds);
    const now = this.clock();
    const request_id = crypto.randomUUID();
    const nonce = crypto.randomBytes(16).toString("hex");
    const session_token = crypto.randomBytes(32).toString("hex"); // 256-bit CSPRNG
    const confirmation_code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0"); // M1: unbiased
    const transport: UserSessionTransport = this.bridge?.transport ?? this.default_transport;
    const agent_id = (input.agent_id ?? "Agent").trim() || "Agent";
    const reason = input.reason?.trim() ? input.reason.trim().slice(0, 240) : undefined;

    const companion_id = input.companion_id?.trim() || undefined;
    const challenge: PendingSessionChallenge = {
      request_id,
      nonce,
      companion_id,
      agent_id,
      reason,
      scope,
      ttl_seconds,
      confirmation_code,
      session_token,
      failed_attempts: 0,
      created_at: now,
      expires_at: now + CHALLENGE_TTL_MS,
      transport,
    };
    this.pending_challenges.set(request_id, challenge);

    const challenge_expires_at = new Date(challenge.expires_at).toISOString();
    if (this.bridge?.notify_join_request) {
      await Promise.resolve(
        this.bridge.notify_join_request({
          request_id,
          nonce,
          agent_id,
          reason,
          scope,
          ttl_seconds,
          confirmation_code,
          challenge_expires_at,
        }),
      );
    }

    return {
      ok: true,
      supported: true,
      browser: "chromium",
      status: "pending_user_approval",
      request_id,
      confirmation_code,
      scope,
      ttl_seconds,
      challenge_expires_at,
      transport,
      message:
        "Waiting for explicit user approval in the Browser Companion User Session Bridge extension. " +
        "Show the 6-digit confirmation code to the user and ask them to type it into the extension popup and click 'Accept AI into browser session' " +
        "(expires in 90 seconds).",
    };
  }

  /**
   * Extension-only approval handler. Never exposed as an MCP tool.
   * Enforces: explicit click, 90s TTL, 3-failure lockout (M1), single-use consumption,
   * origin extraction + internal scheme & --deny-sites hard-block (H2, H5).
   */
  async approve_challenge_from_extension(input: ExtensionApprovalInput): Promise<ExtensionApprovalResult> {
    this.purge_expired();

    if (!input.user_clicked_accept) {
      return { ok: false, error: "explicit_user_click_required" };
    }

    const challenge = this.pending_challenges.get(input.request_id);
    if (!challenge) {
      return { ok: false, error: "challenge_not_found_or_expired" };
    }

    const now = this.clock();
    if (now >= challenge.expires_at) {
      this.pending_challenges.delete(input.request_id);
      return { ok: false, error: "challenge_expired" };
    }

    if (input.require_token) {
      if (!input.session_token || !constant_time_equal(input.session_token, challenge.session_token)) {
        return { ok: false, error: "invalid_session_token" };
      }
    }

    if (!input.confirmation_code || !constant_time_equal(input.confirmation_code.trim(), challenge.confirmation_code)) {
      challenge.failed_attempts += 1;
      // M1: ~600ms delay after every wrong code to throttle brute-force attempts.
      await new Promise((resolve) => setTimeout(resolve, WRONG_CODE_DELAY_MS));
      if (challenge.failed_attempts >= MAX_CHALLENGE_FAILURES) {
        this.pending_challenges.delete(input.request_id);
        return { ok: false, error: "challenge_locked_out" };
      }
      return { ok: false, error: "confirmation_code_mismatch" };
    }

    // Build validated tab descriptors with origin-locking (H2) and internal/deny-site blocking (H5).
    const descriptors: ApprovedTabDescriptor[] = [];
    if (Array.isArray(input.tabs) && input.tabs.length > 0) {
      for (const t of input.tabs) {
        if (typeof t?.tab_id === "number" && Number.isInteger(t.tab_id) && t.tab_id > 0) {
          descriptors.push({ tab_id: t.tab_id, url: String(t.url ?? "") });
        }
      }
    } else if (Array.isArray(input.tab_ids) && input.tab_ids.length > 0) {
      // Low: no fallback origin for tab-ID-only approvals; the origin must be known (fail closed).
      return { ok: false, error: "tab_origin_required" };
    }

    if (descriptors.length === 0) {
      return { ok: false, error: "no_valid_tabs_selected" };
    }

    const tab_origins: Record<number, string> = {};
    const clean_tab_ids: number[] = [];

    for (const desc of descriptors) {
      const origin_res = extract_allowed_origin(desc.url);
      if (!origin_res.ok) {
        return { ok: false, error: origin_res.reason };
      }
      if (is_site_denied(desc.url, this.deny_sites)) {
        return { ok: false, error: "site_denied_by_policy" };
      }
      if (!clean_tab_ids.includes(desc.tab_id)) {
        clean_tab_ids.push(desc.tab_id);
        tab_origins[desc.tab_id] = origin_res.origin;
      }
    }

    // Consume single-use challenge before creating grant.
    this.pending_challenges.delete(input.request_id);

    const grant_id = crypto.randomUUID();
    const expires_at = now + challenge.ttl_seconds * 1000;
    const tab_handles: string[] = [];
    const tab_handle_origins: Record<string, string> = {};
    const granted_tabs: GrantedTabHandleInfo[] = [];

    const grant: UserSessionGrant = {
      grant_id,
      companion_id: challenge.companion_id,
      agent_id: challenge.agent_id,
      tab_ids: clean_tab_ids,
      tab_handles,
      tab_origins,
      tab_handle_origins,
      scope: challenge.scope,
      transport: challenge.transport,
      created_at: now,
      expires_at,
      reason: challenge.reason,
    };

    this.active_grants.set(grant_id, grant);
    this.grant_tokens.set(grant_id, challenge.session_token);

    for (const tab_id of clean_tab_ids) {
      const prev = this.tab_grants.get(tab_id);
      if (prev) this.handle_grants.delete(prev.tab_handle);
      const tab_handle = `utab_${crypto.randomBytes(16).toString("hex")}`;
      tab_handles.push(tab_handle);
      tab_handle_origins[tab_handle] = tab_origins[tab_id];
      granted_tabs.push({ tab_handle, origin: tab_origins[tab_id] });
      const entry: TabGrantEntry = {
        grant_id,
        companion_id: challenge.companion_id,
        agent_id: grant.agent_id,
        tab_id,
        tab_handle,
        granted_origin: tab_origins[tab_id],
        scope: grant.scope,
        transport: grant.transport,
        created_at: now,
        expires_at,
        reason: grant.reason,
      };
      this.tab_grants.set(tab_id, entry);
      this.handle_grants.set(tab_handle, entry);
    }

    const expires_iso = new Date(grant.expires_at).toISOString();
    this.notify_approval_waiters(input.request_id, challenge.companion_id, {
      ok: true,
      status: "approved",
      request_id: input.request_id,
      grant_id: grant.grant_id,
      agent_id: grant.agent_id,
      scope: grant.scope,
      expires_at: expires_iso,
      granted_tab_handles: [...tab_handles],
      granted_tabs,
    }, challenge.agent_id);

    return {
      ok: true,
      grant: {
        grant_id: grant.grant_id,
        companion_id: grant.companion_id,
        agent_id: grant.agent_id,
        tab_ids: [...grant.tab_ids],
        tab_handles: [...grant.tab_handles],
        tab_origins: { ...grant.tab_origins },
        tab_handle_origins: { ...grant.tab_handle_origins },
        scope: grant.scope,
        transport: grant.transport,
        reason: grant.reason,
        created_at: new Date(grant.created_at).toISOString(),
        expires_at: expires_iso,
      },
    };
  }

  /** Extension-only denial handler. */
  deny_challenge_from_extension(request_id: string): boolean {
    const challenge = this.pending_challenges.get(request_id);
    const deleted = this.pending_challenges.delete(request_id);
    if (deleted) {
      this.notify_approval_waiters(request_id, challenge?.companion_id, {
        ok: false,
        status: "denied",
        request_id,
      }, challenge?.agent_id);
    }
    return deleted;
  }

  /** BCM-UBS-2: Wait for a pending approval challenge to be accepted, denied, or expire. */
  async wait_for_approval(
    request_id: string,
    caller?: UserSessionCallerIdentity,
    timeout_ms = 90_000,
  ): Promise<WaitForApprovalResult> {
    this.purge_expired();
    const recent = this.recent_resolutions.get(request_id);
    if (recent) {
      if (recent.companion_id && (!caller?.companion_id || !constant_time_equal(caller.companion_id, recent.companion_id))) {
        throw new UserBrowserSessionError(
          "grant_owner_mismatch",
          "Refusing wait_for_approval: caller companion does not own this session request.",
        );
      }
      if (recent.agent_id && (caller !== undefined || Boolean(recent.companion_id)) && (!caller?.agent_id || !constant_time_equal(caller.agent_id, recent.agent_id))) {
        throw new UserBrowserSessionError(
          "grant_owner_mismatch",
          "Refusing wait_for_approval: caller agent does not own this session request.",
        );
      }
      return recent.result;
    }

    const challenge = this.pending_challenges.get(request_id);
    if (!challenge) {
      return { ok: false, status: "not_found", request_id };
    }
    if (challenge.companion_id && (!caller?.companion_id || !constant_time_equal(caller.companion_id, challenge.companion_id))) {
      throw new UserBrowserSessionError(
        "grant_owner_mismatch",
        "Refusing wait_for_approval: caller companion does not own this session request.",
      );
    }
    if (challenge.agent_id && (caller !== undefined || Boolean(challenge.companion_id)) && (!caller?.agent_id || !constant_time_equal(caller.agent_id, challenge.agent_id))) {
      throw new UserBrowserSessionError(
        "grant_owner_mismatch",
        "Refusing wait_for_approval: caller agent does not own this session request.",
      );
    }

    const clamped = Math.min(Math.max(Math.floor(timeout_ms), 50), 95_000);
    return new Promise<WaitForApprovalResult>((resolve) => {
      const on_done = (res: WaitForApprovalResult) => {
        clearTimeout(timer);
        resolve(res);
      };
      const list = this.approval_waiters.get(request_id) ?? [];
      list.push(on_done);
      this.approval_waiters.set(request_id, list);

      const timer = setTimeout(() => {
        const cur = this.approval_waiters.get(request_id);
        if (cur) {
          const next = cur.filter((fn) => fn !== on_done);
          if (next.length > 0) this.approval_waiters.set(request_id, next);
          else this.approval_waiters.delete(request_id);
        }
        this.purge_expired();
        const resolved = this.recent_resolutions.get(request_id);
        if (resolved) {
          resolve(resolved.result);
        } else if (this.pending_challenges.has(request_id)) {
          resolve({ ok: false, status: "pending", request_id });
        } else {
          resolve({ ok: false, status: "expired", request_id });
        }
      }, clamped);
      if (typeof timer.unref === "function") timer.unref();
    });
  }

  /** Internal helper for trusted local bridge to validate an incoming extension token. */
  verify_session_token(candidate_token: string): boolean {
    this.purge_expired();
    if (!candidate_token || candidate_token.length !== 64) {
      return false;
    }
    let matched = false;
    for (const challenge of this.pending_challenges.values()) {
      if (constant_time_equal(candidate_token, challenge.session_token)) {
        matched = true;
      }
    }
    for (const token of this.grant_tokens.values()) {
      if (constant_time_equal(candidate_token, token)) {
        matched = true;
      }
    }
    return matched;
  }

  /** Internal helper used only by trusted local bridge / test harness for out-of-band pairing. */
  get_challenge_token_internal(request_id: string): string | undefined {
    this.purge_expired();
    return this.pending_challenges.get(request_id)?.session_token;
  }

  /** Immediately revoke one grant or all active grants (scoped to caller companion when provided). */
  async end_user_browser_session(
    grant_id?: string,
    caller?: UserSessionCallerIdentity,
  ): Promise<EndUserBrowserSessionResult> {
    this.purge_expired();
    const now = this.clock();
    const revoked_grant_ids: string[] = [];
    const detached_tab_ids = new Set<number>();
    const detached_tab_handles = new Set<string>();
    let cleared_pending_requests = 0;
    const caller_cid = caller?.companion_id;
    const caller_agent = caller?.agent_id;

    if (grant_id) {
      const grant = this.active_grants.get(grant_id);
      if (grant) {
        if (caller_cid && grant.companion_id && !constant_time_equal(caller_cid, grant.companion_id)) {
          throw new UserBrowserSessionError(
            "grant_owner_mismatch",
            "Refusing to revoke user-browser session grant owned by another companion.",
          );
        }
        if (grant.agent_id && (caller !== undefined || Boolean(grant.companion_id)) && (!caller_agent || !constant_time_equal(caller_agent, grant.agent_id))) {
          throw new UserBrowserSessionError(
            "grant_owner_mismatch",
            "Refusing to revoke user-browser session grant owned by another agent.",
          );
        }
        grant.revoked_at = now;
        this.active_grants.delete(grant_id);
        this.grant_tokens.delete(grant_id);
        revoked_grant_ids.push(grant_id);
        for (const tab_id of grant.tab_ids) {
          detached_tab_ids.add(tab_id);
          const entry = this.tab_grants.get(tab_id);
          if (entry?.grant_id === grant_id) {
            detached_tab_handles.add(entry.tab_handle);
            this.tab_grants.delete(tab_id);
            this.handle_grants.delete(entry.tab_handle);
          }
        }
        for (const tab_handle of grant.tab_handles) {
          detached_tab_handles.add(tab_handle);
          if (this.handle_grants.get(tab_handle)?.grant_id === grant_id) {
            this.handle_grants.delete(tab_handle);
          }
        }
      }
    } else if (caller_cid) {
      // AG-INC-049: When a companion revokes without a grant_id, only revoke its own grants & pending challenges
      // (and when caller_agent is supplied or grant has agent_id, enforce matching agent_id).
      for (const [id, grant] of [...this.active_grants.entries()]) {
        if (!grant.companion_id || !constant_time_equal(caller_cid, grant.companion_id)) continue;
        if (grant.agent_id && (!caller_agent || !constant_time_equal(caller_agent, grant.agent_id))) continue;
        grant.revoked_at = now;
        this.active_grants.delete(id);
        this.grant_tokens.delete(id);
        revoked_grant_ids.push(id);
        for (const tab_id of grant.tab_ids) {
          detached_tab_ids.add(tab_id);
          const entry = this.tab_grants.get(tab_id);
          if (entry?.grant_id === id) {
            detached_tab_handles.add(entry.tab_handle);
            this.tab_grants.delete(tab_id);
            this.handle_grants.delete(entry.tab_handle);
          }
        }
        for (const tab_handle of grant.tab_handles) {
          detached_tab_handles.add(tab_handle);
          if (this.handle_grants.get(tab_handle)?.grant_id === id) {
            this.handle_grants.delete(tab_handle);
          }
        }
      }
      for (const [req_id, challenge] of [...this.pending_challenges.entries()]) {
        if (!challenge.companion_id || !constant_time_equal(caller_cid, challenge.companion_id)) continue;
        if (challenge.agent_id && (!caller_agent || !constant_time_equal(caller_agent, challenge.agent_id))) continue;
        this.pending_challenges.delete(req_id);
        cleared_pending_requests += 1;
        this.notify_approval_waiters(req_id, challenge.companion_id, {
          ok: false,
          status: "denied",
          request_id: req_id,
        }, challenge.agent_id);
      }
    } else {
      for (const [id, grant] of this.active_grants.entries()) {
        grant.revoked_at = now;
        revoked_grant_ids.push(id);
        for (const tab_id of grant.tab_ids) {
          detached_tab_ids.add(tab_id);
        }
        for (const tab_handle of grant.tab_handles) {
          detached_tab_handles.add(tab_handle);
        }
      }
      this.active_grants.clear();
      this.tab_grants.clear();
      this.handle_grants.clear();
      this.grant_tokens.clear();
      cleared_pending_requests = this.pending_challenges.size;
      for (const [req_id, challenge] of this.pending_challenges.entries()) {
        this.notify_approval_waiters(req_id, challenge.companion_id, {
          ok: false,
          status: "denied",
          request_id: req_id,
        }, challenge.agent_id);
      }
      this.pending_challenges.clear();
    }

    if (this.bridge) {
      for (const tab_id of detached_tab_ids) {
        await Promise.resolve(this.bridge.detach_tab(tab_id)).catch(() => {});
      }
    }

    const handles = [...detached_tab_handles];
    return {
      ok: true,
      revoked_grant_ids,
      detached_tab_handles: handles,
      detached_tab_count: detached_tab_ids.size,
      cleared_pending_requests,
    };
  }

  /**
   * M2: Permanent revoke on tabs.onRemoved, tabs.onReplaced, debugger.onDetach, or H2 origin violation.
   */
  handle_tab_revoked(tab_id: number): string[] {
    this.purge_expired();
    const now = this.clock();
    const affected_grants: string[] = [];

    const entry = this.tab_grants.get(tab_id);
    if (entry) {
      entry.revoked_at = now;
      this.tab_grants.delete(tab_id);
      this.handle_grants.delete(entry.tab_handle);
    }

    for (const [grant_id, grant] of this.active_grants.entries()) {
      if (!grant.tab_ids.includes(tab_id)) continue;
      grant.tab_ids = grant.tab_ids.filter((id) => id !== tab_id);
      delete grant.tab_origins[tab_id];
      if (entry && entry.grant_id === grant_id) {
        grant.tab_handles = grant.tab_handles.filter((h) => h !== entry.tab_handle);
        delete grant.tab_handle_origins[entry.tab_handle];
      }
      affected_grants.push(grant_id);
      if (grant.tab_ids.length === 0) {
        grant.revoked_at = now;
        this.active_grants.delete(grant_id);
        this.grant_tokens.delete(grant_id);
      }
    }

    if (this.bridge && (entry || affected_grants.length > 0)) {
      void Promise.resolve(this.bridge.detach_tab(tab_id)).catch(() => {});
    }
    return affected_grants;
  }

  /** M2: Permanent revoke on tabs.onReplaced (neither old nor replacement tab inherits grant). */
  handle_tab_replaced(removed_tab_id: number, _added_tab_id: number): string[] {
    return this.handle_tab_revoked(removed_tab_id);
  }

  /**
   * H2: Check navigation URL against granted_origin.
   * If the tab navigated to a different origin, an internal scheme, or a denied site,
   * auto-revoke and detach chrome.debugger immediately.
   */
  handle_tab_navigation(tab_id: number, new_url: string): { allowed: boolean; reason?: string } {
    this.purge_expired();
    const entry = this.tab_grants.get(tab_id);
    if (!entry) return { allowed: false, reason: "tab_not_granted" };

    const origin_res = extract_allowed_origin(new_url);
    if (!origin_res.ok) {
      this.handle_tab_revoked(tab_id);
      return { allowed: false, reason: origin_res.reason };
    }
    if (is_site_denied(new_url, this.deny_sites)) {
      this.handle_tab_revoked(tab_id);
      return { allowed: false, reason: "site_denied_by_policy" };
    }
    if (origin_res.origin !== entry.granted_origin) {
      this.handle_tab_revoked(tab_id);
      return { allowed: false, reason: "origin_changed_auto_revoked" };
    }
    return { allowed: true };
  }

  /** AG-INC-049 (Finding 4): Enforce that the authenticated caller matches the grant's owning companion and agent. */
  private assert_caller_owns_entry(entry: TabGrantEntry, caller?: UserSessionCallerIdentity, require_agent = false): void {
    if (entry.companion_id) {
      if (!caller?.companion_id || !constant_time_equal(caller.companion_id, entry.companion_id)) {
        throw new UserBrowserSessionError(
          "grant_owner_mismatch",
          "Refusing command: caller companion does not own this user-browser session grant.",
        );
      }
    }
    if (entry.agent_id && (require_agent || caller !== undefined || Boolean(entry.companion_id))) {
      if (!caller?.agent_id || !constant_time_equal(caller.agent_id, entry.agent_id)) {
        throw new UserBrowserSessionError(
          "grant_owner_mismatch",
          "Refusing command: caller agent does not match the approved user-browser session grant.",
        );
      }
    }
    if (caller?.grant_id && entry.grant_id !== caller.grant_id) {
      throw new UserBrowserSessionError(
        "tab_not_granted",
        "Refusing command: tab is not in the specified active grant.",
      );
    }
  }

  /** AG-INC-049: Resolve an opaque tab handle (utab_...) and verify expiry + caller ownership. */
  resolve_tab_handle(tab_handle: string, caller?: UserSessionCallerIdentity): TabGrantEntry {
    this.purge_expired();
    if (!is_opaque_tab_handle(tab_handle)) {
      throw new UserBrowserSessionError(
        "opaque_tab_handle_required",
        "Refusing command: a valid opaque tab_handle (utab_...) is required.",
      );
    }
    const now = this.clock();
    const entry = this.handle_grants.get(tab_handle);
    if (!entry || entry.revoked_at !== undefined || !(now < entry.expires_at)) {
      if (entry) this.handle_tab_revoked(entry.tab_id);
      throw new UserBrowserSessionError(
        "tab_not_granted",
        "Refusing command: tab handle is not covered by any active user-browser session grant.",
      );
    }
    this.assert_caller_owns_entry(entry, caller, true);
    return entry;
  }

  /** Fail-closed strict tabId allowlist + expiry + caller ownership check (M2, M3, AG-INC-049). */
  assert_tab_granted(tab_id: number, grant_id?: string, caller?: UserSessionCallerIdentity): TabGrantEntry {
    this.purge_expired();
    if (!Number.isInteger(tab_id) || tab_id <= 0) {
      throw new UserBrowserSessionError("invalid_tab_id", "Refusing command: invalid user-browser tab_id.");
    }

    const now = this.clock();
    const entry = this.tab_grants.get(tab_id);
    if (!entry || entry.revoked_at !== undefined || !(now < entry.expires_at)) {
      if (entry) this.handle_tab_revoked(tab_id);
      throw new UserBrowserSessionError(
        "tab_not_granted",
        `Refusing command: tab ${tab_id} is not covered by any active user-browser session grant.`,
      );
    }

    if (grant_id && entry.grant_id !== grant_id) {
      throw new UserBrowserSessionError(
        "tab_not_granted",
        `Refusing command: tab ${tab_id} is not in active grant ${grant_id}.`,
      );
    }

    this.assert_caller_owns_entry(entry, caller);
    return entry;
  }

  /**
   * H2 + H5: Enforce origin-lock, internal-scheme block, --deny-sites, and BCM's existing
   * privacy-lock detector on a granted user-browser tab before any action. Fails closed.
   */
  async check_privacy_lock_for_granted_tab(
    tab_id: number,
    action: string,
    url_hint?: string,
    caller?: UserSessionCallerIdentity,
  ): Promise<void> {
    const entry = this.assert_tab_granted(tab_id, undefined, caller);
    if (!this.bridge) {
      throw new UserBrowserSessionError("bridge_disconnected", "User-browser session bridge is not connected.");
    }

    const tab_label = `user-tab-${tab_id}`;
    const current_url = url_hint ?? (this.bridge.get_tab_url ? await this.bridge.get_tab_url(tab_id) : undefined);

    // H2 + H5: Verify current URL still matches granted_origin and is not internal or denied.
    if (current_url !== undefined) {
      const nav_check = this.handle_tab_navigation(tab_id, current_url);
      if (!nav_check.allowed) {
        throw new UserBrowserSessionError(
          nav_check.reason ?? "origin_changed_auto_revoked",
          `Grant revoked for tab ${tab_id}: navigation left granted origin ${entry.granted_origin} (${nav_check.reason}).`,
        );
      }
    }

    const url_reason = detectSensitiveUrl(current_url);
    if (url_reason) {
      throw user_browser_stand_off(tab_label, url_reason, action);
    }

    let eval_result: PrivacyCheckEvalResult | null = null;
    try {
      // H1: privacy check is a fixed internal named operation, never an agent-supplied expression.
      if (!this.bridge.run_named_operation) {
        throw new UserBrowserSessionError("named_operation_unsupported", "Bridge does not support fixed named operations.");
      }
      const raw = await this.bridge.run_named_operation(tab_id, "privacy_check");
      const wrapped = raw as { result?: { value?: PrivacyCheckEvalResult } } | PrivacyCheckEvalResult | null;
      if (wrapped && typeof wrapped === "object" && "result" in wrapped && wrapped.result && typeof wrapped.result === "object") {
        eval_result = (wrapped.result.value as PrivacyCheckEvalResult | undefined) ?? null;
      } else {
        eval_result = (wrapped as PrivacyCheckEvalResult | null) ?? null;
      }
    } catch {
      throw new PrivacyStandOffError(tab_label, "auth-url", action);
    }

    if (eval_result?.reason) {
      throw user_browser_stand_off(tab_label, eval_result.reason, action);
    }
    if (Array.isArray(eval_result?.crossOriginFrames)) {
      for (const frame_url of eval_result.crossOriginFrames) {
        const frame_reason = detectSensitiveUrl(frame_url);
        if (frame_reason) {
          throw user_browser_stand_off(tab_label, frame_reason, action);
        }
      }
    }
  }

  /**
   * Execute an allowlisted CDP command on a granted user-browser tab.
   * Enforces: M3 fail-closed expiry + M2 strict tabId Map + H1 static CDP allowlist + H2 origin-lock + H5 privacy lock.
   */
  async execute_on_granted_tab(
    tab_id: number,
    action: string,
    cdp_method: string,
    cdp_params?: Record<string, unknown>,
    url_hint?: string,
    caller?: UserSessionCallerIdentity,
  ): Promise<unknown> {
    this.assert_tab_granted(tab_id, undefined, caller);
    const cdp_check = validate_cdp_command(cdp_method, cdp_params);
    if (!cdp_check.ok) {
      throw new UserBrowserSessionError(cdp_check.code, cdp_check.message);
    }
    if (!this.bridge) {
      throw new UserBrowserSessionError("bridge_disconnected", "User-browser session bridge is not connected.");
    }
    await this.check_privacy_lock_for_granted_tab(tab_id, action, url_hint, caller);
    return this.bridge.send_cdp_command(tab_id, cdp_method, cdp_params);
  }

  /** AG-INC-049: Execute an allowlisted CDP command via an opaque tab handle, bound to caller identity. */
  async execute_on_granted_handle(
    tab_handle: string,
    action: string,
    cdp_method: string,
    cdp_params?: Record<string, unknown>,
    caller?: UserSessionCallerIdentity,
  ): Promise<unknown> {
    const entry = this.resolve_tab_handle(tab_handle, caller);
    return this.execute_on_granted_tab(entry.tab_id, action, cdp_method, cdp_params, undefined, caller);
  }

  /**
   * H1: Run a named, fixed read operation on a granted user tab through the same grant / origin /
   * privacy / deny-sites gate as execute_on_granted_tab. Rejects arbitrary expressions and context selectors.
   */
  async run_named_read_on_granted_tab(
    tab_id: number,
    operation: string,
    extra_args?: Record<string, unknown>,
    caller?: UserSessionCallerIdentity,
  ): Promise<unknown> {
    this.assert_tab_granted(tab_id, undefined, caller);
    if (!NAMED_USER_TAB_READ_OPERATIONS.has(operation)) {
      throw new UserBrowserSessionError("named_operation_not_allowed", `Refusing unknown user-tab operation "${operation}".`);
    }
    if (extra_args) {
      for (const forbidden of ["expression", "script", "function", "contextId", "uniqueContextId", "params"]) {
        if (forbidden in extra_args) {
          throw new UserBrowserSessionError("named_operation_argument_not_allowed", `Refusing argument "${forbidden}" on named user-tab operation.`);
        }
      }
    }
    if (!this.bridge) {
      throw new UserBrowserSessionError("bridge_disconnected", "User-browser session bridge is not connected.");
    }
    if (!this.bridge.run_named_operation) {
      throw new UserBrowserSessionError("named_operation_unsupported", "Bridge does not support fixed named operations.");
    }
    await this.check_privacy_lock_for_granted_tab(tab_id, operation, undefined, caller);
    return this.bridge.run_named_operation(tab_id, operation);
  }

  /** AG-INC-049: Run a named read operation via an opaque tab handle, bound to caller identity. */
  async run_named_read_on_granted_handle(
    tab_handle: string,
    operation: string,
    extra_args?: Record<string, unknown>,
    caller?: UserSessionCallerIdentity,
  ): Promise<unknown> {
    const entry = this.resolve_tab_handle(tab_handle, caller);
    return this.run_named_read_on_granted_tab(entry.tab_id, operation, extra_args, caller);
  }

  get_deny_sites(): string[] {
    return [...this.deny_sites];
  }

  /** Sanitized status view for browser_status (scoped to caller companion when provided). NEVER exposes session_token. */
  get_status(
    caller?: UserSessionCallerIdentity,
    options?: { include_raw_tab_ids?: boolean },
  ): UserBrowserSessionStatus {
    this.purge_expired();
    const caller_cid = caller?.companion_id;
    const include_raw_tab_ids = options?.include_raw_tab_ids !== false;

    const grants = [...this.active_grants.values()].filter((g) => {
      if (!caller_cid) return true;
      return Boolean(g.companion_id && constant_time_equal(caller_cid, g.companion_id));
    });
    const primary_grant = grants[0] ?? null;

    const matching_entries = [...this.tab_grants.values()].filter((e) => {
      if (!caller_cid) return true;
      return Boolean(e.companion_id && constant_time_equal(caller_cid, e.companion_id));
    });
    const all_tab_ids = include_raw_tab_ids ? matching_entries.map((e) => e.tab_id) : [];
    const all_tab_handles = matching_entries.map((e) => e.tab_handle);
    const granted_tabs: GrantedTabHandleInfo[] = matching_entries.map((e) => ({
      tab_handle: e.tab_handle,
      origin: e.granted_origin,
    }));

    const pending_list = [...this.pending_challenges.values()].filter((c) => {
      if (!caller_cid) return true;
      return Boolean(c.companion_id && constant_time_equal(caller_cid, c.companion_id));
    });
    const latest_pending = pending_list.length > 0 ? pending_list[pending_list.length - 1] : null;

    return {
      active: primary_grant !== null && matching_entries.length > 0,
      default_mode: "isolated_companion",
      grant_id: primary_grant ? primary_grant.grant_id : null,
      agent_id: primary_grant ? primary_grant.agent_id : null,
      scope: primary_grant ? primary_grant.scope : null,
      granted_tab_count: matching_entries.length,
      granted_tab_ids: all_tab_ids,
      granted_tab_handles: all_tab_handles,
      granted_tabs,
      expires_at: primary_grant ? new Date(primary_grant.expires_at).toISOString() : null,
      transport: primary_grant ? primary_grant.transport : null,
      pending_request_id: latest_pending ? latest_pending.request_id : null,
      pending_expires_at: latest_pending ? new Date(latest_pending.expires_at).toISOString() : null,
    };
  }
}

export interface LocalLoopbackBridgeOptions {
  manager: UserBrowserSessionManager;
  pinned_extension_id: string;
}

/**
 * H4: Opt-in local loopback fallback bridge.
 * Binds strictly to 127.0.0.1 on an ephemeral port and enforces:
 *   1. Strict Host header matching 127.0.0.1:<bound_port> (anti DNS-rebinding).
 *   2. Strict Origin === chrome-extension://<pinned_extension_id> (rejects web origins, missing, other extensions).
 *   3. Rejects Sec-Fetch-Site: cross-site (and any non-none/same-origin cross-context fetch).
 *   4. 256-bit Bearer token in Authorization header only (actively rejects query-string tokens).
 *   5. NEVER emits Access-Control-Allow-Origin: *.
 */
export class LocalLoopbackSessionBridge {
  private readonly manager: UserBrowserSessionManager;
  private readonly allowed_extension_ids: ReadonlySet<string>;
  private server: http.Server | null = null;
  private bound_port: number | null = null;

  constructor(options: LocalLoopbackBridgeOptions) {
    if (!/^[a-p]{32}$/.test(options.pinned_extension_id)) {
      throw new Error("LocalLoopbackSessionBridge requires a valid 32-char pinned_extension_id.");
    }
    this.manager = options.manager;
    this.allowed_extension_ids = new Set([options.pinned_extension_id]);
  }

  async start(): Promise<{ host: "127.0.0.1"; port: number }> {
    if (this.server && this.bound_port !== null) {
      return { host: "127.0.0.1", port: this.bound_port };
    }
    const server = http.createServer((req, res) => {
      void this.handle_request(req, res);
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    this.server = server;
    this.bound_port = addr.port;
    return { host: "127.0.0.1", port: addr.port };
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    this.bound_port = null;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }

  private async handle_request(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    // H4: Strict Host header check (prevent DNS rebinding).
    const expected_host = `127.0.0.1:${this.bound_port}`;
    const host_header = typeof req.headers.host === "string" ? req.headers.host.trim().toLowerCase() : "";
    if (host_header !== expected_host) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "invalid_host_header" }));
      return;
    }

    // H4: Reject Sec-Fetch-Site: cross-site (and anything except absent / none / same-origin).
    const sec_fetch_site =
      typeof req.headers["sec-fetch-site"] === "string" ? req.headers["sec-fetch-site"].trim().toLowerCase() : "";
    if (sec_fetch_site && sec_fetch_site !== "none" && sec_fetch_site !== "same-origin") {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "cross_site_fetch_forbidden" }));
      return;
    }

    // H4: Strict Origin === chrome-extension://<pinned-id>.
    const origin_header = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
    const origin_check = validate_extension_origin(origin_header, this.allowed_extension_ids);
    if (!origin_check.valid) {
      res.writeHead(403, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: origin_check.reason ?? "forbidden_origin" }));
      return;
    }

    // H4: Reject any token passed in URL query string (must use Bearer header only).
    const req_url = new URL(req.url ?? "/", `http://${expected_host}`);
    if (req_url.searchParams.has("token") || req_url.searchParams.has("session_token")) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "query_token_forbidden" }));
      return;
    }

    const auth_header = typeof req.headers.authorization === "string" ? req.headers.authorization : "";
    const token_header = auth_header.startsWith("Bearer ") ? auth_header.slice("Bearer ".length).trim() : "";

    if (!this.manager.verify_session_token(token_header)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "unauthorized_session_token" }));
      return;
    }

    const pathname = req_url.pathname;

    if (req.method === "GET" && pathname === "/status") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true, status: this.manager.get_status() }));
      return;
    }

    if (req.method === "POST" && (pathname === "/approve" || pathname === "/deny" || pathname === "/revoke")) {
      const body_text = await read_bounded_body(req, 65_536);
      let payload: Record<string, unknown>;
      try {
        payload = body_text ? (JSON.parse(body_text) as Record<string, unknown>) : {};
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: "invalid_json" }));
        return;
      }

      if (pathname === "/approve") {
        const result = await this.manager.approve_challenge_from_extension({
          request_id: String(payload.request_id ?? ""),
          confirmation_code: String(payload.confirmation_code ?? ""),
          tab_ids: Array.isArray(payload.tab_ids) ? (payload.tab_ids as number[]) : undefined,
          tabs: Array.isArray(payload.tabs) ? (payload.tabs as ApprovedTabDescriptor[]) : undefined,
          user_clicked_accept: payload.user_clicked_accept === true,
          session_token: token_header,
          require_token: true,
        });
        res.writeHead(result.ok ? 200 : 400, { "content-type": "application/json" });
        res.end(JSON.stringify(result));
        return;
      }

      if (pathname === "/deny") {
        const denied = this.manager.deny_challenge_from_extension(String(payload.request_id ?? ""));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, denied }));
        return;
      }

      const revoked = await this.manager.end_user_browser_session(
        typeof payload.grant_id === "string" ? payload.grant_id : undefined,
      );
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(revoked));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: false, error: "not_found" }));
  }
}

function read_bounded_body(req: http.IncomingMessage, max_bytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > max_bytes) {
        req.destroy();
        reject(new Error("request_body_too_large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * H5: Parse --deny-sites / BCM_DENY_SITES style lists (comma-separated, unioned) for the user-browser
 * session managers in both the MCP server and the --native-host process.
 */
export function parse_deny_sites_list(values: ReadonlyArray<string | undefined>): string[] {
  const out: string[] = [];
  for (const value of values) {
    if (!value) continue;
    for (const part of value.split(",")) {
      const rule = canonical_deny_rule(part);
      if (rule && !out.includes(rule)) out.push(rule);
    }
  }
  return out;
}

/** Collect configured deny-sites from CLI argv (--deny-sites/--deny-site, repeatable, --deny-sites=x) and env. */
export function resolve_configured_deny_sites(
  argv: ReadonlyArray<string> = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  const raw: Array<string | undefined> = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--deny-sites" || arg === "--deny-site") {
      raw.push(argv[i + 1]);
      i++;
    } else if (arg.startsWith("--deny-sites=") || arg.startsWith("--deny-site=")) {
      raw.push(arg.slice(arg.indexOf("=") + 1));
    }
  }
  raw.push(env.BCM_DENY_SITES, env.BROWSER_COMPANION_DENY_SITES);
  return parse_deny_sites_list(raw);
}
