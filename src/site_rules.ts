/**
 * AG-CR-110: Per-site allow and deny lists (startup-fixed, immutable).
 *
 * One shared parser and matcher used across companion browsers (Chromium CDP,
 * Firefox WebDriver BiDi) and opt-in user-browser sessions.
 *
 * Rules are parsed and deeply frozen at startup. No MCP tool may add, edit, or
 * clear them. Deny always takes precedence over allow and covers subdomains.
 * Allow rules scope document navigations (top-level and subframe documents).
 * Origin rules (http://host[:port], https://host[:port]) are supported in both
 * allow and deny lists. When rules are active, malformed URLs and non-http(s)
 * schemes (other than about:blank) fail closed for navigations.
 */

import psl from "psl";

export interface SiteRules {
  readonly allow: readonly string[];
  readonly deny: readonly string[];
  readonly active: boolean;
}

export interface SiteRuleDecision {
  readonly allowed: boolean;
  readonly url: string;
  readonly host?: string;
  readonly matched_rule?: string;
  readonly reason: string;
}

export interface SubframeRuleReport {
  readonly url: string;
  readonly host?: string;
  readonly frame_id?: string;
  readonly matched_rule?: string;
  readonly reason: string;
}

const ALLOWED_RULE_SCHEMES = new Set(["http:", "https:"]);
const SUBRESOURCE_NETWORK_SCHEMES = new Set(["http:", "https:", "ws:", "wss:"]);
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export const EMPTY_SITE_RULES: SiteRules = Object.freeze({
  allow: Object.freeze([] as string[]),
  deny: Object.freeze([] as string[]),
  active: false,
});

function strip_trailing_dots(host: string): string {
  return host.replace(/\.+$/, "");
}

function is_ipv6_literal(value: string): boolean {
  if (value.startsWith("[") && value.endsWith("]")) {
    return value.slice(1, -1).includes(":");
  }
  // Unbracketed literals never contain dots unless they are IPv4-mapped with a dotted quad.
  return value.includes(":") && (/^[0-9a-f:]+$/i.test(value) || /^[0-9a-f:]*:[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/i.test(value));
}

function is_ip_host(normalized_host: string): boolean {
  return IPV4_RE.test(normalized_host) || (normalized_host.startsWith("[") && normalized_host.endsWith("]"));
}

/**
 * Canonicalize an IPv4-mapped IPv6 literal ("[::ffff:7f00:1]" or "[::ffff:127.0.0.1]") to dotted-quad
 * IPv4 so a deny rule for "127.0.0.1" cannot be bypassed through the mapped form. Other hosts pass through.
 */
function canonicalize_mapped_ipv4(host: string): string {
  const m = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/.exec(host);
  if (!m) return host;
  const high = parseInt(m[1], 16);
  const low = parseInt(m[2], 16);
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

/**
 * Reject wildcards over any bare TLD or Public Suffix List entry (e.g. *.com, *.co.uk, *.github.io).
 */
function is_bare_tld_wildcard_suffix(normalized_suffix: string): boolean {
  if (!normalized_suffix.includes(".")) return true;
  const parsed = psl.parse(normalized_suffix);
  if ("error" in parsed) return true;
  return !parsed.domain;
}

/**
 * Normalize a hostname (lowercase, punycode/IDN via URL, no trailing dot, IPv4-mapped IPv6 canonicalized).
 * Returns undefined if the hostname is empty or invalid.
 */
export function normalize_hostname(raw_host: string): string | undefined {
  const trimmed = raw_host.trim().toLowerCase();
  if (!trimmed) return undefined;
  const candidate = trimmed.includes(":") && !trimmed.startsWith("[") ? `[${trimmed}]` : trimmed;
  try {
    const parsed = new URL(`http://${candidate}`);
    const host = canonicalize_mapped_ipv4(strip_trailing_dots(parsed.hostname.toLowerCase()));
    return host || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Compute canonical http(s) origin for a parsed URL, mapping ws: -> http: and wss: -> https:
 * and canonicalizing IPv4-mapped IPv6 hosts.
 */
function canonical_origin_from_url(parsed: URL): string | undefined {
  const proto =
    parsed.protocol === "ws:" ? "http:" :
    parsed.protocol === "wss:" ? "https:" :
    parsed.protocol;
  if (!ALLOWED_RULE_SCHEMES.has(proto)) return undefined;
  const host = normalize_hostname(parsed.hostname);
  if (!host) return undefined;
  const default_port = proto === "http:" ? "80" : "443";
  const port = parsed.port && parsed.port !== default_port ? `:${parsed.port}` : "";
  return `${proto}//${host}${port}`;
}

/**
 * Redact a URL before returning it in blocked responses or logs so query parameters,
 * fragments, and embedded credentials are never leaked.
 */
export function redact_site_url(raw_url: string): string {
  const trimmed = typeof raw_url === "string" ? raw_url.trim() : "";
  if (!trimmed) return "";
  if (trimmed === "about:blank") return "about:blank";
  try {
    const parsed = new URL(trimmed);
    if (SUBRESOURCE_NETWORK_SCHEMES.has(parsed.protocol)) {
      const host = normalize_hostname(parsed.hostname) ?? parsed.hostname.toLowerCase();
      const port = parsed.port ? `:${parsed.port}` : "";
      const path = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "/";
      return `${parsed.protocol}//${host}${port}${path}`;
    }
    return `${parsed.protocol}[redacted]`;
  } catch {
    return "[invalid-url]";
  }
}

function is_origin_pattern(pattern: string): boolean {
  return pattern.startsWith("http://") || pattern.startsWith("https://");
}

/**
 * Validate and normalize a single site rule pattern:
 * - domain or IP: "example.com", "localhost", "127.0.0.1", "[::1]"
 * - subdomain wildcard: "*.example.com" (rejects public suffixes like *.com, *.co.uk, *.github.io)
 * - exact origin: "https://example.com", "http://localhost:8080"
 * Fails closed at startup on paths, queries, fragments, credentials, non-http(s) schemes, or invalid hosts.
 */
export function normalize_site_pattern(raw: string, source_name = "site rule"): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new Error(`Invalid ${source_name}: empty site pattern`);
  }
  if (/\s/.test(trimmed)) {
    throw new Error(`Invalid ${source_name} "${raw}": whitespace is not allowed in a site pattern`);
  }

  // Exact origin rule: http://host[:port] or https://host[:port] (optional trailing slash only).
  if (trimmed.includes("://")) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`Invalid ${source_name} "${raw}": malformed origin`);
    }
    if (!ALLOWED_RULE_SCHEMES.has(parsed.protocol)) {
      throw new Error(`Invalid ${source_name} "${raw}": origin rules must use http:// or https://`);
    }
    if (parsed.username || parsed.password) {
      throw new Error(`Invalid ${source_name} "${raw}": credentials are not allowed in origin rules`);
    }
    if (parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/")) {
      throw new Error(`Invalid ${source_name} "${raw}": paths, queries, and fragments are not allowed in origin rules`);
    }
    if (parsed.hostname.includes("*")) {
      throw new Error(`Invalid ${source_name} "${raw}": wildcards cannot be combined with origin rules`);
    }
    const origin = canonical_origin_from_url(parsed);
    if (!origin) {
      throw new Error(`Invalid ${source_name} "${raw}": invalid origin host`);
    }
    return origin;
  }

  if (/[/?#@]/.test(trimmed)) {
    throw new Error(`Invalid ${source_name} "${raw}": specify a domain, IP, or http(s):// origin without path, query, or credentials`);
  }

  let wildcard = false;
  let host_part = trimmed;
  if (trimmed.startsWith("*.")) {
    wildcard = true;
    host_part = trimmed.slice(2);
  }
  if (!host_part || host_part.includes("*")) {
    throw new Error(`Invalid ${source_name} "${raw}": only a leading "*." wildcard is supported (e.g. *.example.com)`);
  }

  const ipv6 = is_ipv6_literal(host_part);
  if (wildcard && (ipv6 || IPV4_RE.test(strip_trailing_dots(host_part)))) {
    throw new Error(`Invalid ${source_name} "${raw}": wildcards cannot be used with IP addresses`);
  }
  if (!ipv6 && host_part.includes(":")) {
    throw new Error(`Invalid ${source_name} "${raw}": ports are only allowed in http(s):// origin rules`);
  }

  const cleaned_part = ipv6 ? host_part : strip_trailing_dots(host_part);
  if (!cleaned_part) {
    throw new Error(`Invalid ${source_name} "${raw}": domain cannot be empty`);
  }
  const normalized = normalize_hostname(cleaned_part);
  if (!normalized) {
    throw new Error(`Invalid ${source_name} "${raw}": invalid domain or IP address`);
  }
  if (wildcard && is_bare_tld_wildcard_suffix(normalized)) {
    throw new Error(`Invalid ${source_name} "${raw}": wildcards over a public suffix are too broad (e.g. *.com, *.co.uk, *.github.io)`);
  }
  return wildcard ? `*.${normalized}` : normalized;
}

/**
 * Parse a comma-separated string or array of strings into a frozen, deduplicated
 * list of normalized site patterns.
 */
export function parse_site_rule_list(
  raw: string | readonly string[] | undefined,
  source_name: string,
  opts: { allow_empty?: boolean } = {},
): readonly string[] {
  if (raw === undefined) return Object.freeze([]);
  const chunks = typeof raw === "string" ? [raw] : [...raw];
  const tokens: string[] = [];
  for (const chunk of chunks) {
    const parts = chunk.split(",");
    for (const part of parts) {
      const t = part.trim();
      if (t) {
        tokens.push(t);
      } else if (!opts.allow_empty && chunk.trim() === "") {
        throw new Error(`Invalid ${source_name}: empty value is not allowed`);
      }
    }
  }
  if (tokens.length === 0) {
    if (opts.allow_empty) return Object.freeze([]);
    throw new Error(`Invalid ${source_name}: specify one or more comma-separated domains or origins (e.g. example.com,*.example.org)`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const token of tokens) {
    const normalized = normalize_site_pattern(token, source_name);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return Object.freeze(out);
}

/**
 * Build an immutable, deeply frozen SiteRules object from raw allow/deny inputs.
 * Empty string or comma-only inputs fail closed instead of silently disabling rules.
 */
export function create_site_rules(input?: {
  allow?: string | readonly string[];
  deny?: string | readonly string[];
}): SiteRules {
  if (!input) return EMPTY_SITE_RULES;
  const allow_empty_ok = Array.isArray(input.allow) && input.allow.length === 0;
  const deny_empty_ok = Array.isArray(input.deny) && input.deny.length === 0;
  const allow = parse_site_rule_list(input.allow, "allow site rule", { allow_empty: allow_empty_ok });
  const deny = parse_site_rule_list(input.deny, "deny site rule", { allow_empty: deny_empty_ok });
  if (allow.length === 0 && deny.length === 0) return EMPTY_SITE_RULES;
  return Object.freeze({
    allow,
    deny,
    active: true,
  });
}

/**
 * Return a defensive mutable snapshot of active rules for browser_status.
 */
export function format_site_rules_status(rules: SiteRules | undefined): {
  allow: string[];
  deny: string[];
  active: boolean;
} {
  const effective = rules ?? EMPTY_SITE_RULES;
  return {
    allow: [...effective.allow],
    deny: [...effective.deny],
    active: effective.active,
  };
}

/**
 * Match a normalized hostname against a normalized host or wildcard pattern.
 * - With include_subdomains = false (allow rules): "example.com" matches only "example.com";
 *   "*.example.com" matches subdomains ("a.example.com"), not the apex.
 * - With include_subdomains = true (deny rules): "example.com" matches "example.com" AND its
 *   subdomains ("a.example.com") for non-IP hostnames; "*.example.com" matches subdomains.
 */
export function match_site_pattern(
  host: string,
  pattern: string,
  opts: { include_subdomains?: boolean } = {},
): boolean {
  if (is_origin_pattern(pattern)) return false;
  const norm_host = normalize_hostname(host);
  if (!norm_host) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return norm_host.endsWith(`.${suffix}`);
  }
  if (norm_host === pattern) return true;
  if (opts.include_subdomains && !is_ip_host(pattern)) {
    return norm_host.endsWith(`.${pattern}`);
  }
  return false;
}

function match_rule_against_url(
  host: string,
  origin: string | undefined,
  pattern: string,
  opts: { include_subdomains?: boolean } = {},
): boolean {
  if (is_origin_pattern(pattern)) {
    return Boolean(origin && origin === pattern);
  }
  return match_site_pattern(host, pattern, opts);
}

/**
 * Evaluate a navigation URL against active site rules.
 * - Deny always takes precedence over allow and covers subdomains.
 * - Fails closed on malformed URLs and non-http(s) schemes (except about:blank) when rules are active.
 * - Returned decision.url is redacted (credentials, query, and fragment stripped).
 */
export function evaluate_site_url(raw_url: string, rules: SiteRules | undefined): SiteRuleDecision {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active) {
    return { allowed: true, url: redact_site_url(raw_url), reason: "No site rules active." };
  }
  const trimmed = typeof raw_url === "string" ? raw_url.trim() : "";
  if (!trimmed) {
    return { allowed: false, url: "", reason: "Blocked by site rules: URL is empty or malformed." };
  }
  if (trimmed === "about:blank") {
    return { allowed: true, url: "about:blank", reason: "Internal blank page." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, url: "[invalid-url]", reason: "Blocked by site rules: malformed URL." };
  }
  const safe_url = redact_site_url(parsed.href);
  if (!ALLOWED_RULE_SCHEMES.has(parsed.protocol)) {
    return {
      allowed: false,
      url: safe_url,
      reason: `Blocked by site rules: scheme "${parsed.protocol}" is not allowed while site rules are active.`,
    };
  }
  const host = normalize_hostname(parsed.hostname);
  if (!host) {
    return { allowed: false, url: safe_url, reason: "Blocked by site rules: URL has no valid host." };
  }
  const origin = canonical_origin_from_url(parsed);
  for (const pattern of effective.deny) {
    if (match_rule_against_url(host, origin, pattern, { include_subdomains: true })) {
      return {
        allowed: false,
        url: safe_url,
        host,
        matched_rule: pattern,
        reason: `Blocked by site deny rule "${pattern}" for host "${host}".`,
      };
    }
  }
  if (effective.allow.length > 0) {
    for (const pattern of effective.allow) {
      if (match_rule_against_url(host, origin, pattern, { include_subdomains: false })) {
        return {
          allowed: true,
          url: safe_url,
          host,
          matched_rule: pattern,
          reason: `Allowed by site allow rule "${pattern}".`,
        };
      }
    }
    return {
      allowed: false,
      url: safe_url,
      host,
      reason: `Blocked by site allow list: host "${host}" is not in allowed sites (${effective.allow.join(", ")}).`,
    };
  }
  return {
    allowed: true,
    url: safe_url,
    host,
    reason: "Allowed (not matched by site deny rules).",
  };
}

/**
 * Shared deny-only check used by user-browser sessions and extension policy helpers.
 * Malformed URLs fail closed (denied) when deny rules are non-empty.
 */
export function is_url_denied_by_rules(raw_url: string, deny_rules: readonly string[]): boolean {
  if (!deny_rules || deny_rules.length === 0) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw_url);
  } catch {
    return true;
  }
  if (!SUBRESOURCE_NETWORK_SCHEMES.has(parsed.protocol)) return false;
  const host = normalize_hostname(parsed.hostname);
  if (!host) return true;
  const origin = canonical_origin_from_url(parsed);
  for (const raw_rule of deny_rules) {
    let pattern: string;
    try {
      pattern = normalize_site_pattern(raw_rule, "deny site rule");
    } catch {
      continue;
    }
    if (match_rule_against_url(host, origin, pattern, { include_subdomains: true })) {
      return true;
    }
  }
  return false;
}

/**
 * Decide whether a non-Document request (fetch, XHR, WebSocket ws:/wss:, image, script,
 * stylesheet, beacon, worker import, ...) must be blocked.
 * Deny rules apply to every network resource type including ws:/wss: and workers.
 * Allow rules scope document navigations (top-level and subframe documents) only, so an allowed
 * page can still load its own CDN assets unless a deny rule names that host.
 * Non-network subresources (data:, blob:) are left alone.
 */
export function is_denied_subresource(raw_url: string, rules: SiteRules | undefined): boolean {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active || effective.deny.length === 0) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw_url);
  } catch {
    return true;
  }
  if (!SUBRESOURCE_NETWORK_SCHEMES.has(parsed.protocol)) return false;
  const host = normalize_hostname(parsed.hostname);
  if (!host) return true;
  const origin = canonical_origin_from_url(parsed);
  return effective.deny.some((pattern) =>
    match_rule_against_url(host, origin, pattern, { include_subdomains: true }),
  );
}

/**
 * Evaluate subframe URLs against site rules. Disallowed subframe documents are blocked at the
 * network layer and refused by frame reads; this helper lists the disallowed ones for reporting.
 */
export function evaluate_subframe_urls(
  frames: readonly { url: string; frame_id?: string }[],
  rules: SiteRules | undefined,
): SubframeRuleReport[] {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active) return [];
  const reports: SubframeRuleReport[] = [];
  for (const frame of frames) {
    if (!frame.url || frame.url === "about:blank") continue;
    const decision = evaluate_site_url(frame.url, effective);
    if (!decision.allowed) {
      reports.push({
        url: decision.url,
        ...(decision.host ? { host: decision.host } : {}),
        ...(frame.frame_id ? { frame_id: frame.frame_id } : {}),
        ...(decision.matched_rule ? { matched_rule: decision.matched_rule } : {}),
        reason: decision.reason,
      });
    }
  }
  return reports;
}

export function escape_html(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Render a plain, script-free HTML page explaining why navigation was blocked.
 * All dynamic fields are HTML-escaped and CSP disables all script/external loads.
 */
export function build_blocked_page_html(decision: SiteRuleDecision): string {
  const host_line = decision.host
    ? `<p><strong>Site:</strong> <code>${escape_html(decision.host)}</code></p>`
    : "";
  const rule_line = decision.matched_rule
    ? `<p><strong>Rule:</strong> <code>${escape_html(decision.matched_rule)}</code></p>`
    : "";
  const reason_line = `<p>${escape_html(decision.reason)}</p>`;
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
    "<title>Blocked by your site rules</title>",
    "<style>",
    "body{font-family:system-ui,-apple-system,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1.25rem;color:#1f2937;background:#f9fafb;line-height:1.5}",
    "main{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:1.5rem}",
    "h1{font-size:1.35rem;margin:0 0 .75rem;color:#991b1b}",
    "code{background:#f3f4f6;padding:.1rem .35rem;border-radius:4px}",
    "</style>",
    "</head>",
    "<body>",
    "<main>",
    "<h1>Blocked by your site rules</h1>",
    host_line,
    rule_line,
    reason_line,
    "</main>",
    "</body>",
    "</html>",
  ].filter(Boolean).join("\n");
}

export function build_blocked_page_data_url(decision: SiteRuleDecision): string {
  return `data:text/html;charset=utf-8,${encodeURIComponent(build_blocked_page_html(decision))}`;
}

function ipv4_to_mapped_ipv6_hex(ipv4: string): string | undefined {
  const parts = ipv4.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return undefined;
  const hi = ((parts[0] << 8) | parts[1]).toString(16);
  const lo = ((parts[2] << 8) | parts[3]).toString(16);
  return `[::ffff:${hi}:${lo}]`;
}

/**
 * Build CDP Network.setBlockedURLs patterns for deny rules so protocols that CDP Fetch.enable
 * does not intercept (such as ws:/wss: WebSocket upgrades) are still blocked at the browser layer.
 */
export function build_cdp_blocked_url_patterns(rules: SiteRules | undefined): string[] {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active || effective.deny.length === 0) return [];
  const patterns = new Set<string>();
  for (const rule of effective.deny) {
    if (is_origin_pattern(rule)) {
      const ws_origin = rule.startsWith("https://")
        ? "wss://" + rule.slice("https://".length)
        : "ws://" + rule.slice("http://".length);
      patterns.add(`${rule}/*`);
      patterns.add(`${ws_origin}/*`);
      continue;
    }
    if (rule.startsWith("*.")) {
      const suffix = rule.slice(2);
      for (const scheme of ["http", "https", "ws", "wss"]) {
        patterns.add(`${scheme}://*.${suffix}/*`);
        patterns.add(`${scheme}://*.${suffix}:*/*`);
      }
      continue;
    }
    const hosts = [rule];
    if (IPV4_RE.test(rule)) {
      const mapped = ipv4_to_mapped_ipv6_hex(rule);
      if (mapped) hosts.push(mapped);
      hosts.push(`[::ffff:${rule}]`);
    }
    for (const h of hosts) {
      for (const scheme of ["http", "https", "ws", "wss"]) {
        patterns.add(`${scheme}://${h}/*`);
        patterns.add(`${scheme}://${h}:*/*`);
      }
    }
    if (!is_ip_host(rule)) {
      for (const scheme of ["http", "https", "ws", "wss"]) {
        patterns.add(`${scheme}://*.${rule}/*`);
        patterns.add(`${scheme}://*.${rule}:*/*`);
      }
    }
  }
  return [...patterns];
}

/**
 * Build a minimal document/worker-start preload script that blocks WebSocket (and WebSocketStream)
 * connections to denied hosts/origins in Chromium, where CDP Fetch.enable and Network.setBlockedURLs
 * do not intercept WebSocket upgrades.
 */
export function build_websocket_deny_preload_script(rules: SiteRules | undefined): string | undefined {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active || effective.deny.length === 0) return undefined;
  const serialized = JSON.stringify([...effective.deny]);
  return `(() => {
    const RULES = ${serialized};
    if (!RULES.length) return;
    const IPV4_RE = /^\\d{1,3}(?:\\.\\d{1,3}){3}$/;
    const canon_host = (raw) => {
      const h = String(raw || "").trim().toLowerCase().replace(/\\.+$/, "");
      const m = /^\\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\\]$/.exec(h);
      if (!m) return h;
      const hi = parseInt(m[1], 16);
      const lo = parseInt(m[2], 16);
      return (hi >> 8) + "." + (hi & 255) + "." + (lo >> 8) + "." + (lo & 255);
    };
    const is_denied = (raw_url) => {
      let parsed;
      try {
        const base = typeof location !== "undefined" && location && location.href ? location.href : undefined;
        parsed = base ? new URL(String(raw_url), base) : new URL(String(raw_url));
      } catch {
        return true;
      }
      const p = parsed.protocol;
      const proto = p === "ws:" ? "http:" : p === "wss:" ? "https:" : p;
      if (proto !== "http:" && proto !== "https:") return false;
      const host = canon_host(parsed.hostname);
      const def_port = proto === "http:" ? "80" : "443";
      const port = parsed.port && parsed.port !== def_port ? ":" + parsed.port : "";
      const origin = proto + "//" + host + port;
      for (let i = 0; i < RULES.length; i++) {
        const rule = RULES[i];
        if (rule.startsWith("http://") || rule.startsWith("https://")) {
          if (origin === rule) return true;
        } else if (rule.startsWith("*.")) {
          if (host.endsWith("." + rule.slice(2))) return true;
        } else {
          const is_ip = IPV4_RE.test(rule) || (rule.startsWith("[") && rule.endsWith("]"));
          if (host === rule || (!is_ip && host.endsWith("." + rule))) return true;
        }
      }
      return false;
    };
    const NativeWS = globalThis.WebSocket;
    if (typeof NativeWS === "function") {
      const GuardedWebSocket = function WebSocket(url, protocols) {
        if (is_denied(url)) {
          throw new DOMException("WebSocket connection blocked by site rules.", "SecurityError");
        }
        return arguments.length > 1 ? new NativeWS(url, protocols) : new NativeWS(url);
      };
      GuardedWebSocket.prototype = NativeWS.prototype;
      GuardedWebSocket.CONNECTING = NativeWS.CONNECTING;
      GuardedWebSocket.OPEN = NativeWS.OPEN;
      GuardedWebSocket.CLOSING = NativeWS.CLOSING;
      GuardedWebSocket.CLOSED = NativeWS.CLOSED;
      try {
        Object.defineProperty(globalThis, "WebSocket", { value: GuardedWebSocket, configurable: false, writable: false });
      } catch {
        globalThis.WebSocket = GuardedWebSocket;
      }
    }
    const NativeWSS = globalThis.WebSocketStream;
    if (typeof NativeWSS === "function") {
      const GuardedWSS = function WebSocketStream(url, opts) {
        if (is_denied(url)) {
          throw new DOMException("WebSocketStream connection blocked by site rules.", "SecurityError");
        }
        return arguments.length > 1 ? new NativeWSS(url, opts) : new NativeWSS(url);
      };
      GuardedWSS.prototype = NativeWSS.prototype;
      try {
        Object.defineProperty(globalThis, "WebSocketStream", { value: GuardedWSS, configurable: false, writable: false });
      } catch {
        globalThis.WebSocketStream = GuardedWSS;
      }
    }
  })();`;
}
