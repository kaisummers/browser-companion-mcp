/**
 * AG-CR-110: Per-site allow and deny lists (startup-fixed, immutable).
 *
 * Rules are parsed and deeply frozen at companion startup. No MCP tool may add,
 * edit, or clear them. Deny always takes precedence over allow. When rules are
 * active, malformed URLs and non-http(s) schemes (other than about:blank) fail
 * closed.
 */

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

// Multi-label public suffixes that act as a bare TLD for wildcard purposes.
const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "net.uk",
  "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "co.in", "co.za", "com.cn",
]);

function is_bare_tld_wildcard_suffix(normalized_suffix: string): boolean {
  return !normalized_suffix.includes(".") || MULTI_LABEL_PUBLIC_SUFFIXES.has(normalized_suffix);
}

/**
 * Normalize a hostname (lowercase, punycode/IDN via URL, no trailing dot).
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
 * Validate and normalize a single site rule pattern such as "example.com",
 * "*.example.com", "localhost", "127.0.0.1", or "[::1]".
 * Fails closed at startup on schemes, paths, ports, bare wildcards, or invalid hosts.
 */
export function normalize_site_pattern(raw: string, source_name = "site rule"): string {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    throw new Error(`Invalid ${source_name}: empty site pattern`);
  }
  if (/\s/.test(trimmed)) {
    throw new Error(`Invalid ${source_name} "${raw}": whitespace is not allowed in a domain pattern`);
  }
  if (trimmed.includes("://") || /[/?#@]/.test(trimmed)) {
    throw new Error(`Invalid ${source_name} "${raw}": specify a domain or IP without scheme, path, query, or credentials`);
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
    throw new Error(`Invalid ${source_name} "${raw}": ports are not allowed in site rules`);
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
    throw new Error(`Invalid ${source_name} "${raw}": wildcards over a bare top-level domain are too broad (e.g. *.com, *.co.uk)`);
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
    for (const part of chunk.split(",")) {
      const t = part.trim();
      if (t) tokens.push(t);
    }
  }
  if (tokens.length === 0) {
    if (opts.allow_empty) return Object.freeze([]);
    throw new Error(`Invalid ${source_name}: specify one or more comma-separated domains (e.g. example.com,*.example.org)`);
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
 */
export function create_site_rules(input?: {
  allow?: string | readonly string[];
  deny?: string | readonly string[];
}): SiteRules {
  if (!input) return EMPTY_SITE_RULES;
  const allow = parse_site_rule_list(input.allow, "allow site rule", { allow_empty: true });
  const deny = parse_site_rule_list(input.deny, "deny site rule", { allow_empty: true });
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
 * Match a normalized hostname against a normalized pattern.
 * - "example.com" matches only "example.com" (not subdomains).
 * - "*.example.com" matches subdomains ("a.example.com", "a.b.example.com"), not the apex "example.com".
 */
export function match_site_pattern(host: string, pattern: string): boolean {
  const norm_host = normalize_hostname(host);
  if (!norm_host) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return norm_host.endsWith(`.${suffix}`);
  }
  return norm_host === pattern;
}

/**
 * Evaluate a URL against active site rules.
 * - Deny always takes precedence over allow.
 * - Fails closed on malformed URLs and non-http(s) schemes (except about:blank) when rules are active.
 */
export function evaluate_site_url(raw_url: string, rules: SiteRules | undefined): SiteRuleDecision {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active) {
    return { allowed: true, url: raw_url, reason: "No site rules active." };
  }
  const trimmed = typeof raw_url === "string" ? raw_url.trim() : "";
  if (!trimmed) {
    return { allowed: false, url: raw_url, reason: "Blocked by site rules: URL is empty or malformed." };
  }
  if (trimmed === "about:blank") {
    return { allowed: true, url: trimmed, reason: "Internal blank page." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, url: trimmed, reason: "Blocked by site rules: malformed URL." };
  }
  if (!ALLOWED_RULE_SCHEMES.has(parsed.protocol)) {
    return {
      allowed: false,
      url: parsed.href,
      reason: `Blocked by site rules: scheme "${parsed.protocol}" is not allowed while site rules are active.`,
    };
  }
  const host = normalize_hostname(parsed.hostname);
  if (!host) {
    return { allowed: false, url: parsed.href, reason: "Blocked by site rules: URL has no valid host." };
  }
  for (const pattern of effective.deny) {
    if (match_site_pattern(host, pattern)) {
      return {
        allowed: false,
        url: parsed.href,
        host,
        matched_rule: pattern,
        reason: `Blocked by site deny rule "${pattern}" for host "${host}".`,
      };
    }
  }
  if (effective.allow.length > 0) {
    for (const pattern of effective.allow) {
      if (match_site_pattern(host, pattern)) {
        return {
          allowed: true,
          url: parsed.href,
          host,
          matched_rule: pattern,
          reason: `Allowed by site allow rule "${pattern}".`,
        };
      }
    }
    return {
      allowed: false,
      url: parsed.href,
      host,
      reason: `Blocked by site allow list: host "${host}" is not in allowed sites (${effective.allow.join(", ")}).`,
    };
  }
  return {
    allowed: true,
    url: parsed.href,
    host,
    reason: "Allowed (not matched by site deny rules).",
  };
}

/**
 * Decide whether a non-Document request (fetch, XHR, image, script, stylesheet, beacon, ...) must be blocked.
 * Deny rules apply to every resource type. Allow rules scope navigations (top-level and subframe documents)
 * only, so an allowed page can still load its own CDN assets unless a deny rule names that host.
 * Non-http(s) subresources (data:, blob:) are not network hosts and are left alone.
 */
export function is_denied_subresource(raw_url: string, rules: SiteRules | undefined): boolean {
  const effective = rules ?? EMPTY_SITE_RULES;
  if (!effective.active || effective.deny.length === 0) return false;
  let parsed: URL;
  try {
    parsed = new URL(raw_url);
  } catch {
    return false;
  }
  if (!ALLOWED_RULE_SCHEMES.has(parsed.protocol)) return false;
  const host = normalize_hostname(parsed.hostname);
  if (!host) return false;
  return effective.deny.some((pattern) => match_site_pattern(host, pattern));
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
