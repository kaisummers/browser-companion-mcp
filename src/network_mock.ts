/**
 * Per-tab network request mocking and blocking (AG-CR-116).
 *
 * Pure in-memory rule validation, URL pattern matching, and per-tab rule registry.
 * Enforces strict input limits (rule count, body size, header hygiene, safe schemes)
 * so rules stay strictly local and can never abuse protocol frames.
 */

export const MAX_MOCK_RULES_PER_TAB = 100;
export const MAX_MOCK_BODY_BYTES = 1_048_576; // 1 MiB
export const MAX_MOCK_HEADERS = 64;
export const MAX_MOCK_HEADER_VALUE_BYTES = 8_192;
export const MAX_MOCK_PATTERN_LENGTH = 2_048;
export const MAX_MATCH_URL_LENGTH = 8_192;
export const MAX_MOCK_WILDCARDS = 16;
export const MAX_MOCK_DELAY_MS = 30_000;

export const VALID_BLOCK_REASONS = [
  "BlockedByClient",
  "Failed",
  "Aborted",
  "TimedOut",
  "AccessDenied",
  "ConnectionRefused",
  "ConnectionReset",
  "NameNotResolved",
  "InternetDisconnected",
] as const;

export type BlockErrorReason = (typeof VALID_BLOCK_REASONS)[number];
export type NetworkMockAction = "fulfill" | "block";

export interface MockHeader {
  name: string;
  value: string;
}

export interface NetworkMockInput {
  url_pattern: string;
  method?: string;
  action?: NetworkMockAction;
  status?: number;
  headers?: Record<string, string>;
  content_type?: string;
  body?: string;
  body_base64?: boolean;
  delay_ms?: number;
  error_reason?: BlockErrorReason;
}

export interface NetworkMockRule {
  rule_id: string;
  url_pattern: string;
  method?: string;
  action: NetworkMockAction;
  status: number;
  response_headers: MockHeader[];
  content_type?: string;
  body_base64: string;
  body_bytes: number;
  delay_ms: number;
  error_reason: BlockErrorReason;
  hits: number;
  created_at: string;
  matcher: (url: string) => boolean;
}

export interface NetworkMockRuleSummary {
  rule_id: string;
  url_pattern: string;
  method?: string;
  action: NetworkMockAction;
  status?: number;
  content_type?: string;
  header_names: string[];
  body_bytes?: number;
  delay_ms: number;
  error_reason?: BlockErrorReason;
  hits: number;
  created_at: string;
}

interface TabMockState {
  enabled: boolean;
  rules: NetworkMockRule[];
}

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const SCHEME_PREFIX_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
const HTTP_SCHEME_RE = /^https?:\/\//i;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const HTTP_METHOD_RE = /^[A-Za-z]{2,16}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

const STATUS_PHRASES: Record<number, string> = {
  100: "Continue",
  101: "Switching Protocols",
  200: "OK",
  201: "Created",
  202: "Accepted",
  204: "No Content",
  206: "Partial Content",
  301: "Moved Permanently",
  302: "Found",
  303: "See Other",
  304: "Not Modified",
  307: "Temporary Redirect",
  308: "Permanent Redirect",
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  408: "Request Timeout",
  409: "Conflict",
  410: "Gone",
  418: "I'm a Teapot",
  422: "Unprocessable Content",
  429: "Too Many Requests",
  500: "Internal Server Error",
  501: "Not Implemented",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

export function http_status_phrase(status: number): string {
  if (STATUS_PHRASES[status]) return STATUS_PHRASES[status];
  if (status >= 200 && status < 300) return "OK";
  if (status >= 300 && status < 400) return "Redirect";
  if (status >= 400 && status < 500) return "Client Error";
  if (status >= 500 && status < 600) return "Server Error";
  return "OK";
}

/**
 * Non-backtracking iterative wildcard matcher (* matches any sequence, ? matches one char).
 * Avoids RegExp catastrophic backtracking on patterns with multiple * wildcards.
 */
function match_glob(pattern: string, text: string): boolean {
  let p_idx = 0;
  let t_idx = 0;
  let star_idx = -1;
  let match_idx = 0;

  while (t_idx < text.length) {
    if (p_idx < pattern.length && (pattern[p_idx] === "?" || pattern[p_idx] === text[t_idx])) {
      p_idx += 1;
      t_idx += 1;
    } else if (p_idx < pattern.length && pattern[p_idx] === "*") {
      star_idx = p_idx;
      match_idx = t_idx;
      p_idx += 1;
    } else if (star_idx !== -1) {
      p_idx = star_idx + 1;
      match_idx += 1;
      t_idx = match_idx;
    } else {
      return false;
    }
  }

  while (p_idx < pattern.length && pattern[p_idx] === "*") {
    p_idx += 1;
  }
  return p_idx === pattern.length;
}

export function validate_url_pattern(raw: string): string {
  if (typeof raw !== "string") throw new Error("url_pattern must be a string.");
  const pattern = raw.trim();
  if (!pattern) throw new Error("url_pattern must not be empty.");
  if (pattern.length > MAX_MOCK_PATTERN_LENGTH) {
    throw new Error(`url_pattern exceeds maximum length of ${MAX_MOCK_PATTERN_LENGTH} characters.`);
  }
  if (CONTROL_CHAR_RE.test(pattern)) {
    throw new Error("url_pattern must not contain control characters.");
  }
  if (SCHEME_PREFIX_RE.test(pattern) && !HTTP_SCHEME_RE.test(pattern)) {
    throw new Error("Unsupported URL scheme in url_pattern; only http://, https://, or scheme-less patterns are allowed.");
  }
  const collapsed = pattern.replace(/\*+/g, "*");
  const wildcard_count = (collapsed.match(/[*?]/g) ?? []).length;
  if (wildcard_count > MAX_MOCK_WILDCARDS) {
    throw new Error(`url_pattern exceeds maximum of ${MAX_MOCK_WILDCARDS} wildcards.`);
  }
  return pattern;
}

/**
 * Compile a validated URL pattern into a fast matcher that ONLY ever matches http:// or https:// URLs.
 * - Patterns with * or ? are anchored globs (* matches any chars, ? matches one char).
 *   If the glob starts with "/", it matches against pathname+search (and pathname when no "?" is in the pattern).
 * - Literal patterns starting with http:// or https:// match the exact URL.
 * - Literal patterns starting with "/" match exact pathname or pathname+search.
 * - Other literal patterns match as a substring of the http(s) URL.
 */
export function compile_url_matcher(pattern: string): (url: string) => boolean {
  const normalized = pattern.replace(/\*+/g, "*");
  const has_wildcards = normalized.includes("*") || normalized.includes("?");

  if (has_wildcards) {
    const is_path_pattern = normalized.startsWith("/");
    return (url: string): boolean => {
      if (url.length > MAX_MATCH_URL_LENGTH) return false;
      let parsed: URL;
      try { parsed = new URL(url); } catch { return false; }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      if (is_path_pattern) {
        return match_glob(normalized, parsed.pathname + parsed.search) || match_glob(normalized, parsed.pathname);
      }
      return match_glob(normalized, url);
    };
  }

  if (HTTP_SCHEME_RE.test(normalized)) {
    return (url: string): boolean => {
      if (url.length > MAX_MATCH_URL_LENGTH) return false;
      let parsed: URL;
      try { parsed = new URL(url); } catch { return false; }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      return url === normalized;
    };
  }

  if (normalized.startsWith("/")) {
    return (url: string): boolean => {
      if (url.length > MAX_MATCH_URL_LENGTH) return false;
      let parsed: URL;
      try { parsed = new URL(url); } catch { return false; }
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      return parsed.pathname === normalized || (parsed.pathname + parsed.search) === normalized;
    };
  }

  return (url: string): boolean => {
    if (url.length > MAX_MATCH_URL_LENGTH) return false;
    let parsed: URL;
    try { parsed = new URL(url); } catch { return false; }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    return url.includes(normalized);
  };
}

export function validate_mock_headers(
  headers?: Record<string, string>,
  content_type?: string,
): { response_headers: MockHeader[]; content_type?: string } {
  const response_headers: MockHeader[] = [];
  let effective_content_type: string | undefined;

  if (headers !== undefined) {
    if (typeof headers !== "object" || headers === null || Array.isArray(headers)) {
      throw new Error("headers must be a key-value object.");
    }
    const entries = Object.entries(headers);
    if (entries.length > MAX_MOCK_HEADERS) {
      throw new Error(`headers exceeds maximum of ${MAX_MOCK_HEADERS} entries.`);
    }
    for (const [name, value] of entries) {
      if (!HEADER_NAME_RE.test(name)) {
        throw new Error(`Invalid HTTP header name: "${name}".`);
      }
      if (typeof value !== "string") {
        throw new Error(`HTTP header "${name}" value must be a string.`);
      }
      if (/[\r\n\0]/.test(value)) {
        throw new Error(`HTTP header "${name}" value must not contain CR, LF, or NUL characters.`);
      }
      if (Buffer.byteLength(value, "utf8") > MAX_MOCK_HEADER_VALUE_BYTES) {
        throw new Error(`HTTP header "${name}" value exceeds ${MAX_MOCK_HEADER_VALUE_BYTES} bytes.`);
      }
      response_headers.push({ name, value });
      if (name.toLowerCase() === "content-type") {
        effective_content_type = value;
      }
    }
  }

  if (content_type !== undefined) {
    if (typeof content_type !== "string" || !content_type.trim()) {
      throw new Error("content_type must be a non-empty string.");
    }
    if (/[\r\n\0]/.test(content_type)) {
      throw new Error("content_type must not contain CR, LF, or NUL characters.");
    }
    if (Buffer.byteLength(content_type, "utf8") > 256) {
      throw new Error("content_type exceeds maximum length of 256 bytes.");
    }
    if (!effective_content_type) {
      response_headers.push({ name: "Content-Type", value: content_type });
      effective_content_type = content_type;
    }
  }

  return { response_headers, content_type: effective_content_type };
}

export function validate_mock_body(
  body?: string,
  body_base64?: boolean,
): { body_base64: string; body_bytes: number } {
  if (body === undefined || body === "") {
    return { body_base64: "", body_bytes: 0 };
  }
  if (typeof body !== "string") {
    throw new Error("body must be a string.");
  }
  if (body_base64) {
    if (body.length % 4 !== 0 || !BASE64_RE.test(body)) {
      throw new Error("body must be valid base64 when body_base64 is true.");
    }
    const decoded = Buffer.from(body, "base64");
    if (decoded.length > MAX_MOCK_BODY_BYTES) {
      throw new Error(`Decoded body exceeds maximum size of ${MAX_MOCK_BODY_BYTES} bytes.`);
    }
    return { body_base64: decoded.toString("base64"), body_bytes: decoded.length };
  }
  const encoded = Buffer.from(body, "utf8");
  if (encoded.length > MAX_MOCK_BODY_BYTES) {
    throw new Error(`body exceeds maximum size of ${MAX_MOCK_BODY_BYTES} bytes.`);
  }
  return { body_base64: encoded.toString("base64"), body_bytes: encoded.length };
}

export function create_network_mock_rule(rule_id: string, input: NetworkMockInput): NetworkMockRule {
  const url_pattern = validate_url_pattern(input.url_pattern);

  let method: string | undefined;
  if (input.method !== undefined) {
    if (typeof input.method !== "string" || !HTTP_METHOD_RE.test(input.method.trim())) {
      throw new Error("method must be a valid HTTP method name (e.g. GET, POST).");
    }
    method = input.method.trim().toUpperCase();
  }

  const action: NetworkMockAction = input.action ?? "fulfill";
  if (action !== "fulfill" && action !== "block") {
    throw new Error('action must be "fulfill" or "block".');
  }

  const status = input.status ?? 200;
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    throw new Error("status must be an integer between 100 and 599.");
  }

  const delay_ms = input.delay_ms ?? 0;
  if (!Number.isInteger(delay_ms) || delay_ms < 0 || delay_ms > MAX_MOCK_DELAY_MS) {
    throw new Error(`delay_ms must be an integer between 0 and ${MAX_MOCK_DELAY_MS}.`);
  }

  const error_reason: BlockErrorReason = input.error_reason ?? "BlockedByClient";
  if (!VALID_BLOCK_REASONS.includes(error_reason)) {
    throw new Error(`error_reason must be one of: ${VALID_BLOCK_REASONS.join(", ")}.`);
  }

  const { response_headers, content_type } = action === "fulfill"
    ? validate_mock_headers(input.headers, input.content_type)
    : { response_headers: [], content_type: undefined };

  const { body_base64, body_bytes } = action === "fulfill"
    ? validate_mock_body(input.body, input.body_base64)
    : { body_base64: "", body_bytes: 0 };

  return {
    rule_id,
    url_pattern,
    method,
    action,
    status,
    response_headers,
    content_type,
    body_base64,
    body_bytes,
    delay_ms,
    error_reason,
    hits: 0,
    created_at: new Date().toISOString(),
    matcher: compile_url_matcher(url_pattern),
  };
}

export function summarize_mock_rule(rule: NetworkMockRule): NetworkMockRuleSummary {
  return {
    rule_id: rule.rule_id,
    url_pattern: rule.url_pattern,
    ...(rule.method ? { method: rule.method } : {}),
    action: rule.action,
    ...(rule.action === "fulfill"
      ? {
          status: rule.status,
          ...(rule.content_type ? { content_type: rule.content_type } : {}),
          header_names: rule.response_headers.map((h) => h.name),
          body_bytes: rule.body_bytes,
        }
      : {
          header_names: [],
          error_reason: rule.error_reason,
        }),
    delay_ms: rule.delay_ms,
    hits: rule.hits,
    created_at: rule.created_at,
  };
}

export function find_matching_mock_rule(
  rules: readonly NetworkMockRule[],
  url: string,
  method?: string,
): NetworkMockRule | undefined {
  const normalized_method = method ? method.toUpperCase() : undefined;
  for (const rule of rules) {
    if (rule.method && normalized_method && rule.method !== normalized_method) continue;
    if (rule.method && !normalized_method) continue;
    if (rule.matcher(url)) return rule;
  }
  return undefined;
}

export class NetworkMockRegistry {
  private readonly tabs = new Map<string, TabMockState>();
  private next_seq = 1;

  add_rule(target_id: string, input: NetworkMockInput): NetworkMockRule {
    let state = this.tabs.get(target_id);
    if (!state) {
      state = { enabled: false, rules: [] };
      this.tabs.set(target_id, state);
    }
    if (state.rules.length >= MAX_MOCK_RULES_PER_TAB) {
      throw new Error(`Tab already has the maximum of ${MAX_MOCK_RULES_PER_TAB} network mock rules.`);
    }
    const rule_id = `mock_${this.next_seq++}`;
    const rule = create_network_mock_rule(rule_id, input);
    state.rules.push(rule);
    return rule;
  }

  list_rules(target_id: string): { enabled: boolean; rules: NetworkMockRuleSummary[] } {
    const state = this.tabs.get(target_id);
    if (!state) return { enabled: false, rules: [] };
    return {
      enabled: state.enabled,
      rules: state.rules.map(summarize_mock_rule),
    };
  }

  remove_rule(target_id: string, rule_id: string): { removed: boolean; remaining: number } {
    const state = this.tabs.get(target_id);
    if (!state) return { removed: false, remaining: 0 };
    const idx = state.rules.findIndex((r) => r.rule_id === rule_id);
    if (idx < 0) return { removed: false, remaining: state.rules.length };
    state.rules.splice(idx, 1);
    const remaining = state.rules.length;
    if (remaining === 0) {
      state.enabled = false;
      this.tabs.delete(target_id);
    }
    return { removed: true, remaining };
  }

  clear_tab(target_id: string): { cleared: number } {
    const state = this.tabs.get(target_id);
    if (!state) return { cleared: 0 };
    const cleared = state.rules.length;
    this.tabs.delete(target_id);
    return { cleared };
  }

  clear_all(): void {
    this.tabs.clear();
  }

  has_rules(target_id: string): boolean {
    const state = this.tabs.get(target_id);
    return Boolean(state && state.rules.length > 0);
  }

  is_enabled(target_id: string): boolean {
    return Boolean(this.tabs.get(target_id)?.enabled);
  }

  set_enabled(target_id: string, enabled: boolean): void {
    const state = this.tabs.get(target_id);
    if (state) state.enabled = enabled;
  }

  match_request(target_id: string, url: string, method?: string): NetworkMockRule | undefined {
    const state = this.tabs.get(target_id);
    if (!state || state.rules.length === 0) return undefined;
    const matched = find_matching_mock_rule(state.rules, url, method);
    if (matched) matched.hits += 1;
    return matched;
  }
}
