/**
 * Per-tab observation state for AG-CR-023/024/025/027: console + network logs, JavaScript dialogs,
 * renderer crashes, downloads, and optional frame recordings. Events are dropped while a tab is
 * privacy-locked, and logs are sanitised (no headers, cookies, bodies, or tokens in URLs).
 */

export interface ConsoleEntry {
  at: string;
  level: string;
  text: string;
  url?: string;
  line?: number;
}

export interface NetworkEntry {
  id: string;
  at: string;
  method: string;
  url: string;
  type?: string;
  status?: number;
  failed?: string;
  durationMs?: number;
  startedAt: number;
}

export interface DialogInfo {
  type: string;
  message: string;
  defaultPrompt?: string;
  openedAt: string;
}

export interface DownloadInfo {
  id: string;
  url: string;
  suggestedFilename: string;
  state: "inProgress" | "completed" | "canceled";
  receivedBytes: number;
  totalBytes: number;
  path?: string;
}

export interface RecordingState {
  dir: string;
  frames: number;
  startedAt: number;
  maxMs: number;
  paused: boolean;
  discarded?: number;
  bytes?: number;
  maxBytes?: number;
  stoppedReason?: string;
  timer?: NodeJS.Timeout;
  format: "jpeg" | "png";
}

export interface TabObservation {
  console: ConsoleEntry[];
  network: NetworkEntry[];
  dialog?: DialogInfo;
  crashed: boolean;
  downloads: DownloadInfo[];
  recording?: RecordingState;
  lastRecording?: RecordingState;
  viewport?: Record<string, unknown>;
  enabled: boolean;
  /** AG-CR-024: entries held until a privacy check confirms no private field was showing. */
  pendConsole: ConsoleEntry[];
  pendNetwork: NetworkEntry[];
  /** Main-frame navigations seen (pending entries that straddle a navigation are discarded). */
  navSeq: number;
  flush?: Promise<void>;
  flushCtx?: { h: unknown; browserKey: string };
  /** Network request ids whose request began while private (their later updates are dropped). */
  droppedRequests: Set<string>;
}

const MAX_CONSOLE = 500;
const MAX_NETWORK = 1000;

export function newObservation(): TabObservation {
  return { console: [], network: [], crashed: false, downloads: [], enabled: false, pendConsole: [], pendNetwork: [], navSeq: 0, droppedRequests: new Set() };
}

export function pushConsole(o: TabObservation, e: ConsoleEntry): void {
  o.console.push(e);
  if (o.console.length > MAX_CONSOLE) o.console.splice(0, o.console.length - MAX_CONSOLE);
}

export function pushNetwork(o: TabObservation, e: NetworkEntry): void {
  o.network.push(e);
  if (o.network.length > MAX_NETWORK) o.network.splice(0, o.network.length - MAX_NETWORK);
}

const SENSITIVE_PARAM = /(token|secret|passw|pwd|auth|session|sid|api[-_]?key|apikey|key|code|otp|jwt|signature|sig|credential|access)/i;

/** Remove credentials, fragments and secret-looking query/fragment parameters from a URL. */
export function sanitizeUrl(raw: string | undefined): string {
  if (!raw) return "";
  try {
    const u = new URL(raw);
    if (u.username || u.password) { u.username = ""; u.password = ""; }
    for (const k of Array.from(u.searchParams.keys())) {
      if (SENSITIVE_PARAM.test(k)) u.searchParams.set(k, "[redacted]");
    }
    if (u.hash && SENSITIVE_PARAM.test(u.hash)) u.hash = "#[redacted]";
    u.pathname = redactPathTokens(u.pathname);
    return redactBareKeys(u.toString());
  } catch {
    return String(raw).replace(/[?#].*$/, "");
  }
}

/** AG-CR-020/023: a URL for status output with its query string and fragment removed (and credentials dropped). */
export function stripUrlQuery(raw: string | undefined): string | undefined {
  if (raw === undefined || raw === null) return raw;
  try {
    const u = new URL(raw);
    u.search = "";
    u.hash = "";
    u.username = "";
    u.password = "";
    return u.toString();
  } catch {
    return String(raw).replace(/[?#].*$/, "");
  }
}

/** AG-CR-023: only the origin of a URL (used while the privacy lock is on). */
export function urlOriginOnly(raw: string | undefined): string | undefined {
  if (!raw) return raw;
  try {
    const u = new URL(raw);
    return u.origin === "null" ? u.protocol : u.origin;
  } catch {
    return undefined;
  }
}

/** AG-CR-025: a download file name with no path parts, leading dots, control or bidi characters. */
export function cleanDownloadName(name: string): string {
  let n = String(name ?? "").split(/[\\/]/).pop() ?? "";
  n = n.replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "");
  n = n.replace(/^[.\s]+/, "").trim();
  return n || "download";
}

const PATH_KEYWORD = /^(?:invites?|invitations?|reset|reset[-_]?password|password[-_]?reset|recover|recovery|verify|verification|confirm|confirmation|activate|activation|magic(?:[-_]?link)?|tokens?|unsubscribe|set[-_]?password|accept|join|share|auth|login|signin|callback)$/i;

/** A path segment that looks like an opaque token/id rather than a readable word. */
function looksLikeToken(seg: string): boolean {
  let d = seg;
  try { d = decodeURIComponent(seg); } catch { /* keep raw */ }
  if (d.length < 6) return false;
  if (/^[0-9]+$/.test(d)) return d.length >= 6;
  if (!/^[A-Za-z0-9._~+%=-]+$/.test(d)) return false;
  if (/[0-9]/.test(d)) return true;
  if (/[A-Z]/.test(d) && /[a-z]/.test(d) && d.length >= 12) return true;
  return d.length >= 20;
}

/** Redact tokens that follow invite/reset-style keywords in a URL path, and opaque token segments. */
export function redactPathTokens(pathname: string): string {
  const segs = pathname.split("/");
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (!seg) continue;
    // key=value or key:value inside a segment
    const kv = /^([A-Za-z_-]+)[=:](.+)$/.exec(seg);
    if (kv && (SENSITIVE_PARAM.test(kv[1]) || PATH_KEYWORD.test(kv[1]))) { segs[i] = kv[1] + seg[kv[1].length] + "[redacted]"; continue; }
    if (PATH_KEYWORD.test(seg)) {
      for (let j = i + 1; j < segs.length; j++) {
        if (!segs[j]) continue;
        if (!PATH_KEYWORD.test(segs[j]) && (looksLikeToken(segs[j]) || segs[j].length >= 6)) segs[j] = "[redacted]";
        break;
      }
    } else if (seg.length >= 24 && looksLikeToken(seg) && /[A-Za-z]/.test(seg) && /[0-9]/.test(seg)) {
      segs[i] = "[redacted]";
    }
  }
  return segs.join("/");
}

/** Redact bare API-style keys (sk_live_..., pk_test_..., itsm_..., gh tokens, AWS access key ids, Slack tokens). */
export function redactBareKeys(s: string): string {
  return s
    .replace(/\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+/g, "[redacted-key]")
    .replace(/\b(?:itsm|whsec|rk|sk)_[A-Za-z0-9_-]{6,}/g, "[redacted-key]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g, "[redacted-key]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}/g, "[redacted-key]")
    .replace(/\bAKIA[0-9A-Z]{16}/g, "[redacted-key]")
    .replace(/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, "[redacted-key]")
    .replace(/\bglpat-[A-Za-z0-9_-]{10,}/g, "[redacted-key]");
}

/** Redact token-like substrings from console text. */
export function sanitizeText(raw: string, max = 1000): string {
  let s = String(raw ?? "");
  s = s.replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [redacted]");
  s = s.replace(/\b(authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|token|password|passwd|secret)\b(\s*[:=]\s*|"\s*:\s*")([^\s"',;}]+|"[^"]*")/gi, "$1$2[redacted]");
  s = s.replace(/https?:\/\/[^\s"'<>]+/g, (m) => sanitizeUrl(m));
  s = redactBareKeys(s);
  s = s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g, "[redacted-jwt]");
  return s.length > max ? s.slice(0, max) + "…" : s;
}

/** Turn CDP RemoteObject args into short text without fetching objects. */
export function consoleArgsText(args: Array<{ value?: unknown; description?: string; type?: string; unserializableValue?: string }> | undefined): string {
  return (args ?? []).map((a) => {
    if (a.value !== undefined) return typeof a.value === "string" ? a.value : JSON.stringify(a.value);
    if (a.unserializableValue) return a.unserializableValue;
    return a.description ?? a.type ?? "";
  }).join(" ");
}
