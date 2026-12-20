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
  viewport?: Record<string, unknown>;
  enabled: boolean;
}

const MAX_CONSOLE = 500;
const MAX_NETWORK = 1000;

export function newObservation(): TabObservation {
  return { console: [], network: [], crashed: false, downloads: [], enabled: false };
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
    return u.toString();
  } catch {
    return String(raw).replace(/[?#].*$/, "");
  }
}

/** Redact token-like substrings from console text. */
export function sanitizeText(raw: string, max = 1000): string {
  let s = String(raw ?? "");
  s = s.replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [redacted]");
  s = s.replace(/\b(authorization|cookie|set-cookie|x-api-key|api[-_]?key|access[-_]?token|refresh[-_]?token|token|password|passwd|secret)\b(\s*[:=]\s*|"\s*:\s*")([^\s"',;}]+|"[^"]*")/gi, "$1$2[redacted]");
  s = s.replace(/https?:\/\/[^\s"'<>]+/g, (m) => sanitizeUrl(m));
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
