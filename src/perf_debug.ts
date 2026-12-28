import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ProtocolClient } from "./cdp.js";
import { sanitizeText, sanitizeUrl, type ConsoleEntry, type NetworkEntry } from "./observe.js";

/**
 * AG-CR-113: Performance and debugging tools for Chromium-family browsers.
 *
 * Provides:
 * - performance_trace: start/stop/status of CDP Tracing + Web Performance APIs with short summary
 *   and optional strictly confined, redacted raw trace export.
 * - audit_page: local-only accessibility, best-practices, and SEO audit (zero external requests).
 * - set_throttling: per-tab network and CPU throttling presets.
 *
 * Security invariants:
 * - Owned tabs only (enforced by Companion before calling into this module).
 * - Privacy stand-off honoured: never trace, audit, or throttle a privacy-locked tab; discard
 *   in-flight trace buffers if privacy lock engages mid-trace.
 * - Trace file export confined strictly inside the companion traces directory (realpath + lstat).
 * - No external network requests or field-data fetches; URLs, tokens, cookies, and headers are redacted.
 */

export type AuditCategory = "accessibility" | "best_practices" | "seo";
export type AuditSeverity = "error" | "warning" | "info";
export type NetworkPresetName = "none" | "slow_3g" | "fast_3g" | "4g" | "offline";
export type CpuPresetName = "none" | "4x" | "6x";

export interface NetworkThrottlingSpec {
  preset: NetworkPresetName | "custom";
  offline: boolean;
  latency_ms: number;
  download_bps: number;
  upload_bps: number;
}

export interface TabThrottlingState {
  network: NetworkThrottlingSpec;
  cpu_rate: number;
}

export interface TraceEvent {
  name?: string;
  cat?: string;
  ph?: string;
  ts?: number;
  dur?: number;
  pid?: number;
  tid?: number;
  args?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface SlowRequestSummary {
  url: string;
  initiator_type: string;
  method?: string;
  status?: number;
  duration_ms: number;
  transfer_size?: number;
}

export interface LongTaskSummary {
  count: number;
  total_blocking_ms: number;
  max_duration_ms: number;
  top: Array<{ start_ms: number; duration_ms: number; name: string }>;
}

export interface LayoutShiftSummary {
  cls_score: number;
  count: number;
}

export interface PerformanceTraceSummary {
  duration_ms: number;
  load_time_ms: number | null;
  dom_content_loaded_ms: number | null;
  first_contentful_paint_ms: number | null;
  largest_paint_ms: number | null;
  long_tasks: LongTaskSummary;
  layout_shifts: LayoutShiftSummary;
  slowest_requests: SlowRequestSummary[];
  trace_event_count: number;
}

export interface AuditFinding {
  category: AuditCategory;
  rule_id: string;
  severity: AuditSeverity;
  message: string;
  count: number;
  samples: string[];
}

export interface AuditResult {
  targetId: string;
  url: string;
  categories: AuditCategory[];
  scores: Record<AuditCategory, number>;
  summary: {
    total_findings: number;
    errors: number;
    warnings: number;
    info: number;
    by_category: Record<AuditCategory, number>;
  };
  findings: AuditFinding[];
  note: string;
}

export interface ActiveTraceSession {
  target_id: string;
  browser_key: string;
  session_id: string;
  client: ProtocolClient;
  started_at: number;
  categories: string[];
  events: TraceEvent[];
  dropped_events: number;
  network_start_index: number;
  script_identifier?: string;
  privacy_tainted: boolean;
  /** Frames/targets that belong to the traced tab (main frame id equals the target id). */
  target_frame_ids: Set<string>;
  /** Frames/targets known to belong to other tabs in the same browser. */
  foreign_frame_ids: Set<string>;
  /** URLs (and distinct origins) of other tabs, used to drop events that mention them. */
  foreign_url_needles: Set<string>;
  /** Unique in-page mark used to identify the traced tab's renderer pid. */
  renderer_marker: string;
  complete_resolve?: () => void;
  unsubscribe: () => void;
}

export const DEFAULT_TRACE_CATEGORIES: readonly string[] = [
  "devtools.timeline",
  "disabled-by-default-devtools.timeline",
  "loading",
  "blink.user_timing",
  "latencyInfo",
  "v8.execute",
  "rail",
];

const MAX_TRACE_EVENTS = 100_000;
const MAX_SLOWEST_REQUESTS = 10;
const MAX_TOP_LONG_TASKS = 5;
const LONG_TASK_THRESHOLD_MS = 50;
const DEFAULT_MAX_FINDINGS = 30;
const MAX_AUDIT_FINDINGS = 100;
const TRACE_END_TIMEOUT_MS = 15_000;

export const NETWORK_THROTTLING_PRESETS: Record<NetworkPresetName, Omit<NetworkThrottlingSpec, "preset">> = {
  none: { offline: false, latency_ms: 0, download_bps: -1, upload_bps: -1 },
  slow_3g: { offline: false, latency_ms: 2000, download_bps: 50_000, upload_bps: 50_000 },
  fast_3g: { offline: false, latency_ms: 562, download_bps: 180_000, upload_bps: 84_375 },
  "4g": { offline: false, latency_ms: 170, download_bps: 1_125_000, upload_bps: 187_500 },
  offline: { offline: true, latency_ms: 0, download_bps: 0, upload_bps: 0 },
};

export const CPU_THROTTLING_PRESETS: Record<CpuPresetName, number> = {
  none: 1,
  "4x": 4,
  "6x": 6,
};

const SENSITIVE_TRACE_KEY = /(cookie|set[-_]?cookie|authorization|x-api-key|api[-_]?key|apikey|token|secret|password|passwd|pwd|credential|postdata|requestheaders|responseheaders|headers)/i;
const URL_TRACE_KEY = /^(url|documenturl|requesturl|scriptname|sourceurl|href|origin|referer|referrer)$/i;
const DROPPED_TRACE_EVENT_NAMES = new Set(["Screenshot", "PaintImage"]);

// ---------------------------------------------------------------------------
// Path confinement for raw trace export (mirrors AG-INC-025 / AG-INC-040)
// ---------------------------------------------------------------------------

export function default_trace_dir(profile_dir: string, env: NodeJS.ProcessEnv = process.env): string {
  const override = env.BCM_TRACE_DIR?.trim();
  if (override) return path.resolve(override);
  return path.join(path.resolve(profile_dir), "traces");
}

function canonical_with_missing_tail(p: string): string {
  let cur = path.resolve(p);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync.native(cur);
      return tail.length ? path.join(real, ...tail) : real;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return path.resolve(p);
      tail.unshift(path.basename(cur));
      cur = parent;
    }
  }
}

function is_inside_root(real_root: string, candidate: string): boolean {
  const rel = path.relative(real_root, candidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Resolve `save_path` strictly inside `allowed_root`, creating `allowed_root` (0o700) if needed.
 * Refuses path traversal, out-of-root absolute paths, and symbolic link escapes.
 */
export function resolve_safe_trace_path(save_path: string, allowed_root: string): string {
  const raw = String(save_path ?? "").trim();
  if (!raw || raw.includes("\0")) {
    throw new Error("Invalid trace save_path: must be a non-empty file path.");
  }

  fs.mkdirSync(allowed_root, { recursive: true, mode: 0o700 });
  const real_root = fs.realpathSync.native(allowed_root);

  const refuse = (detail?: string): never => {
    throw new Error(
      `Refusing to save trace outside the companion traces folder (${real_root})` +
      (detail ? `: ${detail}` : "") +
      `. Pass a relative filename (e.g. "trace.json") or a path inside ${real_root}.`,
    );
  };

  const requested = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(real_root, raw);
  const candidate = canonical_with_missing_tail(requested);
  if (!is_inside_root(real_root, candidate)) {
    refuse("path escapes traces directory");
  }

  try {
    const st = fs.lstatSync(requested);
    if (st.isSymbolicLink()) refuse("destination is a symbolic link");
    if (st.isDirectory()) refuse("destination is a directory");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }

  let cur = candidate;
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) refuse("no existing ancestor");
    cur = parent;
  }

  const real_existing = fs.realpathSync.native(cur);
  if (real_existing !== real_root && !is_inside_root(real_root, real_existing)) {
    refuse("ancestor symbolic link points outside traces directory");
  }

  const tail = path.relative(cur, candidate);
  const final_path = tail ? path.join(real_existing, tail) : real_existing;
  if (!is_inside_root(real_root, final_path)) {
    refuse("resolved path escapes traces directory");
  }
  return final_path;
}

// ---------------------------------------------------------------------------
// Trace event & URL/secret sanitisation
// ---------------------------------------------------------------------------

function sanitize_trace_string(val: string, key?: string): string {
  if (/^data:/i.test(val)) return "data:[redacted]";
  if ((key && URL_TRACE_KEY.test(key)) || /^(?:https?|wss?):\/\//i.test(val)) {
    return sanitizeUrl(val);
  }
  return sanitizeText(val, 2000);
}

export function sanitize_trace_value(value: unknown, depth = 0, key?: string): unknown {
  if (depth > 8) return "[truncated]";
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return sanitize_trace_string(value, key);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 200).map((item) => sanitize_trace_value(item, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_TRACE_KEY.test(k)) {
        out[k] = "[redacted]";
      } else {
        out[k] = sanitize_trace_value(v, depth + 1, k);
      }
    }
    return out;
  }
  return String(value);
}

export function sanitize_trace_events(events: readonly TraceEvent[]): TraceEvent[] {
  const out: TraceEvent[] = [];
  for (const ev of events) {
    if (!ev || typeof ev !== "object") continue;
    if (typeof ev.name === "string" && DROPPED_TRACE_EVENT_NAMES.has(ev.name)) continue;
    const copy: TraceEvent = {};
    for (const [k, v] of Object.entries(ev)) {
      if (k === "args") {
        copy.args = sanitize_trace_value(v, 0) as Record<string, unknown>;
      } else if (typeof v === "string") {
        copy[k] = sanitize_trace_string(v, k);
      } else {
        copy[k] = v;
      }
    }
    out.push(copy);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Browser support helper
// ---------------------------------------------------------------------------

export function assert_chromium_only(is_bidi: boolean, tool_name: string): void {
  if (is_bidi) {
    throw new Error(
      `${tool_name} is not supported on Firefox yet. Use a Chromium-family browser (Chrome, Brave, Edge, or Chromium).`,
    );
  }
}

// ---------------------------------------------------------------------------
// Throttling helpers
// ---------------------------------------------------------------------------

export function normalize_network_preset(raw: string): NetworkPresetName {
  const key = raw.trim().toLowerCase().replace(/-/g, "_");
  if (Object.hasOwn(NETWORK_THROTTLING_PRESETS, key)) {
    return key as NetworkPresetName;
  }
  throw new Error(
    `Unknown network throttling preset "${raw}". Use one of: ${Object.keys(NETWORK_THROTTLING_PRESETS).join(", ")}.`,
  );
}

export function resolve_throttling_options(opts: {
  network?: string;
  cpu?: string;
  cpu_rate?: number;
  latency_ms?: number;
  download_kbps?: number;
  upload_kbps?: number;
  offline?: boolean;
  reset?: boolean;
}): { network?: NetworkThrottlingSpec; cpu_rate?: number; reset: boolean } {
  if (opts.reset) {
    return {
      network: { preset: "none", ...NETWORK_THROTTLING_PRESETS.none },
      cpu_rate: 1,
      reset: true,
    };
  }

  let network: NetworkThrottlingSpec | undefined;
  const has_custom_net =
    opts.latency_ms !== undefined ||
    opts.download_kbps !== undefined ||
    opts.upload_kbps !== undefined ||
    opts.offline !== undefined;

  if (opts.network !== undefined) {
    const preset = normalize_network_preset(opts.network);
    network = { preset, ...NETWORK_THROTTLING_PRESETS[preset] };
  } else if (has_custom_net) {
    network = { preset: "custom", ...NETWORK_THROTTLING_PRESETS.none };
  }

  if (network && has_custom_net) {
    if (opts.offline !== undefined) network.offline = opts.offline;
    if (opts.latency_ms !== undefined) network.latency_ms = Math.max(0, Math.min(opts.latency_ms, 60_000));
    if (opts.download_kbps !== undefined) {
      network.download_bps = opts.download_kbps < 0 ? -1 : Math.round((opts.download_kbps * 1024) / 8);
    }
    if (opts.upload_kbps !== undefined) {
      network.upload_bps = opts.upload_kbps < 0 ? -1 : Math.round((opts.upload_kbps * 1024) / 8);
    }
    if (opts.network === undefined) network.preset = "custom";
  }

  let cpu_rate: number | undefined;
  if (opts.cpu !== undefined) {
    const key = opts.cpu.trim().toLowerCase() as CpuPresetName;
    if (!Object.hasOwn(CPU_THROTTLING_PRESETS, key)) {
      throw new Error(`Unknown CPU throttling preset "${opts.cpu}". Use one of: ${Object.keys(CPU_THROTTLING_PRESETS).join(", ")}.`);
    }
    cpu_rate = CPU_THROTTLING_PRESETS[key];
  }
  if (opts.cpu_rate !== undefined) {
    if (!Number.isFinite(opts.cpu_rate) || opts.cpu_rate < 1 || opts.cpu_rate > 20) {
      throw new Error("cpu_rate must be a number between 1 and 20.");
    }
    cpu_rate = opts.cpu_rate;
  }

  if (network === undefined && cpu_rate === undefined) {
    throw new Error("set_throttling needs at least one of: network, cpu, cpu_rate, custom network values, or reset: true.");
  }

  return { network, cpu_rate, reset: false };
}

// ---------------------------------------------------------------------------
// In-page PerformanceObserver snippet (local-only, zero external access)
// ---------------------------------------------------------------------------

export const PERF_OBSERVER_INSTALL_SCRIPT = String.raw`(() => {
  try {
    const state = { lcp: null, layout_shifts: [], long_tasks: [] };
    window.__bcm_perf_state = state;
    if (typeof PerformanceObserver !== "function") return true;
    const supported = Array.isArray(PerformanceObserver.supportedEntryTypes) ? PerformanceObserver.supportedEntryTypes : [];
    if (supported.includes("largest-contentful-paint")) {
      const lcp_obs = new PerformanceObserver((list) => {
        const entries = list.getEntries();
        const last = entries[entries.length - 1];
        if (last) state.lcp = { start_ms: Math.round(last.startTime * 10) / 10, size: last.size || 0 };
      });
      lcp_obs.observe({ type: "largest-contentful-paint", buffered: true });
    }
    if (supported.includes("layout-shift")) {
      const cls_obs = new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          if (!e.hadRecentInput && typeof e.value === "number") {
            state.layout_shifts.push({ start_ms: Math.round(e.startTime * 10) / 10, value: e.value });
          }
        }
      });
      cls_obs.observe({ type: "layout-shift", buffered: true });
    }
    if (supported.includes("longtask")) {
      const lt_obs = new PerformanceObserver((list) => {
        for (const e of list.getEntries()) {
          state.long_tasks.push({
            start_ms: Math.round(e.startTime * 10) / 10,
            duration_ms: Math.round(e.duration * 10) / 10,
            name: String(e.name || "self"),
          });
        }
      });
      lt_obs.observe({ type: "longtask", buffered: true });
    }
    return true;
  } catch {
    return false;
  }
})()`;

export const PERF_METRICS_READ_SCRIPT = String.raw`(() => {
  const nav = performance.getEntriesByType("navigation")[0];
  const paints = performance.getEntriesByType("paint") || [];
  const fcp_entry = paints.find((p) => p.name === "first-contentful-paint");
  const resources = (performance.getEntriesByType("resource") || []).map((r) => ({
    url: String(r.name || ""),
    initiator_type: String(r.initiatorType || "other"),
    duration_ms: Math.round((r.duration || 0) * 10) / 10,
    transfer_size: typeof r.transferSize === "number" ? r.transferSize : undefined,
  }));
  const state = window.__bcm_perf_state || { lcp: null, layout_shifts: [], long_tasks: [] };
  const load_time_ms = nav && nav.loadEventEnd > 0 ? Math.round((nav.loadEventEnd - nav.startTime) * 10) / 10 : null;
  const dom_content_loaded_ms = nav && nav.domContentLoadedEventEnd > 0 ? Math.round((nav.domContentLoadedEventEnd - nav.startTime) * 10) / 10 : null;
  return {
    url: location.href,
    load_time_ms,
    dom_content_loaded_ms,
    first_contentful_paint_ms: fcp_entry ? Math.round(fcp_entry.startTime * 10) / 10 : null,
    lcp: state.lcp,
    layout_shifts: state.layout_shifts,
    long_tasks: state.long_tasks,
    resources,
  };
})()`;

export interface PagePerfSnapshot {
  url?: string;
  load_time_ms: number | null;
  dom_content_loaded_ms: number | null;
  first_contentful_paint_ms: number | null;
  lcp: { start_ms: number; size: number } | null;
  layout_shifts: Array<{ start_ms: number; value: number }>;
  long_tasks: Array<{ start_ms: number; duration_ms: number; name: string }>;
  resources: Array<{ url: string; initiator_type: string; duration_ms: number; transfer_size?: number }>;
}

/**
 * Summarize a completed performance trace by combining in-page Performance API snapshots,
 * observed network entries (sanitised), and raw CDP trace events.
 */
export function build_trace_summary(params: {
  duration_ms: number;
  page_snapshot?: PagePerfSnapshot;
  network_entries?: readonly NetworkEntry[];
  trace_events: readonly TraceEvent[];
}): PerformanceTraceSummary {
  const { duration_ms, page_snapshot, network_entries = [], trace_events } = params;

  // 1. Long tasks: prefer in-page PerformanceObserver entries, fall back to CDP trace RunTask events >= 50ms.
  let long_tasks_list: Array<{ start_ms: number; duration_ms: number; name: string }> = [];
  if (page_snapshot?.long_tasks && page_snapshot.long_tasks.length > 0) {
    long_tasks_list = page_snapshot.long_tasks.map((t) => ({
      start_ms: round1(t.start_ms),
      duration_ms: round1(t.duration_ms),
      name: sanitizeText(t.name, 80),
    }));
  } else {
    let base_ts = Infinity;
    for (const ev of trace_events) {
      if (typeof ev.ts === "number" && ev.ts < base_ts) base_ts = ev.ts;
    }
    for (const ev of trace_events) {
      if (
        (ev.name === "RunTask" || ev.name === "ThreadControllerImpl::RunTask") &&
        typeof ev.dur === "number" &&
        ev.dur >= LONG_TASK_THRESHOLD_MS * 1000
      ) {
        const dur_ms = round1(ev.dur / 1000);
        const start_ms = typeof ev.ts === "number" && Number.isFinite(base_ts) ? round1((ev.ts - base_ts) / 1000) : 0;
        long_tasks_list.push({ start_ms, duration_ms: dur_ms, name: ev.name });
      }
    }
  }

  let total_blocking_ms = 0;
  let max_duration_ms = 0;
  for (const t of long_tasks_list) {
    if (t.duration_ms > LONG_TASK_THRESHOLD_MS) {
      total_blocking_ms += t.duration_ms - LONG_TASK_THRESHOLD_MS;
    }
    if (t.duration_ms > max_duration_ms) max_duration_ms = t.duration_ms;
  }
  const top_long_tasks = [...long_tasks_list]
    .sort((a, b) => b.duration_ms - a.duration_ms)
    .slice(0, MAX_TOP_LONG_TASKS);

  // 2. Layout shifts: prefer PerformanceObserver entries, fall back to trace LayoutShift events.
  let cls_score = 0;
  let shift_count = 0;
  if (page_snapshot?.layout_shifts && page_snapshot.layout_shifts.length > 0) {
    for (const s of page_snapshot.layout_shifts) {
      cls_score += s.value;
      shift_count += 1;
    }
  } else {
    for (const ev of trace_events) {
      if (ev.name === "LayoutShift") {
        const data = (ev.args as Record<string, any> | undefined)?.data;
        if (data && !data.had_recent_input && typeof data.score === "number") {
          cls_score += data.score;
          shift_count += 1;
        }
      }
    }
  }

  // 3. Largest Contentful Paint: prefer PerformanceObserver, fall back to trace candidate.
  let largest_paint_ms: number | null = page_snapshot?.lcp ? round1(page_snapshot.lcp.start_ms) : null;
  if (largest_paint_ms === null) {
    let nav_ts: number | undefined;
    let lcp_ts: number | undefined;
    for (const ev of trace_events) {
      if (ev.name === "navigationStart" && typeof ev.ts === "number") {
        nav_ts = ev.ts;
      } else if (ev.name === "largestContentfulPaint::Candidate" && typeof ev.ts === "number") {
        lcp_ts = ev.ts;
      }
    }
    if (nav_ts !== undefined && lcp_ts !== undefined && lcp_ts >= nav_ts) {
      largest_paint_ms = round1((lcp_ts - nav_ts) / 1000);
    }
  }

  // 4. Slowest requests: merge PerformanceResourceTiming and observed NetworkEntry (all URLs sanitised).
  const by_url = new Map<string, SlowRequestSummary>();
  for (const r of page_snapshot?.resources ?? []) {
    const clean_url = sanitizeUrl(r.url);
    if (!clean_url) continue;
    const prev = by_url.get(clean_url);
    if (!prev || r.duration_ms > prev.duration_ms) {
      by_url.set(clean_url, {
        url: clean_url,
        initiator_type: sanitizeText(r.initiator_type || "other", 40),
        duration_ms: round1(r.duration_ms),
        ...(r.transfer_size !== undefined ? { transfer_size: r.transfer_size } : {}),
      });
    }
  }
  for (const n of network_entries) {
    const clean_url = sanitizeUrl(n.url);
    if (!clean_url) continue;
    const dur = typeof n.durationMs === "number" ? round1(n.durationMs) : 0;
    const existing = by_url.get(clean_url);
    if (existing) {
      existing.method = n.method;
      if (n.status !== undefined) existing.status = n.status;
      if (dur > existing.duration_ms) existing.duration_ms = dur;
    } else {
      by_url.set(clean_url, {
        url: clean_url,
        initiator_type: sanitizeText(n.type || "network", 40),
        method: n.method,
        ...(n.status !== undefined ? { status: n.status } : {}),
        duration_ms: dur,
      });
    }
  }
  const slowest_requests = Array.from(by_url.values())
    .sort((a, b) => b.duration_ms - a.duration_ms)
    .slice(0, MAX_SLOWEST_REQUESTS);

  return {
    duration_ms: round1(duration_ms),
    load_time_ms: page_snapshot?.load_time_ms ?? null,
    dom_content_loaded_ms: page_snapshot?.dom_content_loaded_ms ?? null,
    first_contentful_paint_ms: page_snapshot?.first_contentful_paint_ms ?? null,
    largest_paint_ms,
    long_tasks: {
      count: long_tasks_list.length,
      total_blocking_ms: round1(total_blocking_ms),
      max_duration_ms: round1(max_duration_ms),
      top: top_long_tasks,
    },
    layout_shifts: {
      cls_score: Math.round(cls_score * 10_000) / 10_000,
      count: shift_count,
    },
    slowest_requests,
    trace_event_count: trace_events.length,
  };
}

function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

// ---------------------------------------------------------------------------
// Local-only Page Audit (Accessibility, Best Practices, SEO)
// ---------------------------------------------------------------------------

export const ALL_AUDIT_CATEGORIES: readonly AuditCategory[] = ["accessibility", "best_practices", "seo"];

export const PAGE_AUDIT_DOM_SCRIPT = String.raw`(() => {
  const sample_tag = (el) => {
    const tag = el.tagName ? el.tagName.toLowerCase() : "node";
    const id = el.id ? "#" + el.id : "";
    const src = el.getAttribute && el.getAttribute("src") ? ' src="' + el.getAttribute("src").slice(0, 120) + '"' : "";
    const href = el.getAttribute && el.getAttribute("href") ? ' href="' + el.getAttribute("href").slice(0, 120) + '"' : "";
    const name = el.getAttribute && el.getAttribute("name") ? ' name="' + el.getAttribute("name").slice(0, 60) + '"' : "";
    return "<" + tag + id + name + src + href + ">";
  };

  const is_visible = (el) => {
    if (!el || el.hidden || el.getAttribute("aria-hidden") === "true") return false;
    const style = getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden";
  };

  const accessible_name = (el) => {
    const aria = (el.getAttribute("aria-label") || "").trim();
    if (aria) return aria;
    const labelled_by = (el.getAttribute("aria-labelledby") || "").trim();
    if (labelled_by) {
      const text = labelled_by.split(/\s+/).map((id) => document.getElementById(id)?.textContent || "").join(" ").trim();
      if (text) return text;
    }
    if (el.id) {
      const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
      if (lbl && (lbl.textContent || "").trim()) return lbl.textContent.trim();
    }
    const parent_lbl = el.closest && el.closest("label");
    if (parent_lbl && (parent_lbl.textContent || "").trim()) return parent_lbl.textContent.trim();
    const title = (el.getAttribute("title") || "").trim();
    if (title) return title;
    const alt = (el.getAttribute("alt") || "").trim();
    if (alt) return alt;
    const txt = (el.textContent || "").trim();
    if (txt) return txt;
    const img_alt = el.querySelector && el.querySelector("img[alt]")?.getAttribute("alt");
    return (img_alt || "").trim();
  };

  const imgs = Array.from(document.querySelectorAll("img"));
  const imgs_missing_alt = imgs.filter((i) => !i.hasAttribute("alt") && i.getAttribute("role") !== "presentation" && i.getAttribute("aria-hidden") !== "true");
  const imgs_unsized = imgs.filter((i) => is_visible(i) && (!i.hasAttribute("width") || !i.hasAttribute("height")));

  const controls = Array.from(document.querySelectorAll("input, select, textarea")).filter((el) => {
    if (!is_visible(el)) return false;
    const type = (el.getAttribute("type") || "").toLowerCase();
    return !["hidden", "submit", "button", "reset", "image"].includes(type);
  });
  const unlabeled_controls = controls.filter((el) => !accessible_name(el));

  const buttons = Array.from(document.querySelectorAll('button, [role="button"]')).filter(is_visible);
  const unnamed_buttons = buttons.filter((el) => !accessible_name(el));

  const links = Array.from(document.querySelectorAll("a[href]")).filter(is_visible);
  const unnamed_links = links.filter((el) => !accessible_name(el));
  const generic_link_re = /^(click here|here|more|read more|learn more|link|details)$/i;
  const generic_links = links.filter((el) => generic_link_re.test((el.textContent || "").trim()));
  const unsafe_blank_links = links.filter((el) => {
    if ((el.getAttribute("target") || "").toLowerCase() !== "_blank") return false;
    const rel = (el.getAttribute("rel") || "").toLowerCase().split(/\s+/);
    return !rel.includes("noopener") && !rel.includes("noreferrer");
  });

  const headings = Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).filter(is_visible);
  const h1_count = headings.filter((h) => h.tagName === "H1").length;
  const skipped_headings = [];
  let prev_level = 0;
  for (const h of headings) {
    const level = Number(h.tagName.slice(1));
    if (prev_level > 0 && level > prev_level + 1) {
      skipped_headings.push("h" + prev_level + " -> h" + level);
    }
    prev_level = level;
  }

  const positive_tabindex = Array.from(document.querySelectorAll("[tabindex]")).filter((el) => {
    const v = Number(el.getAttribute("tabindex"));
    return Number.isFinite(v) && v > 0;
  });

  const id_counts = new Map();
  for (const el of document.querySelectorAll("[id]")) {
    const id = el.id;
    if (id) id_counts.set(id, (id_counts.get(id) || 0) + 1);
  }
  const duplicate_ids = Array.from(id_counts.entries()).filter(([, c]) => c > 1).map(([id]) => "#" + id);

  const deprecated_els = Array.from(document.querySelectorAll("font, center, marquee, blink, big, strike"));

  const is_https = location.protocol === "https:";
  const mixed_content = is_https
    ? Array.from(document.querySelectorAll("[src], link[href]"))
        .map((el) => el.getAttribute("src") || el.getAttribute("href") || "")
        .filter((u) => /^http:\/\//i.test(u))
    : [];

  const meta_desc = document.querySelector('meta[name="description"]')?.getAttribute("content")?.trim() || "";
  const meta_viewport = document.querySelector('meta[name="viewport"]')?.getAttribute("content")?.trim() || "";
  const meta_robots = document.querySelector('meta[name="robots"]')?.getAttribute("content")?.trim() || "";
  const has_charset = Boolean(document.querySelector("meta[charset]") || document.querySelector('meta[http-equiv="content-type" i]'));
  const has_canonical = Boolean(document.querySelector('link[rel="canonical"]')?.getAttribute("href")?.trim());
  const has_main = Boolean(document.querySelector('main, [role="main"]'));

  return {
    url: location.href,
    title: (document.title || "").trim(),
    html_lang: (document.documentElement.getAttribute("lang") || "").trim(),
    compat_mode: document.compatMode,
    has_charset,
    has_main,
    has_canonical,
    meta_desc,
    meta_viewport,
    meta_robots,
    h1_count,
    skipped_headings: skipped_headings.slice(0, 5),
    imgs_missing_alt: { count: imgs_missing_alt.length, samples: imgs_missing_alt.slice(0, 5).map(sample_tag) },
    imgs_unsized: { count: imgs_unsized.length, samples: imgs_unsized.slice(0, 5).map(sample_tag) },
    unlabeled_controls: { count: unlabeled_controls.length, samples: unlabeled_controls.slice(0, 5).map(sample_tag) },
    unnamed_buttons: { count: unnamed_buttons.length, samples: unnamed_buttons.slice(0, 5).map(sample_tag) },
    unnamed_links: { count: unnamed_links.length, samples: unnamed_links.slice(0, 5).map(sample_tag) },
    generic_links: { count: generic_links.length, samples: generic_links.slice(0, 5).map(sample_tag) },
    unsafe_blank_links: { count: unsafe_blank_links.length, samples: unsafe_blank_links.slice(0, 5).map(sample_tag) },
    positive_tabindex: { count: positive_tabindex.length, samples: positive_tabindex.slice(0, 5).map(sample_tag) },
    duplicate_ids: { count: duplicate_ids.length, samples: duplicate_ids.slice(0, 5) },
    deprecated_els: { count: deprecated_els.length, samples: deprecated_els.slice(0, 5).map(sample_tag) },
    mixed_content: { count: mixed_content.length, samples: mixed_content.slice(0, 5) },
  };
})()`;

export interface DomAuditSnapshot {
  url: string;
  title: string;
  html_lang: string;
  compat_mode: string;
  has_charset: boolean;
  has_main: boolean;
  has_canonical: boolean;
  meta_desc: string;
  meta_viewport: string;
  meta_robots: string;
  h1_count: number;
  skipped_headings: string[];
  imgs_missing_alt: { count: number; samples: string[] };
  imgs_unsized: { count: number; samples: string[] };
  unlabeled_controls: { count: number; samples: string[] };
  unnamed_buttons: { count: number; samples: string[] };
  unnamed_links: { count: number; samples: string[] };
  generic_links: { count: number; samples: string[] };
  unsafe_blank_links: { count: number; samples: string[] };
  positive_tabindex: { count: number; samples: string[] };
  duplicate_ids: { count: number; samples: string[] };
  deprecated_els: { count: number; samples: string[] };
  mixed_content: { count: number; samples: string[] };
}

const RELATIVE_URL_WITH_SUFFIX = /(^|[\s"'(<=])((?:\.{1,2})?\/[^\s"'<>?#]*|\?[^\s"'<>#]*|#[^\s"'<>]*)([?#][^\s"'<>]*)/g;
const ELEMENT_ID_IN_SAMPLE = /#([A-Za-z_][\w:.-]*)/g;
const SENSITIVE_ID_WORD = /(token|secret|passw|pwd|auth|session|api[-_]?key|credential|otp|jwt|bearer)/i;

function looks_like_secret_id(id: string): boolean {
  if (SENSITIVE_ID_WORD.test(id)) return true;
  if (id.length >= 16 && /\d/.test(id) && /^[A-Za-z0-9_-]+$/.test(id)) return true;
  if (/^[a-f0-9]{12,}$/i.test(id)) return true;
  return false;
}

/**
 * Redact audit_page samples: strip query strings / fragments from relative URLs (sanitizeText only
 * rewrites absolute http(s) URLs) and hide element IDs that look like tokens or secrets.
 */
export function redact_audit_sample(sample: string): string {
  let s = String(sample ?? "");
  s = s.replace(RELATIVE_URL_WITH_SUFFIX, (_m, pre: string, base: string, suffix: string) =>
    pre + base + (suffix.startsWith("?") ? "?[redacted]" : "#[redacted]"));
  s = s.replace(ELEMENT_ID_IN_SAMPLE, (m, id: string) => (looks_like_secret_id(id) ? "#[redacted]" : m));
  s = s.replace(/\bid=(["'])([^"']*)\1/g, (m, q: string, id: string) => (looks_like_secret_id(id) ? `id=${q}[redacted]${q}` : m));
  return sanitizeText(s, 160);
}

export function build_audit_result(params: {
  target_id: string;
  snapshot: DomAuditSnapshot;
  console_entries?: readonly ConsoleEntry[];
  network_entries?: readonly NetworkEntry[];
  categories?: readonly AuditCategory[];
  max_findings?: number;
}): AuditResult {
  const categories = params.categories && params.categories.length > 0
    ? Array.from(new Set(params.categories))
    : [...ALL_AUDIT_CATEGORIES];
  const cat_set = new Set<AuditCategory>(categories);
  const max_findings = Math.max(1, Math.min(params.max_findings ?? DEFAULT_MAX_FINDINGS, MAX_AUDIT_FINDINGS));
  const snap = params.snapshot;
  const all_findings: AuditFinding[] = [];

  const push = (
    category: AuditCategory,
    rule_id: string,
    severity: AuditSeverity,
    message: string,
    count: number,
    samples: string[] = [],
  ): void => {
    if (!cat_set.has(category)) return;
    all_findings.push({
      category,
      rule_id,
      severity,
      message,
      count,
      samples: samples.slice(0, 5).map((s) => redact_audit_sample(s)),
    });
  };

  // --- Accessibility ---
  if (!snap.html_lang) {
    push("accessibility", "html_lang", "error", "Document <html> element is missing a lang attribute.", 1);
  }
  if (!snap.title) {
    push("accessibility", "document_title", "error", "Document is missing a non-empty <title> element.", 1);
  }
  if (snap.imgs_missing_alt.count > 0) {
    push("accessibility", "img_alt", "error", "Images are missing an alt attribute.", snap.imgs_missing_alt.count, snap.imgs_missing_alt.samples);
  }
  if (snap.unlabeled_controls.count > 0) {
    push("accessibility", "form_label", "error", "Form controls are missing an accessible label.", snap.unlabeled_controls.count, snap.unlabeled_controls.samples);
  }
  if (snap.unnamed_buttons.count > 0) {
    push("accessibility", "button_name", "error", "Buttons are missing an accessible name.", snap.unnamed_buttons.count, snap.unnamed_buttons.samples);
  }
  if (snap.unnamed_links.count > 0) {
    push("accessibility", "link_name", "warning", "Links are missing an accessible name.", snap.unnamed_links.count, snap.unnamed_links.samples);
  }
  if (!snap.has_main) {
    push("accessibility", "main_landmark", "info", 'Page has no <main> landmark or [role="main"].', 1);
  }
  if (snap.skipped_headings.length > 0) {
    push("accessibility", "heading_order", "warning", "Heading levels skip a level (for example h1 to h3).", snap.skipped_headings.length, snap.skipped_headings);
  }
  if (snap.positive_tabindex.count > 0) {
    push("accessibility", "positive_tabindex", "warning", "Elements use a positive tabindex, which disrupts keyboard focus order.", snap.positive_tabindex.count, snap.positive_tabindex.samples);
  }
  if (snap.duplicate_ids.count > 0) {
    push("accessibility", "duplicate_id", "warning", "Duplicate id attributes found in the DOM.", snap.duplicate_ids.count, snap.duplicate_ids.samples);
  }

  // --- Best Practices ---
  if (snap.compat_mode !== "CSS1Compat") {
    push("best_practices", "doctype", "error", "Page is missing a standards-mode <!DOCTYPE html> declaration.", 1);
  }
  if (!snap.has_charset) {
    push("best_practices", "meta_charset", "warning", "Page is missing a <meta charset> declaration.", 1);
  }
  if (snap.unsafe_blank_links.count > 0) {
    push("best_practices", "target_blank_rel", "warning", 'Links with target="_blank" are missing rel="noopener" or rel="noreferrer".', snap.unsafe_blank_links.count, snap.unsafe_blank_links.samples);
  }
  if (snap.deprecated_els.count > 0) {
    push("best_practices", "deprecated_html", "warning", "Page uses deprecated HTML elements.", snap.deprecated_els.count, snap.deprecated_els.samples);
  }
  if (snap.mixed_content.count > 0) {
    push("best_practices", "mixed_content", "error", "HTTPS page references insecure http:// resources.", snap.mixed_content.count, snap.mixed_content.samples.map((u) => sanitizeUrl(u)));
  }
  if (snap.imgs_unsized.count > 0) {
    push("best_practices", "unsized_images", "info", "Visible images are missing explicit width and height attributes (may cause layout shift).", snap.imgs_unsized.count, snap.imgs_unsized.samples);
  }
  if (/user-scalables*=s*no/i.test(snap.meta_viewport)) {
    push("best_practices", "viewport_zoom", "warning", "Viewport meta tag disables user zooming (user-scalable=no).", 1, [snap.meta_viewport]);
  }
  const console_errors = (params.console_entries ?? []).filter((e) => e.level === "error");
  if (console_errors.length > 0) {
    push(
      "best_practices",
      "console_errors",
      "error",
      "Console errors were recorded on this tab.",
      console_errors.length,
      console_errors.slice(-5).map((e) => sanitizeText(e.text, 160)),
    );
  }
  const failed_requests = (params.network_entries ?? []).filter((n) => Boolean(n.failed) || (n.status ?? 0) >= 400);
  if (failed_requests.length > 0) {
    push(
      "best_practices",
      "failed_requests",
      "error",
      "Network requests failed or returned HTTP 4xx/5xx status.",
      failed_requests.length,
      failed_requests.slice(-5).map((n) => `${n.method} ${sanitizeUrl(n.url)} (${n.failed ?? n.status})`),
    );
  }

  // --- SEO ---
  if (!snap.title) {
    push("seo", "seo_title", "error", "Page is missing a <title> tag.", 1);
  } else if (snap.title.length < 10 || snap.title.length > 70) {
    push("seo", "seo_title_length", "info", `Page title length (${snap.title.length} chars) is outside the recommended 10-70 character range.`, 1, [snap.title]);
  }
  if (!snap.meta_desc) {
    push("seo", "meta_description", "warning", 'Page is missing a <meta name="description"> tag.', 1);
  }
  if (!snap.meta_viewport) {
    push("seo", "meta_viewport", "warning", 'Page is missing a <meta name="viewport"> tag for mobile friendliness.', 1);
  }
  if (!snap.has_canonical) {
    push("seo", "canonical_link", "info", 'Page has no <link rel="canonical"> tag.', 1);
  }
  if (/noindex/i.test(snap.meta_robots)) {
    push("seo", "robots_noindex", "warning", "Page has a robots noindex directive.", 1, [snap.meta_robots]);
  }
  if (snap.h1_count === 0) {
    push("seo", "missing_h1", "warning", "Page has no visible <h1> heading.", 1);
  } else if (snap.h1_count > 1) {
    push("seo", "multiple_h1", "info", `Page has ${snap.h1_count} visible <h1> headings.`, snap.h1_count);
  }
  if (snap.generic_links.count > 0) {
    push("seo", "generic_link_text", "info", 'Links use non-descriptive text (such as "click here" or "read more").', snap.generic_links.count, snap.generic_links.samples);
  }

  const severity_rank: Record<AuditSeverity, number> = { error: 0, warning: 1, info: 2 };
  all_findings.sort((a, b) => severity_rank[a.severity] - severity_rank[b.severity]);

  const by_category: Record<AuditCategory, number> = { accessibility: 0, best_practices: 0, seo: 0 };
  const scores: Record<AuditCategory, number> = { accessibility: 100, best_practices: 100, seo: 100 };
  let errors = 0;
  let warnings = 0;
  let info = 0;

  for (const f of all_findings) {
    by_category[f.category] += 1;
    if (f.severity === "error") {
      errors += 1;
      scores[f.category] = Math.max(0, scores[f.category] - 20);
    } else if (f.severity === "warning") {
      warnings += 1;
      scores[f.category] = Math.max(0, scores[f.category] - 10);
    } else {
      info += 1;
      scores[f.category] = Math.max(0, scores[f.category] - 3);
    }
  }

  return {
    targetId: params.target_id,
    url: sanitizeUrl(snap.url),
    categories,
    scores,
    summary: {
      total_findings: all_findings.length,
      errors,
      warnings,
      info,
      by_category,
    },
    findings: all_findings.slice(0, max_findings),
    note: "Local page audit only; no external field data is fetched.",
  };
}

/**
 * Write a trace file without following symlinks or hard links. The payload goes to a fresh
 * exclusive 0o600 temp file in the destination directory, which is then renamed over the
 * destination, so an existing file with loose permissions is replaced rather than reused.
 */
export function write_trace_file_secure(dest_path: string, payload: string): void {
  const refuse = (detail: string): never => {
    throw new Error(`Refusing to save trace: ${detail}.`);
  };
  try {
    const st = fs.lstatSync(dest_path);
    if (st.isSymbolicLink()) refuse("destination is a symbolic link");
    if (!st.isFile()) refuse("destination is not a regular file");
    if (st.nlink > 1) refuse("destination has more than one hard link");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const dir = path.dirname(dest_path);
  const tmp_path = path.join(dir, `.bcm-trace-${randomBytes(6).toString("hex")}.tmp`);
  const nofollow = (fs.constants as Record<string, number>).O_NOFOLLOW ?? 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | nofollow;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp_path, flags, 0o600);
    fs.writeSync(fd, payload, null, "utf8");
    fs.fchmodSync(fd, 0o600);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp_path, dest_path);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
    try { fs.unlinkSync(tmp_path); } catch { /* ignore */ }
    throw err;
  }
}

export interface TraceScopeFilter {
  target_frame_ids: ReadonlySet<string>;
  foreign_frame_ids: ReadonlySet<string>;
  foreign_url_needles: ReadonlySet<string>;
  renderer_marker: string;
}

const FRAME_ID_KEYS = new Set(["frame", "frameid", "frame_id", "id_ref", "page", "targetid", "target_id", "documentid"]);

function collect_frame_refs(value: unknown, out: Set<string>, depth = 0): void {
  if (depth > 8 || value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const v of value) collect_frame_refs(v, out, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === "string" && FRAME_ID_KEYS.has(k.toLowerCase())) out.add(v);
    else if (typeof v === "object") collect_frame_refs(v, out, depth + 1);
  }
}

/**
 * Keep only trace events that belong to the traced tab. CDP Tracing is browser-wide, so events
 * from other tabs, the browser process, and the network service are dropped unless they are
 * attributed to the target tab's frames. Events that reference a foreign frame/target or a
 * foreign tab URL/origin are always dropped. `identified` is false when the target renderer
 * could not be determined; callers must then refuse to write the raw trace.
 */
export function filter_trace_events_to_target(
  events: readonly TraceEvent[],
  scope: TraceScopeFilter,
): { events: TraceEvent[]; identified: boolean; renderer_pids: number[] } {
  const target_frames = new Set(scope.target_frame_ids);
  const foreign_frames = new Set([...scope.foreign_frame_ids].filter((f) => !target_frames.has(f)));
  const foreign_needles = [...scope.foreign_url_needles].filter((n) => n.length >= 4);

  const renderer_pids = new Set<number>();
  const refs_by_event: Set<string>[] = [];
  const text_by_event: string[] = [];
  for (const ev of events) {
    const refs = new Set<string>();
    if (ev && typeof ev === "object") {
      collect_frame_refs(ev.args, refs);
      if (typeof ev.frame === "string") refs.add(ev.frame);
    }
    refs_by_event.push(refs);
    const text = ev && typeof ev === "object" ? JSON.stringify(ev) : "";
    text_by_event.push(text);
    if (typeof ev?.pid !== "number") continue;
    const mentions_marker = Boolean(scope.renderer_marker) && text.includes(scope.renderer_marker);
    const mentions_target = [...refs].some((r) => target_frames.has(r));
    if (mentions_marker || mentions_target) renderer_pids.add(ev.pid);
  }

  const identified = renderer_pids.size > 0;
  const kept: TraceEvent[] = [];
  if (!identified) return { events: kept, identified, renderer_pids: [] };

  events.forEach((ev, i) => {
    if (!ev || typeof ev !== "object" || typeof ev.pid !== "number") return;
    if (!renderer_pids.has(ev.pid)) return;
    const refs = refs_by_event[i];
    const text = text_by_event[i];
    if ([...refs].some((r) => foreign_frames.has(r))) return;
    if (foreign_needles.some((n) => text.includes(n))) return;
    // Same-site tabs can share one renderer process: on a shared pid keep only events that are
    // attributed to a target frame, carry no frame attribution at all and no URL, or are metadata.
    const attributed_to_target = [...refs].some((r) => target_frames.has(r));
    if (!attributed_to_target && refs.size > 0) return;
    kept.push(ev);
  });
  return { events: kept, identified, renderer_pids: [...renderer_pids] };
}

// ---------------------------------------------------------------------------
// Stateful trace & throttling tracker per Companion instance
// ---------------------------------------------------------------------------

export class PerfDebugTracker {
  private readonly active_traces = new Map<string, ActiveTraceSession>();
  private readonly throttling_by_tab = new Map<string, TabThrottlingState>();

  get_renderer_marker(target_id: string): string | undefined {
    return this.active_traces.get(target_id)?.renderer_marker;
  }

  get_trace_for_tab(target_id: string): ActiveTraceSession | undefined {
    return this.active_traces.get(target_id);
  }

  get_trace_for_browser(browser_key: string): ActiveTraceSession | undefined {
    for (const trace of this.active_traces.values()) {
      if (trace.browser_key === browser_key) return trace;
    }
    return undefined;
  }

  get_throttling(target_id: string): TabThrottlingState | undefined {
    return this.throttling_by_tab.get(target_id);
  }

  set_throttling_state(target_id: string, state: TabThrottlingState): void {
    this.throttling_by_tab.set(target_id, state);
  }

  /**
   * Called when a tab enters privacy stand-off: taint and discard any buffered trace events
   * immediately so sensitive pages are never traced or saved.
   */
  mark_privacy_locked(_target_id: string): void {
    // CDP Tracing records the whole browser, so a privacy lock on ANY tab taints every active
    // trace (fail closed), not only a trace on the locked tab itself.
    for (const trace of this.active_traces.values()) {
      trace.privacy_tainted = true;
      trace.events.length = 0;
    }
  }

  /** Taint the active trace of one browser and drop its buffered events. */
  taint_browser_trace(browser_key: string): void {
    const trace = this.get_trace_for_browser(browser_key);
    if (!trace) return;
    trace.privacy_tainted = true;
    trace.events.length = 0;
  }

  /** Record which frames/URLs belong to the traced tab and which belong to other tabs. */
  record_trace_scope(target_id: string, scope: {
    target_frame_ids?: Iterable<string>;
    foreign_frame_ids?: Iterable<string>;
    foreign_url_needles?: Iterable<string>;
  }): void {
    const trace = this.active_traces.get(target_id);
    if (!trace) return;
    for (const f of scope.target_frame_ids ?? []) trace.target_frame_ids.add(f);
    for (const f of scope.foreign_frame_ids ?? []) trace.foreign_frame_ids.add(f);
    for (const u of scope.foreign_url_needles ?? []) trace.foreign_url_needles.add(u);
  }

  async start_trace(params: {
    target_id: string;
    browser_key: string;
    session_id: string;
    client: ProtocolClient;
    network_start_index: number;
    categories?: string[];
    reload?: boolean;
  }): Promise<{ started: true; targetId: string; categories: string[]; reloaded: boolean }> {
    const existing_on_browser = this.get_trace_for_browser(params.browser_key);
    if (existing_on_browser) {
      throw new Error(
        `A performance trace is already running on tab ${existing_on_browser.target_id}. Stop it with performance_trace({ action: "stop" }) first.`,
      );
    }

    const categories = params.categories && params.categories.length > 0
      ? params.categories.filter((c) => !/screenshot/i.test(c))
      : [...DEFAULT_TRACE_CATEGORIES];

    // Install in-page PerformanceObserver both for the current document and future navigations/reloads.
    let script_identifier: string | undefined;
    try {
      const added = await params.client.send<{ identifier?: string }>(
        "Page.addScriptToEvaluateOnNewDocument",
        { source: PERF_OBSERVER_INSTALL_SCRIPT },
        params.session_id,
      );
      script_identifier = added?.identifier;
    } catch { /* best-effort */ }
    await params.client.send(
      "Runtime.evaluate",
      { expression: PERF_OBSERVER_INSTALL_SCRIPT, returnByValue: true },
      params.session_id,
    ).catch(() => undefined);

    const session: ActiveTraceSession = {
      target_id: params.target_id,
      browser_key: params.browser_key,
      session_id: params.session_id,
      client: params.client,
      started_at: Date.now(),
      categories,
      events: [],
      dropped_events: 0,
      network_start_index: params.network_start_index,
      script_identifier,
      privacy_tainted: false,
      target_frame_ids: new Set([params.target_id]),
      foreign_frame_ids: new Set(),
      foreign_url_needles: new Set(),
      renderer_marker: `bcm-trace-scope-${randomBytes(8).toString("hex")}`,
      unsubscribe: () => {},
    };

    session.unsubscribe = params.client.onEvent((method, event_params) => {
      if (method === "Tracing.dataCollected") {
        if (session.privacy_tainted) return;
        const batch = Array.isArray(event_params?.value) ? (event_params.value as TraceEvent[]) : [];
        for (const ev of batch) {
          if (session.events.length < MAX_TRACE_EVENTS) {
            session.events.push(ev);
          } else {
            session.dropped_events += 1;
          }
        }
      } else if (method === "Tracing.tracingComplete") {
        session.complete_resolve?.();
      }
    });

    try {
      await params.client.send("Tracing.start", {
        transferMode: "ReportEvents",
        traceConfig: {
          recordMode: "recordUntilFull",
          includedCategories: categories,
        },
      });
    } catch (err) {
      session.unsubscribe();
      if (script_identifier) {
        await params.client.send("Page.removeScriptToEvaluateOnNewDocument", { identifier: script_identifier }, params.session_id).catch(() => undefined);
      }
      throw err;
    }

    this.active_traces.set(params.target_id, session);

    if (params.reload) {
      await params.client.send("Page.reload", { ignoreCache: false }, params.session_id).catch(() => undefined);
    }

    return {
      started: true,
      targetId: params.target_id,
      categories,
      reloaded: Boolean(params.reload),
    };
  }

  async abort_trace(target_id: string): Promise<void> {
    const session = this.active_traces.get(target_id);
    if (!session) return;
    this.active_traces.delete(target_id);
    session.events.length = 0;
    try {
      if (!session.client.isClosed) {
        await session.client.send("Tracing.end", {}, undefined, 3000).catch(() => undefined);
        if (session.script_identifier) {
          await session.client.send(
            "Page.removeScriptToEvaluateOnNewDocument",
            { identifier: session.script_identifier },
            session.session_id,
            2000,
          ).catch(() => undefined);
        }
      }
    } finally {
      session.unsubscribe();
    }
  }

  async stop_trace(params: {
    target_id: string;
    session_id: string;
    profile_dir: string;
    network_entries: readonly NetworkEntry[];
    save_path?: string;
    evaluate_snapshot: () => Promise<PagePerfSnapshot | undefined>;
  }): Promise<{
    stopped: true;
    targetId: string;
    summary: PerformanceTraceSummary;
    saved_path?: string;
    saved_bytes?: number;
    dropped_events?: number;
    note: string;
  }> {
    const session = this.active_traces.get(params.target_id);
    if (!session) {
      throw new Error(`No active performance trace on tab ${params.target_id}. Call performance_trace({ action: "start" }) first.`);
    }

    // Resolve and validate save_path BEFORE ending the trace if possible, or right after.
    const resolved_save_path = params.save_path
      ? resolve_safe_trace_path(params.save_path, default_trace_dir(params.profile_dir))
      : undefined;

    this.active_traces.delete(params.target_id);

    const complete_promise = new Promise<void>((resolve) => {
      session.complete_resolve = resolve;
      setTimeout(resolve, TRACE_END_TIMEOUT_MS).unref();
    });

    try {
      if (!session.client.isClosed) {
        await session.client.send("Tracing.end", {}, undefined, TRACE_END_TIMEOUT_MS).catch(() => undefined);
        await complete_promise;
      }
    } finally {
      session.unsubscribe();
      if (session.script_identifier && !session.client.isClosed) {
        await session.client.send(
          "Page.removeScriptToEvaluateOnNewDocument",
          { identifier: session.script_identifier },
          params.session_id,
          2000,
        ).catch(() => undefined);
      }
    }

    const duration_ms = Math.max(0, Date.now() - session.started_at);
    const page_snapshot = await params.evaluate_snapshot().catch(() => undefined);
    const trace_network = params.network_entries.slice(session.network_start_index);
    const scoped = filter_trace_events_to_target(session.events, {
      target_frame_ids: session.target_frame_ids,
      foreign_frame_ids: session.foreign_frame_ids,
      foreign_url_needles: session.foreign_url_needles,
      renderer_marker: session.renderer_marker,
    });
    if (resolved_save_path && !scoped.identified) {
      session.events.length = 0;
      throw new Error(
        "Refusing to save trace: the traced tab's renderer process could not be identified, so browser-wide trace events cannot be filtered to this tab.",
      );
    }
    const sanitized_events = sanitize_trace_events(scoped.events);
    // Remove the scope marker events from the exported trace.
    for (let i = sanitized_events.length - 1; i >= 0; i--) {
      if (JSON.stringify(sanitized_events[i]).includes(session.renderer_marker)) sanitized_events.splice(i, 1);
    }
    const summary = build_trace_summary({
      duration_ms,
      page_snapshot,
      network_entries: trace_network,
      trace_events: sanitized_events,
    });

    let saved_path: string | undefined;
    let saved_bytes: number | undefined;
    if (resolved_save_path) {
      fs.mkdirSync(path.dirname(resolved_save_path), { recursive: true, mode: 0o700 });
      const payload = JSON.stringify(
        {
          metadata: {
            targetId: params.target_id,
            started_at: new Date(session.started_at).toISOString(),
            duration_ms: summary.duration_ms,
            categories: session.categories,
            sanitized: true,
          },
          summary,
          traceEvents: sanitized_events,
        },
        null,
        2,
      );
      write_trace_file_secure(resolved_save_path, payload);
      saved_path = resolved_save_path;
      saved_bytes = Buffer.byteLength(payload, "utf8");
    }

    return {
      stopped: true,
      targetId: params.target_id,
      summary,
      ...(saved_path ? { saved_path, saved_bytes } : {}),
      ...(session.dropped_events > 0 ? { dropped_events: session.dropped_events } : {}),
      note: "Local performance trace only; URLs, tokens, cookies and headers are redacted and no external field data is fetched.",
    };
  }

  cleanup_tab(target_id: string): void {
    this.throttling_by_tab.delete(target_id);
    if (this.active_traces.has(target_id)) {
      void this.abort_trace(target_id);
    }
  }

  cleanup_all(): void {
    this.throttling_by_tab.clear();
    for (const tid of Array.from(this.active_traces.keys())) {
      void this.abort_trace(tid);
    }
  }
}
