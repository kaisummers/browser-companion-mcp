/**
 * AG-CR-108: Short element references (e1, e2, ...) with page-generation / DOM-version
 * tracking, stale-ref rejection, and compact post-action page read-outs (full or diff).
 *
 * Security invariants:
 * - Never reads or emits values of password, payment-card, or MFA/OTP fields.
 * - Fails closed on invalid syntax, missing snapshot, navigation, DOM mutation, detached nodes,
 *   or elements that became sensitive.
 * - Strictly caps read-out size to protect context budgets.
 */

import crypto from "node:crypto";
import { jsString, withHelpers } from "./page-helpers.js";

export const ELEMENT_REF_RE = /^e[1-9]\d{0,4}$/;
export const STALE_REF_ERROR = "page changed, read it again";
export const DEFAULT_READOUT_MAX_CHARS = 4000;
export const DEFAULT_READOUT_MAX_ITEMS = 80;
export const MAX_READOUT_CHARS_LIMIT = 16000;

export type PostActionReadoutMode = "off" | "full" | "diff";

export interface SensitiveFieldMeta {
  tag?: string;
  type?: string;
  name?: string;
  id?: string;
  autocomplete?: string;
  label?: string;
  placeholder?: string;
}

export interface CompactElementItem {
  ref: string;
  role: string;
  name: string;
  states?: string[];
  value?: string;
}

export interface ElementRefEntry {
  ref: string;
  selector: string;
  frame_id?: string;
  role: string;
  name: string;
  tag: string;
  type?: string;
  states: string[];
  value?: string;
}

export interface CompactPageReadout {
  mode: "full";
  ref_generation: number;
  url: string;
  title: string;
  total_elements: number;
  truncated: boolean;
  elements: CompactElementItem[];
  text: string;
}

export interface CompactPageDiffReadout {
  mode: "diff";
  ref_generation: number;
  url: string;
  title: string;
  changed: boolean;
  url_changed: boolean;
  title_changed: boolean;
  total_elements: number;
  unchanged_count: number;
  truncated: boolean;
  added: CompactElementItem[];
  updated: Array<{
    ref: string;
    role: string;
    name: string;
    states?: string[];
    value?: string;
    prev_value?: string;
    prev_states?: string[];
  }>;
  removed: Array<{ ref: string; role: string; name: string }>;
  text: string;
}

export interface LockedPageReadout {
  mode: PostActionReadoutMode;
  locked: true;
  reason?: string;
  text: string;
}

export type PageReadoutResult = CompactPageReadout | CompactPageDiffReadout | LockedPageReadout;

export interface TabRefSnapshot {
  generation: number;
  token: string;
  url: string;
  title: string;
  dom_version: number;
  created_at: number;
  refs: Map<string, ElementRefEntry>;
  selector_to_ref: Map<string, string>;
  readout: CompactPageReadout;
}

export class StaleElementRefError extends Error {
  constructor(public readonly ref: string, detail?: string) {
    super(
      detail
        ? `Element ref ${ref} is stale: ${STALE_REF_ERROR} (${detail})`
        : `Element ref ${ref} is stale: ${STALE_REF_ERROR}`,
    );
    this.name = "StaleElementRefError";
  }
}

export class SensitiveElementRefError extends Error {
  constructor(public readonly ref: string) {
    super(`Refusing to access element ref ${ref}: target is a sensitive password, OTP, or payment-card field.`);
    this.name = "SensitiveElementRefError";
  }
}

export function is_valid_element_ref(ref: string): boolean {
  return typeof ref === "string" && ELEMENT_REF_RE.test(ref);
}

export function assert_valid_element_ref(ref: string): string {
  if (!is_valid_element_ref(ref)) {
    throw new Error(`Invalid element ref "${String(ref)}". Expected a short ref like "e1" from extract_page.`);
  }
  return ref;
}

export function parse_read_after_mode(raw: string | undefined): PostActionReadoutMode {
  if (raw === undefined || raw.trim() === "") return "off";
  const norm = raw.trim().toLowerCase();
  if (norm === "off" || norm === "none" || norm === "false" || norm === "0") return "off";
  if (norm === "full" || norm === "compact" || norm === "true" || norm === "1") return "full";
  if (norm === "diff" || norm === "changes") return "diff";
  throw new Error(`Invalid read-after mode "${raw}". Expected one of: off, full, diff.`);
}

const OTP_FIELD_RE = /(^|[-_.\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\s])/i;
const CARD_FIELD_RE = /(^|[-_.\s])(cc|card)[-_\s]?(number|num|no)|cardnumber|credit[-_\s]?card|cc[-_\s]?(csc|cvv|cvc)|(^|[-_.\s])(cvv|cvc|csc)($|[-_.\s])/i;
const PASSWORD_AC_RE = /^(new-password|current-password)$/i;
const CARD_AC_RE = /^cc-(number|csc|exp|exp-month|exp-year)$/i;

export function is_sensitive_field_meta(meta: SensitiveFieldMeta): boolean {
  const field_type = (meta.type ?? "").trim().toLowerCase();
  if (field_type === "password") return true;
  const ac = (meta.autocomplete ?? "").trim().toLowerCase();
  const ac_last = ac.split(/\s+/).pop() ?? "";
  if (ac === "one-time-code" || PASSWORD_AC_RE.test(ac_last) || CARD_AC_RE.test(ac_last)) return true;
  const probes = [meta.name ?? "", meta.id ?? "", ac, meta.label ?? "", meta.placeholder ?? ""];
  for (const probe of probes) {
    if (!probe) continue;
    if (OTP_FIELD_RE.test(probe) || CARD_FIELD_RE.test(probe)) return true;
  }
  return false;
}

export function infer_element_role(tag_raw: string, type_raw?: string, explicit_role?: string): string {
  const explicit = (explicit_role ?? "").trim().toLowerCase();
  if (explicit) return explicit;
  const tag = tag_raw.trim().toLowerCase();
  const type = (type_raw ?? "").trim().toLowerCase();
  if (tag === "a") return "link";
  if (tag === "button" || tag === "summary") return "button";
  if (tag === "select") return "combobox";
  if (tag === "textarea") return "textbox";
  if (tag === "input") {
    if (type === "checkbox") return "checkbox";
    if (type === "radio") return "radio";
    if (type === "submit" || type === "button" || type === "reset") return "button";
    if (type === "range") return "slider";
    if (type === "search") return "searchbox";
    if (type === "number") return "spinbutton";
    return "textbox";
  }
  return tag || "element";
}

function clean_inline_text(raw: string | undefined, max_len: number): string {
  if (!raw) return "";
  return raw.replace(/\s+/g, " ").trim().slice(0, max_len);
}

export function format_compact_element_line(item: CompactElementItem): string {
  const parts = [item.ref, item.role];
  if (item.name) parts.push(JSON.stringify(item.name));
  if (item.value !== undefined && item.value !== "") parts.push(`value=${JSON.stringify(item.value)}`);
  if (item.states && item.states.length > 0) parts.push(`[${item.states.join(",")}]`);
  return parts.join(" ");
}

function clamp_max_chars(max_chars: number | undefined): number {
  const raw = max_chars ?? DEFAULT_READOUT_MAX_CHARS;
  return Math.max(200, Math.min(Math.floor(raw), MAX_READOUT_CHARS_LIMIT));
}

function clamp_max_items(max_items: number | undefined): number {
  const raw = max_items ?? DEFAULT_READOUT_MAX_ITEMS;
  return Math.max(1, Math.min(Math.floor(raw), 500));
}

export function build_compact_readout(input: {
  ref_generation: number;
  url: string;
  title: string;
  entries: ElementRefEntry[];
  max_chars?: number;
  max_items?: number;
}): CompactPageReadout {
  const max_chars = clamp_max_chars(input.max_chars);
  const max_items = clamp_max_items(input.max_items);
  const safe_title = clean_inline_text(input.title, 120);
  const safe_url = clean_inline_text(input.url, 200);
  const header = `[gen=${input.ref_generation}] ${safe_title || "(untitled)"} (${safe_url})`;
  const lines: string[] = [header.slice(0, max_chars)];
  let used_chars = lines[0].length;
  const elements: CompactElementItem[] = [];
  let truncated = false;

  const limit = Math.min(input.entries.length, max_items);
  if (input.entries.length > max_items) truncated = true;

  for (let i = 0; i < limit; i++) {
    const entry = input.entries[i];
    const sensitive = is_sensitive_field_meta({
      tag: entry.tag,
      type: entry.type,
      label: entry.name,
    });
    const item: CompactElementItem = {
      ref: entry.ref,
      role: entry.role,
      name: clean_inline_text(entry.name, 80),
      ...(entry.states.length > 0 ? { states: [...entry.states] } : {}),
      ...(!sensitive && entry.value !== undefined && entry.value !== "" ? { value: clean_inline_text(entry.value, 60) } : {}),
    };
    const line = format_compact_element_line(item);
    const footer_reserve = 28;
    if (used_chars + 1 + line.length + footer_reserve > max_chars) {
      truncated = true;
      break;
    }
    lines.push(line);
    used_chars += 1 + line.length;
    elements.push(item);
  }

  if (truncated) {
    const omitted = input.entries.length - elements.length;
    const suffix = `... (+${omitted} more, capped)`;
    if (used_chars + 1 + suffix.length <= max_chars) {
      lines.push(suffix);
    }
  }

  let text = lines.join("\n");
  if (text.length > max_chars) text = text.slice(0, max_chars);

  return {
    mode: "full",
    ref_generation: input.ref_generation,
    url: input.url,
    title: input.title,
    total_elements: input.entries.length,
    truncated,
    elements,
    text,
  };
}

function stable_entry_key(entry: ElementRefEntry): string {
  return entry.selector || `${entry.role}::${entry.name}`;
}

function states_equal(a: string[] | undefined, b: string[] | undefined): boolean {
  const la = a ?? [];
  const lb = b ?? [];
  if (la.length !== lb.length) return false;
  for (let i = 0; i < la.length; i++) {
    if (la[i] !== lb[i]) return false;
  }
  return true;
}

export function build_readout_diff(input: {
  prev: TabRefSnapshot | undefined;
  next: TabRefSnapshot;
  max_chars?: number;
}): CompactPageDiffReadout {
  const max_chars = clamp_max_chars(input.max_chars);
  const prev = input.prev;
  const next = input.next;
  const url_changed = prev ? prev.url !== next.url : true;
  const title_changed = prev ? prev.title !== next.title : true;

  const prev_by_key = new Map<string, ElementRefEntry>();
  if (prev) {
    for (const entry of prev.refs.values()) {
      prev_by_key.set(stable_entry_key(entry), entry);
    }
  }

  const next_keys = new Set<string>();
  const added_all: CompactElementItem[] = [];
  const updated_all: CompactPageDiffReadout["updated"] = [];
  let unchanged_count = 0;

  for (const entry of next.refs.values()) {
    const key = stable_entry_key(entry);
    next_keys.add(key);
    const sensitive = is_sensitive_field_meta({ tag: entry.tag, type: entry.type, label: entry.name });
    const next_val = !sensitive && entry.value !== undefined && entry.value !== "" ? clean_inline_text(entry.value, 60) : undefined;
    const item: CompactElementItem = {
      ref: entry.ref,
      role: entry.role,
      name: clean_inline_text(entry.name, 80),
      ...(entry.states.length > 0 ? { states: [...entry.states] } : {}),
      ...(next_val !== undefined ? { value: next_val } : {}),
    };
    const old = prev_by_key.get(key);
    if (!old) {
      added_all.push(item);
    } else {
      const old_sensitive = is_sensitive_field_meta({ tag: old.tag, type: old.type, label: old.name });
      const prev_val = !old_sensitive && old.value !== undefined && old.value !== "" ? clean_inline_text(old.value, 60) : undefined;
      const old_name = clean_inline_text(old.name, 80);
      if (old_name !== item.name || prev_val !== next_val || !states_equal(old.states, entry.states)) {
        updated_all.push({
          ...item,
          ...(prev_val !== next_val && prev_val !== undefined ? { prev_value: prev_val } : {}),
          ...(!states_equal(old.states, entry.states) && old.states.length > 0 ? { prev_states: [...old.states] } : {}),
        });
      } else {
        unchanged_count++;
      }
    }
  }

  const removed_all: Array<{ ref: string; role: string; name: string }> = [];
  if (prev) {
    for (const old of prev.refs.values()) {
      if (!next_keys.has(stable_entry_key(old))) {
        removed_all.push({
          ref: old.ref,
          role: old.role,
          name: clean_inline_text(old.name, 80),
        });
      }
    }
  }

  const changed = url_changed || title_changed || added_all.length > 0 || updated_all.length > 0 || removed_all.length > 0;
  const safe_title = clean_inline_text(next.title, 120);
  const safe_url = clean_inline_text(next.url, 200);
  const header = `[gen=${next.generation} diff] ${safe_title || "(untitled)"} (${safe_url})`;
  const lines: string[] = [header.slice(0, max_chars)];
  let used_chars = lines[0].length;
  let truncated = false;
  const footer_reserve = 28;

  const push_line = (line: string): boolean => {
    if (used_chars + 1 + line.length + footer_reserve > max_chars) {
      truncated = true;
      return false;
    }
    lines.push(line);
    used_chars += 1 + line.length;
    return true;
  };

  if (!changed) {
    push_line(`no changes (${unchanged_count} elements)`);
  } else {
    if (url_changed && prev) push_line(`url: ${clean_inline_text(prev.url, 100)} -> ${clean_inline_text(next.url, 100)}`);
    if (title_changed && prev) push_line(`title: ${clean_inline_text(prev.title, 80)} -> ${clean_inline_text(next.title, 80)}`);
  }

  const added: CompactElementItem[] = [];
  for (const item of added_all) {
    if (!push_line("+ " + format_compact_element_line(item))) break;
    added.push(item);
  }

  const updated: CompactPageDiffReadout["updated"] = [];
  for (const item of updated_all) {
    if (!push_line("~ " + format_compact_element_line(item))) break;
    updated.push(item);
  }

  const removed: Array<{ ref: string; role: string; name: string }> = [];
  for (const item of removed_all) {
    if (!push_line(`- ${item.ref} ${item.role} ${item.name ? JSON.stringify(item.name) : ""}`.trim())) break;
    removed.push(item);
  }

  if (truncated) {
    const suffix = "... (diff capped)";
    if (used_chars + 1 + suffix.length <= max_chars) lines.push(suffix);
  }

  let text = lines.join("\n");
  if (text.length > max_chars) text = text.slice(0, max_chars);

  return {
    mode: "diff",
    ref_generation: next.generation,
    url: next.url,
    title: next.title,
    changed,
    url_changed,
    title_changed,
    total_elements: next.refs.size,
    unchanged_count,
    truncated,
    added,
    updated,
    removed,
    text,
  };
}

export class ElementRefStore {
  private readonly snapshots = new Map<string, TabRefSnapshot>();
  private readonly generations = new Map<string, number>();

  record_snapshot(input: {
    target_id: string;
    token: string;
    url: string;
    title: string;
    dom_version: number;
    entries: ElementRefEntry[];
    max_chars?: number;
    max_items?: number;
  }): TabRefSnapshot {
    const generation = (this.generations.get(input.target_id) ?? 0) + 1;
    this.generations.set(input.target_id, generation);
    const refs = new Map<string, ElementRefEntry>();
    const selector_to_ref = new Map<string, string>();
    for (const entry of input.entries) {
      refs.set(entry.ref, entry);
      if (entry.selector && !selector_to_ref.has(entry.selector)) {
        selector_to_ref.set(entry.selector, entry.ref);
      }
    }
    const readout = build_compact_readout({
      ref_generation: generation,
      url: input.url,
      title: input.title,
      entries: input.entries,
      max_chars: input.max_chars,
      max_items: input.max_items,
    });
    const snapshot: TabRefSnapshot = {
      generation,
      token: input.token,
      url: input.url,
      title: input.title,
      dom_version: input.dom_version,
      created_at: Date.now(),
      refs,
      selector_to_ref,
      readout,
    };
    this.snapshots.set(input.target_id, snapshot);
    return snapshot;
  }

  get_snapshot(target_id: string): TabRefSnapshot | undefined {
    return this.snapshots.get(target_id);
  }

  get_ref(target_id: string, ref_raw: string): { snapshot: TabRefSnapshot; entry: ElementRefEntry } {
    const ref = assert_valid_element_ref(ref_raw);
    const snapshot = this.snapshots.get(target_id);
    if (!snapshot) {
      throw new StaleElementRefError(ref, "no current page snapshot; call extract_page first");
    }
    const entry = snapshot.refs.get(ref);
    if (!entry) {
      throw new StaleElementRefError(ref, `not present in generation ${snapshot.generation}`);
    }
    return { snapshot, entry };
  }

  clear_tab(target_id: string): void {
    this.snapshots.delete(target_id);
  }

  clear_all(): void {
    this.snapshots.clear();
  }
}

export function generate_snapshot_token(): string {
  return "bcm_" + crypto.randomBytes(8).toString("hex");
}

/**
 * In-page JS snippet that ensures a MutationObserver tracks structural DOM changes (childList)
 * while ignoring browser-companion's own visual overlays and head title/favicon changes.
 */
const IN_PAGE_DOM_OBSERVER_JS = String.raw`
  const bcmIsOwnNode = (n) => {
    if (!n || n.nodeType !== 1) return false;
    const id = n.id || "";
    if (id.startsWith("__bcm")) return true;
    if (n.getAttribute && n.getAttribute("data-bcm-overlay") === "1") return true;
    if (window.__bcmHandover && window.__bcmHandover.host === n) return true;
    return false;
  };
  const bcmEnsureDomObserver = () => {
    if (typeof window.__bcm_dom_version !== "number") window.__bcm_dom_version = 1;
    if (window.__bcm_dom_observer) return window.__bcm_dom_version;
    try {
      const mo = new MutationObserver((records) => {
        for (const rec of records) {
          if (rec.type !== "childList") continue;
          const t = rec.target;
          if (t === document.head || (t && t.nodeType === 1 && t.tagName === "TITLE")) continue;
          if (bcmIsOwnNode(t)) continue;
          let meaningful = false;
          for (const n of rec.addedNodes) {
            if (n.nodeType === 1 && !bcmIsOwnNode(n)) { meaningful = true; break; }
          }
          if (!meaningful) {
            for (const n of rec.removedNodes) {
              if (n.nodeType === 1 && !bcmIsOwnNode(n)) { meaningful = true; break; }
            }
          }
          if (meaningful) {
            window.__bcm_dom_version = (window.__bcm_dom_version || 1) + 1;
            break;
          }
        }
      });
      mo.observe(document, { subtree: true, childList: true });
      window.__bcm_dom_observer = mo;
    } catch {}
    return window.__bcm_dom_version;
  };
`;

/**
 * In-page JS snippet for detecting sensitive fields (password, OTP/MFA, payment card)
 * WITHOUT ever reading .value.
 */
const IN_PAGE_SENSITIVE_JS = String.raw`
  const bcmOtpRe = /(^|[-_.\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\s])/i;
  const bcmCardRe = /(^|[-_.\s])(cc|card)[-_\s]?(number|num|no)|cardnumber|credit[-_\s]?card|cc[-_\s]?(csc|cvv|cvc)|(^|[-_.\s])(cvv|cvc|csc)($|[-_.\s])/i;
  const bcmIsSensitiveEl = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || "").toLowerCase();
    if (tag !== "input" && tag !== "textarea") return false;
    const t = (el.getAttribute("type") || el.type || "text").toLowerCase();
    if (t === "password") return true;
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase().trim();
    const acLast = ac.split(/\s+/).pop() || "";
    if (ac === "one-time-code" || /^(new-password|current-password|cc-(number|csc|exp|exp-month|exp-year))$/.test(acLast)) return true;
    const name = el.getAttribute("name") || "";
    const id = el.getAttribute("id") || "";
    if (bcmOtpRe.test(name) || bcmOtpRe.test(id) || bcmOtpRe.test(ac)) return true;
    if (bcmCardRe.test(name) || bcmCardRe.test(id)) return true;
    return false;
  };
`;

/**
 * Build an in-page script that binds a snapshot token + ref->Element map on window.__bcm_ref_state
 * and returns the current dom_version.
 */
export function build_ref_bind_script(
  token: string,
  bindings: Array<{ ref: string; selector: string }>,
): string {
  return withHelpers(`
  ${IN_PAGE_DOM_OBSERVER_JS}
  const dom_version = bcmEnsureDomObserver();
  const nodes = new Map();
  const list = ${JSON.stringify(bindings)};
  for (const item of list) {
    if (!item.selector || item.selector.startsWith("xframe=")) continue;
    try {
      const f = bcmFind(item.selector);
      if (f && f.el) nodes.set(item.ref, f.el);
    } catch {}
  }
  window.__bcm_ref_state = { token: ${jsString(token)}, dom_version, nodes };
  return { dom_version, bound: nodes.size };
`);
}

export interface InPageRefResolveResult {
  ok: boolean;
  stale?: boolean;
  sensitive?: boolean;
  reason?: string;
  x?: number;
  y?: number;
  visible?: boolean;
  disabled?: boolean;
  box?: { x: number; y: number; width: number; height: number; doc_x: number; doc_y: number };
}

/**
 * Build an in-page script that validates snapshot token + dom_version, resolves the bound DOM
 * element for a ref, rejects detached or sensitive elements, and returns viewport coordinates
 * and bounding box.
 */
export function build_ref_resolve_script(opts: {
  token: string;
  expected_dom_version: number;
  ref: string;
  selector: string;
  scroll?: boolean;
  need_point?: boolean;
  need_box?: boolean;
  allow_dom_change?: boolean;
}): string {
  return withHelpers(`
  ${IN_PAGE_DOM_OBSERVER_JS}
  ${IN_PAGE_SENSITIVE_JS}
  const st = window.__bcm_ref_state;
  if (!st || st.token !== ${jsString(opts.token)}) {
    return { ok: false, stale: true, reason: "navigation_or_snapshot_reset" };
  }
  const cur_ver = bcmEnsureDomObserver();
  if (!${opts.allow_dom_change ? "true" : "false"} && cur_ver !== ${opts.expected_dom_version}) {
    return { ok: false, stale: true, reason: "dom_changed" };
  }
  let el = st.nodes && st.nodes.get(${jsString(opts.ref)}) || null;
  let win = (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
  let offset_x = 0, offset_y = 0;
  if (el && !el.isConnected) {
    return { ok: false, stale: true, reason: "detached" };
  }
  if (!el) {
    try {
      const f = bcmFind(${jsString(opts.selector)});
      if (!f || !f.el || !f.el.isConnected) return { ok: false, stale: true, reason: "not_found" };
      el = f.el; win = f.win || window; offset_x = f.offsetX || 0; offset_y = f.offsetY || 0;
    } catch {
      return { ok: false, stale: true, reason: "not_found" };
    }
  } else if (el.ownerDocument !== document) {
    try {
      const f = bcmFind(${jsString(opts.selector)});
      if (f && f.el === el) { offset_x = f.offsetX || 0; offset_y = f.offsetY || 0; win = f.win || win; }
    } catch {}
  }
  if (bcmIsSensitiveEl(el)) {
    return { ok: false, sensitive: true, reason: "sensitive_field" };
  }
  const found = { el, win, doc: el.ownerDocument || document, offsetX: offset_x, offsetY: offset_y };
  const visible = bcmVisible(el, win);
  const disabled = !!(el.disabled || el.getAttribute("aria-disabled") === "true");
  let pt = null;
  if (${opts.need_point !== false ? "true" : "false"}) {
    pt = bcmPoint(found, ${opts.scroll !== false ? "true" : "false"});
  } else if (${opts.scroll === true ? "true" : "false"}) {
    try { el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch {}
  }
  let box = undefined;
  if (${opts.need_box ? "true" : "false"}) {
    if (${opts.scroll !== false ? "true" : "false"}) {
      try { el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" }); } catch {}
    }
    const r = el.getBoundingClientRect();
    box = {
      x: Math.max(0, Math.round(offset_x + r.left)),
      y: Math.max(0, Math.round(offset_y + r.top)),
      width: Math.round(r.width),
      height: Math.round(r.height),
      doc_x: Math.max(0, Math.round(offset_x + r.left + (window.scrollX || 0))),
      doc_y: Math.max(0, Math.round(offset_y + r.top + (window.scrollY || 0))),
    };
  }
  return {
    ok: true,
    visible,
    disabled,
    ...(pt ? { x: pt.x, y: pt.y } : {}),
    ...(box ? { box } : {}),
  };
`);
}

/**
 * In-page script for fast compact page extraction (used by post-action read-outs).
 * Collects interactive elements, roles, names, states, and non-sensitive values,
 * installs the DOM mutation observer, and binds window.__bcm_ref_state in a single round trip.
 */
export function build_compact_extract_script(token: string, max_items: number): string {
  return withHelpers(`
  ${IN_PAGE_DOM_OBSERVER_JS}
  ${IN_PAGE_SENSITIVE_JS}
  const dom_version = bcmEnsureDomObserver();
  const MAX_ITEMS = ${Math.max(10, Math.min(max_items, 500))};
  const sel = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [role=radio], [role=combobox], [role=switch], [onclick], [tabindex]:not([tabindex='-1']), [contenteditable=true]";
  const nodes = new Map();
  const items = [];
  const seen = new Set();
  const collect = (root, prefix, win) => {
    let els = [];
    try { els = Array.from(root.querySelectorAll(sel)); } catch {}
    for (const el of els) {
      if (items.length >= MAX_ITEMS) return;
      if (seen.has(el) || bcmIsOwnNode(el)) continue;
      if (!bcmVisible(el, win)) continue;
      seen.add(el);
      const ref = "e" + (items.length + 1);
      nodes.set(ref, el);
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || (tag === "input" ? el.type : "") || "").toLowerCase() || undefined;
      const explicit_role = el.getAttribute("role") || undefined;
      const sensitive = bcmIsSensitiveEl(el);
      const lab = bcmLabelText(el) || (el.innerText || "").trim() || el.getAttribute("title") || el.getAttribute("placeholder") || el.getAttribute("name") || "";
      const states = [];
      if (el.disabled || el.getAttribute("aria-disabled") === "true") states.push("disabled");
      if (el.required || el.getAttribute("aria-required") === "true") states.push("required");
      if (type === "checkbox" || type === "radio") {
        if (el.checked) states.push("checked");
      } else if (el.getAttribute("aria-checked") === "true") {
        states.push("checked");
      }
      if (el.getAttribute("aria-expanded") === "true") states.push("expanded");
      if (el.getAttribute("aria-selected") === "true") states.push("selected");
      if (el.readOnly) states.push("readonly");
      let value = undefined;
      if (!sensitive) {
        if (tag === "select") {
          const opt = el.options && el.options[el.selectedIndex];
          value = opt ? (opt.text || opt.value || "") : (el.value || "");
        } else if (tag === "textarea" || (tag === "input" && type !== "checkbox" && type !== "radio" && type !== "submit" && type !== "button" && type !== "reset" && type !== "file")) {
          value = String(el.value ?? "");
        } else if (el.isContentEditable) {
          value = String(el.innerText ?? "");
        }
      }
      const local_sel = bcmSelectorFor(el);
      items.push({
        ref,
        selector: prefix ? prefix + " >> " + local_sel : local_sel,
        tag,
        type,
        role: explicit_role,
        name: String(lab).replace(/\\s+/g, " ").trim().slice(0, 120),
        states,
        ...(value !== undefined && value !== "" ? { value: String(value).replace(/\\s+/g, " ").trim().slice(0, 80) } : {}),
      });
    }
    try {
      for (const el of root.querySelectorAll("*")) {
        if (items.length >= MAX_ITEMS) return;
        if (el.shadowRoot && !bcmIsOwnNode(el)) {
          const p = (prefix ? prefix + " >> " : "") + "shadow=" + bcmSelectorFor(el);
          collect(el.shadowRoot, p, win);
        }
      }
    } catch {}
  };
  collect(document, "", window);
  window.__bcm_ref_state = { token: ${jsString(token)}, dom_version, nodes };
  return {
    url: location.href,
    title: document.title,
    dom_version,
    items,
  };
`);
}
