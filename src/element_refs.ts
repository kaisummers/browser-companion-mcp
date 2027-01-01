/**
 * AG-CR-108: Short element references (e1, e2, ...) with page-generation / DOM-version
 * tracking, stale-ref rejection, and compact post-action page read-outs (full or diff).
 *
 * Security invariants:
 * - Never reads or emits values of password, payment-card, MFA/OTP, or sensitive contenteditable fields.
 * - Reuses the shared classifier from ./sensitivity.js; once a field has been a password, it stays sensitive.
 * - Runs stale-ref tracking and element binding in an isolated world (unreachable by page scripts)
 *   and watches security-relevant DOM attributes as well as structural changes.
 * - Sanitises all URLs and text in full and diff read-outs via sanitizeUrl/sanitizeText before storing or returning.
 * - Fails closed on invalid syntax, missing snapshot, missing URL, navigation, DOM mutation, detached/unbound nodes,
 *   or elements that became sensitive. No selector fallback on resolve.
 * - Strictly caps read-out size to protect context budgets.
 */

import crypto from "node:crypto";
import { jsString, withHelpers } from "./page-helpers.js";
import { sanitizeText, sanitizeUrl } from "./observe.js";
import { SENSITIVE_ELEMENT_CLASSIFIER_JS, is_sensitive_field_hint } from "./sensitivity.js";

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
  sensitive?: boolean;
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
  sensitive?: boolean;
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
  url_hash: string;
  title: string;
  dom_version: number;
  frame_dom_versions: Map<string, number>;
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

export function compute_url_hash(raw: string | undefined): string {
  if (!raw) return "";
  let canonical = raw;
  try {
    canonical = new URL(raw).href;
  } catch { /* keep raw */ }
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

export function snapshot_url_matches(snapshot: TabRefSnapshot, current_url: string | undefined): boolean {
  if (!current_url || !snapshot.url) return false;
  if (snapshot.url_hash) return compute_url_hash(current_url) === snapshot.url_hash;
  return sanitizeUrl(current_url) === snapshot.url;
}

export function is_sensitive_field_meta(meta: SensitiveFieldMeta): boolean {
  if (meta.sensitive === true) return true;
  const field_type = (meta.type ?? "").trim().toLowerCase();
  if (field_type === "password") return true;
  const ac = (meta.autocomplete ?? "").trim().toLowerCase();
  const ac_tokens = ac.split(/\s+/).filter(Boolean);
  for (const tok of ac_tokens) {
    if (tok === "current-password" || tok === "new-password" || tok === "one-time-code" || tok === "webauthn" || tok.startsWith("cc-")) {
      return true;
    }
  }
  const probes = [meta.name ?? "", meta.id ?? "", ac, meta.label ?? "", meta.placeholder ?? ""];
  for (const probe of probes) {
    if (!probe) continue;
    if (is_sensitive_field_hint(probe, undefined)) return true;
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
  const collapsed = raw.replace(/\s+/g, " ").trim();
  if (!collapsed) return "";
  return sanitizeText(collapsed, max_len);
}

function clean_url(raw: string | undefined, max_len?: number): string {
  if (!raw) return "";
  const safe = sanitizeUrl(raw);
  return max_len !== undefined ? safe.slice(0, max_len) : safe;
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
  const safe_url_full = clean_url(input.url);
  const safe_url_header = safe_url_full.slice(0, 200);
  const header = `[gen=${input.ref_generation}] ${safe_title || "(untitled)"} (${safe_url_header})`;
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
      sensitive: entry.sensitive,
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

  let text = sanitizeText(lines.join("\n"), max_chars);
  if (text.length > max_chars) text = text.slice(0, max_chars);

  return {
    mode: "full",
    ref_generation: input.ref_generation,
    url: safe_url_full,
    title: safe_title,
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
  const prev_safe_url = prev ? clean_url(prev.url) : "";
  const next_safe_url = clean_url(next.url);
  const url_changed = prev
    ? (prev.url_hash && next.url_hash ? prev.url_hash !== next.url_hash : prev_safe_url !== next_safe_url)
    : true;
  const navigated = Boolean(prev && url_changed);
  const prev_safe_title = prev ? clean_inline_text(prev.title, 120) : "";
  const next_safe_title = clean_inline_text(next.title, 120);
  const title_changed = prev ? prev_safe_title !== next_safe_title : true;

  // Never diff elements across navigations so values/labels from a prior page are not mixed into the new page.
  const prev_by_key = new Map<string, ElementRefEntry>();
  if (prev && !navigated) {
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
    const sensitive = is_sensitive_field_meta({
      tag: entry.tag,
      type: entry.type,
      label: entry.name,
      sensitive: entry.sensitive,
    });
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
      const old_sensitive = is_sensitive_field_meta({
        tag: old.tag,
        type: old.type,
        label: old.name,
        sensitive: old.sensitive,
      });
      // Never return prev_value if the field was sensitive OR became sensitive.
      const prev_val = !sensitive && !old_sensitive && old.value !== undefined && old.value !== "" ? clean_inline_text(old.value, 60) : undefined;
      const old_name = clean_inline_text(old.name, 80);
      const sensitivity_changed = old_sensitive !== sensitive;
      if (old_name !== item.name || prev_val !== next_val || sensitivity_changed || !states_equal(old.states, entry.states)) {
        updated_all.push({
          ...item,
          ...(!sensitive && !old_sensitive && prev_val !== next_val && prev_val !== undefined ? { prev_value: prev_val } : {}),
          ...(!states_equal(old.states, entry.states) && old.states.length > 0 ? { prev_states: [...old.states] } : {}),
        });
      } else {
        unchanged_count++;
      }
    }
  }

  const removed_all: Array<{ ref: string; role: string; name: string }> = [];
  if (prev && !navigated) {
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
  const header = `[gen=${next.generation} diff] ${next_safe_title || "(untitled)"} (${next_safe_url.slice(0, 200)})`;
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
    if (url_changed && prev) push_line(`url: ${prev_safe_url.slice(0, 100)} -> ${next_safe_url.slice(0, 100)}`);
    if (title_changed && prev) push_line(`title: ${prev_safe_title.slice(0, 80)} -> ${next_safe_title.slice(0, 80)}`);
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

  let text = sanitizeText(lines.join("\n"), max_chars);
  if (text.length > max_chars) text = text.slice(0, max_chars);

  return {
    mode: "diff",
    ref_generation: next.generation,
    url: next_safe_url,
    title: next_safe_title,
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
    frame_dom_versions?: Map<string, number>;
    entries: ElementRefEntry[];
    max_chars?: number;
    max_items?: number;
  }): TabRefSnapshot {
    const generation = (this.generations.get(input.target_id) ?? 0) + 1;
    this.generations.set(input.target_id, generation);
    const url_hash = compute_url_hash(input.url);
    const safe_url = clean_url(input.url);
    const safe_title = clean_inline_text(input.title, 200);
    const refs = new Map<string, ElementRefEntry>();
    const selector_to_ref = new Map<string, string>();
    const sanitized_entries: ElementRefEntry[] = [];
    for (const raw_entry of input.entries) {
      const sensitive = is_sensitive_field_meta({
        tag: raw_entry.tag,
        type: raw_entry.type,
        label: raw_entry.name,
        sensitive: raw_entry.sensitive,
      });
      const safe_entry: ElementRefEntry = {
        ref: raw_entry.ref,
        selector: raw_entry.selector,
        ...(raw_entry.frame_id ? { frame_id: raw_entry.frame_id } : {}),
        role: raw_entry.role,
        name: clean_inline_text(raw_entry.name, 160),
        tag: raw_entry.tag,
        ...(raw_entry.type ? { type: raw_entry.type } : {}),
        states: [...raw_entry.states],
        ...(sensitive ? { sensitive: true } : {}),
        ...(!sensitive && raw_entry.value !== undefined && raw_entry.value !== "" ? { value: clean_inline_text(raw_entry.value, 120) } : {}),
      };
      sanitized_entries.push(safe_entry);
      refs.set(safe_entry.ref, safe_entry);
      if (safe_entry.selector && !selector_to_ref.has(safe_entry.selector)) {
        selector_to_ref.set(safe_entry.selector, safe_entry.ref);
      }
    }
    const readout = build_compact_readout({
      ref_generation: generation,
      url: safe_url,
      title: safe_title,
      entries: sanitized_entries,
      max_chars: input.max_chars,
      max_items: input.max_items,
    });
    const snapshot: TabRefSnapshot = {
      generation,
      token: input.token,
      url: safe_url,
      url_hash,
      title: safe_title,
      dom_version: input.dom_version,
      frame_dom_versions: new Map(input.frame_dom_versions ?? []),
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
 * Isolated-world JS snippet that tracks structural DOM changes (childList) and security-relevant
 * attribute mutations while ignoring browser-companion's own visual overlays and head title/favicon
 * changes. Also records any password input ever seen so toggling type="password" -> "text" stays sensitive.
 *
 * Requires SENSITIVE_ELEMENT_CLASSIFIER_JS to be embedded immediately before this snippet.
 */
const IN_PAGE_DOM_OBSERVER_JS = String.raw`
  const bcm_watched_attrs = [
    "type", "name", "id", "role", "href", "action", "formaction",
    "disabled", "aria-disabled", "hidden", "aria-hidden",
    "autocomplete", "contenteditable", "aria-label", "aria-labelledby",
    "placeholder", "readonly", "tabindex", "style", "class"
  ];
  const bcm_is_own_node = (n) => {
    let cur = n;
    while (cur && cur.nodeType === 1) {
      const id = cur.id || "";
      if (id.startsWith("__bcm")) return true;
      if (cur.hasAttribute && cur.hasAttribute("data-bcm-overlay")) return true;
      cur = cur.parentElement;
    }
    return false;
  };
  const bcm_seed_password_elements = (root) => {
    if (!root || !bcm_ever_password_els) return;
    try {
      if (root.nodeType === 1 && String(root.getAttribute?.("type") || "").toLowerCase() === "password") {
        bcm_ever_password_els.add(root);
      }
      if (typeof root.querySelectorAll === "function") {
        for (const pw of root.querySelectorAll('input[type="password"]')) {
          bcm_ever_password_els.add(pw);
        }
      }
    } catch {}
  };
  const bcm_observe_doc = (doc) => {
    if (!doc) return;
    const g = globalThis;
    if (!g.__bcm_observed_docs) g.__bcm_observed_docs = new WeakSet();
    if (g.__bcm_observed_docs.has(doc)) return;
    bcm_seed_password_elements(doc);
    try {
      const mo = new MutationObserver((records) => {
        let bumped = false;
        for (const rec of records) {
          const t = rec.target;
          if (t === doc.head || (doc.head && t && doc.head.contains(t))) continue;
          if (bcm_is_own_node(t)) continue;
          if (rec.type === "attributes") {
            if (rec.attributeName === "type") {
              const old_t = String(rec.oldValue || "").toLowerCase();
              const cur_t = String(t && t.getAttribute ? (t.getAttribute("type") || "") : "").toLowerCase();
              if ((old_t === "password" || cur_t === "password") && t && bcm_ever_password_els) {
                try { bcm_ever_password_els.add(t); } catch {}
              }
            }
            bumped = true;
            continue;
          }
          if (rec.type !== "childList") continue;
          let meaningful = false;
          for (const n of rec.addedNodes) {
            if (n.nodeType === 1 && !bcm_is_own_node(n)) {
              bcm_seed_password_elements(n);
              meaningful = true;
            }
          }
          if (!meaningful) {
            for (const n of rec.removedNodes) {
              if (n.nodeType === 1 && !bcm_is_own_node(n)) { meaningful = true; break; }
            }
          }
          if (meaningful) bumped = true;
        }
        if (bumped) {
          g.__bcm_dom_version = (g.__bcm_dom_version || 1) + 1;
        }
      });
      mo.observe(doc, {
        subtree: true,
        childList: true,
        attributes: true,
        attributeOldValue: true,
        attributeFilter: bcm_watched_attrs,
      });
      g.__bcm_observed_docs.add(doc);
      if (!g.__bcm_dom_observers) g.__bcm_dom_observers = [];
      g.__bcm_dom_observers.push(mo);
    } catch {}
  };
  const bcm_ensure_dom_observer = () => {
    const g = globalThis;
    if (typeof g.__bcm_dom_version !== "number") g.__bcm_dom_version = 1;
    bcm_observe_doc(document);
    return g.__bcm_dom_version;
  };
`;

/**
 * Build an isolated-world script that binds a snapshot token + ref->Element map on globalThis.__bcm_ref_state
 * and returns the current dom_version.
 */
export function build_ref_bind_script(
  token: string,
  bindings: Array<{ ref: string; selector: string }>,
): string {
  return withHelpers(`
  ${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  ${IN_PAGE_DOM_OBSERVER_JS}
  const dom_version = bcm_ensure_dom_observer();
  const nodes = new Map();
  const list = ${JSON.stringify(bindings)};
  for (const item of list) {
    if (!item.selector || item.selector.startsWith("xframe=")) continue;
    try {
      const f = bcmFind(item.selector);
      if (f && f.el) {
        nodes.set(item.ref, f.el);
        bcm_classify_sensitive_element(f.el);
        if (f.el.ownerDocument && f.el.ownerDocument !== document) {
          bcm_observe_doc(f.el.ownerDocument);
        }
      }
    } catch {}
  }
  globalThis.__bcm_ref_state = { token: ${jsString(token)}, dom_version, nodes };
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
 * Build an isolated-world script that validates snapshot token + dom_version, resolves the bound DOM
 * element for a ref (with NO selector fallback), rejects unbound/detached/sensitive elements,
 * and returns viewport coordinates and bounding box.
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
  ${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  ${IN_PAGE_DOM_OBSERVER_JS}
  const st = globalThis.__bcm_ref_state;
  if (!st || st.token !== ${jsString(opts.token)}) {
    return { ok: false, stale: true, reason: "navigation_or_snapshot_reset" };
  }
  const cur_ver = bcm_ensure_dom_observer();
  if (!${opts.allow_dom_change ? "true" : "false"} && cur_ver !== ${opts.expected_dom_version}) {
    return { ok: false, stale: true, reason: "dom_changed" };
  }
  const el = (st.nodes && st.nodes.get(${jsString(opts.ref)})) || null;
  if (!el) {
    return { ok: false, stale: true, reason: "unbound_ref" };
  }
  if (!el.isConnected) {
    return { ok: false, stale: true, reason: "detached" };
  }
  if (bcm_classify_sensitive_element(el).sensitive) {
    return { ok: false, sensitive: true, reason: "sensitive_field" };
  }
  const win = (el.ownerDocument && el.ownerDocument.defaultView) || window;
  let offset_x = 0, offset_y = 0;
  if (el.ownerDocument && el.ownerDocument !== document) {
    try {
      let cur_win = win;
      while (cur_win && cur_win !== window && cur_win.frameElement) {
        const fr = cur_win.frameElement.getBoundingClientRect();
        offset_x += fr.left;
        offset_y += fr.top;
        cur_win = cur_win.parent;
      }
    } catch {
      return { ok: false, stale: true, reason: "frame_detached" };
    }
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
 * Isolated-world script for fast compact page extraction (used by post-action read-outs).
 * Collects interactive elements, roles, names, states, and non-sensitive values,
 * installs the DOM mutation observer, and binds globalThis.__bcm_ref_state in a single round trip.
 */
export function build_compact_extract_script(token: string, max_items: number): string {
  return withHelpers(`
  ${SENSITIVE_ELEMENT_CLASSIFIER_JS}
  ${IN_PAGE_DOM_OBSERVER_JS}
  const dom_version = bcm_ensure_dom_observer();
  const MAX_ITEMS = ${Math.max(10, Math.min(max_items, 500))};
  const sel = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [role=radio], [role=combobox], [role=switch], [onclick], [tabindex]:not([tabindex='-1']), [contenteditable=true], [contenteditable='']";
  const nodes = new Map();
  const items = [];
  const seen = new Set();
  const collect = (root, prefix, win) => {
    let els = [];
    try { els = Array.from(root.querySelectorAll(sel)); } catch {}
    for (const el of els) {
      if (items.length >= MAX_ITEMS) return;
      if (seen.has(el) || bcm_is_own_node(el)) continue;
      if (!bcmVisible(el, win)) continue;
      seen.add(el);
      const ref = "e" + (items.length + 1);
      nodes.set(ref, el);
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || (tag === "input" ? el.type : "") || "").toLowerCase() || undefined;
      const explicit_role = el.getAttribute("role") || undefined;
      const sensitive = bcm_classify_sensitive_element(el).sensitive;
      const button_like = tag === "input" && ["submit", "button", "reset"].includes(type || "");
      const editable = ((tag === "input" || tag === "textarea" || tag === "select") && !button_like) || !!el.isContentEditable;
      const lab = editable
        ? (bcmLabelText(el) || el.getAttribute("aria-label") || el.getAttribute("title") || el.getAttribute("placeholder") || el.getAttribute("name") || "")
        : (bcmLabelText(el) || (el.innerText || "").trim() || el.getAttribute("title") || el.getAttribute("placeholder") || el.getAttribute("name") || "");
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
        ...(sensitive ? { sensitive: true } : {}),
        ...(value !== undefined && value !== "" ? { value: String(value).replace(/\\s+/g, " ").trim().slice(0, 80) } : {}),
      });
    }
    try {
      for (const el of root.querySelectorAll("*")) {
        if (items.length >= MAX_ITEMS) return;
        if (el.shadowRoot && !bcm_is_own_node(el)) {
          const p = (prefix ? prefix + " >> " : "") + "shadow=" + bcmSelectorFor(el);
          collect(el.shadowRoot, p, win);
        }
      }
    } catch {}
  };
  collect(document, "", window);
  globalThis.__bcm_ref_state = { token: ${jsString(token)}, dom_version, nodes };
  return {
    url: location.href,
    title: document.title,
    dom_version,
    items,
  };
`);
}
