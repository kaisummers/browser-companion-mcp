/**
 * Shared field history and single three-state sensitivity rule, used by both
 * !15 (fill_form read-back, recordings, replay) and !51 (privacy lock for extract
 * and screenshot) so both sides always agree on field identity and state.
 *
 * THREE-STATE VERDICT ("password" | "ordinary" | "unknown"):
 *   - "password": confirmed password/secret field (type="password", ever seen as
 *     type="password", computed/inline -webkit-text-security != "none", or marked
 *     as password in a browser-side pierced DOM snapshot).
 *   - "ordinary": provably watched from creation in this document's light DOM during
 *     initial parsing (installed_at_start === true), never removed from this document,
 *     not restored from bfcache, and never seen as password in-page or in a pierced snapshot.
 *   - "unknown":  anything else (created post-parse or after <script>, inside any shadow
 *     root, moved/adopted/imported across roots or documents, companion restarted, tab
 *     attached after load, bfcache restore, or frame moved to another process).
 *
 * HOW EACH CONSUMER USES THE VERDICT:
 *   - !15 (fill_form read-back, recording, replay): treats "unknown" as "password"
 *     (sensitive = state !== "ordinary"), redacting/omitting only that field.
 *   - !51 (privacy lock): locks on state === "password"; "unknown" alone does NOT lock.
 *
 * ONE IDENTITY PER FIELD:
 *   (frame_id, loader_id, node_key) where node_key is CDP backendNodeId or Firefox BiDi
 *   sharedId. Helper make_field_identity_key({ frame_id, loader_id, node_key }) builds
 *   the canonical key shared by both sides.
 *
 * RESET POLICY:
 *   History resets ONLY on a real cross-document navigation (a new Document object
 *   in-page, or a new document_id/loader_id with same_document !== true on the browser
 *   side). It NEVER resets on hash changes (#...), history.pushState, or replaceState.
 *   Forgetting (restart, attach-after-load, bfcache, OOPIF move) yields "unknown",
 *   NEVER "ordinary".
 *
 * PUBLIC API
 * ----------
 * In-page isolated-world scripts (injected into FIELD_HISTORY_WORLD = "bcm"):
 *   - FIELD_HISTORY_WATCH_SCRIPT: document-start MutationObserver script using captured
 *     isolated-world prototypes (immune to page overrides of querySelectorAll,
 *     getElementsByTagName, and HTMLInputElement.prototype.type).
 *   - FIELD_HISTORY_IN_PAGE_API_JS: helper snippet exposing per-document functions:
 *       get_field_verdict(node)        -> { state, sensitive, reason }
 *       document_has_sensitive_field() -> { state, sensitive, reason }
 *
 * Browser-side pierced-snapshot store (Node / Companion):
 *   - FieldHistoryStore: per-tab/per-document records keyed by (frame_id, loader_id, node_key).
 *       on_navigation(tab_id, { document_id, same_document? }) -> DocumentFieldHistory
 *       current_document_id(tab_id)                            -> string
 *       record_pierced_snapshot(doc_id, root, frame_id?)       -> SnapshotFieldScan
 *       record_sensitive_node(doc_id, node_key, reason, state?, frame_id?) -> void
 *       record_document_sensitive(doc_id, reason, state?)      -> void
 *       get_field_verdict(doc_id, node_key, in_page_verdict?, frame_id?)   -> FieldVerdict
 *       document_has_sensitive_field(doc_id, in_page_verdict?) -> FieldVerdict
 *       delete_tab(tab_id)                                     -> void
 *   - make_field_identity_key(id): canonical key for (frame_id, loader_id, node_key).
 *   - scan_pierced_snapshot_fields(root): pure walker over CDP DOM.getDocument
 *     (depth: -1, pierce: true) or Firefox BiDi node trees.
 */

export type FieldState = "password" | "ordinary" | "unknown";

export interface FieldIdentity {
  frame_id: string;
  loader_id: string;
  node_key: number | string;
}

export interface FieldVerdict {
  state: FieldState;
  /** True for both "password" and "unknown" (used by !15 read-back & recording). */
  sensitive: boolean;
  reason: string | null;
}

export interface SnapshotFieldHit {
  node_key: string;
  state: "password" | "unknown";
  reason: string;
  in_closed_shadow: boolean;
}

export interface SnapshotFieldScan {
  verified: boolean;
  hits: SnapshotFieldHit[];
  state: FieldState;
  reason: string | null;
}

export interface DocumentFieldHistory {
  readonly document_id: string;
  readonly sensitive_nodes: Map<string, { state: "password" | "unknown"; reason: string }>;
  document_state: FieldState;
  document_reason: string | null;
  unverified: boolean;
}

export function normalize_node_key(node_key: number | string | null | undefined): string | null {
  if (node_key === null || node_key === undefined) return null;
  const s = String(node_key).trim();
  return s ? s : null;
}

export function make_field_identity_key(id: FieldIdentity): string {
  const frame = String(id.frame_id || "top").trim() || "top";
  const loader = String(id.loader_id || "doc").trim() || "doc";
  const node = normalize_node_key(id.node_key) ?? "unknown";
  return `${frame}::${loader}::${node}`;
}

function read_node_attrs(node: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = node.attributes;
  if (Array.isArray(raw)) {
    for (let i = 0; i + 1 < raw.length; i += 2) {
      out[String(raw[i] ?? "").toLowerCase()] = String(raw[i + 1] ?? "");
    }
  } else if (raw && typeof raw === "object") {
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      out[k.toLowerCase()] = String(v ?? "");
    }
  }
  return out;
}

function extract_node_key(raw: Record<string, unknown>, inner: Record<string, unknown>): string | null {
  if (typeof raw.backendNodeId === "number" || typeof raw.backendNodeId === "string") {
    return normalize_node_key(raw.backendNodeId);
  }
  if (typeof inner.backendNodeId === "number" || typeof inner.backendNodeId === "string") {
    return normalize_node_key(inner.backendNodeId);
  }
  if (typeof raw.sharedId === "string" && raw.sharedId) return normalize_node_key(raw.sharedId);
  if (typeof inner.sharedId === "string" && inner.sharedId) return normalize_node_key(inner.sharedId);
  if (typeof raw.nodeId === "number") return `node:${raw.nodeId}`;
  return null;
}

const TEXT_SECURITY_RE = /(?:^|;)\s*-webkit-text-security\s*:\s*([^;!]+)/i;

function has_inline_text_security(style_attr: string | undefined): boolean {
  if (!style_attr) return false;
  const m = TEXT_SECURITY_RE.exec(style_attr);
  if (!m) return false;
  const val = String(m[1] || "").trim().toLowerCase();
  return Boolean(val && val !== "none");
}

function is_sensitive_snapshot_attrs(tag: string, attrs: Record<string, string>): string | null {
  if (tag === "input") {
    const type = String(attrs.type || "text").toLowerCase().trim();
    if (type === "password") return "password-field";
  }
  if (has_inline_text_security(attrs.style)) return "password-field";
  const ac = String(attrs.autocomplete || "").toLowerCase();
  if (ac) {
    for (const tok of ac.split(/\s+/).filter(Boolean)) {
      if (tok === "current-password" || tok === "new-password") return "password-field";
      if (tok === "one-time-code") return "mfa-otp";
      if (tok === "webauthn") return "webauthn";
      if (tok.startsWith("cc-")) return "payment-card";
    }
  }
  return null;
}

function is_form_input_tag(tag: string, attrs: Record<string, string>): boolean {
  if (tag === "textarea" || tag === "select") return true;
  if (attrs.contenteditable !== undefined) {
    const ce = String(attrs.contenteditable).toLowerCase();
    if (ce === "" || ce === "true" || ce === "plaintext-only") return true;
  }
  if (tag !== "input") return false;
  const type = String(attrs.type || "text").toLowerCase().trim();
  return !["button", "submit", "reset", "checkbox", "radio", "file", "image", "hidden", "range", "color"].includes(type);
}

/**
 * Walk a CDP DOM.getDocument({ depth: -1, pierce: true }) or Firefox BiDi node tree
 * and collect every sensitive field node key (including inside closed shadow roots).
 * Fails closed (verified: false, state: "unknown") if the tree is missing, malformed,
 * or exceeds the walk cap.
 */
export function scan_pierced_snapshot_fields(root: unknown): SnapshotFieldScan {
  if (!root || typeof root !== "object") {
    return { verified: false, hits: [], state: "unknown", reason: "snapshot-unavailable" };
  }
  const hits: SnapshotFieldHit[] = [];
  const stack: Array<{ raw: unknown; in_closed_shadow: boolean }> = [{ raw: root, in_closed_shadow: false }];
  let guard = 0;
  const MAX_NODES = 20_000;

  while (stack.length > 0) {
    if (guard++ >= MAX_NODES) {
      return { verified: false, hits, state: "unknown", reason: "snapshot-truncated" };
    }
    const item = stack.pop()!;
    const raw = item.raw as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") continue;
    const inner = (raw.type === "node" && raw.value && typeof raw.value === "object"
      ? raw.value
      : raw) as Record<string, unknown>;

    const shadow_type = String(inner.shadowRootType || raw.shadowRootType || inner.mode || "").toLowerCase();
    const in_closed = item.in_closed_shadow || shadow_type === "closed";

    const tag = String(inner.localName || inner.nodeName || "").toLowerCase();
    const attrs = read_node_attrs(inner);
    const node_key = extract_node_key(raw, inner);

    const direct_reason = is_sensitive_snapshot_attrs(tag, attrs);
    if (direct_reason) {
      hits.push({
        node_key: node_key ?? `anon:${guard}`,
        state: "password",
        reason: direct_reason,
        in_closed_shadow: in_closed,
      });
    } else if (in_closed && is_form_input_tag(tag, attrs)) {
      hits.push({
        node_key: node_key ?? `anon:${guard}`,
        state: "unknown",
        reason: "input-history-unknown",
        in_closed_shadow: true,
      });
    }

    const push_child = (child: unknown, closed_flag: boolean) => {
      if (child && typeof child === "object") stack.push({ raw: child, in_closed_shadow: closed_flag });
    };
    if (Array.isArray(inner.children)) {
      for (const c of inner.children) push_child(c, in_closed);
    }
    if (Array.isArray(inner.shadowRoots)) {
      for (const sr of inner.shadowRoots) {
        const sr_type = String((sr as Record<string, unknown>)?.shadowRootType || "").toLowerCase();
        push_child(sr, in_closed || sr_type === "closed");
      }
    }
    if (inner.shadowRoot && typeof inner.shadowRoot === "object") {
      const sr_obj = inner.shadowRoot as Record<string, unknown>;
      const sr_val = (sr_obj.type === "node" && sr_obj.value && typeof sr_obj.value === "object"
        ? sr_obj.value
        : sr_obj) as Record<string, unknown>;
      const sr_mode = String(sr_val.mode || sr_val.shadowRootType || "closed").toLowerCase();
      push_child(inner.shadowRoot, in_closed || sr_mode === "closed");
    }
    if (inner.contentDocument && typeof inner.contentDocument === "object") {
      push_child(inner.contentDocument, in_closed);
    }
  }

  const pw_hit = hits.find((h) => h.state === "password");
  const state: FieldState = pw_hit ? "password" : hits.length > 0 ? "unknown" : "ordinary";
  return {
    verified: true,
    hits,
    state,
    reason: pw_hit ? pw_hit.reason : hits.length > 0 ? hits[0].reason : null,
  };
}

/**
 * Browser-side per-document field history store.
 * Keeps sensitive node records keyed by (frame_id, loader_id/document_id, node_key)
 * across the lifetime of a document, resetting ONLY on real cross-document navigations
 * (never on hash changes, history.pushState, or history.replaceState).
 * Forgetting (restart, attach-after-load, unknown doc) yields "unknown", never "ordinary".
 */
export class FieldHistoryStore {
  private readonly tab_doc_id = new Map<string, string>();
  private readonly docs = new Map<string, DocumentFieldHistory>();
  private seq = 0;

  private ensure_doc(document_id: string): DocumentFieldHistory {
    let rec = this.docs.get(document_id);
    if (!rec) {
      rec = {
        document_id,
        sensitive_nodes: new Map<string, { state: "password" | "unknown"; reason: string }>(),
        document_state: "ordinary",
        document_reason: null,
        unverified: false,
      };
      this.docs.set(document_id, rec);
    }
    return rec;
  }

  current_document_id(tab_id: string): string {
    let doc_id = this.tab_doc_id.get(tab_id);
    if (!doc_id) {
      doc_id = `${tab_id}:doc:${++this.seq}`;
      this.tab_doc_id.set(tab_id, doc_id);
      this.ensure_doc(doc_id);
    }
    return doc_id;
  }

  /**
   * Handle a navigation event for a tab.
   * Resets history ONLY when same_document is not true AND document_id is a new document.
   * Hash changes, pushState, and replaceState MUST pass same_document: true (or the same
   * document_id) so existing history is preserved.
   */
  on_navigation(
    tab_id: string,
    opts: { document_id?: string | null; same_document?: boolean },
  ): DocumentFieldHistory {
    const existing_id = this.tab_doc_id.get(tab_id);
    if (opts.same_document === true) {
      const id = existing_id ?? this.current_document_id(tab_id);
      return this.ensure_doc(id);
    }
    const next_id = opts.document_id && String(opts.document_id).trim()
      ? `${tab_id}:${String(opts.document_id).trim()}`
      : `${tab_id}:doc:${++this.seq}`;
    if (existing_id && existing_id === next_id) {
      return this.ensure_doc(existing_id);
    }
    if (existing_id) this.docs.delete(existing_id);
    this.tab_doc_id.set(tab_id, next_id);
    return this.ensure_doc(next_id);
  }

  delete_tab(tab_id: string): void {
    const existing_id = this.tab_doc_id.get(tab_id);
    if (existing_id) this.docs.delete(existing_id);
    this.tab_doc_id.delete(tab_id);
  }

  private node_map_key(document_id: string, node_key: number | string, frame_id = "top"): string {
    return make_field_identity_key({ frame_id, loader_id: document_id, node_key });
  }

  record_sensitive_node(
    document_id: string,
    node_key: number | string,
    reason: string,
    state: "password" | "unknown" = "password",
    frame_id = "top",
  ): void {
    const doc = this.ensure_doc(document_id);
    const key = this.node_map_key(document_id, node_key, frame_id);
    const prev = doc.sensitive_nodes.get(key);
    if (!prev || (prev.state !== "password" && state === "password")) {
      doc.sensitive_nodes.set(key, { state, reason });
    }
    if (state === "password" || doc.document_state === "ordinary") {
      doc.document_state = state;
      if (!doc.document_reason || state === "password") doc.document_reason = reason;
    }
  }

  record_document_sensitive(
    document_id: string,
    reason: string,
    state: "password" | "unknown" = "password",
  ): void {
    const doc = this.ensure_doc(document_id);
    if (state === "password" || doc.document_state === "ordinary") {
      doc.document_state = state;
      if (!doc.document_reason || state === "password") doc.document_reason = reason;
    }
  }

  record_pierced_snapshot(document_id: string, root: unknown, frame_id = "top"): SnapshotFieldScan {
    const doc = this.ensure_doc(document_id);
    const scan = scan_pierced_snapshot_fields(root);
    if (!scan.verified) {
      doc.unverified = true;
      if (doc.document_state === "ordinary") {
        doc.document_state = "unknown";
        doc.document_reason = scan.reason ?? "snapshot-unavailable";
      }
    }
    for (const hit of scan.hits) {
      this.record_sensitive_node(document_id, hit.node_key, hit.reason, hit.state, frame_id);
    }
    return scan;
  }

  /**
   * Combined three-state verdict for a specific field node.
   * Forgetting (missing doc / missing in-page verdict) yields "unknown", NEVER "ordinary".
   */
  get_field_verdict(
    document_id: string,
    node_key: number | string | null | undefined,
    in_page_verdict?: FieldVerdict | null,
    frame_id = "top",
  ): FieldVerdict {
    const doc = this.docs.get(document_id);
    const norm = normalize_node_key(node_key);
    if (doc && norm) {
      const recorded = doc.sensitive_nodes.get(this.node_map_key(document_id, norm, frame_id));
      if (recorded) {
        return { state: recorded.state, sensitive: true, reason: recorded.reason };
      }
    }
    if (in_page_verdict) {
      if (in_page_verdict.state === "password") {
        if (norm) this.record_sensitive_node(document_id, norm, in_page_verdict.reason ?? "password-field", "password", frame_id);
        else this.record_document_sensitive(document_id, in_page_verdict.reason ?? "password-field", "password");
        return { state: "password", sensitive: true, reason: in_page_verdict.reason ?? "password-field" };
      }
      if (in_page_verdict.state === "unknown" || in_page_verdict.sensitive) {
        if (norm) this.record_sensitive_node(document_id, norm, in_page_verdict.reason ?? "input-history-unknown", "unknown", frame_id);
        return { state: "unknown", sensitive: true, reason: in_page_verdict.reason ?? "input-history-unknown" };
      }
      if (doc?.unverified) {
        return { state: "unknown", sensitive: true, reason: doc.document_reason ?? "snapshot-unavailable" };
      }
      return { state: "ordinary", sensitive: false, reason: null };
    }
    // No in-page confirmation and not recorded: forgetting gives "unknown", never "ordinary".
    if (doc?.unverified) {
      return { state: "unknown", sensitive: true, reason: doc.document_reason ?? "snapshot-unavailable" };
    }
    return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
  }

  /**
   * Combined three-state verdict for a document.
   * !51 locks on state === "password"; "unknown" alone does not lock.
   */
  document_has_sensitive_field(
    document_id: string,
    in_page_verdict?: FieldVerdict | null,
  ): FieldVerdict {
    const doc = this.docs.get(document_id);
    if (doc && doc.document_state === "password") {
      return { state: "password", sensitive: true, reason: doc.document_reason ?? "password-field" };
    }
    if (in_page_verdict?.state === "password") {
      this.record_document_sensitive(document_id, in_page_verdict.reason ?? "password-field", "password");
      return { state: "password", sensitive: true, reason: in_page_verdict.reason ?? "password-field" };
    }
    if (doc && (doc.unverified || doc.document_state === "unknown" || doc.sensitive_nodes.size > 0)) {
      return { state: "unknown", sensitive: true, reason: doc.document_reason ?? "input-history-unknown" };
    }
    if (in_page_verdict && (in_page_verdict.state === "unknown" || in_page_verdict.sensitive)) {
      return { state: "unknown", sensitive: true, reason: in_page_verdict.reason ?? "input-history-unknown" };
    }
    if (!doc && !in_page_verdict) {
      return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
    }
    return { state: "ordinary", sensitive: false, reason: null };
  }
}

export const FIELD_HISTORY_WORLD = "bcm";

/**
 * In-page per-document three-state verdict helpers embedded alongside the sensitivity classifier.
 * Uses captured isolated-world prototypes so page overrides of querySelectorAll,
 * getElementsByTagName, or HTMLInputElement.prototype.type cannot hide a password field.
 * Exposes:
 *   - get_field_verdict(node)        -> { state: "password"|"ordinary"|"unknown", sensitive, reason }
 *   - document_has_sensitive_field() -> { state: "password"|"ordinary"|"unknown", sensitive, reason }
 */
export const FIELD_HISTORY_IN_PAGE_API_JS = String.raw`
  const bcm_ever_password_els = (() => {
    try {
      const stored = globalThis[Symbol.for("bcm.ever_password_isolated")];
      if (stored && typeof stored.has === "function") return stored;
      const created = new WeakSet();
      Object.defineProperty(globalThis, Symbol.for("bcm.ever_password_isolated"), { value: created, configurable: false, enumerable: false, writable: false });
      return created;
    } catch { return null; }
  })();
  const bcm_ever_password_mark = Symbol.for("bcm.ever_password");
  const bcm_proto_get_attr = typeof Element !== "undefined" && Element.prototype && typeof Element.prototype.getAttribute === "function" ? Element.prototype.getAttribute : null;
  const bcm_proto_get_root = typeof Node !== "undefined" && Node.prototype && typeof Node.prototype.getRootNode === "function" ? Node.prototype.getRootNode : null;
  const bcm_proto_doc_qsa = typeof Document !== "undefined" && Document.prototype && typeof Document.prototype.querySelectorAll === "function" ? Document.prototype.querySelectorAll : null;
  const bcm_proto_computed_style = typeof window !== "undefined" && typeof window.getComputedStyle === "function" ? window.getComputedStyle.bind(window) : null;
  const bcm_safe_get_attr = (el, name) => {
    try {
      if (bcm_proto_get_attr && typeof Element !== "undefined" && el instanceof Element) return bcm_proto_get_attr.call(el, name);
    } catch {}
    try { return el && typeof el.getAttribute === "function" ? el.getAttribute(name) : null; } catch { return null; }
  };
  const bcm_safe_get_root = (el) => {
    try {
      if (bcm_proto_get_root && typeof Node !== "undefined" && el instanceof Node) return bcm_proto_get_root.call(el);
    } catch {}
    try { return el && typeof el.getRootNode === "function" ? el.getRootNode() : null; } catch { return null; }
  };
  const bcm_has_text_security = (el) => {
    if (!el) return false;
    try {
      if (bcm_proto_computed_style && typeof Element !== "undefined" && el instanceof Element) {
        const cs = bcm_proto_computed_style(el);
        const v = String((cs && (cs.getPropertyValue("-webkit-text-security") || cs.webkitTextSecurity)) || "").trim().toLowerCase();
        if (v && v !== "none") return true;
      }
    } catch {}
    try {
      const st = String(bcm_safe_get_attr(el, "style") || "");
      const m = /(?:^|;)\s*-webkit-text-security\s*:\s*([^;!]+)/i.exec(st);
      if (m) {
        const v = String(m[1] || "").trim().toLowerCase();
        if (v && v !== "none") return true;
      }
    } catch {}
    return false;
  };
  const bcm_has_ever_password_mark = (el) => {
    try {
      if (el && el[bcm_ever_password_mark] === true) return true;
    } catch {}
    try {
      if (el && bcm_safe_get_attr(el, "data-bcm-ever-password") === "1") return true;
    } catch {}
    try {
      if (bcm_ever_password_els?.has(el)) return true;
    } catch {}
    return false;
  };
  const bcm_is_text_box = (el) => {
    if (!el || !el.tagName) return false;
    const tag = String(el.tagName).toLowerCase();
    if (tag === "textarea") return true;
    if (el.isContentEditable) return true;
    if (tag !== "input") return false;
    const type = String(bcm_safe_get_attr(el, "type") || "text").toLowerCase();
    return !["button", "submit", "reset", "checkbox", "radio", "file", "image", "hidden", "range", "color"].includes(type);
  };
  // Single three-state rule: "password" | "ordinary" | "unknown".
  const get_field_verdict = (el) => {
    try {
      if (!el) return { state: "ordinary", sensitive: false, reason: null };
      const type = String(bcm_safe_get_attr(el, "type") || "").toLowerCase();
      if (type === "password" || bcm_has_text_security(el)) {
        try { bcm_ever_password_els?.add(el); } catch {}
        try {
          const st = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
          if (st && st.doc === document) { st.doc_has_password = true; st.doc_reason = st.doc_reason || "password-field"; }
        } catch {}
        return { state: "password", sensitive: true, reason: "password-field" };
      }
      if (bcm_has_ever_password_mark(el)) return { state: "password", sensitive: true, reason: "password-field" };
      const tag = String(el.tagName || "").toUpperCase();
      const is_field = bcm_is_text_box(el) || tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if (!is_field) return { state: "ordinary", sensitive: false, reason: null };
      const state = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
      if (!state || state.doc !== document || state.installed_at_start !== true) {
        return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      }
      if (!state.known_ordinary || typeof state.known_ordinary.has !== "function") {
        return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      }
      const el_root = bcm_safe_get_root(el);
      if (el_root && el_root !== document) {
        return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      }
      if (!state.known_ordinary.has(el)) {
        return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      }
      return { state: "ordinary", sensitive: false, reason: null };
    } catch {
      return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
    }
  };
  const document_has_sensitive_field = () => {
    try {
      const state = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
      if (!state || state.doc !== document || state.installed_at_start !== true) {
        return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      }
      if (state.doc_has_password) {
        return { state: "password", sensitive: true, reason: state.doc_reason || "password-field" };
      }
      const fields = bcm_proto_doc_qsa && typeof Document !== "undefined" && document instanceof Document
        ? bcm_proto_doc_qsa.call(document, "input, textarea, select, [contenteditable]")
        : (document.querySelectorAll ? document.querySelectorAll("input, textarea, select, [contenteditable]") : []);
      let saw_unknown = false;
      for (const el of fields) {
        const v = get_field_verdict(el);
        if (v.state === "password") return v;
        if (v.state === "unknown") saw_unknown = true;
      }
      if (saw_unknown) return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
      return { state: "ordinary", sensitive: false, reason: null };
    } catch {
      return { state: "unknown", sensitive: true, reason: "input-history-unknown" };
    }
  };
`;

/**
 * Always-on isolated-world watcher. Tracks elements provably created directly in
 * this document's light DOM during initial parsing without ever being type="password",
 * masked with -webkit-text-security, or removed from this document.
 * Resets ONLY when document identity changes (real cross-document navigation; never on
 * hash change, pushState, or replaceState). On bfcache restore (pageshow.persisted),
 * clears known_ordinary so forgotten fields return "unknown", never "ordinary".
 * Patches nothing, adds no page globals, and sets no DOM attributes.
 * Human-verification pages are left untouched.
 */
export const FIELD_HISTORY_WATCH_SCRIPT = String.raw`
(() => {
  const parsed_host = String(location.hostname || "").toLowerCase();
  const host = parsed_host.endsWith(".") ? parsed_host.slice(0, -1) : parsed_host;
  const where = String(location.pathname || "").toLowerCase();
  if (host === "challenges.cloudflare.com" || host === "cloudflareaccess.com" || host.endsWith(".cloudflareaccess.com") || where.includes("/cdn-cgi/")
    || host === "hcaptcha.com" || host.endsWith(".hcaptcha.com") || host === "recaptcha.net" || host.endsWith(".recaptcha.net") || ((host === "google.com" || host.endsWith(".google.com")) && where.startsWith("/recaptcha"))) return;
  const key = Symbol.for("bcm.ever_password_isolated");
  const state_key = Symbol.for("bcm.ever_password_isolated_state");
  let state = globalThis[state_key];
  if (!state || typeof state !== "object") {
    state = { doc: null, installed_at_start: false, known_ordinary: new WeakSet(), doc_has_password: false, doc_reason: null };
    try { Object.defineProperty(globalThis, state_key, { value: state, configurable: false, enumerable: false, writable: false }); } catch { globalThis[state_key] = state; }
  }
  // Reset ONLY when the Document object itself changes (real cross-document navigation).
  // Hash changes, history.pushState, and history.replaceState keep the same Document.
  if (state.doc === document) return;
  const at_start = document.readyState === "loading";
  const known_ordinary = new WeakSet();
  const untrusted = new WeakSet();
  state.doc = document;
  state.installed_at_start = at_start;
  state.known_ordinary = known_ordinary;
  state.doc_has_password = false;
  state.doc_reason = null;
  let remembered;
  try {
    remembered = globalThis[key];
    if (!remembered || typeof remembered.add !== "function") {
      remembered = new WeakSet();
      Object.defineProperty(globalThis, key, { value: remembered, configurable: false, enumerable: false, writable: false });
    }
  } catch { remembered = new WeakSet(); }
  const proto_get_attr = typeof Element !== "undefined" && Element.prototype && typeof Element.prototype.getAttribute === "function" ? Element.prototype.getAttribute : null;
  const proto_get_root = typeof Node !== "undefined" && Node.prototype && typeof Node.prototype.getRootNode === "function" ? Node.prototype.getRootNode : null;
  const proto_doc_qsa = typeof Document !== "undefined" && Document.prototype && typeof Document.prototype.querySelectorAll === "function" ? Document.prototype.querySelectorAll : null;
  const proto_el_qsa = typeof Element !== "undefined" && Element.prototype && typeof Element.prototype.querySelectorAll === "function" ? Element.prototype.querySelectorAll : null;
  const proto_computed_style = typeof window !== "undefined" && typeof window.getComputedStyle === "function" ? window.getComputedStyle.bind(window) : null;
  const safe_attr = (el, name) => {
    try { if (proto_get_attr && typeof Element !== "undefined" && el instanceof Element) return proto_get_attr.call(el, name); } catch {}
    try { return el && typeof el.getAttribute === "function" ? el.getAttribute(name) : null; } catch { return null; }
  };
  const safe_root = (el) => {
    try { if (proto_get_root && typeof Node !== "undefined" && el instanceof Node) return proto_get_root.call(el); } catch {}
    try { return el && typeof el.getRootNode === "function" ? el.getRootNode() : null; } catch { return null; }
  };
  const safe_qsa_all = (root) => {
    try {
      if (proto_doc_qsa && typeof Document !== "undefined" && root instanceof Document) return proto_doc_qsa.call(root, "*");
      if (proto_el_qsa && typeof Element !== "undefined" && root instanceof Element) return proto_el_qsa.call(root, "*");
      return root && typeof root.querySelectorAll === "function" ? root.querySelectorAll("*") : [];
    } catch { return []; }
  };
  const has_text_security = (el) => {
    if (!el || el.nodeType !== 1) return false;
    try {
      if (proto_computed_style && typeof Element !== "undefined" && el instanceof Element) {
        const cs = proto_computed_style(el);
        const v = String((cs && (cs.getPropertyValue("-webkit-text-security") || cs.webkitTextSecurity)) || "").trim().toLowerCase();
        if (v && v !== "none") return true;
      }
    } catch {}
    try {
      const st = String(safe_attr(el, "style") || "");
      const m = /(?:^|;)\s*-webkit-text-security\s*:\s*([^;!]+)/i.exec(st);
      if (m) {
        const v = String(m[1] || "").trim().toLowerCase();
        if (v && v !== "none") return true;
      }
    } catch {}
    return false;
  };
  const is_password = (el) => {
    try {
      if (!el || el.nodeType !== 1) return false;
      if (String(safe_attr(el, "type") || "").toLowerCase() === "password") return true;
      return has_text_security(el);
    } catch { return false; }
  };
  const remember = (el) => {
    if (!el || el.nodeType !== 1) return;
    try { remembered.add(el); } catch {}
    try { untrusted.add(el); } catch {}
    try { state.known_ordinary.delete(el); } catch {}
    state.doc_has_password = true;
    if (!state.doc_reason) state.doc_reason = "password-field";
  };
  const untrust_subtree = (node) => {
    if (!node || node.nodeType !== 1) return;
    try { untrusted.add(node); } catch {}
    try { state.known_ordinary.delete(node); } catch {}
    for (const child of safe_qsa_all(node)) {
      try { untrusted.add(child); } catch {}
      try { state.known_ordinary.delete(child); } catch {}
    }
  };
  const scan_passwords = (root) => {
    if (!root) return;
    if (is_password(root)) remember(root);
    for (const node of safe_qsa_all(root)) {
      if (is_password(node)) remember(node);
    }
  };
  let can_admit = at_start;
  // Brave adds its own script straight under <html> before the page's first tag. In text/html the parser always puts a
  // page's script inside <head> or <body>, and no page script has run yet, so this first one can only be the browser's.
  let before_page_content = at_start && document.contentType === "text/html";
  const browser_scripts = new WeakSet();
  const admit_subtree = (node) => {
    if (!node || node.nodeType !== 1) return false;
    const stack = [node];
    while (stack.length > 0) {
      const cur = stack.pop();
      if (!cur || cur.nodeType !== 1) continue;
      if (String(cur.tagName || "").toUpperCase() === "SCRIPT") {
        if (before_page_content && cur.parentNode === document.documentElement) continue;
        return true;
      }
      if (is_password(cur)) {
        remember(cur);
      } else if (!remembered.has(cur) && !untrusted.has(cur)) {
        try {
          const cur_root = safe_root(cur);
          if (!cur_root || cur_root === document) state.known_ordinary.add(cur);
        } catch {}
      }
      const children = cur.children;
      if (children && children.length) {
        for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]);
      }
    }
    return false;
  };
  const process_records = (records) => {
    if (!records || !records.length) return;
    for (const rec of records) {
      if (rec.type === "attributes" && rec.attributeName === "type") {
        const old = String(rec.oldValue || "").toLowerCase();
        const now = String(safe_attr(rec.target, "type") || "").toLowerCase();
        if (old === "password" || now === "password") remember(rec.target);
      }
      if (rec.type === "attributes" && rec.attributeName === "style") {
        if (has_text_security(rec.target)) remember(rec.target);
      }
      if (rec.removedNodes) {
        for (const node of rec.removedNodes) untrust_subtree(node);
      }
    }
    for (const rec of records) {
      if (rec.type !== "childList" || !rec.addedNodes) continue;
      if (rec.target && rec.target.nodeType === 1 && String(rec.target.tagName || "").toUpperCase() === "SCRIPT") {
        // Brave also empties its own script once it has run.
        if (!browser_scripts.has(rec.target)) can_admit = false;
        continue;
      }
      for (const node of rec.addedNodes) {
        if (node.nodeType === 1 && before_page_content && node !== document.documentElement) {
          const is_browser_script = rec.target === document.documentElement && String(node.tagName || "").toUpperCase() === "SCRIPT";
          if (is_browser_script) { browser_scripts.add(node); continue; }
          before_page_content = false;
        }
        scan_passwords(node);
        if (can_admit && node.nodeType === 1) {
          if (admit_subtree(node)) can_admit = false;
        }
      }
    }
  };
  let mo = null;
  try {
    mo = new MutationObserver((records) => {
      if (state.doc !== document) return;
      process_records(records);
    });
    mo.observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ["type", "style"], attributeOldValue: true });
  } catch {}
  scan_passwords(document);
  const finish_parsing = () => {
    if (state.doc !== document || !can_admit) return;
    try { if (mo && typeof mo.takeRecords === "function") process_records(mo.takeRecords()); } catch {}
    if (document.readyState !== "loading") can_admit = false;
  };
  try { document.addEventListener("readystatechange", finish_parsing, true); } catch {}
  try {
    document.addEventListener("DOMContentLoaded", () => {
      finish_parsing();
      can_admit = false;
    }, true);
  } catch {}
  state.flush_pending = () => {
    if (state.doc === document && mo) process_records(mo.takeRecords());
  };
  // Back/Forward cache restore: forgetting yields "unknown", never "ordinary".
  try {
    window.addEventListener("pageshow", (ev) => {
      if (state.doc !== document) return;
      if (ev && ev.persisted) {
        state.known_ordinary = new WeakSet();
        can_admit = false;
      }
    }, true);
  } catch {}
})();
`;

/** BCM-CR-042: redact field contents in the isolated world before returning extracted data. */
export const FIELD_HISTORY_REDACT_EXTRACT_JS = FIELD_HISTORY_IN_PAGE_API_JS + String.raw`
  const bcm_hidden_value = "[hidden]";
  const bcm_hide_field = (el) => {
    try { return get_field_verdict(el).state !== "ordinary"; }
    catch { return true; }
  };
  const bcm_create_redactor = () => {
    const hidden = new Set();
    const short_lines = new Set();
    const add = (v) => {
      if (v === undefined || v === null) return;
      const text = String(v);
      // A very short fragment would blank ordinary words all over the page: hide it only as a whole line.
      if (text.trim().length < 4) { short_lines.add(text.trim()); return; }
      hidden.add(text);
      hidden.add(text.trim().replace(/\s+/g, " ").trim());
    };
    const chunks = [];
    const visit = (root) => {
      if (!root) return;
      const all = root.querySelectorAll("*");
      for (const el of all) {
        const tag = String(el.tagName || "").toUpperCase();
        const ce = el.getAttribute("contenteditable");
        const editable = ce !== null && ce.toLowerCase() !== "false" && !(el.parentElement && el.parentElement.isContentEditable);
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || editable) {
          if (bcm_hide_field(el)) {
            // Input and select values never appear in the page's text, and are hidden on the field itself.
            // Only text that the page also renders (textarea defaults, editors) needs removing from it.
            if (tag === "TEXTAREA" || editable) {
              add(el.defaultValue);
              add(el.textContent);
              add(el.innerText);
              chunks.push(el);
            }
          }
        }
        if (el.shadowRoot) visit(el.shadowRoot);
      }
    };
    visit(document);
    // Multi-line editable content is split by the page's rendered text only in whitespace.
    // Include each non-empty part so wrappers and truncated labels cannot expose a fragment.
    for (const el of chunks) {
      const walker = document.createTreeWalker(el, 4);
      let n;
      while ((n = walker.nextNode())) add(n.nodeValue);
    }
    const values = Array.from(hidden).filter(Boolean).sort((a, b) => b.length - a.length);
    // Stands in for the marker until the end, so nothing is ever replaced inside "[hidden]".
    const mark = "\uE0B7";
    const replace_text = (text) => {
      let out = text.split(bcm_hidden_value).join(mark);
      if (short_lines.size) out = out.split("\n").map((line) => short_lines.has(line.trim()) ? mark : line).join("\n");
      for (const v of values) {
        if (out.includes(v)) {
          // Whole words only: "item" must not blank part of "items".
          const word = (c) => c !== undefined && c !== "" && /[\p{L}\p{N}_]/u.test(c);
          let from = 0, done = "";
          for (let at = out.indexOf(v); at !== -1; at = out.indexOf(v, from)) {
            const end = at + v.length;
            const inside = (word(out[at - 1]) && word(v[0])) || (word(out[end]) && word(v[v.length - 1]));
            done += out.slice(from, at) + (inside ? v : mark);
            from = end;
          }
          out = done + out.slice(from);
        }
        else if (v.length > 1) {
          // Labels and truncated text may contain only the beginning of a value.
          if (out.length && v.startsWith(out) && out.length < v.length) out = mark;
        }
      }
      return out.split(mark).join(bcm_hidden_value);
    };
    const keep_keys = new Set(["url", "href", "title", "lang", "selector", "ref", "frameId", "tag", "role", "host"]);
    const walk = (v, key) => {
      if (typeof v === "string") return keep_keys.has(key) ? v : replace_text(v);
      if (Array.isArray(v)) return v.map((x) => walk(x, key));
      if (v && typeof v === "object") {
        const out = {};
        for (const k of Object.keys(v)) out[k] = walk(v[k], k);
        return out;
      }
      return v;
    };
    return { replace_text, walk: (data) => walk(data, "") };
  };
  // Text of a shadow root, with "[hidden]" in place of editors and text areas whose history is unknown.
  const bcm_text_without_hidden = (root) => {
    let inside = null;
    const walker = document.createTreeWalker(root, 5, { acceptNode: (n) => {
      if (inside && inside.contains(n)) return 2;
      if (n.nodeType !== 1) return 1;
      const ce = n.getAttribute("contenteditable");
      const holds_text = String(n.tagName || "").toUpperCase() === "TEXTAREA" || (ce !== null && ce.toLowerCase() !== "false");
      if (!holds_text || !(n.textContent || "").trim() || !bcm_hide_field(n)) return 3;
      inside = n;
      return 1;
    } });
    let out = "", n;
    while ((n = walker.nextNode())) out += n.nodeType === 1 ? " " + bcm_hidden_value + " " : n.nodeValue;
    return out;
  };
  let bcm_redactor = null;
  const bcm_get_redactor = () => bcm_redactor || (bcm_redactor = bcm_create_redactor());
  const bcm_redact_extracted = (data) => bcm_get_redactor().walk(data);
  const bcm_redact_limit = (text, limit) => bcm_get_redactor().replace_text(String(text ?? "")).slice(0, limit);
`;
