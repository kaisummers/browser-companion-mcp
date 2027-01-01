/**
 * Shared element sensitivity classifier used across replay scripts (AG-CR-112),
 * form filling, and element-reference tools.
 *
 * SECURITY INVARIANT: never reads input .value or arbitrary page text outside
 * accessible labels (<label for>, wrapping <label>, aria-labelledby).
 */

export const SENSITIVE_PERSON_ENTERS_NOTE = "person enters this";

export class SensitiveTargetError extends Error {
  readonly reason: string;
  constructor(reason: string, message?: string) {
    super(message ?? `Target is sensitive (${reason}); ${SENSITIVE_PERSON_ENTERS_NOTE}.`);
    this.name = "SensitiveTargetError";
    this.reason = reason;
  }
}

export function split_sensitive_tokens(raw: string): string {
  return String(raw || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .replace(/[^a-zA-Z0-9]+/g, " ")
    .trim()
    .toLowerCase();
}

export const SENSITIVE_HINT_RE =
  /(?:^|\s)(pass(?:word|wd|code|phrase)?|pwd|otp|totp|mfa|2fa|two factor|verification code|security code|auth code|one time code|memorable word|backup codes?|recovery codes?|recovery key|digit code|cod diogelwch|contrasena|codigo de seguridad|cvv|cvc|csc|card number|card num|card no|card code|cardnumber|credit card|cc number|cc csc|cc cvv|cc cvc|cc exp|secret|api key|access token|refresh token|private key|pin|token)(?:$|\s)/;

/**
 * Pure heuristic check on a selector or visible label for sensitive input fields.
 * Splits camelCase, snake_case, kebab-case, and punctuation before matching.
 * Used as defense-in-depth alongside DOM type/autocomplete checks and tab privacy locks.
 */
export function is_sensitive_field_hint(selector?: string, label?: string): boolean {
  if (selector && SENSITIVE_HINT_RE.test(split_sensitive_tokens(selector))) return true;
  if (label && SENSITIVE_HINT_RE.test(split_sensitive_tokens(label))) return true;
  return false;
}

/**
 * Single shared in-page classifier for sensitive form controls and contenteditable
 * fields, embedded by recording, fill_form, read-back, replay, and element-ref checks.
 *
 * Covers:
 * - type="password" (and remembers elements once seen as type="password" even if toggled to type="text")
 * - all autocomplete tokens (ignoring empty/trailing whitespace), including current-password,
 *   new-password, one-time-code, webauthn, and all cc-* tokens
 * - camelCase and snake_case names, ids, aria-label, placeholder
 * - accessible names from <label for>, wrapping <label>, and aria-labelledby
 * - contenteditable fields and descendants inside a sensitive contenteditable host
 */
export const SENSITIVE_ELEMENT_CLASSIFIER_JS = String.raw`
  const bcm_ever_password_key = Symbol.for("bcm.ever_password_elements");
  const bcm_ever_password_els = (() => {
    try {
      const g = globalThis;
      if (!g[bcm_ever_password_key] || typeof g[bcm_ever_password_key].add !== "function") {
        Object.defineProperty(g, bcm_ever_password_key, { value: new WeakSet(), configurable: false, enumerable: false, writable: false });
      }
      return g[bcm_ever_password_key];
    } catch {
      return null;
    }
  })();
  const bcm_split_sensitive_tokens = (raw) =>
    String(raw || "")
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
      .normalize("NFD")
      .replace(/\p{M}/gu, "")
      .replace(/[^a-zA-Z0-9]+/g, " ")
      .trim()
      .toLowerCase();
  const bcm_accessible_name_for_sensitivity = (el) => {
    if (!el) return "";
    const parts = [];
    const root = (typeof el.getRootNode === "function" ? el.getRootNode() : null) || document;
    const doc = el.ownerDocument || document;
    const labelledby = String(el.getAttribute?.("aria-labelledby") || "").trim();
    if (labelledby) {
      for (const ref_id of labelledby.split(/\s+/)) {
        if (!ref_id) continue;
        const ref_el =
          (root && typeof root.getElementById === "function" ? root.getElementById(ref_id) : null) ||
          (doc && typeof doc.getElementById === "function" ? doc.getElementById(ref_id) : null);
        if (ref_el && ref_el.textContent) parts.push(String(ref_el.textContent));
      }
    }
    if (el.labels && typeof el.labels[Symbol.iterator] === "function") {
      for (const lab of el.labels) {
        if (lab && lab.textContent) parts.push(String(lab.textContent));
      }
    }
    const wrapping_label = typeof el.closest === "function" ? el.closest("label") : null;
    if (wrapping_label && wrapping_label.textContent) parts.push(String(wrapping_label.textContent));
    const el_id = String(el.getAttribute?.("id") || el.id || "").trim();
    if (el_id) {
      const scopes = root && root !== doc ? [root, doc] : [doc];
      for (const scope of scopes) {
        if (!scope || typeof scope.querySelectorAll !== "function") continue;
        for (const lab of scope.querySelectorAll("label[for]")) {
          if (String(lab.getAttribute?.("for") || "") === el_id && lab.textContent) {
            parts.push(String(lab.textContent));
          }
        }
      }
    }
    if (typeof bcmLabelText === "function") {
      try {
        const lt = bcmLabelText(el);
        if (lt) parts.push(String(lt));
      } catch {}
    }
    return parts.join(" ");
  };
  const bcm_classify_single_element = (el) => {
    if (!el || el === document.body || el === document.documentElement) return { sensitive: false, reason: null };
    const type = String(el.getAttribute?.("type") || "").toLowerCase();
    if (type === "password") {
      try { bcm_ever_password_els?.add(el); } catch {}
      return { sensitive: true, reason: "password-field" };
    }
    if (bcm_has_ever_password_mark(el)) return { sensitive: true, reason: "password-field" };
    const ac = String(el.getAttribute?.("autocomplete") || "").toLowerCase();
    const ac_tokens = ac.split(/\s+/).filter(Boolean);
    for (const tok of ac_tokens) {
      if (tok === "current-password" || tok === "new-password") return { sensitive: true, reason: "password-field" };
      if (tok === "one-time-code") return { sensitive: true, reason: "mfa-otp" };
      if (tok === "webauthn") return { sensitive: true, reason: "webauthn" };
      if (tok.startsWith("cc-")) return { sensitive: true, reason: "payment-card" };
    }
    const name = String(el.getAttribute?.("name") || "");
    const id = String(el.getAttribute?.("id") || el.id || "");
    const aria = String(el.getAttribute?.("aria-label") || "");
    const ph = String(el.getAttribute?.("placeholder") || "");
    const acc = bcm_accessible_name_for_sensitivity(el);
    const hay = bcm_split_sensitive_tokens([name, id, aria, ph, acc].join(" "));
    const pw_re = /(?:^|\s)(password|passwd|passphrase|passcode|pwd|secret|token|pin|api key|access token|refresh token|private key)(?:$|\s)/;
    const otp_re = /(?:^|\s)(otp|totp|mfa|2fa|two factor|verification code|security code|auth code|one time code|memorable word|backup codes?|recovery codes?|recovery key|digit code|cod diogelwch|contrasena|codigo de seguridad)(?:$|\s)/;
    const card_re = /(?:^|\s)(cardnumber|credit card|card number|card num|card no|card code|cc number|cc csc|cc cvv|cc cvc|cc exp|cvv|cvc|csc)(?:$|\s)/;
    if (pw_re.test(hay)) return { sensitive: true, reason: "password-field" };
    if (otp_re.test(hay)) return { sensitive: true, reason: "mfa-otp" };
    if (card_re.test(hay)) return { sensitive: true, reason: "payment-card" };
    return { sensitive: false, reason: null };
  };
  const bcm_ever_password_mark = Symbol.for("bcm.ever_password");
  const bcm_has_ever_password_mark = (el) => {
    try {
      if (el && el[bcm_ever_password_mark] === true) return true;
    } catch {}
    try {
      if (el && typeof el.getAttribute === "function" && el.getAttribute("data-bcm-ever-password") === "1") return true;
    } catch {}
    try {
      if (bcm_ever_password_els?.has(el)) return true;
    } catch {}
    return false;
  };
  const bcm_composed_parent = (node) => {
    if (!node) return null;
    if (node.parentElement) return node.parentElement;
    if (node.parentNode && node.parentNode.nodeType === 1) return node.parentNode;
    const root = typeof node.getRootNode === "function" ? node.getRootNode() : null;
    if (root && root.host) return root.host;
    return null;
  };
  const bcm_is_contenteditable_host = (node) => {
    if (!node || typeof node.getAttribute !== "function") return false;
    if (!node.hasAttribute || !node.hasAttribute("contenteditable")) return Boolean(node.isContentEditable);
    const v = String(node.getAttribute("contenteditable") || "").toLowerCase();
    return v === "" || v === "true" || v === "plaintext-only";
  };
  const bcm_classify_sensitive_element = (el) => {
    const direct = bcm_classify_single_element(el);
    if (direct.sensitive) return direct;
    if (bcm_has_ever_password_mark(el)) return { sensitive: true, reason: "password-field" };
    let cur = el;
    const seen = new Set();
    let hops = 0;
    let walked = false;
    while (cur && hops < 64 && !seen.has(cur)) {
      seen.add(cur);
      hops++;
      const parent = bcm_composed_parent(cur);
      if (!parent || parent === document.body || parent === document.documentElement) break;
      walked = true;
      if (bcm_is_contenteditable_host(parent)) {
        const editable = String(parent.getAttribute("contenteditable") || "").toLowerCase();
        if (editable === "plaintext-only") return { sensitive: true, reason: "contenteditable" };
        const verdict = bcm_classify_single_element(parent);
        if (verdict.sensitive) return verdict;
        if (bcm_has_ever_password_mark(parent)) return { sensitive: true, reason: "password-field" };
      } else if (parent.shadowRoot) {
        const verdict = bcm_classify_single_element(parent);
        if (verdict.sensitive) return verdict;
        if (bcm_has_ever_password_mark(parent)) return { sensitive: true, reason: "password-field" };
      }
      cur = parent;
    }
    // If the composed walk cannot reach an ancestor, a closest() contenteditable host still counts.
    if (!walked && typeof el.closest === "function") {
      let host = null;
      try { host = el.closest("[contenteditable]"); } catch { host = null; }
      if (host && host !== el) {
        const editable = String(host.getAttribute && host.getAttribute("contenteditable") || "").toLowerCase();
        if (editable === "plaintext-only") return { sensitive: true, reason: "contenteditable" };
        const verdict = bcm_classify_single_element(host);
        if (verdict.sensitive) return verdict;
        if (bcm_has_ever_password_mark(host)) return { sensitive: true, reason: "password-field" };
      }
    }
    return { sensitive: false, reason: null };
  };
`;

/**
 * Document-start watcher. Marks every element that is ever type=password with a
 * non-configurable own property, including elements inside open and closed shadow
 * roots (attachShadow is wrapped before page scripts run) and child frames
 * (the preload runs in every document). Recording and replay consult the mark.
 * Does not read input values.
 */
export const EVER_PASSWORD_WATCH_SCRIPT = String.raw`
(() => {
  const mark = Symbol.for("bcm.ever_password");
  const installed = Symbol.for("bcm.ever_password_watch");
  if (globalThis[installed]) return;
  try {
    Object.defineProperty(globalThis, installed, { value: true, configurable: false, enumerable: false, writable: false });
  } catch {}
  const native_get_attribute = Element.prototype.getAttribute;
  const native_attach_shadow = Element.prototype.attachShadow;
  const NativeMO = window.MutationObserver;
  const observed = new WeakSet();
  const mark_if_password = (el) => {
    if (!el || el.nodeType !== 1) return;
    let type = "";
    try { type = String(native_get_attribute.call(el, "type") || "").toLowerCase(); } catch { return; }
    if (type !== "password") return;
    try {
      if (el[mark] !== true) {
        Object.defineProperty(el, mark, { value: true, configurable: false, enumerable: false, writable: false });
      }
    } catch {}
    try {
      if (native_get_attribute.call(el, "data-bcm-ever-password") !== "1") {
        Element.prototype.setAttribute.call(el, "data-bcm-ever-password", "1");
      }
    } catch {}
  };
  const mark_if_currently_password = (el) => {
    try { mark_if_password(el); } catch {}
  };
  const scan = (root) => {
    if (!root) return;
    try { if (root.nodeType === 1) mark_if_password(root); } catch {}
    let nodes = [];
    try { nodes = root.querySelectorAll ? root.querySelectorAll("*") : []; } catch { nodes = []; }
    for (const node of nodes) {
      mark_if_password(node);
      try { if (node.shadowRoot) observe(node.shadowRoot); } catch {}
    }
  };
  const observe = (root) => {
    if (!root || observed.has(root)) { scan(root); return; }
    observed.add(root);
    try {
      const mo = new NativeMO(() => scan(root));
      mo.observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ["type"] });
    } catch {}
    scan(root);
  };
  try {
    Element.prototype.attachShadow = function(init) {
      const sr = native_attach_shadow.call(this, init);
      try { observe(sr); } catch {}
      return sr;
    };
  } catch {}

  const hook_type_changes = (win) => {
    try {
      const input_proto = win.HTMLInputElement && win.HTMLInputElement.prototype;
      const type_hooked = Symbol.for("bcm.ever_password_type_hook");
      if (input_proto && !Object.prototype.hasOwnProperty.call(input_proto, type_hooked)) {
        const desc = Object.getOwnPropertyDescriptor(input_proto, "type");
        if (desc && desc.set && desc.get) {
          Object.defineProperty(input_proto, "type", {
            configurable: true,
            enumerable: desc.enumerable,
            get() { return desc.get.call(this); },
            set(v) {
              mark_if_currently_password(this);
              return desc.set.call(this, v);
            },
          });
        }
        try { Object.defineProperty(input_proto, type_hooked, { value: true, configurable: false }); } catch {}
      }
      const el_proto = win.Element && win.Element.prototype;
      if (el_proto && !el_proto[Symbol.for("bcm.ever_password_attr_hook")]) {
        const native_set = el_proto.setAttribute;
        const native_remove = el_proto.removeAttribute;
        el_proto.setAttribute = function(name, value) {
          if (String(name).toLowerCase() === "type") mark_if_currently_password(this);
          return native_set.call(this, name, value);
        };
        el_proto.removeAttribute = function(name) {
          if (String(name).toLowerCase() === "type") mark_if_currently_password(this);
          if (String(name).toLowerCase() === "data-bcm-ever-password") {
            try { if (this[mark] === true) return; } catch {}
          }
          return native_remove.call(this, name);
        };
        try { Object.defineProperty(el_proto, Symbol.for("bcm.ever_password_attr_hook"), { value: true, configurable: false }); } catch {}
      }
    } catch {}
  };
  const install_frame = (win) => {
    if (!win) return;
    try {
      const doc = win.document;
      if (!doc) return;
      const proto = win.Element && win.Element.prototype;
      if (proto && !proto[installed]) {
        try { Object.defineProperty(proto, installed, { value: true, configurable: false }); } catch {}
        const attach = proto.attachShadow;
        if (typeof attach === "function") {
          proto.attachShadow = function(init) {
            const sr = attach.call(this, init);
            try { observe(sr); } catch {}
            return sr;
          };
        }
      }
      hook_type_changes(win);
      observe(doc);
      const frames = doc.querySelectorAll ? doc.querySelectorAll("iframe, frame") : [];
      for (const fr of frames) {
        try { install_frame(fr.contentWindow); } catch {}
      }
    } catch {}
  };
  const start = () => { try { install_frame(window); } catch {} };
  start();
  try { document.addEventListener("DOMContentLoaded", start, true); } catch {}
})();
`;
