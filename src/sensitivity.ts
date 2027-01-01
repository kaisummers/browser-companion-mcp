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
  const bcm_ever_password_els = (() => {
    try {
      const stored = globalThis[Symbol.for("bcm.ever_password_isolated")];
      if (stored && typeof stored.has === "function") return stored;
      const created = new WeakSet();
      Object.defineProperty(globalThis, Symbol.for("bcm.ever_password_isolated"), { value: created, configurable: false, enumerable: false, writable: false });
      return created;
    } catch { return null; }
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
  const bcm_frame_history_unknown = () => {
    let framed = false;
    try { framed = typeof window !== "undefined" && window.top != null && window !== window.top; } catch { framed = true; }
    if (!framed) return false;
    try {
      const state = globalThis[Symbol.for("bcm.ever_password_isolated_state")];
      if (!state || state.doc !== document) return true;
      return state.installed_at_start !== true;
    } catch { return true; }
  };
  const bcm_is_text_box = (el) => {
    if (!el || !el.tagName) return false;
    const tag = String(el.tagName).toLowerCase();
    if (tag === "textarea") return true;
    if (el.isContentEditable) return true;
    if (tag !== "input") return false;
    const type = String(el.getAttribute && el.getAttribute("type") || "text").toLowerCase();
    return !["button", "submit", "reset", "checkbox", "radio", "file", "image", "hidden", "range", "color"].includes(type);
  };
  const bcm_shadow_history_unknown = (el) => {
    try {
      if (!el || typeof el.getRootNode !== "function") return false;
      let root = el.getRootNode();
      for (let hops = 0; root && hops < 64; hops++) {
        const is_shadow = root.nodeType === 11 && !!root.host && (root.mode === "open" || root.mode === "closed");
        if (!is_shadow) return false;
        const known = globalThis[Symbol.for("bcm.ever_password_shadow_roots")];
        if (root.mode === "closed" || !known || typeof known.has !== "function" || !known.has(root)) return true;
        root = typeof root.host.getRootNode === "function" ? root.host.getRootNode() : null;
      }
      // More nesting than the walk allows: history cannot be confirmed.
      return !!root;
    } catch { return true; }
  };
  const bcm_classify_sensitive_element = (el) => {
    if (bcm_frame_history_unknown() && bcm_is_text_box(el)) return { sensitive: true, reason: "frame-history-unknown" };
    if (el && (bcm_is_text_box(el) || ["INPUT", "TEXTAREA", "SELECT"].includes(String(el.tagName || "").toUpperCase())) && bcm_shadow_history_unknown(el)) {
      try {
        const scan_now = globalThis[Symbol.for("bcm.ever_password_scan")];
        if (typeof scan_now === "function") scan_now();
      } catch {}
      return { sensitive: true, reason: "shadow-history-unknown" };
    }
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

export const EVER_PASSWORD_WORLD = "bcm";

/**
 * Always-on isolated-world watcher. Remembers elements that are or were type=password
 * in a WeakSet on the isolated global. It patches nothing, adds no page globals and
 * sets no DOM attributes. Human-verification pages are left untouched.
 */
export const EVER_PASSWORD_WATCH_SCRIPT = String.raw`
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
    state = { doc: null, installed_at_start: false };
    try { Object.defineProperty(globalThis, state_key, { value: state, configurable: false, enumerable: false, writable: false }); } catch { globalThis[state_key] = state; }
  }
  // Isolated-world globals can survive a frame navigation (about:blank first, then the real document).
  // Rebind the observer when the document object changes. Only a binding made while the document is still loading counts as document start.
  if (state.doc === document) return;
  const at_start = document.readyState === "loading";
  state.doc = document;
  state.installed_at_start = at_start;
  let remembered;
  try {
    remembered = globalThis[key];
    if (!remembered || typeof remembered.add !== "function") {
      remembered = new WeakSet();
      Object.defineProperty(globalThis, key, { value: remembered, configurable: false, enumerable: false, writable: false });
    }
  } catch { remembered = new WeakSet(); }
  const remember = (el) => {
    if (!el || el.nodeType !== 1) return;
    try { remembered.add(el); } catch {}
  };
  const scan = (root) => {
    if (!root) return;
    try {
      if (root.nodeType === 1 && String(root.getAttribute && root.getAttribute("type") || "").toLowerCase() === "password") remember(root);
    } catch {}
    let nodes = [];
    try { nodes = root.querySelectorAll ? root.querySelectorAll("*") : []; } catch { nodes = []; }
    for (const node of nodes) {
      try {
        if (String(node.getAttribute && node.getAttribute("type") || "").toLowerCase() === "password") remember(node);
      } catch {}
      try { if (node.shadowRoot) observe(node.shadowRoot); } catch {}
    }
  };
  const observed = new WeakSet();
  const shadow_key = Symbol.for("bcm.ever_password_shadow_roots");
  let shadow_roots = globalThis[shadow_key];
  if (!shadow_roots || typeof shadow_roots.has !== "function") {
    shadow_roots = new WeakSet();
    Object.defineProperty(globalThis, shadow_key, { value: shadow_roots, configurable: false, enumerable: false, writable: false });
  }
  const observe = (root) => {
    if (!root || observed.has(root)) { scan(root); return; }
    observed.add(root);
    try {
      const mo = new MutationObserver((records) => {
        for (const rec of records) {
          if (rec.type === "attributes" && rec.attributeName === "type") {
            const old = String(rec.oldValue || "").toLowerCase();
            const now = String(rec.target && rec.target.getAttribute && rec.target.getAttribute("type") || "").toLowerCase();
            if (old === "password" || now === "password") remember(rec.target);
          }
          if (rec.addedNodes) {
            for (const node of rec.addedNodes) scan(node);
          }
        }
        scan(root);
      });
      mo.observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ["type"], attributeOldValue: true });
      // Roots first found after loading may already have changed a password box to text.
      // Watch them from now on, but do not treat their history as known.
      if (root !== document && at_start && document.readyState === "loading" && root.mode === "open") shadow_roots.add(root);
    } catch {}
    scan(root);
  };
  const start = () => { try { if (state.doc === document) observe(document); } catch {} };
  start();
  Object.defineProperty(globalThis, Symbol.for("bcm.ever_password_scan"), {
    value: () => { if (state.doc === document) scan(document); },
    configurable: true, enumerable: false, writable: true,
  });
  try { document.addEventListener("DOMContentLoaded", start, true); } catch {}
})();
`;
