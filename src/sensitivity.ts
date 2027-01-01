/**
 * Shared element sensitivity classifier used across replay scripts (AG-CR-112),
 * form filling, and element-reference tools.
 *
 * Delegates creation-history and ever-password tracking to src/field_history.ts so
 * !15 (fill_form / recordings / replay) and !51 (privacy lock) share one rule.
 *
 * SECURITY INVARIANT: never reads input .value or arbitrary page text outside
 * accessible labels (<label for>, wrapping <label>, aria-labelledby).
 */

import {
  FIELD_HISTORY_IN_PAGE_API_JS,
  FIELD_HISTORY_WATCH_SCRIPT,
  FIELD_HISTORY_WORLD,
} from "./field_history.js";

export {
  FieldHistoryStore,
  FIELD_HISTORY_IN_PAGE_API_JS,
  FIELD_HISTORY_WATCH_SCRIPT,
  FIELD_HISTORY_WORLD,
  make_field_identity_key,
  scan_pierced_snapshot_fields,
  type DocumentFieldHistory,
  type FieldIdentity,
  type FieldState,
  type FieldVerdict,
  type SnapshotFieldHit,
  type SnapshotFieldScan,
} from "./field_history.js";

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
 */
export const SENSITIVE_ELEMENT_CLASSIFIER_JS =
  FIELD_HISTORY_IN_PAGE_API_JS +
  String.raw`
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
    const history_verdict = get_field_verdict(el);
    if (history_verdict.sensitive) return history_verdict;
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

export const EVER_PASSWORD_WORLD = FIELD_HISTORY_WORLD;
export const EVER_PASSWORD_WATCH_SCRIPT = FIELD_HISTORY_WATCH_SCRIPT;
