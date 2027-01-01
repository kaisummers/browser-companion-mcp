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
    .replace(/[^a-zA-Z0-9]+/g, " ")
    .trim()
    .toLowerCase();
}

export const SENSITIVE_HINT_RE =
  /(?:^|\s)(pass(?:word|wd|code|phrase)?|pwd|otp|totp|mfa|2fa|two factor|verification code|security code|auth code|one time code|cvv|cvc|csc|card number|card num|card no|card code|cardnumber|credit card|cc number|cc csc|cc cvv|cc cvc|cc exp|secret|api key|access token|refresh token|private key|pin|token)(?:$|\s)/;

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
    try {
      if (bcm_ever_password_els?.has(el)) return { sensitive: true, reason: "password-field" };
    } catch {}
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
    const otp_re = /(?:^|\s)(otp|totp|mfa|2fa|two factor|verification code|security code|auth code|one time code)(?:$|\s)/;
    const card_re = /(?:^|\s)(cardnumber|credit card|card number|card num|card no|card code|cc number|cc csc|cc cvv|cc cvc|cc exp|cvv|cvc|csc)(?:$|\s)/;
    if (pw_re.test(hay)) return { sensitive: true, reason: "password-field" };
    if (otp_re.test(hay)) return { sensitive: true, reason: "mfa-otp" };
    if (card_re.test(hay)) return { sensitive: true, reason: "payment-card" };
    return { sensitive: false, reason: null };
  };
  const bcm_classify_sensitive_element = (el) => {
    const direct = bcm_classify_single_element(el);
    if (direct.sensitive) return direct;
    if (el && (el.isContentEditable || typeof el.closest === "function")) {
      const ce_host = typeof el.closest === "function" ? el.closest('[contenteditable="true"], [contenteditable=""]') : null;
      if (ce_host && ce_host !== el) {
        const host_verdict = bcm_classify_single_element(ce_host);
        if (host_verdict.sensitive) return host_verdict;
      }
    }
    return { sensitive: false, reason: null };
  };
`;
