export type PrivacyReason =
  | "cloudflare-access"
  | "turnstile"
  | "captcha"
  | "password-field"
  | "mfa-otp"
  | "auth-url"
  | "payment-card";

export interface PrivacyState {
  locked: boolean;
  reason?: PrivacyReason;
  lockedUrl?: string;
  lockedAt?: string;
}

export class PrivacyStandOffError extends Error {
  constructor(public readonly targetId: string, public readonly reason: PrivacyReason, action: string) {
    super(
      `Privacy stand-off active on tab ${targetId} (reason: ${reason}): refusing to ${action}. ` +
      `Reading page content, screenshots, page evaluation, and input are blocked until the user completes sign-in/verification and navigates away from the sensitive page.`
    );
    this.name = "PrivacyStandOffError";
  }
}

const KNOWN_IDP_HOSTS = new Set([
  "accounts.google.com",
  "login.microsoftonline.com",
  "login.live.com",
  "appleid.apple.com",
  "id.atlassian.com",
]);

const AUTH_PATH_RE = /(?:^|\/)(?:login|log-in|signin|sign-in|sso|oauth2?|authorize|authn?|mfa|2fa|two-factor|otp|totp|passcode|verify|verification|password|reset-password|forgot-password|challenge)(?:\/|$|\.)/i;

/**
 * Pure URL/host classifier for sensitive authentication, MFA, Cloudflare Access, and CAPTCHA screens.
 * Uses only the URL metadata — never touches page content.
 */
export function detectSensitiveUrl(rawUrl: string | undefined): PrivacyReason | undefined {
  if (!rawUrl || rawUrl === "about:blank") return undefined;
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return undefined;
  }
  const host = u.hostname.toLowerCase();
  const pathname = u.pathname.toLowerCase();

  if (host === "cloudflareaccess.com" || host.endsWith(".cloudflareaccess.com") || pathname.includes("/cdn-cgi/access")) {
    return "cloudflare-access";
  }
  if (host === "challenges.cloudflare.com" || pathname.includes("/cdn-cgi/challenge-platform")) {
    return "turnstile";
  }
  if (
    host === "hcaptcha.com" || host.endsWith(".hcaptcha.com") ||
    host === "recaptcha.net" || host.endsWith(".recaptcha.net") ||
    (host.endsWith("google.com") && pathname.startsWith("/recaptcha"))
  ) {
    return "captcha";
  }
  if (
    KNOWN_IDP_HOSTS.has(host) ||
    host.endsWith(".auth0.com") ||
    host.endsWith(".okta.com") ||
    host.endsWith(".onelogin.com") ||
    AUTH_PATH_RE.test(pathname)
  ) {
    return "auth-url";
  }
  return undefined;
}

/**
 * AG-CR-026: the boolean-only check runs in the top document, every open shadow root, and every
 * same-origin frame (recursively). Cross-origin frames cannot be read from the page; the companion
 * lists their URLs separately (URL metadata only). Payment card fields count as sensitive.
 * SECURITY INVARIANT: Never reads input .value, document innerText, innerHTML, or any user data.
 */
export const PRIVACY_BOOLEAN_CHECK_SCRIPT = `(() => {
  const otpRe = /(^|[-_.\\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\\s])/i;
  const cardRe = /(^|[-_.\\s])(cc|card)[-_]?(number|num|no)|cardnumber|credit[-_]?card|cc[-_]?(csc|cvv|cvc)|(^|[-_.\\s])(cvv|cvc|csc)($|[-_.\\s])/i;
  const crossOriginFrames = [];
  const checkRoot = (root) => {
    if (root.querySelector('.cf-turnstile, [data-sitekey][class*="turnstile" i], input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"]')) return 'turnstile';
    if (root.querySelector('.h-captcha, iframe[src*="hcaptcha.com"], .g-recaptcha, iframe[src*="recaptcha"]')) return 'captcha';
    if (root.querySelector('input[type="password"]:not([disabled])')) return 'password-field';
    for (const inp of root.querySelectorAll('input:not([disabled])')) {
      const t = (inp.getAttribute('type') || 'text').toLowerCase();
      if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file') continue;
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      if (ac === 'one-time-code') return 'mfa-otp';
      const name = inp.getAttribute('name') || '';
      const id = inp.getAttribute('id') || '';
      if (otpRe.test(name) || otpRe.test(id) || otpRe.test(ac)) return 'mfa-otp';
      const acLast = ac.split(/\\s+/).pop() || '';
      if (/^cc-(number|csc|exp|exp-month|exp-year)$/.test(acLast) || cardRe.test(name) || cardRe.test(id)) return 'payment-card';
    }
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) { const r = checkRoot(el.shadowRoot); if (r) return r; }
    }
    return null;
  };
  const checkDoc = (doc) => {
    const r = checkRoot(doc);
    if (r) return r;
    for (const f of doc.querySelectorAll('iframe, frame, object, embed')) {
      const tag = (f.tagName || '').toLowerCase();
      const embedded = tag === 'object' || tag === 'embed';
      let cd = null;
      try {
        cd = f.contentDocument || (typeof f.getSVGDocument === 'function' ? f.getSVGDocument() : null);
      } catch { cd = null; }
      if (cd) { const rr = checkDoc(cd); if (rr) return rr; }
      else if (!embedded) { try { crossOriginFrames.push(f.src || ''); } catch { crossOriginFrames.push(''); } }
      else {
        // <object>/<embed>: an unreadable or cross-origin document is reported (like a cross-origin iframe).
        // Empty elements are ignored.
        let src = '';
        try { src = String((tag === 'object' ? (f.getAttribute('data') || f.data) : (f.getAttribute('src') || f.src)) || ''); } catch { src = ''; }
        if (!src) continue;
        // The declared type attribute is attacker-controlled and Chromium may still render HTML
        // (and run its script) for a spoofed video/*, audio/*, image/*, or application/pdf type.
        // Any <object>/<embed> with a source whose document is unreadable from JS is reported so
        // the companion inspects the child frames in the frame tree (boolean-only). A benign
        // media/image resource creates no sensitive child frame, so the tab stays unlocked.
        try { crossOriginFrames.push(new URL(src, doc.baseURI).href); } catch { crossOriginFrames.push(src); }
      }
    }
    return null;
  };
  const reason = checkDoc(document);
  return { reason, crossOriginFrames };
})()`;

/**
 * AG-CR-024/027: sticky boolean privacy watch. Records (without reading values) whether a private field
 * was present at any moment since the previous call, so entries/frames captured while a private field
 * appeared can be discarded even if it is gone again by the time the check runs.
 * SECURITY INVARIANT: returns booleans only; never reads input .value or page text.
 */
export const PRIVACY_WATCH_SCRIPT = `(() => {
  const w = window;
  // AG-CR-191 review follow-up: the watcher state lives in a closure reachable only through a
  // non-configurable, non-writable, non-enumerable symbol slot, so delete/overwrite of the legacy
  // window.__bcmPrivWatch property cannot reset the sticky seen flag or the observed shadow roots.
  const state_slot = Symbol.for('bcm.priv.watch.state');
  const brand = Symbol.for('bcm.priv.watch.brand');
  const fail_closed = { reason: 'password-field', crossOriginFrames: [], seen: true, private_until_ms: null };
  let api = null;
  try { api = w[state_slot]; } catch { return fail_closed; }
  if (api !== undefined && api !== null && api[brand] !== true) return fail_closed;
  if (!api) {
    const run_check = () => (${PRIVACY_BOOLEAN_CHECK_SCRIPT});
    const st = { seen: false, check: run_check, scan: null, had_private: false, cleared_at: null };
    const observed_roots = new WeakSet();
    const hooked_frames = new WeakSet();
    const hooked_protos = new WeakSet();
    // Shadow roots returned by attachShadow, including closed ones that el.shadowRoot never exposes.
    const shadow_roots = [];
    const observer_opts = { subtree: true, childList: true, attributes: true, attributeFilter: ['type', 'name', 'id', 'autocomplete', 'disabled', 'class', 'src', 'data'] };
    const otp_re = /(^|[-_.\\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\\s])/i;
    const card_re = /(^|[-_.\\s])(cc|card)[-_]?(number|num|no)|cardnumber|credit[-_]?card|cc[-_]?(csc|cvv|cvc)|(^|[-_.\\s])(cvv|cvc|csc)($|[-_.\\s])/i;
    // Boolean-only mirror of the privacy check for shadow roots observed through the attachShadow hook.
    const shadow_private = (root) => {
      if (root.querySelector('.cf-turnstile, [data-sitekey][class*="turnstile" i], input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"]')) return true;
      if (root.querySelector('.h-captcha, iframe[src*="hcaptcha.com"], .g-recaptcha, iframe[src*="recaptcha"]')) return true;
      if (root.querySelector('input[type="password"]:not([disabled])')) return true;
      for (const inp of root.querySelectorAll('input:not([disabled])')) {
        const t = (inp.getAttribute('type') || 'text').toLowerCase();
        if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file') continue;
        const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
        if (ac === 'one-time-code') return true;
        const name = inp.getAttribute('name') || '';
        const id = inp.getAttribute('id') || '';
        if (otp_re.test(name) || otp_re.test(id) || otp_re.test(ac)) return true;
        const ac_last = ac.split(/\\s+/).pop() || '';
        if (/^cc-(number|csc|exp|exp-month|exp-year)$/.test(ac_last) || card_re.test(name) || card_re.test(id)) return true;
      }
      for (const el of root.querySelectorAll('*')) {
        if (el.shadowRoot && shadow_private(el.shadowRoot)) return true;
      }
      return false;
    };
    const any_shadow_private = () => {
      for (const root of shadow_roots) {
        try { if (shadow_private(root)) return true; } catch { return true; }
      }
      return false;
    };
    // AG-CR-191: fail closed — if the boolean check throws, treat the interval as private.
    const scan = () => {
      try {
        if (run_check().reason || any_shadow_private()) {
          st.seen = true;
          st.had_private = true;
          st.cleared_at = null;
        } else if (st.had_private && st.cleared_at == null) {
          // Private field is gone: remember when this document last left a private interval.
          st.cleared_at = Date.now();
        }
      } catch { st.seen = true; st.had_private = true; st.cleared_at = null; }
    };
    const frame_doc = (el) => {
      try { return el.contentDocument || (typeof el.getSVGDocument === 'function' ? el.getSVGDocument() : null); } catch { return null; }
    };
    const is_frame_el = (el) => {
      const tag = el && el.localName;
      return tag === 'iframe' || tag === 'frame' || tag === 'object' || tag === 'embed';
    };
    let observe_root;
    const observe_frame = (el) => {
      try {
        const cd = frame_doc(el);
        if (!cd) return;
        observe_root(cd);
        try { if (cd.defaultView) hook_attach_shadow(cd.defaultView); } catch {}
      } catch {}
    };
    const hook_frame = (el) => {
      try {
        if (!hooked_frames.has(el)) {
          hooked_frames.add(el);
          el.addEventListener('load', () => { observe_frame(el); scan(); }, true);
        }
      } catch {}
      observe_frame(el);
    };
    const walk_root = (root) => {
      try {
        if (root.nodeType === 1) {
          if (root.shadowRoot) observe_root(root.shadowRoot);
          if (is_frame_el(root)) hook_frame(root);
        }
        const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
        for (const el of all) {
          try { if (el.shadowRoot) observe_root(el.shadowRoot); } catch {}
          if (is_frame_el(el)) hook_frame(el);
        }
      } catch {}
    };
    const on_mutation = (records) => {
      try {
        for (const rec of records || []) {
          if (rec.type === 'childList') {
            for (const n of rec.addedNodes || []) walk_root(n);
          } else if (rec.type === 'attributes' && rec.target && is_frame_el(rec.target)) {
            hook_frame(rec.target);
          }
        }
      } catch { st.seen = true; }
      scan();
    };
    const obs = new MutationObserver(on_mutation);
    observe_root = (root) => {
      if (!root || observed_roots.has(root)) return;
      try {
        obs.observe(root, observer_opts);
        observed_roots.add(root);
        if (root.nodeType === 11 && root.host) shadow_roots.push(root);
        walk_root(root);
      } catch {}
    };
    function hook_attach_shadow(win) {
      try {
        const proto = win && win.Element && win.Element.prototype;
        if (!proto || hooked_protos.has(proto)) return;
        const orig = proto.attachShadow;
        if (typeof orig !== 'function') return;
        hooked_protos.add(proto);
        proto.attachShadow = function (...args) {
          const sr = orig.apply(this, args);
          try {
            // attachShadow returns the ShadowRoot for open and closed mode alike.
            if (sr) {
              observe_root(sr);
              scan();
            }
          } catch {}
          return sr;
        };
      } catch {}
    }
    hook_attach_shadow(window);
    observe_root(document);
    try { document.addEventListener('focusin', scan, true); } catch {}
    st.scan = scan;
    const probe = () => {
      try { scan(); } catch { st.seen = true; }
      const res = st.check();
      let shadow_now = false;
      try { shadow_now = any_shadow_private(); } catch { shadow_now = true; }
      const now_reason = res.reason || (shadow_now ? 'password-field' : null);
      const seen = st.seen || Boolean(now_reason);
      if (now_reason) {
        st.had_private = true;
        st.cleared_at = null;
      } else if ((seen || st.had_private) && st.cleared_at == null) {
        st.cleared_at = Date.now();
      }
      st.seen = Boolean(now_reason);
      // private_until_ms: epoch ms while a private field is showing, else when the last private interval ended.
      const private_until_ms = now_reason ? Date.now() : (st.had_private ? st.cleared_at : null);
      return { reason: now_reason, crossOriginFrames: res.crossOriginFrames, seen, private_until_ms };
    };
    api = Object.freeze({ [brand]: true, probe });
    try {
      Object.defineProperty(w, state_slot, { value: api, writable: false, configurable: false, enumerable: false });
    } catch { return fail_closed; }
    if (w[state_slot] !== api) return fail_closed;
    // Legacy mirror for compatibility only; never read back as the source of truth.
    try { if (!w.__bcmPrivWatch) w.__bcmPrivWatch = { seen: false }; } catch {}
  }
  try { return api.probe(); } catch { return fail_closed; }
})()`;
