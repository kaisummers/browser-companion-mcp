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
        cd = f.contentDocument || (embedded && typeof f.getSVGDocument === 'function' ? f.getSVGDocument() : null);
      } catch { cd = null; }
      if (cd) { const rr = checkDoc(cd); if (rr) return rr; }
      else if (!embedded) { try { crossOriginFrames.push(f.src || ''); } catch { crossOriginFrames.push(''); } }
      else {
        // <object>/<embed>: only a document load with an unreadable or cross-origin document is
        // reported (like a cross-origin iframe). Media, images, and empty elements are ignored.
        let src = '';
        try { src = String((tag === 'object' ? (f.getAttribute('data') || f.data) : (f.getAttribute('src') || f.src)) || ''); } catch { src = ''; }
        if (!src) continue;
        let type = '';
        try { type = String(f.getAttribute('type') || '').toLowerCase().split(';')[0].trim(); } catch { type = ''; }
        // Chromium exposes no contentDocument on <embed>, so any unreadable embedded document is
        // reported and the companion inspects child frames in the frame tree (boolean-only).
        const nonDocument = type.startsWith('image/') || type.startsWith('audio/') || type.startsWith('video/') || type === 'application/pdf';
        if (!nonDocument) {
          try { crossOriginFrames.push(new URL(src, doc.baseURI).href); } catch { crossOriginFrames.push(src); }
        }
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
  if (!w.__bcmPrivWatch) {
    const boolCheck = ${PRIVACY_BOOLEAN_CHECK_SCRIPT};
    const st = { seen: false };
    const scan = () => { try { if (!st.seen && boolCheck.reason) st.seen = true; } catch {} };
    try {
      const mo = new MutationObserver(scan);
      mo.observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['type', 'name', 'id', 'autocomplete', 'disabled', 'class', 'src'] });
    } catch {}
    try { document.addEventListener('focusin', scan, true); } catch {}
    st.scan = scan;
    w.__bcmPrivWatch = st;
  }
  const st = w.__bcmPrivWatch;
  st.scan();
  const res = ${PRIVACY_BOOLEAN_CHECK_SCRIPT};
  const seen = st.seen || Boolean(res.reason);
  st.seen = Boolean(res.reason);
  return { reason: res.reason, crossOriginFrames: res.crossOriginFrames, seen };
})()`;

