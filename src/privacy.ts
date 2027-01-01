import { randomBytes } from "node:crypto";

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
  /** Committed top-level document sequence when the lock was engaged (M2). */
  locked_doc_seq?: number;
  /** True when a sensitive URL or field was actually observed; false for a transient unverified snapshot lock. */
  locked_confirmed?: boolean;
}

export function human_check_message(reason: PrivacyReason | undefined, page_url: string | undefined): string | undefined {
  if (reason !== "turnstile" && reason !== "captcha") return undefined;
  const message = "This check often refuses a browser that a program controls. Open this address in your own browser.";
  if (!page_url) return message;
  try {
    const parsed = new URL(page_url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return message;
    return message + " " + parsed.origin + parsed.pathname;
  } catch {
    return message;
  }
}

export class PrivacyStandOffError extends Error {
  constructor(public readonly targetId: string, public readonly reason: PrivacyReason, action: string, page_url?: string) {
    super(
      "Privacy stand-off active on tab " + targetId + " (reason: " + reason + "): refusing to " + action + ". " +
      (human_check_message(reason, page_url) ??
        "Reading page content, screenshots, page evaluation, and input are blocked until the user completes sign-in/verification and navigates away from the sensitive page.")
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
  const parsed_host = u.hostname.toLowerCase();
  const host = parsed_host.endsWith(".") ? parsed_host.slice(0, -1) : parsed_host;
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
    ((host === "google.com" || host.endsWith(".google.com")) && pathname.startsWith("/recaptcha"))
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
    for (const el of root.querySelectorAll('input:not([disabled]), textarea:not([disabled]), [contenteditable]:not([contenteditable="false"])')) {
      try {
        const cs = typeof getComputedStyle === 'function' ? getComputedStyle(el) : null;
        const ts = (cs && (cs.getPropertyValue('-webkit-text-security') || cs.webkitTextSecurity || '') || '').trim().toLowerCase();
        if (ts && ts !== 'none') return 'password-field';
      } catch {}
    }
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

/** Boolean check evaluated in the page immediately before a title label changes it. */
export const PRIVACY_TITLE_BLOCKED_SCRIPT = `(() => { try {
  const KNOWN_IDP_HOSTS = new Set(${JSON.stringify([...KNOWN_IDP_HOSTS])});
  const AUTH_PATH_RE = new RegExp(${JSON.stringify(AUTH_PATH_RE.source)}, 'i');
  const detectSensitiveUrl = ${detectSensitiveUrl.toString()};
  if (typeof location !== 'undefined' && detectSensitiveUrl(location.href)) return true;
  return Boolean(${PRIVACY_BOOLEAN_CHECK_SCRIPT}.reason);
} catch { return true; } })()`;

/**
 * AG-CR-024/027: sticky boolean privacy watch. Records (without reading values) whether a private field
 * was present at any moment since the previous call, so entries/frames captured while a private field
 * appeared can be discarded even if it is gone again by the time the check runs.
 * SECURITY INVARIANT: returns booleans only; never reads input .value or page text.
 */
export function privacy_watch_script(state_slot: string, brand: string, expect_installed = false, read_token = module_watch_read_token): string {
  return `(() => {
  const w = window;
  // AG-CR-191 delta #2: the watcher state lives in a closure reachable only through a
  // non-configurable, non-writable, non-enumerable slot named with a per-companion-session random key.
  // Symbol.for is global, so a page could pre-plant or override it; a random key cannot be guessed,
  // and the companion passes expect_installed once this document has been probed, so a slot that is
  // later missing fails closed instead of silently installing a fresh watcher.
  const state_slot = ${JSON.stringify(state_slot)};
  const brand = ${JSON.stringify(brand)};
  const expect_installed = ${expect_installed ? "true" : "false"};
  // AG-CR-191 delta #3: per-session read token, closed over here and never stored on window. The slot
  // name is discoverable (Object.getOwnPropertyNames lists non-enumerable properties), so probe() only
  // reads and resets state when the caller presents this token, which only the companion's own
  // evaluation supplies.
  const expected_read_token = ${JSON.stringify(read_token)};
  // Captured when the watcher is installed (document-start preload), so a page that later replaces
  // Date.now cannot backdate the recorded private-interval end.
  const native_date_now = Date.now;
  // AG-INC-046: on Cloudflare Turnstile/Challenge/Access and CAPTCHA origins, fail closed immediately
  // without mutating window or monkey-patching Element.prototype.attachShadow, while privacy stand-off
  // remains strictly enforced.
  try {
    const loc = w.location;
    const parsed_host = String(loc && loc.hostname || '').toLowerCase();
    const host = parsed_host.endsWith(".") ? parsed_host.slice(0, -1) : parsed_host;
    const pathname = String(loc && loc.pathname || '').toLowerCase();
    let skip_reason = null;
    if (host === 'cloudflareaccess.com' || host.endsWith('.cloudflareaccess.com') || pathname.includes('/cdn-cgi/access')) {
      skip_reason = 'cloudflare-access';
    } else if (host === 'challenges.cloudflare.com' || pathname.includes('/cdn-cgi/challenge-platform')) {
      skip_reason = 'turnstile';
    } else if (
      host === 'hcaptcha.com' || host.endsWith('.hcaptcha.com') ||
      host === 'recaptcha.net' || host.endsWith('.recaptcha.net') ||
      ((host === 'google.com' || host.endsWith('.google.com')) && pathname.startsWith('/recaptcha'))
    ) {
      skip_reason = 'captcha';
    }
    if (skip_reason) {
      return { reason: skip_reason, crossOriginFrames: [], seen: true, private_until_ms: native_date_now() };
    }
  } catch { /* fall through to normal fail-closed watcher */ }
  const fail_closed = { reason: 'password-field', crossOriginFrames: [], seen: true, private_until_ms: null };
  let api = null;
  try { api = w[state_slot]; } catch { return fail_closed; }
  if (api !== undefined && api !== null && api[brand] !== true) return fail_closed;
  if (!api && expect_installed) return fail_closed;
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
      for (const el of root.querySelectorAll('input:not([disabled]), textarea:not([disabled]), [contenteditable]:not([contenteditable="false"])')) {
        try {
          const cs = typeof getComputedStyle === 'function' ? getComputedStyle(el) : null;
          const ts = (cs && (cs.getPropertyValue('-webkit-text-security') || cs.webkitTextSecurity || '') || '').trim().toLowerCase();
          if (ts && ts !== 'none') return true;
        } catch {}
      }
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
          st.cleared_at = native_date_now();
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
    const probe = (read_token) => {
      // Wrong, missing, or non-string token: reveal nothing and mutate nothing.
      if (typeof expected_read_token !== 'string' || expected_read_token.length === 0 || read_token !== expected_read_token) return null;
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
        st.cleared_at = native_date_now();
      }
      st.seen = Boolean(now_reason);
      // private_until_ms: epoch ms while a private field is showing, else when the last private interval ended.
      const private_until_ms = now_reason ? native_date_now() : (st.had_private ? st.cleared_at : null);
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
  try { return api.probe(expected_read_token); } catch { return fail_closed; }
})()`;
}

const module_watch_slot = "bcm_" + randomBytes(16).toString("hex");
const module_watch_brand = "bcm_" + randomBytes(16).toString("hex");
const module_watch_read_token = randomBytes(16).toString("hex");
export const PRIVACY_WATCH_SCRIPT = privacy_watch_script(module_watch_slot, module_watch_brand);

/**
 * AG-CR-191 delta #2: boolean-only scan of a browser-side DOM snapshot that includes closed shadow roots
 * (CDP DOM.getDocument pierce, or BiDi serialization with includeShadowTree "all"). Page script cannot
 * hide declarative or pre-saved-attachShadow closed roots from this view.
 * SECURITY INVARIANT: inspects tag names and attributes only; never reads input values or text.
 */
/**
 * AG-INC-048: boolean-only scan of a browser-side DOM snapshot that includes closed shadow roots
 * (CDP DOM.getDocument with pierce, or BiDi node serialization with includeShadowTree "all").
 * Page script cannot hide, override, or forge this view.
 * SECURITY INVARIANT: inspects tag names and attributes only; never reads input values or text.
 * Result: "sensitive" when a private field is present; "unverified" when a frame document is missing
 * from the snapshot (cross-origin / out-of-process frame) or the snapshot is truncated; else "clean".
 */
export type SnapshotPrivacy = "clean" | "sensitive" | "unverified";

const snapshot_otp_re = /(^|[-_.\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\s])/i;
const snapshot_card_re = /(^|[-_.\s])(cc|card)[-_]?(number|num|no)|cardnumber|credit[-_]?card|cc[-_]?(csc|cvv|cvc)|(^|[-_.\s])(cvv|cvc|csc)($|[-_.\s])/i;
const SNAPSHOT_MAX_NODES = 50000;

function snapshot_attrs(node: any): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = node?.attributes;
  if (Array.isArray(raw)) {
    for (let i = 0; i + 1 < raw.length; i += 2) out[String(raw[i]).toLowerCase()] = String(raw[i + 1] ?? "");
  } else if (raw && typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) {
      const val = v && typeof v === "object" && "value" in (v as object) ? (v as { value?: unknown }).value : v;
      out[String(k).toLowerCase()] = String(val ?? "");
    }
  }
  return out;
}

function snapshot_unwrap(n: any): any {
  return n && typeof n === "object" && n.type === "node" && n.value && typeof n.value === "object" ? n.value : n;
}

function snapshot_children(node: any): any[] {
  const kids: any[] = [];
  for (const c of node?.children ?? []) kids.push(snapshot_unwrap(c));
  for (const s of node?.shadowRoots ?? []) kids.push(snapshot_unwrap(s));
  if (node?.shadowRoot) kids.push(snapshot_unwrap(node.shadowRoot));
  if (node?.contentDocument) kids.push(snapshot_unwrap(node.contentDocument));
  if (node?.templateContent) kids.push(snapshot_unwrap(node.templateContent));
  return kids;
}

function snapshot_node_private(node: any): boolean {
  const name = String(node?.localName ?? node?.nodeName ?? "").toLowerCase();
  const attrs = snapshot_attrs(node);
  const cls = attrs.class ?? "";
  if (name === "iframe" && /challenges\.cloudflare\.com|hcaptcha\.com|recaptcha/i.test(attrs.src ?? "")) return true;
  if (/\bcf-turnstile\b/.test(cls) || (attrs["data-sitekey"] !== undefined && /turnstile/i.test(cls))) return true;
  if (name === "input" && (attrs.name ?? "") === "cf-turnstile-response") return true;
  if (/\bh-captcha\b|\bg-recaptcha\b/.test(cls)) return true;
  // Firefox setHTMLUnsafe can leave a declarative shadow template un-upgraded; its content is not serialized.
  if (name === "template" && (attrs.shadowrootmode !== undefined || attrs.shadowroot !== undefined)) return true;
  if (attrs.disabled !== undefined) return false;
  if (name !== "input" && name !== "textarea") return false;
  const type = (attrs.type ?? "text").toLowerCase();
  if (name === "input" && type === "password") return true;
  if (/-webkit-text-security\s*:\s*(?!none\b|inherit\b|initial\b|unset\b)[a-z-]+/i.test(attrs.style ?? "")) return true;
  if (["hidden", "submit", "button", "checkbox", "radio", "file"].includes(type)) return false;
  const ac = (attrs.autocomplete ?? "").toLowerCase();
  if (ac === "one-time-code") return true;
  const id = attrs.id ?? "";
  const nm = attrs.name ?? "";
  if (snapshot_otp_re.test(nm) || snapshot_otp_re.test(id) || snapshot_otp_re.test(ac)) return true;
  const ac_last = ac.split(/\s+/).pop() || "";
  if (/^cc-(number|csc|exp|exp-month|exp-year)$/.test(ac_last) || snapshot_card_re.test(nm) || snapshot_card_re.test(id)) return true;
  return false;
}

/**
 * True when this node says it has children that the snapshot does not include. What is inside a plain <template> is
 * never shown, filled in or read, and the browser doesn't send it, so that alone is not a reason to lock the page.
 * Using a template puts new nodes in the page, and those are checked like any others.
 */
function snapshot_children_missing(node: any, is_template_content: boolean): boolean {
  if (is_template_content || typeof node.childNodeCount !== "number") return false;
  if (Array.isArray(node.children)) return node.children.length < node.childNodeCount;
  return node.childNodeCount > 0 && !node.templateContent;
}

/** True when a frame element should carry a document that the snapshot does not include. */
function snapshot_frame_unchecked(node: any): boolean {
  const name = String(node?.localName ?? node?.nodeName ?? "").toLowerCase();
  if (name !== "iframe" && name !== "frame" && name !== "object" && name !== "embed") return false;
  if (node?.contentDocument) return false;
  if (name === "object" || name === "embed") {
    const attrs = snapshot_attrs(node);
    const src = name === "object" ? (attrs.data ?? "") : (attrs.src ?? "");
    if (!src) return false;
  }
  return true;
}

export interface SnapshotInspection {
  status: SnapshotPrivacy;
  /** Uninlined iframe/frame/object/embed owners that have no contentDocument. */
  frame_owners: Array<{ frame_id?: string }>;
  /** True when unverified for a reason other than an uninlined frame owner. */
  other_unverified: boolean;
  /** Non-disabled text-like input/textarea/contenteditable CDP nodeIds for browser-side CSS text-security checks. */
  text_input_node_ids?: number[];
  /** True when the snapshot includes a <style> or <link rel="stylesheet"> node. */
  has_stylesheet?: boolean;
}

/** F1: separate uninlined frame owners from other reasons a snapshot is unverified. */

export interface SnapshotFrameRef {
  frame_id: string;
  parent_id?: string;
  depth: number;
}

/**
 * A frame is clean when its snapshot is clean, or when the only unverified reason is
 * uninlined frame owners and every such owner maps to a direct child frame that is itself clean.
 * Any other unverified reason stays unverified.
 */
export function resolve_frame_snapshots(
  frames: SnapshotFrameRef[],
  inspections: Map<string, SnapshotInspection>,
): SnapshotPrivacy {
  const resolved = new Map<string, "clean" | "unverified">();
  const resolve = (frame_id: string, visiting: Set<string>): "clean" | "unverified" => {
    const cached = resolved.get(frame_id);
    if (cached) return cached;
    if (visiting.has(frame_id)) return "unverified";
    const info = inspections.get(frame_id);
    if (!info) return "unverified";
    if (info.status === "sensitive") {
      resolved.set(frame_id, "unverified");
      return "unverified";
    }
    if (info.status === "clean") {
      resolved.set(frame_id, "clean");
      return "clean";
    }
    if (info.other_unverified || info.frame_owners.length === 0) {
      resolved.set(frame_id, "unverified");
      return "unverified";
    }
    visiting.add(frame_id);
    const direct = frames.filter((f) => f.parent_id === frame_id);
    const owners = info.frame_owners;
    const identified = owners.every((o) => typeof o.frame_id === "string" && o.frame_id.length > 0);
    let ok = false;
    if (identified) {
      const child_ids = new Set(direct.map((c) => c.frame_id));
      ok = owners.length === direct.length && owners.every((o) => o.frame_id !== undefined && child_ids.has(o.frame_id));
      if (ok) {
        for (const owner of owners) {
          if (resolve(owner.frame_id!, visiting) !== "clean") { ok = false; break; }
        }
      }
    } else if (owners.every((o) => !o.frame_id) && direct.length === owners.length) {
      ok = direct.every((c) => resolve(c.frame_id, visiting) === "clean");
    }
    visiting.delete(frame_id);
    const result = ok ? "clean" : "unverified";
    resolved.set(frame_id, result);
    return result;
  };
  const top = frames.find((f) => f.depth === 0) ?? frames[0];
  if (!top) return "unverified";
  // Sensitive is decided by the caller before resolution. A sensitive child must not become clean.
  for (const info of inspections.values()) {
    if (info.status === "sensitive") return "sensitive";
  }
  return resolve(top.frame_id, new Set());
}


function snapshot_embedded_non_document(node: any): boolean {
  const name = String(node?.localName ?? node?.nodeName ?? "").toLowerCase();
  if (name !== "object" && name !== "embed") return false;
  const type = (snapshot_attrs(node).type ?? "").toLowerCase();
  return type.startsWith("image/") || type.startsWith("audio/") || type.startsWith("video/");
}

export function inspect_privacy_snapshot(root: unknown): SnapshotInspection {
  const status = scan_privacy_snapshot(root);
  const start = snapshot_unwrap(root);
  const frame_owners: Array<{ frame_id?: string }> = [];
  const text_input_node_ids: number[] = [];
  let has_stylesheet = false;
  let other_unverified = false;
  let ignored_non_document = false;
  if (!start || typeof start !== "object") {
    return { status: "unverified", frame_owners, other_unverified: true };
  }
  const stack: any[] = [start];
  const template_contents = new WeakSet<object>();
  let guard = 0;
  while (stack.length) {
    if (guard++ >= SNAPSHOT_MAX_NODES) {
      other_unverified = true;
      break;
    }
    const node = stack.pop();
    if (!node || typeof node !== "object") continue;
    if (snapshot_frame_unchecked(node) && !snapshot_embedded_non_document(node)) {
      const frame_id = typeof node.frameId === "string" && node.frameId ? node.frameId : undefined;
      frame_owners.push(frame_id ? { frame_id } : {});
    } else if (snapshot_frame_unchecked(node) && snapshot_embedded_non_document(node)) {
      ignored_non_document = true;
    }
    if (snapshot_children_missing(node, template_contents.has(node))) other_unverified = true;
    if (node.templateContent) template_contents.add(snapshot_unwrap(node.templateContent));
    const local_name = String(node?.localName ?? node?.nodeName ?? "").toLowerCase();
    if (local_name === "style") {
      has_stylesheet = true;
    } else if (local_name === "link") {
      const rel = (snapshot_attrs(node).rel ?? "").toLowerCase();
      if (rel.split(/\s+/).includes("stylesheet")) has_stylesheet = true;
    } else if (typeof node.nodeId === "number" && text_input_node_ids.length < 256) {
      const attrs = snapshot_attrs(node);
      if (attrs.disabled === undefined) {
        const is_text_input = local_name === "textarea" ||
          (local_name === "input" && !["hidden", "submit", "button", "checkbox", "radio", "file", "range", "color", "image", "reset"].includes((attrs.type ?? "text").toLowerCase())) ||
          (attrs.contenteditable !== undefined && attrs.contenteditable.toLowerCase() !== "false");
        if (is_text_input) text_input_node_ids.push(node.nodeId);
      }
    }
    for (const c of snapshot_children(node)) stack.push(c);
  }
  if (status === "unverified" && frame_owners.length === 0 && !ignored_non_document) other_unverified = true;
  // An image <object>/<embed> has no child document. If that is the only unverified reason, the frame is clean.
  const resolved_status = status === "unverified" && ignored_non_document && frame_owners.length === 0 && !other_unverified ? "clean" : status;
  return { status: resolved_status, frame_owners, other_unverified, text_input_node_ids, has_stylesheet };
}

export function scan_privacy_snapshot(root: unknown): SnapshotPrivacy {
  const start = snapshot_unwrap(root);
  if (!start || typeof start !== "object") return "unverified";
  const stack: any[] = [start];
  const template_contents = new WeakSet<object>();
  let guard = 0;
  let unverified = false;
  while (stack.length) {
    if (guard++ >= SNAPSHOT_MAX_NODES) return "unverified";
    const node = stack.pop();
    if (!node || typeof node !== "object") continue;
    if (snapshot_node_private(node)) return "sensitive";
    if (snapshot_frame_unchecked(node)) unverified = true;
    // A truncated child list (depth cap) cannot prove the missing subtree is clean.
    if (snapshot_children_missing(node, template_contents.has(node))) unverified = true;
    if (node.templateContent) template_contents.add(snapshot_unwrap(node.templateContent));
    for (const c of snapshot_children(node)) stack.push(c);
  }
  return unverified ? "unverified" : "clean";
}

const SENSITIVE_INSERT_TAGS = new Set(["input", "textarea", "select", "iframe", "frame", "object", "embed", "template", "portal", "fencedframe"]);
const PRIVACY_ATTRIBUTES = new Set(["type", "autocomplete", "name", "id", "disabled", "class", "src", "data", "shadowrootmode", "shadowroot", "hidden"]);

/**
 * AG-INC-048: classify a CDP DOM mutation event payload without running page script.
 * Returns true when the mutation could introduce a sensitive field (or cannot be proven benign).
 */
export function dom_mutation_may_be_sensitive(method: string, params: any): boolean {
  if (method === "DOM.childNodeRemoved") return false;
  if (method === "DOM.attributeModified" || method === "DOM.attributeRemoved") {
    return PRIVACY_ATTRIBUTES.has(String(params?.name ?? "").toLowerCase());
  }
  if (method === "DOM.shadowRootPushed") {
    return String(params?.root?.shadowRootType ?? "") !== "user-agent";
  }
  if (method === "DOM.childNodeInserted") return inserted_node_may_be_sensitive(params?.node);
  // documentUpdated, childNodeCountUpdated, setChildNodes, shadowRootPopped and anything unknown.
  return true;
}

function inserted_node_may_be_sensitive(node: any): boolean {
  if (!node || typeof node !== "object") return true;
  const node_type = Number(node.nodeType);
  if (node_type === 3 || node_type === 8) return false; // text / comment
  if (node_type !== 1 && node_type !== 11 && node_type !== 9) return true;
  const name = String(node.localName ?? "").toLowerCase();
  if (SENSITIVE_INSERT_TAGS.has(name)) return true;
  if (node.templateContent || node.contentDocument) return true;
  for (const s of node.shadowRoots ?? []) {
    if (String(s?.shadowRootType ?? "") !== "user-agent") return true;
  }
  const count = typeof node.childNodeCount === "number" ? node.childNodeCount : 0;
  const children = Array.isArray(node.children) ? node.children : undefined;
  if (count > 0 && (!children || children.length < count)) return true;
  for (const c of children ?? []) {
    if (inserted_node_may_be_sensitive(c)) return true;
  }
  return false;
}

export function snapshot_has_private_field(root: unknown): boolean {
  const start = root && typeof root === "object" && (root as any).value && (root as any).type === "node" ? (root as any).value : root;
  const stack = [start];
  let guard = 0;
  while (stack.length && guard++ < 20000) {
    const node = stack.pop();
    if (!node || typeof node !== "object") continue;
    if (snapshot_node_private(node)) return true;
    for (const c of snapshot_children(node)) stack.push(c);
  }
  // Fail closed: a DOM that exceeds the node cap cannot be proven free of a private field.
  return stack.length > 0;
}
