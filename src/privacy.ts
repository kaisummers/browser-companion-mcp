export type PrivacyReason =
  | "cloudflare-access"
  | "turnstile"
  | "captcha"
  | "password-field"
  | "mfa-otp"
  | "auth-url";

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
 * Strictly boolean-only DOM/frame detector for sensitive screens.
 * SECURITY INVARIANT: Never reads input .value, document innerText, innerHTML, or any user data.
 * Returns ONLY { reason: PrivacyReason | null }.
 */
export const PRIVACY_BOOLEAN_CHECK_SCRIPT = `(() => {
  const hasTurnstile = Boolean(
    document.querySelector('.cf-turnstile, [data-sitekey][class*="turnstile" i], input[name="cf-turnstile-response"], iframe[src*="challenges.cloudflare.com"]')
  );
  if (hasTurnstile) return { reason: 'turnstile' };

  const hasCaptcha = Boolean(
    document.querySelector('.h-captcha, iframe[src*="hcaptcha.com"], .g-recaptcha, iframe[src*="recaptcha"]')
  );
  if (hasCaptcha) return { reason: 'captcha' };

  const hasPassword = Boolean(document.querySelector('input[type="password"]:not([disabled])'));
  if (hasPassword) return { reason: 'password-field' };

  const otpRe = /(^|[-_.\s])(otp|totp|mfa|2fa|passcode|verification[-_]?code|security[-_]?code|auth[-_]?code)($|[-_.\s])/i;
  const inputs = document.querySelectorAll('input:not([disabled])');
  for (const inp of inputs) {
    const t = (inp.getAttribute('type') || 'text').toLowerCase();
    if (t === 'hidden' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file') continue;
    const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
    if (ac === 'one-time-code') return { reason: 'mfa-otp' };
    const name = inp.getAttribute('name') || '';
    const id = inp.getAttribute('id') || '';
    if (otpRe.test(name) || otpRe.test(id) || otpRe.test(ac)) return { reason: 'mfa-otp' };
  }
  return { reason: null };
})()`;
