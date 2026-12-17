const SAFE_SCHEMES = new Set(["http:", "https:"]);
const OPT_IN_SCHEMES = new Set(["file:", "chrome:", "about:", "data:", "javascript:", "chrome-extension:", "brave:", "edge:"]);

export class UrlValidationError extends Error {}

/**
 * Validate a navigation URL. Only http:// and https:// are allowed by default.
 * With explicit opt-in (allowUnsafe), file:, chrome:, about:, data:, javascript: etc. are permitted.
 * URLs with embedded credentials are always rejected.
 */
export function validateUrl(raw: unknown, allowUnsafe = false): string {
  if (typeof raw !== "string" || raw.trim() === "") throw new UrlValidationError("URL must be a non-empty string");
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new UrlValidationError(`Invalid URL: ${raw}`);
  }
  if (u.username || u.password) throw new UrlValidationError("URLs with embedded credentials are not allowed");
  if (SAFE_SCHEMES.has(u.protocol)) return u.href;
  if (allowUnsafe && OPT_IN_SCHEMES.has(u.protocol)) return u.href;
  throw new UrlValidationError(
    `URL scheme "${u.protocol}" is not allowed. Only http:// and https:// are permitted${allowUnsafe ? "" : " (pass --allow-unsafe-urls to opt in to other schemes)"}.`,
  );
}
