/** Small shared helpers that do not touch the database or the network. */

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Parses a JSON column that is expected to hold an array of strings. */
export function parseJsonArray(value: string | null | undefined): string[] {
  if (!value) return [];
  try {
    const parsed: unknown = JSON.parse(value);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

const EMAIL_PATTERN =
  /^[^\s@"(),:;<>[\]\\]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

export function normalizeEmail(value: string): string {
  return value.trim().toLowerCase();
}

export function isValidEmail(value: string): boolean {
  return value.length <= 254 && EMAIL_PATTERN.test(value);
}

/** Splits on whitespace, removes empties and duplicates, keeps the order. */
export function normalizeScope(value: string): string {
  return Array.from(new Set(value.split(/\s+/).filter(Boolean))).join(" ");
}

export function scopeAllowed(requested: string, allowed: string): boolean {
  const allowedSet = new Set(allowed.split(/\s+/).filter(Boolean));
  return requested
    .split(/\s+/)
    .filter(Boolean)
    .every((scope) => allowedSet.has(scope));
}

const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const INTERNAL_ORIGIN = "http://internal.invalid";

/**
 * Only allow same-origin relative redirect targets ("/path?..."), never
 * "//host", backslashes or control characters (header splitting). The value
 * is also parsed with a dummy base so dot-segment tricks such as `/..//evil`
 * (whose normalized pathname is `//evil`) are rejected as well.
 */
export function safeNext(value: unknown): string {
  if (typeof value !== "string" || value.length > 2048) return "/";
  if (!value.startsWith("/") || value.startsWith("//")) return "/";
  if (CONTROL_CHARS.test(value) || value.includes("\\")) return "/";
  try {
    const url = new URL(value, INTERNAL_ORIGIN);
    if (url.origin !== INTERNAL_ORIGIN) return "/";
    if (!url.pathname.startsWith("/") || url.pathname.startsWith("//")) return "/";
  } catch {
    return "/";
  }
  return value;
}

/** Decodes one part of an HTTP Basic credential (form-urlencoded per RFC 6749). */
export function decodeBasicCredential(part: string): string {
  try {
    return decodeURIComponent(part.replace(/\+/g, " "));
  } catch {
    return part;
  }
}
