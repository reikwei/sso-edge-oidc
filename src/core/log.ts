/**
 * Structured JSON logging. Every event is one JSON line so it can be read with
 * `wrangler tail` / Workers Logs without extra parsing.
 * Never pass tokens, codes, secrets or raw email addresses (use maskEmail).
 */
export type LogLevel = "info" | "warn" | "error";

export function logEvent(
  level: LogLevel,
  event: string,
  fields: Record<string, unknown> = {},
): void {
  const line = JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.log(line);
}

/** `alice@example.com` -> `a***@example.com`, safe for logs and audit rows. */
export function maskEmail(email: string | null | undefined): string {
  if (!email) return "";
  const separator = email.lastIndexOf("@");
  if (separator <= 0) return "***";
  const local = email.slice(0, separator);
  const domain = email.slice(separator + 1);
  return `${local.slice(0, 1)}***@${domain}`;
}
