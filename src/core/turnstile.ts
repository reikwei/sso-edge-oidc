import type { Env } from "../types";

const TRUTHY = new Set(["1", "true", "yes", "on"]);
const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

/**
 * Master switch for human verification. Anything other than an explicit
 * truthy value disables Turnstile, so operators can turn it off instantly
 * (e.g. during a provider outage) by setting TURNSTILE_ENABLED=false.
 */
export function turnstileEnabled(env: Env): boolean {
  return TRUTHY.has((env.TURNSTILE_ENABLED ?? "").trim().toLowerCase());
}

export interface TurnstileConfig {
  siteKey: string;
  secretKey: string;
}

/** Returns keys only when the feature is enabled and both keys are present. */
export function turnstileConfig(env: Env): TurnstileConfig | null {
  if (!turnstileEnabled(env)) return null;
  const siteKey = env.TURNSTILE_SITE_KEY?.trim() ?? "";
  const secretKey = env.TURNSTILE_SECRET_KEY?.trim() ?? "";
  return siteKey && secretKey ? { siteKey, secretKey } : null;
}

/** Enabled but missing TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY: fail closed. */
export function turnstileMisconfigured(env: Env): boolean {
  return turnstileEnabled(env) && !turnstileConfig(env);
}

export type TurnstileVerifyResult =
  | { ok: true }
  | { ok: false; reason: "missing" | "invalid" | "unavailable"; codes?: string[] };

/**
 * Server-side siteverify call. Turnstile tokens are single-use; a token
 * cannot be replayed against the siteverify endpoint.
 */
export async function verifyTurnstile(
  env: Env,
  token: string,
  remoteIp: string | null,
): Promise<TurnstileVerifyResult> {
  const config = turnstileConfig(env);
  if (!config) return { ok: false, reason: "unavailable" };
  if (!token || token.length > 2048) return { ok: false, reason: "missing" };

  const body = new URLSearchParams({ secret: config.secretKey, response: token });
  if (remoteIp) body.set("remoteip", remoteIp);

  let response: Response;
  try {
    response = await fetch(SITEVERIFY_URL, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: body.toString(),
    });
  } catch {
    return { ok: false, reason: "unavailable" };
  }
  if (!response.ok) return { ok: false, reason: "unavailable" };
  try {
    const data = (await response.json()) as { success?: boolean; "error-codes"?: unknown };
    if (data.success === true) return { ok: true };
    const codes = Array.isArray(data["error-codes"])
      ? data["error-codes"].filter((code): code is string => typeof code === "string")
      : [];
    return { ok: false, reason: "invalid", codes };
  } catch {
    return { ok: false, reason: "unavailable" };
  }
}
