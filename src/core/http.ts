import type { Context } from "hono";
import type { AppEnv } from "../types";

/** Response headers for every endpoint that returns tokens, codes or user data. */
export const NO_STORE_HEADERS = { "cache-control": "no-store", pragma: "no-cache" } as const;

/** 302 with `Cache-Control: no-store` (redirects carry codes, state or errors). */
export function noStoreRedirect(c: Context<AppEnv>, location: string): Response {
  c.header("cache-control", "no-store");
  c.header("pragma", "no-cache");
  return c.redirect(location, 302);
}
