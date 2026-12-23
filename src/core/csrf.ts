import { csrf } from "hono/csrf";
import type { MiddlewareHandler } from "hono";
import type { AppEnv } from "../types";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function isSameOriginRequest(c: Parameters<MiddlewareHandler<AppEnv>>[0]): boolean {
  const origin = c.req.header("origin");
  const secFetchSite = c.req.header("sec-fetch-site");
  const expectedOrigin = new URL(c.req.url).origin;

  if (origin !== undefined) return origin === expectedOrigin;
  if (secFetchSite !== undefined) return secFetchSite === "same-origin";

  // Some privacy-focused/in-app browsers omit both Origin and Sec-Fetch-Site.
  // Fall back to a same-origin Referer when the page policy allows it; requests
  // with no verifiable same-origin signal (e.g. plain cross-site probes) are
  // still rejected.
  const referer = c.req.header("referer");
  if (!referer) return false;
  try {
    return new URL(referer).origin === expectedOrigin;
  } catch {
    return false;
  }
}

/**
 * CSRF guard for cookie-authenticated browser endpoints.
 *
 * `hono/csrf` only inspects requests whose Content-Type looks like a form, so
 * a state-changing request sent as `application/json` (or any other type)
 * would slip past it. This wrapper requires a positive same-origin signal for
 * every unsafe method: the `Origin` header must match the request origin when
 * present, otherwise `Sec-Fetch-Site` must be `same-origin` (with a matching
 * same-origin `Referer` as a fallback). Requests carrying no same-origin
 * signal are rejected. The Hono form CSRF check runs afterwards as defence in
 * depth.
 */
export function sameOriginCsrf(): MiddlewareHandler<AppEnv> {
  const formCsrf = csrf();
  return async (c, next) => {
    if (!SAFE_METHODS.has(c.req.method.toUpperCase())) {
      if (!isSameOriginRequest(c)) return new Response("Forbidden", { status: 403 });
      // Hono's form CSRF check only understands Origin/Sec-Fetch-Site; when the
      // request was validated through the same-origin Referer fallback, skip it.
      const hasHeaderSignal =
        c.req.header("origin") !== undefined || c.req.header("sec-fetch-site") !== undefined;
      if (!hasHeaderSignal) return next();
    }
    return formCsrf(c, next);
  };
}
