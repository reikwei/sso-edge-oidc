import type { Context } from "hono";
import type { AppEnv } from "../types";
import { nowSeconds } from "./util";

export interface RateLimitRule {
  /** Maximum number of hits allowed inside one window. */
  limit: number;
  /** Fixed window size in seconds. */
  windowSeconds: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  /** Hits left in the current window (never negative). */
  remaining: number;
  /** Seconds until the current window resets; 0 when the hit was allowed. */
  retryAfterSeconds: number;
}

/**
 * Fixed-window counters live in D1 (`rate_limits`), not KV: KV is eventually
 * consistent and per-PoP, so a burst could slip through. The upsert and the
 * following SELECT run in one D1 batch, which is transactional.
 */
export async function consumeRateLimit(
  db: D1Database,
  bucket: string,
  rule: RateLimitRule,
  now: number = nowSeconds(),
): Promise<RateLimitDecision> {
  const windowStart = Math.floor(now / rule.windowSeconds) * rule.windowSeconds;
  // Keep the row around briefly after the window; the cleanup cron drops it later.
  const expiresAt = windowStart + rule.windowSeconds + 300;

  const results = await db.batch([
    db
      .prepare(
        `INSERT INTO rate_limits (bucket, window_start, count, expires_at)
         VALUES (?, ?, 1, ?)
         ON CONFLICT (bucket) DO UPDATE SET
           count = CASE WHEN rate_limits.window_start = excluded.window_start
                        THEN rate_limits.count + 1 ELSE 1 END,
           window_start = excluded.window_start,
           expires_at = excluded.expires_at`,
      )
      .bind(bucket, windowStart, expiresAt),
    db.prepare("SELECT count, window_start FROM rate_limits WHERE bucket = ?").bind(bucket),
  ]);

  const row = (results[1]?.results?.[0] ?? null) as { count: number; window_start: number } | null;
  const count = row?.count ?? 1;
  const allowed = count <= rule.limit;
  const start = row?.window_start ?? windowStart;
  return {
    allowed,
    remaining: Math.max(0, rule.limit - count),
    retryAfterSeconds: allowed ? 0 : Math.max(1, start + rule.windowSeconds - now),
  };
}

/**
 * Client IP used for rate-limit buckets.
 *
 * Cloudflare always sets `cf-ray` and `cf-connecting-ip` on production traffic.
 * Local `wrangler dev` requests come from loopback and carry no `cf-ray`, so IP
 * rules are skipped there (repeated e2e runs would otherwise lock the developer
 * out); the per-email / per-client rules still apply.
 */
export function clientIp(c: Context<AppEnv>): string {
  if (!c.req.header("cf-ray")) return "";
  const ip = (c.req.header("cf-connecting-ip") ?? "").trim();
  if (!ip || ip === "127.0.0.1" || ip === "::1") return "";
  return ip;
}
