import type { Context } from "hono";
import type { AppEnv, WebhookRow } from "../types";
import { hmacSha256Hex, newId } from "./crypto";
import { logEvent } from "./log";
import { nowSeconds } from "./util";

export const WEBHOOK_EVENTS = [
  "user.login",
  "user.disabled",
  "user.enabled",
  "app.created",
  "app.updated",
  "app.deleted",
  "app.secret_reset",
] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];

/** Header format: `t=<unix>,v1=<hex hmac>`; signature input is `<t>.<body>`. */
export async function signWebhookPayload(secret: string, timestamp: number, body: string): Promise<string> {
  return hmacSha256Hex(secret, `${timestamp}.${body}`);
}

export function parseWebhookEvents(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function normalizeHost(hostname: string): string {
  return hostname.toLowerCase().replace(/\.+$/, "");
}

function isPrivateHost(hostname: string): boolean {
  const host = normalizeHost(hostname);
  // Reject every IPv6 literal (including IPv4-mapped and private ranges) and
  // every IPv4 literal: webhook targets must be ordinary public DNS names.
  if (host.startsWith("[") || host.includes(":")) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host.endsWith(".local") || host.endsWith(".internal")) return true;
  return false;
}

/**
 * Webhook URLs must be https and use a public DNS name. When the issuer itself
 * is a local `http://` dev origin, loopback http URLs are allowed for testing.
 */
export function isAllowedWebhookUrl(value: string, issuer: string): boolean {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username || url.password) return false;
  const host = normalizeHost(url.hostname);
  const localIssuer = issuer.startsWith("http://");
  const localHost = host === "127.0.0.1" || host === "localhost";
  if (localIssuer && url.protocol === "http:" && localHost) return true;
  if (url.protocol !== "https:") return false;
  return !isPrivateHost(url.hostname);
}

const RETRY_DELAYS_MS = [0, 500, 1500];

interface DeliveryTarget {
  id: string;
  event: string;
  payload_json: string;
  attempts: number;
  url: string;
}

async function deliverOnce(
  target: DeliveryTarget,
  secret: string,
): Promise<{ ok: boolean; status: number | null; error: string | null }> {
  const timestamp = nowSeconds();
  const signature = await signWebhookPayload(secret, timestamp, target.payload_json);
  const response = await fetch(target.url, {
    method: "POST",
    // Never follow redirects: a 3xx could bounce the signed POST to an
    // internal or otherwise unvalidated target.
    redirect: "manual",
    headers: {
      "content-type": "application/json",
      "user-agent": "edge-oidc-webhook/1",
      "x-edge-oidc-event": target.event,
      "x-edge-oidc-delivery": target.id,
      "x-edge-oidc-signature": `t=${timestamp},v1=${signature}`,
    },
    body: target.payload_json,
  });
  return {
    ok: response.status >= 200 && response.status < 300,
    status: response.status,
    error: response.ok ? null : `HTTP ${response.status}`,
  };
}

/** Delivers one stored delivery with up to 3 attempts (0s / 0.5s / 1.5s backoff). */
export async function dispatchDelivery(
  db: D1Database,
  env: AppEnv["Bindings"],
  deliveryId: string,
): Promise<void> {
  const target = await db
    .prepare(
      `SELECT d.id AS id, d.event AS event, d.payload_json AS payload_json, d.attempts AS attempts, w.url AS url
         FROM webhook_deliveries d
         JOIN webhooks w ON w.id = d.webhook_id
        WHERE d.id = ?`,
    )
    .bind(deliveryId)
    .first<DeliveryTarget>();
  if (!target) return;

  // Re-validate at dispatch time in case a stored URL predates the guard.
  if (!isAllowedWebhookUrl(target.url, env.ISSUER_URL ?? "")) {
    await db
      .prepare("UPDATE webhook_deliveries SET status = 'failed', last_error = ? WHERE id = ?")
      .bind("webhook URL is not allowed", deliveryId)
      .run();
    logEvent("warn", "webhook_url_rejected", { delivery_id: deliveryId });
    return;
  }

  const secret = env.WEBHOOK_SIGNING_SECRET?.trim() ?? "";
  if (!secret) {
    await db
      .prepare("UPDATE webhook_deliveries SET status = 'failed', last_error = ? WHERE id = ?")
      .bind("WEBHOOK_SIGNING_SECRET is not configured", deliveryId)
      .run();
    logEvent("error", "webhook_secret_missing", { delivery_id: deliveryId });
    return;
  }

  let attempts = target.attempts;
  let lastStatus: number | null = null;
  let lastError: string | null = null;
  for (const delay of RETRY_DELAYS_MS) {
    if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    attempts += 1;
    try {
      const result = await deliverOnce(target, secret);
      lastStatus = result.status;
      if (result.ok) {
        await db
          .prepare(
            "UPDATE webhook_deliveries SET status = 'success', attempts = ?, response_status = ?, last_error = NULL, delivered_at = ? WHERE id = ?",
          )
          .bind(attempts, lastStatus, nowSeconds(), target.id)
          .run();
        return;
      }
      lastError = result.error;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
  }

  await db
    .prepare(
      "UPDATE webhook_deliveries SET status = 'failed', attempts = ?, response_status = ?, last_error = ? WHERE id = ?",
    )
    .bind(attempts, lastStatus, lastError, target.id)
    .run();
  logEvent("warn", "webhook_delivery_failed", {
    delivery_id: target.id,
    event: target.event,
    attempts,
    error: lastError,
  });
}

/**
 * Queues a webhook event for every enabled webhook subscribed to it, then
 * dispatches deliveries asynchronously with `waitUntil`. Never throws.
 */
export async function emitWebhook(
  c: Context<AppEnv>,
  event: WebhookEvent,
  data: Record<string, unknown>,
): Promise<void> {
  const tenant = c.get("tenant");
  try {
    const hooks =
      (await tenant.db.prepare("SELECT * FROM webhooks WHERE enabled = 1").all<WebhookRow>()).results ?? [];
    for (const hook of hooks) {
      const events = parseWebhookEvents(hook.events);
      if (!events.includes("*") && !events.includes(event)) continue;

      const deliveryId = newId();
      const createdAt = nowSeconds();
      const body = JSON.stringify({ id: deliveryId, event, created_at: createdAt, data });
      await tenant.db
        .prepare(
          "INSERT INTO webhook_deliveries (id, webhook_id, event, payload_json, status, attempts, created_at) VALUES (?, ?, ?, ?, 'pending', 0, ?)",
        )
        .bind(deliveryId, hook.id, event, body, createdAt)
        .run();
      try {
        c.executionCtx.waitUntil(dispatchDelivery(tenant.db, c.env, deliveryId));
      } catch {
        // No ExecutionContext available (e.g. unit tests): deliver inline.
        await dispatchDelivery(tenant.db, c.env, deliveryId);
      }
    }
  } catch (error) {
    logEvent("error", "webhook_emit_failed", {
      event,
      message: error instanceof Error ? error.message : String(error),
    });
  }
}
