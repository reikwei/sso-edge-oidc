import { Hono } from "hono";
import type { Context } from "hono";
import type { AppEnv, AppRow, AuditLogRow, UserRow } from "../types";
import { writeAudit } from "../core/audit";
import { appToJson, deleteApp, insertApp, parseAppInput, resetAppSecret, updateApp } from "../core/apps";
import { getAppByClientId } from "../core/db";
import { NO_STORE_HEADERS } from "../core/http";
import { logEvent } from "../core/log";
import { authenticatePat, type PatContext } from "../core/pat";
import { clientIp, consumeRateLimit } from "../core/ratelimit";
import { revokeUserSessions } from "../core/session";
import { normalizeEmail, nowSeconds, parseJsonArray } from "../core/util";
import { emitWebhook } from "../core/webhook";

const api = new Hono<AppEnv>();
const NO_STORE = NO_STORE_HEADERS;
const API_RATE_LIMIT_RULE = { limit: 120, windowSeconds: 60 };

function apiError(
  c: Context<AppEnv>,
  status: 400 | 401 | 403 | 404,
  error: string,
  description: string,
): Response {
  const headers: Record<string, string> = { ...NO_STORE };
  if (status === 401) headers["www-authenticate"] = 'Bearer realm="edge-oidc"';
  return c.json({ error, error_description: description }, status, headers);
}

function listToText(value: unknown): string {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === "string").join("\n");
  }
  return typeof value === "string" ? value : "";
}

async function readJsonBody(c: Context<AppEnv>): Promise<Record<string, unknown> | null> {
  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  if (!contentType.includes("application/json")) return null;
  try {
    const parsed: unknown = await c.req.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

async function requirePat(c: Context<AppEnv>, scope: string): Promise<PatContext | Response> {
  const pat = await authenticatePat(c.get("tenant").db, c.req.header("authorization") ?? "");
  if (!pat) {
    return apiError(c, 401, "invalid_token", "A valid personal access token is required");
  }
  if (!pat.scopes.includes(scope)) {
    return apiError(c, 403, "insufficient_scope", `This token lacks the ${scope} scope`);
  }
  const rate = await consumeRateLimit(
    c.get("tenant").db,
    `api:req:${pat.id}`,
    API_RATE_LIMIT_RULE,
    nowSeconds(),
  );
  if (!rate.allowed) {
    return c.json(
      { error: "temporarily_unavailable", error_description: "Too many requests" },
      429,
      { ...NO_STORE, "retry-after": String(rate.retryAfterSeconds) },
    );
  }
  return pat;
}

async function apiAudit(
  c: Context<AppEnv>,
  pat: PatContext,
  action: string,
  target: string | null,
  meta: Record<string, unknown> = {},
): Promise<void> {
  await writeAudit(c.get("tenant").db, {
    actorUserId: pat.createdBy,
    action,
    target,
    ip: clientIp(c) || null,
    meta: { ...meta, via: "management_api", token_id: pat.id },
  });
  logEvent("info", "api_action", { action, target, token_id: pat.id });
}

function userToJson(user: UserRow) {
  return {
    id: user.id,
    email: user.email,
    email_verified: user.email_verified === 1,
    username: user.username ?? null,
    has_password: Boolean(user.password_hash),
    name: user.name,
    picture: user.picture,
    status: user.status,
    created_at: user.created_at,
  };
}

function auditToJson(row: AuditLogRow) {
  let meta: unknown = {};
  try {
    meta = JSON.parse(row.meta_json);
  } catch {
    meta = {};
  }
  return {
    id: row.id,
    ts: row.ts,
    actor_user_id: row.actor_user_id,
    action: row.action,
    target: row.target,
    ip: row.ip,
    meta,
  };
}

/** Builds validated app input from a PATCH body, falling back to existing values. */
function mergeAppInput(app: AppRow, body: Record<string, unknown>) {
  return parseAppInput({
    name: typeof body.name === "string" ? body.name : app.name,
    redirect_uris:
      body.redirect_uris === undefined
        ? parseJsonArray(app.redirect_uris_json).join("\n")
        : listToText(body.redirect_uris),
    post_logout_redirect_uris:
      body.post_logout_redirect_uris === undefined
        ? parseJsonArray(app.post_logout_redirect_uris_json).join("\n")
        : listToText(body.post_logout_redirect_uris),
    scopes: typeof body.scopes === "string" ? body.scopes : app.scopes,
    trusted: body.trusted === undefined ? app.trusted === 1 : body.trusted === true,
    is_machine: body.is_machine === undefined ? app.is_machine === 1 : body.is_machine === true,
    allowed_resources:
      body.allowed_resources === undefined
        ? parseJsonArray(app.allowed_resources_json).join("\n")
        : listToText(body.allowed_resources),
  });
}

// ---------------------------------------------------------------------------
// /api/v1/apps
// ---------------------------------------------------------------------------

api.get("/api/v1/apps", async (c) => {
  const pat = await requirePat(c, "admin:apps");
  if (pat instanceof Response) return pat;
  const rows =
    (
      await c.get("tenant").db.prepare("SELECT * FROM apps ORDER BY created_at DESC LIMIT 500").all<AppRow>()
    ).results ?? [];
  return c.json({ apps: rows.map(appToJson) }, 200, NO_STORE);
});

api.post("/api/v1/apps", async (c) => {
  const pat = await requirePat(c, "admin:apps");
  if (pat instanceof Response) return pat;
  const body = await readJsonBody(c);
  if (!body) return apiError(c, 400, "invalid_request", "Expected an application/json object body");
  const input = parseAppInput({
    name: typeof body.name === "string" ? body.name : "",
    redirect_uris: listToText(body.redirect_uris),
    post_logout_redirect_uris: listToText(body.post_logout_redirect_uris),
    scopes: typeof body.scopes === "string" ? body.scopes : "openid profile email",
    trusted: body.trusted === true,
    is_machine: body.is_machine === true,
    allowed_resources: listToText(body.allowed_resources),
  });
  if (!input) {
    return apiError(c, 400, "invalid_request", "name, redirect_uris, scopes and resources are invalid");
  }
  const tenant = c.get("tenant");
  const { clientId, clientSecret } = await insertApp(tenant.db, input);
  await apiAudit(c, pat, "app_created", clientId, { name: input.name });
  await emitWebhook(c, "app.created", { client_id: clientId, name: input.name });
  return c.json({ client_id: clientId, client_secret: clientSecret }, 201, NO_STORE);
});

api.patch("/api/v1/apps/:clientId", async (c) => {
  const pat = await requirePat(c, "admin:apps");
  if (pat instanceof Response) return pat;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  const existing = await getAppByClientId(tenant.db, clientId);
  if (!existing) return apiError(c, 404, "not_found", "Application not found");
  const body = await readJsonBody(c);
  if (!body) return apiError(c, 400, "invalid_request", "Expected an application/json object body");
  const input = mergeAppInput(existing, body);
  if (!input) return apiError(c, 400, "invalid_request", "The updated values are invalid");
  await updateApp(tenant.db, clientId, input);
  await apiAudit(c, pat, "app_updated", clientId, { name: input.name });
  await emitWebhook(c, "app.updated", { client_id: clientId, name: input.name });
  const updated = await getAppByClientId(tenant.db, clientId);
  return c.json({ app: updated ? appToJson(updated) : null }, 200, NO_STORE);
});

api.delete("/api/v1/apps/:clientId", async (c) => {
  const pat = await requirePat(c, "admin:apps");
  if (pat instanceof Response) return pat;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  if (!(await getAppByClientId(tenant.db, clientId))) {
    return apiError(c, 404, "not_found", "Application not found");
  }
  await deleteApp(tenant.db, clientId);
  await apiAudit(c, pat, "app_deleted", clientId);
  await emitWebhook(c, "app.deleted", { client_id: clientId });
  return c.json({ ok: true }, 200, NO_STORE);
});

api.post("/api/v1/apps/:clientId/reset-secret", async (c) => {
  const pat = await requirePat(c, "admin:apps");
  if (pat instanceof Response) return pat;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  if (!(await getAppByClientId(tenant.db, clientId))) {
    return apiError(c, 404, "not_found", "Application not found");
  }
  const clientSecret = await resetAppSecret(tenant.db, clientId);
  await apiAudit(c, pat, "app_secret_reset", clientId);
  await emitWebhook(c, "app.secret_reset", { client_id: clientId });
  return c.json({ client_id: clientId, client_secret: clientSecret }, 200, NO_STORE);
});

// ---------------------------------------------------------------------------
// /api/v1/users and /api/v1/audit
// ---------------------------------------------------------------------------

api.get("/api/v1/users", async (c) => {
  const pat = await requirePat(c, "admin:users");
  if (pat instanceof Response) return pat;
  const db = c.get("tenant").db;
  const email = normalizeEmail(c.req.query("email") ?? "");
  const rows = email
    ? ((await db.prepare("SELECT * FROM users WHERE email = ?").bind(email).all<UserRow>()).results ?? [])
    : ((await db.prepare("SELECT * FROM users ORDER BY created_at DESC LIMIT 100").all<UserRow>()).results ?? []);
  return c.json({ users: rows.map(userToJson) }, 200, NO_STORE);
});

api.post("/api/v1/users/:userId/status", async (c) => {
  const pat = await requirePat(c, "admin:users");
  if (pat instanceof Response) return pat;
  const tenant = c.get("tenant");
  const userId = c.req.param("userId");
  const body = await readJsonBody(c);
  const status = typeof body?.status === "string" ? body.status : "";
  if (status !== "active" && status !== "disabled") {
    return apiError(c, 400, "invalid_request", 'status must be "active" or "disabled"');
  }
  const user = await tenant.db.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
  if (!user) return apiError(c, 404, "not_found", "User not found");

  await tenant.db.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, userId).run();
  if (status === "disabled") {
    await revokeUserSessions(tenant.db, userId);
  }
  await apiAudit(c, pat, status === "disabled" ? "user_disabled" : "user_enabled", userId);
  await emitWebhook(c, status === "disabled" ? "user.disabled" : "user.enabled", { user_id: userId });
  return c.json({ id: userId, status }, 200, NO_STORE);
});

api.post("/api/v1/users/:userId/signout", async (c) => {
  const pat = await requirePat(c, "admin:users");
  if (pat instanceof Response) return pat;
  const tenant = c.get("tenant");
  const userId = c.req.param("userId");
  const user = await tenant.db.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
  if (!user) return apiError(c, 404, "not_found", "User not found");

  await revokeUserSessions(tenant.db, userId);
  await apiAudit(c, pat, "user_signed_out_everywhere", userId);
  return c.json({ ok: true }, 200, NO_STORE);
});

api.get("/api/v1/audit", async (c) => {
  const pat = await requirePat(c, "admin:audit");
  if (pat instanceof Response) return pat;
  const requested = Number.parseInt(c.req.query("limit") ?? "50", 10);
  const limit = Number.isFinite(requested) ? Math.min(200, Math.max(1, requested)) : 50;
  const rows =
    (
      await c
        .get("tenant")
        .db.prepare("SELECT * FROM audit_logs ORDER BY ts DESC LIMIT ?")
        .bind(limit)
        .all<AuditLogRow>()
    ).results ?? [];
  return c.json({ entries: rows.map(auditToJson) }, 200, NO_STORE);
});

export default api;
