import { Hono } from "hono";
import type { Context } from "hono";
import type {
  AppEnv,
  AppRow,
  AuditLogRow,
  PersonalAccessTokenRow,
  UserRow,
  WebhookDeliveryRow,
  WebhookRow,
} from "../types";
import { getAppByClientId } from "../core/db";
import { writeAudit } from "../core/audit";
import { deleteApp, insertApp, parseAppInput, resetAppSecret, updateApp } from "../core/apps";
import { sameOriginCsrf } from "../core/csrf";
import { newId } from "../core/crypto";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { logEvent } from "../core/log";
import { collectMetrics } from "../core/metrics";
import { createPat, PAT_SCOPES } from "../core/pat";
import { clientIp } from "../core/ratelimit";
import { getSession, revokeUserSessions } from "../core/session";
import type { ActiveSession } from "../core/session";
import { normalizeEmail, nowSeconds } from "../core/util";
import { emitWebhook, isAllowedWebhookUrl, parseWebhookEvents, WEBHOOK_EVENTS } from "../core/webhook";
import { messagePage } from "../views/pages";
import {
  adminAuditPage,
  adminOverviewPage,
  adminSecretPage,
  adminTokenPage,
  adminTokensPage,
  adminUserPage,
  adminWebhooksPage,
} from "../views/admin";

const admin = new Hono<AppEnv>();

// CSRF guard for every admin request (POSTs must carry a same-origin Origin).
admin.use("/admin/*", sameOriginCsrf());

const NO_STORE = NO_STORE_HEADERS;

const NOTICE_TEXT: Record<string, string> = {
  created: "应用已创建。",
  updated: "应用已更新。",
  deleted: "应用已删除。",
  secret_reset: "客户端密钥已重置，并已撤销该应用之前的 Refresh 令牌。",
  user_status: "用户状态已更新。",
  sessions_revoked: "该用户的所有会话和 Refresh 令牌已撤销。",
  invalid: "提交的内容无效，未做任何修改。",
  not_found: "请求的应用或用户已不存在。",
  session_revoked: "会话已撤销，其关联的 Refresh 令牌也已撤销。",
  webhook_created: "Webhook 已创建。",
  webhook_updated: "Webhook 已更新。",
  webhook_deleted: "Webhook 已删除。",
  token_created: "API 令牌已创建。",
  token_revoked: "API 令牌已撤销。",
};

function field(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  return typeof value === "string" ? value : "";
}

function adminEmails(env: AppEnv["Bindings"]): Set<string> {
  return new Set(
    (env.ADMIN_EMAILS ?? "")
      .split(",")
      .map((value) => normalizeEmail(value))
      .filter(Boolean),
  );
}

/** Returns the admin session, or the response to send when access is denied. */
async function requireAdmin(c: Context<AppEnv>): Promise<{ session: ActiveSession } | Response> {
  const tenant = c.get("tenant");
  const allowed = adminEmails(c.env);
  if (allowed.size === 0) {
    return c.html(
      messagePage({
        brand: tenant.brand.name,
        title: "管理后台已禁用",
        message: "请配置 ADMIN_EMAILS（英文逗号分隔）以启用管理后台。",
      }),
      404,
      NO_STORE,
    );
  }
  const session = await getSession(c, tenant.db);
  if (!session) {
    return noStoreRedirect(c, `/login?next=${encodeURIComponent("/admin")}`);
  }
  const email = session.user.email ? normalizeEmail(session.user.email) : "";
  if (!email || !allowed.has(email)) {
    logEvent("warn", "admin_access_denied", { user_id: session.user.id });
    return c.html(
      messagePage({
        brand: tenant.brand.name,
        title: "无访问权限",
        message: "当前账号不在管理员白名单中，无法访问管理后台。",
      }),
      403,
      NO_STORE,
    );
  }
  return { session };
}

function pageOptions(c: Context<AppEnv>, session: ActiveSession) {
  return { brand: c.get("tenant").brand.name, adminEmail: session.user.email ?? "" };
}

function noticeText(c: Context<AppEnv>): string | undefined {
  const code = c.req.query("notice") ?? "";
  return code ? NOTICE_TEXT[code] : undefined;
}

// ---------------------------------------------------------------------------
// GET /admin and /admin/audit
// ---------------------------------------------------------------------------

admin.get("/admin", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const apps = (await tenant.db.prepare("SELECT * FROM apps ORDER BY created_at DESC LIMIT 100").all<AppRow>()).results ?? [];
  const users = (await tenant.db.prepare("SELECT * FROM users ORDER BY created_at DESC LIMIT 50").all<UserRow>()).results ?? [];
  const audit = (await tenant.db.prepare("SELECT * FROM audit_logs ORDER BY ts DESC LIMIT 10").all<AuditLogRow>()).results ?? [];
  const metrics = await collectMetrics(tenant.db);
  return c.html(
    adminOverviewPage({
      ...pageOptions(c, guard.session),
      apps,
      users,
      audit,
      metrics,
      notice: noticeText(c),
    }),
    200,
    NO_STORE,
  );
});

admin.get("/admin/audit", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const filterAction = (c.req.query("action") ?? "").trim().slice(0, 64);
  const filterActor = (c.req.query("actor") ?? "").trim().slice(0, 64);
  const conditions: string[] = [];
  const params: string[] = [];
  if (filterAction) {
    conditions.push("action = ?");
    params.push(filterAction);
  }
  if (filterActor) {
    conditions.push("actor_user_id = ?");
    params.push(filterActor);
  }
  const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
  const statement = tenant.db.prepare(
    `SELECT * FROM audit_logs ${where} ORDER BY ts DESC LIMIT 100`,
  );
  const entries =
    (
      await (params.length > 0 ? statement.bind(...params) : statement).all<AuditLogRow>()
    ).results ?? [];
  return c.html(
    adminAuditPage({
      ...pageOptions(c, guard.session),
      entries,
      filterAction,
      filterActor,
    }),
    200,
    NO_STORE,
  );
});

// ---------------------------------------------------------------------------
// GET /admin/users/:userId and POST /admin/sessions/:sid/revoke
// ---------------------------------------------------------------------------

interface AdminSessionRow {
  id: string;
  expires_at: number;
  created_at: number;
}

interface AdminRefreshFamilyRow {
  family_id: string;
  client_id: string;
  scope: string;
  last_created_at: number;
  expires_at: number;
  active_tokens: number;
}

admin.get("/admin/users/:userId", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const userId = c.req.param("userId");
  const user = await tenant.db.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first<UserRow>();
  if (!user) return noStoreRedirect(c, "/admin?notice=not_found");

  const now = nowSeconds();
  const sessions =
    (
      await tenant.db
        .prepare(
          "SELECT id, expires_at, created_at FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC",
        )
        .bind(userId, now)
        .all<AdminSessionRow>()
    ).results ?? [];
  const families =
    (
      await tenant.db
        .prepare(
          `SELECT family_id, client_id, scope,
                  MAX(created_at) AS last_created_at,
                  MAX(expires_at) AS expires_at,
                  SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END) AS active_tokens
             FROM refresh_tokens
            WHERE user_id = ?
            GROUP BY family_id
            ORDER BY last_created_at DESC
            LIMIT 20`,
        )
        .bind(userId)
        .all<AdminRefreshFamilyRow>()
    ).results ?? [];

  return c.html(
    adminUserPage({
      ...pageOptions(c, guard.session),
      user,
      sessions,
      families,
      notice: noticeText(c),
    }),
    200,
    NO_STORE,
  );
});

admin.post("/admin/sessions/:sid/revoke", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const sid = c.req.param("sid");
  const session = await tenant.db
    .prepare("SELECT user_id FROM sessions WHERE id = ?")
    .bind(sid)
    .first<{ user_id: string }>();
  if (!session) return noStoreRedirect(c, "/admin?notice=not_found");

  await tenant.db.prepare("DELETE FROM sessions WHERE id = ?").bind(sid).run();
  await tenant.db
    .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE sid = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), sid)
    .run();
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "session_revoked",
    target: sid,
    ip: clientIp(c) || null,
    meta: { user_id: session.user_id },
  });
  logEvent("info", "admin_session_revoked", {
    user_id: session.user_id,
    actor_id: guard.session.user.id,
  });
  return noStoreRedirect(c, `/admin/users/${encodeURIComponent(session.user_id)}?notice=session_revoked`);
});

// ---------------------------------------------------------------------------
// POST /admin/apps, /admin/apps/:clientId/{update,delete,reset-secret}
// ---------------------------------------------------------------------------

admin.post("/admin/apps", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const body = await c.req.parseBody();
  const input = parseAppInput({
    name: field(body, "name"),
    redirect_uris: field(body, "redirect_uris"),
    post_logout_redirect_uris: field(body, "post_logout_redirect_uris"),
    scopes: field(body, "scopes") || "openid profile email",
    trusted: field(body, "trusted") === "1",
    is_machine: field(body, "is_machine") === "1",
    allowed_resources: field(body, "allowed_resources"),
  });
  if (!input) return noStoreRedirect(c, "/admin?notice=invalid");

  const { clientId, clientSecret } = await insertApp(tenant.db, input);
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "app_created",
    target: clientId,
    ip: clientIp(c) || null,
    meta: { name: input.name, redirect_uris: input.redirectUris },
  });
  logEvent("info", "admin_app_created", { client_id: clientId, actor_id: guard.session.user.id });
  await emitWebhook(c, "app.created", { client_id: clientId, name: input.name });

  return c.html(
    adminSecretPage({
      ...pageOptions(c, guard.session),
      title: "应用已创建",
      clientId,
      clientSecret,
    }),
    201,
    NO_STORE,
  );
});

admin.post("/admin/apps/:clientId/update", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  if (!(await getAppByClientId(tenant.db, clientId))) {
    return noStoreRedirect(c, "/admin?notice=not_found");
  }

  const body = await c.req.parseBody();
  const input = parseAppInput({
    name: field(body, "name"),
    redirect_uris: field(body, "redirect_uris"),
    post_logout_redirect_uris: field(body, "post_logout_redirect_uris"),
    scopes: field(body, "scopes"),
    trusted: field(body, "trusted") === "1",
    is_machine: field(body, "is_machine") === "1",
    allowed_resources: field(body, "allowed_resources"),
  });
  if (!input) return noStoreRedirect(c, "/admin?notice=invalid");

  await updateApp(tenant.db, clientId, input);
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "app_updated",
    target: clientId,
    ip: clientIp(c) || null,
    meta: { name: input.name, redirect_uris: input.redirectUris, scopes: input.scopes },
  });
  logEvent("info", "admin_app_updated", { client_id: clientId, actor_id: guard.session.user.id });
  await emitWebhook(c, "app.updated", { client_id: clientId, name: input.name });
  return noStoreRedirect(c, "/admin?notice=updated");
});

admin.post("/admin/apps/:clientId/delete", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  await deleteApp(tenant.db, clientId);
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "app_deleted",
    target: clientId,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_app_deleted", { client_id: clientId, actor_id: guard.session.user.id });
  await emitWebhook(c, "app.deleted", { client_id: clientId });
  return noStoreRedirect(c, "/admin?notice=deleted");
});

admin.post("/admin/apps/:clientId/reset-secret", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const clientId = c.req.param("clientId");
  if (!(await getAppByClientId(tenant.db, clientId))) {
    return noStoreRedirect(c, "/admin?notice=not_found");
  }

  const clientSecret = await resetAppSecret(tenant.db, clientId);
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "app_secret_reset",
    target: clientId,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_app_secret_reset", { client_id: clientId, actor_id: guard.session.user.id });
  await emitWebhook(c, "app.secret_reset", { client_id: clientId });

  return c.html(
    adminSecretPage({
      ...pageOptions(c, guard.session),
      title: "客户端密钥已重置",
      clientId,
      clientSecret,
    }),
    200,
    NO_STORE,
  );
});

// ---------------------------------------------------------------------------
// POST /admin/users/:userId/{status,signout}
// ---------------------------------------------------------------------------

admin.post("/admin/users/:userId/status", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const userId = c.req.param("userId");
  const body = await c.req.parseBody();
  const status = field(body, "status");
  if (status !== "active" && status !== "disabled") {
    return noStoreRedirect(c, "/admin?notice=invalid");
  }
  const user = await tenant.db.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
  if (!user) return noStoreRedirect(c, "/admin?notice=not_found");

  await tenant.db.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, userId).run();
  if (status === "disabled") {
    // Disabling an account immediately signs it out everywhere.
    await revokeUserSessions(tenant.db, userId);
  }
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: status === "disabled" ? "user_disabled" : "user_enabled",
    target: userId,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_user_status_changed", {
    user_id: userId,
    status,
    actor_id: guard.session.user.id,
  });
  await emitWebhook(c, status === "disabled" ? "user.disabled" : "user.enabled", { user_id: userId });
  return noStoreRedirect(c, "/admin?notice=user_status");
});

admin.post("/admin/users/:userId/signout", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const userId = c.req.param("userId");
  const user = await tenant.db.prepare("SELECT id FROM users WHERE id = ?").bind(userId).first<{ id: string }>();
  if (!user) return noStoreRedirect(c, "/admin?notice=not_found");
  await revokeUserSessions(tenant.db, userId);
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "user_signed_out_everywhere",
    target: userId,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_user_signed_out", { user_id: userId, actor_id: guard.session.user.id });
  return noStoreRedirect(c, "/admin?notice=sessions_revoked");
});

// ---------------------------------------------------------------------------
// /admin/webhooks (admin UI for outbound webhooks)
// ---------------------------------------------------------------------------

admin.get("/admin/webhooks", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const webhooks =
    (await tenant.db.prepare("SELECT * FROM webhooks ORDER BY created_at DESC LIMIT 50").all<WebhookRow>())
      .results ?? [];
  const deliveries =
    (
      await tenant.db
        .prepare(
          `SELECT d.*, w.url AS url
             FROM webhook_deliveries d
             LEFT JOIN webhooks w ON w.id = d.webhook_id
            ORDER BY d.created_at DESC
            LIMIT 20`,
        )
        .all<WebhookDeliveryRow & { url: string | null }>()
    ).results ?? [];
  return c.html(
    adminWebhooksPage({
      ...pageOptions(c, guard.session),
      webhooks,
      deliveries,
      events: [...WEBHOOK_EVENTS],
      secretConfigured: Boolean(c.env.WEBHOOK_SIGNING_SECRET?.trim()),
      notice: noticeText(c),
    }),
    200,
    NO_STORE,
  );
});

admin.post("/admin/webhooks", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const body = await c.req.parseBody();
  const url = field(body, "url").trim();
  const rawEvents = body["events[]"] ?? body["events"];
  const providedEvents = Array.isArray(rawEvents)
    ? rawEvents.filter((value): value is string => typeof value === "string")
    : parseWebhookEvents(typeof rawEvents === "string" ? rawEvents : "");
  const events = providedEvents.filter(
    (event) => event === "*" || (WEBHOOK_EVENTS as readonly string[]).includes(event),
  );
  if (!isAllowedWebhookUrl(url, tenant.issuer) || events.length === 0) {
    return noStoreRedirect(c, "/admin/webhooks?notice=invalid");
  }
  const id = newId();
  const now = nowSeconds();
  await tenant.db
    .prepare("INSERT INTO webhooks (id, url, events, enabled, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)")
    .bind(id, url, events.join(" "), now, now)
    .run();
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "webhook_created",
    target: id,
    ip: clientIp(c) || null,
    meta: { url, events },
  });
  logEvent("info", "admin_webhook_created", { webhook_id: id, actor_id: guard.session.user.id });
  return noStoreRedirect(c, "/admin/webhooks?notice=webhook_created");
});

admin.post("/admin/webhooks/:webhookId/toggle", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const id = c.req.param("webhookId");
  const hook = await tenant.db.prepare("SELECT * FROM webhooks WHERE id = ?").bind(id).first<WebhookRow>();
  if (!hook) return noStoreRedirect(c, "/admin/webhooks?notice=not_found");
  const next = hook.enabled === 1 ? 0 : 1;
  await tenant.db
    .prepare("UPDATE webhooks SET enabled = ?, updated_at = ? WHERE id = ?")
    .bind(next, nowSeconds(), id)
    .run();
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "webhook_updated",
    target: id,
    ip: clientIp(c) || null,
    meta: { enabled: next === 1 },
  });
  return noStoreRedirect(c, "/admin/webhooks?notice=webhook_updated");
});

admin.post("/admin/webhooks/:webhookId/delete", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const id = c.req.param("webhookId");
  await tenant.db.prepare("DELETE FROM webhooks WHERE id = ?").bind(id).run();
  await tenant.db.prepare("DELETE FROM webhook_deliveries WHERE webhook_id = ?").bind(id).run();
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "webhook_deleted",
    target: id,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_webhook_deleted", { webhook_id: id, actor_id: guard.session.user.id });
  return noStoreRedirect(c, "/admin/webhooks?notice=webhook_deleted");
});

// ---------------------------------------------------------------------------
// /admin/tokens (personal access tokens for the management API)
// ---------------------------------------------------------------------------

admin.get("/admin/tokens", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const tokens =
    (
      await tenant.db
        .prepare(
          "SELECT id, name, scopes, created_by, expires_at, last_used_at, revoked_at, created_at FROM personal_access_tokens ORDER BY created_at DESC LIMIT 100",
        )
        .all<Omit<PersonalAccessTokenRow, "token_hash">>()
    ).results ?? [];
  return c.html(
    adminTokensPage({
      ...pageOptions(c, guard.session),
      tokens,
      scopes: [...PAT_SCOPES],
      notice: noticeText(c),
    }),
    200,
    NO_STORE,
  );
});

admin.post("/admin/tokens", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const body = await c.req.parseBody();
  const rawScopes = body["scopes[]"] ?? body["scopes"];
  const provided = Array.isArray(rawScopes)
    ? rawScopes.filter((value): value is string => typeof value === "string")
    : typeof rawScopes === "string"
      ? rawScopes.split(/\s+/)
      : [];
  const scopes = provided.filter((scope) => (PAT_SCOPES as readonly string[]).includes(scope));
  const name = field(body, "name").trim();
  if (!name || scopes.length === 0) {
    return noStoreRedirect(c, "/admin/tokens?notice=invalid");
  }
  const requestedDays = Number.parseInt(field(body, "expires_in_days") || "0", 10);
  const { id, token } = await createPat(tenant.db, {
    name,
    scopes,
    createdBy: guard.session.user.id,
    expiresInDays: Number.isFinite(requestedDays) ? requestedDays : null,
  });
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "token_created",
    target: id,
    ip: clientIp(c) || null,
    meta: { name, scopes },
  });
  logEvent("info", "admin_token_created", { token_id: id, actor_id: guard.session.user.id });
  return c.html(
    adminTokenPage({
      ...pageOptions(c, guard.session),
      title: "API 令牌已创建",
      token,
      name,
    }),
    201,
    NO_STORE,
  );
});

admin.post("/admin/tokens/:tokenId/revoke", async (c) => {
  const guard = await requireAdmin(c);
  if (guard instanceof Response) return guard;
  const tenant = c.get("tenant");
  const id = c.req.param("tokenId");
  await tenant.db
    .prepare("UPDATE personal_access_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), id)
    .run();
  await writeAudit(tenant.db, {
    actorUserId: guard.session.user.id,
    action: "token_revoked",
    target: id,
    ip: clientIp(c) || null,
  });
  logEvent("info", "admin_token_revoked", { token_id: id, actor_id: guard.session.user.id });
  return noStoreRedirect(c, "/admin/tokens?notice=token_revoked");
});

export default admin;
