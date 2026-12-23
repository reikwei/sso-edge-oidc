import { nowSeconds } from "./util";

export interface MetricsSummary {
  usersTotal: number;
  usersActive: number;
  appsTotal: number;
  appsTrusted: number;
  appsMachine: number;
  identitiesTotal: number;
  sessionsActive: number;
  refreshTokensActive: number;
  refreshFamiliesActive: number;
  otpsPending: number;
  consentsTotal: number;
  logins24h: number;
  loginFailures24h: number;
  auditEvents24h: number;
  usersWithPassword: number;
  socialIdentitiesTotal: number;
  passwordLogins24h: number;
  webhooksTotal: number;
  webhookDeliveriesFailed24h: number;
}

/**
 * Small read-only metrics snapshot for the admin overview. Uses one D1 batch
 * of COUNT(*) queries; tables are indexed for the time/action predicates.
 */
export async function collectMetrics(db: D1Database): Promise<MetricsSummary> {
  const now = nowSeconds();
  const dayAgo = now - 24 * 60 * 60;
  const queries: Array<[keyof MetricsSummary, D1PreparedStatement]> = [
    ["usersTotal", db.prepare("SELECT COUNT(*) AS c FROM users")],
    ["usersActive", db.prepare("SELECT COUNT(*) AS c FROM users WHERE status = 'active'")],
    ["appsTotal", db.prepare("SELECT COUNT(*) AS c FROM apps")],
    ["appsTrusted", db.prepare("SELECT COUNT(*) AS c FROM apps WHERE trusted = 1")],
    ["appsMachine", db.prepare("SELECT COUNT(*) AS c FROM apps WHERE is_machine = 1")],
    ["identitiesTotal", db.prepare("SELECT COUNT(*) AS c FROM identities")],
    ["sessionsActive", db.prepare("SELECT COUNT(*) AS c FROM sessions WHERE expires_at > ?").bind(now)],
    [
      "refreshTokensActive",
      db
        .prepare("SELECT COUNT(*) AS c FROM refresh_tokens WHERE revoked_at IS NULL AND expires_at > ?")
        .bind(now),
    ],
    [
      "refreshFamiliesActive",
      db
        .prepare(
          "SELECT COUNT(DISTINCT family_id) AS c FROM refresh_tokens WHERE revoked_at IS NULL AND expires_at > ?",
        )
        .bind(now),
    ],
    ["otpsPending", db.prepare("SELECT COUNT(*) AS c FROM email_otps WHERE expires_at > ?").bind(now)],
    ["consentsTotal", db.prepare("SELECT COUNT(*) AS c FROM consents")],
    [
      "logins24h",
      db.prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'login_success' AND ts >= ?").bind(dayAgo),
    ],
    [
      "loginFailures24h",
      db.prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'login_failed' AND ts >= ?").bind(dayAgo),
    ],
    ["auditEvents24h", db.prepare("SELECT COUNT(*) AS c FROM audit_logs WHERE ts >= ?").bind(dayAgo)],
    [
      "usersWithPassword",
      db.prepare("SELECT COUNT(*) AS c FROM users WHERE username IS NOT NULL AND password_hash IS NOT NULL"),
    ],
    ["socialIdentitiesTotal", db.prepare("SELECT COUNT(*) AS c FROM identities WHERE provider != 'email'")],
    [
      "passwordLogins24h",
      db
        .prepare(
          "SELECT COUNT(*) AS c FROM audit_logs WHERE action = 'login_success' AND ts >= ? AND meta_json LIKE '%\"provider\":\"password\"%'",
        )
        .bind(dayAgo),
    ],
    ["webhooksTotal", db.prepare("SELECT COUNT(*) AS c FROM webhooks")],
    [
      "webhookDeliveriesFailed24h",
      db
        .prepare("SELECT COUNT(*) AS c FROM webhook_deliveries WHERE status = 'failed' AND created_at >= ?")
        .bind(dayAgo),
    ],
  ];

  const results = await db.batch(queries.map(([, statement]) => statement));
  const metrics = {} as MetricsSummary;
  queries.forEach(([key], index) => {
    const row = (results[index]?.results?.[0] ?? null) as { c?: number } | null;
    metrics[key] = typeof row?.c === "number" ? row.c : 0;
  });
  return metrics;
}
