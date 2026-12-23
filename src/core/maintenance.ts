import { nowSeconds } from "./util";

export interface MaintenanceResult {
  deleted: Record<string, number>;
}

/**
 * Deletes rows that can no longer be used: expired authorization codes,
 * sessions, OTPs, rate-limit windows, refresh tokens and old audit entries.
 * Run from the Cron Trigger configured in wrangler.jsonc.
 */
export async function runMaintenance(
  db: D1Database,
  auditRetentionDays = 30,
): Promise<MaintenanceResult> {
  const now = nowSeconds();
  const auditCutoff = now - auditRetentionDays * 24 * 60 * 60;

  const statements: Array<[string, D1PreparedStatement]> = [
    ["auth_codes", db.prepare("DELETE FROM auth_codes WHERE expires_at < ?").bind(now)],
    ["sessions", db.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now)],
    ["email_otps", db.prepare("DELETE FROM email_otps WHERE expires_at < ?").bind(now)],
    ["rate_limits", db.prepare("DELETE FROM rate_limits WHERE expires_at < ?").bind(now)],
    ["social_states", db.prepare("DELETE FROM social_states WHERE expires_at < ?").bind(now)],
    [
      "refresh_tokens",
      db
        .prepare("DELETE FROM refresh_tokens WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)")
        .bind(now, auditCutoff),
    ],
    [
      "webhook_deliveries",
      db
        .prepare("DELETE FROM webhook_deliveries WHERE created_at < ?")
        .bind(now - 7 * 24 * 60 * 60),
    ],
    [
      "personal_access_tokens",
      db
        .prepare(
          "DELETE FROM personal_access_tokens WHERE (expires_at IS NOT NULL AND expires_at < ?) OR (revoked_at IS NOT NULL AND revoked_at < ?)",
        )
        .bind(now, auditCutoff),
    ],
    ["audit_logs", db.prepare("DELETE FROM audit_logs WHERE ts < ?").bind(auditCutoff)],
  ];

  const results = await db.batch(statements.map(([, statement]) => statement));
  const deleted: Record<string, number> = {};
  statements.forEach(([name], index) => {
    deleted[name] = results[index]?.meta?.changes ?? 0;
  });
  return { deleted };
}
