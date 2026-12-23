import { newId } from "./crypto";
import { logEvent } from "./log";
import { nowSeconds } from "./util";

export interface AuditEntry {
  actorUserId?: string | null;
  action: string;
  target?: string | null;
  ip?: string | null;
  meta?: Record<string, unknown>;
}

/**
 * Appends an audit row. Best effort: a failed audit write is logged but never
 * breaks the calling request.
 */
export async function writeAudit(db: D1Database, entry: AuditEntry): Promise<void> {
  try {
    await db
      .prepare(
        "INSERT INTO audit_logs (id, ts, actor_user_id, action, target, ip, meta_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
      )
      .bind(
        newId(),
        nowSeconds(),
        entry.actorUserId ?? null,
        entry.action,
        entry.target ?? null,
        entry.ip ?? null,
        JSON.stringify(entry.meta ?? {}),
      )
      .run();
  } catch (error) {
    logEvent("error", "audit_write_failed", { action: entry.action, message: String(error) });
  }
}
