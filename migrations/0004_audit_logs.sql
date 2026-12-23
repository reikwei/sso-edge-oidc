-- Admin / security audit trail. Read by /admin/audit and trimmed by the
-- maintenance Cron Trigger after AUDIT_RETENTION_DAYS (default 30).
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor_user_id TEXT,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (ts);
