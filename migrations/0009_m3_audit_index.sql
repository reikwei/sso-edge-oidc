-- M3: support filtering and metrics over audit_logs by action over time.
CREATE INDEX IF NOT EXISTS idx_audit_logs_action_ts ON audit_logs (action, ts);
