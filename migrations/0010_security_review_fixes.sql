-- Security review follow-ups:
--   * indexes for hot refresh-token revocation / cleanup / audit lookups
--   * drop the write-only refresh token rotation column.
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_sid ON refresh_tokens (sid);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_client_id ON refresh_tokens (client_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_revoked_at ON refresh_tokens (revoked_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_ts ON audit_logs (actor_user_id, ts);

ALTER TABLE refresh_tokens DROP COLUMN replaced_by_hash;
