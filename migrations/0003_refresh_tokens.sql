-- Refresh tokens: one row per issued token, only the SHA-256 hash is stored.
-- Every rotation creates a new row in the same `family_id`; presenting an
-- already-rotated token revokes the whole family (reuse detection).
CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  auth_time INTEGER NOT NULL,
  sid TEXT,
  expires_at INTEGER NOT NULL,
  replaced_by_hash TEXT,
  rotated_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);

-- Authorization codes remember the browser session that authorized them, so
-- issued tokens can carry the standard `sid` and `auth_time` claims.
ALTER TABLE auth_codes ADD COLUMN sid TEXT;
ALTER TABLE auth_codes ADD COLUMN auth_time INTEGER;
