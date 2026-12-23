-- Server-side one-time state for browser-bound social flows (Telegram Mini App
-- confirmation). The cookie binds the browser; this table makes the state
-- single-use so a captured form cannot be replayed within the TTL.
CREATE TABLE IF NOT EXISTS social_states (
  state_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_social_states_expires_at ON social_states (expires_at);
