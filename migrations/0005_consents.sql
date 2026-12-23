-- Consent screen + first-party app flag.
-- `trusted = 1` clients (first-party apps) skip the consent screen;
-- every other client must have a `consents` row covering the requested scopes.
ALTER TABLE apps ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS consents (
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, client_id)
);

CREATE INDEX IF NOT EXISTS idx_consents_client_id ON consents (client_id);
