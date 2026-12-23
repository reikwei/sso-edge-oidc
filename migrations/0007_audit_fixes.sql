-- Security audit fixes.
-- Link refresh tokens to the authorization code that minted them, so a
-- detected authorization-code replay can revoke the whole token family.
ALTER TABLE refresh_tokens ADD COLUMN code_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_code_hash ON refresh_tokens (code_hash);
