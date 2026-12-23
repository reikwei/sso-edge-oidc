-- Password login, usernames, and OTP purpose binding.
-- Passwords are stored as PBKDF2-SHA256 hashes (Web Crypto only).
ALTER TABLE users ADD COLUMN username TEXT;
ALTER TABLE users ADD COLUMN password_hash TEXT;
ALTER TABLE users ADD COLUMN password_updated_at INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users (username)
  WHERE username IS NOT NULL;

-- Existing OTP rows were issued for sign-in; password reset codes use their own
-- purpose so they cannot be redeemed at the login verification endpoint.
ALTER TABLE email_otps ADD COLUMN purpose TEXT NOT NULL DEFAULT 'login';
