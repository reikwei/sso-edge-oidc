import type { Jwk, PublicJwk } from "./core/crypto";

/** Bindings + vars available to the worker (`c.env`). */
export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  ISSUER_URL?: string;
  JWT_PRIVATE_JWK?: string;
  JWT_LEGACY_PUBLIC_JWKS?: string;
  MAIL_PROVIDER?: string;
  MAIL_API_KEY?: string;
  MAIL_FROM?: string;
  SITE_NAME?: string;
  /** Comma separated email allowlist for /admin. Empty = admin console disabled. */
  ADMIN_EMAILS?: string;
  /** Audit log retention in days for the maintenance cron (default 30). */
  AUDIT_RETENTION_DAYS?: string;
  /** Social login: Google OAuth/OIDC client. */
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  /** Social login: GitHub OAuth App. */
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  /** Social login: Telegram bot token (`<bot_id>:<secret>`), also used for Mini App initData. */
  TELEGRAM_BOT_TOKEN?: string;
  /** Telegram OIDC client id/secret from BotFather Login Widget (falls back to bot token/id). */
  TELEGRAM_CLIENT_ID?: string;
  TELEGRAM_CLIENT_SECRET?: string;
  /** HMAC-SHA256 secret for signing webhook deliveries (`t=<ts>,v1=<hex>`). */
  WEBHOOK_SIGNING_SECRET?: string;
  /** Human verification switch: "true"/"1"/"yes"/"on" enables Cloudflare Turnstile. */
  TURNSTILE_ENABLED?: string;
  /** Public Turnstile site key (rendered in login/verify forms). */
  TURNSTILE_SITE_KEY?: string;
  /** Secret Turnstile key (server-side siteverify only). */
  TURNSTILE_SECRET_KEY?: string;
}

/** A public key that can verify tokens (active or legacy during a rotation). */
export interface VerificationKey {
  kid: string;
  alg: "RS256";
  publicJwk: PublicJwk;
  publicKey: CryptoKey;
}

export interface SigningKey extends VerificationKey {
  privateJwk: Jwk;
  privateKey: CryptoKey;
}

/**
 * The active key signs new tokens; every key in `verification` (active first)
 * is accepted when verifying, so a rotation can overlap the old and new keys.
 */
export interface SigningKeySet {
  active: SigningKey;
  verification: VerificationKey[];
}

/**
 * Everything a request needs to know about the identity provider it is talking
 * to. The single-tenant open source edition always returns the same tenant;
 * a hosted SaaS shell can replace `resolveTenant()` with a Host -> tenant lookup.
 */
export interface TenantContext {
  id: string;
  issuer: string;
  db: D1Database;
  kv: KVNamespace;
  signing: SigningKeySet;
  brand: { name: string };
}

export type AppEnv = {
  Bindings: Env;
  Variables: { tenant: TenantContext };
};

export interface UserRow {
  id: string;
  email: string | null;
  email_verified: number;
  name: string | null;
  picture: string | null;
  status: string;
  created_at: number;
  /** Normalized lowercase username for password login (6-32 chars, [a-z0-9_]). */
  username?: string | null;
  /** PBKDF2-SHA256 password hash; null/undefined when no password is set. */
  password_hash?: string | null;
  password_updated_at?: number | null;
}

export interface AppRow {
  client_id: string;
  client_secret_hash: string;
  name: string;
  redirect_uris_json: string;
  post_logout_redirect_uris_json: string;
  scopes: string;
  created_at: number;
  /** 1 = first-party client: skips the consent screen. */
  trusted: number;
  /** JSON array of RFC 8707 resource indicators this client may request. */
  allowed_resources_json: string;
  /** 1 = machine client: may use grant_type=client_credentials, never /authorize. */
  is_machine: number;
}

export interface PersonalAccessTokenRow {
  id: string;
  name: string;
  token_hash: string;
  scopes: string;
  created_by: string | null;
  expires_at: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
  created_at: number;
}

export interface WebhookRow {
  id: string;
  url: string;
  events: string;
  enabled: number;
  created_at: number;
  updated_at: number;
}

export interface WebhookDeliveryRow {
  id: string;
  webhook_id: string;
  event: string;
  payload_json: string;
  status: string;
  attempts: number;
  response_status: number | null;
  last_error: string | null;
  created_at: number;
  delivered_at: number | null;
}

export interface AuthCodeRow {
  code_hash: string;
  client_id: string;
  user_id: string;
  redirect_uri: string;
  code_challenge: string;
  code_challenge_method: string;
  scope: string;
  nonce: string | null;
  expires_at: number;
  used: number;
  created_at: number;
  sid: string | null;
  auth_time: number | null;
  resource: string | null;
}

export interface RefreshTokenRow {
  token_hash: string;
  family_id: string;
  user_id: string;
  client_id: string;
  scope: string;
  auth_time: number;
  sid: string | null;
  resource: string | null;
  /** Hash of the authorization code that created this token family. */
  code_hash: string | null;
  expires_at: number;
  rotated_at: number | null;
  revoked_at: number | null;
  created_at: number;
}

export interface AuditLogRow {
  id: string;
  ts: number;
  actor_user_id: string | null;
  action: string;
  target: string | null;
  ip: string | null;
  meta_json: string;
}

export interface IdentityRow {
  id: string;
  user_id: string;
  provider: string;
  provider_user_id: string;
  created_at: number;
}

export interface OtpRow {
  email: string;
  code_hash: string;
  attempts: number;
  expires_at: number;
  created_at: number;
  purpose?: string;
}
