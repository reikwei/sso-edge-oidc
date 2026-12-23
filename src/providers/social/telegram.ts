import {
  hmacSha256Bytes,
  hmacSha256Hex,
  importPublicKey,
  sha256Bytes,
  timingSafeEqual,
  verifyJwtWithKeys,
} from "../../core/crypto";
import { nowSeconds } from "../../core/util";
import type { TelegramConfig } from "./config";

const TELEGRAM_ISSUER = "https://oauth.telegram.org";
const TELEGRAM_AUTH_URL = "https://oauth.telegram.org/auth";
const TELEGRAM_TOKEN_URL = "https://oauth.telegram.org/token";
const TELEGRAM_JWKS_URL = "https://oauth.telegram.org/.well-known/jwks.json";
const TELEGRAM_JWKS_TTL_SECONDS = 3600;

let cachedTelegramKeys: { fetchedAt: number; keys: Array<{ kid: string; publicKey: CryptoKey }> } | null = null;

async function telegramVerificationKeys(): Promise<Array<{ kid: string; publicKey: CryptoKey }>> {
  if (cachedTelegramKeys && nowSeconds() - cachedTelegramKeys.fetchedAt < TELEGRAM_JWKS_TTL_SECONDS) {
    return cachedTelegramKeys.keys;
  }
  const response = await fetch(TELEGRAM_JWKS_URL);
  if (!response.ok) throw new Error(`Telegram JWKS request failed: ${response.status}`);
  const body = (await response.json()) as {
    keys?: Array<{ kid?: string; kty?: string; n?: string; e?: string }>;
  };
  const keys: Array<{ kid: string; publicKey: CryptoKey }> = [];
  for (const jwk of body.keys ?? []) {
    if (jwk.kty !== "RSA" || !jwk.kid || !jwk.n || !jwk.e) continue;
    keys.push({
      kid: jwk.kid,
      publicKey: await importPublicKey({ kty: "RSA", n: jwk.n, e: jwk.e }),
    });
  }
  if (keys.length === 0) throw new Error("Telegram JWKS contained no usable RSA keys");
  cachedTelegramKeys = { fetchedAt: nowSeconds(), keys };
  return keys;
}

/** Builds Telegram's OpenID Connect authorization URL (code + PKCE S256). */
export function telegramAuthorizeUrl(
  config: TelegramConfig,
  params: { origin: string; redirectUri: string; state: string; codeChallenge: string },
): string {
  const url = new URL(TELEGRAM_AUTH_URL);
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("origin", params.origin);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile");
  url.searchParams.set("state", params.state);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/** Exchanges an authorization code at Telegram's OIDC token endpoint and returns the id_token. */
export async function exchangeTelegramCode(
  config: TelegramConfig,
  params: { code: string; redirectUri: string; codeVerifier: string },
): Promise<string> {
  const credentials = btoa(`${config.clientId}:${config.clientSecret}`);
  const response = await fetch(TELEGRAM_TOKEN_URL, {
    method: "POST",
    headers: {
      authorization: `Basic ${credentials}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: config.clientId,
      code_verifier: params.codeVerifier,
    }).toString(),
  });
  if (!response.ok) throw new Error(`Telegram token endpoint returned ${response.status}`);
  const body = (await response.json()) as { id_token?: string };
  if (!body.id_token) throw new Error("Telegram token response did not contain an id_token");
  return body.id_token;
}

/** Validates Telegram OIDC id_token claims (signature is checked separately). */
export function telegramProfileFromClaims(
  payload: Record<string, unknown>,
  expected: { clientId: string },
): TelegramProfile | null {
  if (payload.iss !== TELEGRAM_ISSUER) return null;
  const aud = payload.aud;
  const audOk =
    (typeof aud === "string" && aud === expected.clientId) ||
    (typeof aud === "number" && String(aud) === expected.clientId) ||
    (Array.isArray(aud) && aud.some((item) => String(item) === expected.clientId));
  if (!audOk) return null;

  const rawId = payload.id ?? payload.sub;
  const id = rawId === undefined || rawId === null ? "" : String(rawId);
  if (!id) return null;

  const fullName = [payload.given_name, payload.family_name].filter((v) => typeof v === "string").join(" ").trim();
  const name =
    (typeof payload.name === "string" && payload.name.trim()) ||
    fullName ||
    (typeof payload.preferred_username === "string" && payload.preferred_username) ||
    null;
  const picture = typeof payload.picture === "string" && payload.picture ? payload.picture : null;
  return { providerUserId: id, name, picture };
}

export async function verifyTelegramIdToken(
  idToken: string,
  expected: { clientId: string },
): Promise<TelegramProfile | null> {
  const keys = await telegramVerificationKeys();
  const verified = await verifyJwtWithKeys(idToken, keys, { issuer: TELEGRAM_ISSUER });
  if (!verified) return null;
  return telegramProfileFromClaims(verified.payload as Record<string, unknown>, expected);
}

export interface TelegramProfile {
  providerUserId: string;
  name: string | null;
  picture: string | null;
}

export interface TelegramVerifyOptions {
  /** Override "now" (unix seconds); used by tests. */
  now?: number;
  /** Maximum age of `auth_date` in seconds (default 300). */
  maxAgeSeconds?: number;
}

/** Telegram's data-check-string: `key=value` lines sorted by key, excluding `hash`. */
export function telegramDataCheckString(entries: Array<[string, string]>): string {
  return entries
    .filter(([key]) => key !== "hash")
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");
}

function entriesOf(params: URLSearchParams): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [key, value] of params.entries()) entries.push([key, value]);
  return entries;
}

function authDateFresh(authDate: string | null, options: TelegramVerifyOptions): boolean {
  const parsed = Number.parseInt(authDate ?? "", 10);
  if (!Number.isFinite(parsed)) return false;
  const now = options.now ?? nowSeconds();
  const maxAge = options.maxAgeSeconds ?? 300;
  return Math.abs(now - parsed) <= maxAge;
}

function profileFromUser(user: {
  id?: string | number;
  first_name?: string;
  last_name?: string;
  username?: string;
  photo_url?: string;
}): TelegramProfile | null {
  const id = user.id === undefined || user.id === null ? "" : String(user.id);
  if (!id) return null;
  const fullName = [user.first_name, user.last_name].filter(Boolean).join(" ").trim();
  return {
    providerUserId: id,
    name: fullName || user.username || null,
    picture: user.photo_url || null,
  };
}

/**
 * Verifies the query parameters returned by Telegram's redirect login
 * (oauth.telegram.org / Login Widget). Secret key is SHA256(bot_token).
 */
export async function verifyTelegramLogin(
  params: URLSearchParams,
  botToken: string,
  options: TelegramVerifyOptions = {},
): Promise<TelegramProfile | null> {
  const hash = (params.get("hash") ?? "").toLowerCase();
  if (!hash || !authDateFresh(params.get("auth_date"), options)) return null;
  const secretKey = await sha256Bytes(botToken);
  const expected = await hmacSha256Hex(secretKey, telegramDataCheckString(entriesOf(params)));
  if (!timingSafeEqual(expected, hash)) return null;
  return profileFromUser({
    id: params.get("id") ?? undefined,
    first_name: params.get("first_name") ?? undefined,
    last_name: params.get("last_name") ?? undefined,
    username: params.get("username") ?? undefined,
    photo_url: params.get("photo_url") ?? undefined,
  });
}

/**
 * Verifies a Telegram Mini App `initData` string.
 * Secret key is HMAC_SHA256(key="WebAppData", message=bot_token).
 */
export async function verifyTelegramInitData(
  initData: string,
  botToken: string,
  options: TelegramVerifyOptions = {},
): Promise<TelegramProfile | null> {
  const params = new URLSearchParams(initData);
  const hash = (params.get("hash") ?? "").toLowerCase();
  if (!hash || !authDateFresh(params.get("auth_date"), options)) return null;
  const secretKey = await hmacSha256Bytes("WebAppData", botToken);
  const expected = await hmacSha256Hex(secretKey, telegramDataCheckString(entriesOf(params)));
  if (!timingSafeEqual(expected, hash)) return null;

  let parsedUser: unknown;
  try {
    parsedUser = JSON.parse(params.get("user") ?? "");
  } catch {
    return null;
  }
  if (!parsedUser || typeof parsedUser !== "object") return null;
  return profileFromUser(parsedUser as Parameters<typeof profileFromUser>[0]);
}
