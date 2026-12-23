import { importPublicKey, verifyJwtWithKeys } from "../../core/crypto";
import { nowSeconds } from "../../core/util";
import type { GoogleConfig } from "./config";

export interface GoogleProfile {
  providerUserId: string;
  email: string;
  name: string | null;
  picture: string | null;
}

const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const JWKS_TTL_SECONDS = 3600;

interface CachedKeys {
  fetchedAt: number;
  keys: Array<{ kid: string; publicKey: CryptoKey }>;
}

// Google's key set is fetched once per isolate and reused for an hour.
let cachedKeys: CachedKeys | null = null;

async function googleVerificationKeys(): Promise<Array<{ kid: string; publicKey: CryptoKey }>> {
  if (cachedKeys && nowSeconds() - cachedKeys.fetchedAt < JWKS_TTL_SECONDS) return cachedKeys.keys;
  const response = await fetch(GOOGLE_JWKS_URL);
  if (!response.ok) throw new Error(`Google JWKS request failed: ${response.status}`);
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
  if (keys.length === 0) throw new Error("Google JWKS contained no usable RSA keys");
  cachedKeys = { fetchedAt: nowSeconds(), keys };
  return keys;
}

export function googleAuthorizeUrl(
  config: GoogleConfig,
  params: { redirectUri: string; state: string; nonce: string; codeChallenge: string },
): string {
  const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid email profile");
  url.searchParams.set("state", params.state);
  url.searchParams.set("nonce", params.nonce);
  url.searchParams.set("code_challenge", params.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("prompt", "select_account");
  return url.toString();
}

export async function exchangeGoogleCode(
  config: GoogleConfig,
  params: { code: string; redirectUri: string; codeVerifier: string },
): Promise<string> {
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code: params.code,
      client_id: config.clientId,
      client_secret: config.clientSecret,
      redirect_uri: params.redirectUri,
      grant_type: "authorization_code",
      code_verifier: params.codeVerifier,
    }).toString(),
  });
  if (!response.ok) throw new Error(`Google token endpoint returned ${response.status}`);
  const body = (await response.json()) as { id_token?: string };
  if (!body.id_token) throw new Error("Google token response did not contain an id_token");
  return body.id_token;
}

/**
 * Pure claims validation for Google ID tokens. A nonce is checked only when
 * one is supplied (redirect login always supplies one; Google One Tap
 * credentials do not include a nonce by default). Only verified emails pass.
 */
export function googleProfileFromClaims(
  payload: Record<string, unknown>,
  expected: { clientId: string; nonce?: string | null },
): GoogleProfile | null {
  if (typeof payload.iss !== "string" || !GOOGLE_ISSUERS.has(payload.iss)) return null;
  if (payload.aud !== expected.clientId) return null;
  if (expected.nonce !== undefined && expected.nonce !== null && payload.nonce !== expected.nonce) return null;

  const sub = payload.sub;
  const email = payload.email;
  if (typeof sub !== "string" || !sub) return null;
  if (typeof email !== "string" || !email) return null;
  if (payload.email_verified !== true) return null;

  return {
    providerUserId: sub,
    email,
    name: typeof payload.name === "string" ? payload.name : null,
    picture: typeof payload.picture === "string" ? payload.picture : null,
  };
}

/**
 * Verifies Google's id_token signature (via its JWKS) plus iss/aud/exp and an
 * optional nonce. Returns null unless the email is present and
 * `email_verified === true`, because only verified addresses may be merged.
 */
export async function verifyGoogleIdToken(
  idToken: string,
  expected: { clientId: string; nonce?: string | null },
): Promise<GoogleProfile | null> {
  const keys = await googleVerificationKeys();
  const verified = await verifyJwtWithKeys(idToken, keys, {});
  if (!verified) return null;
  return googleProfileFromClaims(verified.payload as Record<string, unknown>, expected);
}
