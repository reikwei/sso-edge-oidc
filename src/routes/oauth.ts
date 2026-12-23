import { Hono } from "hono";
import type { Context, Handler } from "hono";
import type { AppEnv, AuthCodeRow, RefreshTokenRow, TenantContext, UserRow } from "../types";
import { getAppByClientId, verifyClientSecret } from "../core/db";
import { writeAudit } from "../core/audit";
import { consentCovers } from "../core/consent";
import { sameOriginCsrf } from "../core/csrf";
import {
  newId,
  newToken,
  pkceChallenge,
  sha256Hex,
  signJwt,
  timingSafeEqual,
  verifyJwtWithKeys,
} from "../core/crypto";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { logEvent } from "../core/log";
import { consumeRateLimit, clientIp } from "../core/ratelimit";
import { destroySession, getSession } from "../core/session";
import {
  decodeBasicCredential,
  normalizeEmail,
  normalizeScope,
  nowSeconds,
  parseJsonArray,
  scopeAllowed,
} from "../core/util";
import { logoutConfirmPage, messagePage } from "../views/pages";

const app = new Hono<AppEnv>();

const AUTH_CODE_TTL_SECONDS = 300;
// Short-lived access tokens; refresh tokens (issued on every authorization
// code exchange) keep the RP signed in without sending the user through
// /authorize again.
const ACCESS_TOKEN_TTL_SECONDS = 900;
const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
const TOKEN_AUTH_FAILURE_RULE = { limit: 20, windowSeconds: 900 };

const NO_STORE = NO_STORE_HEADERS;

const verificationKeys = (tenant: TenantContext) =>
  tenant.signing.verification.map((key) => ({ kid: key.kid, publicKey: key.publicKey }));

function redirectWithParams(base: string, params: Record<string, string>): string {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) {
    if (value) url.searchParams.set(key, value);
  }
  return url.toString();
}

// ---------------------------------------------------------------------------
// GET /authorize  (Authorization Code + PKCE, mandatory S256)
// ---------------------------------------------------------------------------

app.get("/authorize", async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;

  const clientId = c.req.query("client_id") ?? "";
  const redirectUri = c.req.query("redirect_uri") ?? "";
  const state = c.req.query("state") ?? "";
  const prompt = (c.req.query("prompt") ?? "").trim();
  const nonce = c.req.query("nonce") ?? "";

  const client = await getAppByClientId(tenant.db, clientId);
  if (!client) {
    logEvent("warn", "authorize_invalid_client", { client_id: clientId });
    return c.html(
      messagePage({
        brand,
        title: "Unknown client",
        message: "The client_id is missing or is not registered with this identity provider.",
      }),
      400,
      NO_STORE,
    );
  }

  // redirect_uri must match one of the registered values exactly.
  const allowedRedirects = parseJsonArray(client.redirect_uris_json);
  if (!redirectUri || !allowedRedirects.includes(redirectUri)) {
    logEvent("warn", "authorize_invalid_redirect_uri", { client_id: clientId });
    return c.html(
      messagePage({
        brand,
        title: "Invalid redirect_uri",
        message: "The redirect_uri is missing or is not registered for this client.",
      }),
      400,
      NO_STORE,
    );
  }

  const fail = (error: string, description: string) =>
    noStoreRedirect(c, redirectWithParams(redirectUri, { error, error_description: description, state }));

  if (client.is_machine === 1) {
    return fail("unauthorized_client", "Machine clients must use the client_credentials grant");
  }

  if ((c.req.query("response_type") ?? "") !== "code") {
    return fail("unsupported_response_type", "Only response_type=code is supported");
  }

  const codeChallenge = c.req.query("code_challenge") ?? "";
  const codeChallengeMethod = c.req.query("code_challenge_method") ?? "";
  if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) {
    return fail("invalid_request", "PKCE with code_challenge_method=S256 is required");
  }

  const requestedScope = normalizeScope(c.req.query("scope") ?? "openid");
  if (!requestedScope.split(" ").includes("openid")) {
    return fail("invalid_scope", "The openid scope is required");
  }
  if (!scopeAllowed(requestedScope, client.scopes)) {
    return fail("invalid_scope", "One or more requested scopes are not allowed for this client");
  }

  // RFC 8707 resource indicator: only registered values are accepted; when
  // present, the access token's `aud` becomes this resource.
  const resource = (c.req.query("resource") ?? "").trim();
  if (resource && !parseJsonArray(client.allowed_resources_json).includes(resource)) {
    return fail("invalid_target", "The requested resource is not registered for this client");
  }

  const promptValues = prompt.split(/\s+/).filter(Boolean);
  const session = await getSession(c, tenant.db);
  if (!session || promptValues.includes("login")) {
    if (promptValues.includes("none")) return fail("login_required", "User is not signed in");
    const url = new URL(c.req.url);
    // `prompt` is stripped from `next` so the post-login redirect back to
    // /authorize does not ask for a login again (infinite loop).
    url.searchParams.delete("prompt");
    const next = `${url.pathname}${url.search}`;
    const loginParams = new URLSearchParams({ next });
    if (promptValues.includes("login")) loginParams.set("prompt", "login");
    const loginHint = normalizeEmail(c.req.query("login_hint") ?? "");
    if (loginHint) loginParams.set("login_hint", loginHint);
    return noStoreRedirect(c, `/login?${loginParams.toString()}`);
  }

  // Consent screen: first-party (trusted) clients skip it; everyone else needs
  // a stored consent that covers every requested scope. `prompt=consent`
  // always forces the screen, even for a trusted client or an earlier grant.
  const forceConsent = promptValues.includes("consent");
  const consentRequired =
    forceConsent ||
    (!client.trusted && !(await consentCovers(tenant.db, session.user.id, clientId, requestedScope)));
  if (consentRequired) {
    if (promptValues.includes("none")) return fail("consent_required", "User consent is required");
    const url = new URL(c.req.url);
    url.searchParams.delete("prompt");
    const target = `${url.pathname}${url.search}`;
    return noStoreRedirect(c, `/consent?next=${encodeURIComponent(target)}`);
  }

  const code = newToken(32);
  const now = nowSeconds();
  await tenant.db
    .prepare(
      `INSERT INTO auth_codes
         (code_hash, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, scope, nonce, expires_at, used, created_at, sid, auth_time, resource)
       VALUES (?, ?, ?, ?, ?, 'S256', ?, ?, ?, 0, ?, ?, ?, ?)`,
    )
    .bind(
      await sha256Hex(code),
      clientId,
      session.user.id,
      redirectUri,
      codeChallenge,
      requestedScope,
      nonce || null,
      now + AUTH_CODE_TTL_SECONDS,
      now,
      session.sessionId,
      session.createdAt,
      resource || null,
    )
    .run();

  return noStoreRedirect(c, redirectWithParams(redirectUri, { code, state }));
});

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

interface TokenResponse {
  [key: string]: string | number;
}

/**
 * Signs the access token (+ id_token for the openid scope) for a user.
 * Called by both the authorization_code and refresh_token grants.
 */
async function issueTokens(params: {
  tenant: TenantContext;
  clientId: string;
  user: UserRow;
  scope: string;
  sid: string | null;
  authTime: number;
  nonce: string | null;
  resource: string | null;
  now: number;
}): Promise<TokenResponse> {
  const { tenant, clientId, user, scope, sid, authTime, nonce, resource, now } = params;
  const { signing, issuer } = tenant;
  const scopes = scope.split(" ").filter(Boolean);

  const accessPayload: Record<string, unknown> = {
    iss: issuer,
    sub: user.id,
    // RFC 8707: the access token audience is the requested resource; the
    // id_token below keeps `aud = client_id` for the OIDC client.
    aud: resource || clientId,
    client_id: clientId,
    scope,
    iat: now,
    exp: now + ACCESS_TOKEN_TTL_SECONDS,
    jti: newId(),
  };
  if (sid) accessPayload.sid = sid;

  const response: TokenResponse = {
    access_token: await signJwt(
      { alg: "RS256", typ: "at+jwt", kid: signing.active.kid },
      accessPayload,
      signing.active.privateKey,
    ),
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    scope,
  };

  if (scopes.includes("openid")) {
    const idPayload: Record<string, unknown> = {
      iss: issuer,
      sub: user.id,
      aud: clientId,
      iat: now,
      exp: now + ACCESS_TOKEN_TTL_SECONDS,
      auth_time: authTime,
    };
    if (sid) idPayload.sid = sid;
    if (nonce) idPayload.nonce = nonce;
    if (scopes.includes("email")) {
      idPayload.email = user.email;
      idPayload.email_verified = user.email_verified === 1;
    }
    if (scopes.includes("profile")) {
      if (user.name) idPayload.name = user.name;
      if (user.username) idPayload.preferred_username = user.username;
      if (user.picture) idPayload.picture = user.picture;
    }
    response.id_token = await signJwt(
      { alg: "RS256", typ: "JWT", kid: signing.active.kid },
      idPayload,
      signing.active.privateKey,
    );
  }

  return response;
}

async function insertRefreshToken(
  db: D1Database,
  params: {
    tokenHash: string;
    familyId: string;
    userId: string;
    clientId: string;
    scope: string;
    authTime: number;
    sid: string | null;
    resource: string | null;
    codeHash: string | null;
    now: number;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO refresh_tokens
         (token_hash, family_id, user_id, client_id, scope, auth_time, sid, resource, code_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.tokenHash,
      params.familyId,
      params.userId,
      params.clientId,
      params.scope,
      params.authTime,
      params.sid,
      params.resource,
      params.codeHash,
      params.now + REFRESH_TOKEN_TTL_SECONDS,
      params.now,
    )
    .run();
}

interface ClientCredentials {
  clientId: string;
  clientSecret: string;
}

/** client_secret_basic (preferred) or client_secret_post; null when the header is malformed. */
function readClientCredentials(
  c: Context<AppEnv>,
  getField: (key: string) => string,
): ClientCredentials | null {
  const authorization = c.req.header("authorization") ?? "";
  if (!authorization.toLowerCase().startsWith("basic ")) {
    return { clientId: getField("client_id"), clientSecret: getField("client_secret") };
  }
  let decoded = "";
  try {
    decoded = atob(authorization.slice(6).trim());
  } catch {
    return null;
  }
  const separator = decoded.indexOf(":");
  if (separator < 0) return null;
  return {
    clientId: decodeBasicCredential(decoded.slice(0, separator)),
    clientSecret: decodeBasicCredential(decoded.slice(separator + 1)),
  };
}

/**
 * 401 for bad client credentials, throttled to 429 after too many failures:
 * count per caller IP (or per client_id when the IP is not known, e.g. local).
 */
async function invalidClientResponse(
  c: Context<AppEnv>,
  tenant: TenantContext,
  clientId: string,
): Promise<Response> {
  const bucket = `token:auth:${clientIp(c) || clientId || "unknown"}`;
  const rl = await consumeRateLimit(tenant.db, bucket, TOKEN_AUTH_FAILURE_RULE, nowSeconds());
  if (!rl.allowed) {
    logEvent("warn", "client_auth_rate_limited", { client_id: clientId });
    return c.json(
      {
        error: "temporarily_unavailable",
        error_description: "Too many failed client authentication attempts",
      },
      429,
      { ...NO_STORE, "retry-after": String(rl.retryAfterSeconds) },
    );
  }
  logEvent("warn", "client_auth_failed", { client_id: clientId });
  return c.json(
    { error: "invalid_client", error_description: "Invalid client credentials" },
    401,
    { ...NO_STORE, "www-authenticate": 'Basic realm="edge-oidc"' },
  );
}

// ---------------------------------------------------------------------------
// POST /token  (grant_type=authorization_code | refresh_token)
// ---------------------------------------------------------------------------

app.post("/token", async (c) => {
  const tenant = c.get("tenant");

  const oauthError = (
    error: string,
    description: string,
    status: 400 | 401 | 429,
    headers: Record<string, string> = {},
  ) => c.json({ error, error_description: description }, status, { ...NO_STORE, ...headers });

  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  if (!contentType.includes("application/x-www-form-urlencoded")) {
    return oauthError("invalid_request", "Content-Type must be application/x-www-form-urlencoded", 400);
  }

  const body = await c.req.parseBody();
  const getField = (key: string): string => {
    const value = body[key];
    return typeof value === "string" ? value : "";
  };

  const credentials = readClientCredentials(c, getField);
  if (!credentials) {
    return oauthError("invalid_client", "Malformed Authorization header", 401);
  }

  const client = await getAppByClientId(tenant.db, credentials.clientId);
  if (!client || !(await verifyClientSecret(client, credentials.clientSecret))) {
    return invalidClientResponse(c, tenant, credentials.clientId);
  }
  const clientId = client.client_id;

  const grantType = getField("grant_type");
  const now = nowSeconds();

  if (grantType === "authorization_code") {
    const code = getField("code");
    const redirectUri = getField("redirect_uri");
    const codeVerifier = getField("code_verifier");
    if (!code || !redirectUri || !codeVerifier) {
      return oauthError("invalid_request", "code, redirect_uri and code_verifier are required", 400);
    }
    if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier)) {
      return oauthError("invalid_grant", "PKCE verification failed", 400);
    }

    const codeHash = await sha256Hex(code);
    const authCode = await tenant.db
      .prepare("SELECT * FROM auth_codes WHERE code_hash = ?")
      .bind(codeHash)
      .first<AuthCodeRow>();
    if (!authCode) {
      return oauthError("invalid_grant", "Authorization code is invalid, expired or already used", 400);
    }

    // Replay of an already redeemed code: revoke everything minted from it
    // (OAuth 2.0 Security BCP recommends invalidating the issued tokens). Only
    // the client the code was issued to can trigger the family revocation.
    const revokeCodeFamilyAndAudit = async (race: boolean): Promise<void> => {
      await tenant.db
        .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE code_hash = ? AND revoked_at IS NULL")
        .bind(now, codeHash)
        .run();
      logEvent("warn", "authorization_code_replay_detected", { client_id: clientId });
      await writeAudit(tenant.db, {
        actorUserId: authCode.user_id,
        action: "authorization_code_replay",
        target: clientId,
        ip: clientIp(c) || null,
        meta: { client_id: clientId, ...(race ? { race: true } : {}) },
      });
    };
    const handleCodeReplay = async (): Promise<Response> => {
      if (authCode.used === 1 && authCode.client_id === clientId) {
        await revokeCodeFamilyAndAudit(false);
      }
      return oauthError("invalid_grant", "Authorization code is invalid, expired or already used", 400);
    };

    if (authCode.used === 1) return handleCodeReplay();
    if (authCode.expires_at <= now || authCode.client_id !== clientId || authCode.redirect_uri !== redirectUri) {
      return oauthError("invalid_grant", "Authorization code is invalid, expired or already used", 400);
    }

    const tokenResource = getField("resource").trim();
    if (tokenResource && tokenResource !== (authCode.resource ?? "")) {
      return oauthError("invalid_target", "resource does not match the authorization request", 400);
    }

    const computedChallenge = await pkceChallenge(codeVerifier);
    if (!timingSafeEqual(computedChallenge, authCode.code_challenge)) {
      return oauthError("invalid_grant", "PKCE verification failed", 400);
    }

    const user = await tenant.db
      .prepare("SELECT * FROM users WHERE id = ?")
      .bind(authCode.user_id)
      .first<UserRow>();
    if (!user || user.status !== "active") {
      return oauthError("invalid_grant", "The user is not active", 400);
    }

    // Consume the code atomically only after every check passed, so an
    // attacker cannot burn a victim's code with a wrong verifier while two
    // concurrent valid exchanges still result in exactly one token set.
    const consumed = await tenant.db
      .prepare(
        "UPDATE auth_codes SET used = 1 WHERE code_hash = ? AND used = 0 AND expires_at > ? AND client_id = ? AND redirect_uri = ?",
      )
      .bind(codeHash, now, clientId, redirectUri)
      .run();
    if ((consumed.meta.changes ?? 0) !== 1) {
      // Lost the race or the code was redeemed in between: re-read and treat
      // it as replay when it was consumed by this client.
      const latest = await tenant.db
        .prepare("SELECT used FROM auth_codes WHERE code_hash = ?")
        .bind(codeHash)
        .first<{ used: number }>();
      if (latest?.used === 1 && authCode.client_id === clientId) {
        await revokeCodeFamilyAndAudit(true);
      }
      return oauthError("invalid_grant", "Authorization code is invalid, expired or already used", 400);
    }

    const authTime = authCode.auth_time ?? authCode.created_at;
    const response = await issueTokens({
      tenant,
      clientId,
      user,
      scope: authCode.scope,
      sid: authCode.sid,
      authTime,
      nonce: authCode.nonce,
      resource: authCode.resource,
      now,
    });

    const refreshToken = newToken(32);
    await insertRefreshToken(tenant.db, {
      tokenHash: await sha256Hex(refreshToken),
      familyId: newId(),
      userId: user.id,
      clientId,
      scope: authCode.scope,
      authTime,
      sid: authCode.sid,
      resource: authCode.resource,
      codeHash,
      now,
    });
    response.refresh_token = refreshToken;

    return c.json(response, 200, NO_STORE);
  }

  if (grantType === "refresh_token") {
    const refreshToken = getField("refresh_token");
    if (!refreshToken) {
      return oauthError("invalid_request", "refresh_token is required", 400);
    }

    const tokenHash = await sha256Hex(refreshToken);
    const stored = await tenant.db
      .prepare("SELECT * FROM refresh_tokens WHERE token_hash = ?")
      .bind(tokenHash)
      .first<RefreshTokenRow>();
    if (!stored || stored.client_id !== clientId) {
      return oauthError("invalid_grant", "Refresh token is invalid or expired", 400);
    }

    const requestedResource = getField("resource").trim();
    if (requestedResource && requestedResource !== (stored.resource ?? "")) {
      return oauthError("invalid_target", "resource does not match the refresh token", 400);
    }

    // Reuse detection: a rotated token showing up again means the family leaked.
    if (stored.rotated_at !== null) {
      logEvent("warn", "refresh_token_reuse_detected", { client_id: clientId });
      await tenant.db
        .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
        .bind(now, stored.family_id)
        .run();
      await writeAudit(tenant.db, {
        actorUserId: stored.user_id,
        action: "refresh_token_reuse",
        target: clientId,
        ip: clientIp(c) || null,
        meta: { client_id: clientId, family_id: stored.family_id },
      });
      return oauthError("invalid_grant", "Refresh token has already been used", 400);
    }
    if (stored.revoked_at !== null || stored.expires_at <= now) {
      logEvent("info", "refresh_token_rejected", { reason: "revoked_or_expired", client_id: clientId });
      return oauthError("invalid_grant", "Refresh token is invalid or expired", 400);
    }

    // Re-check the client's current policy: scopes or resources may have been
    // reduced, or the client may have become a machine client after this token
    // was issued. Any mismatch revokes the family.
    const currentResources = parseJsonArray(client.allowed_resources_json);
    const policyBroken =
      client.is_machine === 1 ||
      !scopeAllowed(stored.scope, client.scopes) ||
      (stored.resource !== null && !currentResources.includes(stored.resource));
    if (policyBroken) {
      await tenant.db
        .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
        .bind(now, stored.family_id)
        .run();
      logEvent("info", "refresh_token_rejected", { reason: "client_policy_changed", client_id: clientId });
      return oauthError("invalid_grant", "Refresh token is no longer valid for this client", 400);
    }

    // Consistency with /userinfo: tokens issued from a browser session carry
    // `sid`, and /userinfo rejects them once that session is gone. Refreshing
    // such a token would hand out an access token that is already dead, so
    // reject (and revoke the family) when the session has ended.
    if (stored.sid) {
      const activeSession = await tenant.db
        .prepare("SELECT id FROM sessions WHERE id = ? AND expires_at > ?")
        .bind(stored.sid, now)
        .first<{ id: string }>();
      if (!activeSession) {
        await tenant.db
          .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
          .bind(now, stored.family_id)
          .run();
        logEvent("info", "refresh_token_rejected", { reason: "session_ended", client_id: clientId });
        return oauthError("invalid_grant", "The session has ended", 400);
      }
    }

    const user = await tenant.db
      .prepare("SELECT * FROM users WHERE id = ?")
      .bind(stored.user_id)
      .first<UserRow>();
    if (!user || user.status !== "active") {
      return oauthError("invalid_grant", "The user is not active", 400);
    }

    const nextRefreshToken = newToken(32);
    const nextTokenHash = await sha256Hex(nextRefreshToken);
    const rotated = await tenant.db
      .prepare(
        "UPDATE refresh_tokens SET rotated_at = ? WHERE token_hash = ? AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?",
      )
      .bind(now, tokenHash, now)
      .run();
    if ((rotated.meta.changes ?? 0) !== 1) {
      // Lost the rotation race: treat it exactly like reuse.
      await tenant.db
        .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
        .bind(now, stored.family_id)
        .run();
      await writeAudit(tenant.db, {
        actorUserId: stored.user_id,
        action: "refresh_token_reuse",
        target: clientId,
        ip: clientIp(c) || null,
        meta: { client_id: clientId, family_id: stored.family_id, race: true },
      });
      return oauthError("invalid_grant", "Refresh token has already been used", 400);
    }

    await insertRefreshToken(tenant.db, {
      tokenHash: nextTokenHash,
      familyId: stored.family_id,
      userId: stored.user_id,
      clientId,
      scope: stored.scope,
      authTime: stored.auth_time,
      sid: stored.sid,
      resource: stored.resource,
      codeHash: stored.code_hash,
      now,
    });

    const response = await issueTokens({
      tenant,
      clientId,
      user,
      scope: stored.scope,
      sid: stored.sid,
      authTime: stored.auth_time,
      nonce: null,
      resource: stored.resource,
      now,
    });
    response.refresh_token = nextRefreshToken;

    return c.json(response, 200, NO_STORE);
  }

  if (grantType === "client_credentials") {
    if (client.is_machine !== 1) {
      return oauthError("unauthorized_client", "client_credentials is only enabled for machine clients", 400);
    }
    const requestedScope = normalizeScope(getField("scope") || client.scopes);
    if (!requestedScope || !scopeAllowed(requestedScope, client.scopes)) {
      return oauthError("invalid_scope", "One or more requested scopes are not allowed for this client", 400);
    }
    const resource = getField("resource").trim();
    if (resource && !parseJsonArray(client.allowed_resources_json).includes(resource)) {
      return oauthError("invalid_target", "The requested resource is not registered for this client", 400);
    }

    // Machine token: no browser session, no id_token, no refresh_token.
    const accessToken = await signJwt(
      { alg: "RS256", typ: "at+jwt", kid: tenant.signing.active.kid },
      {
        iss: tenant.issuer,
        sub: clientId,
        aud: resource || clientId,
        client_id: clientId,
        scope: requestedScope,
        gty: "client_credentials",
        iat: now,
        exp: now + ACCESS_TOKEN_TTL_SECONDS,
        jti: newId(),
      },
      tenant.signing.active.privateKey,
    );

    return c.json(
      {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        scope: requestedScope,
      },
      200,
      NO_STORE,
    );
  }

  return oauthError(
    "unsupported_grant_type",
    "Only grant_type=authorization_code, refresh_token and client_credentials are supported",
    400,
  );
});

// ---------------------------------------------------------------------------
// GET / POST /userinfo  (Bearer access token, JWT verification + session check)
// ---------------------------------------------------------------------------

const userinfoHandler: Handler<AppEnv> = async (c) => {
  const tenant = c.get("tenant");
  const unauthorized = (description: string) =>
    c.json(
      { error: "invalid_token", error_description: description },
      401,
      {
        ...NO_STORE,
        "www-authenticate": `Bearer error="invalid_token", error_description="${description}"`,
      },
    );

  let token = "";
  const authorization = c.req.header("authorization") ?? "";
  if (authorization.toLowerCase().startsWith("bearer ")) {
    token = authorization.slice(7).trim();
  }
  if (!token && c.req.method === "POST") {
    // OIDC Core 5.3.1: POST must accept access_token as a form parameter too.
    const contentType = (c.req.header("content-type") ?? "").toLowerCase();
    if (contentType.includes("application/x-www-form-urlencoded")) {
      const body = await c.req.parseBody();
      const value = body["access_token"];
      if (typeof value === "string") token = value.trim();
    }
  }
  if (!token) return unauthorized("Missing bearer token");

  const verified = await verifyJwtWithKeys(token, verificationKeys(tenant), {
    issuer: tenant.issuer,
  });
  if (!verified || verified.header.typ !== "at+jwt") {
    return unauthorized("Invalid or expired access token");
  }
  if (verified.payload.gty === "client_credentials") {
    return unauthorized("Machine tokens do not have a userinfo endpoint");
  }

  const sub = verified.payload.sub;
  if (typeof sub !== "string") return unauthorized("Invalid subject");

  // Tokens minted from a browser session carry `sid`; once that session ends
  // (logout, expiry) the token stops working even though its JWT is valid.
  const sid = verified.payload.sid;
  if (typeof sid === "string" && sid) {
    const active = await tenant.db
      .prepare("SELECT id FROM sessions WHERE id = ? AND expires_at > ?")
      .bind(sid, nowSeconds())
      .first<{ id: string }>();
    if (!active) return unauthorized("The session has ended");
  }

  const user = await tenant.db.prepare("SELECT * FROM users WHERE id = ?").bind(sub).first<UserRow>();
  if (!user || user.status !== "active") return unauthorized("User is not active");

  const scopes =
    typeof verified.payload.scope === "string" ? verified.payload.scope.split(" ") : [];

  const claims: Record<string, string | boolean> = { sub: user.id };
  if (scopes.includes("email")) {
    if (user.email) claims.email = user.email;
    claims.email_verified = user.email_verified === 1;
  }
  if (scopes.includes("profile")) {
    if (user.name) claims.name = user.name;
    if (user.username) claims.preferred_username = user.username;
    if (user.picture) claims.picture = user.picture;
  }

  return c.json(claims, 200, NO_STORE);
};

app.get("/userinfo", userinfoHandler);
app.post("/userinfo", userinfoHandler);

// ---------------------------------------------------------------------------
// POST /revoke  (RFC 7009 token revocation; revokes a whole refresh family)
// ---------------------------------------------------------------------------

app.post("/revoke", async (c) => {
  const tenant = c.get("tenant");
  const contentType = (c.req.header("content-type") ?? "").toLowerCase();
  if (!contentType.includes("application/x-www-form-urlencoded")) {
    return c.json(
      {
        error: "invalid_request",
        error_description: "Content-Type must be application/x-www-form-urlencoded",
      },
      400,
      NO_STORE,
    );
  }

  const body = await c.req.parseBody();
  const getField = (key: string): string => {
    const value = body[key];
    return typeof value === "string" ? value : "";
  };

  const credentials = readClientCredentials(c, getField);
  if (!credentials) {
    return c.json(
      { error: "invalid_client", error_description: "Malformed Authorization header" },
      401,
      NO_STORE,
    );
  }
  const client = await getAppByClientId(tenant.db, credentials.clientId);
  if (!client || !(await verifyClientSecret(client, credentials.clientSecret))) {
    return invalidClientResponse(c, tenant, credentials.clientId);
  }

  const token = getField("token");
  if (token) {
    const stored = await tenant.db
      .prepare("SELECT family_id, client_id, user_id FROM refresh_tokens WHERE token_hash = ?")
      .bind(await sha256Hex(token))
      .first<Pick<RefreshTokenRow, "family_id" | "client_id" | "user_id">>();
    // Revoking any token of a family revokes the whole family.
    if (stored && stored.client_id === client.client_id) {
      await tenant.db
        .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
        .bind(nowSeconds(), stored.family_id)
        .run();
      logEvent("info", "token_revoked", { client_id: client.client_id });
      await writeAudit(tenant.db, {
        actorUserId: stored.user_id,
        action: "token_revoked",
        target: client.client_id,
        ip: clientIp(c) || null,
        meta: { client_id: client.client_id, family_id: stored.family_id },
      });
    }
  }

  // RFC 7009: unknown / already revoked tokens still get a 200.
  return c.body(null, 200, NO_STORE);
});

// ---------------------------------------------------------------------------
// GET /logout  (RP-initiated logout with optional post_logout_redirect_uri)
// POST /logout (same-origin form used by the home page "Sign out" button)
// ---------------------------------------------------------------------------

const logoutHandler: Handler<AppEnv> = async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);

  // RP-Initiated Logout 1.0: a valid id_token_hint identifies the client (and
  // proves the caller holds a token for the signed-in user).
  const idTokenHint = c.req.query("id_token_hint") ?? "";
  const verifiedHint = idTokenHint
    ? await verifyJwtWithKeys(idTokenHint, verificationKeys(tenant), { issuer: tenant.issuer })
    : null;
  // Only an ID token may act as a logout hint; access tokens (`at+jwt`) are
  // rejected even though they are signed by the same key.
  const hint =
    verifiedHint &&
    verifiedHint.header.typ !== "at+jwt" &&
    typeof verifiedHint.payload.sub === "string"
      ? verifiedHint
      : null;

  // Logout CSRF guard: a cross-site GET without a valid id_token_hint for the
  // current session must not end the session; show a same-origin confirmation
  // form instead (the POST carries the CSRF check).
  if (c.req.method === "GET") {
    const silent = !session || Boolean(hint && hint.payload.sub === session.user.id);
    if (!silent) {
      const url = new URL(c.req.url);
      return c.html(
        logoutConfirmPage({
          brand: tenant.brand.name,
          action: `${url.pathname}${url.search}`,
        }),
        200,
        NO_STORE,
      );
    }
  }

  if (session) {
    // Ending the browser session also revokes every refresh token minted from it.
    await tenant.db
      .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE sid = ? AND revoked_at IS NULL")
      .bind(nowSeconds(), session.sessionId)
      .run();
  }
  await destroySession(c, tenant.db);
  if (session) {
    logEvent("info", "logout", { user_id: session.user.id });
    await writeAudit(tenant.db, {
      actorUserId: session.user.id,
      action: "logout",
      target: session.sessionId,
      ip: clientIp(c) || null,
      meta: { method: c.req.method },
    });
  }

  let clientId = c.req.query("client_id") ?? "";
  const postLogoutRedirectUri = c.req.query("post_logout_redirect_uri") ?? "";
  const state = c.req.query("state") ?? "";
  if (!clientId && hint) {
    const aud = hint.payload.aud;
    if (typeof aud === "string") clientId = aud;
  }

  if (postLogoutRedirectUri) {
    const client = clientId ? await getAppByClientId(tenant.db, clientId) : null;
    const allowed = client ? parseJsonArray(client.post_logout_redirect_uris_json) : [];
    if (allowed.includes(postLogoutRedirectUri)) {
      const url = new URL(postLogoutRedirectUri);
      if (state) url.searchParams.set("state", state);
      return noStoreRedirect(c, url.toString());
    }
  }

  return c.html(
    messagePage({
      brand: tenant.brand.name,
      title: "Signed out",
      message: "You have been signed out of this identity provider.",
      href: "/",
      linkLabel: "Back to home",
    }),
    200,
    NO_STORE,
  );
};

// GET stays for OIDC RP-Initiated Logout (RPs redirect the browser here).
app.get("/logout", logoutHandler);
// POST is the CSRF-protected variant for forms rendered by this IdP itself.
app.post("/logout", sameOriginCsrf(), logoutHandler);

export default app;
