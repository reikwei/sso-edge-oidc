import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Context } from "hono";
import type { AppEnv, TenantContext } from "../types";
import { writeAudit } from "../core/audit";
import { hasPasswordCredentials } from "../core/credentials";
import { sameOriginCsrf } from "../core/csrf";
import {
  b64urlDecodeToString,
  b64urlEncodeString,
  newToken,
  pkceChallenge,
  sha256Hex,
  timingSafeEqual,
} from "../core/crypto";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { linkExternalIdentity, resolveExternalUser, type ExternalIdentity } from "../core/identity";
import { logEvent } from "../core/log";
import { clientIp, consumeRateLimit } from "../core/ratelimit";
import { createSession, getSession } from "../core/session";
import { normalizeEmail, nowSeconds, safeNext } from "../core/util";
import { githubConfig, googleConfig, googleOneTapConfig, telegramConfig } from "../providers/social/config";
import {
  exchangeGithubCode,
  fetchGithubIdentity,
  githubAuthorizeUrl,
} from "../providers/social/github";
import {
  exchangeGoogleCode,
  googleAuthorizeUrl,
  verifyGoogleIdToken,
} from "../providers/social/google";
import {
  exchangeTelegramCode,
  telegramAuthorizeUrl,
  verifyTelegramIdToken,
  verifyTelegramInitData,
} from "../providers/social/telegram";
import { emitWebhook } from "../core/webhook";
import { miniappConfirmPage, messagePage } from "../views/pages";

const app = new Hono<AppEnv>();
const NO_STORE = NO_STORE_HEADERS;

const SOCIAL_COOKIE = "eo_social_state";
const SOCIAL_STATE_TTL_SECONDS = 600;
// Both start endpoints insert a social_states row; cap per-IP writes while
// still leaving normal interactive use unaffected.
const SOCIAL_START_RATE_LIMIT = { limit: 60, windowSeconds: 60 };

type SocialProvider = "google" | "github" | "telegram" | "telegram-miniapp" | "google-one-tap";
type SocialMode = "login" | "bind";

interface SocialState {
  state: string;
  provider: SocialProvider;
  next: string;
  nonce: string;
  verifier: string;
  createdAt: number;
  /** "bind" links the provider to the currently signed-in user (`userId`). */
  mode?: SocialMode;
  userId?: string;
}

function isSecureRequest(c: Context<AppEnv>): boolean {
  return new URL(c.req.url).protocol === "https:";
}

function writeStateCookie(c: Context<AppEnv>, state: SocialState): void {
  setCookie(c, SOCIAL_COOKIE, b64urlEncodeString(JSON.stringify(state)), {
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
    path: "/",
    maxAge: SOCIAL_STATE_TTL_SECONDS,
  });
}

function readStateCookie(c: Context<AppEnv>): SocialState | null {
  const raw = getCookie(c, SOCIAL_COOKIE);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(b64urlDecodeToString(raw)) as Partial<SocialState>;
    if (
      typeof parsed.state !== "string" ||
      (parsed.provider !== "google" &&
        parsed.provider !== "github" &&
        parsed.provider !== "telegram" &&
        parsed.provider !== "telegram-miniapp" &&
        parsed.provider !== "google-one-tap") ||
      typeof parsed.next !== "string" ||
      typeof parsed.nonce !== "string" ||
      typeof parsed.verifier !== "string" ||
      typeof parsed.createdAt !== "number" ||
      (parsed.mode !== undefined && parsed.mode !== "login" && parsed.mode !== "bind") ||
      (parsed.mode === "bind" && (typeof parsed.userId !== "string" || !parsed.userId))
    ) {
      return null;
    }
    return { ...(parsed as SocialState), mode: parsed.mode ?? "login" };
  } catch {
    return null;
  }
}

function clearStateCookie(c: Context<AppEnv>): void {
  deleteCookie(c, SOCIAL_COOKIE, {
    path: "/",
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
  });
}

function signInFailed(c: Context<AppEnv>, message: string): Response {
  return c.html(
    messagePage({
      brand: c.get("tenant").brand.name,
      title: "Sign-in failed",
      message,
      href: "/login",
      linkLabel: "Back to sign in",
    }),
    400,
    NO_STORE,
  );
}

async function completeSocialLogin(
  c: Context<AppEnv>,
  tenant: TenantContext,
  identity: {
    provider: string;
    providerUserId: string;
    email: string | null;
    emailVerified: boolean;
    name: string | null;
    picture: string | null;
  },
  next: string,
  options: { method?: string } = {},
): Promise<Response> {
  const user = await resolveExternalUser(tenant.db, identity);
  if (!user) {
    return c.html(
      messagePage({
        brand: tenant.brand.name,
        title: "Account disabled",
        message: "This account has been disabled. Please contact the administrator.",
      }),
      403,
      NO_STORE,
    );
  }
  await createSession(c, tenant.db, user.id);
  const meta = { provider: identity.provider, ...(options.method ? { method: options.method } : {}) };
  logEvent("info", "login_success", { user_id: user.id, provider: identity.provider, ...(options.method ? { method: options.method } : {}) });
  await writeAudit(tenant.db, {
    actorUserId: user.id,
    action: "login_success",
    target: `provider:${identity.provider}`,
    ip: clientIp(c) || null,
    meta,
  });
  await emitWebhook(c, "user.login", { user_id: user.id, provider: identity.provider, ...(options.method ? { method: options.method } : {}) });
  if (!hasPasswordCredentials(user)) {
    const params = new URLSearchParams();
    params.set("next", safeNext(next));
    params.set("notice", "social");
    return noStoreRedirect(c, `/account/setup?${params.toString()}`);
  }
  return noStoreRedirect(c, safeNext(next));
}

function accountActionFailed(c: Context<AppEnv>, message: string, status: 400 | 404 = 400): Response {
  return c.html(
    messagePage({
      brand: c.get("tenant").brand.name,
      title: "Could not update account",
      message,
      href: "/account",
      linkLabel: "Back to account",
    }),
    status,
    NO_STORE,
  );
}

async function completeBind(
  c: Context<AppEnv>,
  tenant: TenantContext,
  saved: SocialState,
  identity: ExternalIdentity,
): Promise<Response> {
  const session = await getSession(c, tenant.db);
  if (!session || !saved.userId || session.user.id !== saved.userId) {
    logEvent("warn", "identity_link_rejected", { provider: identity.provider, reason: "session" });
    return accountActionFailed(c, "Your session changed before the sign-in method could be linked. Please try again.");
  }
  const result = await linkExternalIdentity(tenant.db, session.user, identity);
  if (result === "bound_to_other_user" || result === "email_in_use") {
    logEvent("warn", "identity_link_rejected", {
      user_id: session.user.id,
      provider: identity.provider,
      reason: result,
    });
    await writeAudit(tenant.db, {
      actorUserId: session.user.id,
      action: "identity_link_failed",
      target: `provider:${identity.provider}`,
      ip: clientIp(c) || null,
      meta: { provider: identity.provider, reason: result },
    });
    return noStoreRedirect(c, `/account?error=${result}`);
  }
  if (result === "linked") {
    logEvent("info", "identity_linked", { user_id: session.user.id, provider: identity.provider });
    await writeAudit(tenant.db, {
      actorUserId: session.user.id,
      action: "identity_linked",
      target: `provider:${identity.provider}`,
      ip: clientIp(c) || null,
      meta: { provider: identity.provider },
    });
    return noStoreRedirect(c, "/account?notice=linked");
  }
  return noStoreRedirect(c, "/account?notice=already_linked");
}

// ---------------------------------------------------------------------------
// Self-service account linking: /account/linked/:provider/start
// ---------------------------------------------------------------------------

app.get("/account/linked/:provider/start", async (c) => {
  const provider = c.req.param("provider");
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account")}`);

  if (provider === "google") {
    const config = googleConfig(c.env);
    if (!config) return accountActionFailed(c, "Google sign-in is not configured on this identity provider.");
    const state = newToken(24);
    const nonce = newToken(16);
    const verifier = newToken(32);
    writeStateCookie(c, {
      state,
      provider: "google",
      next: "/account",
      nonce,
      verifier,
      createdAt: nowSeconds(),
      mode: "bind",
      userId: session.user.id,
    });
    const redirectUri = `${tenant.issuer}/auth/google/callback`;
    const codeChallenge = await pkceChallenge(verifier);
    return noStoreRedirect(c, googleAuthorizeUrl(config, { redirectUri, state, nonce, codeChallenge }));
  }

  if (provider === "github") {
    const config = githubConfig(c.env);
    if (!config) return accountActionFailed(c, "GitHub sign-in is not configured on this identity provider.");
    const state = newToken(24);
    writeStateCookie(c, {
      state,
      provider: "github",
      next: "/account",
      nonce: "",
      verifier: "",
      createdAt: nowSeconds(),
      mode: "bind",
      userId: session.user.id,
    });
    const redirectUri = `${tenant.issuer}/auth/github/callback`;
    return noStoreRedirect(c, githubAuthorizeUrl(config, { redirectUri, state }));
  }

  if (provider === "telegram") {
    const config = telegramConfig(c.env);
    if (!config) return accountActionFailed(c, "Telegram sign-in is not configured on this identity provider.");
    const state = newToken(24);
    const codeVerifier = newToken(32);
    const codeChallenge = await pkceChallenge(codeVerifier);
    writeStateCookie(c, {
      state,
      provider: "telegram",
      next: "/account",
      nonce: "",
      verifier: codeVerifier,
      createdAt: nowSeconds(),
      mode: "bind",
      userId: session.user.id,
    });
    const redirectUri = `${tenant.issuer}/auth/telegram/callback`;
    return noStoreRedirect(
      c,
      telegramAuthorizeUrl(config, { origin: tenant.issuer, redirectUri, state, codeChallenge }),
    );
  }

  return accountActionFailed(c, "Unsupported sign-in provider.", 404);
});

// ---------------------------------------------------------------------------
// Google One Tap: start returns { state, client_id, login_uri } bound to an
// HttpOnly cookie + server-side single-use social_states row; the POST
// verifies the Google credential and consumes the state (same-origin CSRF).
// ---------------------------------------------------------------------------

app.get("/auth/google/one-tap/start", async (c) => {
  const config = googleOneTapConfig(c.env);
  if (!config) return signInFailed(c, "Google One Tap is not configured on this identity provider.");
  const tenant = c.get("tenant");
  const next = safeNext(c.req.query("next"));
  const state = newToken(24);
  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const limit = await consumeRateLimit(
      tenant.db,
      `social:one-tap:start:ip:${ip}`,
      SOCIAL_START_RATE_LIMIT,
      now,
    );
    if (!limit.allowed) {
      return c.json(
        { error: "temporarily_unavailable", error_description: "Too many requests" },
        429,
        { ...NO_STORE, "retry-after": String(limit.retryAfterSeconds) },
      );
    }
  }
  await tenant.db
    .prepare("INSERT INTO social_states (state_hash, provider, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256Hex(state), "google-one-tap", now + SOCIAL_STATE_TTL_SECONDS, now)
    .run();
  writeStateCookie(c, {
    state,
    provider: "google-one-tap",
    next,
    nonce: "",
    verifier: "",
    createdAt: now,
    mode: "login",
  });
  return c.json(
    {
      state,
      next,
      client_id: config.clientId,
      login_uri: `${tenant.issuer}/auth/google/one-tap`,
    },
    200,
    NO_STORE,
  );
});

app.post("/auth/google/one-tap", sameOriginCsrf(), async (c) => {
  const config = googleOneTapConfig(c.env);
  if (!config) return signInFailed(c, "Google One Tap is not configured on this identity provider.");
  const tenant = c.get("tenant");
  let credential = "";
  let stateValue = "";
  try {
    if ((c.req.header("content-type") ?? "").toLowerCase().includes("application/json")) {
      const body = await c.req.json<Record<string, unknown>>();
      credential = typeof body["credential"] === "string" ? body["credential"] : "";
      stateValue = typeof body["state"] === "string" ? body["state"] : "";
    } else {
      const body = await c.req.parseBody();
      credential = typeof body["credential"] === "string" ? body["credential"] : "";
      stateValue = typeof body["state"] === "string" ? body["state"] : "";
    }
  } catch {
    credential = "";
    stateValue = "";
  }

  const saved = readStateCookie(c);
  clearStateCookie(c);
  const fresh = saved ? nowSeconds() - saved.createdAt <= SOCIAL_STATE_TTL_SECONDS : false;
  if (
    !saved ||
    saved.provider !== "google-one-tap" ||
    saved.mode === "bind" ||
    !fresh ||
    !stateValue ||
    !timingSafeEqual(saved.state, stateValue)
  ) {
    logEvent("warn", "social_state_rejected", { provider: "google-one-tap" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please try again.");
  }
  const consumed = await tenant.db
    .prepare("DELETE FROM social_states WHERE state_hash = ? AND provider = 'google-one-tap' AND expires_at > ?")
    .bind(await sha256Hex(stateValue), nowSeconds())
    .run();
  if ((consumed.meta.changes ?? 0) !== 1) {
    logEvent("warn", "social_state_rejected", { provider: "google-one-tap" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please try again.");
  }
  if (!credential || credential.length > 8192) {
    logEvent("warn", "social_identity_rejected", { provider: "google", reason: "one_tap_credential" });
    return signInFailed(c, "Google One Tap returned an identity that could not be verified.");
  }

  try {
    const profile = await verifyGoogleIdToken(credential, { clientId: config.clientId });
    if (!profile) {
      logEvent("warn", "social_identity_rejected", { provider: "google", reason: "one_tap_token" });
      return signInFailed(c, "Google One Tap returned an identity that could not be verified.");
    }
    return await completeSocialLogin(
      c,
      tenant,
      {
        provider: "google",
        providerUserId: profile.providerUserId,
        email: normalizeEmail(profile.email),
        emailVerified: true,
        name: profile.name,
        picture: profile.picture,
      },
      saved.next,
      { method: "one_tap" },
    );
  } catch (error) {
    logEvent("error", "social_login_failed", {
      provider: "google-one-tap",
      message: error instanceof Error ? error.message : String(error),
    });
    return signInFailed(c, "Sign in with Google failed. Please try again.");
  }
});

// ---------------------------------------------------------------------------
// Google (OIDC authorization code + PKCE, id_token nonce/aud/email_verified)
// ---------------------------------------------------------------------------

app.get("/auth/google/start", async (c) => {
  const config = googleConfig(c.env);
  if (!config) return signInFailed(c, "Google sign-in is not configured on this identity provider.");
  const state = newToken(24);
  const nonce = newToken(16);
  const verifier = newToken(32);
  const next = safeNext(c.req.query("next"));
  writeStateCookie(c, { state, provider: "google", next, nonce, verifier, createdAt: nowSeconds() });
  const redirectUri = `${c.get("tenant").issuer}/auth/google/callback`;
  const codeChallenge = await pkceChallenge(verifier);
  return noStoreRedirect(c, googleAuthorizeUrl(config, { redirectUri, state, nonce, codeChallenge }));
});

app.get("/auth/google/callback", async (c) => {
  const config = googleConfig(c.env);
  if (!config) return signInFailed(c, "Google sign-in is not configured on this identity provider.");
  const tenant = c.get("tenant");
  const saved = readStateCookie(c);
  clearStateCookie(c);

  const returnedState = c.req.query("state") ?? "";
  const code = c.req.query("code") ?? "";
  const fresh = saved ? nowSeconds() - saved.createdAt <= SOCIAL_STATE_TTL_SECONDS : false;
  if (
    !saved ||
    saved.provider !== "google" ||
    !fresh ||
    !returnedState ||
    !timingSafeEqual(saved.state, returnedState)
  ) {
    logEvent("warn", "social_state_rejected", { provider: "google" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please try again.");
  }
  if (!code) return signInFailed(c, "Google did not return an authorization code. Please try again.");

  try {
    const redirectUri = `${tenant.issuer}/auth/google/callback`;
    const idToken = await exchangeGoogleCode(config, {
      code,
      redirectUri,
      codeVerifier: saved.verifier,
    });
    const profile = await verifyGoogleIdToken(idToken, {
      clientId: config.clientId,
      nonce: saved.nonce,
    });
    if (!profile) {
      logEvent("warn", "social_identity_rejected", { provider: "google", reason: "id_token" });
      return signInFailed(c, "Google returned an identity that could not be verified.");
    }
    const identity: ExternalIdentity = {
      provider: "google",
      providerUserId: profile.providerUserId,
      email: normalizeEmail(profile.email),
      emailVerified: true,
      name: profile.name,
      picture: profile.picture,
    };
    if (saved.mode === "bind") return await completeBind(c, tenant, saved, identity);
    return await completeSocialLogin(c, tenant, identity, saved.next);
  } catch (error) {
    logEvent("error", "social_login_failed", {
      provider: "google",
      message: error instanceof Error ? error.message : String(error),
    });
    return signInFailed(c, "Sign-in with Google failed. Please try again.");
  }
});

// ---------------------------------------------------------------------------
// GitHub (OAuth 2.0; verified email comes from /user/emails)
// ---------------------------------------------------------------------------

app.get("/auth/github/start", (c) => {
  const config = githubConfig(c.env);
  if (!config) return signInFailed(c, "GitHub sign-in is not configured on this identity provider.");
  const state = newToken(24);
  const next = safeNext(c.req.query("next"));
  writeStateCookie(c, {
    state,
    provider: "github",
    next,
    nonce: "",
    verifier: "",
    createdAt: nowSeconds(),
  });
  const redirectUri = `${c.get("tenant").issuer}/auth/github/callback`;
  return noStoreRedirect(c, githubAuthorizeUrl(config, { redirectUri, state }));
});

app.get("/auth/github/callback", async (c) => {
  const config = githubConfig(c.env);
  if (!config) return signInFailed(c, "GitHub sign-in is not configured on this identity provider.");
  const tenant = c.get("tenant");
  const saved = readStateCookie(c);
  clearStateCookie(c);

  const returnedState = c.req.query("state") ?? "";
  const code = c.req.query("code") ?? "";
  const fresh = saved ? nowSeconds() - saved.createdAt <= SOCIAL_STATE_TTL_SECONDS : false;
  if (
    !saved ||
    saved.provider !== "github" ||
    !fresh ||
    !returnedState ||
    !timingSafeEqual(saved.state, returnedState)
  ) {
    logEvent("warn", "social_state_rejected", { provider: "github" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please try again.");
  }
  if (!code) return signInFailed(c, "GitHub did not return an authorization code. Please try again.");

  try {
    const redirectUri = `${tenant.issuer}/auth/github/callback`;
    const accessToken = await exchangeGithubCode(config, { code, redirectUri });
    const identity = await fetchGithubIdentity(accessToken);
    const external: ExternalIdentity = {
      provider: "github",
      providerUserId: identity.providerUserId,
      email: identity.email ? normalizeEmail(identity.email) : null,
      emailVerified: identity.emailVerified,
      name: identity.name,
      picture: identity.picture,
    };
    if (saved.mode === "bind") return await completeBind(c, tenant, saved, external);
    return await completeSocialLogin(c, tenant, external, saved.next);
  } catch (error) {
    logEvent("error", "social_login_failed", {
      provider: "github",
      message: error instanceof Error ? error.message : String(error),
    });
    return signInFailed(c, "Sign-in with GitHub failed. Please try again.");
  }
});

// ---------------------------------------------------------------------------
// Telegram: redirect login (oauth.telegram.org) and Mini App initData
// ---------------------------------------------------------------------------

app.get("/auth/telegram/start", async (c) => {
  const config = telegramConfig(c.env);
  if (!config) {
    return signInFailed(c, "Telegram sign-in is not configured on this identity provider.");
  }
  const state = newToken(24);
  const codeVerifier = newToken(32);
  const codeChallenge = await pkceChallenge(codeVerifier);
  const next = safeNext(c.req.query("next"));
  writeStateCookie(c, {
    state,
    provider: "telegram",
    next,
    nonce: "",
    verifier: codeVerifier,
    createdAt: nowSeconds(),
  });
  const issuer = c.get("tenant").issuer;
  const redirectUri = `${issuer}/auth/telegram/callback`;
  return noStoreRedirect(
    c,
    telegramAuthorizeUrl(config, { origin: issuer, redirectUri, state, codeChallenge }),
  );
});

app.get("/auth/telegram/callback", async (c) => {
  const config = telegramConfig(c.env);
  if (!config) {
    return signInFailed(c, "Telegram sign-in is not configured on this identity provider.");
  }
  const tenant = c.get("tenant");
  const saved = readStateCookie(c);
  clearStateCookie(c);
  if (
    !saved ||
    saved.provider !== "telegram" ||
    nowSeconds() - saved.createdAt > SOCIAL_STATE_TTL_SECONDS
  ) {
    logEvent("warn", "social_state_rejected", { provider: "telegram" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please try again.");
  }
  const callbackParams = new URL(c.req.url).searchParams;
  const returnedState = callbackParams.get("state") ?? "";
  const code = callbackParams.get("code") ?? "";
  const providerError = callbackParams.get("error") ?? "";
  if (
    providerError ||
    !code ||
    !returnedState ||
    !saved.verifier ||
    !timingSafeEqual(saved.state, returnedState)
  ) {
    logEvent("warn", "social_identity_rejected", {
      provider: "telegram",
      reason: providerError ? "provider_error" : !code ? "missing_code" : "state",
    });
    return signInFailed(c, "Telegram returned an identity that could not be verified.");
  }
  let profile: Awaited<ReturnType<typeof verifyTelegramIdToken>> = null;
  try {
    const idToken = await exchangeTelegramCode(config, {
      code,
      redirectUri: `${tenant.issuer}/auth/telegram/callback`,
      codeVerifier: saved.verifier,
    });
    profile = await verifyTelegramIdToken(idToken, { clientId: config.clientId });
  } catch (error) {
    logEvent("warn", "social_identity_rejected", {
      provider: "telegram",
      reason: "token_exchange",
      message: error instanceof Error ? error.message : String(error),
    });
    return signInFailed(c, "Telegram sign-in failed. Please try again.");
  }
  if (!profile) {
    logEvent("warn", "social_identity_rejected", { provider: "telegram", reason: "id_token" });
    return signInFailed(c, "Telegram returned an identity that could not be verified.");
  }
  const identity: ExternalIdentity = {
    provider: "telegram",
    providerUserId: profile.providerUserId,
    // Telegram never provides an email address, so it can never auto-merge.
    email: null,
    emailVerified: false,
    name: profile.name,
    picture: profile.picture,
  };
  if (saved.mode === "bind") return await completeBind(c, tenant, saved, identity);
  return await completeSocialLogin(c, tenant, identity, saved.next);
});

// Mini App: the app first opens the start URL in the Telegram webview, which
// sets a browser-bound state cookie and renders a same-origin confirmation
// form. The POST then checks that cookie (CSRF) and re-verifies the HMAC.
app.get("/auth/telegram/miniapp/start", async (c) => {
  const config = telegramConfig(c.env);
  if (!config || !config.botToken) {
    return signInFailed(c, "Telegram sign-in is not configured on this identity provider.");
  }
  const tenant = c.get("tenant");
  const initData = c.req.query("init_data") ?? "";
  const next = safeNext(c.req.query("next"));
  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const limit = await consumeRateLimit(
      tenant.db,
      `social:miniapp:start:ip:${ip}`,
      SOCIAL_START_RATE_LIMIT,
      now,
    );
    if (!limit.allowed) {
      return c.json(
        { error: "temporarily_unavailable", error_description: "Too many requests" },
        429,
        { ...NO_STORE, "retry-after": String(limit.retryAfterSeconds) },
      );
    }
  }
  const profile = await verifyTelegramInitData(initData, config.botToken);
  if (!profile) {
    logEvent("warn", "social_identity_rejected", { provider: "telegram", reason: "init_data" });
    return signInFailed(c, "Telegram Mini App data could not be verified. Please reopen the app.");
  }
  const state = newToken(24);
  // Server-side single-use record (in addition to the browser-bound cookie).
  await tenant.db
    .prepare("INSERT INTO social_states (state_hash, provider, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256Hex(state), "telegram-miniapp", now + SOCIAL_STATE_TTL_SECONDS, now)
    .run();
  writeStateCookie(c, {
    state,
    provider: "telegram-miniapp",
    next,
    nonce: "",
    verifier: "",
    createdAt: now,
  });
  return c.html(
    miniappConfirmPage({
      brand: tenant.brand.name,
      providerName: profile.name ?? "Telegram user",
      next,
      initData,
      state,
    }),
    200,
    NO_STORE,
  );
});

app.post("/auth/telegram/miniapp", sameOriginCsrf(), async (c) => {
  const config = telegramConfig(c.env);
  if (!config || !config.botToken) {
    return signInFailed(c, "Telegram sign-in is not configured on this identity provider.");
  }
  const tenant = c.get("tenant");
  const body = await c.req.parseBody();
  const initData = typeof body["init_data"] === "string" ? body["init_data"] : "";
  const stateValue = typeof body["state"] === "string" ? body["state"] : "";

  const saved = readStateCookie(c);
  clearStateCookie(c);
  const fresh = saved ? nowSeconds() - saved.createdAt <= SOCIAL_STATE_TTL_SECONDS : false;
  if (
    !saved ||
    saved.provider !== "telegram-miniapp" ||
    !fresh ||
    !stateValue ||
    !timingSafeEqual(saved.state, stateValue)
  ) {
    logEvent("warn", "social_state_rejected", { provider: "telegram" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please reopen the app.");
  }

  // Single-use state: only one request can consume the stored record.
  const consumed = await tenant.db
    .prepare("DELETE FROM social_states WHERE state_hash = ? AND provider = 'telegram-miniapp' AND expires_at > ?")
    .bind(await sha256Hex(stateValue), nowSeconds())
    .run();
  if ((consumed.meta.changes ?? 0) !== 1) {
    logEvent("warn", "social_state_rejected", { provider: "telegram" });
    return signInFailed(c, "The sign-in request expired or could not be verified. Please reopen the app.");
  }

  const profile = await verifyTelegramInitData(initData, config.botToken);
  if (!profile) {
    logEvent("warn", "social_identity_rejected", { provider: "telegram", reason: "init_data" });
    return signInFailed(c, "Telegram Mini App data could not be verified. Please reopen the app.");
  }
  return await completeSocialLogin(
    c,
    tenant,
    {
      provider: "telegram",
      providerUserId: profile.providerUserId,
      email: null,
      emailVerified: false,
      name: profile.name,
      picture: profile.picture,
    },
    safeNext(saved.next),
  );
});

export default app;
