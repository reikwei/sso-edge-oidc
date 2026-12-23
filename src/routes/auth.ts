import { Hono } from "hono";
import type { Context } from "hono";
import type { AppEnv, OtpRow, TenantContext, UserRow } from "../types";
import { findOrCreateUserByEmail } from "../core/db";
import {
  hmacSha256Hex,
  hashPassword,
  newOtpCode,
  newToken,
  sha256Bytes,
  timingSafeEqual,
  verifyPassword,
} from "../core/crypto";
import {
  hasPasswordCredentials,
  isValidPassword,
  isValidUsername,
  normalizeUsername,
} from "../core/credentials";
import { writeAudit } from "../core/audit";
import { sameOriginCsrf } from "../core/csrf";
import { renderOtpEmail } from "../core/email-templates";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { logEvent, maskEmail } from "../core/log";
import { clientIp, consumeRateLimit, type RateLimitRule } from "../core/ratelimit";
import { createSession, getSession, getSessionUser, revokeUserSessions } from "../core/session";
import {
  turnstileConfig,
  turnstileEnabled,
  turnstileMisconfigured,
  verifyTurnstile,
} from "../core/turnstile";
import { isValidEmail, normalizeEmail, nowSeconds, safeNext } from "../core/util";
import { sendMail } from "../providers/mail";
import { socialProviders } from "../providers/social/config";
import { emitWebhook } from "../core/webhook";
import {
  bindEmailPage,
  bindEmailVerifyPage,
  forgotPasswordPage,
  homePage,
  loginPage,
  messagePage,
  passwordLoginPage,
  privacyPage,
  registerPage,
  resetPasswordVerifyPage,
  termsPage,
  verifyPage,
  type LoginProviderLink,
  type TurnstileWidgetOptions,
} from "../views/pages";

const app = new Hono<AppEnv>();

const OTP_TTL_SECONDS = 600;
const OTP_RESEND_COOLDOWN_SECONDS = 60;
const OTP_MAX_ATTEMPTS = 5;
// One message for every failure reason: avoids leaking whether an OTP exists.
const INVALID_OTP_MESSAGE = "验证码无效或已过期，请重新获取验证码。";
const INVALID_CREDENTIALS_MESSAGE = "邮箱/用户名或密码错误。";
const TURNSTILE_UNAVAILABLE_MESSAGE = "人机验证暂时不可用，请稍后再试。";
const TURNSTILE_FAILED_MESSAGE = "人机验证失败或已过期，请重新完成验证后再试。";

// Fixed-window limits (see src/core/ratelimit.ts). The IP rule only fires
// behind Cloudflare (`cf-ray` present); the per-email rules always apply.
const OTP_REQUEST_IP_RULE: RateLimitRule = { limit: 10, windowSeconds: 3600 };
const OTP_REQUEST_EMAIL_RULE: RateLimitRule = { limit: 5, windowSeconds: 3600 };
const OTP_VERIFY_IP_RULE: RateLimitRule = { limit: 60, windowSeconds: 3600 };
const OTP_VERIFY_EMAIL_RULE: RateLimitRule = { limit: 20, windowSeconds: 3600 };
const PASSWORD_LOGIN_IP_RULE: RateLimitRule = { limit: 20, windowSeconds: 900 };
const PASSWORD_LOGIN_IDENTIFIER_RULE: RateLimitRule = { limit: 10, windowSeconds: 900 };

// A valid-format hash used to burn the same PBKDF2 work when the account does
// not exist or has no password, reducing credential timing enumeration.
const DUMMY_PASSWORD_HASH =
  "pbkdf2-sha256$100000$MDEyMzQ1Njc4OWFiY2RlZg$7Bf1-6NFmZCFibd_zr3qJXK4DtuquJqnicdvDBz9T-g";

const NO_STORE = NO_STORE_HEADERS;

type OtpPurpose = "login" | "reset" | "bind_email";

/**
 * Peppers the 6-digit OTP hash with a key derived from the signing key, so a
 * leaked D1 snapshot cannot be brute-forced offline without the worker secret.
 * The purpose is part of the input so reset codes cannot verify at login.
 */
async function hashOtpCode(
  tenant: TenantContext,
  email: string,
  code: string,
  purpose: OtpPurpose,
): Promise<string> {
  const secret = tenant.signing.active.privateJwk.d ?? "";
  const key = await sha256Bytes(`edge-oidc:otp-pepper:${secret}`);
  return hmacSha256Hex(key, `${purpose}:${email}:${code}`);
}

function tooManyRequests(c: Context<AppEnv>, brand: string, retryAfterSeconds: number): Response {
  const minutes = Math.max(1, Math.ceil(retryAfterSeconds / 60));
  return c.html(
    messagePage({
      brand,
      title: "请求过于频繁",
      message: `请求过于频繁，请大约 ${minutes} 分钟后重试。`,
      href: "/login",
      linkLabel: "返回登录",
    }),
    429,
    { ...NO_STORE, "retry-after": String(retryAfterSeconds) },
  );
}

function field(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  return typeof value === "string" ? value : "";
}

function verifyUrl(email: string, next: string, notice?: string, mode?: "login" | "register"): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  if (notice) params.set("notice", notice);
  if (mode === "register") params.set("mode", "register");
  return `/login/verify?${params.toString()}`;
}

function loginRetryHref(next: string, email?: string): string {
  const params = new URLSearchParams();
  params.set("next", next);
  if (email) params.set("email", email);
  return `/login?${params.toString()}`;
}

function passwordLoginRetryHref(next: string, identifier?: string): string {
  const params = new URLSearchParams();
  params.set("next", next);
  if (identifier) params.set("identifier", identifier);
  return `/login/password?${params.toString()}`;
}

function registerRetryHref(next: string, email?: string): string {
  const params = new URLSearchParams();
  params.set("next", next);
  if (email) params.set("email", email);
  return `/register?${params.toString()}`;
}

function forgotRetryHref(next: string, email?: string): string {
  const params = new URLSearchParams();
  params.set("next", next);
  if (email) params.set("email", email);
  return `/forgot-password?${params.toString()}`;
}

function resetVerifyUrl(email: string, next: string, notice?: string): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  if (notice) params.set("notice", notice);
  return `/forgot-password/verify?${params.toString()}`;
}

function resetVerifyRetryHref(email: string, next: string): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  return `/forgot-password/verify?${params.toString()}`;
}

function bindEmailRetryHref(next: string, email?: string): string {
  const params = new URLSearchParams();
  params.set("next", next);
  if (email) params.set("email", email);
  return `/account/email?${params.toString()}`;
}

function bindEmailVerifyUrl(email: string, next: string, notice?: string): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  if (notice) params.set("notice", notice);
  return `/account/email/verify?${params.toString()}`;
}

function bindEmailVerifyRetryHref(email: string, next: string): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  return `/account/email/verify?${params.toString()}`;
}

function verifyRetryHref(email: string, next: string, mode?: "login" | "register"): string {
  const params = new URLSearchParams();
  params.set("email", email);
  params.set("next", next);
  if (mode === "register") params.set("mode", "register");
  return `/login/verify?${params.toString()}`;
}

function turnstileWidgetFor(c: Context<AppEnv>, retryHref: string): TurnstileWidgetOptions | undefined {
  const config = turnstileConfig(c.env);
  return config ? { siteKey: config.siteKey, retryHref } : undefined;
}

/** Returns ok when Turnstile is disabled or the token passes siteverify. */
async function checkTurnstile(
  c: Context<AppEnv>,
  token: string,
): Promise<{ ok: true } | { ok: false; unavailable: boolean }> {
  if (!turnstileEnabled(c.env)) return { ok: true };
  if (turnstileMisconfigured(c.env)) {
    logEvent("error", "turnstile_misconfigured", {});
    return { ok: false, unavailable: true };
  }
  const result = await verifyTurnstile(c.env, token, clientIp(c) || null);
  if (result.ok) return { ok: true };
  logEvent("warn", "turnstile_failed", {
    reason: result.reason,
    ...(result.codes && result.codes.length > 0 ? { codes: result.codes } : {}),
  });
  return { ok: false, unavailable: result.reason === "unavailable" };
}

function providerLinks(c: Context<AppEnv>, next: string): LoginProviderLink[] {
  return socialProviders(c.env).map((provider) => ({
    label: provider.label,
    href: `${provider.startPath}?next=${encodeURIComponent(next)}`,
  }));
}

function maskIdentifier(identifier: string): string {
  if (identifier.includes("@")) return maskEmail(identifier);
  if (identifier.length <= 2) return "***";
  return `${identifier.slice(0, 2)}***`;
}

async function auditLoginFailure(
  c: Context<AppEnv>,
  db: D1Database,
  email: string,
  reason: string,
  provider = "email",
): Promise<void> {
  await writeAudit(db, {
    action: "login_failed",
    target: maskEmail(email),
    ip: clientIp(c) || null,
    meta: { reason, provider },
  });
}

async function finishLogin(
  c: Context<AppEnv>,
  tenant: TenantContext,
  user: UserRow,
  provider: string,
  target: string,
  extraMeta: Record<string, unknown> = {},
): Promise<void> {
  await createSession(c, tenant.db, user.id);
  const meta = { provider, ...extraMeta };
  logEvent("info", "login_success", { user_id: user.id, provider, ...extraMeta });
  await writeAudit(tenant.db, {
    actorUserId: user.id,
    action: "login_success",
    target,
    ip: clientIp(c) || null,
    meta,
  });
  await emitWebhook(c, "user.login", { user_id: user.id, provider });
}

async function issueOtpCode(
  c: Context<AppEnv>,
  tenant: TenantContext,
  email: string,
  purpose: OtpPurpose,
  emailPurpose: "login" | "register" | "reset" | "bind" = purpose === "reset" ? "reset" : "login",
): Promise<"ok" | "cooldown" | "mail_failed"> {
  const now = nowSeconds();
  const existing = await tenant.db
    .prepare("SELECT purpose, created_at FROM email_otps WHERE email = ?")
    .bind(email)
    .first<{ purpose: string; created_at: number }>();
  if (
    existing &&
    (existing.purpose || "login") === purpose &&
    existing.created_at + OTP_RESEND_COOLDOWN_SECONDS > now
  ) {
    return "cooldown";
  }

  const code = newOtpCode(6);
  const codeHash = await hashOtpCode(tenant, email, code, purpose);
  await tenant.db
    .prepare(
      `INSERT INTO email_otps (email, code_hash, attempts, expires_at, created_at, purpose)
       VALUES (?, ?, 0, ?, ?, ?)
       ON CONFLICT (email) DO UPDATE SET
         code_hash = excluded.code_hash,
         attempts = 0,
         expires_at = excluded.expires_at,
         created_at = excluded.created_at,
         purpose = excluded.purpose`,
    )
    .bind(email, codeHash, now + OTP_TTL_SECONDS, now, purpose)
    .run();

  const content = renderOtpEmail({
    brand: tenant.brand.name,
    code,
    expiresMinutes: OTP_TTL_SECONDS / 60,
    issuer: tenant.issuer,
    purpose: emailPurpose,
  });
  try {
    await sendMail(c.env, {
      to: email,
      subject: content.subject,
      html: content.html,
      text: content.text,
    });
  } catch (error) {
    logEvent("error", "mail_send_failed", {
      email: maskEmail(email),
      message: error instanceof Error ? error.message : String(error),
    });
    await tenant.db
      .prepare("DELETE FROM email_otps WHERE email = ? AND code_hash = ?")
      .bind(email, codeHash)
      .run();
    return "mail_failed";
  }
  logEvent("info", "otp_sent", { email: maskEmail(email), purpose });
  return "ok";
}

type OtpConsumeResult =
  | { ok: true }
  | { ok: false; kind: "rate_limited"; retryAfterSeconds: number }
  | { ok: false; kind: "invalid"; reason: string };

async function consumeOtpCode(
  c: Context<AppEnv>,
  tenant: TenantContext,
  email: string,
  code: string,
  purpose: OtpPurpose,
  bucketPrefix: { ip: string; email: string },
): Promise<OtpConsumeResult> {
  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const ipLimit = await consumeRateLimit(
      tenant.db,
      `${bucketPrefix.ip}:${ip}`,
      OTP_VERIFY_IP_RULE,
      now,
    );
    if (!ipLimit.allowed) {
      logEvent("warn", "otp_verify_rate_limited", { scope: "ip", purpose });
      return { ok: false, kind: "rate_limited", retryAfterSeconds: ipLimit.retryAfterSeconds };
    }
  }
  const emailLimit = await consumeRateLimit(
    tenant.db,
    `${bucketPrefix.email}:${email}`,
    OTP_VERIFY_EMAIL_RULE,
    now,
  );
  if (!emailLimit.allowed) {
    logEvent("warn", "otp_verify_rate_limited", { scope: "email", purpose, email: maskEmail(email) });
    return { ok: false, kind: "rate_limited", retryAfterSeconds: emailLimit.retryAfterSeconds };
  }

  const otp = await tenant.db
    .prepare("SELECT * FROM email_otps WHERE email = ? AND expires_at > ? AND purpose = ?")
    .bind(email, now, purpose)
    .first<OtpRow>();
  if (!otp) {
    logEvent("info", "otp_verify_failed", { reason: "expired", purpose, email: maskEmail(email) });
    return { ok: false, kind: "invalid", reason: "expired" };
  }
  if (otp.attempts >= OTP_MAX_ATTEMPTS) {
    logEvent("warn", "otp_verify_failed", {
      reason: "too_many_attempts",
      purpose,
      email: maskEmail(email),
    });
    await tenant.db.prepare("DELETE FROM email_otps WHERE email = ?").bind(email).run();
    return { ok: false, kind: "invalid", reason: "too_many_attempts" };
  }

  const codeOk =
    /^\d{6}$/.test(code) &&
    timingSafeEqual(await hashOtpCode(tenant, email, code, purpose), otp.code_hash);
  if (!codeOk) {
    const results = await tenant.db.batch([
      tenant.db.prepare("UPDATE email_otps SET attempts = attempts + 1 WHERE email = ?").bind(email),
      tenant.db.prepare("SELECT attempts FROM email_otps WHERE email = ?").bind(email),
    ]);
    const row = (results[1]?.results?.[0] ?? null) as { attempts: number } | null;
    const attempts = row?.attempts ?? OTP_MAX_ATTEMPTS;
    logEvent("info", "otp_verify_failed", {
      reason: "incorrect",
      purpose,
      email: maskEmail(email),
      attempts,
    });
    if (attempts >= OTP_MAX_ATTEMPTS) {
      await tenant.db.prepare("DELETE FROM email_otps WHERE email = ?").bind(email).run();
    }
    return { ok: false, kind: "invalid", reason: "incorrect" };
  }

  const consumed = await tenant.db
    .prepare(
      "DELETE FROM email_otps WHERE email = ? AND code_hash = ? AND expires_at > ? AND purpose = ?",
    )
    .bind(email, otp.code_hash, now, purpose)
    .run();
  if ((consumed.meta.changes ?? 0) !== 1) {
    logEvent("info", "otp_verify_failed", {
      reason: "already_consumed",
      purpose,
      email: maskEmail(email),
    });
    return { ok: false, kind: "invalid", reason: "already_consumed" };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Home
// ---------------------------------------------------------------------------

app.get("/", async (c) => {
  const tenant = c.get("tenant");
  const user = await getSessionUser(c, tenant.db);
  return c.html(homePage({ brand: tenant.brand.name, issuer: tenant.issuer, user }), 200, NO_STORE);
});

app.get("/terms", (c) => {
  const tenant = c.get("tenant");
  return c.html(
    termsPage({ brand: tenant.brand.name, issuer: tenant.issuer }),
    200,
    NO_STORE,
  );
});

app.get("/privacy", (c) => {
  const tenant = c.get("tenant");
  return c.html(
    privacyPage({ brand: tenant.brand.name, issuer: tenant.issuer }),
    200,
    NO_STORE,
  );
});

// ---------------------------------------------------------------------------
// Login page: email/username + password, email OTP, social shortcuts
// ---------------------------------------------------------------------------

app.get("/login", async (c) => {
  const tenant = c.get("tenant");
  const next = safeNext(c.req.query("next"));
  const prompt = (c.req.query("prompt") ?? "").trim();
  const loginHint = normalizeEmail(c.req.query("login_hint") || c.req.query("email") || "");
  // `prompt=login` forces a fresh authentication even when a session exists.
  const user = prompt === "login" ? null : await getSessionUser(c, tenant.db);
  if (user) return noStoreRedirect(c, next);
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    loginPage({
      brand: tenant.brand.name,
      next,
      email: loginHint || undefined,
      providers: providerLinks(c, next),
      turnstile: turnstileWidgetFor(c, loginRetryHref(next, loginHint || undefined)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.get("/login/password", async (c) => {
  const tenant = c.get("tenant");
  const next = safeNext(c.req.query("next"));
  const user = await getSessionUser(c, tenant.db);
  if (user) return noStoreRedirect(c, next);
  const identifier = (c.req.query("identifier") ?? "").trim().slice(0, 256);
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    passwordLoginPage({
      brand: tenant.brand.name,
      next,
      identifier: identifier || undefined,
      turnstile: turnstileWidgetFor(c, passwordLoginRetryHref(next, identifier || undefined)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/auth/password/login", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const body = await c.req.parseBody();
  const rawIdentifier = field(body, "identifier").trim().slice(0, 256);
  const password = field(body, "password");
  const next = safeNext(field(body, "next"));
  const turnstileToken = field(body, "cf-turnstile-response");
  const identifier = rawIdentifier.includes("@")
    ? normalizeEmail(rawIdentifier)
    : normalizeUsername(rawIdentifier);

  const renderError = (message: string, status: 400 | 503 = 400): Response =>
    c.html(
      passwordLoginPage({
        brand,
        next,
        identifier: rawIdentifier,
        error: message,
        turnstile: turnstileWidgetFor(c, passwordLoginRetryHref(next, rawIdentifier || undefined)),
      }),
      status,
      NO_STORE,
    );

  if (!rawIdentifier || !password) {
    return renderError("请输入邮箱/用户名和密码。");
  }
  if (password.length > 128) {
    return renderError(INVALID_CREDENTIALS_MESSAGE);
  }

  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }

  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const ipLimit = await consumeRateLimit(
      tenant.db,
      `password:login:ip:${ip}`,
      PASSWORD_LOGIN_IP_RULE,
      now,
    );
    if (!ipLimit.allowed) {
      return tooManyRequests(c, brand, ipLimit.retryAfterSeconds);
    }
  }
  const idKey = identifier || rawIdentifier.toLowerCase();
  const idLimit = await consumeRateLimit(
    tenant.db,
    `password:login:id:${idKey}`,
    PASSWORD_LOGIN_IDENTIFIER_RULE,
    now,
  );
  if (!idLimit.allowed) {
    return tooManyRequests(c, brand, idLimit.retryAfterSeconds);
  }

  let user: UserRow | null = null;
  if (rawIdentifier.includes("@")) {
    if (isValidEmail(identifier)) {
      user = await tenant.db.prepare("SELECT * FROM users WHERE email = ?").bind(identifier).first<UserRow>();
    }
  } else if (isValidUsername(identifier)) {
    user = await tenant.db.prepare("SELECT * FROM users WHERE username = ?").bind(identifier).first<UserRow>();
  }

  const storedHash = user?.password_hash ?? DUMMY_PASSWORD_HASH;
  const passwordOk = await verifyPassword(password, storedHash);
  if (!user || user.status !== "active" || !user.password_hash || !passwordOk) {
    logEvent("info", "password_login_failed", {
      identifier: maskIdentifier(identifier || rawIdentifier),
      reason: !user ? "not_found" : user.status !== "active" ? "disabled" : !user.password_hash ? "no_password" : "bad_password",
    });
    await writeAudit(tenant.db, {
      action: "login_failed",
      target: maskIdentifier(identifier || rawIdentifier),
      ip: clientIp(c) || null,
      meta: { reason: "invalid_credentials", provider: "password" },
    });
    return renderError(INVALID_CREDENTIALS_MESSAGE);
  }

  await finishLogin(c, tenant, user, "password", maskIdentifier(identifier || rawIdentifier));
  return noStoreRedirect(c, next);
});

// ---------------------------------------------------------------------------
// Email OTP login / registration
// ---------------------------------------------------------------------------

async function handleOtpRequest(c: Context<AppEnv>, mode: "login" | "register"): Promise<Response> {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const turnstileToken = field(body, "cf-turnstile-response");

  const renderError = (message: string, status: 400 | 503): Response => {
    if (mode === "register") {
      return c.html(
        registerPage({
          brand,
          email,
          next,
          error: message,
          turnstile: turnstileWidgetFor(c, registerRetryHref(next, email || undefined)),
        }),
        status,
        NO_STORE,
      );
    }
    return c.html(
      loginPage({
        brand,
        email,
        next,
        error: message,
        providers: providerLinks(c, next),
        turnstile: turnstileWidgetFor(c, loginRetryHref(next, email || undefined)),
      }),
      status,
      NO_STORE,
    );
  };

  if (!isValidEmail(email)) {
    return renderError("请输入有效的邮箱地址。", 400);
  }

  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }

  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const ipLimit = await consumeRateLimit(tenant.db, `otp:req:ip:${ip}`, OTP_REQUEST_IP_RULE, now);
    if (!ipLimit.allowed) {
      logEvent("warn", "otp_request_rate_limited", { scope: "ip" });
      return tooManyRequests(c, brand, ipLimit.retryAfterSeconds);
    }
  }
  const emailLimit = await consumeRateLimit(
    tenant.db,
    `otp:req:email:${email}`,
    OTP_REQUEST_EMAIL_RULE,
    now,
  );
  if (!emailLimit.allowed) {
    logEvent("warn", "otp_request_rate_limited", { scope: "email", email: maskEmail(email) });
    return tooManyRequests(c, brand, emailLimit.retryAfterSeconds);
  }

  const outcome = await issueOtpCode(c, tenant, email, "login", mode === "register" ? "register" : "login");
  if (outcome === "cooldown") {
    return noStoreRedirect(c, verifyUrl(email, next, "cooldown", mode));
  }
  if (outcome === "mail_failed") {
    return c.html(
      messagePage({
        brand,
        title: "验证码发送失败",
        message: "暂时无法发送验证码邮件，请稍后再试。",
      }),
      502,
      NO_STORE,
    );
  }

  await writeAudit(tenant.db, {
    action: "login_code_requested",
    target: maskEmail(email),
    ip: clientIp(c) || null,
    meta: { provider: "email", mode },
  });

  return noStoreRedirect(c, verifyUrl(email, next, "sent", mode));
}

app.post("/auth/email/request", sameOriginCsrf(), (c) => handleOtpRequest(c, "login"));

app.get("/register", (c) => {
  const tenant = c.get("tenant");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    registerPage({
      brand: tenant.brand.name,
      email: email || undefined,
      next,
      turnstile: turnstileWidgetFor(c, registerRetryHref(next, email || undefined)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/auth/register/request", sameOriginCsrf(), (c) => handleOtpRequest(c, "register"));

app.get("/login/verify", (c) => {
  const tenant = c.get("tenant");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const noticeParam = c.req.query("notice");
  const notice = noticeParam === "sent" || noticeParam === "cooldown" ? noticeParam : undefined;
  const mode = c.req.query("mode") === "register" ? "register" : "login";
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    verifyPage({
      brand: tenant.brand.name,
      email,
      next,
      notice,
      mode,
      turnstile: turnstileWidgetFor(c, verifyRetryHref(email, next, mode)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/auth/email/verify", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const code = field(body, "code").replace(/\s+/g, "");
  const turnstileToken = field(body, "cf-turnstile-response");
  const mode = field(body, "mode") === "register" ? "register" : "login";

  const renderVerifyError = (message: string, status: 400 | 503): Response =>
    c.html(
      verifyPage({
        brand,
        email,
        next,
        mode,
        error: message,
        turnstile: turnstileWidgetFor(c, verifyRetryHref(email, next, mode)),
      }),
      status,
      NO_STORE,
    );

  if (!isValidEmail(email)) {
    return c.html(
      loginPage({
        brand,
        next,
        error: "请输入有效的邮箱地址。",
        providers: providerLinks(c, next),
        turnstile: turnstileWidgetFor(c, loginRetryHref(next)),
      }),
      400,
      NO_STORE,
    );
  }

  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderVerifyError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }

  const result = await consumeOtpCode(c, tenant, email, code, "login", {
    ip: "otp:verify:ip",
    email: "otp:verify:email",
  });
  if (!result.ok) {
    if (result.kind === "rate_limited") {
      return tooManyRequests(c, brand, result.retryAfterSeconds);
    }
    await auditLoginFailure(c, tenant.db, email, result.reason);
    return renderVerifyError(INVALID_OTP_MESSAGE, 400);
  }

  const user = await findOrCreateUserByEmail(tenant.db, email);
  if (!user) {
    return c.html(
      messagePage({
        brand,
        title: "账号已禁用",
        message: "该账号已被禁用，请联系管理员。",
      }),
      403,
      NO_STORE,
    );
  }

  await finishLogin(c, tenant, user, "email", maskEmail(email));

  if (mode === "register" && !hasPasswordCredentials(user)) {
    const params = new URLSearchParams();
    params.set("next", next);
    params.set("notice", "register");
    return noStoreRedirect(c, `/account/setup?${params.toString()}`);
  }
  return noStoreRedirect(c, next);
});

// ---------------------------------------------------------------------------
// Forgot password: email code -> new password -> auto sign-in
// ---------------------------------------------------------------------------

app.get("/forgot-password", (c) => {
  const tenant = c.get("tenant");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    forgotPasswordPage({
      brand: tenant.brand.name,
      email: email || undefined,
      next,
      turnstile: turnstileWidgetFor(c, forgotRetryHref(next, email || undefined)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/auth/password/reset/request", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const turnstileToken = field(body, "cf-turnstile-response");

  const renderError = (message: string, status: 400 | 503): Response =>
    c.html(
      forgotPasswordPage({
        brand,
        email,
        next,
        error: message,
        turnstile: turnstileWidgetFor(c, forgotRetryHref(next, email || undefined)),
      }),
      status,
      NO_STORE,
    );

  if (!isValidEmail(email)) {
    return renderError("请输入有效的邮箱地址。", 400);
  }

  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }

  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const ipLimit = await consumeRateLimit(
      tenant.db,
      `pwreset:req:ip:${ip}`,
      OTP_REQUEST_IP_RULE,
      now,
    );
    if (!ipLimit.allowed) {
      return tooManyRequests(c, brand, ipLimit.retryAfterSeconds);
    }
  }
  const emailLimit = await consumeRateLimit(
    tenant.db,
    `pwreset:req:email:${email}`,
    OTP_REQUEST_EMAIL_RULE,
    now,
  );
  if (!emailLimit.allowed) {
    return tooManyRequests(c, brand, emailLimit.retryAfterSeconds);
  }

  // Do not reveal whether an account exists: unknown addresses get the same
  // redirect, but no mail is sent and no OTP row is written.
  const user = await tenant.db
    .prepare("SELECT id, status FROM users WHERE email = ?")
    .bind(email)
    .first<{ id: string; status: string }>();
  if (user && user.status === "active") {
    const outcome = await issueOtpCode(c, tenant, email, "reset");
    if (outcome === "cooldown") {
      return noStoreRedirect(c, resetVerifyUrl(email, next, "cooldown"));
    }
    if (outcome === "mail_failed") {
      return c.html(
        messagePage({
          brand,
          title: "验证码发送失败",
          message: "暂时无法发送验证码邮件，请稍后再试。",
        }),
        502,
        NO_STORE,
      );
    }
    await writeAudit(tenant.db, {
      action: "login_code_requested",
      target: maskEmail(email),
      ip: clientIp(c) || null,
      meta: { provider: "email", purpose: "password_reset" },
    });
  }
  return noStoreRedirect(c, resetVerifyUrl(email, next, "sent"));
});

app.get("/forgot-password/verify", (c) => {
  const tenant = c.get("tenant");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const noticeParam = c.req.query("notice");
  const notice = noticeParam === "sent" || noticeParam === "cooldown" ? noticeParam : undefined;
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    resetPasswordVerifyPage({
      brand: tenant.brand.name,
      email,
      next,
      notice,
      turnstile: turnstileWidgetFor(c, resetVerifyRetryHref(email, next)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/auth/password/reset/verify", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const code = field(body, "code").replace(/\s+/g, "");
  const password = field(body, "password");
  const confirmPassword = field(body, "confirm_password");
  const turnstileToken = field(body, "cf-turnstile-response");

  const renderError = (message: string, status: 400 | 503): Response =>
    c.html(
      resetPasswordVerifyPage({
        brand,
        email,
        next,
        error: message,
        turnstile: turnstileWidgetFor(c, resetVerifyRetryHref(email, next)),
      }),
      status,
      NO_STORE,
    );

  if (!isValidEmail(email)) {
    return renderError("请输入有效的邮箱地址。", 400);
  }
  if (!isValidPassword(password)) {
    return renderError("密码长度需为 8-128 位。", 400);
  }
  if (password !== confirmPassword) {
    return renderError("两次输入的密码不一致。", 400);
  }

  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }

  const result = await consumeOtpCode(c, tenant, email, code, "reset", {
    ip: "pwreset:verify:ip",
    email: "pwreset:verify:email",
  });
  if (!result.ok) {
    if (result.kind === "rate_limited") {
      return tooManyRequests(c, brand, result.retryAfterSeconds);
    }
    await auditLoginFailure(c, tenant.db, email, result.reason, "password_reset");
    return renderError(INVALID_OTP_MESSAGE, 400);
  }

  const user = await tenant.db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();
  if (!user) {
    await auditLoginFailure(c, tenant.db, email, "not_found", "password_reset");
    return renderError(INVALID_OTP_MESSAGE, 400);
  }
  if (user.status !== "active") {
    return c.html(
      messagePage({
        brand,
        title: "账号已禁用",
        message: "该账号已被禁用，请联系管理员。",
      }),
      403,
      NO_STORE,
    );
  }

  const now = nowSeconds();
  const passwordHash = await hashPassword(password);
  await tenant.db
    .prepare("UPDATE users SET password_hash = ?, password_updated_at = ?, email_verified = 1 WHERE id = ?")
    .bind(passwordHash, now, user.id)
    .run();

  // Invalidate every existing session/refresh token before creating the fresh
  // session for this browser (password change = credential change).
  await revokeUserSessions(tenant.db, user.id);
  await finishLogin(c, tenant, user, "password", maskEmail(email));

  logEvent("info", "password_reset", { user_id: user.id });
  await writeAudit(tenant.db, {
    actorUserId: user.id,
    action: "password_reset",
    target: maskEmail(email),
    ip: clientIp(c) || null,
    meta: { provider: "password" },
  });

  if (!user.username) {
    const params = new URLSearchParams();
    params.set("next", next);
    params.set("notice", "password_reset");
    return noStoreRedirect(c, `/account/setup?${params.toString()}`);
  }
  return noStoreRedirect(c, next);
});

// ---------------------------------------------------------------------------
// Bind a recovery email to the signed-in account (for Telegram/social users)
// ---------------------------------------------------------------------------

async function emailOwnedByAnotherUser(
  db: D1Database,
  email: string,
  currentUserId: string,
): Promise<boolean> {
  const owner = await db
    .prepare("SELECT id FROM users WHERE email = ? AND id != ?")
    .bind(email, currentUserId)
    .first<{ id: string }>();
  if (owner) return true;
  const identityOwner = await db
    .prepare(
      "SELECT user_id FROM identities WHERE provider = 'email' AND provider_user_id = ? AND user_id != ?",
    )
    .bind(email, currentUserId)
    .first<{ user_id: string }>();
  return Boolean(identityOwner);
}

app.get("/account/email", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) {
    return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account/email")}`);
  }
  if (session.user.email) return noStoreRedirect(c, "/account");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    bindEmailPage({
      brand: tenant.brand.name,
      next,
      email: email || undefined,
      turnstile: turnstileWidgetFor(c, bindEmailRetryHref(next, email || undefined)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/account/email/request", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const session = await getSession(c, tenant.db);
  if (!session) return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account/email")}`);
  if (session.user.email) return noStoreRedirect(c, "/account");
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const turnstileToken = field(body, "cf-turnstile-response");

  const renderError = (message: string, status: 400 | 503 = 400): Response =>
    c.html(
      bindEmailPage({
        brand,
        next,
        email,
        error: message,
        turnstile: turnstileWidgetFor(c, bindEmailRetryHref(next, email || undefined)),
      }),
      status,
      NO_STORE,
    );

  if (!isValidEmail(email)) return renderError("请输入有效的邮箱地址。");
  if (await emailOwnedByAnotherUser(tenant.db, email, session.user.id)) {
    return renderError("该邮箱已被其他账号使用。");
  }
  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }
  const now = nowSeconds();
  const ip = clientIp(c);
  if (ip) {
    const ipLimit = await consumeRateLimit(tenant.db, `bind:req:ip:${ip}`, OTP_REQUEST_IP_RULE, now);
    if (!ipLimit.allowed) return tooManyRequests(c, brand, ipLimit.retryAfterSeconds);
  }
  const emailLimit = await consumeRateLimit(
    tenant.db,
    `bind:req:email:${email}`,
    OTP_REQUEST_EMAIL_RULE,
    now,
  );
  if (!emailLimit.allowed) return tooManyRequests(c, brand, emailLimit.retryAfterSeconds);

  const outcome = await issueOtpCode(c, tenant, email, "bind_email", "bind");
  if (outcome === "cooldown") {
    return noStoreRedirect(c, bindEmailVerifyUrl(email, next, "cooldown"));
  }
  if (outcome === "mail_failed") {
    return c.html(
      messagePage({
        brand,
        title: "验证码发送失败",
        message: "暂时无法发送验证码邮件，请稍后再试。",
      }),
      502,
      NO_STORE,
    );
  }
  await writeAudit(tenant.db, {
    actorUserId: session.user.id,
    action: "login_code_requested",
    target: maskEmail(email),
    ip: clientIp(c) || null,
    meta: { provider: "email", purpose: "bind_email" },
  });
  return noStoreRedirect(c, bindEmailVerifyUrl(email, next, "sent"));
});

app.get("/account/email/verify", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) {
    return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account/email")}`);
  }
  if (session.user.email) return noStoreRedirect(c, "/account");
  const email = normalizeEmail(c.req.query("email") ?? "");
  const next = safeNext(c.req.query("next"));
  const noticeParam = c.req.query("notice");
  const notice = noticeParam === "sent" || noticeParam === "cooldown" ? noticeParam : undefined;
  const misconfigured = turnstileMisconfigured(c.env);
  return c.html(
    bindEmailVerifyPage({
      brand: tenant.brand.name,
      email,
      next,
      notice,
      turnstile: turnstileWidgetFor(c, bindEmailVerifyRetryHref(email, next)),
      error: misconfigured ? TURNSTILE_UNAVAILABLE_MESSAGE : undefined,
    }),
    misconfigured ? 503 : 200,
    NO_STORE,
  );
});

app.post("/account/email/verify", sameOriginCsrf(), async (c) => {
  const tenant = c.get("tenant");
  const brand = tenant.brand.name;
  const session = await getSession(c, tenant.db);
  if (!session) return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account/email")}`);
  if (session.user.email) return noStoreRedirect(c, "/account");
  const body = await c.req.parseBody();
  const email = normalizeEmail(field(body, "email"));
  const next = safeNext(field(body, "next"));
  const code = field(body, "code").replace(/\s+/g, "");
  const turnstileToken = field(body, "cf-turnstile-response");

  const renderError = (message: string, status: 400 | 409 | 503 = 400): Response =>
    c.html(
      bindEmailVerifyPage({
        brand,
        email,
        next,
        error: message,
        turnstile: turnstileWidgetFor(c, bindEmailVerifyRetryHref(email, next)),
      }),
      status,
      NO_STORE,
    );

  if (!isValidEmail(email)) return renderError("请输入有效的邮箱地址。");
  if (await emailOwnedByAnotherUser(tenant.db, email, session.user.id)) {
    return renderError("该邮箱已被其他账号使用。");
  }
  const gate = await checkTurnstile(c, turnstileToken);
  if (!gate.ok) {
    return renderError(
      gate.unavailable ? TURNSTILE_UNAVAILABLE_MESSAGE : TURNSTILE_FAILED_MESSAGE,
      gate.unavailable ? 503 : 400,
    );
  }
  const result = await consumeOtpCode(c, tenant, email, code, "bind_email", {
    ip: "bind:verify:ip",
    email: "bind:verify:email",
  });
  if (!result.ok) {
    if (result.kind === "rate_limited") return tooManyRequests(c, brand, result.retryAfterSeconds);
    await auditLoginFailure(c, tenant.db, email, result.reason, "bind_email");
    return renderError(INVALID_OTP_MESSAGE, 400);
  }

  const now = nowSeconds();
  try {
    const results = await tenant.db.batch([
      tenant.db
        .prepare(
          "UPDATE users SET email = ?, email_verified = 1 WHERE id = ? AND email IS NULL",
        )
        .bind(email, session.user.id),
      tenant.db
        .prepare(
          "INSERT OR IGNORE INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, 'email', ?, ?)",
        )
        .bind(newToken(16), session.user.id, email, now),
    ]);
    if ((results[0]?.meta?.changes ?? 0) !== 1) {
      const fresh = await tenant.db
        .prepare("SELECT email FROM users WHERE id = ?")
        .bind(session.user.id)
        .first<{ email: string | null }>();
      if (fresh?.email !== email) return renderError("该邮箱已被其他账号使用。", 409);
    }
  } catch (error) {
    if (
      error instanceof Error &&
      /UNIQUE constraint failed/i.test(error.message)
    ) {
      return renderError("该邮箱已被其他账号使用。", 409);
    }
    throw error;
  }

  logEvent("info", "email_bound", { user_id: session.user.id, email: maskEmail(email) });
  await writeAudit(tenant.db, {
    actorUserId: session.user.id,
    action: "email_bound",
    target: maskEmail(email),
    ip: clientIp(c) || null,
    meta: { provider: "email" },
  });
  return noStoreRedirect(c, "/account?notice=email_bound");
});

export default app;
