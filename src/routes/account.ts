import { Hono } from "hono";
import type { Context } from "hono";
import type { AppEnv, IdentityRow, UserRow } from "../types";
import { writeAudit } from "../core/audit";
import {
  hasPasswordCredentials,
  isValidPassword,
  isValidUsername,
  normalizeUsername,
} from "../core/credentials";
import { hashPassword } from "../core/crypto";
import { sameOriginCsrf } from "../core/csrf";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { hasUsableLoginMethodAfterUnlink } from "../core/identity";
import { logEvent } from "../core/log";
import { clientIp } from "../core/ratelimit";
import { getSession } from "../core/session";
import { nowSeconds, safeNext } from "../core/util";
import { githubConfig, googleConfig, telegramConfig } from "../providers/social/config";
import {
  accountPage,
  messagePage,
  setupCredentialsPage,
  type AccountProviderLink,
} from "../views/pages";

const app = new Hono<AppEnv>();
const NO_STORE = NO_STORE_HEADERS;

const NOTICES: Record<string, string> = {
  linked: "Sign-in method linked.",
  already_linked: "That sign-in method is already linked to this account.",
  unlinked: "Sign-in method unlinked.",
};

const ERRORS: Record<string, string> = {
  bound_to_other_user: "That account is already linked to another user.",
  email_in_use: "That email address belongs to another account.",
  last_method: "You cannot remove your last sign-in method.",
  not_found: "That linked sign-in method no longer exists.",
  session_mismatch: "Your session changed before the sign-in method could be linked. Please try again.",
  invalid: "The request could not be completed.",
};

const SETUP_NOTICES: Record<string, string> = {
  register: "邮箱验证成功。请设置用户名和密码，之后可以使用邮箱或用户名 + 密码登录。",
  social: "快捷登录成功。请设置用户名和密码，之后也可以使用邮箱或用户名 + 密码登录。",
  password_reset: "密码已修改并已自动登录。请设置用户名，之后可以使用邮箱或用户名 + 密码登录。",
};

// CSRF guard for the account/setup/unlink POSTs (GET page requests are unaffected).
app.use("/account/*", sameOriginCsrf());

function loginRedirect(c: Context<AppEnv>): Response {
  return noStoreRedirect(c, `/login?next=${encodeURIComponent("/account")}`);
}

function fieldValue(body: Record<string, unknown>, key: string): string {
  const value = body[key];
  return typeof value === "string" ? value : "";
}

function setupErrorPage(
  c: Context<AppEnv>,
  options: {
    brand: string;
    next: string;
    username: string;
    needsUsername: boolean;
    needsPassword: boolean;
    error: string;
    canSkip: boolean;
  },
  status: 400 | 409 = 400,
): Response {
  return c.html(
    setupCredentialsPage({
      brand: options.brand,
      next: options.next,
      username: options.username,
      needsUsername: options.needsUsername,
      needsPassword: options.needsPassword,
      error: options.error,
      canSkip: options.canSkip,
    }),
    status,
    NO_STORE,
  );
}

// ---------------------------------------------------------------------------
// Password credential setup (after registration / social login / reset)
// ---------------------------------------------------------------------------

app.get("/account/setup", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) {
    const nextTarget = c.req.url.replace(new URL(c.req.url).origin, "");
    return noStoreRedirect(c, `/login?next=${encodeURIComponent(nextTarget)}`);
  }
  const next = safeNext(c.req.query("next"));
  const needsUsername = !session.user.username;
  const needsPassword = !session.user.password_hash;
  if (!needsUsername && !needsPassword) return noStoreRedirect(c, next);
  const noticeCode = c.req.query("notice") ?? "";
  return c.html(
    setupCredentialsPage({
      brand: tenant.brand.name,
      next,
      username: session.user.username ?? "",
      needsUsername,
      needsPassword,
      notice: SETUP_NOTICES[noticeCode],
      canSkip: noticeCode !== "register",
    }),
    200,
    NO_STORE,
  );
});

app.post("/account/setup", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) return loginRedirect(c);
  const body = await c.req.parseBody();
  const nextValue = safeNext(fieldValue(body, "next"));
  const needsUsername = !session.user.username;
  const needsPassword = !session.user.password_hash;
  if (!needsUsername && !needsPassword) return noStoreRedirect(c, nextValue);

  const brand = tenant.brand.name;
  const wantedUsername = normalizeUsername(fieldValue(body, "username"));
  const password = fieldValue(body, "password");
  const confirmPassword = fieldValue(body, "confirm_password");
  const canSkip = fieldValue(body, "can_skip") === "1";

  let username = session.user.username ?? "";
  if (needsUsername) {
    if (!isValidUsername(wantedUsername)) {
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "用户名需为 6-32 位字母、数字或下划线。",
        canSkip,
      });
    }
    username = wantedUsername;
    const taken = await tenant.db
      .prepare("SELECT id FROM users WHERE username = ? AND id != ?")
      .bind(username, session.user.id)
      .first<{ id: string }>();
    if (taken) {
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "该用户名已被使用，请换一个。",
        canSkip,
      }, 409);
    }
  }

  let passwordHash: string | null = null;
  if (needsPassword) {
    if (!isValidPassword(password)) {
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "密码长度需为 8-128 位。",
        canSkip,
      });
    }
    if (password !== confirmPassword) {
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "两次输入的密码不一致。",
        canSkip,
      });
    }
    passwordHash = await hashPassword(password);
  }

  const now = nowSeconds();
  const sets: string[] = [];
  const conditions: string[] = ["id = ?"];
  const binds: Array<string | number> = [];
  if (needsUsername) {
    sets.push("username = ?");
    binds.push(username);
    sets.push("name = CASE WHEN name IS NULL OR TRIM(name) = '' THEN ? ELSE name END");
    binds.push(username);
    conditions.push("username IS NULL");
  }
  if (needsPassword && passwordHash) {
    sets.push("password_hash = ?");
    binds.push(passwordHash);
    sets.push("password_updated_at = ?");
    binds.push(now);
    conditions.push("password_hash IS NULL");
  }
  if (sets.length === 0) return noStoreRedirect(c, nextValue);
  binds.push(session.user.id);

  try {
    const updated = await tenant.db
      .prepare(`UPDATE users SET ${sets.join(", ")} WHERE ${conditions.join(" AND ")}`)
      .bind(...binds)
      .run();
    if ((updated.meta.changes ?? 0) !== 1) {
      const fresh = await tenant.db
        .prepare("SELECT * FROM users WHERE id = ?")
        .bind(session.user.id)
        .first<UserRow>();
      if (fresh && hasPasswordCredentials(fresh)) return noStoreRedirect(c, nextValue);
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "保存失败，请重试。",
        canSkip,
      });
    }
  } catch (error) {
    if (error instanceof Error && /UNIQUE constraint failed: users\.username/i.test(error.message)) {
      return setupErrorPage(c, {
        brand,
        next: nextValue,
        username: fieldValue(body, "username"),
        needsUsername,
        needsPassword,
        error: "该用户名已被使用，请换一个。",
        canSkip,
      }, 409);
    }
    throw error;
  }

  logEvent("info", "credentials_set", {
    user_id: session.user.id,
    username_set: needsUsername,
    password_set: needsPassword,
  });
  await writeAudit(tenant.db, {
    actorUserId: session.user.id,
    action: "credentials_set",
    target: `user:${session.user.id}`,
    ip: clientIp(c) || null,
    meta: { username_set: needsUsername, password_set: needsPassword },
  });

  return c.html(
    messagePage({
      brand,
      title: "设置成功",
      message: needsPassword
        ? "用户名和密码已设置，之后可以使用邮箱或用户名 + 密码登录。"
        : "用户名已设置，之后可以使用邮箱或用户名 + 密码登录。",
      href: nextValue,
      linkLabel: nextValue === "/" ? "进入首页" : "继续",
      tone: "success",
    }),
    200,
    NO_STORE,
  );
});

function configuredSocialProviders(env: AppEnv["Bindings"]): string[] {
  const providers: string[] = [];
  if (googleConfig(env)) providers.push("google");
  if (githubConfig(env)) providers.push("github");
  if (telegramConfig(env)) providers.push("telegram");
  return providers;
}

function linkableProviders(c: Context<AppEnv>, identities: IdentityRow[]): AccountProviderLink[] {
  const linked = new Set(identities.map((identity) => identity.provider));
  const links: AccountProviderLink[] = [];
  if (googleConfig(c.env) && !linked.has("google")) {
    links.push({ label: "Google", href: "/account/linked/google/start" });
  }
  if (githubConfig(c.env) && !linked.has("github")) {
    links.push({ label: "GitHub", href: "/account/linked/github/start" });
  }
  if (telegramConfig(c.env) && !linked.has("telegram")) {
    links.push({ label: "Telegram", href: "/account/linked/telegram/start" });
  }
  return links;
}

app.get("/account", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) return loginRedirect(c);
  const identities =
    (
      await tenant.db
        .prepare("SELECT * FROM identities WHERE user_id = ? AND provider != 'email' ORDER BY created_at ASC")
        .bind(session.user.id)
        .all<IdentityRow>()
    ).results ?? [];
  const noticeCode = c.req.query("notice") ?? "";
  const errorCode = c.req.query("error") ?? "";
  return c.html(
    accountPage({
      brand: tenant.brand.name,
      user: session.user,
      identities: identities.map((identity) => ({
        id: identity.id,
        provider: identity.provider,
        providerUserId: identity.provider_user_id,
        createdAt: identity.created_at,
      })),
      linkable: linkableProviders(c, identities),
      notice: NOTICES[noticeCode],
      error: ERRORS[errorCode],
    }),
    200,
    NO_STORE,
  );
});

app.post("/account/identities/:identityId/unlink", async (c) => {
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) return loginRedirect(c);
  const identityId = c.req.param("identityId");
  const identity = await tenant.db
    .prepare("SELECT * FROM identities WHERE id = ? AND user_id = ? AND provider != 'email'")
    .bind(identityId, session.user.id)
    .first<IdentityRow>();
  if (!identity) return noStoreRedirect(c, "/account?error=not_found");

  const identities =
    (
      await tenant.db
        .prepare("SELECT id, provider FROM identities WHERE user_id = ?")
        .bind(session.user.id)
        .all<Pick<IdentityRow, "id" | "provider">>()
    ).results ?? [];
  const stillUsable = hasUsableLoginMethodAfterUnlink(
    session.user,
    identities,
    identityId,
    configuredSocialProviders(c.env),
  );
  if (!stillUsable) {
    logEvent("warn", "identity_unlink_blocked", {
      user_id: session.user.id,
      provider: identity.provider,
      reason: "last_method",
    });
    await writeAudit(tenant.db, {
      actorUserId: session.user.id,
      action: "identity_unlink_blocked",
      target: `provider:${identity.provider}`,
      ip: clientIp(c) || null,
      meta: { provider: identity.provider, reason: "last_method" },
    });
    return noStoreRedirect(c, "/account?error=last_method");
  }

  // The last-method guard is enforced atomically in the DELETE statement too:
  // two concurrent unlink requests for different identities can both pass the
  // read-then-check above, so the write itself must only succeed while another
  // usable login method remains.
  const configured = configuredSocialProviders(c.env);
  const providerFilter = configured.length
    ? `AND i.provider IN (${configured.map(() => "?").join(", ")})`
    : "AND 0";
  const deleted = await tenant.db
    .prepare(
      `DELETE FROM identities
        WHERE id = ? AND user_id = ? AND provider != 'email'
          AND (
            EXISTS (
              SELECT 1 FROM users u
               WHERE u.id = ?
                 AND (
                   (u.email IS NOT NULL AND TRIM(u.email) != '')
                   OR (u.username IS NOT NULL AND TRIM(u.username) != '' AND u.password_hash IS NOT NULL)
                 )
            )
            OR EXISTS (
              SELECT 1 FROM identities i
               WHERE i.user_id = ?
                 AND i.id != ?
                 AND i.provider != 'email'
                 ${providerFilter}
            )
          )`,
    )
    .bind(identityId, session.user.id, session.user.id, session.user.id, identityId, ...configured)
    .run();
  if ((deleted.meta.changes ?? 0) !== 1) {
    const stillExists = await tenant.db
      .prepare("SELECT id FROM identities WHERE id = ? AND user_id = ? AND provider != 'email'")
      .bind(identityId, session.user.id)
      .first<{ id: string }>();
    if (stillExists) {
      logEvent("warn", "identity_unlink_blocked", {
        user_id: session.user.id,
        provider: identity.provider,
        reason: "last_method_race",
      });
      await writeAudit(tenant.db, {
        actorUserId: session.user.id,
        action: "identity_unlink_blocked",
        target: `provider:${identity.provider}`,
        ip: clientIp(c) || null,
        meta: { provider: identity.provider, reason: "last_method" },
      });
      return noStoreRedirect(c, "/account?error=last_method");
    }
    return noStoreRedirect(c, "/account?error=not_found");
  }

  await writeAudit(tenant.db, {
    actorUserId: session.user.id,
    action: "identity_unlinked",
    target: `provider:${identity.provider}`,
    ip: clientIp(c) || null,
    meta: { provider: identity.provider },
  });
  logEvent("info", "identity_unlinked", { user_id: session.user.id, provider: identity.provider });
  return noStoreRedirect(c, "/account?notice=unlinked");
});

export default app;
