import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { AppEnv, UserRow } from "../types";
import { newToken, sha256Hex } from "./crypto";
import { nowSeconds } from "./util";

export const SESSION_COOKIE = "eo_session";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;

function isSecureRequest(c: Context<AppEnv>): boolean {
  return new URL(c.req.url).protocol === "https:";
}

/**
 * Creates a session row and sets the HttpOnly cookie.
 * The cookie holds a random token; only its SHA-256 hash is stored in D1.
 * Any previous session cookie is replaced (its row is removed) so re-login
 * never leaves a stale, still-valid session behind.
 */
export async function createSession(c: Context<AppEnv>, db: D1Database, userId: string): Promise<void> {
  const previousToken = getCookie(c, SESSION_COOKIE);
  if (previousToken) {
    await db.prepare("DELETE FROM sessions WHERE id = ?").bind(await sha256Hex(previousToken)).run();
  }

  const token = newToken(32);
  const tokenHash = await sha256Hex(token);
  const now = nowSeconds();

  await db
    .prepare("INSERT INTO sessions (id, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .bind(tokenHash, userId, now + SESSION_TTL_SECONDS, now)
    .run();

  setCookie(c, SESSION_COOKIE, token, {
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
}

export interface ActiveSession {
  user: UserRow;
  /** SHA-256 hash of the cookie token; exposed to clients as the opaque `sid` claim. */
  sessionId: string;
  /** Unix seconds when the user authenticated (the OIDC `auth_time` claim). */
  createdAt: number;
}

/** Resolves the cookie to the user plus session metadata (id hash, auth time). */
export async function getSession(c: Context<AppEnv>, db: D1Database): Promise<ActiveSession | null> {
  const token = getCookie(c, SESSION_COOKIE);
  if (!token) return null;

  const tokenHash = await sha256Hex(token);
  const row = await db
    .prepare(
      "SELECT u.*, s.id AS session_id, s.created_at AS session_created_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?",
    )
    .bind(tokenHash, nowSeconds())
    .first<UserRow & { session_id: string; session_created_at: number }>();

  if (!row || row.status !== "active") return null;
  const { session_id: sessionId, session_created_at: createdAt, ...user } = row;
  return { user: user as UserRow, sessionId, createdAt };
}

export async function getSessionUser(c: Context<AppEnv>, db: D1Database): Promise<UserRow | null> {
  const session = await getSession(c, db);
  return session?.user ?? null;
}

/** Signs a user out everywhere: removes all sessions and revokes refresh tokens. */
export async function revokeUserSessions(db: D1Database, userId: string): Promise<void> {
  await db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(userId).run();
  await db
    .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), userId)
    .run();
}

export async function destroySession(c: Context<AppEnv>, db: D1Database): Promise<void> {
  const token = getCookie(c, SESSION_COOKIE);
  if (token) {
    await db.prepare("DELETE FROM sessions WHERE id = ?").bind(await sha256Hex(token)).run();
  }
  deleteCookie(c, SESSION_COOKIE, {
    path: "/",
    httpOnly: true,
    secure: isSecureRequest(c),
    sameSite: "Lax",
  });
}
