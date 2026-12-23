import type { AppRow, UserRow } from "../types";
import { newId, sha256Hex, timingSafeEqual } from "./crypto";
import { nowSeconds } from "./util";

export async function getAppByClientId(db: D1Database, clientId: string): Promise<AppRow | null> {
  if (!clientId) return null;
  return db.prepare("SELECT * FROM apps WHERE client_id = ?").bind(clientId).first<AppRow>();
}

export async function verifyClientSecret(app: AppRow, clientSecret: string): Promise<boolean> {
  if (!clientSecret) return false;
  return timingSafeEqual(await sha256Hex(clientSecret), app.client_secret_hash);
}

/**
 * Finds the user bound to `email` or creates one (with an `email` identity).
 * Returns `null` when the account exists but has been disabled.
 */
export async function findOrCreateUserByEmail(db: D1Database, email: string): Promise<UserRow | null> {
  const now = nowSeconds();
  const existing = await db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();

  if (existing) {
    if (existing.status !== "active") return null;
    if (!existing.email_verified) {
      await db.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(existing.id).run();
    }
    await db
      .prepare(
        "INSERT OR IGNORE INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, 'email', ?, ?)",
      )
      .bind(newId(), existing.id, email, now)
      .run();
    return { ...existing, email_verified: 1 };
  }

  const user: UserRow = {
    id: newId(),
    email,
    email_verified: 1,
    name: email.split("@")[0] || email,
    picture: null,
    status: "active",
    created_at: now,
  };

  try {
    await db.batch([
      db
        .prepare(
          "INSERT INTO users (id, email, email_verified, name, picture, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(user.id, user.email, user.email_verified, user.name, user.picture, user.status, user.created_at),
      db
        .prepare(
          "INSERT INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, 'email', ?, ?)",
        )
        .bind(newId(), user.id, email, now),
    ]);
  } catch (error) {
    // Two concurrent first logins for the same email can race on the UNIQUE
    // constraint; the loser re-reads the winner's row instead of returning 500.
    const created = await db.prepare("SELECT * FROM users WHERE email = ?").bind(email).first<UserRow>();
    if (created) return created.status === "active" ? created : null;
    throw error;
  }

  return user;
}
