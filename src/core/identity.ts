import type { IdentityRow, UserRow } from "../types";
import { newId } from "./crypto";
import { normalizeEmail, nowSeconds } from "./util";

export interface ExternalIdentity {
  /** "google" | "telegram" */
  provider: string;
  providerUserId: string;
  email: string | null;
  /** Must be true before an email is ever used to merge accounts. */
  emailVerified: boolean;
  name: string | null;
  picture: string | null;
}

/**
 * Resolves an external identity to a local user:
 *   1. existing `identities` binding -> sign in that user;
 *   2. verified email matching an existing user -> link the identity to it;
 *   3. otherwise create a new user (unverified emails are never stored).
 * Returns null when the resolved account is disabled.
 */
export async function resolveExternalUser(
  db: D1Database,
  identity: ExternalIdentity,
): Promise<UserRow | null> {
  const now = nowSeconds();

  const bound = await db
    .prepare(
      "SELECT u.* FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = ? AND i.provider_user_id = ?",
    )
    .bind(identity.provider, identity.providerUserId)
    .first<UserRow>();
  if (bound) return bound.status === "active" ? bound : null;

  const email = identity.email ? normalizeEmail(identity.email) : "";
  const verifiedEmail = identity.emailVerified && email ? email : null;

  if (verifiedEmail) {
    const existing = await db
      .prepare("SELECT * FROM users WHERE email = ?")
      .bind(verifiedEmail)
      .first<UserRow>();
    if (existing) {
      if (existing.status !== "active") return null;
      if (!existing.email_verified) {
        await db.prepare("UPDATE users SET email_verified = 1 WHERE id = ?").bind(existing.id).run();
      }
      await db
        .prepare(
          "INSERT OR IGNORE INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(newId(), existing.id, identity.provider, identity.providerUserId, now)
        .run();
      return { ...existing, email_verified: 1 };
    }
  }

  const user: UserRow = {
    id: newId(),
    // Never persist an address the provider did not confirm as verified.
    email: verifiedEmail,
    email_verified: verifiedEmail ? 1 : 0,
    name: identity.name ?? (verifiedEmail ? verifiedEmail.split("@")[0] || verifiedEmail : null),
    picture: identity.picture,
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
          "INSERT INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(newId(), user.id, identity.provider, identity.providerUserId, now),
    ]);
  } catch (error) {
    // Concurrent first logins can race on UNIQUE(email) or UNIQUE(provider, provider_user_id).
    const raced = await db
      .prepare(
        "SELECT u.* FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = ? AND i.provider_user_id = ?",
      )
      .bind(identity.provider, identity.providerUserId)
      .first<UserRow>();
    if (raced) return raced.status === "active" ? raced : null;
    throw error;
  }

  return user;
}

export type LinkIdentityResult = "linked" | "already_linked" | "bound_to_other_user" | "email_in_use";

/**
 * Self-service account linking: attaches an external identity to the already
 * signed-in user without merging or signing in another account.
 */
export async function linkExternalIdentity(
  db: D1Database,
  user: UserRow,
  identity: ExternalIdentity,
): Promise<LinkIdentityResult> {
  const now = nowSeconds();
  const email = identity.email ? normalizeEmail(identity.email) : "";
  const verifiedEmail = identity.emailVerified && email ? email : null;

  if (verifiedEmail) {
    const owner = await db.prepare("SELECT id FROM users WHERE email = ?").bind(verifiedEmail).first<{ id: string }>();
    if (owner && owner.id !== user.id) return "email_in_use";
  }

  const inserted = await db
    .prepare(
      "INSERT OR IGNORE INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(newId(), user.id, identity.provider, identity.providerUserId, now)
    .run();
  const binding = await db
    .prepare("SELECT user_id FROM identities WHERE provider = ? AND provider_user_id = ?")
    .bind(identity.provider, identity.providerUserId)
    .first<{ user_id: string }>();
  if (!binding || binding.user_id !== user.id) return "bound_to_other_user";
  if ((inserted.meta.changes ?? 0) === 0) return "already_linked";

  // A social-only user (e.g. Telegram) has no email yet; a newly verified
  // provider email can become the primary address without touching other users.
  if (!user.email && verifiedEmail) {
    try {
      await db.batch([
        db
          .prepare("UPDATE users SET email = ?, email_verified = 1 WHERE id = ? AND email IS NULL")
          .bind(verifiedEmail, user.id),
        db
          .prepare(
            "INSERT OR IGNORE INTO identities (id, user_id, provider, provider_user_id, created_at) VALUES (?, ?, 'email', ?, ?)",
          )
          .bind(newId(), user.id, verifiedEmail, now),
      ]);
    } catch {
      // Email uniqueness race: the provider link still succeeded.
    }
  }
  if ((!user.name && identity.name) || (!user.picture && identity.picture)) {
    await db
      .prepare("UPDATE users SET name = COALESCE(name, ?), picture = COALESCE(picture, ?) WHERE id = ?")
      .bind(identity.name, identity.picture, user.id)
      .run();
  }
  return "linked";
}

/**
 * Lock-out guard for self-service unlinking: after removing the target
 * identity the user must still be able to sign in. A non-empty email address
 * enables OTP login, username + password enables password login; otherwise at
 * least one remaining social identity must belong to a configured provider.
 */
export function hasUsableLoginMethodAfterUnlink(
  user: Pick<UserRow, "email"> & Partial<Pick<UserRow, "username" | "password_hash">>,
  identities: Array<Pick<IdentityRow, "id" | "provider">>,
  removingIdentityId: string,
  configuredProviders: Iterable<string>,
): boolean {
  if (user.email && user.email.trim()) return true;
  if (user.username && user.password_hash) return true;
  const configured = new Set(configuredProviders);
  return identities.some(
    (identity) =>
      identity.id !== removingIdentityId &&
      identity.provider !== "email" &&
      configured.has(identity.provider),
  );
}
