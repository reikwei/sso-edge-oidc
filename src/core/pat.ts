import type { PersonalAccessTokenRow } from "../types";
import { newId, newToken, sha256Hex } from "./crypto";
import { nowSeconds } from "./util";

export const PAT_PREFIX = "eo_pat_";
export const PAT_SCOPES = ["admin:apps", "admin:users", "admin:audit"] as const;

export interface PatContext {
  id: string;
  name: string;
  scopes: string[];
  createdBy: string | null;
}

/** Creates a personal access token; the plaintext token is returned only once. */
export async function createPat(
  db: D1Database,
  params: { name: string; scopes: string[]; createdBy: string | null; expiresInDays: number | null },
): Promise<{ id: string; token: string }> {
  const id = newId();
  const token = `${PAT_PREFIX}${newToken(32)}`;
  const now = nowSeconds();
  const expiresAt =
    params.expiresInDays && params.expiresInDays > 0 ? now + params.expiresInDays * 24 * 60 * 60 : null;
  await db
    .prepare(
      `INSERT INTO personal_access_tokens (id, name, token_hash, scopes, created_by, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      params.name,
      await sha256Hex(token),
      params.scopes.join(" "),
      params.createdBy,
      expiresAt,
      now,
    )
    .run();
  return { id, token };
}

/** Accepts only `Authorization: Bearer eo_pat_...`; returns null when invalid. */
export async function authenticatePat(
  db: D1Database,
  authorization: string,
): Promise<PatContext | null> {
  if (!authorization.toLowerCase().startsWith("bearer ")) return null;
  const token = authorization.slice(7).trim();
  if (!token.startsWith(PAT_PREFIX)) return null;
  const now = nowSeconds();
  const row = await db
    .prepare("SELECT * FROM personal_access_tokens WHERE token_hash = ?")
    .bind(await sha256Hex(token))
    .first<PersonalAccessTokenRow>();
  if (!row || row.revoked_at !== null) return null;
  if (row.expires_at !== null && row.expires_at <= now) return null;
  // Write amplification guard: record last use at most once per 5 minutes.
  if (row.last_used_at === null || now - row.last_used_at >= 300) {
    await db.prepare("UPDATE personal_access_tokens SET last_used_at = ? WHERE id = ?").bind(now, row.id).run();
  }
  return {
    id: row.id,
    name: row.name,
    scopes: row.scopes.split(" ").filter(Boolean),
    createdBy: row.created_by,
  };
}
