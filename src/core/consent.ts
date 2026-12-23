import { normalizeScope, nowSeconds, scopeAllowed } from "./util";

/** Returns the scope set the user has already approved for this client, if any. */
export async function getConsentScope(
  db: D1Database,
  userId: string,
  clientId: string,
): Promise<string | null> {
  const row = await db
    .prepare("SELECT scope FROM consents WHERE user_id = ? AND client_id = ?")
    .bind(userId, clientId)
    .first<{ scope: string }>();
  return row?.scope ?? null;
}

/** True when every requested scope is covered by a previous consent. */
export async function consentCovers(
  db: D1Database,
  userId: string,
  clientId: string,
  requestedScope: string,
): Promise<boolean> {
  const approved = await getConsentScope(db, userId, clientId);
  if (!approved) return false;
  return scopeAllowed(requestedScope, approved);
}

/**
 * Records consent, merging with previously approved scopes so that granting a
 * new scope never silently drops an older one.
 */
export async function grantConsent(
  db: D1Database,
  userId: string,
  clientId: string,
  scope: string,
): Promise<string> {
  const approved = await getConsentScope(db, userId, clientId);
  const merged = normalizeScope(`${approved ?? ""} ${scope}`);
  const now = nowSeconds();
  await db
    .prepare(
      `INSERT INTO consents (user_id, client_id, scope, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (user_id, client_id) DO UPDATE SET
         scope = excluded.scope,
         updated_at = excluded.updated_at`,
    )
    .bind(userId, clientId, merged, now, now)
    .run();
  return merged;
}
