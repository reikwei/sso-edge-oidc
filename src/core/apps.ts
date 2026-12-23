import type { AppRow } from "../types";
import { newToken, sha256Hex, toHex } from "./crypto";
import { normalizeScope, nowSeconds, parseJsonArray } from "./util";

export interface AppInput {
  name: string;
  redirectUris: string[];
  postLogoutUris: string[];
  scopes: string;
  trusted: boolean;
  isMachine: boolean;
  allowedResources: string[];
}

export interface RawAppInput {
  name: string;
  redirect_uris: string;
  post_logout_redirect_uris: string;
  scopes: string;
  trusted: boolean;
  is_machine: boolean;
  allowed_resources: string;
}

function splitList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isAllowedRedirectUri(url: URL): boolean {
  if (url.username || url.password) return false;
  if (url.hash) return false;
  if (url.protocol === "https:") return true;
  // Plain http is only acceptable for local development callbacks; codes or
  // tokens sent to a remote http redirect URI could be intercepted in transit.
  return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}

/** Newline / comma separated http(s) URIs (no fragment, no credentials). Returns null on any invalid entry. */
export function parseUriList(value: string): string[] | null {
  const entries = splitList(value);
  for (const entry of entries) {
    try {
      const url = new URL(entry);
      if (!isAllowedRedirectUri(url)) return null;
    } catch {
      return null;
    }
  }
  return entries;
}

/**
 * RFC 8707 resource indicators: absolute URIs without a fragment. Stored as a
 * JSON array; an access token's `aud` becomes the selected resource.
 */
export function parseResourceList(value: string): string[] | null {
  const entries = splitList(value);
  for (const entry of entries) {
    try {
      const url = new URL(entry);
      if (url.hash) return null;
      if (url.username || url.password) return null;
    } catch {
      return null;
    }
  }
  return entries;
}

export function parseAppInput(raw: RawAppInput): AppInput | null {
  const name = raw.name.trim();
  const redirectUris = parseUriList(raw.redirect_uris);
  const postLogoutUris = parseUriList(raw.post_logout_redirect_uris);
  const scopes = normalizeScope(raw.scopes || "openid profile email");
  const allowedResources = parseResourceList(raw.allowed_resources);
  if (
    !name ||
    !redirectUris ||
    redirectUris.length === 0 ||
    !postLogoutUris ||
    !scopes ||
    !allowedResources
  ) {
    return null;
  }
  return {
    name,
    redirectUris,
    postLogoutUris,
    scopes,
    trusted: raw.trusted,
    isMachine: raw.is_machine,
    allowedResources,
  };
}

export function appInputFromRow(app: AppRow): AppInput {
  return {
    name: app.name,
    redirectUris: parseJsonArray(app.redirect_uris_json),
    postLogoutUris: parseJsonArray(app.post_logout_redirect_uris_json),
    scopes: app.scopes,
    trusted: app.trusted === 1,
    isMachine: app.is_machine === 1,
    allowedResources: parseJsonArray(app.allowed_resources_json),
  };
}

/** Inserts an application and returns the plaintext secret exactly once. */
export async function insertApp(
  db: D1Database,
  input: AppInput,
): Promise<{ clientId: string; clientSecret: string }> {
  const clientId = `app_${toHex(crypto.getRandomValues(new Uint8Array(12)))}`;
  const clientSecret = newToken(32);
  await db
    .prepare(
      `INSERT INTO apps
         (client_id, client_secret_hash, name, redirect_uris_json, post_logout_redirect_uris_json, scopes, created_at, trusted, allowed_resources_json, is_machine)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      clientId,
      await sha256Hex(clientSecret),
      input.name,
      JSON.stringify(input.redirectUris),
      JSON.stringify(input.postLogoutUris),
      input.scopes,
      nowSeconds(),
      input.trusted ? 1 : 0,
      JSON.stringify(input.allowedResources),
      input.isMachine ? 1 : 0,
    )
    .run();
  return { clientId, clientSecret };
}

export async function updateApp(db: D1Database, clientId: string, input: AppInput): Promise<void> {
  const current = await db
    .prepare("SELECT * FROM apps WHERE client_id = ?")
    .bind(clientId)
    .first<AppRow>();

  await db
    .prepare(
      `UPDATE apps
          SET name = ?, redirect_uris_json = ?, post_logout_redirect_uris_json = ?, scopes = ?,
              trusted = ?, allowed_resources_json = ?, is_machine = ?
        WHERE client_id = ?`,
    )
    .bind(
      input.name,
      JSON.stringify(input.redirectUris),
      JSON.stringify(input.postLogoutUris),
      input.scopes,
      input.trusted ? 1 : 0,
      JSON.stringify(input.allowedResources),
      input.isMachine ? 1 : 0,
      clientId,
    )
    .run();

  // Tightening a client's policy (removing a scope or resource, or turning it
  // into a machine client) must invalidate refresh tokens that were minted
  // under the previous policy.
  if (!current) return;
  const nextScopes = new Set(input.scopes.split(/\s+/).filter(Boolean));
  const previousScopes = current.scopes.split(/\s+/).filter(Boolean);
  const scopesReduced = previousScopes.some((scope) => !nextScopes.has(scope));
  const previousResources = parseJsonArray(current.allowed_resources_json);
  const resourcesReduced = previousResources.some(
    (resource) => !input.allowedResources.includes(resource),
  );
  const machineChanged = (current.is_machine === 1) !== input.isMachine;
  if (scopesReduced || resourcesReduced || machineChanged) {
    await db
      .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL")
      .bind(nowSeconds(), clientId)
      .run();
  }
}

/** Deletes an app and revokes every refresh token issued to it. */
export async function deleteApp(db: D1Database, clientId: string): Promise<void> {
  await db.prepare("DELETE FROM apps WHERE client_id = ?").bind(clientId).run();
  await db
    .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), clientId)
    .run();
}

/** Rotates the client secret (returned once) and revokes its refresh tokens. */
export async function resetAppSecret(db: D1Database, clientId: string): Promise<string> {
  const clientSecret = newToken(32);
  await db
    .prepare("UPDATE apps SET client_secret_hash = ? WHERE client_id = ?")
    .bind(await sha256Hex(clientSecret), clientId)
    .run();
  await db
    .prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL")
    .bind(nowSeconds(), clientId)
    .run();
  return clientSecret;
}

/** Public JSON shape of an application (never includes the secret hash). */
export function appToJson(app: AppRow) {
  return {
    client_id: app.client_id,
    name: app.name,
    redirect_uris: parseJsonArray(app.redirect_uris_json),
    post_logout_redirect_uris: parseJsonArray(app.post_logout_redirect_uris_json),
    scopes: app.scopes,
    trusted: app.trusted === 1,
    is_machine: app.is_machine === 1,
    allowed_resources: parseJsonArray(app.allowed_resources_json),
    created_at: app.created_at,
  };
}
