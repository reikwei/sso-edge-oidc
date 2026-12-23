import { hmacSha256Bytes, hmacSha256Hex, sha256Bytes, timingSafeEqual } from "../../core/crypto";
import { nowSeconds } from "../../core/util";

export interface TelegramProfile {
  providerUserId: string;
  name: string | null;
  picture: string | null;
}

export interface TelegramVerifyOptions {
  /** Override "now" (unix seconds); used by tests. */
  now?: number;
  /** Maximum age of `auth_date` in seconds (default 300). */
  maxAgeSeconds?: number;
}

/** Telegram's data-check-string: `key=value` lines sorted by key, excluding `hash`. */
export function telegramDataCheckString(entries: Array<[string, string]>): string {
  return entries
    .filter(([key]) => key !== "hash")
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");
}

function entriesOf(params: URLSearchParams): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [key, value] of params.entries()) entries.push([key, value]);
  return entries;
}

function authDateFresh(authDate: string | null, options: TelegramVerifyOptions): boolean {
  const parsed = Number.parseInt(authDate ?? "", 10);
  if (!Number.isFinite(parsed)) return false;
  const now = options.now ?? nowSeconds();
  const maxAge = options.maxAgeSeconds ?? 300;
  return Math.abs(now - parsed) <= maxAge;
}

function profileFromUser(user: {
  id?: string | number;
  first_name?: string;
  last_name?: string;
  username?: string;
  photo_url?: string;
}): TelegramProfile | null {
  const id = user.id === undefined || user.id === null ? "" : String(user.id);
  if (!id) return null;
  const fullName = [user.first_name, user.last_name].filter(Boolean).join(" ").trim();
  return {
    providerUserId: id,
    name: fullName || user.username || null,
    picture: user.photo_url || null,
  };
}

/**
 * Verifies the query parameters returned by Telegram's redirect login
 * (oauth.telegram.org / Login Widget). Secret key is SHA256(bot_token).
 */
export async function verifyTelegramLogin(
  params: URLSearchParams,
  botToken: string,
  options: TelegramVerifyOptions = {},
): Promise<TelegramProfile | null> {
  const hash = (params.get("hash") ?? "").toLowerCase();
  if (!hash || !authDateFresh(params.get("auth_date"), options)) return null;
  const secretKey = await sha256Bytes(botToken);
  const expected = await hmacSha256Hex(secretKey, telegramDataCheckString(entriesOf(params)));
  if (!timingSafeEqual(expected, hash)) return null;
  return profileFromUser({
    id: params.get("id") ?? undefined,
    first_name: params.get("first_name") ?? undefined,
    last_name: params.get("last_name") ?? undefined,
    username: params.get("username") ?? undefined,
    photo_url: params.get("photo_url") ?? undefined,
  });
}

/**
 * Verifies a Telegram Mini App `initData` string.
 * Secret key is HMAC_SHA256(key="WebAppData", message=bot_token).
 */
export async function verifyTelegramInitData(
  initData: string,
  botToken: string,
  options: TelegramVerifyOptions = {},
): Promise<TelegramProfile | null> {
  const params = new URLSearchParams(initData);
  const hash = (params.get("hash") ?? "").toLowerCase();
  if (!hash || !authDateFresh(params.get("auth_date"), options)) return null;
  const secretKey = await hmacSha256Bytes("WebAppData", botToken);
  const expected = await hmacSha256Hex(secretKey, telegramDataCheckString(entriesOf(params)));
  if (!timingSafeEqual(expected, hash)) return null;

  let parsedUser: unknown;
  try {
    parsedUser = JSON.parse(params.get("user") ?? "");
  } catch {
    return null;
  }
  if (!parsedUser || typeof parsedUser !== "object") return null;
  return profileFromUser(parsedUser as Parameters<typeof profileFromUser>[0]);
}
