import type { UserRow } from "../types";

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 128;

const USERNAME_PATTERN = /^[A-Za-z0-9_]{6,32}$/;

/** Usernames are stored and looked up case-insensitively (normalized lowercase). */
export function normalizeUsername(value: string): string {
  return value.trim().toLowerCase();
}

export function isValidUsername(value: string): boolean {
  return USERNAME_PATTERN.test(value);
}

export function isValidPassword(value: string): boolean {
  return value.length >= PASSWORD_MIN_LENGTH && value.length <= PASSWORD_MAX_LENGTH;
}

/** True when the account can sign in with username/email + password. */
export function hasPasswordCredentials(
  user: Pick<UserRow, "username" | "password_hash">,
): boolean {
  return Boolean(user.username && user.password_hash);
}
