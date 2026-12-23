import { describe, expect, it } from "vitest";
import {
  hasPasswordCredentials,
  isValidPassword,
  isValidUsername,
  normalizeUsername,
} from "../src/core/credentials";
import { hashPassword, verifyPassword } from "../src/core/crypto";

describe("password hashing", () => {
  it("produces a salted PBKDF2 hash that verifies only the original password", async () => {
    const first = await hashPassword("correct horse battery staple");
    const second = await hashPassword("correct horse battery staple");
    expect(first).not.toBe(second);
    expect(first).toMatch(/^pbkdf2-sha256\$100000\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$/);
    expect(await verifyPassword("correct horse battery staple", first)).toBe(true);
    expect(await verifyPassword("wrong password", first)).toBe(false);
  });

  it("rejects malformed stored hashes", async () => {
    expect(await verifyPassword("x", "")).toBe(false);
    expect(await verifyPassword("x", "pbkdf2-sha256$1$abc$def")).toBe(false);
    expect(await verifyPassword("x", "md5$100000$abc$def")).toBe(false);
  });
});

describe("username and password policy", () => {
  it("normalizes and validates usernames", () => {
    expect(normalizeUsername("  Alice_01 ")).toBe("alice_01");
    expect(isValidUsername(normalizeUsername("Alice_01"))).toBe(true);
    expect(isValidUsername("abc")).toBe(false);
    expect(isValidUsername("bad-name")).toBe(false);
    expect(isValidUsername("has space")).toBe(false);
  });

  it("enforces password length bounds and credential completeness", () => {
    expect(isValidPassword("1234567")).toBe(false);
    expect(isValidPassword("12345678")).toBe(true);
    expect(isValidPassword("x".repeat(129))).toBe(false);
    expect(hasPasswordCredentials({ username: "alice_01", password_hash: "hash" })).toBe(true);
    expect(hasPasswordCredentials({ username: "alice_01", password_hash: null })).toBe(false);
  });
});
