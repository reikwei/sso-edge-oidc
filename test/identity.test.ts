import { describe, expect, it } from "vitest";
import { hasUsableLoginMethodAfterUnlink } from "../src/core/identity";

describe("hasUsableLoginMethodAfterUnlink", () => {
  it("allows unlinking when the user still has an email OTP login", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: "user@example.com" },
        [{ id: "i1", provider: "google" }],
        "i1",
        ["google"],
      ),
    ).toBe(true);
  });

  it("keeps access via another configured social provider", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null },
        [
          { id: "i1", provider: "google" },
          { id: "i2", provider: "github" },
        ],
        "i1",
        ["google", "github"],
      ),
    ).toBe(true);
  });

  it("blocks removing the last identity of a user without email", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null },
        [{ id: "i1", provider: "google" }],
        "i1",
        ["google"],
      ),
    ).toBe(false);
  });

  it("does not count an identity whose provider is not configured", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null },
        [
          { id: "i1", provider: "google" },
          { id: "i2", provider: "github" },
        ],
        "i1",
        ["google"],
      ),
    ).toBe(false);
  });

  it("ignores provider=email identity rows when users.email is empty", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null },
        [{ id: "i1", provider: "email" }],
        "i0",
        ["google"],
      ),
    ).toBe(false);
  });

  it("allows unlinking when username + password login remains", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null, username: "alice_01", password_hash: "pbkdf2-sha256$..." },
        [{ id: "i1", provider: "telegram" }],
        "i1",
        ["telegram"],
      ),
    ).toBe(true);
  });

  it("allows removing one of multiple identities from the same configured provider", () => {
    expect(
      hasUsableLoginMethodAfterUnlink(
        { email: null },
        [
          { id: "i1", provider: "google" },
          { id: "i2", provider: "google" },
        ],
        "i1",
        ["google"],
      ),
    ).toBe(true);
  });
});
