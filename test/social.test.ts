import { describe, expect, it } from "vitest";
import { googleProfileFromClaims } from "../src/providers/social/google";
import { githubAuthorizeUrl, pickGithubEmail } from "../src/providers/social/github";
import {
  telegramAuthorizeUrl,
  telegramDataCheckString,
  telegramProfileFromClaims,
  verifyTelegramInitData,
  verifyTelegramLogin,
} from "../src/providers/social/telegram";

const BOT_TOKEN = "123456:TEST_TOKEN_FOR_EDGE_OIDC";
const AUTH_DATE = 1700000000;
const NOW = { now: AUTH_DATE };

// Known answer cross-checked against `node:crypto`:
//   login:   createHmac("sha256", createHash("sha256").update(token).digest()).update(dcs).digest("hex")
//   miniapp: createHmac("sha256", createHmac("sha256", "WebAppData").update(token).digest()).update(dcs).digest("hex")
const LOGIN_HASH = "15cbfc34cec44ab1a06de24af0bf8d4c15812b2b89f720268283017d77b8915e";
const MINIAPP_HASH = "e2d40c085c86da9d6afbaecfc7cf7b9b7848ec1ad78508bef7dc5a1cf919d026";

function validLoginParams(): URLSearchParams {
  return new URLSearchParams({
    auth_date: String(AUTH_DATE),
    first_name: "Test",
    id: "123456789",
    last_name: "User",
    photo_url: "https://t.me/i/userpic/320/test.jpg",
    username: "testuser",
    hash: LOGIN_HASH,
  });
}

describe("Telegram login verification", () => {
  it("builds the sorted data-check-string without the hash field", () => {
    const dcs = telegramDataCheckString([
      ["username", "testuser"],
      ["hash", "abc"],
      ["auth_date", "1700000000"],
      ["id", "123456789"],
    ]);
    expect(dcs).toBe("auth_date=1700000000\nid=123456789\nusername=testuser");
  });

  it("verifies redirect-login params (SHA256(bot_token) key)", async () => {
    const profile = await verifyTelegramLogin(validLoginParams(), BOT_TOKEN, NOW);
    expect(profile).toEqual({
      providerUserId: "123456789",
      name: "Test User",
      picture: "https://t.me/i/userpic/320/test.jpg",
    });
    expect(await verifyTelegramLogin(validLoginParams(), "123456:OTHER_TOKEN", NOW)).toBeNull();
  });

  it("rejects stale auth_date and tampered fields", async () => {
    expect(await verifyTelegramLogin(validLoginParams(), BOT_TOKEN, { now: AUTH_DATE + 301 })).toBeNull();

    const tampered = validLoginParams();
    tampered.set("first_name", "Evil");
    expect(await verifyTelegramLogin(tampered, BOT_TOKEN, NOW)).toBeNull();

    const missingHash = validLoginParams();
    missingHash.delete("hash");
    expect(await verifyTelegramLogin(missingHash, BOT_TOKEN, NOW)).toBeNull();
  });

  it("builds the Telegram OIDC authorize URL with state and PKCE S256", () => {
    const url = new URL(
      telegramAuthorizeUrl(
        { clientId: "9276965809", clientSecret: "secret", botToken: "", botId: "9276965809" },
        {
          origin: "https://sso.example.com",
          redirectUri: "https://sso.example.com/auth/telegram/callback",
          state: "state123",
          codeChallenge: "challenge123",
        },
      ),
    );
    expect(`${url.origin}${url.pathname}`).toBe("https://oauth.telegram.org/auth");
    expect(url.searchParams.get("client_id")).toBe("9276965809");
    expect(url.searchParams.get("origin")).toBe("https://sso.example.com");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "https://sso.example.com/auth/telegram/callback",
    );
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("scope")).toBe("openid profile");
    expect(url.searchParams.get("state")).toBe("state123");
    expect(url.searchParams.get("code_challenge")).toBe("challenge123");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  });

  it("extracts Telegram OIDC id_token claims and rejects wrong issuer/audience", () => {
    const claims: Record<string, unknown> = {
      iss: "https://oauth.telegram.org",
      aud: "9276965809",
      sub: "sub-1",
      id: 123456789,
      name: "Telegram User",
      preferred_username: "tguser",
      picture: "https://cdn4.telesco.pe/file/x.jpg",
    };
    expect(telegramProfileFromClaims(claims, { clientId: "9276965809" })).toEqual({
      providerUserId: "123456789",
      name: "Telegram User",
      picture: "https://cdn4.telesco.pe/file/x.jpg",
    });
    expect(
      telegramProfileFromClaims({ ...claims, aud: 9276965809 }, { clientId: "9276965809" }),
    ).not.toBeNull();
    expect(telegramProfileFromClaims({ ...claims, iss: "https://evil.example" }, { clientId: "9276965809" })).toBeNull();
    expect(telegramProfileFromClaims({ ...claims, aud: "other" }, { clientId: "9276965809" })).toBeNull();
    expect(telegramProfileFromClaims({ ...claims, id: undefined, sub: undefined }, { clientId: "9276965809" })).toBeNull();
  });

  it("verifies Mini App initData (WebAppData key) and extracts the user", async () => {
    const user =
      '{"id":987654321,"first_name":"Mini","last_name":"App","username":"miniapp","photo_url":"https://t.me/i/userpic/320/mini.jpg"}';
    const initData = new URLSearchParams({
      auth_date: String(AUTH_DATE),
      query_id: "AAHdF6IQAAAAAN0XohDhrOrc",
      user,
      hash: MINIAPP_HASH,
    }).toString();

    const profile = await verifyTelegramInitData(initData, BOT_TOKEN, NOW);
    expect(profile).toEqual({
      providerUserId: "987654321",
      name: "Mini App",
      picture: "https://t.me/i/userpic/320/mini.jpg",
    });
    expect(await verifyTelegramInitData(initData.replace("Mini", "Evil"), BOT_TOKEN, NOW)).toBeNull();
    expect(await verifyTelegramInitData("", BOT_TOKEN, NOW)).toBeNull();
    expect(await verifyTelegramInitData(initData, BOT_TOKEN, { now: AUTH_DATE + 301 })).toBeNull();
  });
});

describe("Google ID token claims", () => {
  const claims: Record<string, unknown> = {
    iss: "https://accounts.google.com",
    aud: "google-client",
    sub: "1234567890",
    email: "user@example.com",
    email_verified: true,
    name: "Google User",
    picture: "https://example.com/avatar.png",
  };

  it("accepts verified Google claims with matching aud (nonce optional for One Tap)", () => {
    expect(googleProfileFromClaims(claims, { clientId: "google-client" })).toEqual({
      providerUserId: "1234567890",
      email: "user@example.com",
      name: "Google User",
      picture: "https://example.com/avatar.png",
    });
    expect(
      googleProfileFromClaims({ ...claims, nonce: "n-1" }, { clientId: "google-client", nonce: "n-1" }),
    ).not.toBeNull();
  });

  it("rejects wrong aud/nonce, missing fields and unverified email", () => {
    expect(googleProfileFromClaims(claims, { clientId: "other-client" })).toBeNull();
    expect(googleProfileFromClaims({ ...claims, iss: "https://evil.example.com" }, { clientId: "google-client" })).toBeNull();
    expect(googleProfileFromClaims(claims, { clientId: "google-client", nonce: "expected" })).toBeNull();
    expect(
      googleProfileFromClaims({ ...claims, email_verified: false }, { clientId: "google-client" }),
    ).toBeNull();
    expect(googleProfileFromClaims({ ...claims, sub: "" }, { clientId: "google-client" })).toBeNull();
  });
});

describe("GitHub helpers", () => {
  it("builds the authorize URL with state, email scope and no client secret", () => {
    const url = new URL(
      githubAuthorizeUrl(
        { clientId: "gh-client", clientSecret: "gh-secret" },
        { redirectUri: "https://auth.example.com/auth/github/callback", state: "abc123" },
      ),
    );
    expect(`${url.origin}${url.pathname}`).toBe("https://github.com/login/oauth/authorize");
    expect(url.searchParams.get("client_id")).toBe("gh-client");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "https://auth.example.com/auth/github/callback",
    );
    expect(url.searchParams.get("scope")).toBe("read:user user:email");
    expect(url.searchParams.get("state")).toBe("abc123");
    expect(url.toString()).not.toContain("gh-secret");
  });

  it("only picks verified emails and prefers the primary one", () => {
    expect(
      pickGithubEmail([
        { email: "public@example.com", primary: true, verified: false },
        { email: "verified@example.com", primary: false, verified: true },
      ]),
    ).toBe("verified@example.com");
    expect(
      pickGithubEmail([
        { email: "second@example.com", primary: false, verified: true },
        { email: "primary@example.com", primary: true, verified: true },
      ]),
    ).toBe("primary@example.com");
    expect(pickGithubEmail([{ email: "unverified@example.com", primary: true, verified: false }])).toBeNull();
    expect(pickGithubEmail([])).toBeNull();
  });
});
