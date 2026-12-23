import { describe, expect, it } from "vitest";
import {
  b64urlDecode,
  b64urlEncode,
  b64urlEncodeString,
  generateSigningKey,
  importPrivateKey,
  importPublicKey,
  newOtpCode,
  newToken,
  parsePrivateJwkInput,
  parsePublicJwkListInput,
  pkceChallenge,
  publicJwkFromPrivate,
  sha256Hex,
  signJwt,
  timingSafeEqual,
  verifyJwt,
  verifyJwtWithKeys,
} from "../src/core/crypto";

describe("base64url", () => {
  it("round-trips arbitrary bytes without padding or unsafe characters", () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    const encoded = b64urlEncode(bytes);
    expect(encoded).not.toMatch(/[+/=]/);
    expect(Array.from(b64urlDecode(encoded))).toEqual(Array.from(bytes));
  });
});

describe("PKCE", () => {
  // Known-answer vector cross-checked against `node:crypto`:
  //   createHash("sha256").update(verifier).digest("base64url")
  // Independent of the Web Crypto implementation under test.
  it("derives the S256 challenge as base64url(sha256(verifier))", async () => {
    await expect(pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r6UJMn6W1syBI")).resolves.toBe(
      "VlxkIWmdwYULsQ1ZDsCP6TvEI-PpEeJw20Qzwz8PPD8",
    );
  });
});

describe("timingSafeEqual", () => {
  it("compares equal and different strings", () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);
  });
});

describe("random helpers", () => {
  it("creates URL-safe tokens of the requested size", () => {
    expect(newToken(16)).toMatch(/^[A-Za-z0-9_-]{22}$/);
  });

  it("creates 6-digit and 8-digit numeric OTP codes", () => {
    for (let i = 0; i < 50; i += 1) expect(newOtpCode()).toMatch(/^\d{6}$/);
    expect(newOtpCode(8)).toMatch(/^\d{8}$/);
  });

  it("hashes with sha256", async () => {
    await expect(sha256Hex("abc")).resolves.toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });
});

describe("RS256 JWTs", () => {
  it("signs and verifies a token, rejecting wrong issuer and expired tokens", async () => {
    const { privateJwk, publicJwk } = await generateSigningKey();
    const privateKey = await importPrivateKey(privateJwk);
    const publicKey = await importPublicKey(publicJwk);
    expect(publicJwk.alg).toBe("RS256");
    expect(publicJwk.use).toBe("sig");
    expect(publicJwk.kid.length).toBeGreaterThan(0);

    const now = Math.floor(Date.now() / 1000);
    const token = await signJwt(
      { alg: "RS256", typ: "JWT", kid: publicJwk.kid },
      { iss: "https://auth.example.com", sub: "user-1", exp: now + 60 },
      privateKey,
    );

    const verified = await verifyJwt(token, publicKey, { issuer: "https://auth.example.com" });
    expect(verified?.payload.sub).toBe("user-1");

    expect(await verifyJwt(token, publicKey, { issuer: "https://other.example.com" })).toBeNull();
    expect(
      await verifyJwt(token, publicKey, { issuer: "https://auth.example.com", now: now + 120 }),
    ).toBeNull();
  });

  it("rejects tampered payloads and foreign public keys", async () => {
    const first = await generateSigningKey();
    const second = await generateSigningKey();
    const privateKey = await importPrivateKey(first.privateJwk);
    const firstPublicKey = await importPublicKey(first.publicJwk);
    const secondPublicKey = await importPublicKey(second.publicJwk);

    const now = Math.floor(Date.now() / 1000);
    const token = await signJwt(
      { alg: "RS256", typ: "JWT", kid: first.publicJwk.kid },
      { iss: "iss", sub: "user-1", exp: now + 60 },
      privateKey,
    );

    const [header, , signature] = token.split(".") as [string, string, string];
    const forgedPayload = b64urlEncodeString(
      JSON.stringify({ iss: "iss", sub: "admin", exp: now + 60 }),
    );

    expect(await verifyJwt(`${header}.${forgedPayload}.${signature}`, firstPublicKey)).toBeNull();
    expect(await verifyJwt(token, secondPublicKey)).toBeNull();
  });
});

describe("JWK helpers", () => {
  it("derives a stable kid from the same key", async () => {
    const { privateJwk } = await generateSigningKey();
    const a = await publicJwkFromPrivate(privateJwk);
    const b = await publicJwkFromPrivate(privateJwk);
    expect(a.kid).toBe(b.kid);
  });

  it("parses raw JSON and base64url-encoded JWKs", async () => {
    const { privateJwk } = await generateSigningKey();
    const json = JSON.stringify(privateJwk);
    const encoded = b64urlEncode(new TextEncoder().encode(json));
    expect(parsePrivateJwkInput(json).n).toBe(privateJwk.n);
    expect(parsePrivateJwkInput(encoded).n).toBe(privateJwk.n);
    expect(() => parsePrivateJwkInput("not-a-jwk")).toThrow();
  });
});

describe("key rotation", () => {
  it("verifies with the key matching the header kid and rejects unknown kids", async () => {
    const first = await generateSigningKey();
    const second = await generateSigningKey();
    const firstPrivateKey = await importPrivateKey(first.privateJwk);
    const keys = [
      { kid: first.publicJwk.kid, publicKey: await importPublicKey(first.publicJwk) },
      { kid: second.publicJwk.kid, publicKey: await importPublicKey(second.publicJwk) },
    ];
    const now = Math.floor(Date.now() / 1000);

    const token = await signJwt(
      { alg: "RS256", typ: "JWT", kid: first.publicJwk.kid },
      { iss: "iss", sub: "user-1", exp: now + 60 },
      firstPrivateKey,
    );
    const verified = await verifyJwtWithKeys(token, keys, { issuer: "iss" });
    expect(verified?.payload.sub).toBe("user-1");
    expect(verified?.header.kid).toBe(first.publicJwk.kid);

    // A token signed with a key whose kid is not in the set must not be
    // accepted just because another key in the set could verify it.
    const unknownKidToken = await signJwt(
      { alg: "RS256", typ: "JWT", kid: "unknown-kid" },
      { iss: "iss", sub: "user-1", exp: now + 60 },
      firstPrivateKey,
    );
    expect(await verifyJwtWithKeys(unknownKidToken, keys, { issuer: "iss" })).toBeNull();
  });

  it("parses legacy public JWK lists and fills in missing kids", async () => {
    const { publicJwk } = await generateSigningKey();
    const withoutKid = { kty: publicJwk.kty, n: publicJwk.n, e: publicJwk.e };

    const parsedRaw = await parsePublicJwkListInput(JSON.stringify([withoutKid]));
    expect(parsedRaw).toHaveLength(1);
    expect(parsedRaw[0]?.kid).toBe(publicJwk.kid);

    const encoded = b64urlEncode(new TextEncoder().encode(JSON.stringify([publicJwk])));
    const parsedEncoded = await parsePublicJwkListInput(encoded);
    expect(parsedEncoded[0]?.kid).toBe(publicJwk.kid);

    await expect(parsePublicJwkListInput("")).resolves.toEqual([]);
    await expect(parsePublicJwkListInput("not-a-list")).rejects.toThrow();
    await expect(parsePublicJwkListInput(JSON.stringify([{ kty: "RSA" }]))).rejects.toThrow();
  });
});
