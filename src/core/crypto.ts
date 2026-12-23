/**
 * Minimal Web Crypto helpers: RS256 JWTs, PKCE, SHA-256 hashing, random tokens.
 * Only runtime built-ins are used (no `jose`, no Node polyfills), so the module
 * runs on Cloudflare Workers and can be unit tested directly in Node.js.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  d?: string;
  p?: string;
  q?: string;
  dp?: string;
  dq?: string;
  qi?: string;
}

export interface PublicJwk extends Jwk {
  kty: "RSA";
  kid: string;
  alg: string;
  use: string;
  n: string;
  e: string;
}

export interface JwtHeader {
  alg: string;
  typ?: string;
  kid?: string;
}

export interface VerifiedJwt {
  header: JwtHeader;
  payload: Record<string, unknown>;
}

export interface VerifyJwtOptions {
  issuer?: string;
  /** Override "now" (unix seconds); used by tests. */
  now?: number;
}

const RSA_IMPORT_ALGORITHM = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;

// ---------------------------------------------------------------------------
// base64url
// ---------------------------------------------------------------------------

export function b64urlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlEncodeString(value: string): string {
  return b64urlEncode(encoder.encode(value));
}

export function b64urlDecode(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = base64.length % 4;
  const padded = remainder === 2 ? `${base64}==` : remainder === 3 ? `${base64}=` : base64;
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function b64urlDecodeToString(value: string): string {
  return decoder.decode(b64urlDecode(value));
}

// ---------------------------------------------------------------------------
// random / hashing
// ---------------------------------------------------------------------------

export function newToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return b64urlEncode(bytes);
}

export function newId(): string {
  return crypto.randomUUID();
}

/** 6-digit numeric code generated with rejection sampling (no modulo bias). */
export function newOtpCode(digits = 6): string {
  const range = 10 ** digits;
  const limit = Math.floor(0x1_0000_0000 / range) * range;
  const buffer = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buffer);
    const value = buffer[0] ?? 0;
    if (value < limit) return String(value % range).padStart(digits, "0");
  }
}

export async function sha256Bytes(value: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return new Uint8Array(digest);
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export async function sha256Hex(value: string): Promise<string> {
  return toHex(await sha256Bytes(value));
}

/** HMAC-SHA256 over UTF-8 `message`; `key` may be raw bytes or a UTF-8 string. */
export async function hmacSha256Bytes(key: Uint8Array | string, message: string): Promise<Uint8Array> {
  const keyBytes = typeof key === "string" ? encoder.encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(message));
  return new Uint8Array(signature);
}

export async function hmacSha256Hex(key: Uint8Array | string, message: string): Promise<string> {
  return toHex(await hmacSha256Bytes(key, message));
}

/** PKCE S256: BASE64URL(SHA256(code_verifier)). */
export async function pkceChallenge(verifier: string): Promise<string> {
  return b64urlEncode(await sha256Bytes(verifier));
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---------------------------------------------------------------------------
// Password hashing (PBKDF2-SHA256, Web Crypto only)
// ---------------------------------------------------------------------------

const PBKDF2_ITERATIONS = 100_000;
const PBKDF2_SALT_BYTES = 16;
const PBKDF2_KEY_BITS = 256;
const PBKDF2_PREFIX = "pbkdf2-sha256";
const PASSWORD_MAX_ITERATIONS = 2_000_000;

async function pbkdf2Sha256(
  password: string,
  salt: Uint8Array,
  iterations: number,
  keyBits: number,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    key,
    keyBits,
  );
  return new Uint8Array(bits);
}

/** Produces `pbkdf2-sha256$<iterations>$<salt>$<hash>` with a random salt. */
export async function hashPassword(password: string): Promise<string> {
  const salt = new Uint8Array(PBKDF2_SALT_BYTES);
  crypto.getRandomValues(salt);
  const derived = await pbkdf2Sha256(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
  return `${PBKDF2_PREFIX}$${PBKDF2_ITERATIONS}$${b64urlEncode(salt)}$${b64urlEncode(derived)}`;
}

/** Constant-time verification of a password against its stored hash. */
export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 4) return false;
  const [prefix, iterationsRaw, saltRaw, hashRaw] = parts;
  if (prefix !== PBKDF2_PREFIX || !iterationsRaw || !saltRaw || !hashRaw) return false;
  const iterations = Number(iterationsRaw);
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > PASSWORD_MAX_ITERATIONS) {
    return false;
  }
  let salt: Uint8Array;
  let expected: Uint8Array;
  try {
    salt = b64urlDecode(saltRaw);
    expected = b64urlDecode(hashRaw);
  } catch {
    return false;
  }
  if (salt.length < 8 || expected.length < 16) return false;
  const derived = await pbkdf2Sha256(password, salt, iterations, expected.length * 8);
  return timingSafeEqual(toHex(derived), toHex(expected));
}

// ---------------------------------------------------------------------------
// RSA keys (JWK)
// ---------------------------------------------------------------------------

function pickJwkFields(source: JsonWebKey, fields: string[]): Jwk {
  const record = source as unknown as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const field of fields) {
    const value = record[field];
    if (typeof value === "string") out[field] = value;
  }
  return out as unknown as Jwk;
}

/** RFC 7638 JWK thumbprint, truncated to 16 hex chars, used as `kid`. */
export async function jwkThumbprint(jwk: Jwk): Promise<string> {
  if (!jwk.e || !jwk.n) throw new Error("RSA JWK is missing `e` or `n`");
  // RFC 7638 requires the members in lexicographic order: e, kty, n.
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  return (await sha256Hex(canonical)).slice(0, 16);
}

/** Derive the public JWKS entry (with `kid`, `alg`, `use`) from a private JWK. */
export async function publicJwkFromPrivate(privateJwk: Jwk): Promise<PublicJwk> {
  if (privateJwk.kty !== "RSA" || !privateJwk.n || !privateJwk.e) {
    throw new Error("Only RSA private JWKs are supported");
  }
  const kid = await jwkThumbprint(privateJwk);
  return { kty: "RSA", n: privateJwk.n, e: privateJwk.e, kid, alg: "RS256", use: "sig" };
}

export async function generateSigningKey(): Promise<{ privateJwk: Jwk; publicJwk: PublicJwk }> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const exported = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;
  const privateJwk = pickJwkFields(exported, ["kty", "n", "e", "d", "p", "q", "dp", "dq", "qi"]);
  const publicJwk = await publicJwkFromPrivate(privateJwk);
  return { privateJwk, publicJwk };
}

export async function importPrivateKey(jwk: Jwk): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk as unknown as JsonWebKey,
    RSA_IMPORT_ALGORITHM,
    false,
    ["sign"],
  );
}

export async function importPublicKey(jwk: Jwk): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "jwk",
    jwk as unknown as JsonWebKey,
    RSA_IMPORT_ALGORITHM,
    false,
    ["verify"],
  );
}

/**
 * Accepts either a raw JWK JSON string or a base64url-encoded JWK JSON string
 * (the encoded form is what `scripts/generate-keys.mjs` writes to `.dev.vars`,
 * because it is safe for dotenv parsing).
 */
export function parsePrivateJwkInput(raw: string): Jwk {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("JWT_PRIVATE_JWK is empty");
  const json = trimmed.startsWith("{") ? trimmed : b64urlDecodeToString(trimmed);
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("JWT_PRIVATE_JWK is not valid JSON / base64url");
  }
  if (!parsed || typeof parsed !== "object" || typeof (parsed as { kty?: unknown }).kty !== "string") {
    throw new Error("JWT_PRIVATE_JWK is not a valid JWK");
  }
  return parsed as Jwk;
}

/**
 * Accepts a raw JSON array (or a base64url-encoded JSON array) of RSA public
 * JWKs, as used by `JWT_LEGACY_PUBLIC_JWKS` to keep previously active signing
 * keys verifiable during a rotation. Entries without `kid` get the RFC 7638
 * thumbprint, so `kid` always matches what the key produced when it was active.
 */
export async function parsePublicJwkListInput(raw: string): Promise<PublicJwk[]> {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const json = trimmed.startsWith("[") ? trimmed : b64urlDecodeToString(trimmed);
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("JWT_LEGACY_PUBLIC_JWKS is not valid JSON / base64url");
  }
  if (!Array.isArray(parsed)) {
    throw new Error("JWT_LEGACY_PUBLIC_JWKS must be a JSON array of public JWKs");
  }
  const out: PublicJwk[] = [];
  for (const item of parsed) {
    const jwk = item as Partial<Jwk> | null;
    if (!jwk || typeof jwk !== "object" || jwk.kty !== "RSA" || !jwk.n || !jwk.e) {
      throw new Error("JWT_LEGACY_PUBLIC_JWKS contains an invalid RSA public JWK");
    }
    const kid = typeof jwk.kid === "string" && jwk.kid ? jwk.kid : await jwkThumbprint(jwk as Jwk);
    out.push({ kty: "RSA", n: jwk.n, e: jwk.e, kid, alg: "RS256", use: "sig" });
  }
  return out;
}

// ---------------------------------------------------------------------------
// JWT (RS256 only)
// ---------------------------------------------------------------------------

export async function signJwt(
  header: JwtHeader,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const encodedHeader = b64urlEncodeString(JSON.stringify(header));
  const encodedPayload = b64urlEncodeString(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${b64urlEncode(new Uint8Array(signature))}`;
}

interface DecodedJwt {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: string;
}

function decodeJwt(token: string): DecodedJwt | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const headerPart = parts[0] ?? "";
  const payloadPart = parts[1] ?? "";
  const signaturePart = parts[2] ?? "";
  if (!headerPart || !payloadPart || !signaturePart) return null;

  let header: JwtHeader;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64urlDecodeToString(headerPart)) as JwtHeader;
    payload = JSON.parse(b64urlDecodeToString(payloadPart)) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (header.alg !== "RS256") return null;
  return { header, payload, signingInput: `${headerPart}.${payloadPart}`, signature: signaturePart };
}

async function verifyDecoded(
  decoded: DecodedJwt,
  publicKey: CryptoKey,
  options: VerifyJwtOptions,
): Promise<VerifiedJwt | null> {
  let valid: boolean;
  try {
    valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      b64urlDecode(decoded.signature),
      encoder.encode(decoded.signingInput),
    );
  } catch {
    return null;
  }
  if (!valid) return null;

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const exp = decoded.payload.exp;
  if (typeof exp !== "number" || exp <= now) return null;
  if (options.issuer && decoded.payload.iss !== options.issuer) return null;

  return { header: decoded.header, payload: decoded.payload };
}

/**
 * Verifies signature, `exp` (required) and optionally `iss`.
 * Returns `null` for any invalid token instead of throwing.
 */
export async function verifyJwt(
  token: string,
  publicKey: CryptoKey,
  options: VerifyJwtOptions = {},
): Promise<VerifiedJwt | null> {
  const decoded = decodeJwt(token);
  if (!decoded) return null;
  return verifyDecoded(decoded, publicKey, options);
}

export interface JwtVerificationKey {
  kid: string;
  publicKey: CryptoKey;
}

/**
 * Verifies a token against a set of keys. The key whose `kid` matches the token
 * header wins; when the header carries no `kid`, every key is tried in order.
 * This is what makes key rotation possible: the active key signs, legacy public
 * keys still verify tokens issued before the rotation.
 */
export async function verifyJwtWithKeys(
  token: string,
  keys: JwtVerificationKey[],
  options: VerifyJwtOptions = {},
): Promise<VerifiedJwt | null> {
  const decoded = decodeJwt(token);
  if (!decoded) return null;
  const kid = typeof decoded.header.kid === "string" ? decoded.header.kid : "";
  const candidates = kid ? keys.filter((key) => key.kid === kid) : keys;
  for (const candidate of candidates) {
    const verified = await verifyDecoded(decoded, candidate.publicKey, options);
    if (verified) return verified;
  }
  return null;
}
