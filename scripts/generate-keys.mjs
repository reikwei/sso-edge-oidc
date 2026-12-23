// Generates an RS256 key pair for JWT signing.
//
// Usage:
//   node scripts/generate-keys.mjs >> .dev.vars   # appends JWT_PRIVATE_JWK=<base64url(json)>
//   node scripts/generate-keys.mjs --json         # prints the raw JWK JSON
//
// The base64url form is used for .dev.vars because it contains no quotes and is
// safe for dotenv parsing. The worker accepts both forms (see parsePrivateJwkInput).
//
// For production:
//   node scripts/generate-keys.mjs --json | npx wrangler secret put JWT_PRIVATE_JWK
const { subtle } = globalThis.crypto;

const { privateKey } = await subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"],
);

const exported = await subtle.exportKey("jwk", privateKey);
const fields = ["kty", "n", "e", "d", "p", "q", "dp", "dq", "qi"];
const privateJwk = Object.fromEntries(
  fields.filter((field) => typeof exported[field] === "string").map((field) => [field, exported[field]]),
);
const json = JSON.stringify(privateJwk);

if (process.argv.includes("--json")) {
  process.stdout.write(`${json}\n`);
} else {
  process.stdout.write(`JWT_PRIVATE_JWK=${Buffer.from(json, "utf8").toString("base64url")}\n`);
}
process.stderr.write("Generated a new RS256 key pair (kid is derived from the public JWK).\n");
