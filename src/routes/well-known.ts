import { Hono } from "hono";
import type { AppEnv } from "../types";

const app = new Hono<AppEnv>();

const CACHE_HEADERS = { "cache-control": "public, max-age=3600" };
// Shorter than the discovery document: after a key rotation clients must be
// able to pick up the new kid (and drop the retired one) within minutes.
const JWKS_CACHE_HEADERS = { "cache-control": "public, max-age=300" };

app.get("/openid-configuration", (c) => {
  const { issuer } = c.get("tenant");
  return c.json(
    {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/.well-known/jwks.json`,
      end_session_endpoint: `${issuer}/logout`,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      scopes_supported: ["openid", "profile", "email"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      revocation_endpoint: `${issuer}/revoke`,
      revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      code_challenge_methods_supported: ["S256"],
      prompt_values_supported: ["none", "login"],
      claims_supported: [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "sid",
        "email",
        "email_verified",
        "name",
        "preferred_username",
        "picture",
        "nonce",
      ],
    },
    200,
    CACHE_HEADERS,
  );
});

// The public keys are derived from the private key secret on every isolate
// start, so this endpoint never touches D1 or KV. Caching is left to HTTP/CDN.
// During a key rotation the active key comes first, followed by the legacy
// public keys listed in JWT_LEGACY_PUBLIC_JWKS.
app.get("/jwks.json", (c) => {
  const { verification } = c.get("tenant").signing;
  return c.json(
    {
      keys: verification.map((key) => ({
        kty: "RSA",
        kid: key.kid,
        alg: key.alg,
        use: key.publicJwk.use,
        n: key.publicJwk.n,
        e: key.publicJwk.e,
      })),
    },
    200,
    JWKS_CACHE_HEADERS,
  );
});

export default app;
