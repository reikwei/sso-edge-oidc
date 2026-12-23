import {
  importPrivateKey,
  importPublicKey,
  parsePrivateJwkInput,
  parsePublicJwkListInput,
  publicJwkFromPrivate,
} from "./crypto";
import type { Env, SigningKey, SigningKeySet, TenantContext, VerificationKey } from "../types";

interface CachedSigning {
  raw: string;
  legacyRaw: string;
  keys: SigningKeySet;
}

// Signing / verification keys are imported once per isolate and reused across requests.
let cachedSigning: CachedSigning | null = null;

async function loadSigningKeys(env: Env): Promise<SigningKeySet> {
  const raw = env.JWT_PRIVATE_JWK ?? "";
  if (!raw.trim()) {
    throw new Error(
      "JWT_PRIVATE_JWK is not configured. Generate one with `node scripts/generate-keys.mjs >> .dev.vars` (local) or `npx wrangler secret put JWT_PRIVATE_JWK` (production).",
    );
  }
  const legacyRaw = env.JWT_LEGACY_PUBLIC_JWKS ?? "";
  if (cachedSigning && cachedSigning.raw === raw && cachedSigning.legacyRaw === legacyRaw) {
    return cachedSigning.keys;
  }

  const privateJwk = parsePrivateJwkInput(raw);
  const publicJwk = await publicJwkFromPrivate(privateJwk);
  const [privateKey, publicKey] = await Promise.all([
    importPrivateKey(privateJwk),
    importPublicKey(publicJwk),
  ]);
  const active: SigningKey = {
    kid: publicJwk.kid,
    alg: "RS256",
    privateJwk,
    publicJwk,
    privateKey,
    publicKey,
  };

  const verification: VerificationKey[] = [active];
  for (const legacyPublicJwk of await parsePublicJwkListInput(legacyRaw)) {
    if (verification.some((key) => key.kid === legacyPublicJwk.kid)) continue;
    verification.push({
      kid: legacyPublicJwk.kid,
      alg: "RS256",
      publicJwk: legacyPublicJwk,
      publicKey: await importPublicKey(legacyPublicJwk),
    });
  }

  const keys: SigningKeySet = { active, verification };
  cachedSigning = { raw, legacyRaw, keys };
  return keys;
}

/**
 * Single-tenant resolver for the open source edition.
 *
 * Everything downstream reads `issuer`, `db` and `kv` from this context, so a
 * hosted SaaS shell only has to replace this function with a Host -> tenant
 * lookup and nothing in the protocol routes changes.
 */
export async function resolveTenant(_request: Request, env: Env): Promise<TenantContext> {
  const issuer = (env.ISSUER_URL ?? "").trim().replace(/\/+$/, "");
  if (!issuer) {
    throw new Error(
      "ISSUER_URL is not configured. Add it to .dev.vars (local) or `npx wrangler deploy --var ISSUER_URL:https://auth.example.com`.",
    );
  }

  // Safety net: `log` mail mode prints OTP codes to the worker log, so it must
  // never be reachable from a non-local (https) issuer in production.
  const mailProvider = (env.MAIL_PROVIDER || "log").trim().toLowerCase();
  if (!issuer.startsWith("http://") && mailProvider === "log") {
    throw new Error(
      "MAIL_PROVIDER=log is only allowed for local development. Configure MAIL_PROVIDER=resend or brevo (with MAIL_API_KEY and MAIL_FROM) before deploying.",
    );
  }

  return {
    id: "default",
    issuer,
    db: env.DB,
    kv: env.KV,
    signing: await loadSigningKeys(env),
    brand: { name: env.SITE_NAME?.trim() || "Edge OIDC" },
  };
}
