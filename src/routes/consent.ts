import { Hono } from "hono";
import type { Context } from "hono";
import type { AppEnv, AppRow } from "../types";
import { writeAudit } from "../core/audit";
import { grantConsent } from "../core/consent";
import { sameOriginCsrf } from "../core/csrf";
import { getAppByClientId } from "../core/db";
import { NO_STORE_HEADERS, noStoreRedirect } from "../core/http";
import { logEvent } from "../core/log";
import { clientIp } from "../core/ratelimit";
import { getSession } from "../core/session";
import { normalizeScope, parseJsonArray, scopeAllowed } from "../core/util";
import { consentPage, messagePage } from "../views/pages";

const app = new Hono<AppEnv>();
const NO_STORE = NO_STORE_HEADERS;

const SCOPE_DESCRIPTIONS: Record<string, string> = {
  openid: "Verify your identity and sign you in",
  profile: "Read your display name and avatar",
  email: "Read your email address",
};

interface ConsentRequest {
  next: string;
  client: AppRow;
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
}

function parseNext(value: string): URL | null {
  if (value.length > 4096 || !value.startsWith("/authorize?")) return null;
  // Reject control characters (response-splitting in the Location header) and
  // backslashes; the URL must stay on the same internal origin.
  if (/[\u0000-\u001f\u007f\\]/.test(value)) return null;
  try {
    const url = new URL(value, "http://internal.invalid");
    if (url.origin !== "http://internal.invalid" || url.pathname !== "/authorize") return null;
    return url;
  } catch {
    return null;
  }
}

function consentError(c: Context<AppEnv>, status: 400, title: string, message: string): Response {
  return c.html(
    messagePage({
      brand: c.get("tenant").brand.name,
      title,
      message,
      href: "/",
      linkLabel: "Back to home",
    }),
    status,
    NO_STORE,
  );
}

async function loadConsentRequest(
  c: Context<AppEnv>,
  nextValue: string,
): Promise<ConsentRequest | Response> {
  const tenant = c.get("tenant");
  const nextUrl = parseNext(nextValue);
  if (!nextUrl) {
    return consentError(c, 400, "Invalid request", "The authorization request could not be read.");
  }
  const clientId = nextUrl.searchParams.get("client_id") ?? "";
  const redirectUri = nextUrl.searchParams.get("redirect_uri") ?? "";
  const scope = normalizeScope(nextUrl.searchParams.get("scope") ?? "");
  const client = await getAppByClientId(tenant.db, clientId);
  if (!client) {
    return consentError(
      c,
      400,
      "Unknown client",
      "The client_id is missing or is not registered with this identity provider.",
    );
  }
  if (!redirectUri || !parseJsonArray(client.redirect_uris_json).includes(redirectUri)) {
    return consentError(
      c,
      400,
      "Invalid redirect_uri",
      "The redirect_uri is missing or is not registered for this client.",
    );
  }
  if (!scopeAllowed(scope, client.scopes)) {
    return consentError(
      c,
      400,
      "Invalid scope",
      "One or more requested scopes are not allowed for this client.",
    );
  }
  return {
    next: nextValue,
    client,
    clientId,
    redirectUri,
    scope,
    state: nextUrl.searchParams.get("state") ?? "",
  };
}

app.get("/consent", async (c) => {
  const loaded = await loadConsentRequest(c, c.req.query("next") ?? "");
  if (loaded instanceof Response) return loaded;
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) {
    return noStoreRedirect(c, `/login?next=${encodeURIComponent(loaded.next)}`);
  }

  let redirectOrigin = "";
  try {
    redirectOrigin = new URL(loaded.redirectUri).origin;
  } catch {
    // redirect_uri was validated against the client whitelist above
  }
  const scopes = loaded.scope
    .split(" ")
    .filter(Boolean)
    .map((name) => ({ name, description: SCOPE_DESCRIPTIONS[name] ?? "Access your account" }));

  return c.html(
    consentPage({
      brand: tenant.brand.name,
      appName: loaded.client.name,
      clientId: loaded.clientId,
      redirectOrigin,
      scopes,
      userEmail: session.user.email ?? session.user.id,
      next: loaded.next,
    }),
    200,
    NO_STORE,
  );
});

app.post("/consent", sameOriginCsrf(), async (c) => {
  const body = await c.req.parseBody();
  const nextValue = typeof body["next"] === "string" ? body["next"] : "";
  const decision = typeof body["decision"] === "string" ? body["decision"] : "";
  const loaded = await loadConsentRequest(c, nextValue);
  if (loaded instanceof Response) return loaded;
  const tenant = c.get("tenant");
  const session = await getSession(c, tenant.db);
  if (!session) {
    return noStoreRedirect(c, `/login?next=${encodeURIComponent(loaded.next)}`);
  }

  if (decision !== "approve") {
    logEvent("info", "consent_denied", { client_id: loaded.clientId, user_id: session.user.id });
    await writeAudit(tenant.db, {
      actorUserId: session.user.id,
      action: "consent_denied",
      target: loaded.clientId,
      ip: clientIp(c) || null,
    });
    const url = new URL(loaded.redirectUri);
    url.searchParams.set("error", "access_denied");
    url.searchParams.set("error_description", "The user denied the authorization request");
    if (loaded.state) url.searchParams.set("state", loaded.state);
    return noStoreRedirect(c, url.toString());
  }

  const merged = await grantConsent(tenant.db, session.user.id, loaded.clientId, loaded.scope);
  logEvent("info", "consent_granted", {
    client_id: loaded.clientId,
    user_id: session.user.id,
    scope: loaded.scope,
  });
  await writeAudit(tenant.db, {
    actorUserId: session.user.id,
    action: "consent_granted",
    target: loaded.clientId,
    ip: clientIp(c) || null,
    meta: { scope: merged },
  });
  return noStoreRedirect(c, loaded.next);
});

export default app;
