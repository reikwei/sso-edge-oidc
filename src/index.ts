import { Hono } from "hono";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";
import type { AppEnv, Env } from "./types";
import { NO_STORE_HEADERS } from "./core/http";
import { logEvent } from "./core/log";
import { runMaintenance } from "./core/maintenance";
import { resolveTenant } from "./core/tenant";
import { turnstileConfig } from "./core/turnstile";
import { messagePage } from "./views/pages";
import wellKnownRoutes from "./routes/well-known";
import oauthRoutes from "./routes/oauth";
import authRoutes from "./routes/auth";
import adminRoutes from "./routes/admin";
import apiRoutes from "./routes/api";
import consentRoutes from "./routes/consent";
import socialRoutes from "./routes/social";
import accountRoutes from "./routes/account";

const app = new Hono<AppEnv>();
const NO_STORE = NO_STORE_HEADERS;

// Security headers for every response. The HTML views are server-rendered with
// inline CSS and zero JavaScript, so the CSP can be extremely strict. The only
// exception is Cloudflare Turnstile: when the operator explicitly enables it
// (TURNSTILE_ENABLED + keys configured), login/verify pages load Cloudflare's
// hosted widget script, so those CSP directives are added dynamically. With
// Turnstile disabled (the default), script-src stays effectively 'none'.
function securityHeaders(allowTurnstile: boolean) {
  return secureHeaders({
    xFrameOptions: "DENY",
    xPermittedCrossDomainPolicies: "none",
    referrerPolicy: "same-origin",
    strictTransportSecurity: "max-age=15552000; includeSubDomains",
    contentSecurityPolicy: {
      defaultSrc: ["'none'"],
      // 'self' for the vendored Tabler stylesheet used by /admin; 'unsafe-inline'
      // for the small inline styles of the login pages.
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "https:", "data:"],
      formAction: ["'self'"],
      baseUri: ["'none'"],
      frameAncestors: ["'none'"],
      ...(allowTurnstile
        ? {
            scriptSrc: ["https://challenges.cloudflare.com"],
            frameSrc: ["https://challenges.cloudflare.com"],
            connectSrc: ["'self'", "https://challenges.cloudflare.com"],
          }
        : {}),
    },
  });
}

const baseSecurityHeaders = securityHeaders(false);
const turnstileSecurityHeaders = securityHeaders(true);
app.use("*", (c, next) =>
  (turnstileConfig(c.env) ? turnstileSecurityHeaders : baseSecurityHeaders)(c, next),
);

// Every request resolves a tenant first (single-tenant by default). All route
// handlers read issuer / db / signing keys from `c.get("tenant")`.
app.use("*", async (c, next) => {
  const tenant = await resolveTenant(c.req.raw, c.env);
  c.set("tenant", tenant);
  await next();
});

app.get("/healthz", (c) => c.json({ ok: true, issuer: c.get("tenant").issuer }));
app.get("/favicon.ico", (c) => c.body(null, 204));

app.route("/.well-known", wellKnownRoutes);
app.route("/", oauthRoutes);
app.route("/", authRoutes);
app.route("/", consentRoutes);
app.route("/", socialRoutes);
app.route("/", accountRoutes);
app.route("/", adminRoutes);
app.route("/", apiRoutes);

app.notFound((c) => {
  const brand = c.get("tenant")?.brand.name ?? "Edge OIDC";
  return c.html(
    messagePage({
      brand,
      title: "Not found",
      message: "The page you requested does not exist.",
      href: "/",
      linkLabel: "Back to home",
    }),
    404,
  );
});

app.onError((error, c) => {
  // Middleware such as CSRF signals a 403 through HTTPException; return its
  // own response instead of turning it into a 500 page.
  if (error instanceof HTTPException) return error.getResponse();
  logEvent("error", "unhandled_error", {
    message: error instanceof Error ? error.message : String(error),
    path: new URL(c.req.url).pathname,
  });
  const brand = c.get("tenant")?.brand.name ?? "Edge OIDC";
  return c.html(
    messagePage({
      brand,
      title: "Something went wrong",
      message: "An unexpected error occurred. Please try again later.",
    }),
    500,
    NO_STORE,
  );
});

export { app };

export default {
  fetch: app.fetch,
  /**
   * Cron Trigger (see wrangler.jsonc): deletes expired rows so D1 stays small.
   * There is no request here, so the tenant resolver is skipped on purpose and
   * the D1 binding is used directly (maintenance is tenant-agnostic).
   */
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const retentionDays = Number.parseInt(env.AUDIT_RETENTION_DAYS ?? "30", 10);
    const auditRetentionDays = Number.isFinite(retentionDays) && retentionDays > 0 ? retentionDays : 30;
    ctx.waitUntil(
      runMaintenance(env.DB, auditRetentionDays)
        .then((result) => logEvent("info", "maintenance_completed", { deleted: result.deleted }))
        .catch((error) =>
          logEvent("error", "maintenance_failed", {
            message: error instanceof Error ? error.message : String(error),
          }),
        ),
    );
  },
};
