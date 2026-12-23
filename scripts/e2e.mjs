// End-to-end check of the full OIDC authorization code + PKCE flow against a
// running `npm run dev` worker.
//
// Requirements:
//   - the worker is running with MAIL_PROVIDER=log and its stdout is captured
//     to .wrangler/e2e-worker.log (or pass --otp-log <path>)
//   - an OAuth app registered with the e2e redirect URIs:
//       node scripts/create-app.mjs --name "e2e" \
//         --redirect-uris http://127.0.0.1:8787/e2e-callback \
//         --post-logout http://127.0.0.1:8787/e2e-post-logout
//
// Usage:
//   node scripts/e2e.mjs --client-id <id> --client-secret <secret> [--issuer http://127.0.0.1:8787]
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

function option(name, fallback = "") {
  const index = process.argv.indexOf(`--${name}`);
  if (index < 0) return fallback;
  const value = process.argv[index + 1];
  return value === undefined || value.startsWith("--") ? fallback : value;
}

const issuer = option("issuer", "http://127.0.0.1:8787").replace(/\/+$/, "");
const clientId = option("client-id", process.env.E2E_CLIENT_ID ?? "");
const clientSecret = option("client-secret", process.env.E2E_CLIENT_SECRET ?? "");
const redirectUri = option("redirect-uri", `${issuer}/e2e-callback`);
const postLogoutUri = option("post-logout-uri", `${issuer}/e2e-post-logout`);
const email = option("email", `e2e+${Date.now()}@example.com`);
const otpLog = option("otp-log", ".wrangler/e2e-worker.log");

if (!clientId || !clientSecret) {
  console.error(
    "Missing --client-id / --client-secret. Create an app with scripts/create-app.mjs first.",
  );
  process.exit(1);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
let stepCount = 0;
function pass(message) {
  stepCount += 1;
  console.log(`  OK  ${String(stepCount).padStart(2, "0")} ${message}`);
}

function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

function request(url, init = {}) {
  return fetch(url, { redirect: "manual", ...init });
}

function locationOf(response) {
  const location = response.headers.get("location");
  assert.ok(location, "expected a Location header");
  return location;
}

function sessionCookie(response) {
  for (const cookie of response.headers.getSetCookie()) {
    const match = /^eo_session=([^;]+)/.exec(cookie);
    if (match) return match[1];
  }
  return null;
}

function formPost(url, fields, headers = {}) {
  return request(url, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      // Browser form posts are same-origin and carry Origin; the IdP's CSRF
      // guard requires it (or Sec-Fetch-Site: same-origin).
      origin: issuer,
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });
}

async function waitForOtp(logPath, targetEmail, timeoutMs = 20000) {
  const escaped = targetEmail.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`to=${escaped}[^\\r\\n]*verification code is (\\d{6})`, "g");
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (existsSync(logPath)) {
      const content = readFileSync(logPath, "utf8");
      let match;
      let last = null;
      while ((match = pattern.exec(content)) !== null) last = match[1];
      if (last) return last;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `No OTP found in ${logPath} for ${targetEmail} within ${timeoutMs}ms. Is the worker running with MAIL_PROVIDER=log and stdout redirected to that file?`,
      );
    }
    await sleep(250);
  }
}

// ---------------------------------------------------------------------------
// 1. Discovery + JWKS
// ---------------------------------------------------------------------------

const discoveryRes = await request(`${issuer}/.well-known/openid-configuration`);
assert.equal(discoveryRes.status, 200);
const discovery = await discoveryRes.json();
assert.equal(discovery.issuer, issuer);
assert.equal(discovery.token_endpoint, `${issuer}/token`);
assert.equal(discovery.authorization_endpoint, `${issuer}/authorize`);
assert.ok(discovery.code_challenge_methods_supported.includes("S256"));
assert.ok(discovery.grant_types_supported.includes("refresh_token"));
assert.ok(discovery.grant_types_supported.includes("client_credentials"));
assert.equal(discovery.revocation_endpoint, `${issuer}/revoke`);
assert.ok(discovery.claims_supported.includes("auth_time"));
assert.ok(discovery.claims_supported.includes("sid"));
pass("OIDC discovery document is served and matches ISSUER_URL");

// Security headers are applied to every response.
assert.equal(discoveryRes.headers.get("x-content-type-options"), "nosniff");
assert.equal(discoveryRes.headers.get("x-frame-options"), "DENY");
assert.ok(
  (discoveryRes.headers.get("content-security-policy") ?? "").includes("default-src 'none'"),
  "expected a strict CSP header",
);
pass("responses carry the standard security headers (CSP, X-Frame-Options, nosniff)");

// The /admin Tabler stylesheet is vendored and served by Workers Static Assets
// (no public CDN involved).
const tablerCss = await request(`${issuer}/assets/tabler-1.8.4.min.css`);
assert.equal(tablerCss.status, 200);
assert.ok(
  (tablerCss.headers.get("content-type") ?? "").includes("text/css"),
  "expected text/css for the Tabler stylesheet",
);
assert.ok((await tablerCss.text()).includes("Tabler v1.8.4"));
pass("the /admin Tabler stylesheet is served by the worker's own static assets");

const jwksRes = await request(discovery.jwks_uri);
assert.equal(jwksRes.status, 200);
const jwks = await jwksRes.json();
const jwk = jwks.keys[0];
assert.equal(jwk.kty, "RSA");
assert.equal(jwk.alg, "RS256");
const publicKey = await crypto.subtle.importKey(
  "jwk",
  jwk,
  { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
  false,
  ["verify"],
);
pass("JWKS endpoint publishes an importable RS256 public key");

// ---------------------------------------------------------------------------
// 2. /authorize without a session redirects to /login?next=...
// ---------------------------------------------------------------------------

const { verifier, challenge } = pkcePair();
const state = randomBytes(8).toString("hex");
const nonce = randomBytes(8).toString("hex");
const authorizeParams = new URLSearchParams({
  client_id: clientId,
  redirect_uri: redirectUri,
  response_type: "code",
  scope: "openid profile email",
  state,
  nonce,
  code_challenge: challenge,
  code_challenge_method: "S256",
});
const authorizePath = `/authorize?${authorizeParams.toString()}`;

const anonymousAuthorize = await request(`${issuer}${authorizePath}`);
assert.equal(anonymousAuthorize.status, 302);
const loginLocation = locationOf(anonymousAuthorize);
assert.ok(loginLocation.startsWith("/login?next="), `unexpected redirect: ${loginLocation}`);
const nextPath = new URL(loginLocation, issuer).searchParams.get("next") ?? "";
assert.equal(nextPath, authorizePath);
pass("/authorize sends anonymous users to /login with the original request in next");

// /authorize redirects must not be cached, and forms without a same-origin
// Origin (or Sec-Fetch-Site) header are rejected by the CSRF guard.
assert.equal(anonymousAuthorize.headers.get("cache-control"), "no-store");
const csrfProbe = await request(`${issuer}/auth/email/request`, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ email, next: "/" }).toString(),
});
assert.equal(csrfProbe.status, 403);
pass("/authorize redirects are no-store and form posts without a same-origin Origin are rejected");

// ---------------------------------------------------------------------------
// 3. Email OTP request + verification
// ---------------------------------------------------------------------------

const otpRequest = await formPost(`${issuer}/auth/email/request`, { email, next: nextPath });
assert.equal(otpRequest.status, 302);
assert.ok(locationOf(otpRequest).startsWith("/login/verify?"));
pass("POST /auth/email/request redirects to the verification page");

const code = await waitForOtp(otpLog, email);
pass(`OTP code captured from the worker log (${code})`);

const otpVerify = await formPost(`${issuer}/auth/email/verify`, { email, code, next: nextPath });
assert.equal(otpVerify.status, 302);
assert.equal(locationOf(otpVerify), nextPath);
const session = sessionCookie(otpVerify);
assert.ok(session, "expected an eo_session cookie");
const cookie = `eo_session=${session}`;
pass("correct OTP creates a session cookie and redirects back to /authorize");

const accountRes = await request(`${issuer}/account`, { headers: { cookie } });
assert.equal(accountRes.status, 200);
const accountHtml = await accountRes.text();
assert.ok(accountHtml.includes("Sign-in methods"), "expected the account page to list sign-in methods");
assert.ok(accountHtml.includes(email), "expected the primary email on the account page");
pass("GET /account shows linked sign-in methods for the signed-in user");

const anonymousAccount = await request(`${issuer}/account`);
assert.equal(anonymousAccount.status, 302);
assert.ok(locationOf(anonymousAccount).startsWith("/login?next="));
pass("GET /account redirects anonymous users to /login");

// ---------------------------------------------------------------------------
// 4. Consent screen -> approval -> authorization code
// ---------------------------------------------------------------------------

// The e2e client is a third-party (untrusted) app, so /authorize redirects to
// the consent screen first.
const consentRedirect = await request(`${issuer}${nextPath}`, { headers: { cookie } });
assert.equal(consentRedirect.status, 302);
const consentLocation = locationOf(consentRedirect);
assert.ok(
  consentLocation.startsWith("/consent?next="),
  `unexpected redirect: ${consentLocation}`,
);
assert.equal(consentRedirect.headers.get("cache-control"), "no-store");
const consentNext = new URL(consentLocation, issuer).searchParams.get("next") ?? "";
assert.equal(consentNext, nextPath);
pass("/authorize redirects third-party clients to the consent screen");

const consentView = await request(`${issuer}${consentLocation}`, { headers: { cookie } });
assert.equal(consentView.status, 200);
const consentHtml = await consentView.text();
assert.ok(consentHtml.includes("Authorize"), "expected the consent page");
assert.ok(consentHtml.includes("openid"), "expected the requested scopes on the consent page");
pass("the consent screen lists the application and requested scopes");

// Denying consent returns error=access_denied to the registered redirect_uri.
const denied = await formPost(`${issuer}/consent`, { next: consentNext, decision: "deny" }, { cookie });
assert.equal(denied.status, 302);
const deniedTarget = new URL(locationOf(denied), issuer);
assert.equal(`${deniedTarget.origin}${deniedTarget.pathname}`, redirectUri);
assert.equal(deniedTarget.searchParams.get("error"), "access_denied");
assert.equal(deniedTarget.searchParams.get("state"), state);
pass("denying consent returns error=access_denied without issuing a code");

// Approving stores the consent and resumes /authorize.
const approved = await formPost(`${issuer}/consent`, { next: consentNext, decision: "approve" }, { cookie });
assert.equal(approved.status, 302);
assert.equal(locationOf(approved), nextPath);

const authedAuthorize = await request(`${issuer}${nextPath}`, { headers: { cookie } });
assert.equal(authedAuthorize.status, 302);
const callback = new URL(locationOf(authedAuthorize), issuer);
assert.equal(`${callback.origin}${callback.pathname}`, redirectUri);
assert.equal(callback.searchParams.get("state"), state);
const authCode = callback.searchParams.get("code");
assert.ok(authCode, "expected an authorization code");
pass("/authorize issues an authorization code bound to state + redirect_uri after consent");

// ---------------------------------------------------------------------------
// 5. Token exchange + token validation
// ---------------------------------------------------------------------------

const basicAuth = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`;
const tokenFields = (code, codeVerifier) => ({
  grant_type: "authorization_code",
  code,
  redirect_uri: redirectUri,
  code_verifier: codeVerifier,
});

const tokenRes = await formPost(`${issuer}/token`, tokenFields(authCode, verifier), {
  authorization: basicAuth,
});
const tokenText = await tokenRes.text();
assert.equal(tokenRes.status, 200, `token endpoint returned ${tokenRes.status}: ${tokenText}`);
const tokens = JSON.parse(tokenText);
assert.equal(tokens.token_type, "Bearer");
assert.ok(tokens.access_token);
assert.ok(tokens.id_token);
assert.ok(tokens.refresh_token);
pass("POST /token exchanges the code for access_token + id_token + refresh_token");

const [idHeaderPart, idPayloadPart, idSignaturePart] = tokens.id_token.split(".");
const idHeader = JSON.parse(Buffer.from(idHeaderPart, "base64url").toString("utf8"));
const idPayload = JSON.parse(Buffer.from(idPayloadPart, "base64url").toString("utf8"));
assert.equal(idHeader.alg, "RS256");
assert.equal(idHeader.kid, jwk.kid);
assert.equal(idPayload.iss, issuer);
assert.equal(idPayload.aud, clientId);
assert.equal(idPayload.nonce, nonce);
assert.equal(idPayload.email, email);
assert.equal(idPayload.email_verified, true);
assert.equal(typeof idPayload.sub, "string");
assert.equal(typeof idPayload.auth_time, "number");
assert.equal(typeof idPayload.sid, "string");

const idSignatureValid = await crypto.subtle.verify(
  "RSASSA-PKCS1-v1_5",
  publicKey,
  Buffer.from(idSignaturePart, "base64url"),
  Buffer.from(`${idHeaderPart}.${idPayloadPart}`),
);
assert.equal(idSignatureValid, true);
pass("id_token signature and claims (iss/aud/nonce/email/sub) are valid");

const accessHeader = JSON.parse(
  Buffer.from(tokens.access_token.split(".")[0], "base64url").toString("utf8"),
);
assert.equal(accessHeader.typ, "at+jwt");
assert.equal(accessHeader.kid, jwk.kid);
const accessPayload = JSON.parse(
  Buffer.from(tokens.access_token.split(".")[1], "base64url").toString("utf8"),
);
assert.equal(accessPayload.sid, idPayload.sid);
assert.equal(accessPayload.exp - accessPayload.iat, 900);

// ---------------------------------------------------------------------------
// 6. /userinfo
// ---------------------------------------------------------------------------

const userinfoRes = await request(`${issuer}/userinfo`, {
  headers: { authorization: `Bearer ${tokens.access_token}` },
});
assert.equal(userinfoRes.status, 200);
const userinfo = await userinfoRes.json();
assert.equal(userinfo.sub, idPayload.sub);
assert.equal(userinfo.email, email);
assert.equal(userinfo.email_verified, true);
pass("GET /userinfo returns the user for a valid bearer access token");

const badTokenRes = await request(`${issuer}/userinfo`, {
  headers: { authorization: "Bearer not.a.jwt" },
});
assert.equal(badTokenRes.status, 401);

// POST /userinfo with a form-encoded access_token (OIDC Core 5.3.1).
const userinfoPost = await formPost(`${issuer}/userinfo`, { access_token: tokens.access_token });
assert.equal(userinfoPost.status, 200);
assert.equal((await userinfoPost.json()).sub, idPayload.sub);
pass("POST /userinfo accepts a form-encoded access_token");

// ---------------------------------------------------------------------------
// 6b. Refresh token rotation, reuse detection and revocation
// ---------------------------------------------------------------------------

const refreshRes = await formPost(
  `${issuer}/token`,
  { grant_type: "refresh_token", refresh_token: tokens.refresh_token },
  { authorization: basicAuth },
);
const refreshText = await refreshRes.text();
assert.equal(
  refreshRes.status,
  200,
  `refresh_token grant returned ${refreshRes.status}: ${refreshText}`,
);
const refreshed = JSON.parse(refreshText);
assert.ok(refreshed.access_token);
assert.ok(refreshed.refresh_token);
assert.notEqual(refreshed.refresh_token, tokens.refresh_token);
pass("grant_type=refresh_token rotates the refresh token");

const reused = await formPost(
  `${issuer}/token`,
  { grant_type: "refresh_token", refresh_token: tokens.refresh_token },
  { authorization: basicAuth },
);
assert.equal(reused.status, 400);
assert.equal((await reused.json()).error, "invalid_grant");
const familyRevoked = await formPost(
  `${issuer}/token`,
  { grant_type: "refresh_token", refresh_token: refreshed.refresh_token },
  { authorization: basicAuth },
);
assert.equal(familyRevoked.status, 400);
assert.equal((await familyRevoked.json()).error, "invalid_grant");
pass("reusing a rotated refresh token revokes the whole token family");

// A fresh code exchange yields a refresh token that we then revoke via /revoke.
const revokeAuthorize = await request(`${issuer}${nextPath}`, { headers: { cookie } });
assert.equal(revokeAuthorize.status, 302);
const revokeCode = new URL(locationOf(revokeAuthorize), issuer).searchParams.get("code");
assert.ok(revokeCode, "expected an authorization code for the revoke check");
const revocableRes = await formPost(`${issuer}/token`, tokenFields(revokeCode, verifier), {
  authorization: basicAuth,
});
assert.equal(revocableRes.status, 200);
const revocableTokens = await revocableRes.json();
assert.ok(revocableTokens.refresh_token);

const revokeRes = await formPost(
  `${issuer}/revoke`,
  { token: revocableTokens.refresh_token, token_type_hint: "refresh_token" },
  { authorization: basicAuth },
);
assert.equal(revokeRes.status, 200);

const afterRevoke = await formPost(
  `${issuer}/token`,
  { grant_type: "refresh_token", refresh_token: revocableTokens.refresh_token },
  { authorization: basicAuth },
);
assert.equal(afterRevoke.status, 400);
assert.equal((await afterRevoke.json()).error, "invalid_grant");
pass("POST /revoke invalidates the refresh token");

// ---------------------------------------------------------------------------
// 7. Code replay + wrong PKCE verifier
// ---------------------------------------------------------------------------

const replay = await formPost(`${issuer}/token`, tokenFields(authCode, verifier), {
  authorization: basicAuth,
});
assert.equal(replay.status, 400);
assert.equal((await replay.json()).error, "invalid_grant");
pass("authorization codes are single-use");

const secondAuthorize = await request(`${issuer}${nextPath}`, { headers: { cookie } });
assert.equal(secondAuthorize.status, 302);
const secondCode = new URL(locationOf(secondAuthorize), issuer).searchParams.get("code");
assert.ok(secondCode);
const badVerifier = await formPost(`${issuer}/token`, tokenFields(secondCode, pkcePair().verifier), {
  authorization: basicAuth,
});
assert.equal(badVerifier.status, 400);
assert.equal((await badVerifier.json()).error, "invalid_grant");
pass("a wrong PKCE code_verifier is rejected");

// ---------------------------------------------------------------------------
// 8. Logout
// ---------------------------------------------------------------------------

// Without a valid id_token_hint for the current session, GET /logout must not
// end the session; it renders a same-origin confirmation form instead.
const logoutConfirmRes = await request(
  `${issuer}/logout?${new URLSearchParams({
    client_id: clientId,
    post_logout_redirect_uri: postLogoutUri,
    state: "bye",
  }).toString()}`,
  { headers: { cookie } },
);
assert.equal(logoutConfirmRes.status, 200);
assert.ok((await logoutConfirmRes.text()).includes("Sign out?"), "expected the logout confirmation page");
const stillLoggedIn = await request(`${issuer}/userinfo`, {
  headers: { authorization: `Bearer ${tokens.access_token}` },
});
assert.equal(stillLoggedIn.status, 200);
pass("GET /logout without a valid id_token_hint shows a confirmation page and keeps the session");

const logoutRes = await request(
  `${issuer}/logout?${new URLSearchParams({
    client_id: clientId,
    post_logout_redirect_uri: postLogoutUri,
    state: "bye",
    id_token_hint: tokens.id_token,
  }).toString()}`,
  { headers: { cookie } },
);
assert.equal(logoutRes.status, 302);
const logoutTarget = new URL(locationOf(logoutRes), issuer);
assert.equal(`${logoutTarget.origin}${logoutTarget.pathname}`, postLogoutUri);
assert.equal(logoutTarget.searchParams.get("state"), "bye");
pass("/logout with a matching id_token_hint redirects to a registered post_logout_redirect_uri and clears the session");

const afterLogout = await request(`${issuer}${authorizePath}`, { headers: { cookie } });
assert.equal(afterLogout.status, 302);
assert.ok(locationOf(afterLogout).startsWith("/login?next="));
pass("the session no longer authenticates /authorize after logout");

// Access tokens carry the `sid` of the session they were minted from, so the
// JWT stops working at /userinfo the moment that session ends.
const userinfoAfterLogout = await request(`${issuer}/userinfo`, {
  headers: { authorization: `Bearer ${tokens.access_token}` },
});
assert.equal(userinfoAfterLogout.status, 401);
pass("access tokens tied to the ended session are rejected by /userinfo");

// ---------------------------------------------------------------------------
// 9. POST /logout (the IdP's own CSRF-protected form)
// ---------------------------------------------------------------------------

const postEmail = `e2e+post-${Date.now()}@example.com`;
const postRequest = await formPost(`${issuer}/auth/email/request`, { email: postEmail, next: "/" });
assert.equal(postRequest.status, 302);
const postCode = await waitForOtp(otpLog, postEmail);
const postVerify = await formPost(`${issuer}/auth/email/verify`, {
  email: postEmail,
  code: postCode,
  next: "/",
});
assert.equal(postVerify.status, 302);
const postSession = sessionCookie(postVerify);
assert.ok(postSession, "expected a session cookie after the second login");
const postCookie = `eo_session=${postSession}`;

const formLogout = await formPost(`${issuer}/logout`, {}, { cookie: postCookie });
assert.equal(formLogout.status, 200);
const afterFormLogout = await request(`${issuer}${authorizePath}`, { headers: { cookie: postCookie } });
assert.equal(afterFormLogout.status, 302);
assert.ok(locationOf(afterFormLogout).startsWith("/login?next="));
pass("POST /logout destroys the session (CSRF-protected form flow)");

// ---------------------------------------------------------------------------
// 10. OTP rate limiting (per-email fixed window)
// ---------------------------------------------------------------------------

const limitedEmail = `e2e+rl-${Date.now()}@example.com`;
let limitedResponse = null;
for (let i = 0; i < 6; i += 1) {
  const response = await formPost(`${issuer}/auth/email/request`, { email: limitedEmail, next: "/" });
  if (response.status === 429) {
    limitedResponse = response;
    break;
  }
  assert.equal(response.status, 302, `unexpected status ${response.status} before the limit was hit`);
}
assert.ok(limitedResponse, "expected the 6th OTP request for one email to be rate limited");
assert.ok(limitedResponse.headers.get("retry-after"), "expected a Retry-After header on 429");
pass("repeated OTP requests for one email are rate limited (429 + Retry-After)");

console.log(`\nAll ${stepCount} end-to-end checks passed.`);


