// Registers an OAuth / OIDC client in the local (or remote) D1 database and
// prints the generated client_id / client_secret once.
//
// Usage:
//   node scripts/create-app.mjs --name "my-app" \
//     --redirect-uris "https://app.example.com/accounts/oidc/callback/" \
//     [--redirect-uris "http://localhost:8000/..."] \
//     [--post-logout "https://app.example.com/"] \
//     [--scopes "openid profile email"] [--remote]
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

function option(name, fallback = "") {
  const index = process.argv.indexOf(`--${name}`);
  if (index < 0) return fallback;
  const value = process.argv[index + 1];
  return value === undefined || value.startsWith("--") ? fallback : value;
}

function options(name) {
  const values = [];
  for (let i = 0; i < process.argv.length; i += 1) {
    const next = process.argv[i + 1];
    if (process.argv[i] === `--${name}` && next !== undefined && !next.startsWith("--")) {
      values.push(next);
    }
  }
  return values;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isAllowedRedirectUri(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username || url.password || url.hash) return false;
  if (url.protocol === "https:") return true;
  return url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname.toLowerCase());
}

function isAllowedResource(value) {
  try {
    const url = new URL(value);
    return !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}

function normalizeScope(value) {
  return Array.from(new Set(String(value).split(/\s+/).filter(Boolean))).join(" ");
}

const name = option("name", "My App").trim();
const redirectUris = options("redirect-uris");
const postLogoutUris = options("post-logout");
const scopes = normalizeScope(option("scopes", "openid profile email"));
const remote = process.argv.includes("--remote");
// First-party apps skip the consent screen; every other client must ask.
const trusted = process.argv.includes("--trusted") ? 1 : 0;
// RFC 8707 resource indicators the client may request (`--resource` repeated).
const resources = options("resource");
// Machine clients may use grant_type=client_credentials and never /authorize.
const machine = process.argv.includes("--machine") ? 1 : 0;

if (
  !name ||
  !scopes ||
  redirectUris.length === 0 ||
  !redirectUris.every(isAllowedRedirectUri) ||
  !postLogoutUris.every(isAllowedRedirectUri)
) {
  console.error(
    'Usage: node scripts/create-app.mjs --name "My App" --redirect-uris <uri> [--redirect-uris <uri> ...] [--post-logout <uri> ...] [--scopes "openid profile email"] [--resource <uri> ...] [--trusted] [--machine] [--remote]',
  );
  console.error(
    "Redirect/logout URIs must be https or loopback http (localhost/127.0.0.1/[::1]) with no fragment or credentials.",
  );
  process.exit(1);
}
if (!resources.every(isAllowedResource)) {
  console.error("Resource indicators must be absolute URIs with no fragment or credentials.");
  process.exit(1);
}

const wranglerBin = join("node_modules", "wrangler", "bin", "wrangler.js");
if (!existsSync(wranglerBin)) {
  console.error("wrangler is not installed. Run `npm install` first.");
  process.exit(1);
}

const clientId = `app_${randomBytes(12).toString("hex")}`;
const clientSecret = randomBytes(32).toString("base64url");
const secretHash = createHash("sha256").update(clientSecret).digest("hex");
const now = Math.floor(Date.now() / 1000);
const sqlString = (value) => `'${String(value).replace(/'/g, "''")}'`;

const sql = `INSERT INTO apps (client_id, client_secret_hash, name, redirect_uris_json, post_logout_redirect_uris_json, scopes, created_at, trusted, allowed_resources_json, is_machine)
VALUES (${sqlString(clientId)}, ${sqlString(secretHash)}, ${sqlString(name)}, ${sqlString(JSON.stringify(redirectUris))}, ${sqlString(JSON.stringify(postLogoutUris))}, ${sqlString(scopes)}, ${now}, ${trusted}, ${sqlString(JSON.stringify(resources))}, ${machine});
`;

const sqlFile = join(".wrangler", "tmp", `create-app-${clientId}.sql`);
mkdirSync(join(".wrangler", "tmp"), { recursive: true });
writeFileSync(sqlFile, sql, "utf8");

const result = spawnSync(
  process.execPath,
  [
    wranglerBin,
    "d1",
    "execute",
    "sso-edge-oidc-db",
    remote ? "--remote" : "--local",
    `--file=${sqlFile}`,
  ],
  { stdio: "inherit" },
);

if (result.status !== 0) {
  console.error("Failed to insert the app row. Did you run `npm run db:migrate:local` first?");
  process.exit(result.status ?? 1);
}

console.log("\nOAuth application created. Store the client_secret now, it is not shown again:\n");
console.log(`  name:          ${name}`);
console.log(`  client_id:     ${clientId}`);
console.log(`  client_secret: ${clientSecret}`);
console.log(`  redirect_uris: ${redirectUris.join(", ")}`);
console.log(`  post_logout:   ${postLogoutUris.length > 0 ? postLogoutUris.join(", ") : "(none)"}`);
console.log(`  scopes:        ${scopes}`);
