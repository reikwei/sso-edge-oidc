import type { GithubConfig } from "./config";

export interface GithubIdentity {
  providerUserId: string;
  email: string | null;
  emailVerified: boolean;
  name: string | null;
  picture: string | null;
}

interface GithubEmail {
  email?: string;
  primary?: boolean;
  verified?: boolean;
}

interface GithubUser {
  id?: number;
  login?: string;
  name?: string | null;
  avatar_url?: string | null;
}

/**
 * GitHub is an OAuth 2.0 provider (no OIDC / id_token / nonce), so only a
 * `state` value is used for CSRF protection. PKCE is not supported by GitHub
 * OAuth Apps.
 */
export function githubAuthorizeUrl(
  config: GithubConfig,
  params: { redirectUri: string; state: string },
): string {
  const url = new URL("https://github.com/login/oauth/authorize");
  url.searchParams.set("client_id", config.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("scope", "read:user user:email");
  url.searchParams.set("state", params.state);
  return url.toString();
}

export async function exchangeGithubCode(
  config: GithubConfig,
  params: { code: string; redirectUri: string },
): Promise<string> {
  const response = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      client_id: config.clientId,
      client_secret: config.clientSecret,
      code: params.code,
      redirect_uri: params.redirectUri,
    }),
  });
  if (!response.ok) throw new Error(`GitHub token endpoint returned ${response.status}`);
  const body = (await response.json()) as { access_token?: string; error?: string };
  if (!body.access_token) throw new Error(`GitHub token exchange failed: ${body.error ?? "no access_token"}`);
  return body.access_token;
}

/**
 * Only verified emails may be used (and only those can merge accounts); the
 * primary verified address wins, otherwise the first verified one.
 */
export function pickGithubEmail(emails: GithubEmail[]): string | null {
  const verified = emails.filter(
    (entry) => typeof entry.email === "string" && entry.email && entry.verified === true,
  );
  const primary = verified.find((entry) => entry.primary === true);
  return (primary ?? verified[0])?.email ?? null;
}

/**
 * Reads the GitHub profile and its verified email list. The public `email`
 * field on `/user` is ignored on purpose: it is not proof of verification.
 */
export async function fetchGithubIdentity(accessToken: string): Promise<GithubIdentity> {
  const headers = {
    authorization: `Bearer ${accessToken}`,
    accept: "application/vnd.github+json",
    "user-agent": "edge-oidc",
  };
  const userRes = await fetch("https://api.github.com/user", { headers });
  if (!userRes.ok) throw new Error(`GitHub /user returned ${userRes.status}`);
  const user = (await userRes.json()) as GithubUser;
  if (user.id === undefined || user.id === null) throw new Error("GitHub /user response had no id");

  let email: string | null = null;
  const emailsRes = await fetch("https://api.github.com/user/emails", { headers });
  if (emailsRes.ok) {
    const emails = (await emailsRes.json()) as GithubEmail[];
    if (Array.isArray(emails)) email = pickGithubEmail(emails);
  }

  return {
    providerUserId: String(user.id),
    email,
    emailVerified: Boolean(email),
    name: user.name || user.login || null,
    picture: typeof user.avatar_url === "string" ? user.avatar_url : null,
  };
}
