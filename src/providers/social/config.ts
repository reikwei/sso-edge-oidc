import type { Env } from "../../types";

export interface SocialProviderInfo {
  id: "google" | "telegram" | "github";
  label: string;
  /** Start endpoint; the login page appends `?next=<safeNext>`. */
  startPath: string;
}

export interface GoogleConfig {
  clientId: string;
  clientSecret: string;
}

export function googleConfig(env: Env): GoogleConfig | null {
  const clientId = env.GOOGLE_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.GOOGLE_CLIENT_SECRET?.trim() ?? "";
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

/** Google One Tap verifies a Google-signed ID token, so it only needs the client id. */
export function googleOneTapConfig(env: Env): { clientId: string } | null {
  const clientId = env.GOOGLE_CLIENT_ID?.trim() ?? "";
  return clientId ? { clientId } : null;
}

export interface GithubConfig {
  clientId: string;
  clientSecret: string;
}

export function githubConfig(env: Env): GithubConfig | null {
  const clientId = env.GITHUB_CLIENT_ID?.trim() ?? "";
  const clientSecret = env.GITHUB_CLIENT_SECRET?.trim() ?? "";
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

export interface TelegramConfig {
  botToken: string;
  botId: string;
}

export function telegramConfig(env: Env): TelegramConfig | null {
  const botToken = env.TELEGRAM_BOT_TOKEN?.trim() ?? "";
  const separator = botToken.indexOf(":");
  if (!botToken || separator <= 0) return null;
  return { botToken, botId: botToken.slice(0, separator) };
}

/** Providers that are fully configured and should be shown on the login page. */
export function socialProviders(env: Env): SocialProviderInfo[] {
  const providers: SocialProviderInfo[] = [];
  if (googleConfig(env)) {
    providers.push({ id: "google", label: "Google", startPath: "/auth/google/start" });
  }
  if (githubConfig(env)) {
    providers.push({ id: "github", label: "GitHub", startPath: "/auth/github/start" });
  }
  if (telegramConfig(env)) {
    providers.push({ id: "telegram", label: "Telegram", startPath: "/auth/telegram/start" });
  }
  return providers;
}
