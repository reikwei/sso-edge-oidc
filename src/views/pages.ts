import type { UserRow } from "../types";
import { escapeHtml, page } from "./layout";

export interface LoginProviderLink {
  label: string;
  href: string;
}

export interface TurnstileWidgetOptions {
  siteKey: string;
  /** Same-page reload/retry URL shown when the widget fails to load. */
  retryHref: string;
}

function turnstileBlock(options: TurnstileWidgetOptions | undefined): string {
  if (!options) return "";
  return `<div class="cf-turnstile turnstile-box" data-sitekey="${escapeHtml(options.siteKey)}" data-theme="light"></div>
  <p class="turnstile-hint">验证框没有加载？<a href="${escapeHtml(options.retryHref)}">重试验证</a> — 请检查网络或广告拦截插件后刷新页面。</p>`;
}

function turnstileScript(options: TurnstileWidgetOptions | undefined): string {
  return options
    ? `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
    : "";
}

function brandHeader(brand: string): string {
  return `<div class="auth-head"><span class="brand-name">${escapeHtml(brand)}</span></div>`;
}

function providerInitial(label: string): string {
  return label.trim().charAt(0).toUpperCase() || "↗";
}

export interface LoginPageOptions {
  brand: string;
  email?: string;
  identifier?: string;
  next: string;
  error?: string;
  providers?: LoginProviderLink[];
  turnstile?: TurnstileWidgetOptions;
}

export function loginPage(options: LoginPageOptions): string {
  const providerBlock =
    options.providers && options.providers.length > 0
      ? `<div class="divider">或使用以下方式登录</div>
  <div class="providers">${options.providers
    .map(
      (provider) =>
        `<a class="provider" href="${escapeHtml(provider.href)}"><span class="provider-dot" aria-hidden="true">${escapeHtml(providerInitial(provider.label))}</span>${escapeHtml(provider.label)}</a>`,
    )
    .join("")}</div>`
      : "";
  const query = new URLSearchParams();
  query.set("next", options.next);
  const registerHref = `/register?${query.toString()}`;
  const forgotHref = `/forgot-password?${query.toString()}`;
  const body = `
  ${brandHeader(options.brand)}
  <h1>登录你的账号</h1>
  <p class="subtitle">使用邮箱或用户名 + 密码登录，也可以使用邮箱验证码或快捷方式。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/password/login">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="identifier">邮箱或用户名</label>
    <input id="identifier" type="text" name="identifier" autocomplete="username" required placeholder="邮箱或用户名" value="${escapeHtml(options.identifier ?? options.email ?? "")}" />
    <label for="login-password">密码 <a href="${escapeHtml(forgotHref)}">忘记密码？</a></label>
    <input id="login-password" type="password" name="password" autocomplete="current-password" required maxlength="128" placeholder="请输入密码" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">登录</button>
  </form>
  <div class="divider">或使用邮箱验证码登录</div>
  <form method="post" action="/auth/email/request">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="email">邮箱</label>
    <input id="email" type="email" name="email" autocomplete="email" required placeholder="you@example.com" value="${escapeHtml(options.email ?? "")}" />
    ${turnstileBlock(options.turnstile)}
    <button class="secondary" type="submit">发送邮箱验证码</button>
  </form>
  ${providerBlock}
  <p class="footer">还没有账号？<a href="${escapeHtml(registerHref)}">立即注册</a></p>
  <p class="footer muted">所有接入 ${escapeHtml(options.brand)} 的应用共用一个账号。</p>
  ${turnstileScript(options.turnstile)}`;
  return page(`登录 · ${options.brand}`, body);
}

export interface VerifyPageOptions {
  brand: string;
  email: string;
  next: string;
  error?: string;
  notice?: "sent" | "cooldown";
  turnstile?: TurnstileWidgetOptions;
  mode?: "login" | "register";
}

export function verifyPage(options: VerifyPageOptions): string {
  const notice =
    options.notice === "sent"
      ? `<p class="notice">我们已向 <strong>${escapeHtml(options.email)}</strong> 发送 6 位验证码，10 分钟内有效。</p>`
      : options.notice === "cooldown"
        ? `<p class="notice">验证码刚刚已发送，请至少等待 60 秒后再重新获取。</p>`
        : "";
  const resendParams = new URLSearchParams();
  resendParams.set("email", options.email);
  resendParams.set("next", options.next);
  const resendHref =
    options.mode === "register"
      ? `/register?${resendParams.toString()}`
      : `/login?${resendParams.toString()}`;
  const registrationHint =
    options.mode === "register"
      ? `<p class="muted">验证通过后请继续设置用户名和密码。</p>`
      : "";

  const body = `
  ${brandHeader(options.brand)}
  <h1>输入验证码</h1>
  <p class="subtitle">请输入发送到邮箱的 6 位验证码。</p>
  ${notice}
  ${registrationHint}
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/email/verify">
    <input type="hidden" name="email" value="${escapeHtml(options.email)}" />
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <input type="hidden" name="mode" value="${escapeHtml(options.mode ?? "login")}" />
    <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" required placeholder="6 位验证码" style="letter-spacing: 0.28em; text-align: center; font-size: 18px;" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">验证并继续</button>
  </form>
  <p class="footer">没收到邮件？<a href="${escapeHtml(resendHref)}">重新发送验证码</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`验证验证码 · ${options.brand}`, body);
}

export interface RegisterPageOptions {
  brand: string;
  email?: string;
  next: string;
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function registerPage(options: RegisterPageOptions): string {
  const query = new URLSearchParams();
  query.set("next", options.next);
  const body = `
  ${brandHeader(options.brand)}
  <h1>创建账号</h1>
  <p class="subtitle">填写邮箱并验证，随后设置用户名和密码；之后可以使用邮箱或用户名 + 密码登录。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/register/request">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="register-email">邮箱</label>
    <input id="register-email" type="email" name="email" autocomplete="email" required placeholder="you@example.com" value="${escapeHtml(options.email ?? "")}" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">发送验证码</button>
  </form>
  <p class="footer">已有账号？<a href="/login?${query.toString()}">去登录</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`注册 · ${options.brand}`, body);
}

export interface ForgotPasswordPageOptions {
  brand: string;
  email?: string;
  next: string;
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function forgotPasswordPage(options: ForgotPasswordPageOptions): string {
  const query = new URLSearchParams();
  query.set("next", options.next);
  const body = `
  ${brandHeader(options.brand)}
  <h1>找回密码</h1>
  <p class="subtitle">填写注册邮箱，我们会发送验证码；验证后可以直接设置新密码并自动登录。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/password/reset/request">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="forgot-email">邮箱</label>
    <input id="forgot-email" type="email" name="email" autocomplete="email" required placeholder="you@example.com" value="${escapeHtml(options.email ?? "")}" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">发送验证码</button>
  </form>
  <p class="footer"><a href="/login?${query.toString()}">返回登录</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`找回密码 · ${options.brand}`, body);
}

export interface ResetPasswordVerifyPageOptions {
  brand: string;
  email: string;
  next: string;
  notice?: "sent" | "cooldown";
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function resetPasswordVerifyPage(options: ResetPasswordVerifyPageOptions): string {
  const notice =
    options.notice === "sent"
      ? `<p class="notice">如果该邮箱存在账号，我们已向 <strong>${escapeHtml(options.email)}</strong> 发送 6 位验证码，10 分钟内有效。</p>`
      : options.notice === "cooldown"
        ? `<p class="notice">验证码刚刚已发送，请至少等待 60 秒后再重新获取。</p>`
        : "";
  const resendParams = new URLSearchParams();
  resendParams.set("email", options.email);
  resendParams.set("next", options.next);
  const resendHref = `/forgot-password?${resendParams.toString()}`;
  const body = `
  ${brandHeader(options.brand)}
  <h1>设置新密码</h1>
  <p class="subtitle">输入邮箱验证码并设置新密码，确认后会自动登录。</p>
  ${notice}
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/password/reset/verify">
    <input type="hidden" name="email" value="${escapeHtml(options.email)}" />
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="reset-code">6 位验证码</label>
    <input id="reset-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" required placeholder="6 位验证码" style="letter-spacing: 0.28em; text-align: center; font-size: 18px;" />
    <label for="reset-password">新密码（至少 8 位）</label>
    <input id="reset-password" name="password" type="password" autocomplete="new-password" required minlength="8" maxlength="128" placeholder="请输入新密码" />
    <label for="reset-password-confirm">确认新密码</label>
    <input id="reset-password-confirm" name="confirm_password" type="password" autocomplete="new-password" required minlength="8" maxlength="128" placeholder="请再次输入新密码" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">确认修改并登录</button>
  </form>
  <p class="footer">没收到邮件？<a href="${escapeHtml(resendHref)}">重新发送验证码</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`设置新密码 · ${options.brand}`, body);
}

export interface SetupCredentialsPageOptions {
  brand: string;
  next: string;
  notice?: string;
  error?: string;
  needsUsername: boolean;
  needsPassword: boolean;
  username?: string;
  canSkip?: boolean;
}

export function setupCredentialsPage(options: SetupCredentialsPageOptions): string {
  const usernameField = options.needsUsername
    ? `<label for="setup-username">用户名（6-32 位，字母、数字、下划线）</label>
    <input id="setup-username" type="text" name="username" autocomplete="username" required minlength="6" maxlength="32" pattern="[A-Za-z0-9_]{6,32}" value="${escapeHtml(options.username ?? "")}" />`
    : "";
  const passwordFields = options.needsPassword
    ? `<label for="setup-password">密码（至少 8 位）</label>
    <input id="setup-password" type="password" name="password" autocomplete="new-password" required minlength="8" maxlength="128" />
    <label for="setup-password-confirm">确认密码</label>
    <input id="setup-password-confirm" type="password" name="confirm_password" autocomplete="new-password" required minlength="8" maxlength="128" />`
    : "";
  const skip = options.canSkip
    ? `<p class="footer muted"><a href="${escapeHtml(options.next)}">稍后再说</a></p>`
    : "";
  const body = `
  ${brandHeader(options.brand)}
  <h1>设置用户名和密码</h1>
  <p class="subtitle">设置后可以使用邮箱或用户名 + 密码登录，也可以继续使用验证码或快捷登录。</p>
  ${options.notice ? `<p class="notice">${escapeHtml(options.notice)}</p>` : ""}
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/account/setup">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <input type="hidden" name="can_skip" value="${options.canSkip ? "1" : "0"}" />
    ${usernameField}
    ${passwordFields}
    <button type="submit">保存并继续</button>
  </form>
  ${skip}`;
  return page(`设置用户名和密码 · ${options.brand}`, body);
}

export interface MessagePageOptions {
  brand: string;
  title: string;
  message: string;
  href?: string;
  linkLabel?: string;
}

export function messagePage(options: MessagePageOptions): string {
  const link =
    options.href && options.linkLabel
      ? `<p class="actions"><a class="button-link" href="${escapeHtml(options.href)}">${escapeHtml(options.linkLabel)}</a></p>`
      : "";
  const body = `
  ${brandHeader(options.brand)}
  <h1>${escapeHtml(options.title)}</h1>
  <p class="subtitle">${escapeHtml(options.message)}</p>
  ${link}`;
  return page(`${options.title} · ${options.brand}`, body);
}

export interface HomePageOptions {
  brand: string;
  issuer: string;
  user: UserRow | null;
}

export function homePage(options: HomePageOptions): string {
  const account = options.user
    ? `<p class="muted">Signed in as <strong>${escapeHtml(options.user.email ?? options.user.id)}</strong></p>
       <p><a href="/account">Account &amp; linked sign-in methods</a></p>
       <form method="post" action="/logout">
         <p><button class="link" type="submit">Sign out</button></p>
       </form>`
    : `<p class="muted">You are not signed in.</p>
       <p><a href="/login?next=/">Sign in</a></p>`;
  const issuer = escapeHtml(options.issuer);
  const body = `
  ${brandHeader(options.brand)}
  <h1>统一身份认证</h1>
  <p class="subtitle">OIDC / OAuth 2.1 identity provider</p>
  ${account}
  <p class="muted" style="margin-bottom: 8px">Endpoints</p>
  <ul class="endpoints">
    <li>Discovery: <code>${issuer}/.well-known/openid-configuration</code></li>
    <li>JWKS: <code>${issuer}/.well-known/jwks.json</code></li>
    <li>Authorize: <code>${issuer}/authorize</code></li>
    <li>Token: <code>${issuer}/token</code></li>
    <li>UserInfo: <code>${issuer}/userinfo</code></li>
  </ul>`;
  return page(options.brand, body);
}

export interface ConsentScope {
  name: string;
  description: string;
}

export interface ConsentPageOptions {
  brand: string;
  appName: string;
  clientId: string;
  redirectOrigin: string;
  scopes: ConsentScope[];
  userEmail: string;
  next: string;
}

export function consentPage(options: ConsentPageOptions): string {
  const scopeItems = options.scopes
    .map((scope) => `<li><strong>${escapeHtml(scope.name)}</strong> — ${escapeHtml(scope.description)}</li>`)
    .join("");
  const body = `
  ${brandHeader(options.brand)}
  <h1>Authorize ${escapeHtml(options.appName)}?</h1>
  <p class="subtitle">Signed in as <strong>${escapeHtml(options.userEmail)}</strong></p>
  <p class="muted"><strong>${escapeHtml(options.appName)}</strong> (<code>${escapeHtml(options.clientId)}</code>) is requesting access to your account. After you decide, you will be returned to <code>${escapeHtml(options.redirectOrigin)}</code>.</p>
  <ul class="scopes">${scopeItems}</ul>
  <form method="post" action="/consent">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <button type="submit" name="decision" value="approve">Allow access</button>
    <p class="footer muted"><button class="link" type="submit" name="decision" value="deny">Deny</button></p>
  </form>`;
  return page(`Consent · ${options.appName}`, body);
}

export interface LogoutConfirmPageOptions {
  brand: string;
  /** Same-origin POST target (the current /logout path + query). */
  action: string;
}

/** Shown for a GET /logout without a valid id_token_hint (logout CSRF guard). */
export function logoutConfirmPage(options: LogoutConfirmPageOptions): string {
  const body = `
  ${brandHeader(options.brand)}
  <h1>Sign out?</h1>
  <p class="subtitle">You are about to sign out of ${escapeHtml(options.brand)} on this browser.</p>
  <form method="post" action="${escapeHtml(options.action)}">
    <button type="submit">Sign out</button>
  </form>
  <p class="footer muted"><a href="/">Cancel</a></p>`;
  return page(`Sign out · ${options.brand}`, body);
}

export interface MiniappConfirmPageOptions {
  brand: string;
  providerName: string;
  next: string;
  initData: string;
  state: string;
}

/**
 * Browser-bound confirmation step for Telegram Mini App sign-in: the state
 * token lives in an HttpOnly cookie set by /auth/telegram/miniapp/start and is
 * echoed by this same-origin form, preventing cross-site login CSRF.
 */
export function miniappConfirmPage(options: MiniappConfirmPageOptions): string {
  const body = `
  ${brandHeader(options.brand)}
  <h1>Continue with Telegram?</h1>
  <p class="subtitle">Telegram user: <strong>${escapeHtml(options.providerName)}</strong></p>
  <p class="muted">Confirm to sign in to ${escapeHtml(options.brand)}.</p>
  <form method="post" action="/auth/telegram/miniapp">
    <input type="hidden" name="init_data" value="${escapeHtml(options.initData)}" />
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <input type="hidden" name="state" value="${escapeHtml(options.state)}" />
    <button type="submit">Continue</button>
  </form>
  <p class="footer muted"><a href="/">Cancel</a></p>`;
  return page(`Confirm sign-in · ${options.brand}`, body);
}

export interface AccountIdentity {
  id: string;
  provider: string;
  providerUserId: string;
  createdAt: number;
}

export interface AccountProviderLink {
  label: string;
  href: string;
}

export interface AccountPageOptions {
  brand: string;
  user: UserRow;
  identities: AccountIdentity[];
  linkable: AccountProviderLink[];
  notice?: string;
  error?: string;
}

const PROVIDER_LABELS: Record<string, string> = {
  google: "Google",
  github: "GitHub",
  telegram: "Telegram",
};

function formatLinkedAt(ts: number): string {
  return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 10);
}

/** Self-service account page: linked sign-in methods, bind and unbind. */
export function accountPage(options: AccountPageOptions): string {
  const emailRow = options.user.email
    ? `<li><span><strong>Email code</strong> <span class="muted">${escapeHtml(options.user.email)}</span></span><span class="badge">primary</span></li>`
    : "";
  const socialRows = options.identities
    .map((identity) => {
      const label = PROVIDER_LABELS[identity.provider] ?? identity.provider;
      const id = encodeURIComponent(identity.id);
      return `<li>
    <span><strong>${escapeHtml(label)}</strong> <span class="muted">${escapeHtml(identity.providerUserId)}</span>
    <span class="muted">· linked ${escapeHtml(formatLinkedAt(identity.createdAt))}</span></span>
    <form method="post" action="/account/identities/${id}/unlink">
      <button class="link danger-link" type="submit">Unlink</button>
    </form>
  </li>`;
    })
    .join("");
  const linkBlock = options.linkable.length
    ? `<div class="providers">${options.linkable
        .map(
          (provider) =>
            `<a class="provider" href="${escapeHtml(provider.href)}">Link ${escapeHtml(provider.label)}</a>`,
        )
        .join("")}</div>`
    : `<p class="provider-note">No additional sign-in providers are available to link.</p>`;
  const hasPassword = Boolean(options.user.username && options.user.password_hash);
  const passwordBlock = hasPassword
    ? `<p class="muted">密码登录：<strong>${escapeHtml(options.user.username ?? "")}</strong>（已设置） · <a href="/forgot-password?next=%2Faccount">通过邮箱验证码修改密码</a></p>`
    : `<p class="notice">你还没有设置用户名和密码。<a href="/account/setup?next=%2Faccount">立即设置</a>，之后可以使用邮箱或用户名 + 密码登录。</p>`;
  const body = `
  ${brandHeader(options.brand)}
  <h1>Account</h1>
  <p class="subtitle">Signed in as <strong>${escapeHtml(options.user.email ?? options.user.name ?? options.user.id)}</strong></p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  ${options.notice ? `<p class="notice">${escapeHtml(options.notice)}</p>` : ""}
  ${passwordBlock}
  <h2 class="section-title">Sign-in methods</h2>
  <ul class="methods">${emailRow}${socialRows || (emailRow ? "" : `<li><span class="muted">No sign-in methods linked.</span></li>`)}</ul>
  <h2 class="section-title">Link another sign-in method</h2>
  ${linkBlock}
  <form method="post" action="/logout">
    <p class="footer muted"><button class="link" type="submit">Sign out</button></p>
  </form>
  <p class="footer muted"><a href="/">Back to home</a></p>`;
  return page(`Account · ${options.brand}`, body);
}
