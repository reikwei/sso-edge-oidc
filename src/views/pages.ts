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

function providerIcon(label: string): string {
  const key = label.trim().toLowerCase();
  if (key === "google") {
    return `<svg viewBox="0 0 48 48" focusable="false"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>`;
  }
  if (key === "github") {
    return `<svg viewBox="0 0 24 24" focusable="false"><path fill="#111827" d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.11.79-.25.79-.56v-2.17c-3.2.7-3.87-1.54-3.87-1.54-.52-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.23-1.28-5.23-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11.1 11.1 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.07.78 2.16v3.2c0 .31.21.67.8.56A11.5 11.5 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>`;
  }
  if (key === "telegram") {
    return `<svg viewBox="0 0 24 24" focusable="false"><path fill="#229ED9" d="M23.91 3.79 20.3 20.84c-.25 1.1-.9 1.37-1.82.85l-5.04-3.71-2.43 2.34c-.27.27-.5.5-1.01.5l.36-5.13 9.31-8.41c.4-.36-.09-.56-.63-.2L7.51 13.39 2.53 11.83c-1.08-.34-1.1-1.08.22-1.6L22.61 2.2c.9-.33 1.69.22 1.3 1.59z"/></svg>`;
  }
  return `<span class="provider-dot" aria-hidden="true">${escapeHtml(providerInitial(label))}</span>`;
}

function providerButtonLabel(label: string): string {
  return `通过 ${label} 继续`;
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
      ? `<div class="divider">或</div>
  <div class="providers">${options.providers
    .map(
      (provider) =>
        `<a class="provider" href="${escapeHtml(provider.href)}"><span class="provider-icon" aria-hidden="true">${providerIcon(provider.label)}</span><span>${escapeHtml(providerButtonLabel(provider.label))}</span></a>`,
    )
    .join("")}</div>`
      : "";
  const query = new URLSearchParams();
  query.set("next", options.next);
  const registerHref = `/register?${query.toString()}`;
  const passwordHref = `/login/password?${query.toString()}`;
  const body = `
  ${brandHeader(options.brand)}
  <h1>登录你的账号</h1>
  <p class="subtitle">输入邮箱，我们会发送一次性验证码。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/email/request">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="email">邮箱</label>
    <input id="email" type="email" name="email" autocomplete="email" required placeholder="邮箱" value="${escapeHtml(options.email ?? "")}" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">登录</button>
  </form>
  <p class="footer"><a href="${escapeHtml(passwordHref)}">使用账号密码登录</a></p>
  <p class="footer">还没有账号？<a href="${escapeHtml(registerHref)}">立即注册</a></p>
  ${providerBlock}
  <p class="footer muted">继续即表示您同意 <a href="/terms" target="_blank" rel="noopener noreferrer">使用条款</a> 和 <a href="/privacy" target="_blank" rel="noopener noreferrer">隐私政策</a>。</p>
  ${turnstileScript(options.turnstile)}`;
  return page(`登录 · ${options.brand}`, body);
}

export interface PasswordLoginPageOptions {
  brand: string;
  next: string;
  identifier?: string;
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function passwordLoginPage(options: PasswordLoginPageOptions): string {
  const query = new URLSearchParams();
  query.set("next", options.next);
  const loginHref = `/login?${query.toString()}`;
  const forgotHref = `/forgot-password?${query.toString()}`;
  const body = `
  ${brandHeader(options.brand)}
  <a class="back-link" href="${escapeHtml(loginHref)}">← 返回</a>
  <h1>账号密码登录</h1>
  <p class="subtitle">使用邮箱或用户名 + 密码登录。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/auth/password/login">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="identifier">邮箱或用户名</label>
    <input id="identifier" type="text" name="identifier" autocomplete="username" required placeholder="邮箱或用户名" value="${escapeHtml(options.identifier ?? "")}" />
    <label for="login-password">密码 <a href="${escapeHtml(forgotHref)}">忘记密码？</a></label>
    <input id="login-password" type="password" name="password" autocomplete="current-password" required maxlength="128" placeholder="请输入密码" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">登录</button>
  </form>
  <p class="footer"><a href="${escapeHtml(loginHref)}">使用邮箱验证码登录</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`账号密码登录 · ${options.brand}`, body);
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
  tone?: "success";
}

export function messagePage(options: MessagePageOptions): string {
  const link =
    options.href && options.linkLabel
      ? `<p class="actions"><a class="button-link" href="${escapeHtml(options.href)}">${escapeHtml(options.linkLabel)}</a></p>`
      : "";
  const icon =
    options.tone === "success"
      ? `<div class="state-icon success" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none"><path d="M5 12.5l4.2 4.2L19 7" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/></svg></div>`
      : "";
  const body = `
  ${brandHeader(options.brand)}
  ${icon}
  <h1>${escapeHtml(options.title)}</h1>
  <p class="subtitle">${escapeHtml(options.message)}</p>
  ${link}`;
  return page(`${options.title} · ${options.brand}`, body);
}

export interface LegalPageOptions {
  brand: string;
  issuer: string;
}

export function termsPage(options: LegalPageOptions): string {
  const brand = escapeHtml(options.brand);
  const issuer = escapeHtml(options.issuer);
  const body = `
  ${brandHeader(options.brand)}
  <h1>使用条款</h1>
  <p class="subtitle">欢迎使用 ${brand} 统一身份认证服务。使用本服务即表示你已阅读并同意以下条款。</p>
  <div class="legal">
    <p class="legal-meta">最后更新：2026 年 12 月 23 日</p>
    <h2>1. 服务说明</h2>
    <p>${brand} 是部署在 Cloudflare Workers 上的自托管 OIDC / OAuth 2.1 身份认证服务（${issuer}），为已接入的应用提供统一登录、邮箱验证码、账号密码、第三方快捷登录、授权确认与会话管理能力。</p>
    <h2>2. 账号与安全</h2>
    <ul>
      <li>你应使用真实、可用的邮箱地址注册或登录，并妥善保管邮箱验证码、密码及登录设备。</li>
      <li>通过你的账号完成的操作视为本人操作；如发现异常登录，请立即修改密码、退出登录或联系管理员。</li>
      <li>本服务仅用于身份认证，不提供头像上传或社交资料托管；邀请码、显示名称等业务规则由各接入应用自行管理。</li>
    </ul>
    <h2>3. 使用规范</h2>
    <ul>
      <li>禁止批量注册、自动化攻击、暴力尝试验证码或密码、绕过限流、干扰服务正常运行。</li>
      <li>禁止冒用他人邮箱或第三方账号，禁止将账号用于违法、侵权或扰乱他人正常使用的活动。</li>
      <li>如违反上述规范，管理员有权暂停或禁用相关账号并保留必要的审计记录。</li>
    </ul>
    <h2>4. 第三方快捷登录</h2>
    <p>使用 Google、GitHub、Telegram 等快捷登录时，你还需遵守对应第三方的服务条款与隐私政策。本服务仅接收完成登录所需的第三方标识、邮箱（如上游确认已验证）及头像链接等信息。</p>
    <h2>5. 服务可用性与责任</h2>
    <p>本服务按“现状”提供，我们会尽力保持服务稳定，但可能因维护、网络故障、第三方服务异常或不可抗力而中断。因使用或无法使用本服务产生的间接损失由你自行承担；法律另有强制规定的除外。</p>
    <h2>6. 账号注销与数据</h2>
    <p>你可以随时退出当前登录会话，或联系部署管理员协助禁用、清理账号。账号被禁用或删除后，相关会话、刷新令牌与身份绑定将失效；已签发且尚未过期的令牌也会因会话失效而无法继续使用。</p>
    <h2>7. 条款变更</h2>
    <p>我们可能根据功能调整或合规要求更新本条款，更新后会在本页面公布。继续使用服务视为接受更新后的条款。</p>
    <h2>8. 联系方式</h2>
    <p>如对本条款有疑问，请联系本服务的部署管理员（${issuer}）。</p>
  </div>
  <p class="footer"><a href="/login">返回登录</a></p>`;
  return page(`使用条款 · ${options.brand}`, body);
}

export function privacyPage(options: LegalPageOptions): string {
  const brand = escapeHtml(options.brand);
  const issuer = escapeHtml(options.issuer);
  const body = `
  ${brandHeader(options.brand)}
  <h1>隐私政策</h1>
  <p class="subtitle">本政策说明 ${brand} 在提供统一身份认证服务时如何处理你的信息。</p>
  <div class="legal">
    <p class="legal-meta">最后更新：2026 年 12 月 23 日</p>
    <h2>1. 我们收集的信息</h2>
    <ul>
      <li><strong>账号信息：</strong>邮箱地址、用户名、显示名称（如有）、头像链接（仅社交登录返回，不存储图片文件）。</li>
      <li><strong>认证信息：</strong>密码仅保存加盐的 PBKDF2-SHA256 哈希，绝不保存明文密码；邮箱验证码仅保存带 pepper 的哈希。</li>
      <li><strong>登录与安全日志：</strong>登录时间、登录方式、IP 地址、浏览器请求信息、操作审计记录（如登录、退出、绑定/解绑、密码重置、管理操作），用于限流、风控与安全审计。</li>
      <li><strong>第三方登录标识：</strong>Google / GitHub / Telegram 返回的用户唯一标识及上游确认已验证的邮箱。</li>
      <li><strong>会话信息：</strong>登录会话与 OAuth 授权码、刷新令牌只保存哈希，并带有效期。</li>
    </ul>
    <h2>2. 我们如何使用信息</h2>
    <ul>
      <li>完成登录认证、发送邮箱验证码、找回密码与会话维护。</li>
      <li>执行频率限制、防暴力破解、异常登录识别与安全审计。</li>
      <li>在获得授权后向接入的应用提供必要的身份声明（如 <code>sub</code>、邮箱、用户名、显示名称）。</li>
      <li>履行法律、法规或安全事件处置所需的义务。</li>
    </ul>
    <h2>3. 存储与保留期限</h2>
    <p>数据存储在部署者配置的 Cloudflare Workers / D1 环境中。会话、授权码、验证码、刷新令牌等按各自有效期自动清理；审计日志默认保留约 30 天（可由部署管理员调整）；账号数据在账号存续期间保留。</p>
    <h2>4. Cookie 与本地状态</h2>
    <p>本服务使用 HttpOnly、SameSite=Lax 的会话 Cookie（例如 <code>eo_session</code>）维持登录状态，并在第三方登录流程中设置短期的一次性 state Cookie 防止 CSRF 与重放。我们不使用广告或跨站追踪 Cookie。</p>
    <h2>5. 共享与披露</h2>
    <p>我们不会出售你的个人信息。仅在以下情形共享必要信息：</p>
    <ul>
      <li>你授权登录的接入应用：仅获取你同意 scope 对应的身份声明。</li>
      <li>邮件发送服务商（Resend / Brevo）与第三方登录服务商：仅用于发送验证码或完成登录。</li>
      <li>法律法规要求或为保护服务与他人安全所必需的情形。</li>
    </ul>
    <h2>6. 安全措施</h2>
    <p>本服务使用 HTTPS、严格的 CSP 与安全响应头、CSRF 校验、登录/验证码限流、密码 PBKDF2-SHA256 哈希、验证码与令牌哈希存储、密钥仅保存于 Cloudflare Secret 等措施保护数据。请妥善保管你的邮箱、密码和验证码，避免在公共设备上保持登录。</p>
    <h2>7. 你的权利</h2>
    <p>你可以在 <code>/account</code> 查看和管理登录方式、绑定或解绑社交账号、设置或修改密码；也可以退出登录或联系部署管理员查询、更正、删除账号数据。删除账号前请确认已了解相关应用内的数据需在对应应用内单独处理。</p>
    <h2>8. 未成年人</h2>
    <p>如你未达到所在地法律规定的完全民事行为能力年龄，请在监护人同意和指导下使用本服务。</p>
    <h2>9. 政策更新</h2>
    <p>本政策可能因功能或合规要求变化而更新，更新后会在本页面公布。</p>
    <h2>10. 联系方式</h2>
    <p>如对本政策或个人信息处理有疑问，请联系本服务的部署管理员（${issuer}）。</p>
  </div>
  <p class="footer"><a href="/login">返回登录</a></p>`;
  return page(`隐私政策 · ${options.brand}`, body);
}

export interface HomePageOptions {
  brand: string;
  issuer: string;
  user: UserRow | null;
}

export function homePage(options: HomePageOptions): string {
  const user = options.user;
  let account = "";
  if (user) {
    const display = user.email ?? user.username ?? user.name ?? user.id;
    const metaParts = [user.email, user.username ? `@${user.username}` : null].filter(
      (part, index, arr) => Boolean(part) && arr.indexOf(part) === index,
    );
    const pills = [
      user.email_verified === 1 ? `<span class="pill ok">邮箱已验证</span>` : "",
      user.username && user.password_hash ? `<span class="pill ok">已设置密码登录</span>` : "",
    ].join("");
    account = `
  <div class="profile-box">
    <div class="profile-main">
      <p class="profile-name">${escapeHtml(display)}</p>
      <p class="profile-meta">${escapeHtml(metaParts.join(" · ") || "已登录")}</p>
      ${pills ? `<div class="pill-row">${pills}</div>` : ""}
    </div>
  </div>
  <div class="button-row">
    <a class="button-link" href="/account">账户与登录方式</a>
    <form method="post" action="/logout" style="margin:0;">
      <button class="secondary" type="submit">退出登录</button>
    </form>
  </div>`;
  } else {
    account = `
  <p class="subtitle">一个账号，安全登录所有接入的应用。</p>
  <div class="button-row">
    <a class="button-link" href="/login?next=/">登录</a>
    <a class="button-link secondary" href="/register?next=/">创建账号</a>
  </div>`;
  }
  const issuer = escapeHtml(options.issuer);
  const body = `
  ${brandHeader(options.brand)}
  <h1>统一身份认证</h1>
  ${user ? `<p class="subtitle">已登录你的账号，可管理登录方式或继续访问接入的应用。</p>` : account}
  ${user ? account : ""}
  <details class="endpoints-panel">
    <summary>开发者端点</summary>
    <ul class="endpoints">
      <li>Discovery: <code>${issuer}/.well-known/openid-configuration</code></li>
      <li>JWKS: <code>${issuer}/.well-known/jwks.json</code></li>
      <li>Authorize: <code>${issuer}/authorize</code></li>
      <li>Token: <code>${issuer}/token</code></li>
      <li>UserInfo: <code>${issuer}/userinfo</code></li>
    </ul>
  </details>`;
  return page(`首页 · ${options.brand}`, body);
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
  <h1>确认退出登录？</h1>
  <p class="subtitle">你即将在此浏览器退出 ${escapeHtml(options.brand)}。</p>
  <form method="post" action="${escapeHtml(options.action)}" aria-label="Sign out?">
    <button type="submit">退出登录</button>
  </form>
  <p class="footer"><a href="/">取消</a></p>`;
  return page(`退出登录 · ${options.brand}`, body);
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

export interface PasswordChangePageOptions {
  brand: string;
  next: string;
  requireCurrentPassword: boolean;
  error?: string;
}

export function passwordChangePage(options: PasswordChangePageOptions): string {
  const currentField = options.requireCurrentPassword
    ? `<label for="current-password">当前密码</label>
    <input id="current-password" name="current_password" type="password" autocomplete="current-password" required maxlength="128" placeholder="请输入当前密码" />`
    : "";
  const subtitle = options.requireCurrentPassword
    ? "输入当前密码并设置新密码，修改后其他设备会退出登录。"
    : "当前账号未绑定邮箱；请直接设置新密码，修改后其他设备会退出登录。";
  const body = `
  ${brandHeader(options.brand)}
  <a class="back-link" href="/account">← 返回账户中心</a>
  <h1>${options.requireCurrentPassword ? "修改密码" : "设置新密码"}</h1>
  <p class="subtitle">${subtitle}</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/account/password">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    ${currentField}
    <label for="new-password">新密码（至少 8 位）</label>
    <input id="new-password" name="password" type="password" autocomplete="new-password" required minlength="8" maxlength="128" placeholder="请输入新密码" />
    <label for="new-password-confirm">确认新密码</label>
    <input id="new-password-confirm" name="confirm_password" type="password" autocomplete="new-password" required minlength="8" maxlength="128" placeholder="请再次输入新密码" />
    <button type="submit">保存新密码</button>
  </form>
  <p class="footer"><a href="/account">返回账户中心</a></p>`;
  return page(`${options.requireCurrentPassword ? "修改密码" : "设置新密码"} · ${options.brand}`, body);
}

export interface BindEmailPageOptions {
  brand: string;
  next: string;
  email?: string;
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function bindEmailPage(options: BindEmailPageOptions): string {
  const body = `
  ${brandHeader(options.brand)}
  <a class="back-link" href="/account">← 返回账户中心</a>
  <h1>设置找回邮箱</h1>
  <p class="subtitle">绑定邮箱后，可以通过邮箱验证码找回密码或使用邮箱验证码登录。</p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/account/email/request">
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <label for="bind-email">邮箱</label>
    <input id="bind-email" type="email" name="email" autocomplete="email" required placeholder="you@example.com" value="${escapeHtml(options.email ?? "")}" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">发送验证码</button>
  </form>
  <p class="footer"><a href="/account">返回账户中心</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`设置找回邮箱 · ${options.brand}`, body);
}

export interface BindEmailVerifyPageOptions {
  brand: string;
  email: string;
  next: string;
  notice?: "sent" | "cooldown";
  error?: string;
  turnstile?: TurnstileWidgetOptions;
}

export function bindEmailVerifyPage(options: BindEmailVerifyPageOptions): string {
  const notice =
    options.notice === "sent"
      ? `<p class="notice">我们已向 <strong>${escapeHtml(options.email)}</strong> 发送 6 位验证码，10 分钟内有效。</p>`
      : options.notice === "cooldown"
        ? `<p class="notice">验证码刚刚已发送，请至少等待 60 秒后再重新获取。</p>`
        : "";
  const params = new URLSearchParams();
  params.set("email", options.email);
  params.set("next", options.next);
  const body = `
  ${brandHeader(options.brand)}
  <a class="back-link" href="/account/email">← 返回</a>
  <h1>验证邮箱</h1>
  <p class="subtitle">请输入发送到 ${escapeHtml(options.email)} 的验证码。</p>
  ${notice}
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  <form method="post" action="/account/email/verify">
    <input type="hidden" name="email" value="${escapeHtml(options.email)}" />
    <input type="hidden" name="next" value="${escapeHtml(options.next)}" />
    <input id="bind-email-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" required placeholder="6 位验证码" style="letter-spacing: 0.28em; text-align: center; font-size: 18px;" />
    ${turnstileBlock(options.turnstile)}
    <button type="submit">验证并绑定</button>
  </form>
  <p class="footer">没收到邮件？<a href="/account/email?${params.toString()}">重新发送验证码</a></p>
  ${turnstileScript(options.turnstile)}`;
  return page(`验证邮箱 · ${options.brand}`, body);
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
    ? `<li class="method-item">
    <span class="method-icon" aria-hidden="true">@</span>
    <div class="method-main">
      <p class="method-name">邮箱验证码 <span class="badge">主邮箱</span></p>
      <p class="method-meta">${escapeHtml(options.user.email)}</p>
    </div>
  </li>`
    : "";
  const socialRows = options.identities
    .map((identity) => {
      const label = PROVIDER_LABELS[identity.provider] ?? identity.provider;
      const id = encodeURIComponent(identity.id);
      return `<li class="method-item">
    <span class="method-icon" aria-hidden="true">${providerIcon(label)}</span>
    <div class="method-main">
      <p class="method-name">${escapeHtml(label)}</p>
      <p class="method-meta">已绑定 · ${escapeHtml(formatLinkedAt(identity.createdAt))}</p>
    </div>
    <div class="method-action">
      <form method="post" action="/account/identities/${id}/unlink">
        <button class="link danger-link" type="submit">解绑</button>
      </form>
    </div>
  </li>`;
    })
    .join("");
  const linkBlock = options.linkable.length
    ? `<div class="providers">${options.linkable
        .map(
          (provider) =>
            `<a class="provider" href="${escapeHtml(provider.href)}"><span class="provider-icon" aria-hidden="true">${providerIcon(provider.label)}</span><span>绑定 ${escapeHtml(provider.label)}</span></a>`,
        )
        .join("")}</div>`
    : `<p class="provider-note">当前没有可绑定的第三方登录方式。</p>`;
  const hasPassword = Boolean(options.user.username && options.user.password_hash);
  const emailNotice = options.user.email
    ? ""
    : `<p class="notice">当前账号未绑定邮箱。<a href="/account/email?next=%2Faccount">设置找回邮箱</a>，之后可通过邮箱验证码找回密码或登录。</p>`;
  const passwordActions = `<a href="/account/password?next=%2Faccount">修改密码</a>`;
  const passwordBlock = hasPassword
    ? `<div class="profile-box">
    <div class="profile-main">
      <p class="profile-name">账号密码登录</p>
      <p class="profile-meta">用户名：@${escapeHtml(options.user.username ?? "")} · 已设置密码</p>
      <p class="profile-meta" style="margin-top:6px;">${passwordActions}</p>
    </div>
  </div>`
    : `<p class="notice">你还没有设置用户名和密码。<a href="/account/setup?next=%2Faccount">立即设置</a>，之后可以使用邮箱或用户名 + 密码登录。</p>`;
  const body = `
  ${brandHeader(options.brand)}
  <h1>账户中心</h1>
  <p class="subtitle">已登录为 <strong>${escapeHtml(options.user.email ?? options.user.username ?? options.user.name ?? options.user.id)}</strong></p>
  ${options.error ? `<p class="alert">${escapeHtml(options.error)}</p>` : ""}
  ${options.notice ? `<p class="notice">${escapeHtml(options.notice)}</p>` : ""}
  ${emailNotice}
  ${passwordBlock}
  <h2 class="section-title" aria-label="Sign-in methods">登录方式</h2>
  <ul class="methods">${emailRow}${socialRows || (emailRow ? "" : `<li><span class="muted">尚未绑定登录方式。</span></li>`)}</ul>
  <h2 class="section-title">绑定其他登录方式</h2>
  ${linkBlock}
  <div class="button-row">
    <a class="button-link" href="/">返回首页</a>
    <form method="post" action="/logout" style="margin:0;">
      <button class="secondary" type="submit">退出登录</button>
    </form>
  </div>`;
  return page(`账户中心 · ${options.brand}`, body);
}
