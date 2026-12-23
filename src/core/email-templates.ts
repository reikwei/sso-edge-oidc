import { escapeHtml } from "../views/layout";

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
}

export interface OtpEmailInput {
  brand: string;
  code: string;
  expiresMinutes?: number;
  issuer?: string;
  /** Optional purpose controls the subject/copy; omitted keeps the legacy English template. */
  purpose?: "login" | "register" | "reset" | "bind";
}

/** Collapses whitespace so user-controlled values cannot inject mail headers. */
function singleLine(value: string): string {
  return value.replace(/[\r\n]+/g, " ").replace(/[ \t]+/g, " ").trim();
}

/**
 * Shared responsive inline-CSS shell for transactional emails. No external
 * assets, no scripts: everything renders inside email clients.
 */
export function renderEmailLayout(options: {
  brand: string;
  preheader?: string;
  bodyHtml: string;
  footerHtml?: string;
}): string {
  const brand = escapeHtml(singleLine(options.brand) || "Edge OIDC");
  const preheader = options.preheader ? escapeHtml(singleLine(options.preheader)) : "";
  const footer = options.footerHtml ?? `Sent by ${brand}.`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${brand}</title>
</head>
<body style="margin:0;padding:24px 12px;background:#f4f5f7;color:#111827;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">${preheader}</div>
<div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-radius:12px;padding:28px 26px;">
<div style="font-size:13px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#2563eb;margin-bottom:18px;">${brand}</div>
<div style="font-size:15px;line-height:1.6;color:#111827;">${options.bodyHtml}</div>
<div style="margin-top:24px;padding-top:14px;border-top:1px solid #e5e7eb;font-size:12px;line-height:1.5;color:#6b7280;">${footer}</div>
</div>
</body>
</html>`;
}

/**
 * Branded email OTP message. The plain-text form keeps the exact sentence
 * `verification code is <code>` because `mail:log` + e2e grep for it.
 */
export function renderOtpEmail(input: OtpEmailInput): RenderedEmail {
  const brand = singleLine(input.brand) || "Edge OIDC";
  const minutes = input.expiresMinutes ?? 10;
  const purpose = input.purpose;
  const actionLabel =
    purpose === "reset"
      ? "重置密码"
      : purpose === "register"
        ? "注册"
        : purpose === "bind"
          ? "绑定邮箱"
          : purpose === "login"
            ? "登录"
            : "";
  const subject = purpose ? `${brand} ${actionLabel}验证码` : `${brand} verification code`;
  const text = purpose
    ? `您的 ${brand} ${actionLabel}验证码是 ${input.code}，${minutes} 分钟内有效。如非本人操作，请忽略此邮件。verification code is ${input.code}`
    : `Your ${brand} verification code is ${input.code}. It expires in ${minutes} minutes. If you did not request this code you can ignore this email.`;
  const footer = input.issuer
    ? `Sent by ${escapeHtml(brand)} &middot; ${escapeHtml(singleLine(input.issuer))}`
    : `Sent by ${escapeHtml(brand)}.`;
  const bodyHtml = purpose
    ? `<p style="margin:0 0 16px;">您的 <strong>${escapeHtml(brand)}</strong> ${escapeHtml(actionLabel)}验证码是：</p>
<div style="margin:0 0 18px;padding:14px 16px;border-radius:10px;background:#f1f5f9;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;text-align:center;color:#111827;">${escapeHtml(input.code)}</div>
<p style="margin:0 0 8px;">验证码 ${minutes} 分钟内有效。</p>
<p style="margin:0;color:#6b7280;font-size:13px;">如非本人操作，请忽略此邮件。</p>`
    : `<p style="margin:0 0 16px;">Your <strong>${escapeHtml(brand)}</strong> verification code is:</p>
<div style="margin:0 0 18px;padding:14px 16px;border-radius:10px;background:#f1f5f9;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:6px;text-align:center;color:#111827;">${escapeHtml(input.code)}</div>
<p style="margin:0 0 8px;">This code expires in ${minutes} minutes.</p>
<p style="margin:0;color:#6b7280;font-size:13px;">If you did not request it you can ignore this email.</p>`;
  const html = renderEmailLayout({
    brand,
    preheader: purpose ? `${brand} ${actionLabel}验证码` : `${brand} verification code`,
    bodyHtml,
    footerHtml: footer,
  });
  return { subject, html, text };
}
