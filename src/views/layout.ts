/** Tiny HTML layout with inline CSS (no build step, no CDN dependency). */

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const STYLES = `
:root {
  color-scheme: light;
  --bg: #f5f6fa;
  --card: #ffffff;
  --text: #111827;
  --muted: #6b7280;
  --border: #e5e7eb;
  --primary: #5b5bd6;
  --primary-hover: #4b4bc0;
  --ring: rgba(91, 91, 214, 0.18);
}
* { box-sizing: border-box; }
html, body { min-height: 100%; }
body {
  margin: 0;
  min-height: 100vh;
  min-height: 100dvh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
  background: radial-gradient(circle at 50% 0%, #eef0ff 0%, #f5f6fa 42%, #f5f6fa 100%);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "PingFang SC", "Microsoft YaHei", sans-serif;
}
.page-shell {
  width: 100%;
  max-width: 420px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 20px;
}
.card {
  width: 100%;
  background: var(--card);
  border: 1px solid rgba(17, 24, 39, 0.06);
  border-radius: 20px;
  padding: 34px 30px 28px;
  box-shadow: 0 18px 50px rgba(15, 23, 42, 0.10);
}
.auth-head {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 9px;
  margin-bottom: 14px;
  text-align: center;
}
.brand-name { font-size: 14px; font-weight: 600; color: #4b5563; letter-spacing: 0.02em; }
.site-footer { text-align: center; font-size: 12px; color: #9ca3af; }
.site-footer a { color: #9ca3af; font-weight: 500; text-decoration: none; }
.site-footer a:hover { color: #6b7280; text-decoration: underline; }
h1 { margin: 0 0 8px; font-size: 23px; line-height: 1.3; font-weight: 700; text-align: center; }
.subtitle { margin: 0 0 22px; text-align: center; color: var(--muted); font-size: 14px; line-height: 1.55; }
p { margin: 0 0 16px; font-size: 14px; line-height: 1.55; }
.muted { color: var(--muted); }
.alert, .notice { padding: 11px 13px; border-radius: 10px; font-size: 13px; line-height: 1.55; margin-bottom: 16px; }
.alert { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
.notice { background: #eef2ff; border: 1px solid #c7d2fe; color: #3730a3; }
label { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 7px; font-size: 13px; font-weight: 600; color: #374151; }
label a { font-size: 12px; font-weight: 600; }
input {
  width: 100%;
  height: 44px;
  padding: 0 13px;
  margin-bottom: 14px;
  border: 1px solid #d1d5db;
  border-radius: 10px;
  font-size: 15px;
  color: var(--text);
  background: #ffffff;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
input::placeholder { color: #9ca3af; }
input:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px var(--ring); }
button {
  width: 100%;
  height: 44px;
  padding: 0 16px;
  margin-top: 2px;
  border: 0;
  border-radius: 10px;
  background: var(--primary);
  color: #ffffff;
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, transform 0.05s ease;
}
button:hover { background: var(--primary-hover); }
button:active { transform: translateY(1px); }
button.secondary { background: #ffffff; color: #374151; border: 1px solid #d1d5db; }
button.secondary:hover { background: #f9fafb; }
button.link { width: auto; height: auto; margin: 0; padding: 0; background: none; color: var(--primary); font-size: 13px; font-weight: 600; }
button.link:hover { background: none; text-decoration: underline; }
a { color: var(--primary); text-decoration: none; font-weight: 500; }
a:hover { text-decoration: underline; }
.footer { margin-top: 16px; text-align: center; font-size: 13px; color: var(--muted); }
.footer a { font-weight: 600; }
.divider { display: flex; align-items: center; gap: 12px; margin: 20px 0 16px; font-size: 12px; color: #9ca3af; text-align: center; }
.divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--border); }
.providers { display: grid; grid-template-columns: 1fr; gap: 10px; }
.provider {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 11px 12px;
  border: 1px solid #d1d5db;
  border-radius: 10px;
  background: #ffffff;
  color: #111827;
  text-decoration: none;
  font-size: 14px;
  font-weight: 600;
}
.provider:hover { background: #f9fafb; text-decoration: none; }
.provider-dot {
  width: 18px;
  height: 18px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 10px;
  font-weight: 700;
  color: #ffffff;
  background: #6b7280;
}
.button-link {
  display: block;
  width: 100%;
  padding: 11px 16px;
  border-radius: 10px;
  background: var(--primary);
  color: #ffffff;
  text-align: center;
  font-weight: 600;
  text-decoration: none;
}
.button-link:hover { background: var(--primary-hover); text-decoration: none; }
ul.endpoints { margin: 0; padding: 0; list-style: none; font-size: 13px; }
ul.endpoints li { padding: 6px 0; border-bottom: 1px solid #f1f5f9; word-break: break-all; }
code { background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; }
ul.scopes { margin: 0 0 18px; padding-left: 18px; font-size: 14px; line-height: 1.65; }
h2.section-title { margin: 22px 0 8px; font-size: 15px; font-weight: 700; }
ul.methods { margin: 0 0 16px; padding: 0; list-style: none; font-size: 14px; }
ul.methods li { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 9px 0; border-bottom: 1px solid #f1f5f9; }
ul.methods li form { margin: 0; }
button.link.danger-link { color: #b91c1c; }
button.link.danger-link:hover { color: #991b1b; }
.provider-note { font-size: 13px; color: var(--muted); }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; background: #eef2ff; color: #3730a3; font-size: 12px; font-weight: 600; }
.turnstile-box { margin: 0 0 12px; min-height: 65px; }
.turnstile-hint { margin: -4px 0 16px; font-size: 13px; line-height: 1.5; color: var(--muted); }
.turnstile-hint a { color: var(--primary); }
@media (max-width: 480px) {
  body { padding: 14px; align-items: flex-start; padding-top: 24px; }
  .page-shell { max-width: 100%; gap: 16px; }
  .card { padding: 28px 20px 22px; border-radius: 16px; }
  h1 { font-size: 21px; }
  input { font-size: 16px; }
  .provider { padding: 12px; }
}
@media (min-width: 481px) and (max-height: 720px) {
  body { align-items: flex-start; padding-top: 24px; padding-bottom: 24px; }
}
`;

export function page(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>${escapeHtml(title)}</title>
<style>${STYLES}</style>
</head>
<body>
<div class="page-shell">
<main class="card">${body}</main>
<footer class="site-footer"><a href="https://github.com/reikwei/sso-edge-oidc" target="_blank" rel="noopener noreferrer">Powered by SSO-Edge-OIDC</a></footer>
</div>
</body>
</html>`;
}
