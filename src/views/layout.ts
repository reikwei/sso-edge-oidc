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
  --bg: #f7f7f5;
  --card: #ffffff;
  --text: #18181b;
  --muted: #71717a;
  --border: #e4e4e7;
  --border-strong: #d4d4d8;
  --surface: #f4f4f5;
  --primary: #2563eb;
  --primary-hover: #1d4ed8;
  --ring: rgba(37, 99, 235, 0.14);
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
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, "PingFang SC", "Microsoft YaHei", sans-serif;
  -webkit-font-smoothing: antialiased;
}
.page-shell {
  width: 100%;
  max-width: 400px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 18px;
}
.card {
  width: 100%;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 30px 28px 26px;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.auth-head {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  margin-bottom: 14px;
  text-align: center;
}
.brand-name { font-size: 14px; font-weight: 600; color: var(--text); letter-spacing: 0.01em; }
.site-footer { text-align: center; font-size: 12px; color: #a1a1aa; }
.site-footer a { color: #a1a1aa; font-weight: 500; text-decoration: none; }
.site-footer a:hover { color: var(--muted); text-decoration: underline; }
h1 { margin: 0 0 6px; font-size: 22px; line-height: 1.3; font-weight: 600; text-align: center; letter-spacing: -0.01em; }
.subtitle { margin: 0 0 20px; text-align: center; color: var(--muted); font-size: 13px; line-height: 1.6; }
.back-link { display: inline-flex; align-items: center; gap: 4px; margin: -4px 0 16px; color: var(--muted); font-size: 13px; font-weight: 500; text-decoration: none; }
.back-link:hover { color: var(--text); text-decoration: none; }
p { margin: 0 0 14px; font-size: 13.5px; line-height: 1.6; }
.muted { color: var(--muted); }
.alert, .notice { padding: 10px 12px; border-radius: 8px; font-size: 13px; line-height: 1.55; margin-bottom: 14px; }
.alert { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
.notice { background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; }
.state-icon { width: 44px; height: 44px; margin: 0 auto 12px; border-radius: 50%; display: flex; align-items: center; justify-content: center; }
.state-icon.success { background: #ecfdf5; color: #059669; }
.state-icon svg { width: 22px; height: 22px; display: block; }
.legal { text-align: left; }
.legal h2 { margin: 20px 0 8px; font-size: 14px; font-weight: 600; text-align: left; }
.legal p, .legal li { font-size: 13px; line-height: 1.75; color: #3f3f46; }
.legal p { margin: 0 0 10px; }
.legal ul { margin: 0 0 12px; padding-left: 18px; }
.legal li { margin-bottom: 4px; }
.legal-meta { color: var(--muted); font-size: 12px; margin-bottom: 6px; }
label { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 6px; font-size: 12.5px; font-weight: 600; color: #3f3f46; }
label a { font-size: 12px; font-weight: 500; }
input {
  width: 100%;
  height: 42px;
  padding: 0 12px;
  margin-bottom: 14px;
  border: 1px solid var(--border-strong);
  border-radius: 8px;
  font-size: 14px;
  color: var(--text);
  background: #ffffff;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
input::placeholder { color: #a1a1aa; }
input:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 3px var(--ring); }
button {
  width: 100%;
  height: 42px;
  padding: 0 14px;
  margin-top: 2px;
  border: 0;
  border-radius: 8px;
  background: var(--primary);
  color: #ffffff;
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease;
}
button:hover { background: var(--primary-hover); }
button.secondary { background: #ffffff; color: var(--text); border: 1px solid var(--border-strong); }
button.secondary:hover { background: #fafafa; }
button.link { width: auto; height: auto; margin: 0; padding: 0; background: none; color: var(--primary); font-size: 13px; font-weight: 500; }
button.link:hover { background: none; text-decoration: underline; }
a { color: var(--primary); text-decoration: none; font-weight: 500; }
a:hover { text-decoration: underline; }
.footer { margin-top: 14px; text-align: center; font-size: 12.5px; color: var(--muted); }
.footer a { font-weight: 500; }
.divider { display: flex; align-items: center; gap: 12px; margin: 18px 0 14px; font-size: 12px; color: #a1a1aa; text-align: center; }
.divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--border); }
.providers { display: grid; grid-template-columns: 1fr; gap: 9px; }
.provider {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  height: 42px;
  padding: 0 44px;
  border: 1px solid var(--border-strong);
  border-radius: 8px;
  background: #ffffff;
  color: var(--text);
  text-decoration: none;
  font-size: 13px;
  font-weight: 500;
  transition: background 0.15s ease, border-color 0.15s ease;
}
.provider:hover { background: #fafafa; border-color: #a1a1aa; text-decoration: none; }
.provider-icon {
  position: absolute;
  left: 14px;
  width: 16px;
  height: 16px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.provider-icon svg { width: 16px; height: 16px; display: block; }
.provider-dot {
  width: 16px;
  height: 16px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 9px;
  font-weight: 700;
  color: #ffffff;
  background: #71717a;
}
.button-link {
  display: block;
  width: 100%;
  padding: 10px 14px;
  border-radius: 8px;
  background: var(--primary);
  color: #ffffff;
  text-align: center;
  font-size: 14px;
  font-weight: 600;
  text-decoration: none;
}
.button-link:hover { background: var(--primary-hover); text-decoration: none; }
.button-link.secondary { background: #ffffff; color: var(--text); border: 1px solid var(--border-strong); }
.button-link.secondary:hover { background: #fafafa; }
.button-row { display: grid; grid-template-columns: 1fr; gap: 9px; margin-top: 16px; }
.profile-box {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  margin: 0 0 14px;
  border: 1px solid var(--border);
  border-radius: 10px;
  background: #fafafa;
}
.profile-main { min-width: 0; }
.profile-name { margin: 0 0 3px; font-size: 14px; font-weight: 600; overflow-wrap: anywhere; }
.profile-meta { margin: 0; font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 7px; }
.pill { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 500; background: var(--surface); color: #52525b; }
.pill.ok { background: #ecfdf5; color: #047857; }
.endpoints-panel { margin-top: 16px; border-top: 1px solid var(--border); padding-top: 12px; }
.endpoints-panel summary { cursor: pointer; user-select: none; font-size: 12.5px; font-weight: 600; color: #52525b; list-style: none; }
.endpoints-panel summary::-webkit-details-marker { display: none; }
.endpoints-panel summary::after { content: "+"; float: right; color: var(--muted); font-weight: 400; }
.endpoints-panel[open] summary::after { content: "−"; }
ul.endpoints { margin: 10px 0 0; padding: 0; list-style: none; font-size: 12px; }
ul.endpoints li { padding: 6px 0; border-bottom: 1px solid #f4f4f5; word-break: break-all; line-height: 1.5; }
code { background: var(--surface); padding: 1px 5px; border-radius: 4px; font-size: 12px; }
ul.scopes { margin: 0 0 18px; padding-left: 18px; font-size: 13px; line-height: 1.65; }
h2.section-title { margin: 20px 0 8px; font-size: 14px; font-weight: 600; }
ul.methods { margin: 0 0 14px; padding: 0; list-style: none; font-size: 13px; }
.method-item { display: flex; align-items: center; gap: 12px; padding: 11px 0; border-bottom: 1px solid #f4f4f5; }
.method-item:last-child { border-bottom: 0; }
.method-icon {
  flex: 0 0 auto;
  width: 32px;
  height: 32px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: #f4f4f5;
  color: #52525b;
  font-size: 14px;
  font-weight: 600;
}
.method-icon svg { width: 16px; height: 16px; display: block; }
.method-main { flex: 1 1 auto; min-width: 0; }
.method-name { margin: 0; font-size: 13.5px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.method-meta { margin: 2px 0 0; font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.method-action { flex: 0 0 auto; white-space: nowrap; }
.method-action form { margin: 0; }
.method-action button.link { white-space: nowrap; }
button.link.danger-link { color: #b91c1c; }
button.link.danger-link:hover { color: #991b1b; }
.provider-note { font-size: 12.5px; color: var(--muted); }
.badge { display: inline-block; padding: 2px 7px; border-radius: 4px; background: #eff6ff; color: #1e40af; font-size: 11px; font-weight: 500; }
.turnstile-box { margin: 0 0 12px; min-height: 65px; }
.turnstile-hint { margin: -4px 0 14px; font-size: 12.5px; line-height: 1.5; color: var(--muted); }
.turnstile-hint a { color: var(--primary); }
@media (max-width: 480px) {
  html { background: #ffffff; }
  body { padding: 0; align-items: stretch; background: #ffffff; }
  .page-shell { width: 100%; max-width: 100%; min-height: 100vh; min-height: 100dvh; gap: 0; }
  .card {
    width: 100%;
    flex: 1 0 auto;
    padding: 26px 20px 22px;
    border: 0;
    border-radius: 0;
    box-shadow: none;
    background: #ffffff;
  }
  .site-footer {
    width: 100%;
    padding: 12px 20px calc(18px + env(safe-area-inset-bottom));
  }
  h1 { font-size: 21px; }
  input { height: 44px; font-size: 16px; }
  button { height: 44px; }
  .provider { height: 44px; }
  .provider-icon { left: 14px; width: 18px; height: 18px; }
  .provider-icon svg { width: 18px; height: 18px; }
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
