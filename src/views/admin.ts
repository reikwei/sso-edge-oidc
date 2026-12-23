/**
 * Server-rendered admin console views styled with the vendored Tabler CSS
 * (public/assets/tabler-*.min.css, self-hosted by Workers Static Assets).
 * Still zero JavaScript: only CSS classes are used, toggles use <details>.
 */
import type {
  AppRow,
  AuditLogRow,
  PersonalAccessTokenRow,
  UserRow,
  WebhookDeliveryRow,
  WebhookRow,
} from "../types";
import type { MetricsSummary } from "../core/metrics";
import { parseJsonArray } from "../core/util";
import { escapeHtml } from "./layout";

/** Pinned version; bump together with public/assets/tabler-<version>.min.css. */
const TABLER_CSS_HREF = "/assets/tabler-1.8.4.min.css";

const MINOR_STYLES = `
.uri-list { margin: 0; padding-left: 1rem; word-break: break-all; }
.uri-list code { white-space: normal; }
details.edit > summary { cursor: pointer; list-style: none; }
details.edit > summary::-webkit-details-marker { display: none; }
.secret-box { font-size: 1.05rem; font-weight: 700; word-break: break-all; }
`;

export interface AdminPageOptions {
  brand: string;
  adminEmail: string;
  /** Which nav entry is highlighted. */
  active?: "overview" | "audit" | "webhooks" | "tokens";
}

function adminLayout(title: string, options: AdminPageOptions, body: string): string {
  const active = options.active ?? "overview";
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)} · ${escapeHtml(options.brand)} 管理后台</title>
<link rel="stylesheet" href="${TABLER_CSS_HREF}" />
<style>${MINOR_STYLES}</style>
</head>
<body>
<div class="page">
  <header class="navbar navbar-expand-md navbar-light d-print-none border-bottom">
    <div class="container-xl">
      <h1 class="navbar-brand mb-0">${escapeHtml(options.brand)} <span class="text-secondary fw-normal">管理后台</span></h1>
      <div class="navbar-nav flex-row order-md-last">
        <span class="nav-link text-secondary">${escapeHtml(options.adminEmail)}</span>
      </div>
    </div>
  </header>
  <div class="page-wrapper">
    <div class="page-header d-print-none">
      <div class="container-xl">
        <div class="nav nav-tabs mt-3">
          <a class="nav-link${active === "overview" ? " active" : ""}" href="/admin">概览</a>
          <a class="nav-link${active === "audit" ? " active" : ""}" href="/admin/audit">审计日志</a>
          <a class="nav-link${active === "webhooks" ? " active" : ""}" href="/admin/webhooks">Webhook</a>
          <a class="nav-link${active === "tokens" ? " active" : ""}" href="/admin/tokens">API 令牌</a>
          <a class="nav-link" href="/">登录页</a>
        </div>
      </div>
    </div>
    <div class="page-body">
      <div class="container-xl">
        ${body}
      </div>
    </div>
  </div>
</div>
</body>
</html>`;
}

function formatTs(ts: number): string {
  return `${new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

function uriList(json: string): string {
  return parseJsonArray(json).join("\n");
}

export interface AdminOverviewOptions extends AdminPageOptions {
  apps: AppRow[];
  users: UserRow[];
  audit: AuditLogRow[];
  metrics: MetricsSummary;
  notice?: string;
}

export interface AdminUserSession {
  id: string;
  expires_at: number;
  created_at: number;
}

export interface AdminUserFamily {
  family_id: string;
  client_id: string;
  scope: string;
  last_created_at: number;
  expires_at: number;
  active_tokens: number;
}

function appRows(apps: AppRow[]): string {
  return apps
    .map((app) => {
      const id = encodeURIComponent(app.client_id);
      const escapedId = escapeHtml(app.client_id);
      const redirects = parseJsonArray(app.redirect_uris_json)
        .map((uri) => `<li><code>${escapeHtml(uri)}</code></li>`)
        .join("");
      const logouts = parseJsonArray(app.post_logout_redirect_uris_json)
        .map((uri) => `<li><code>${escapeHtml(uri)}</code></li>`)
        .join("");
      const trusted = app.trusted === 1;
      const machine = app.is_machine === 1;
      const resources = parseJsonArray(app.allowed_resources_json);
      return `<tr>
  <td>
    <div class="fw-semibold">${escapeHtml(app.name)} ${trusted ? `<span class="badge bg-blue-lt">第一方</span>` : `<span class="badge bg-secondary-lt">需授权</span>`} ${machine ? `<span class="badge bg-purple-lt">机器客户端</span>` : ""}</div>
    <div class="text-secondary small"><code>${escapedId}</code></div>
    <div class="text-secondary small">创建于 ${escapeHtml(formatTs(app.created_at))}</div>
    ${resources.length > 0 ? `<div class="text-secondary small">资源：${resources.map((resource) => `<code>${escapeHtml(resource)}</code>`).join(" ")}</div>` : ""}
  </td>
  <td><ul class="uri-list">${redirects}</ul></td>
  <td>${logouts ? `<ul class="uri-list">${logouts}</ul>` : `<span class="text-secondary">—</span>`}</td>
  <td class="small">${escapeHtml(app.scopes)}</td>
  <td class="text-nowrap">
    <div class="d-flex flex-wrap gap-1">
      <form class="d-inline" method="post" action="/admin/apps/${id}/reset-secret"><button class="btn btn-sm btn-outline-warning" type="submit">重置密钥</button></form>
      <form class="d-inline" method="post" action="/admin/apps/${id}/delete"><button class="btn btn-sm btn-outline-danger" type="submit">删除</button></form>
    </div>
    <details class="edit mt-2">
      <summary class="btn btn-sm btn-outline-secondary d-inline-block">编辑</summary>
      <form method="post" action="/admin/apps/${id}/update" class="mt-2">
        <div class="mb-2">
          <label class="form-label" for="name-${escapedId}">名称</label>
          <input class="form-control" id="name-${escapedId}" type="text" name="name" value="${escapeHtml(app.name)}" required />
        </div>
        <div class="mb-2">
          <label class="form-label" for="redirects-${escapedId}">回调地址（每行一个）</label>
          <textarea class="form-control" id="redirects-${escapedId}" name="redirect_uris" rows="3" required>${escapeHtml(uriList(app.redirect_uris_json))}</textarea>
        </div>
        <div class="mb-2">
          <label class="form-label" for="logout-${escapedId}">登出后回调地址（每行一个）</label>
          <textarea class="form-control" id="logout-${escapedId}" name="post_logout_redirect_uris" rows="2">${escapeHtml(uriList(app.post_logout_redirect_uris_json))}</textarea>
        </div>
        <div class="mb-2">
          <label class="form-label" for="scopes-${escapedId}">授权范围（Scopes）</label>
          <input class="form-control" id="scopes-${escapedId}" type="text" name="scopes" value="${escapeHtml(app.scopes)}" />
        </div>
        <div class="mb-2">
          <label class="form-label" for="resources-${escapedId}">允许的资源（RFC 8707，每行一个，可选）</label>
          <textarea class="form-control" id="resources-${escapedId}" name="allowed_resources" rows="2">${escapeHtml(resources.join("\n"))}</textarea>
        </div>
        <div class="mb-2">
          <label class="form-check" for="trusted-${escapedId}">
            <input class="form-check-input" id="trusted-${escapedId}" type="checkbox" name="trusted" value="1" ${trusted ? "checked" : ""} />
            <span class="form-check-label">第一方应用（跳过授权确认页）</span>
          </label>
        </div>
        <div class="mb-2">
          <label class="form-check" for="machine-${escapedId}">
            <input class="form-check-input" id="machine-${escapedId}" type="checkbox" name="is_machine" value="1" ${machine ? "checked" : ""} />
            <span class="form-check-label">机器客户端（仅 client_credentials，不允许浏览器登录）</span>
          </label>
        </div>
        <button class="btn btn-primary btn-sm" type="submit">保存修改</button>
      </form>
    </details>
  </td>
</tr>`;
    })
    .join("");
}

function userRows(users: UserRow[]): string {
  return users
    .map((user) => {
      const active = user.status === "active";
      const id = encodeURIComponent(user.id);
      return `<tr>
  <td><a href="/admin/users/${id}">${escapeHtml(user.email ?? "（无邮箱）")}</a>${user.username ? `<div class="text-secondary small">@${escapeHtml(user.username)}</div>` : ""}</td>
  <td class="small"><code>${escapeHtml(user.id)}</code></td>
  <td>${active ? `<span class="badge bg-success-lt">正常</span>` : `<span class="badge bg-danger-lt">已禁用</span>`}</td>
  <td class="small text-secondary">${escapeHtml(formatTs(user.created_at))}</td>
  <td class="text-nowrap">
    <form class="d-inline" method="post" action="/admin/users/${id}/status">
      <input type="hidden" name="status" value="${active ? "disabled" : "active"}" />
      <button class="btn btn-sm ${active ? "btn-outline-danger" : "btn-outline-success"}" type="submit">${active ? "禁用" : "启用"}</button>
    </form>
    <form class="d-inline" method="post" action="/admin/users/${id}/signout">
      <button class="btn btn-sm btn-outline-secondary" type="submit">全端下线</button>
    </form>
  </td>
</tr>`;
    })
    .join("");
}

function auditRows(entries: AuditLogRow[]): string {
  return entries
    .map(
      (entry) => `<tr>
  <td class="text-nowrap small">${escapeHtml(formatTs(entry.ts))}</td>
  <td><span class="badge bg-secondary-lt">${escapeHtml(entry.action)}</span></td>
  <td class="small"><code>${escapeHtml(entry.target ?? "")}</code></td>
  <td class="small"><code>${escapeHtml(entry.actor_user_id ?? "")}</code></td>
  <td class="small text-secondary">${escapeHtml(entry.ip ?? "")}</td>
</tr>`,
    )
    .join("");
}

export function adminOverviewPage(options: AdminOverviewOptions): string {
  const apps = appRows(options.apps);
  const users = userRows(options.users);
  const audit = auditRows(options.audit);
  const m = options.metrics;
  const metricCard = (label: string, value: string, hint: string): string => `<div class="col-sm-6 col-lg-3">
    <div class="card">
      <div class="card-body">
        <div class="subheader">${escapeHtml(label)}</div>
        <div class="h1 mb-0">${escapeHtml(value)}</div>
        <div class="text-secondary small">${escapeHtml(hint)}</div>
      </div>
    </div>
  </div>`;
  const metricsBlock = `<div class="row row-cards mb-4">
    ${metricCard("用户", `${m.usersActive} / ${m.usersTotal}`, "活跃 / 总数")}
    ${metricCard("应用", String(m.appsTotal), `${m.appsTrusted} 个第一方 · ${m.appsMachine} 个机器客户端`)}
    ${metricCard("活跃会话", String(m.sessionsActive), `${m.refreshFamiliesActive} 个活跃 refresh 家族`)}
    ${metricCard("Refresh 令牌", String(m.refreshTokensActive), "已签发且未撤销")}
    ${metricCard("24 小时登录", String(m.logins24h), `${m.loginFailures24h} 次登录失败`)}
    ${metricCard("已设置密码用户", `${m.usersWithPassword} / ${m.usersTotal}`, `${m.socialIdentitiesTotal} 个社交身份绑定`)}
    ${metricCard("24 小时密码登录", String(m.passwordLogins24h), "邮箱/用户名 + 密码")}
    ${metricCard("24 小时审计事件", String(m.auditEvents24h), `${m.consentsTotal} 条授权 · ${m.identitiesTotal} 个身份绑定`)}
    ${metricCard("待验证 OTP", String(m.otpsPending), "未过期的验证码")}
    ${metricCard("24 小时 Webhook 失败", String(m.webhookDeliveriesFailed24h), `${m.webhooksTotal} 个已配置 Webhook`)}
  </div>`;
  const body = `
  ${options.notice ? `<div class="alert alert-info" role="alert">${escapeHtml(options.notice)}</div>` : ""}
  ${metricsBlock}
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">应用</h2>
    </div>
    ${apps
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>应用</th><th>回调地址</th><th>登出后回调地址</th><th>授权范围</th><th>操作</th></tr></thead>
      <tbody>${apps}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">尚未注册应用。</div>`}
    <div class="card-footer">
      <details class="edit">
        <summary class="btn btn-sm btn-primary d-inline-block">新建应用</summary>
        <form method="post" action="/admin/apps" class="mt-3">
          <div class="mb-2">
            <label class="form-label" for="new-name">名称</label>
            <input class="form-control" id="new-name" type="text" name="name" required placeholder="我的应用" />
          </div>
          <div class="row g-2 mb-2">
            <div class="col-md-6">
              <label class="form-label" for="new-redirects">回调地址（每行一个）</label>
              <textarea class="form-control" id="new-redirects" name="redirect_uris" rows="3" required placeholder="https://app.example.com/accounts/oidc/callback/"></textarea>
            </div>
            <div class="col-md-6">
              <label class="form-label" for="new-logout">登出后回调地址（每行一个，可选）</label>
              <textarea class="form-control" id="new-logout" name="post_logout_redirect_uris" rows="3" placeholder="https://app.example.com/"></textarea>
            </div>
          </div>
          <div class="mb-3">
            <label class="form-label" for="new-scopes">授权范围（Scopes）</label>
            <input class="form-control" id="new-scopes" type="text" name="scopes" value="openid profile email" />
          </div>
          <div class="mb-3">
            <label class="form-label" for="new-resources">允许的资源（RFC 8707，每行一个，可选）</label>
            <textarea class="form-control" id="new-resources" name="allowed_resources" rows="2" placeholder="https://api.example.com"></textarea>
          </div>
          <div class="mb-3">
            <label class="form-check" for="new-trusted">
              <input class="form-check-input" id="new-trusted" type="checkbox" name="trusted" value="1" />
              <span class="form-check-label">第一方应用（跳过授权确认页）</span>
            </label>
          </div>
          <div class="mb-3">
            <label class="form-check" for="new-machine">
              <input class="form-check-input" id="new-machine" type="checkbox" name="is_machine" value="1" />
              <span class="form-check-label">机器客户端（仅 client_credentials，不允许浏览器登录）</span>
            </label>
          </div>
          <button class="btn btn-primary" type="submit">创建应用</button>
        </form>
      </details>
    </div>
  </div>
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">用户（最近 50 个）</h2>
    </div>
    ${users
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>邮箱</th><th>用户 ID</th><th>状态</th><th>创建时间</th><th>操作</th></tr></thead>
      <tbody>${users}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">暂无用户。</div>`}
  </div>
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">最近审计事件</h2>
      <div class="card-actions">
        <a class="btn btn-sm btn-outline-secondary" href="/admin/audit">查看完整审计日志</a>
      </div>
    </div>
    ${audit
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>时间</th><th>操作</th><th>目标</th><th>操作者</th><th>IP</th></tr></thead>
      <tbody>${audit}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">暂无审计事件。</div>`}
  </div>`;
  return adminLayout("概览", { ...options, active: "overview" }, body);
}

export interface AdminSecretOptions extends AdminPageOptions {
  title: string;
  clientId: string;
  clientSecret: string;
}

/** Shown exactly once: the plaintext secret is never stored or displayed again. */
export function adminSecretPage(options: AdminSecretOptions): string {
  const body = `
  <div class="row justify-content-center">
    <div class="col-lg-8">
      <div class="card mb-4">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(options.title)}</h2>
        </div>
        <div class="card-body">
          <div class="alert alert-warning" role="alert">请立即复制 client_secret。系统只保存其 SHA-256 哈希，关闭后无法再次查看。</div>
          <div class="mb-3">
            <label class="form-label">客户端 ID</label>
            <div class="form-control font-monospace user-select-all secret-box">${escapeHtml(options.clientId)}</div>
          </div>
          <div class="mb-3">
            <label class="form-label">客户端密钥</label>
            <div class="form-control font-monospace user-select-all secret-box">${escapeHtml(options.clientSecret)}</div>
          </div>
          <a class="btn btn-outline-secondary" href="/admin">返回管理后台</a>
        </div>
      </div>
    </div>
  </div>`;
  return adminLayout(options.title, { ...options, active: "overview" }, body);
}

export interface AdminAuditOptions extends AdminPageOptions {
  entries: AuditLogRow[];
  filterAction?: string;
  filterActor?: string;
}

export function adminAuditPage(options: AdminAuditOptions): string {
  const rows = options.entries
    .map(
      (entry) => `<tr>
  <td class="text-nowrap small">${escapeHtml(formatTs(entry.ts))}</td>
  <td><span class="badge bg-secondary-lt">${escapeHtml(entry.action)}</span></td>
  <td class="small"><code>${escapeHtml(entry.target ?? "")}</code></td>
  <td class="small"><code>${escapeHtml(entry.actor_user_id ?? "")}</code></td>
  <td class="small text-secondary">${escapeHtml(entry.ip ?? "")}</td>
  <td class="small"><code>${escapeHtml(entry.meta_json)}</code></td>
</tr>`,
    )
    .join("");
  const filtered = Boolean(options.filterAction || options.filterActor);
  const body = `
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">${filtered ? "筛选结果" : "审计日志"}（最近 100 条）</h2>
    </div>
    <div class="card-body border-bottom">
      <form method="get" action="/admin/audit" class="row g-2 align-items-end">
        <div class="col-md-4">
          <label class="form-label" for="audit-filter-action">操作</label>
          <input class="form-control" id="audit-filter-action" type="text" name="action" list="audit-actions" value="${escapeHtml(options.filterAction ?? "")}" placeholder="login_success" />
          <datalist id="audit-actions">
            <option value="login_success"></option>
            <option value="login_failed"></option>
            <option value="login_code_requested"></option>
            <option value="password_reset"></option>
            <option value="password_changed"></option>
            <option value="email_bound"></option>
            <option value="credentials_set"></option>
            <option value="logout"></option>
            <option value="authorization_code_replay"></option>
            <option value="refresh_token_reuse"></option>
            <option value="token_revoked"></option>
            <option value="identity_linked"></option>
            <option value="identity_unlinked"></option>
            <option value="identity_link_failed"></option>
            <option value="identity_unlink_blocked"></option>
            <option value="consent_granted"></option>
            <option value="consent_denied"></option>
            <option value="app_created"></option>
            <option value="app_updated"></option>
            <option value="app_deleted"></option>
            <option value="app_secret_reset"></option>
            <option value="user_signed_out_everywhere"></option>
            <option value="session_revoked"></option>
            <option value="webhook_created"></option>
            <option value="webhook_updated"></option>
            <option value="webhook_deleted"></option>
            <option value="token_created"></option>
          </datalist>
        </div>
        <div class="col-md-4">
          <label class="form-label" for="audit-filter-actor">操作者用户 ID</label>
          <input class="form-control" id="audit-filter-actor" type="text" name="actor" value="${escapeHtml(options.filterActor ?? "")}" placeholder="用户 ID" />
        </div>
        <div class="col-md-4">
          <button class="btn btn-primary" type="submit">筛选</button>
          <a class="btn btn-outline-secondary" href="/admin/audit">重置</a>
        </div>
      </form>
    </div>
    ${rows
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>时间</th><th>操作</th><th>目标</th><th>操作者</th><th>IP</th><th>附加信息</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">没有匹配的审计事件。</div>`}
  </div>`;
  return adminLayout("审计日志", { ...options, active: "audit" }, body);
}

export interface AdminUserOptions extends AdminPageOptions {
  user: UserRow;
  sessions: AdminUserSession[];
  families: AdminUserFamily[];
  notice?: string;
}

export function adminUserPage(options: AdminUserOptions): string {
  const user = options.user;
  const active = user.status === "active";
  const userId = encodeURIComponent(user.id);
  const sessions = options.sessions
    .map(
      (session) => `<tr>
  <td class="small"><code>${escapeHtml(session.id)}</code></td>
  <td class="small text-secondary">${escapeHtml(formatTs(session.created_at))}</td>
  <td class="small text-secondary">${escapeHtml(formatTs(session.expires_at))}</td>
  <td>
    <form class="d-inline" method="post" action="/admin/sessions/${encodeURIComponent(session.id)}/revoke">
      <button class="btn btn-sm btn-outline-danger" type="submit">撤销会话</button>
    </form>
  </td>
</tr>`,
    )
    .join("");
  const families = options.families
    .map(
      (family) => `<tr>
  <td class="small"><code>${escapeHtml(family.family_id)}</code></td>
  <td class="small"><code>${escapeHtml(family.client_id)}</code></td>
  <td class="small">${escapeHtml(family.scope)}</td>
  <td>${family.active_tokens > 0 ? `<span class="badge bg-success-lt">${escapeHtml(String(family.active_tokens))} 个活跃</span>` : `<span class="badge bg-secondary-lt">已撤销</span>`}</td>
  <td class="small text-secondary">${escapeHtml(formatTs(family.last_created_at))}</td>
  <td class="small text-secondary">${escapeHtml(formatTs(family.expires_at))}</td>
</tr>`,
    )
    .join("");
  const body = `
  ${options.notice ? `<div class="alert alert-info" role="alert">${escapeHtml(options.notice)}</div>` : ""}
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">用户详情</h2>
      <div class="card-actions">
        <a class="btn btn-sm btn-outline-secondary" href="/admin">返回概览</a>
      </div>
    </div>
    <div class="card-body">
      <div class="row g-3">
        <div class="col-md-6">
          <div class="text-secondary small">邮箱</div>
          <div class="fw-semibold">${escapeHtml(user.email ?? "（无邮箱）")}</div>
        </div>
        <div class="col-md-6">
          <div class="text-secondary small">用户名</div>
          <div class="fw-semibold">${user.username ? `@${escapeHtml(user.username)}` : "（未设置）"}</div>
        </div>
        <div class="col-md-6">
          <div class="text-secondary small">用户 ID</div>
          <div class="small"><code>${escapeHtml(user.id)}</code></div>
        </div>
        <div class="col-md-6">
          <div class="text-secondary small">状态</div>
          <div>${active ? `<span class="badge bg-success-lt">正常</span>` : `<span class="badge bg-danger-lt">已禁用</span>`} ${user.password_hash ? `<span class="badge bg-blue-lt">已设置密码</span>` : `<span class="badge bg-secondary-lt">未设置密码</span>`}</div>
        </div>
        <div class="col-md-6">
          <div class="text-secondary small">创建时间</div>
          <div class="small">${escapeHtml(formatTs(user.created_at))}</div>
        </div>
      </div>
      <div class="mt-3 d-flex flex-wrap gap-2">
        <form class="d-inline" method="post" action="/admin/users/${userId}/status">
          <input type="hidden" name="status" value="${active ? "disabled" : "active"}" />
          <button class="btn btn-sm ${active ? "btn-danger" : "btn-success"}" type="submit">${active ? "禁用用户" : "启用用户"}</button>
        </form>
        <form class="d-inline" method="post" action="/admin/users/${userId}/signout">
          <button class="btn btn-sm btn-outline-secondary" type="submit">全端下线</button>
        </form>
      </div>
    </div>
  </div>
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">活跃会话（${options.sessions.length}）</h2>
    </div>
    ${sessions
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>会话 (sid)</th><th>创建时间</th><th>过期时间</th><th>操作</th></tr></thead>
      <tbody>${sessions}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">暂无活跃会话。</div>`}
  </div>
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">Refresh 令牌家族（最近 20 个）</h2>
    </div>
    ${families
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>家族</th><th>客户端</th><th>授权范围</th><th>状态</th><th>最近签发</th><th>过期时间</th></tr></thead>
      <tbody>${families}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">该用户尚未签发 Refresh 令牌。</div>`}
  </div>`;
  return adminLayout("用户详情", { ...options, active: "overview" }, body);
}

export interface AdminWebhooksOptions extends AdminPageOptions {
  webhooks: WebhookRow[];
  deliveries: Array<WebhookDeliveryRow & { url: string | null }>;
  events: string[];
  secretConfigured: boolean;
  notice?: string;
}

export function adminWebhooksPage(options: AdminWebhooksOptions): string {
  const hookRows = options.webhooks
    .map((hook) => {
      const enabled = hook.enabled === 1;
      const id = encodeURIComponent(hook.id);
      return `<tr>
  <td class="small"><code>${escapeHtml(hook.id)}</code></td>
  <td class="small"><code>${escapeHtml(hook.url)}</code></td>
  <td>${hook.events
    .split(/\s+/)
    .filter(Boolean)
    .map((event) => `<span class="badge bg-secondary-lt">${escapeHtml(event)}</span>`)
    .join(" ")}</td>
  <td>${enabled ? `<span class="badge bg-success-lt">已启用</span>` : `<span class="badge bg-danger-lt">已禁用</span>`}</td>
  <td class="text-nowrap">
    <form class="d-inline" method="post" action="/admin/webhooks/${id}/toggle">
      <button class="btn btn-sm btn-outline-secondary" type="submit">${enabled ? "禁用" : "启用"}</button>
    </form>
    <form class="d-inline" method="post" action="/admin/webhooks/${id}/delete">
      <button class="btn btn-sm btn-outline-danger" type="submit">删除</button>
    </form>
  </td>
</tr>`;
    })
    .join("");
  const deliveryRows = options.deliveries
    .map((delivery) => {
      const statusClass = delivery.status === "success" ? "bg-success-lt" : delivery.status === "failed" ? "bg-danger-lt" : "bg-warning-lt";
      return `<tr>
  <td class="text-nowrap small">${escapeHtml(formatTs(delivery.created_at))}</td>
  <td class="small"><code>${escapeHtml(delivery.url ?? "（Webhook 已删除）")}</code></td>
  <td><span class="badge bg-secondary-lt">${escapeHtml(delivery.event)}</span></td>
  <td><span class="badge ${statusClass}">${escapeHtml(delivery.status)}</span></td>
  <td class="small">${escapeHtml(String(delivery.attempts))}${delivery.response_status ? ` / HTTP ${escapeHtml(String(delivery.response_status))}` : ""}</td>
  <td class="small text-secondary">${escapeHtml(delivery.last_error ?? "")}</td>
</tr>`;
    })
    .join("");
  const eventChecks = options.events
    .map(
      (event) => `<label class="form-check form-check-inline" for="event-${escapeHtml(event)}">
        <input class="form-check-input" id="event-${escapeHtml(event)}" type="checkbox" name="events[]" value="${escapeHtml(event)}" />
        <span class="form-check-label">${escapeHtml(event)}</span>
      </label>`,
    )
    .join("");
  const body = `
  ${options.notice ? `<div class="alert alert-info" role="alert">${escapeHtml(options.notice)}</div>` : ""}
  ${options.secretConfigured ? "" : `<div class="alert alert-warning" role="alert">未配置 WEBHOOK_SIGNING_SECRET：投递会被记录，但签名/发送会失败。</div>`}
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">Webhook</h2>
    </div>
    ${hookRows
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>ID</th><th>URL</th><th>事件</th><th>状态</th><th>操作</th></tr></thead>
      <tbody>${hookRows}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">尚未配置 Webhook。</div>`}
    <div class="card-footer">
      <details class="edit">
        <summary class="btn btn-sm btn-primary d-inline-block">新建 Webhook</summary>
        <form method="post" action="/admin/webhooks" class="mt-3">
          <div class="mb-3">
            <label class="form-label" for="webhook-url">端点 URL（HTTPS 公网主机）</label>
            <input class="form-control" id="webhook-url" type="text" name="url" required placeholder="https://example.com/hooks/edge-oidc" />
          </div>
          <div class="mb-3">
            <label class="form-label">事件</label>
            <div>${eventChecks}</div>
          </div>
          <button class="btn btn-primary" type="submit">创建 Webhook</button>
        </form>
      </details>
    </div>
  </div>
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">最近投递（最近 20 条）</h2>
    </div>
    ${deliveryRows
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>时间</th><th>URL</th><th>事件</th><th>状态</th><th>尝试次数</th><th>错误</th></tr></thead>
      <tbody>${deliveryRows}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">暂无投递记录。</div>`}
  </div>`;
  return adminLayout("Webhook", { ...options, active: "webhooks" }, body);
}

export interface AdminTokensOptions extends AdminPageOptions {
  tokens: Array<Omit<PersonalAccessTokenRow, "token_hash">>;
  scopes: string[];
  notice?: string;
}

export function adminTokensPage(options: AdminTokensOptions): string {
  const now = Math.floor(Date.now() / 1000);
  const rows = options.tokens
    .map((token) => {
      const expired = token.expires_at !== null && token.expires_at <= now;
      const revoked = token.revoked_at !== null;
      const id = encodeURIComponent(token.id);
      const status = revoked
        ? `<span class="badge bg-danger-lt">已撤销</span>`
        : expired
          ? `<span class="badge bg-warning-lt">已过期</span>`
          : `<span class="badge bg-success-lt">有效</span>`;
      return `<tr>
  <td><div class="fw-semibold">${escapeHtml(token.name)}</div><div class="small text-secondary"><code>${escapeHtml(token.id)}</code></div></td>
  <td>${token.scopes
    .split(" ")
    .filter(Boolean)
    .map((scope) => `<span class="badge bg-secondary-lt">${escapeHtml(scope)}</span>`)
    .join(" ")}</td>
  <td>${status}</td>
  <td class="small text-secondary">${escapeHtml(formatTs(token.created_at))}</td>
  <td class="small text-secondary">${token.expires_at ? escapeHtml(formatTs(token.expires_at)) : "永不"}</td>
  <td class="small text-secondary">${token.last_used_at ? escapeHtml(formatTs(token.last_used_at)) : "—"}</td>
  <td>${revoked ? "" : `<form class="d-inline" method="post" action="/admin/tokens/${id}/revoke"><button class="btn btn-sm btn-outline-danger" type="submit">撤销</button></form>`}</td>
</tr>`;
    })
    .join("");
  const scopeChecks = options.scopes
    .map(
      (scope) => `<label class="form-check form-check-inline" for="pat-scope-${escapeHtml(scope)}">
        <input class="form-check-input" id="pat-scope-${escapeHtml(scope)}" type="checkbox" name="scopes[]" value="${escapeHtml(scope)}" />
        <span class="form-check-label">${escapeHtml(scope)}</span>
      </label>`,
    )
    .join("");
  const body = `
  ${options.notice ? `<div class="alert alert-info" role="alert">${escapeHtml(options.notice)}</div>` : ""}
  <div class="card mb-4">
    <div class="card-header">
      <h2 class="card-title">个人访问令牌（管理 API）</h2>
    </div>
    ${rows
      ? `<div class="table-responsive"><table class="table table-vcenter card-table">
      <thead><tr><th>名称</th><th>授权范围</th><th>状态</th><th>创建时间</th><th>过期时间</th><th>最近使用</th><th>操作</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`
      : `<div class="card-body text-secondary">暂无 API 令牌。</div>`}
    <div class="card-footer">
      <details class="edit">
        <summary class="btn btn-sm btn-primary d-inline-block">新建令牌</summary>
        <form method="post" action="/admin/tokens" class="mt-3">
          <div class="mb-3">
            <label class="form-label" for="pat-name">名称</label>
            <input class="form-control" id="pat-name" type="text" name="name" required placeholder="ci-deploy" />
          </div>
          <div class="mb-3">
            <label class="form-label">授权范围（Scopes）</label>
            <div>${scopeChecks}</div>
          </div>
          <div class="mb-3">
            <label class="form-label" for="pat-days">有效天数（0 表示永不过期）</label>
            <input class="form-control" id="pat-days" type="number" name="expires_in_days" min="0" value="90" />
          </div>
          <button class="btn btn-primary" type="submit">创建令牌</button>
        </form>
      </details>
    </div>
  </div>`;
  return adminLayout("API 令牌", { ...options, active: "tokens" }, body);
}

export interface AdminTokenPageOptions extends AdminPageOptions {
  title: string;
  token: string;
  name: string;
}

export function adminTokenPage(options: AdminTokenPageOptions): string {
  const body = `
  <div class="row justify-content-center">
    <div class="col-lg-8">
      <div class="card mb-4">
        <div class="card-header">
          <h2 class="card-title">${escapeHtml(options.title)}: ${escapeHtml(options.name)}</h2>
        </div>
        <div class="card-body">
          <div class="alert alert-warning" role="alert">请立即复制令牌。系统只保存其 SHA-256 哈希，关闭后无法再次查看。</div>
          <div class="mb-3">
            <label class="form-label">Bearer 令牌</label>
            <div class="form-control font-monospace user-select-all secret-box">${escapeHtml(options.token)}</div>
          </div>
          <a class="btn btn-outline-secondary" href="/admin/tokens">返回 API 令牌</a>
        </div>
      </div>
    </div>
  </div>`;
  return adminLayout(options.title, { ...options, active: "tokens" }, body);
}

