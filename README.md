# edge-oidc

edge-oidc 是一款面向**零运维（Zero-Ops）**的**边缘原生（Edge-Native）** OIDC / OAuth 2.1 身份提供商（IdP），
定位为轻量级生产底座，完全运行在 Cloudflare Workers + D1 上。无需自建 VPS、容器或常驻服务，
可在保持低依赖与可控成本的前提下，为多应用团队与轻量 SaaS 提供统一登录、授权治理、机器调用与审计能力，
替代 Keycloak / Authentik / Logto 等重型方案。

> **底座 vs 实例：** `edge-oidc` 是通用的身份底座，不与任何单一业务绑定；同一套底座既可独立部署，也可服务多个应用。本项目已用于生产级多应用 SSO（如自建社区 / 用户中心），同样适用于中小团队与轻量 SaaS 的统一登录基础设施。
>
> **当前基线：**
> - **核心与 SSO（MVP + M1）：** 邮箱 OTP、邮箱/用户名 + 密码登录（PBKDF2-SHA256）、邮箱验证注册与设置用户名密码、忘记密码（邮箱验证码重置并自动登录）、Google / GitHub / Telegram（含 Mini App `initData`）登录、仅已验证邮箱合号、强制 PKCE S256、Refresh Token 轮换与吊销、JWKS 轮换、Consent 页、会话踢下线、`/admin` 控制台与每日 Cron 清理。
> - **授权与平台化（M2）：** RFC 8707 `resource`（`aud` 隔离）、`client_credentials` M2M、作用域 PAT 管理 API、防 SSRF 签名 Webhook 与重试。
> - **审计加固：** Refresh 复检客户端策略、Mini App 登录 CSRF 防护、OTP 原子消费与统一报错、授权码重放吊销家族、Logout CSRF 防护、API 限流。
> - **M3 已交付：** 品牌化邮件模板、扩展审计与后台指标 / 筛选、Google One Tap、`/account` 社交账号自助绑定 / 解绑。
> - **路线图：** 基于 `resolveTenant()` 的多租户隔离与 KV 缓存（按需推进）。

## 已实现功能

- `GET /.well-known/openid-configuration` —— OIDC discovery 文档
- `GET /.well-known/jwks.json` —— RS256 公钥（含 active 密钥；轮换过渡期同时输出 legacy 公钥）
- `GET /authorize` —— 授权码流程，**强制 PKCE S256**，`redirect_uri` 精确匹配，支持 `prompt=none|login`、`login_hint`
- `POST /token` —— `authorization_code`（授权码一次性消费；已用授权码重放会吊销其签发的令牌家族）与 `refresh_token`（每次使用轮换，旧 token 重用即吊销整个令牌家族；refresh 时按客户端当前 `scopes` / `allowed_resources` / `is_machine` 复检，策略收紧则拒绝并吊销）；支持 `client_secret_basic` / `client_secret_post`
- `POST /revoke` —— RFC 7009，吊销整个 refresh token 家族
- `GET` / `POST /userinfo` —— Bearer access token；带 `sid` 的令牌在会话结束后立即失效
- `GET` / `POST /logout` —— 清除会话、吊销 refresh token、按白名单校验 `post_logout_redirect_uri`；`GET /logout` 需要与当前会话匹配的 `id_token_hint` 才静默登出（否则显示确认页，防 logout CSRF），`POST /logout` 带 CSRF 校验
- 邮箱一次性验证码登录（`/login`、`/auth/email/request`、`/auth/email/verify`），带按邮箱 / 按 IP 的限流，验证码最多尝试 5 次；成功消费使用原子 `DELETE ... WHERE email = ? AND code_hash = ?`（并发下最多创建一个会话），所有失败原因返回统一文案；验证码邮件使用品牌化 HTML + 纯文本模板（`src/core/email-templates.ts`）
- 社交登录：Google（OIDC 授权码 + PKCE，校验 id_token 的 iss/aud/exp/nonce/email_verified）、GitHub（OAuth App，`/user` + `/user/emails` 只取 `primary && verified` 邮箱）与 Telegram（重定向登录 + Mini App `initData` 两套 HMAC 验签，`auth_date` ≤ 300s；Mini App 走 `start` 确认页 + state Cookie + 服务端一次性记录，POST 带 CSRF）；**只有上游确认已验证的邮箱才会按邮箱合并账号**，否则新建用户（未验证邮箱不落库）
- Google One Tap：`GET /auth/google/one-tap/start?next=` 下发 state（HttpOnly Cookie + `social_states` 一次性记录），`POST /auth/google/one-tap` 挂 CSRF 并验证 Google credential（aud/iss/exp/email_verified，nonce 可选）后登录；仅需 `GOOGLE_CLIENT_ID`，不改变页面零 JS / 严格 CSP
- 账户自助页 `/account`（需登录）：列出已绑定登录方式与主邮箱，显示密码登录状态与设置/修改入口，支持绑定 Google / GitHub / Telegram（`/account/linked/:provider/start`，回调校验同一会话用户）与解绑（CSRF；解绑前校验仍保留邮箱 OTP、用户名/密码或当前已配置的其它社交 provider，避免账号被锁死；身份已属他人或邮箱冲突会拒绝）
- 可选人机验证（Cloudflare Turnstile）：`TURNSTILE_ENABLED` 开关 + `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY`；开启后在 `/login` 与 `/login/verify` 渲染 Turnstile 组件，服务端对 OTP 请求 / 验证调用 siteverify 校验单次 token；加载失败时显示明确提示与 Retry 链接；服务端开关可秒关（默认关闭，零 JS / 严格 CSP 不变）
- 授权同意页（Consent Screen）：`apps.trusted = 1` 的第一方应用跳过；第三方客户端必须确认（展示应用名、回调来源与 scope），支持拒绝（`error=access_denied`）与 `prompt=consent`；按 `(user, client)` 记住已批准的 scope，scope 扩大时重新确认
- `/admin` 控制台（`ADMIN_EMAILS` 白名单 + OTP 会话）：应用增删改查（含 `trusted`、`is_machine`、`allowed_resources`）、重置 client_secret、用户封禁 / 全端登出、用户详情（活跃 `sid` 会话与 refresh 家族）与一键踢下线、审计日志、Webhook 与 API token 管理；界面使用 vendored 的 Tabler CSS，由 Worker 自己的静态资源托管（`/assets/tabler-1.8.4.min.css`，不走 CDN）
- RFC 8707 `resource`：`/authorize` 与 `/token` 接受 `resource`（必须在客户端 `allowed_resources` 白名单内），access token 的 `aud` 变为该资源、id_token 的 `aud` 仍是 `client_id`；refresh token 继承相同的 `aud`
- M2M（`client_credentials`）：标记为机器客户端的应用可获取无会话、无 id_token / refresh_token 的访问令牌（`sub = client_id`、`gty = client_credentials`、`aud = resource | client_id`）；机器客户端不能走 `/authorize`，机器令牌 `/userinfo` 拒绝
- Management API：`/api/v1/apps`（列表 / 创建 / 修改 / 删除 / 重置 secret）、`/api/v1/users`（查询 / 封禁 / 启用 / 全端登出）、`/api/v1/audit`；Bearer PAT（`eo_pat_` 前缀，只存 SHA-256，scope `admin:apps` / `admin:users` / `admin:audit`，可设过期与吊销）；每个 PAT 限流 120 次/分钟，`last_used_at` 最多每 5 分钟更新一次
- 签名 Webhook：事件白名单（`user.login` / `user.disabled` / `user.enabled` / `app.created` / `app.updated` / `app.deleted` / `app.secret_reset`）；`X-Edge-OIDC-Signature: t=<unix>,v1=HMAC_SHA256(secret, "<t>.<body>")`；3 次重试（0 / 0.5s / 1.5s）；回调地址只允许 https 公网 DNS 名（拒绝 IP 字面量/回环/私网，投递不跟随重定向）；交付记录与状态可在 `/admin/webhooks` 查看
- 每日 Cron Trigger 清理过期的授权码、会话、OTP、限流窗口、refresh token、`social_states` 与过期审计记录；结构化 JSON 日志（`wrangler tail` / Workers Logs）
- 扩展审计与指标：审计覆盖登录验证码请求 / 失败、logout、授权码重放、refresh 重用、令牌吊销、社交绑定 / 解绑及冲突；`/admin` 概览展示用户 / 应用 / 活跃会话 / refresh token / 24h 登录与失败 / 审计 / 待验证 OTP / Webhook 失败指标卡片，`/admin/audit` 支持按动作与操作者筛选
- 安全响应头（严格 CSP、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；仅在启用 Turnstile 时动态允许 `https://challenges.cloudflare.com`），所有令牌 / 授权码 / 用户信息响应带 `Cache-Control: no-store`
- 可插拔 HTTP 邮件：`log`（开发用）、`resend`、`brevo`
- RS256 JWT 完全用 Web Crypto 实现（不引 `jose`、不用 Node polyfill）

## 本地快速开始

```bash
npm install

# 0. 从模板生成本地 Worker 配置（wrangler.jsonc 已被 git 忽略，模板是 wrangler.prod.jsonc）
cp wrangler.prod.jsonc wrangler.jsonc

# 1. 生成 RS256 签名密钥并追加到 .dev.vars
node scripts/generate-keys.mjs >> .dev.vars

# 2. 初始化本地 D1 数据库结构
npm run db:migrate:local

# 3. 启动 worker（http://127.0.0.1:8787）
npm run dev

# 4. 注册一个 OAuth 客户端（client_id / client_secret 只打印一次）
#    第一方应用加 --trusted 可跳过授权同意页
node scripts/create-app.mjs --name "my-app" \
  --redirect-uris "http://localhost:8000/accounts/oidc/callback/" \
  --post-logout "http://localhost:8000/"
```

Windows PowerShell 里把 `cp wrangler.prod.jsonc wrangler.jsonc` 换成 `Copy-Item wrangler.prod.jsonc wrangler.jsonc`。
`.dev.vars` 存放本地密钥（已被 git 忽略）；全新开始时复制 `.dev.vars.example` 即可。
`ISSUER_URL` 必须等于客户端访问的公网 origin，因为它会写进 discovery 文档和每个令牌的 `iss` claim。

## 接入客户端

### Django（django-allauth）

```python
# settings.py
SOCIALACCOUNT_PROVIDERS = {
    "openid_connect": {
        "APPS": [
            {
                "provider_id": "edge-oidc",
                "name": "Edge OIDC",
                "client_id": "<client_id>",
                "secret": "<client_secret>",
                "settings": {
                    "server_url": "http://127.0.0.1:8787/.well-known/openid-configuration",
                },
            }
        ]
    }
}
```

把 OIDC 的 `sub`（不可变 UUID）存到本地用户表里，作为到 IdP 的关联；昵称、头像和业务字段留在自己的表里。

### 其他 OIDC 客户端

使用 discovery 地址 `https://<your-issuer>/.well-known/openid-configuration`，配上生成的
`client_id` / `client_secret`。目前仅支持 `response_type=code` + `PKCE S256`、
`grant_type=authorization_code` / `refresh_token`，以及 `openid profile email` scope。

## 端到端检查

仓库自带一个脚本，对着运行中的 worker 跑完整流程：

```bash
# 终端 1：启动 worker 并把日志重定向到文件（MAIL_PROVIDER=log 会把验证码打进日志）
npm run dev > .wrangler/e2e-worker.log 2>&1

# 终端 2：创建一个匹配 e2e 回调地址的应用，然后跑流程
node scripts/create-app.mjs --name "e2e" \
  --redirect-uris http://127.0.0.1:8787/e2e-callback \
  --post-logout http://127.0.0.1:8787/e2e-post-logout

node scripts/e2e.mjs --client-id <id> --client-secret <secret>
```

检查项覆盖：discovery、JWKS、安全响应头、静态资源（Tabler 样式自托管）、CSRF 拦截、未登录跳转 `/login`、
OTP 登录、第三方客户端跳转授权同意页（Consent）与同意 / 拒绝流程、授权码签发、令牌交换
（`access_token` + `id_token` + `refresh_token`）、id_token 签名与 claim（`auth_time`、`sid`）、
`/userinfo` 的 GET 与 POST、refresh token 轮换、重用检测、`/revoke`、授权码重放拒绝（并吊销其令牌家族）、
错误 PKCE verifier 拒绝、GET `/account`（登录后展示登录方式 / 匿名跳转 `/login`）、GET `/logout`（无有效
`id_token_hint` 时仅显示确认页且保留会话；带匹配 hint 时跳转并登出）、POST `/logout`、登出后 `/userinfo` 拒绝以及 OTP 限流。

## 常用脚本

| 脚本 | 用途 |
| --- | --- |
| `npm run dev` | 本地 worker，监听 `127.0.0.1:8787` |
| `npm run check` | `tsc --noEmit`（CI 唯一门禁） |
| `npm test` | vitest 单元测试（加密 / PKCE / JWT / 社交登录 / 邮件模板 / Webhook） |
| `npm run test:e2e` | 端到端 OIDC 流程（需 worker 正在运行） |
| `npm run db:migrate:local` / `:remote` | 应用 D1 迁移 |
| `npm run keys:generate` | 生成 RS256 密钥对 |
| `npm run app:create` | 向 D1 插入一个 OAuth 客户端（`--trusted` 第一方跳过同意页；`--machine` 机器客户端；`--resource <URI>` 可重复） |

## 项目结构

```
src/
  index.ts              安全响应头、tenant 中间件、路由挂载、Cron scheduled()
  types.ts              Env、TenantContext、SigningKeySet、各表行类型
  core/
    tenant.ts           resolveTenant() —— SaaS 多租户扩展点；active + legacy 密钥
    crypto.ts           RS256 JWT、JWK/kid、PKCE、哈希、OTP、PBKDF2-SHA256 密码哈希/校验、verifyJwtWithKeys
    db.ts               应用 / 用户查询、client_secret 校验
    session.ts          会话表 + HttpOnly Cookie，sid / auth_time
    http.ts             NO_STORE 响应头与 no-store 重定向
    ratelimit.ts        D1 固定窗口限流
    turnstile.ts        可选 Cloudflare Turnstile 开关 / 配置 / siteverify 验证
    log.ts              结构化 JSON 日志 logEvent() + maskEmail()
    audit.ts            audit_logs 写入
    email-templates.ts  renderOtpEmail() / renderEmailLayout()：品牌化 HTML + 纯文本邮件模板
    metrics.ts          collectMetrics()：后台概览指标统计
    maintenance.ts      Cron 清理（过期授权码 / 会话 / OTP / 令牌 / 限流 / social_states / 审计）
    consent.ts          consents 表：consentCovers() / grantConsent()（scope 并集记忆）
    identity.ts         resolveExternalUser()（社交登录合并策略）与 linkExternalIdentity()（自助绑定 / 冲突检测）
    apps.ts             应用 CRUD 与校验（admin 与管理 API 共用）
    pat.ts              personal access tokens：创建 / 校验（只存 SHA-256）
    webhook.ts          Webhook 事件、签名、URL 守卫、投递与重试
    util.ts             邮箱、scope、重定向与 Basic 认证辅助函数
  routes/
    well-known.ts       discovery + JWKS
    oauth.ts            /authorize（含 consent 门控、resource）、/token（含 client_credentials）、/userinfo、/revoke、/logout（GET 含确认页防 CSRF）
    auth.ts             首页、/login（密码 / 邮箱 OTP / 社交入口）、注册、找回密码与自动登录
    consent.ts          /consent 授权同意页（GET 展示 + POST 同意/拒绝）
    social.ts           /auth/google/*（含 One Tap）、/auth/github/*、/auth/telegram/{start,callback}、/auth/telegram/miniapp/{start,confirm}、/account/linked/:provider/start
    account.ts          /account 自助账户页与 POST /account/identities/:id/unlink（CSRF）
    api.ts              /api/v1/* 管理 API（Bearer PAT）
    admin.ts            /admin 控制台（应用 / 用户 / 用户会话与踢下线 / 审计 / Webhook / API token）
  providers/mail.ts     log / resend / brevo 三种 HTTP 发信实现
  providers/social/     config.ts、google.ts、github.ts、telegram.ts
  views/                HTML 模板（登录页手写 CSS，/admin 用 vendored Tabler CSS）
public/                 静态资源：assets/tabler-1.8.4.min.css（含许可证）、_headers
migrations/             D1 迁移（0001..0011）
scripts/                密钥生成、应用创建、e2e 流程
test/                   vitest 单元测试
```

## 部署

```bash
# 0. 从模板生成本地 Worker 配置（wrangler.jsonc 被 git 忽略，不会提交）
cp wrangler.prod.jsonc wrangler.jsonc

npx wrangler d1 create sso-edge-oidc-db          # 把返回的 id 填进本地 wrangler.jsonc
npx wrangler kv namespace create sso-edge-oidc-kv  # 把返回的 kv id 填进本地 wrangler.jsonc
npm run db:migrate:remote
# 升级已有数据库到 Consent 功能时，既有应用默认 trusted=0（会要求授权页）；
# 将已知第一方应用标记为 trusted，避免现有集成突然出现 consent_required：
#   npx wrangler d1 execute sso-edge-oidc-db --remote --command "UPDATE apps SET trusted = 1 WHERE client_id IN ('app_xxx', ...)"


node scripts/generate-keys.mjs --json | npx wrangler secret put JWT_PRIVATE_JWK
npx wrangler secret put ISSUER_URL           # 例如 https://auth.example.com
npx wrangler secret put SITE_NAME            # 登录页品牌名
npx wrangler secret put MAIL_PROVIDER        # resend | brevo
npx wrangler secret put MAIL_API_KEY
npx wrangler secret put MAIL_FROM

npx wrangler secret put ADMIN_EMAILS         # /admin 管理员邮箱白名单，逗号分隔
# 可选：审计日志保留天数（默认 30）
npx wrangler secret put AUDIT_RETENTION_DAYS
# 可选：社交登录（不配置则登录页不显示入口）
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put GITHUB_CLIENT_ID     # GitHub OAuth App
npx wrangler secret put GITHUB_CLIENT_SECRET
npx wrangler secret put TELEGRAM_BOT_TOKEN   # 格式 <bot_id>:<secret>
# Webhook 签名密钥（需要 Webhook 时配置）
npx wrangler secret put WEBHOOK_SIGNING_SECRET
# 可选：Cloudflare Turnstile 人机验证（默认关闭；TURNSTILE_ENABLED=false 秒关）
npx wrangler secret put TURNSTILE_ENABLED
npx wrangler secret put TURNSTILE_SITE_KEY
npx wrangler secret put TURNSTILE_SECRET_KEY
# 可选：npx wrangler secret put JWT_LEGACY_PUBLIC_JWKS

npm run deploy
```

仓库里只提交模板 `wrangler.prod.jsonc`（`database_id` / KV `id` 是全零占位值）；真正的 `wrangler.jsonc`
保存你 Cloudflare 账号的真实资源 ID，已被 `.gitignore` 忽略，**不要提交**。克隆仓库后先复制模板为 `wrangler.jsonc`
再填 ID；如果以后模板新增了绑定、`assets`、Cron 或 `observability` 配置，请手动同步到本地 `wrangler.jsonc`
（保留真实 ID）。本地开发同样先复制模板即可，占位 ID 对本地模拟的 D1/KV 够用。

Cron Trigger（`0 3 * * *`，UTC）和 Workers Logs（`observability`）已经随配置模板配好，无需额外设置；
`public/` 目录也会随 `npm run deploy` 一并上传。一旦 `ISSUER_URL` 不是 `http://`，`MAIL_PROVIDER=log` 会被直接拒绝。

## 密钥轮换

`JWT_PRIVATE_JWK` 是唯一的签名密钥。要在不使刚签发的令牌立即失效的前提下轮换它：

1. 先把**当前（旧）公钥 JWK**（只保留 `kty`、`n`、`e`、`kid`）以 JSON 数组形式放进
   `JWT_LEGACY_PUBLIC_JWKS`（原始 JSON 或 base64url 均可）。此时旧私钥仍负责签名，同时它已在验签集合里，
   不会出现旧 `kid` 验签空窗。
2. 生成新密钥并设为 active：`node scripts/generate-keys.mjs --json | npx wrangler secret put JWT_PRIVATE_JWK`。
   此后新密钥负责签名，旧公钥继续负责验签，`/.well-known/jwks.json` 会同时列出两者。
3. 等待至少一个 access token 生命周期（900 秒）加上 JWKS 缓存时间（`max-age=300`），
   确保所有客户端都刷新过密钥集；如需继续拒绝旧签名的 refresh token，也要等它过期。
4. 清空 `JWT_LEGACY_PUBLIC_JWKS`（设为空值）。

绝不要把私钥字段（`d`、`p`、`q`、`dp`、`dq`、`qi`）放进 `JWT_LEGACY_PUBLIC_JWKS`。

## 设计说明

- **单租户、一个扩展点。** 所有 handler 都从 `c.get("tenant")` 读取 `issuer`、`db`、`kv` 和签名密钥。
  将来做托管多租户版本，只需把 `resolveTenant()` 换成 `Host -> tenant` 查询，协议路由一行都不用改。
- **短生命周期、绑定会话的令牌。** access / id token 是 15 分钟的 RS256 JWT，并携带签发时浏览器会话的
  `sid`；`/userinfo` 用内存里的公钥验签，并在该会话结束（登出 / 过期）后拒绝令牌。refresh token（30 天）
  每次使用都会轮换：已轮换的 token 再次出现会吊销整个令牌家族；如果绑定的会话已经结束，refresh 也会被拒绝
  （`session has ended`），不会签发一个立刻失效的 access token。refresh 时还会按客户端当前
  `scopes` / `allowed_resources` / `is_machine` 复检，策略不再兼容会导致家族被吊销；更新应用
  （`updateApp`）收紧 scope / resource 或改动机器客户端标记时也会主动吊销该客户端的 refresh token。
  已使用的授权码再次出现（重放）时，按 `refresh_tokens.code_hash` 吊销它签发的整个令牌家族。
- **登出防 CSRF。** `GET /logout` 只有在 `id_token_hint` 有效且其 `sub` 与当前会话用户一致（或本来就没有会话）
  时才静默登出，否则只渲染同源确认页（不销毁会话）；由带 CSRF 校验的 `POST /logout` 完成登出，
  `post_logout_redirect_uri` 仍按应用白名单精确匹配。
- **密钥从不落库。** 私钥只存在于 `JWT_PRIVATE_JWK`；授权码、refresh token、会话 Cookie 和 OTP
  全部只存 SHA-256 哈希。
- **在 D1 里做防滥用。** OTP 请求、OTP 校验和客户端认证失败都用 D1 的固定窗口计数限流（KV 是最终一致且按
  PoP 隔离的，突发请求会漏过）。超限返回 `429` + `Retry-After`。管理 API 对每个 PAT 另有 120 次/分钟限流，
  `last_used_at` 最多每 5 分钟写一次。OTP 成功消费使用原子
  `DELETE FROM email_otps WHERE email = ? AND code_hash = ? AND expires_at > ?` 并检查 `changes === 1`
  （并发下最多创建一个会话），所有失败原因返回同一文案避免泄露“是否存在待验证码”。浏览器表单提交由 Hono 的
  CSRF 中间件（同源 `Origin` / `Sec-Fetch-Site`）保护，所有响应都带严格 CSP。
- **管理台不用 CDN、也不用 JS。** `/admin` 使用 Tabler 1.8.4（MIT），以单个样式表 vendored 在
  `public/assets/` 下，由 Workers Static Assets（`wrangler assets`）自托管。CSP 默认保持 `script-src 'none'`
  （唯一例外是显式启用 Cloudflare Turnstile 时动态放行 `https://challenges.cloudflare.com`）：
  页面只用 CSS class，折叠交互依赖原生 `<details>`，带版本号的文件通过 `public/_headers` 长效缓存
  `immutable`。升级 Tabler 的步骤：`npm pack @tabler/core@<ver> --pack-destination .wrangler/tmp`，
  解包出 `package/dist/css/tabler.min.css`，改成带新版本号的文件名，更新 `src/views/admin.ts` 里的
  `TABLER_CSS_HREF`，并删除旧文件。
- **可选人机验证（Cloudflare Turnstile）。** 默认关闭（`.dev.vars.example` 中 `TURNSTILE_ENABLED=false`）。
  设置 `TURNSTILE_ENABLED=true` 并配置 Site Key / Secret Key 后，登录与验证码表单显示 Turnstile 组件，
  服务端调用 siteverify 校验单次 token；如验证框未加载，页面提供明确提示与 Retry 链接（提交按钮不会永久禁用）；
  启用但缺 key 时 fail-closed（503 + 明确提示）。遇到 Turnstile 波动时把 `TURNSTILE_ENABLED` 改为 `false`
  即可秒关，无需改代码或重新部署。
- **授权同意先于授权码。** 第一方应用（`apps.trusted = 1`）静默授权；第三方客户端必须先经过 `/consent`：
  页面展示应用名、回调来源与 scope，用户同意后按 `(user, client)` 记住已批准的 scope 集合并回到 `/authorize`
  签发授权码；拒绝返回 `error=access_denied`。`prompt=consent` 强制展示同意页，`prompt=none` 且未授权返回
  `consent_required`。
- **邮件模板与审计指标。** OTP 邮件统一通过 `src/core/email-templates.ts` 渲染品牌化 HTML + 纯文本，
  所有插值转义并过滤 CR/LF；纯文本保留 `verification code is <code>` 以便本地 `mail:log` 与 e2e 捕获验证码。
  审计在登录 / Consent / 管理操作之外覆盖验证码请求与失败、logout、授权码重放、refresh 重用、令牌吊销、
  身份绑定 / 解绑与冲突；后台概览用一次 D1 批量统计展示关键指标，审计页支持按动作与操作者精确筛选。
- **Google One Tap 与账户自助绑定。** One Tap 使用 `GET /auth/google/one-tap/start` 下发一次性 state（Cookie +
  `social_states`）；`POST /auth/google/one-tap` 需通过 CSRF 校验并原子消费 state，再验证 Google credential
  的 `aud` / `iss` / `exp` / `email_verified`（nonce 可选）。登录后的 `/account` 页面允许用户绑定或解绑
  Google / GitHub / Telegram：绑定回调必须仍是同一会话用户，身份已属他人或已验证邮箱冲突时拒绝；
  解绑带 CSRF 校验，且会校验解绑后仍有可用登录方式（邮箱 OTP 或当前已配置的其它社交 provider），
  不会把用户锁在账号外。页面继续零 JS，严格 CSP 不变。
- **社交登录只信上游的已验证邮箱。** Google 走授权码 + PKCE，用 Google JWKS（内存缓存 1 小时）校验
  id_token 的签名 / iss / aud / exp / nonce，并要求 `email_verified === true`；GitHub 是纯 OAuth 2.0
  （没有 id_token / nonce，OAuth App 也不支持 PKCE），用户资料来自 `/user`，邮箱只从 `/user/emails` 取
  `primary && verified`（否则取第一个 verified，忽略 `/user` 的公开 `email` 字段）；Telegram 支持重定向登录
  （HMAC key = `SHA256(bot_token)`）与 Mini App `initData`（HMAC key = `HMAC_SHA256("WebAppData", bot_token)`），
  `auth_date` 必须在 300 秒内。只有带已验证邮箱的身份才会按邮箱合并到已有账号，其余一律新建用户且不写入
  未验证邮箱（Telegram 永不提供邮箱，因此永不自动合并）。`state` 存在 HttpOnly Cookie `eo_social_state`
  （600 秒、一次性清除）；Mini App 必须先 `GET /auth/telegram/miniapp/start`（验 HMAC、写 state Cookie 和
  `social_states` 服务端一次性记录、渲染同源确认页），`POST /auth/telegram/miniapp` 挂 CSRF 并消费
  `social_states` 后才创建会话，禁止直接 POST。
- **资源约束与机器调用。** 每个应用可登记若干 `allowed_resources`（RFC 8707）；请求 `resource` 时 access
  token 的 `aud` 才变成该资源（**id_token 的 `aud` 始终是 `client_id`**，否则 OIDC 客户端会验签失败），
  `resource` 从授权码继承到 refresh token。标记为机器客户端的应用只能用 `client_credentials` 获取无会话令牌
  （`sub = client_id`、`gty = client_credentials`），绝不签发 id_token / refresh token，也不能走 `/authorize`
  或被 `/userinfo` 接受。
- **管理 API 用最小权限的 PAT。** `/api/v1/*` 只认 `Authorization: Bearer eo_pat_...`（不接受 cookie，因此
  不挂 CSRF）；PAT 明文只在创建时显示一次，D1 只存 SHA-256，按 `admin:apps` / `admin:users` / `admin:audit`
  做 scope 校验，可设过期时间并随时吊销；每个 PAT 限流 120 次/分钟，`last_used_at` 最多每 5 分钟更新一次；
  所有变更都写审计日志并触发 Webhook。
- **Webhook 可验证、可重试。** 事件为固定白名单；每次投递带 `X-Edge-OIDC-Event`、`X-Edge-OIDC-Delivery`
  和 `X-Edge-OIDC-Signature: t=<unix>,v1=<hex>`，签名串是 `<t>.<body>`（HMAC-SHA256，密钥在
  `WEBHOOK_SIGNING_SECRET` secret 里，不落库）；失败按 0 / 0.5s / 1.5s 退避最多尝试 3 次，交付结果留在
  `webhook_deliveries`（7 天后由 Cron 清理）；URL 只允许 https 公网 DNS 名（拒绝 IPv4/IPv6 字面量与本地/私网名，
  本地 `http://` issuer 才放行回环地址），投递前复验 URL 且不跟随重定向。
- **OTP 放 D1 而不是 KV。** KV 最终一致，刚写入的验证码在别的 PoP 可能读不到；D1 强一致，而登录写入量极小。
  Mini App 的一次性 state 也存在 D1 表 `social_states`，由 Cron 清理。KV 仍保持绑定但当前代码不使用，
  预留给后续阶段（如租户配置缓存）。
- **不引入 bcrypt / argon2。** 密码哈希使用 Web Crypto 的 PBKDF2-SHA256（随机盐，格式 `pbkdf2-sha256$iterations$salt$hash`）；如果 Workers 免费版 CPU 预算不足，建议升级付费计划，不要用弱哈希替代。

## 暂不支持

- SAML、LDAP、RADIUS
- 拖拽式流程编排引擎
- 细粒度 RBAC / ABAC（这属于各个应用自己的职责）

## 下一步

1. M3（按需）：Google One Tap、社交账号自助绑定 / 解绑
2. M3：邮件模板、更多审计与指标
3. M3：基于 `resolveTenant()` 的多租户 SaaS 化（`tenant_id` + KV 租户缓存）
