# ARGUS `/intel` 内盘期货多周期强弱与自动日报 · 开源自部署指南

本指南帮助你以开源自托管方式在 3 分钟内跑通 ARGUS `/intel` 多租户工作台：支持用户登录后用**一句话自然语言描述需求**（自动编译为结构化配置预览并一键确认生成）或手动勾选内置 **63 个内盘活跃期货品种 / 10 大板块**、配置短（5日）/ 中（20日）/ 长（60日）ATR 标准化权重、在每个中国期货交易日收盘后（`15:30 Asia/Shanghai`）自动生成归档报告，并通过 **飞书群机器人卡片（个人即可建群，免企业认证）+ 移动端 H5 + 邮箱（Resend / SMTP）+ 可选 WxPusher 提醒** 送达。

---

## 1. 本地 3 分钟快速体验（SQLite + 本地体验账号）

```bash
cd ARGUS
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"

# 生成本地加密主密钥（最低 16 位字符，推荐 `openssl rand -hex 24` 生成 48 位随机密钥）并启动 /intel
# 注：`--dev-local-auth` 仅限本机回环 127.0.0.1，且会自动将本地体验账号（Alice/Bob）纳入内置行情源白名单
export ARGUS_MT_KEY_ENC_SECRET="$(openssl rand -hex 24)"
export ARGUS_MT_DEV_LOCAL_AUTH=1
# 可选：开启本机/白名单自用账号推送到已验证飞书群机器人
export ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH=1
export ARGUS_MT_OFFICIAL_ORIGINS="http://127.0.0.1:18526,https://aurelisapi.com"
.venv/bin/python -m argus.mt --host 127.0.0.1 --port 18526 --dev-local-auth
```

打开浏览器访问 `http://127.0.0.1:18526/intel`：
1. 点击右上角 **「本地体验登录（Alice）」**；
2. 在「创建你的专属雷达」中选择 **大宗商品与基本面**，点击生成并激活；
3. 下滑进入 **「内盘期货多周期强弱与板块排名 · 自助配置与自动推送」** 面板：
   - 直接在顶部 **「一句话描述需求」** 输入框发一句自然语言（如：`黄金、白银、碳酸锂、纯碱，20日线中长线趋势，每天15:30做全市场板块和品种强弱排名并推到飞书群`），点击 **「智能解析需求」** 查看解析预览，再点 **「确认应用并立即生成日报」**；
   - **全领域多方向并行关注与按方向分群推送**：在工作台「我的全领域关注方向总览」点 **「+ 新增任意行业/方向」**，同一账号可同时创建并切换 **AI 最前沿与 Coding Agent、美股科技与芯片半导体、具身智能与机器人、出海 SaaS、大宗商品与基本面（以及贵金属/黑色/能化/有色/油脂/股指细分方向）或任意自定义行业**；每个方向各自维护一手源、定时日报/周报与推送路由（AI 方向推 AI 群、科技芯片推科技群、期货推期货群，互不串群，也可设为 0 个通道仅页面查看）；
   - 如需推到飞书群：在飞书建个人群 -> 群设置 -> 群机器人 -> 添加「自定义机器人」-> 复制 Webhook 地址（可选开启签名校验并复制 Secret）-> 贴到下方「飞书群机器人」-> 点击 **「发验证码」** -> 把群里收到的 6 位验证码填回网页确认绑定 -> 点 **「一键推送最新情报简报到已绑定群」**（全行业通用）或 **「生成并推送到已验证群」**（大宗期货），也可开启后台 Worker 按设定时间自动发卡片进群！

---

## 2. 生产级 PostgreSQL 16 四角色隔离部署（推荐）

生产环境使用 PostgreSQL 16 与 4 角色最小权限模型（`argus_migrator`、`argus_dispatcher` NOLOGIN、`argus_app`、`argus_worker`，零 `SUPERUSER`、零 `BYPASSRLS`，全部 24 张 `tenant_*` 表强制 `ENABLE + FORCE ROW LEVEL SECURITY`）。

### 第一步：生成并安全保存 4 角色密码，执行初始化（由 PostgreSQL 超级用户执行一次）

```bash
# 先生成 3 个随机密码并妥善写入后续 0600 权限的 /etc/argus/*.env，切勿提交到 Git
export MIGRATOR_PW="$(openssl rand -hex 18)"
export APP_PW="$(openssl rand -hex 18)"
export WORKER_PW="$(openssl rand -hex 18)"

psql -U postgres -d argus_mt \
  -v db_name=argus_mt \
  -v migrator_pw="$MIGRATOR_PW" \
  -v app_pw="$APP_PW" \
  -v worker_pw="$WORKER_PW" \
  -f deploy/postgres/bootstrap_roles.sql
```

### 第二步：以 `argus_migrator` 执行全部数据库迁移

```bash
export MIGRATOR_DSN="postgresql://argus_migrator:${MIGRATOR_PW}@127.0.0.1:5432/argus_mt"
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/001_initial.sql
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/002_phase1_worker_briefings.sql
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/003_phase2c_market_automation_delivery.sql
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/004_phase2d_feishu_group_delivery.sql
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/005_phase2e_radar_delivery_routes.sql
psql "$MIGRATOR_DSN" -v ON_ERROR_STOP=1 -f deploy/postgres/migrations/006_phase3_briefing_deliveries.sql
unset MIGRATOR_PW MIGRATOR_DSN
```

### 第三步：一键跑通本机隔离 PostgreSQL 16 全套安全自检（可选）

仓库自带无网络隔离（`--network none` + Unix Socket）的实测脚本，可随时校验 4 角色权限、24 张表 `FORCE RLS`、复合外键、全领域简报推送幂等与 Worker/Outbox 崩溃恢复：

```bash
uv pip install --python .venv/bin/python 'psycopg[binary]>=3.2.0'
.venv/bin/python -O scripts/verify_pg_phase2c_rls.py
```

---

## 3. 开启每日 `15:30` 自动调度与飞书群 / 邮箱 / WxPusher 推送

- **飞书群机器人（推荐，零服务端全局配置）**：个人即可免费建群并添加「自定义机器人」，无需企业微信主体、无需公网回调端口；每个租户在网页端各自粘贴自己群的 `https://open.feishu.cn/open-apis/bot/v2/hook/...` 与可选签名 `Secret`，经 AES-256-GCM 加密存储并通过 6 位群验证码确认归属后即可自动推交互卡片。若自托管白名单账号需用内置行情源推送到群，请在两侧 `.env` 显式开启 `ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH=1`。
- **样式与安全边界说明**：`/intel` 网页端严格执行 `Content-Security-Policy: style-src 'self'`（全站前端零内联样式）；外发 HTML 邮件正文仅面向外部邮件客户端（Gmail / QQ / Outlook 剥离外链样式表），使用经严格 HTML 转义的邮件内联样式，绝不注入网页 DOM。

参考 `.env.example` **分别**配置 Web 端（`/etc/argus/argus-app.env`，使用 `argus_app` 角色）与后台 Worker（`/etc/argus/argus-mt-worker.env`，使用 `argus_worker` 角色），两个文件权限均设为 `0600`：

**1) `/etc/argus/argus-app.env`（Web 服务，使用 `argus_app` 角色）**：

```bash
ARGUS_MT_DATABASE_URL="postgresql://argus_app:<app_pw>@127.0.0.1:5432/argus_mt"
# 最低 16 位字符，推荐 `openssl rand -hex 24`（与 worker 保持一致）
ARGUS_MT_KEY_ENC_SECRET="<与 worker 一致的随机主密钥>"
ARGUS_MT_DEV_LOCAL_AUTH=0
ARGUS_CN_FUTURES_ALLOWED_TENANTS="personal:101"
ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH=1
ARGUS_MT_OFFICIAL_ORIGINS="https://your-domain.com"
```

**2) `/etc/argus/argus-mt-worker.env`（后台 Worker，使用 `argus_worker` 角色）**：

```bash
ARGUS_MT_DATABASE_URL="postgresql://argus_worker:<worker_pw>@127.0.0.1:5432/argus_mt"
ARGUS_MT_KEY_ENC_SECRET="<与 app 一致的随机主密钥>"
ARGUS_MT_ENABLE_MARKET_AUTOMATION=1
ARGUS_CN_FUTURES_ALLOWED_TENANTS="personal:101"
ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH=1
ARGUS_MT_OFFICIAL_ORIGINS="https://your-domain.com"

# 邮箱推送（二选一：Resend API 或任意标准 TLS SMTP，如 QQ / 163 / Gmail）
# 方式 A：Resend
# ARGUS_RESEND_API_KEY="re_..."
# ARGUS_EMAIL_FROM="ARGUS Intel <noreply@your-domain.com>"

# 方式 B：标准 SMTP（465 自动使用 SMTP_SSL，587 自动使用 STARTTLS）
ARGUS_SMTP_HOST="smtp.qq.com"
ARGUS_SMTP_PORT=465
ARGUS_SMTP_USER="your_qq@qq.com"
ARGUS_SMTP_PASSWORD="<QQ邮箱SMTP授权码>"

# 可选：个人微信就绪提醒（WxPusher，仅发送报告就绪链接，不发送行情正文）
# ARGUS_WXPUSHER_APP_TOKEN="AT_..."
```

启动服务（推荐用 `deploy/systemd/argus-app.service` + `deploy/systemd/argus-mt-worker.service`；手动启动时务必在**各自独立终端**加载对应的 `.env` 文件以保证角色隔离）：

```bash
# 终端 1：加载 argus_app 环境并启动 Web 服务
(set -a && source /etc/argus/argus-app.env && set +a && \
  .venv/bin/python -m argus.mt --host 127.0.0.1 --port 18526)

# 终端 2：加载 argus_worker 环境并启动后台定时 Worker（15:20 预采 / 15:30 主跑 / 15:40-16:15 补采）
(set -a && source /etc/argus/argus-mt-worker.env && set +a && \
  .venv/bin/python -m argus.mt.worker --interval 300 --enable-market-automation)
```

---

## 4. 后续热切换外部商用 HTTPS 行情源（免改代码）

如需对接具备商用分发授权的第三方 HTTPS JSON 行情接口，只需在两端 `.env` 中设置：

```bash
ARGUS_MARKET_PROVIDER_MODE=commercial_http
ARGUS_MARKET_PROVIDER_ID=your_vendor_id
ARGUS_MARKET_PROVIDER_URL=https://vendor.example.com/v1/futures/daily
ARGUS_MARKET_PROVIDER_API_KEY=<厂商Key>
ARGUS_MARKET_LICENSE_VALID_FROM=2026-01-01T00:00:00+00:00
ARGUS_MARKET_LICENSE_VALID_UNTIL=2028-12-31T23:59:59+00:00
ARGUS_MARKET_LICENSE_AUDIENCE=public
ARGUS_MARKET_LICENSE_CHANNELS=h5,feishu,email,wxpusher
ARGUS_MARKET_LICENSE_RETENTION_DAYS=90
ARGUS_MARKET_LICENSE_TERMS_URL=https://vendor.example.com/terms
```

如任一必填项缺失、格式错误或合同过期，系统会自动 fail-closed 拦截分发，保障数据边界清晰可控。
