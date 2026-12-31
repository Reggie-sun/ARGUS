# ARGUS 公网公开展示站 VPS 部署指南（方案 B · 三进程严格隔离）

本部署架构专为 **「全部部署在海外 VPS、个人电脑关机后 24 小时独立运行、对外公开展示」** 设计，彻底分离公网只读展示面与站长私有管理面。

## 架构总览

```text
Internet Visitor (HTTPS)
   │
   ▼
Nginx / Caddy (+ 可选 Cloudflare CDN 显式缓存规则)
   │  仅放行 GET/HEAD · 60s 微缓存 · /api/search 限流
   ▼
[1] argus-public.service   (127.0.0.1:18525) — 独立只读进程
    • 代码层压根不挂载任何写/管理/LLM/手机配对路由
    • OS 级 ProtectSystem=strict + ReadOnlyPaths=/opt/argus/data + InaccessiblePaths=/opt/argus/data/secrets
    • SQLite 引擎级 mode=ro + PRAGMA query_only=ON
    • 固定公开画像 + 全字段递归白名单脱敏 DTO（零个人话题/反馈/已读/推送/原始正文泄漏）
    • 公开搜索仅索引标题/摘要/标签/来源（不扫描 content 或 analysis_json）

[2] argus-scheduler.service (无监听端口)     — 唯一后台调度与写入进程
    • 每 30 分钟采集 35+ 全球信源
    • 通过 Aurelis 商业 API 精析（配每日调用上限）
    • 自动预生成每日/每周简报、每日备份校验、清理语音缓存

[3] argus-admin.service     (127.0.0.1:18520) — 站长私有管理台（--interval 0）
    • 永不暴露公网！仅通过 SSH 端口转发或 Tailscale 访问
    • 拥有完整功能：定制关注、静音信源、AI 问答、深度研究、手机推送
```

---

## 1. 推荐服务器与前期准备

- **规格**：1–2 核 2 GB 内存、20–40 GB SSD、Ubuntu 22.04/24.04 LTS。
- **地域**：强烈建议**海外节点**（美西/新加坡/日本/欧洲），可直接抓取 OpenAI / GitHub / Reddit / Telegram / YouTube，且无需配置代理。
- **域名**：准备一个域名（如 `intel.example.com`），解析 A 记录指向 VPS 公网 IP。
- **AI 凭据**：在 VPS 写入 Aurelis 商业 API Key（权限严格 `0600`），**不要**把个人电脑的 Antigravity 消费级会话搬到公网 VPS。

---

## 2. 安装与初始化

```bash
sudo useradd --system --create-home --home-dir /opt/argus --shell /usr/sbin/nologin argus
sudo git clone <你的仓库地址> /opt/argus
sudo chown -R argus:argus /opt/argus

sudo -u argus bash -c '
  cd /opt/argus
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -e .
  mkdir -p data/secrets
  chmod 700 data/secrets
'
```

写入 Aurelis API Key（切勿写入 `argus.config.json`）：

```bash
sudo -u argus bash -c '
  umask 077
  printf "%s" "<YOUR_AURELIS_API_KEY>" > /opt/argus/data/secrets/aurelis.key
'
```

确认 `/opt/argus/argus.config.json` 中：
- `aurelis_key_file`: `"data/secrets/aurelis.key"`
- `delivery.llm_provider`: 若使用个人 Gemini Ultra 订阅选 `"agy_cli"`（并保持 `delivery.agy_fallback_to_aurelis: false` 以防限额/异常时自动回退到按量付费）；若使用按量 API 选 `"aurelis"` 并在 Aurelis 控制台开启费用告警
- `delivery.daily_llm_call_cap`: 已取消每日调用上限保护（默认 `0` / 不拦截；公开展示站仅向访客展示主机策展快照，访客如需个性化 AI 分析须在 `/intel` 接入自有 Key）
- **不要**在 VPS 的 systemd 配置中设置 `HTTP_PROXY` / `HTTPS_PROXY`（除非你确认需要）。

先跑一次初始化采集与首份每日简报生成，确保 SQLite 与首份公开简报就绪：

```bash
sudo -u argus /opt/argus/.venv/bin/python -m argus.cli --config /opt/argus/argus.config.json collect --p1-digest
sudo -u argus /opt/argus/.venv/bin/python -m argus.cli --config /opt/argus/argus.config.json report --days 1
```

---

## 3. 启动三进程 systemd 服务

```bash
sudo cp /opt/argus/deploy/systemd/argus-scheduler.service /etc/systemd/system/
sudo cp /opt/argus/deploy/systemd/argus-public.service    /etc/systemd/system/
sudo cp /opt/argus/deploy/systemd/argus-admin.service     /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now argus-scheduler argus-public argus-admin
sudo systemctl status argus-scheduler argus-public argus-admin --no-pager
```

---

## 4. 配置公网 HTTPS 反向代理（Nginx 推荐）

```bash
sudo apt-get update && sudo apt-get install -y nginx certbot python3-certbot-nginx
sudo mkdir -p /var/cache/nginx/argus_public
sudo cp /opt/argus/deploy/nginx/argus-public.conf /etc/nginx/sites-available/argus-public.conf
sudo sed -i 's/intel.example.com/你的域名/g' /etc/nginx/sites-available/argus-public.conf
sudo ln -sf /etc/nginx/sites-available/argus-public.conf /etc/nginx/sites-enabled/argus-public.conf
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d 你的域名
```

> **若前挂 Cloudflare CDN**：Cloudflare 默认**不缓存** `.json` 或 `/api/*` 响应。如需边缘缓存，请在 Cloudflare 控制台新增 Cache Rule：匹配 `URI Path starts with /api/`，设置 **Eligible for cache** + **Respect origin Cache-Control**，并用 `curl -I` 核验 `cf-cache-status: HIT`。

防火墙仅放行 SSH (22)、HTTP (80)、HTTPS (443)，**禁止放行 18520 / 18525**：

```bash
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
```

---

## 5. 站长如何访问自己的完整管理台

随时在自己电脑（或手机 Tailscale）执行 SSH 端口转发：

```bash
ssh -N -L 18520:127.0.0.1:18520 user@你的VPS_IP
```

然后浏览器打开 `http://127.0.0.1:18520/` 即可进入完整站长管理后台（改关注、静音、AI 问答、深度研究），公网访客永远无法触达。

---

## 6. 上线前必跑验收清单（证明脱离个人电脑 + 零泄漏）

```bash
# 1. 公网健康与模式检查（必须显示 public_showcase）
curl -s https://你的域名/healthz
curl -s https://你的域名/api/public/config

# 2. 确认所有管理/写入/LLM/隐私接口均返回 404 或 405
for p in /api/ops/status /api/ops/agy-status /api/outbox /api/runs /api/profile /api/mobile/sessions /mobile; do
  printf "%s -> %s\n" "$p" "$(curl -s -o /dev/null -w '%{http_code}' https://你的域名$p)"
done
curl -s -o /dev/null -w 'POST /api/collect -> %{http_code}\n' -X POST https://你的域名/api/collect
curl -s -o /dev/null -w 'POST /api/ask -> %{http_code}\n' -X POST https://你的域名/api/ask

# 3. 确认 Nginx 微缓存命中（连续请求两次，第二次应见 X-Cache-Status: HIT）
curl -sI https://你的域名/api/analytics/overview | grep -iE "cache-control|x-cache-status|vary"
curl -sI https://你的域名/api/analytics/overview | grep -iE "cache-control|x-cache-status|vary"

# 4. 验证脱敏：公网响应中绝不含 is_read / delivery_records / feedback / outbox_sent
curl -s https://你的域名/api/analytics/overview | grep -E '"(is_read|delivery_records|feedback|outbox_sent|muted_sources)"' || echo "CLEAN: zero private keys"

# 5. 验证电脑关机后 VPS 独立持续采集：查看调度器日志
sudo journalctl -u argus-scheduler -n 30 --no-pager

# 6. 验证公开站 SEO 基础设施（robots.txt / sitemap.xml / feed.xml / SSR 页面 / OG 与 JSON-LD）
curl -s https://你的域名/robots.txt
curl -s https://你的域名/sitemap.xml | head -n 30
curl -s https://你的域名/feed.xml | head -n 30
curl -sI https://你的域名/api/analytics/overview | grep -i "x-robots-tag"   # 应含 noindex, nofollow
curl -s https://你的域名/ | grep -E 'rel="canonical"|property="og:image"|application/ld\+json'
```

> **SEO 规范域名建议**：在 `/etc/systemd/system/argus-public.service` 中设置 `Environment=ARGUS_PUBLIC_BASE_URL=https://你的域名`（或传 `--public-base-url https://你的域名`），可永久锁定 `canonical`、`hreflang`、`og:image`、`sitemap.xml` 与 `feed.xml` 的规范域名，并彻底免疫 Host 头缓存投毒。上线后将 `https://你的域名/sitemap.xml` 提交至 Google Search Console 与 Bing Webmaster Tools。
