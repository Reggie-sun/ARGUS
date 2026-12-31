# ARGUS 系统架构与安全运维手册

## 1. 系统拓扑（极简 2 容器架构）

```mermaid
flowchart LR
    Sources["全球信源\nHN / Reddit / GitHub / Telegram /\nYouTube / Bilibili / RSS / 定价与政策页"] --> Horizon["Horizon v2.1.0 采集器\n+ ARGUS 网页 Diff 监控\n(统一 SSRF SafeAsyncTransport)"]
    Horizon --> Stage1["Stage-1 无工具情报分析\nAurelis deepseek-v4.1-flash-1017\n严格 Schema + 证据ID绑定"]
    Hunter["受控 Hunter 引擎\n预算/深度/并发/停止条件/质量评估"] --> Memory
    Stage1 --> Memory["SQLite WAL + FTS5 记忆库\nitems / clusters / profile / feedback /\nwebpage_snapshots / delivery_outbox"]
    Memory --> Stage2["Stage-2 受控深度研究 & 历史问答"]
    Memory --> Outbox["SQLite Outbox 分发器\n幂等键 / 租约 / 指数退避 / DND / 频控"]
    Outbox --> Ntfy["自托管认证 ntfy (Apache-2.0)\n127.0.0.1:18521 (deny-all ACL)"]
    Outbox --> Apprise["Apprise 库\nTelegram / Email / Webhook"]
    Outbox --> Obsidian["Obsidian Markdown Vault\ndata/obsidian/{cards,briefs}"]
    Memory --> WebUI["ARGUS Web / PWA 工作台\n127.0.0.1:18520"]
```

## 2. 安全设计（响应 Codex 独立审核全部 P0/P1 意见）

1. **统一 SSRF 防护与 Mihomo Fake-IP 真实解析（`argus/security.py`）**：
   - 严禁将 `198.18.0.0/15`（Mihomo TUN fake-IP）直接视为公网地址；
   - 任何字面量私有/回环/链路本地/云元数据/CGNAT/`198.18/15`/IPv4-mapped IPv6（如 `::ffff:127.0.0.1`）地址一律直接拦截；
   - 当宿主机 DNS 返回真实公网 IP 时，单次解析后校验全部 A/AAAA 记录并做 **IP Pinning + Host/SNI 保留**防 DNS Rebinding；
   - 当检测到系统 DNS 返回 `198.18.0.0/15` 合成地址时，**fail-closed** 通过 TLS DNS-over-HTTPS（`1.1.1.1` / `dns.google`）核验真实权威 A/AAAA 记录，任一非公网 IP 或空解析即阻断；
   - 全部面向公网/不可信来源的出站请求（含 Horizon 采集器、网页 Diff、Hunter 探测、外部 Webhook、远端 `ntfy` 与 LLM 请求）强制经由 `SafeAsyncTransport`，关闭自动重定向（`follow_redirects=False`）、逐跳校验（跨源剥离 `Authorization`/`Cookie`）与流式体积上限；
   - **可信通知端点例外**：本机/同栈自托管 `ntfy`（`127.0.0.1` / `localhost` / Docker 服务名 `ntfy`）使用独立的 `trust_env=False, follow_redirects=False` HTTP 客户端；可选 `Apprise` 通道先做协议白名单（`ALLOWED_APPRISE_SCHEMES`）及公网 IP 校验；`json`/`ntfy`/`gotify` 类由 `SafeAsyncTransport` 发送，其余由 `apprise` 库发送（不跟随重定向，`bark` 与 `mailto` 的主机在发送前同样校验；`bark` 发送时会再次解析域名，仍有 DNS 重绑定窗口）。
2. **两阶段 Prompt Injection 隔离（`argus/llm.py`）**：
   - 所有抓取文本经过控制字符清洗和边界标签转义后，包裹在 `<untrusted_source_data source_id="S1">` 中；
   - **Stage-1 完全禁用外部工具**，仅做严格 Pydantic JSON Schema 抽取，检查 `finish_reason`（`length`/`content_filter`/`tool_calls`）与空内容，禁止宽松 `{...}` 切片；
   - **确定性证据绑定**：代码强制校验每条 `facts` 只能引用输入的 `source_ids`，未绑定证据的陈述自动降级到 `inferences`。
3. **LLM 凭据与端点防护**：
   - `ARGUS_LLM_BASE_URL`（兼容 `AURELIS_BASE_URL` / `OPENAI_BASE_URL`）严格强制 HTTPS、禁止内嵌凭据，并按内置主流 OpenAI-compatible 域名白名单 + 可选 `ARGUS_ALLOWED_LLM_HOSTS`（自动拒绝本地/私网主机）放行，同时经过统一 SSRF Transport 校验；
   - 密钥仅从 `0600` 秘密文件（默认 `data/secrets/llm.key`）或进程环境读取，不落盘 SQLite/配置/日志；进程启动即关闭 core dump（`RLIMIT_CORE=0`），所有异常日志做正则脱敏。
4. **可靠 Outbox 交付语义（`argus/delivery.py`）**：
   - 投递前先以 `idempotency_key` 落库并获取崩溃安全租约（`leased` + `lease_until`），失败按指数退避重试（`retry_wait`）直至 `dead_letter`；
   - 支持 `Asia/Shanghai` 免打扰时段（默认 `23:00–07:30`，P0 可配置穿透免打扰，P1/P2 自动延迟至 `suppressed_dnd`）、每小时/每日频控（`suppressed_rate_limit`）。
5. **自托管认证 `ntfy` 与手机安全接入**：
   - `ntfy` 默认开启 `NTFY_AUTH_DEFAULT_ACCESS=deny-all`，通过 `scripts/provision_ntfy.sh` 生成独立的发布账号 `argus_pub`（读写）和手机订阅账号 `argus_mobile`（只读），凭据存放于 `0600` 权限的 `data/secrets/ntfy.auth` 与 `data/secrets/ntfy-mobile.auth`；
   - `ntfy` 默认绑定 `127.0.0.1:18521` 防局域网裸奔。若需手机 App（iOS/Android ntfy）外网接收，推荐通过 **Tailscale VPN** 或 **Cloudflared / Caddy HTTPS 反向代理**暴露 `127.0.0.1:18521`，并在手机端使用 `data/secrets/ntfy-mobile.auth` 中的只读账号登录订阅主题 `argus-intel`。

## 3. 常用运维与备份命令

```bash
# 1. 初始化认证 ntfy 服务
bash scripts/provision_ntfy.sh

# 2. 单次全量采集 + Aurelis 情报分析 + Outbox 推送
.venv/bin/python -m argus.cli collect --console --p1-digest

# 3. 运行受控 Hunter 主动发现
.venv/bin/python -m argus.cli hunt

# 4. 启动 Web/PWA + 后台定时调度（默认 127.0.0.1:18520）
.venv/bin/python -m argus.cli serve --host 127.0.0.1 --port 18520 --interval 1800

# 5. SQLite 在线热备份
.venv/bin/python -m argus.cli backup data/backups/argus-$(date +%F).sqlite3
```
