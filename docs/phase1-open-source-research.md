# ARGUS Phase 1 开源项目深度调研、源码审计与横向实测报告

> **调研日期**：2026-12-28 / 2026-12-29  
> **调研范围**：15 个指定候选项目 + 5 个主动检索候选项目（共 20 个真实 GitHub 仓库）  
> **验证方式**：GitHub API 实时元数据、克隆源码静态审计、隔离环境实机部署、相同信息源横向评测、真实 Aurelis (`https://aurelisapi.com/v1` / `deepseek/deepseek-v4.1-flash-1017`) 调用测试、以及本地回环 SSRF 陷阱实测。

---

## 一、核心结论（唯一核心项目推荐）

- **唯一推荐核心项目**：**`Thysrael/Horizon` (`v2.1.0`, MIT License, Python 3.11+)**
- **最小补充开源组件（仅补核心项目明确缺口）**：
  1. **`binwiederhier/ntfy` (`v2.40.0`, Apache-2.0, Go)**：单容器约 25 MiB 内存，提供自托管手机（iOS/Android）与 Web PWA 实时推送通道，用于 P0 即时告警和 P1/P2 简报提醒。
  2. **`caronc/apprise` (`v2.4.0`, BSD-2-Clause, Python 库)**：零额外容器，以纯 Python 依赖统一支持 ntfy、Telegram Bot、Email、Webhook、Slack/Discord 等 100+ 推送目标。
- **薄 ARGUS 编排与产品控制面（直接复用并演进本仓库 `argus/`）**：
  - 直接调用真实上游 `Horizon` 的采集器（HN 含评论、Reddit 含评论、GitHub Releases/Events/Trending、Telegram 公开频道、RSS/Atom + `trafilatura` 全文提取、Google News 等）、`url_security` SSRF 防护、Profile 引擎与去重能力；
  - 仅补充 Horizon 未覆盖的 ARGUS 关键产品层：**SSRF 安全网页/定价/政策 Diff 监控**、**受控 Hunter 主动发现引擎（预算/深度/并发/停止条件/候选源池与质量评估）**、**严格区分「事实/推测/传闻/模型判断」的中文情报卡片分析层**、**可编辑 10 方向用户画像与反馈闭环**、**P0/P1/P2 分级路由（去重/免打扰/频控/重试/Obsidian 归档）**、以及**单文件 SQLite (WAL + FTS5) 长期记忆与可追溯历史问答 Web/PWA**。

---

## 二、20 个开源候选项目全景对比矩阵

> 所有数据均来自 2026-12-29 当日对各项目 GitHub 仓库 API、根目录源码树、`LICENSE` 文件与 Docker Compose 的真实核查。

| # | 项目 | Stars / 语言 | 许可证（实查 `LICENSE`） | 最近维护 / 最新 Release | 数据源与抓取能力 | AI 与 OpenAI Base URL | 自托管 / Docker 难度 | 存储与备份 | 安全与 SSRF / Prompt Injection 审计 | 资源消耗 | 二次开发成本 | 适合作为 ARGUS 核心？ |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | **[Thysrael/Horizon](https://github.com/Thysrael/Horizon)** | ★22,885 / Python | **MIT** | 2026-12-29 / `v2.1.0` | **极强**：12 种原生源（HN含评论/Reddit含评论/GitHub Releases+Events+Trending/Telegram公开频道/RSS+trafilatura/Twitter/Bluesky/Mastodon/GDELT/Google News/OpenBB） | **原生完善**：`src/ai/client.py` 支持 `base_url`、`provider_chain`、双语 `zh`、工具增强(`history_search`+`web_search`) | **极简**：`uv sync` 2.8s 或单容器 Docker | 文件型（`config.json` + Markdown），需外挂 SQLite 记忆层 | **优秀**：`src/common/url_security.py` 完整 DNS+私有IP+重定向逐跳校验+5MiB上限（实测拦截回环/元数据/`file://`）；7 文件内置 `UNTRUSTED_INPUT_RULE` + `EVIDENCE_RULES`。*注：`rss.py` 对管理员配置 feed 需补前置校验* | **低**（实测峰值 **199.8 MB**） | **低**（95 个清晰 async Python + Pydantic 文件 + Markdown Profile + MCP） | **✅ 唯一核心推荐** |
| 2 | **[sansan0/TrendRadar](https://github.com/sansan0/TrendRadar)** | ★64,922 / Python+TS | **GPL-3.0** | 2026-12-26 / `v6.13.0` (无 GitHub Release tag) | **中等**：中文热榜（强依赖第三方 `newsnow` API）+ RSS + 联网搜索；缺原生 HN/Reddit 评论、GitHub Releases、Telegram 公开频道解析 | **良好**：基于 `litellm` 支持自定义 `API_BASE`，但输出为整篇宏观综述而非逐条可溯源情报卡 | **简单**：`uv sync` 8.0s 或 Docker Compose | 每日分库 SQLite (`output/news/YYYY-MM-DD.db`) | **高风险（实测缺陷）**：`RSSFetcher` **0 个 SSRF 校验**，实测直接抓取 `127.0.0.1` 陷阱并返回条目（`TRAP_HIT=True`）；`ai_analysis_prompt.txt` 无 Prompt Injection 防护；`analyzer.py:165` 向 stdout 泄露前 5 位 API Key 前缀 | **中高**（实测峰值 **373.6 MB**，LiteLLM+boto3 较重） | **中**（GPL-3.0 传染性 + 面向中文热榜假设强） | **❌ 备选落选**（安全缺陷 + 许可 + 源覆盖偏差） |
| 3 | **[dgtlmoon/changedetection.io](https://github.com/dgtlmoon/changedetection.io)** | ★36,727 / Python | **Apache-2.0** | 2026-12-28 / `0.71.5` | **专项极强**：指定网页、价格、版本、政策 HTML/JSON/视觉 Diff，可选 Playwright；非多源社区/RSS 情报聚合器 | 支持 OpenAI-compatible 变更摘要（Issue `#5070` 仍在补自定义头） | **简单**：单容器启动 1.46s | 本地 JSON/快照文件目录 `/datastore` | **极强**：27 文件含 `restricted_address_guard.py`/`validate_url.py`，默认拦截私有/保留 IP 与 `file://`；**但实测在本机 Mihomo TUN fake-IP (`198.18.0.0/15`) 下误拦全部公网域名** | **低**（实测 **71–84 MB**） | **中**（聚焦单页监控，不含事件聚类/画像/记忆问答） | **❌ 仅适合作为网页 Diff 参考/可选组件** |
| 4 | **[DIYgod/RSSHub](https://github.com/DIYgod/RSSHub)** | ★47,854 / TypeScript | **AGPL-3.0** | 2026-12-29 / 日更 | **源桥接最强**：将 B站/YouTube/X/GitHub/官网转换为 RSS；无分析/存储/推送 | 无 | 中（需 Node + 可选 Redis + Playwright） | 无持久化（仅缓存） | 依赖路由实现，曾有依赖安全更新；需防 SSRF | 中（150–400 MB，含浏览器 >1 GB） | 高（非情报引擎，仅源转换） | **❌ 仅作可选数据源桥** |
| 5 | **[RSSNext/Folo](https://github.com/RSSNext/Folo)** | ★39,584 / TypeScript | **AGPL-3.0** | 2026-12-28 / `mobile/v0.6.5` | RSS/Atom + RSSHub 路由 | 支持 AI 摘要/翻译/对话 | **❌ 无法全栈自托管**：源码 `apps/` 仅含客户端（cli/desktop/mobile/landing/ota/ssr），核心后端与抓取服务闭源 SaaS | 云端 SaaS | 闭源后端不可审计 | 客户端占用 | 不可控 | **❌ 淘汰（不能真正自托管）** |
| 6 | **[unclecode/crawl4ai](https://github.com/unclecode/crawl4ai)** | ★89,542 / Python | **Apache-2.0** | 2026-12-25 / `v0.9.7` | 强浏览器抓取与 Markdown 提取；无定时监控/去重/推送/画像 | 支持 LLM 提取 | 中重（Compose 默认 `memory: 4G` + Redis + Playwright） | 无情报存储 | 需严格配置只读根文件系统与 SSRF 防护（Open Issue `#2189` CodeQL） | **高**（1–4 GB） | 高（仅抓取层） | **❌ 淘汰核心（仅作重型抓取备选）** |
| 7 | **[firecrawl/firecrawl](https://github.com/firecrawl/firecrawl)** | ★225,104 / TypeScript | **AGPL-3.0** | 2026-12-28 / `v2.11.0` | 强网页/整站爬取转 Markdown；无情报管线 | 支持 `OPENAI_BASE_URL` | **重**：Compose 需 API + 8 Workers + Playwright 微服务 + Redis + PostgreSQL (`nuq-postgres`) | PG + Redis | Open Issue `#5135`/`#5574` 仍在完善 SSRF proxy | **极高**（>2 GB，多容器） | 高（违背极简原则） | **❌ 淘汰（过重，仅抓取层）** |
| 8 | **[binwiederhier/ntfy](https://github.com/binwiederhier/ntfy)** | ★36,401 / Go | **Apache-2.0** | 2026-12-29 / `v2.40.0` | 无采集（纯通知推送服务器） | 无 | **极简**：单容器 ~25 MB，拉取仅 6.6s | 单文件 SQLite 消息缓存 | 成熟（鉴权/限流/HTTPS；注 `#1934` 为 Windows 客户端问题） | **极低**（~25 MB） | 零（标准 HTTP POST API） | **✅ 选用为 Delivery 推送核心组件** |
| 9 | **[miniflux/v2](https://github.com/miniflux/v2)** | ★10,096 / Go | **Apache-2.0** | 2026-12-28 / `2.3.7` | 仅 RSS/Atom 抓取与正文提取 | 无原生 AI 情报分析/核验/聚类 | 简单（但强依赖 PostgreSQL） | PostgreSQL | 极佳（Go 强类型 + 严格 HTML 清洗） | 低（~30 MB + PG） | 高（Go 重写 AI/Hunter/Profile 成本高） | **❌ 淘汰（纯阅读器，缺 AI 与多源）** |
| 10 | **[FreshRSS/FreshRSS](https://github.com/FreshRSS/FreshRSS)** | ★16,907 / PHP | **AGPL-3.0** | 2026-12-29 / `1.31.1` | RSS/Atom + 网页 XPath 抓取 | 仅靠第三方插件，无原生 AI 情报/核验/Hunter | 简单（单容器 + SQLite/PG） | SQLite/MySQL/PG | 较成熟（持续修 SimplePie 漏洞） | 低（~80 MB） | 高（PHP 生态与 AI Agent 割裂） | **❌ 淘汰（纯阅读器）** |
| 11 | **[samuelclay/NewsBlur](https://github.com/samuelclay/NewsBlur)** | ★7,732 / Python+JS | **MIT** | 2026-12-29 / `v0.2.2` | RSS/Atom + 分类训练 | 有限 AI 辅助 | **极重**：`docker-compose.yml` 强依赖 MongoDB + PostgreSQL + Redis + Elasticsearch + Node + Django | 多数据库集群 | 运维面庞大 | **极高**（>4 GB） | 极高 | **❌ 淘汰（严重违背极简原则）** |
| 12 | **[huginn/huginn](https://github.com/huginn/huginn)** | ★50,942 / Ruby | **MIT** | 2026-12-28 / `v2026.12.26` | 规则型网站/RSS/API 代理编排 | 无原生 LLM 情报分析/语义去重/事实核验 | 中重（Ruby on Rails + MySQL/PG） | MySQL/PG | 内置 Smokescreen 出口代理防 SSRF（需显式开启） | 中高（500 MB–1 GB） | 高（Ruby 栈 + 缺 AI 原语） | **❌ 淘汰（过时规则引擎）** |
| 13 | **[searxng/searxng](https://github.com/searxng/searxng)** | ★40,946 / Python | **AGPL-3.0** | 2026-12-29 / rolling | 元搜索（聚合 70+ 搜索引擎，支持 JSON API） | 无 | 简单（单容器） | 无状态 | 隐私导向，可防滥用 | 低中（~150 MB） | 低（REST JSON） | **❌ 非核心（可作为 Hunter 可选后端）** |
| 14 | **[caronc/apprise](https://github.com/caronc/apprise)** | ★18,309 / Python | **BSD-2-Clause** | 2026-12-29 / `v2.4.0` | 无采集（纯通知抽象库） | 无 | **零容器**（纯 Python 库） | 无状态 | 成熟可靠，支持 100+ 通知渠道 | **极低**（进程内库） | 极低 | **✅ 选用为多通道通知库** |
| 15 | **[gotify/server](https://github.com/gotify/server)** | ★16,643 / Go | **MIT**（`LICENSE` 实查为 MIT） | 2026-12-26 / `v3.2.0` | 无采集（纯推送服务器） | 无 | 极简（单容器） | SQLite/PG | 成熟，但**缺少官方 iOS 客户端**且富通知能力弱于 ntfy | 极低 | 低 | **❌ 淘汰（ntfy 全方位胜出）** |
| 16* | **[koala73/worldmonitor](https://github.com/koala73/worldmonitor)** | ★96,381 / TypeScript | **AGPL-3.0** | 2026-12-28 / `v2.11.12` | 地缘政治/金融/军事/海事/航空实时地图与 OSINT | 支持 Ollama / OpenRouter | 重（Node 24 + Redis + AIS relay + 3,198 源文件） | Redis 3 层缓存 | README 明示：**自托管版不含定时简报与告警推送**（Pro 付费功能） | 高 | 极高（偏地缘地图而非个人 AI 情报流） | **❌ 淘汰（领域错配 + 自托管阉割告警）** |
| 17* | **[versun/RSSBox](https://github.com/versun/RSSBox)** | ★686 / Python | **GPL-3.0** | 2026-12-25 / `2026.12.11` | 仅 RSS 订阅翻译与过滤代理 | 支持 OpenAI 接口 | 简单（Django + SQLite） | SQLite | 源码审计 `ssrf_guard: 0`，无推送通道、无 Hunter、无事件聚类 | 低 | 中 | **❌ 淘汰（功能过于单一）** |
| 18* | **[666ghj/BettaFish](https://github.com/666ghj/BettaFish)** | ★42,928 / Python | **无许可证 (`NONE`)** | 2026-12-05 / 无 | 源码实查：**当前主干仅剩单个 `README.md`** | 不可用 | 不可部署 | 无 | 无许可证法律风险 + 仓库无代码 | — | — | **❌ 淘汰（无代码无许可）** |
| 19* | **[karakeep-app/karakeep](https://github.com/karakeep-app/karakeep)** | ★31,572 / TypeScript | **AGPL-3.0** | 2026-12-28 / `v0.36.0` | 手动收藏书签+AI打标，非主动雷达/Hunter | 支持 OpenAI | 中（Web + Chrome + Meilisearch） | SQLite + Meilisearch | 偏个人书签库 | 中 | 高 | **❌ 淘汰（定位为书签非主动情报）** |
| 20* | **[glanceapp/glance](https://github.com/glanceapp/glance)** | ★38,835 / Go | **AGPL-3.0** | 2026-12-25 / `v0.8.9` | 轻量信息看板（RSS/HN/Reddit 展示） | 无原生 AI 情报分析/推送/记忆 | 极简（单 Go 二进制） | 无持久化 | 仅展示聚合，不存历史情报 | 极低 | 高 | **❌ 淘汰（纯展示看板）** |

> `*` 标注的 #16–#20 为调研阶段主动检索并源码核查的额外候选项目。

---

## 三、三强初筛与相同信息源横向实测结果

在 20 个候选中保留综合能力最接近的三强进入实机部署与横向测试：**`Thysrael/Horizon`、`sansan0/TrendRadar`、`dgtlmoon/changedetection.io`**。

### 测试基准（Identical Sources + 真实 Aurelis LLM + 故障注入 + 回环 SSRF 陷阱）
- **相同实时数据源**：
  1. `https://simonwillison.net/atom/everything/` (AI/工程博客 Atom)
  2. `https://openai.com/news/rss.xml` (OpenAI 官方 RSS)
  3. `https://news.ycombinator.com/rss` (Hacker News RSS；Horizon 同时启用原生 HN API + 评论与 GitHub Releases `astral-sh/uv`)
  4. **故障源注入**：`https://nonexistent.invalid.argus.test/feed.xml`
- **真实 LLM 配置**：OpenAI-compatible HTTPS 接口（实测采用 `https://aurelisapi.com/v1` + `deepseek/deepseek-v4.1-flash-1017`，运行期从 `0600` 密钥文件或环境变量注入，不落盘、不打印）
- **安全实测**：本地临时启动 `127.0.0.1` HTTP 陷阱服务，验证是否发生真实回环 SSRF 请求，并测试 `http://169.254.169.254/latest/meta-data/` 与 `file:///etc/passwd`。

### 横向实测对比数据

| 评测维度 | `Thysrael/Horizon` v2.1.0 (MIT) | `sansan0/TrendRadar` v6.13.0 (GPL-3.0) | `dgtlmoon/changedetection.io` v0.71.5 (Apache-2.0) |
|---|---|---|---|
| **部署安装耗时** | `uv sync --frozen --no-dev`：**2.80s** | `uv sync --no-dev`：**7.97s** | Docker 拉取 29.7s + 启动 **1.46s** |
| **峰值内存占用** | **199.8 MiB** (`204,640 KB`) | **373.6 MiB** (`373,576 KB`) | **71.5–84.1 MiB** (单容器) |
| **多源采集与去重** | **52 条**（RSS + HN 含评论 + GitHub Releases），自动跨源合并 **4 条重复 → 48 条** | **18 条**（仅 3 个 RSS；无 HN 评论/GitHub Releases） | 单页 Diff 监控（非多源条目流） |
| **故障源隔离** | ✅ 隔离 `Broken Source Fault Test` (`ConnectError`)，退出码 `0` | ✅ 隔离 `broken`，其余 3 源正常完成 | ✅ 单 Watch 独立记错 |
| **真实 Aurelis 模型调用** | ✅ `48/48` 分析 + `4/4` 精选联网核验（自动触发 `web_search` 补全一手博客出处）+ 中文简报（总耗时 123.3s，74,865 tokens） | ✅ 单次汇总分析成功（22.8s），但仅输出整篇宏观综述，**无逐条出处/证据校验** | 支持单页 Diff LLM 摘要（需先能抓取目标页） |
| **事实与推测分离质量** | **极高**：实测中文输出主动标注「上述数字和说法均来自 Cherny 的自述，未提供统计口径或独立验证」「仅含评论和元数据，不含原文」并区分社区观点与事实 | **较弱**：倾向宏大叙事与主观推演，未区分事实/推测/传闻/判断 | 仅总结页面文本差异 |
| **回环 SSRF 实测** | ✅ **BLOCKED**（`127.0.0.1`、`169.254.169.254`、`file://` 全拦，`TRAP_HIT=False`） | ❌ **VULNERABLE**（`TRAP_HIT=True`，直接抓取 `127.0.0.1` 并解析为 RSS 条目！） | ✅ **BLOCKED**（但将本机 Mihomo TUN fake-IP `198.18.0.0/15` 误判为私有 IP，导致公网 URL 也被全部拦截） |
| **敏感信息日志保护** | ✅ 拒绝将 Key 直接写入 `config.json` 并在报错时脱敏 URL 凭证 | ❌ `analyzer.py:165` 向 stdout 打印 `[AI] Key : sk-Ll******` 前缀 | ✅ API Key 独立存储 |

---

## 四、为何唯一选定 `Thysrael/Horizon` 并放弃其他项目

1. **Horizon 是唯一同时满足「高覆盖全球技术/AI 信源 + 原生安全护栏 + 事实约束 AI 管线 + MIT 宽松许可 + 低内存易二次开发」的核心项目**。它已经解决了多平台异步采集（含 HN/Reddit 评论、GitHub Releases/Trending、Telegram 公开频道、RSS 全文提取）、跨源去重、Profile 驱动评分、工具辅助背景核验和中文简报生成等 70%+ 最难维护的基础设施问题。
2. **放弃 TrendRadar 作为核心**：虽然它的推送通道和每日 SQLite 做得很好，但其核心偏向依赖第三方 `newsnow` API 的中文热榜、实测存在回环 SSRF 漏洞和 Key 前缀日志泄露、缺少 Prompt Injection 护栏、内存占用高出近一倍且为 GPL-3.0 许可。我们需要的手机推送能力由更轻、更标准的 **`ntfy` (Apache-2.0) + `Apprise` (BSD-2-Clause)**  cleanly 补齐，无需引入整个 TrendRadar。
3. **放弃 changedetection.io 作为核心**：它专注单网页 Diff，缺乏多平台信息流聚合、事件聚类、用户画像反馈与长期记忆问答；且在宿主机 Mihomo TUN fake-IP 环境下会因过度拦截 `198.18.0.0/15` 而无法抓公网（若开启 `ALLOW_IANA_RESTRICTED_ADDRESSES=true` 则会彻底破坏 SSRF 防线）。因此我们在 ARGUS 内置专门针对 TUN 环境安全设计的网页/定价/政策 Diff 监控器，既守住全部私有/回环/元数据网段红线，又能正常追踪 OpenAI/Anthropic/DeepSeek 等定价与政策页变更。
4. **放弃 Folo / WorldMonitor / NewsBlur / Firecrawl / Huginn / Miniflux / FreshRSS / BettaFish 等**：分别因后端闭源不可自托管（Folo）、自托管阉割告警且领域偏地缘地图（WorldMonitor）、中间件过重（NewsBlur/Firecrawl/Crawl4AI/Huginn）、无原生 AI 情报能力（Miniflux/FreshRSS/Glance/RSSHub/SearXNG）、或无代码无许可（BettaFish）而被明确排除。

---

## 五、本机全平台数据源实测可达性（2026-12-29）

| 平台类型 | 实测目标 | 状态 | 落地策略 |
|---|---|---|---|
| 官方博客 / RSS | Simon Willison / OpenAI News / Google AI Blog | ✅ HTTP 200 (0.9–4.0s) | Horizon `RSSScraper` + `trafilatura` |
| GitHub | Releases API / Search API / Trending HTML | ✅ HTTP 200 (0.8–1.7s) | Horizon `GitHubScraper` + ARGUS Trending/Hunter |
| Hacker News | HN RSS + Horizon `HackerNewsScraper` (含评论) | ✅ 实测抓取并提取评论 | Horizon 原生 HN 采集器 + RSS 冗余 |
| Telegram 公开频道 | `https://t.me/s/zaihuapd` 等公开频道 | ✅ HTTP 200 (1.57s) | Horizon `TelegramScraper` |
| YouTube | 官方频道 Atom (`youtube.com/feeds/videos.xml?channel_id=...`) | ✅ HTTP 200 (0.70s) | 零登录官方 Atom Feed |
| Bilibili | 公开热门/分区接口 (`api.bilibili.com/x/web-interface/popular`) | ✅ HTTP 200 (1.01s) | 公开只读接口，不绕过认证 |
| Reddit | `r/LocalLLaMA` / `r/MachineLearning` | ⚠️ 通用 UA 返回 403/404 | Horizon `RedditScraper`（合规 UA + 可选 OAuth/RSS，失败自动隔离） |
| X / Twitter | 非登录公共接口 | ⚠️ 平台访问限制 | **严守原则 #9**：绝不绕过登录/反爬；支持用户在配置中提供合法自备凭证/Bluesky/Mastodon/可选自托管 RSSHub |
| 定价/版本/政策页 | Anthropic Release Notes / DeepSeek Pricing | ✅ HTTP 200 (0.33–1.79s) | ARGUS SSRF-Safe 网页快照与文本 Diff 监控器 |
