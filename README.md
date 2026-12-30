# ARGUS — Personal Global Intelligence System

**English** | [简体中文](#简体中文)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)

**ARGUS** is a self-hosted, security-hardened personal global intelligence system that continuously monitors high-signal internet sources, separates verified **Facts** from **Inferences / Rumors / Model Judgment**, visualizes the global landscape in an interactive **4D Spatial Astrolabe & Glass Observatory**, and delivers structured briefings to your desktop, Obsidian vault, and phone.

Built around [`Thysrael/Horizon`](https://github.com/Thysrael/Horizon) v2.1.0 (MIT) as its core ingestion engine, paired with [`binwiederhier/ntfy`](https://github.com/binwiederhier/ntfy) (Apache-2.0) and [`caronc/apprise`](https://github.com/caronc/apprise) (BSD-2-Clause), and compatible with **OpenAI Chat Completions-compatible HTTPS APIs** supporting `POST /chat/completions`, `max_tokens`, and `response_format: {"type": "json_object"}` (verified with DeepSeek / Aurelis; built-in allowlist also includes OpenAI, OpenRouter, Groq, Together, Mistral, SiliconFlow, Google Gemini OpenAI endpoint, xAI, and custom HTTPS gateways via `ARGUS_ALLOWED_LLM_HOSTS`).

---

## Core Capabilities

- **Radar (Multi-Platform Global Monitoring)**
  - Monitors Hacker News (with comments), GitHub Releases & Daily Trending, HuggingFace Daily Papers, Official AI Lab Blogs, Telegram public channels, YouTube Atom feeds, Bilibili Tech, RSS/Atom feeds, and Reddit (via official OAuth).
  - Built-in **Webpage Diff Watcher** tracks pricing pages, changelogs, release notes, and policy updates without breaking SSRF protections.
- **Hunter (Bounded Active Discovery)**
  - Proactively discovers emerging tools, repos, and candidate sources under strict search budgets (max queries, depth, concurrency, stop conditions, and source quality scoring).
- **Epistemic Intelligence Engine (Anti-Hallucination)**
  - Every analyzed intelligence card explicitly separates:
    - **Facts** — deterministically bound to supplied source IDs (`S1..Sn`); ungrounded claims or unverified URLs are automatically demoted.
    - **Inferences** — analytical implications.
    - **Rumors** — unverified community claims.
    - **Model Judgment & Action Items** — relevance, timeliness, credibility, and next steps.
  - Cross-lingual event clustering, near-duplicate suppression, user feedback loop (`save / ignore / mute / deep research`), and grounded historical Q&A with `[M1..Mn]` citation checking.
- **Spatial Observatory & 4D Astrolabe UI**
  - Bilingual (`zh-CN` / `en`) Web/PWA cockpit with **Today Lobby**, **Intent Focus Funnel**, **Tri-Wing Evidence Dissector**, **Dual-Entity Comparison** (e.g., *"Compare Claude and Codex"*), **Channel Drawer**, and an interactive **Three.js 4D Global Astrolabe** mapping topic sectors, priority elevation, freshness, and event clusters.
- **Reliable Delivery & Mobile Voice Briefings**
  - Crash-safe SQLite Outbox with idempotency keys, leases, exponential backoff, quiet hours (DND), and hourly/daily rate limits.
  - Delivers via self-hosted authenticated `ntfy`, Apprise (Telegram / Email / Webhook), Obsidian Markdown Vault (`data/obsidian/`), and isolated **Mobile Voice Pairing** (one-time QR code, read-only mobile scope over Tailscale HTTPS or dedicated LAN voice gate).
- **Public Read-Only Showcase Mode (3-Process VPS Isolation)**
  - Optional standalone VPS deployment (`deploy/VPS_PUBLIC_DEPLOY.md`) separating a single background writer (`argus-scheduler`), an unprivileged read-only public server (`argus-public` reading an atomic, **public-only scrubbed** `DELETE`-mode SQLite snapshot with recursive DTO allowlisting and empty private tables), and a loopback-only operator dashboard (`argus-admin`).

---

## Quick Start

### 1. Local Python Setup (Recommended for Development)

```bash
git clone https://github.com/Reggie-sun/ARGUS.git
cd ARGUS

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e ".[dev]"

# Optional: create your local config (ignored by git; ARGUS automatically falls back to argus.config.example.json if absent)
cp -n argus.config.example.json argus.config.json
cp -n .env.example .env
```

Configure an **OpenAI Chat Completions-compatible HTTPS LLM** (must support `/chat/completions`, `max_tokens`, and `response_format: {"type": "json_object"}`) using either a `0600` key file (recommended) or environment variables:

```bash
# Option A: OpenAI (default in argus.config.example.json)
export OPENAI_API_KEY="sk-..."

# Option B: DeepSeek / OpenRouter / SiliconFlow / Aurelis / custom HTTPS gateway
export ARGUS_LLM_BASE_URL="https://api.deepseek.com/v1"
export ARGUS_LLM_MODEL="deepseek-chat"
mkdir -p data/secrets && chmod 700 data/secrets
(umask 077 && printf '%s' "sk-your-key" > data/secrets/llm.key)

# For custom public HTTPS gateways not in the built-in allowlist:
# export ARGUS_ALLOWED_LLM_HOSTS="llm.your-domain.com"
```

> **No API key yet?** ARGUS still collects, deduplicates, clusters, scores, and serves the full UI using deterministic local fallback analysis (zero LLM cost).

Run your first collection and launch the Web/PWA Observatory:

```bash
# Check status & run one live collection + analysis cycle
.venv/bin/python -m argus.cli status
.venv/bin/python -m argus.cli collect --console --p1-digest

# Run bounded Hunter discovery
.venv/bin/python -m argus.cli hunt

# Start Web/PWA Observatory + background scheduler on http://127.0.0.1:18520
.venv/bin/python -m argus.cli serve --host 127.0.0.1 --port 18520 --interval 1800

# Grounded historical Q&A & weekly brief
.venv/bin/python -m argus.cli ask "What are the latest coding agent releases this week?"
.venv/bin/python -m argus.cli report --days 7

# Run full security & regression test suite
.venv/bin/pytest -q
```

### 2. Docker Compose (with Authenticated Self-Hosted `ntfy`)

```bash
# 1. Create .env with a strong operator token (required for container 0.0.0.0 binding)
cp -n .env.example .env
echo "ARGUS_API_TOKEN=$(openssl rand -hex 24)" >> .env

# 2. Provision authenticated ntfy (default deny-all ACL, generates 0600 credentials in data/secrets/)
bash scripts/provision_ntfy.sh

# 3. Save your LLM API key into data/secrets/llm.key (mode 0600) or set ARGUS_LLM_API_KEY in .env
mkdir -p data/secrets && chmod 700 data/secrets
(umask 077 && printf '%s' "sk-your-key" > data/secrets/llm.key)

# 4. Start ARGUS + ntfy (published strictly on host 127.0.0.1:18520 / 18521)
docker compose up -d --build
```

Open `http://127.0.0.1:18520/` and sign in with your `ARGUS_API_TOKEN` (issues an `HttpOnly; SameSite=Strict` operator session cookie; API clients may also pass `Authorization: Bearer <ARGUS_API_TOKEN>`).

### 3. Standalone 24/7 Public VPS Showcase (Read-Only + Strict Isolation)

See [`deploy/VPS_PUBLIC_DEPLOY.md`](deploy/VPS_PUBLIC_DEPLOY.md) for the hardened 3-process systemd + Nginx/Caddy/Cloudflare Tunnel deployment kit (`argus-scheduler`, `argus-public`, `argus-admin`, `argus.slice`).

---

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — System topology, SSRF & prompt-injection defenses, Outbox semantics, and operations runbook.
- [`docs/phase1-open-source-research.md`](docs/phase1-open-source-research.md) — Phase 1 evaluation of 20 open-source projects, source audit, and 3-way live benchmark.
- [`deploy/VPS_PUBLIC_DEPLOY.md`](deploy/VPS_PUBLIC_DEPLOY.md) — Production VPS 3-process public read-only showcase deployment guide.
- [`SECURITY.md`](SECURITY.md) — Threat model, SSRF/credential guarantees, and vulnerability reporting.
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — Licenses and attributions for all bundled and runtime dependencies.

---

## Security Highlights

- **Strict SSRF Defense**: Unconditional IP pinning + Host/SNI preservation, IPv4/IPv6 + IPv4-mapped IPv6 private/metadata blocking, fail-closed DoH verification in TUN fake-IP networks, per-hop redirect validation, and hard streaming byte caps.
- **Tool-Free Stage-1 LLM Analysis**: Untrusted scraped text is sanitized, XML-escaped, and wrapped in `<untrusted_source_data>` delimiters; strict Pydantic validation rejects truncated or malformed outputs.
- **Secret Handling Controls**: `0600` secret file enforcement, `RLIMIT_CORE=0`, regex log redaction for common token/URL credential patterns, and provider-bound credential resolution (`SECURITY.md` documents exact scope and operational boundaries).

---

## 简体中文

**ARGUS** 是一个自托管、安全加固的个人全球情报系统：全天候监控全球高信噪比技术/AI/商业信源，将 **事实（带原始信源编号证据链）/ 推测 / 传闻 / 模型判断** 严格分层，通过 **4D 全球星盘与玻璃观测台 UI** 直观筛选高价值情报，并经由自托管 `ntfy`、Apprise、Obsidian 与隔离手机语音播报主动送达。

### 核心特性

1. **多源雷达 + 网页 Diff 监控**：内置 Hacker News（含热评）、GitHub Releases / Daily Trending、HuggingFace Daily Papers、官方 AI 博客、Telegram 公开频道、YouTube Atom、Bilibili 科技、RSS/Atom、Reddit（官方 OAuth），以及定价/更新日志/政策页 Diff 监控。
2. **受控 Hunter 主动发现**：带查询数/深度/并发/停止条件预算与信源质量评估的新兴项目与候选信源发现引擎。
3. **防幻觉双阶段情报引擎**：Stage-1 完全禁用工具并隔离 `<untrusted_source_data>`，代码级核验每条 `Fact` 的 `S1..Sn` 证据编号与链接真实性；支持跨语言事件聚合、用户反馈闭环与带 `[M1..Mn]` 引用的历史记忆问答。
4. **OpenAI Chat Completions 兼容模型接入**：支持提供 `/chat/completions`、`max_tokens` 与 `response_format: {"type": "json_object"}` 的主流 HTTPS 端点（已实测 DeepSeek / Aurelis；内置白名单含 OpenAI、OpenRouter、Groq、Together、Mistral、SiliconFlow、Gemini 等），并可通过 `ARGUS_ALLOWED_LLM_HOSTS` 安全扩展自定义公网 HTTPS 网关；未配置 Key 时可零成本本地规则降级运行。
5. **空间 4D 星盘与中英双语工作台**：提供「今日大厅 / 意图聚焦 / 三翼证据解剖台 / 双实体对照（如“对比 Claude 和 Codex”）/ 信源抽屉」及 Three.js 4D 全景星盘。
6. **公网只读展示站三进程隔离架构（VPS 24 小时运行）**：见 [`deploy/VPS_PUBLIC_DEPLOY.md`](deploy/VPS_PUBLIC_DEPLOY.md)，通过独立采集写入进程 + 无特权只读展示进程（读取原子构建、仅含脱敏公开字段的 `DELETE` 模式 SQLite 快照 + 递归白名单 DTO 校验，不导出私有表）+ 仅回环监听的站长管理台，最小化公网暴露面。

### 快速开始（中文）

```bash
git clone https://github.com/Reggie-sun/ARGUS.git
cd ARGUS
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"

# 配置任意 OpenAI-Compatible HTTPS 模型（推荐写入 0600 权限密钥文件）
mkdir -p data/secrets && chmod 700 data/secrets
(umask 077 && printf '%s' "你的API_KEY" > data/secrets/llm.key)
export ARGUS_LLM_BASE_URL="https://api.deepseek.com/v1"
export ARGUS_LLM_MODEL="deepseek-chat"

# 执行一次采集分析并启动 Web 工作台 (http://127.0.0.1:18520)
.venv/bin/python -m argus.cli collect --console --p1-digest
.venv/bin/python -m argus.cli serve --host 127.0.0.1 --port 18520 --interval 1800
```

## License

Released under the [MIT License](LICENSE). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for third-party attributions.
