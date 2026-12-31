"""Search Engine Optimization (SEO), SSR public pages, Sitemap, Robots, and RSS feeds for ARGUS.

Security & privacy invariants:
1. All rendering functions consume ONLY pre-sanitized public DTO dictionaries (never raw SQLite
   rows, raw scraped `content`, private `metadata`, or custom admin topics).
2. Canonical origin resolution prefers an explicitly configured `--public-base-url` /
   `ARGUS_PUBLIC_BASE_URL` to eliminate Host-header cache poisoning; fallback Host parsing strictly
   validates hostname/port syntax and fails closed with `ValueError` on malformed Host headers.
3. Zero inline `<style>` or executable `<script>` tags are emitted, preserving strict
   `Content-Security-Policy: script-src 'self'; style-src 'self'`.
4. JSON-LD blocks escape `<`, `>`, `&`, U+2028, and U+2029 so untrusted text can never break out
   of `<script type="application/ld+json">`.
5. Strictly compatible with Python 3.11 syntax (zero backslashes inside f-string expressions).
"""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import Request

from .analytics import is_safe_http_url
from .config import default_profile_topics

_HOST_HEADER_RE = re.compile(r"^[A-Za-z0-9.\-\[\]:]{1,255}$")
_VERIFICATION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-]{6,128}$")
_META_DESC_MAX = 160

SITE_VERIFICATION_PROVIDERS: tuple[tuple[str, str, str], ...] = (
    ("google", "google-site-verification", "ARGUS_GOOGLE_SITE_VERIFICATION"),
    ("bing", "msvalidate.01", "ARGUS_BING_SITE_VERIFICATION"),
    ("baidu", "baidu-site-verification", "ARGUS_BAIDU_SITE_VERIFICATION"),
    ("so360", "360-site-verification", "ARGUS_SO360_SITE_VERIFICATION"),
    ("sogou", "sogou_site_verification", "ARGUS_SOGOU_SITE_VERIFICATION"),
    ("toutiao", "bytedance-verification-code", "ARGUS_TOUTIAO_SITE_VERIFICATION"),
    ("shenma", "shenma-site-verification", "ARGUS_SHENMA_SITE_VERIFICATION"),
)
_PROVIDER_META_MAP: dict[str, str] = {key: meta_name for key, meta_name, _ in SITE_VERIFICATION_PROVIDERS}

PUBLIC_TOPIC_SEO: dict[str, dict[str, str]] = {
    "ai-industry": {
        "zh_name": "AI 行业",
        "en_name": "AI Industry",
        "zh_desc": "追踪全球人工智能行业动态、基础模型基准评测、算力推理与基础设施最新信号。",
        "en_desc": "Live global AI industry signals covering foundation models, inference infrastructure, and benchmarks.",
    },
    "frontier-labs": {
        "zh_name": "前沿模型实验室（OpenAI / Anthropic / Google / DeepSeek）",
        "en_name": "Frontier AI Labs (OpenAI / Anthropic / Google / DeepSeek)",
        "zh_desc": "实时追踪 OpenAI、Anthropic、Google DeepMind、DeepSeek、xAI 与 Meta AI 官方发布与核心技术进展。",
        "en_desc": "Real-time releases and research updates from OpenAI, Anthropic, Google DeepMind, DeepSeek, xAI, and Meta AI.",
    },
    "ai-agent-harness": {
        "zh_name": "AI Agent / Coding Agent / Harness",
        "en_name": "AI Agents, Coding Agents & Harness",
        "zh_desc": "聚焦 Claude Code、Codex、MCP 协议、多智能体编排与 Coding Agent Harness 工程实践。",
        "en_desc": "Curated intelligence on Claude Code, Codex, MCP, multi-agent orchestration, and coding agent harnesses.",
    },
    "github-oss": {
        "zh_name": "GitHub 开源项目",
        "en_name": "GitHub Open Source",
        "zh_desc": "精选 GitHub 高信号开源项目、重大版本发布与开发者生态趋势。",
        "en_desc": "High-signal GitHub open-source repositories, major releases, and developer ecosystem shifts.",
    },
    "ai-video-image": {
        "zh_name": "AI 视频与图像生成",
        "en_name": "AI Video & Image Generation",
        "zh_desc": "关注 Sora、Veo、Kling、Runway、Flux 与 ComfyUI 等多模态视频与图像生成突破。",
        "en_desc": "Breakthroughs in multimodal video and image generation including Sora, Veo, Kling, Runway, Flux, and ComfyUI.",
    },
    "ai-products-startups": {
        "zh_name": "AI 产品与创业机会",
        "en_name": "AI Products & Startups",
        "zh_desc": "捕捉 AI 原生产品发布、SaaS 增长案例、YC 与早期创业融资情报。",
        "en_desc": "Launches, indie tools, SaaS traction, and early-stage AI startup funding signals.",
    },
    "business-models": {
        "zh_name": "商业模式与单位经济",
        "en_name": "AI Business Models & Unit Economics",
        "zh_desc": "分析 AI 产品定价策略、ARR 增长、毛利率与可持续商业化路径。",
        "en_desc": "Analysis of AI monetization, ARR trajectories, gross margins, and unit economics.",
    },
    "competitors": {
        "zh_name": "AI 工具与竞争格局",
        "en_name": "AI Developer Tools & Competitive Landscape",
        "zh_desc": "跟踪 Cursor、Windsurf、Devin、Perplexity、Kimi、Qwen、GLM 与 API 网关竞品动态。",
        "en_desc": "Competitive tracking across Cursor, Windsurf, Devin, Perplexity, Kimi, Qwen, GLM, and API gateways.",
    },
    "policy-compliance": {
        "zh_name": "AI 政策与合规监管",
        "en_name": "AI Policy, Safety & Compliance",
        "zh_desc": "汇总全球 AI 监管法案、出口管制、版权争议、安全评估与合规政策变更。",
        "en_desc": "Global AI regulation, export controls, copyright rulings, safety cases, and compliance updates.",
    },
    "pricing-service-changes": {
        "zh_name": "产品价格与服务变更",
        "en_name": "AI Pricing, Quotas & Service Changes",
        "zh_desc": "第一时间监测大模型 API 调价、限额变更、模型弃用与服务条款更新。",
        "en_desc": "Real-time monitoring of LLM API price cuts, rate limits, deprecations, and terms-of-service changes.",
    },
}

CANONICAL_TOPIC_MAP = {t.id: t for t in default_profile_topics()}


def normalize_verification_token(raw: str | None) -> str:
    """Validate optional search-engine site-verification meta content token."""
    val = (raw or "").strip()
    if not val:
        return ""
    if not _VERIFICATION_TOKEN_RE.fullmatch(val):
        raise ValueError("Invalid site verification token format")
    return val


def normalize_public_base_url(raw: str | None) -> str:
    """Validate and canonicalize an explicit public base URL (e.g. `https://intel.example.com`)."""
    val = (raw or "").strip()
    if not val:
        return ""
    parsed = urlsplit(val)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"public_base_url must use http or https scheme, got: {val!r}")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"public_base_url must specify a clean host without credentials: {val!r}")
    if parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ValueError(f"public_base_url must be an origin without path/query/fragment: {val!r}")
    host = parsed.hostname.lower().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if (port is not None and port != default_port) else host
    return f"{scheme}://{netloc}"


def resolve_public_origin(
    request: Request,
    *,
    configured_base_url: str = "",
    proxy_mode: str = "none",
) -> str:
    """Return canonical public origin (`scheme://host[:port]`) safe against Host header injection.

    When `configured_base_url` is set, it is always returned verbatim regardless of the Host header.
    Otherwise the Host header is strictly validated and malformed values fail closed with ValueError.
    """
    if configured_base_url:
        return configured_base_url

    peer = (request.client.host if request.client else "") or ""
    mode = (proxy_mode or "none").strip().lower()
    scheme = (request.url.scheme or "http").lower()
    if scheme not in {"http", "https"}:
        scheme = "http"

    if mode == "cloudflare" and peer in {"127.0.0.1", "::1", "testclient"}:
        scheme = "https"
    elif mode == "nginx" and peer in {"127.0.0.1", "::1", "testclient"}:
        xfp = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if xfp in {"http", "https"}:
            scheme = xfp

    raw_host = (request.headers.get("host") or "").strip()
    if not raw_host or not _HOST_HEADER_RE.fullmatch(raw_host):
        raise ValueError("Invalid or missing Host header")
    parsed = urlsplit(f"{scheme}://{raw_host}")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid Host header")
    port = parsed.port  # Validates 0 <= port <= 65535; raises ValueError otherwise
    if port is not None and (port < 1 or port > 65535):
        raise ValueError("Invalid Host port")
    host = parsed.hostname.lower().rstrip(".")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if (port is not None and port != default_port) else host
    return f"{scheme}://{netloc}"


def normalize_seo_lang(explicit_lang: str | None) -> str:
    """Explicit URL language variant (`zh-CN` default, `en` when `?lang=en`)."""
    val = (explicit_lang or "").strip().lower()
    if val in {"en", "en-us", "en-gb", "english"}:
        return "en"
    return "zh-CN"


def escape_html(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def escape_xml(value: Any) -> str:
    s = str(value or "")
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace('"', "&quot;").replace("'", "&apos;")
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)


def safe_json_ld(payload: Any) -> str:
    """Serialize JSON-LD safely for embedding inside `<script type="application/ld+json">`."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def truncate_meta_description(text: str, max_len: int = _META_DESC_MAX) -> str:
    clean = re.sub(r"\s+", " ", (text or "").strip())
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip(" ,.;:，。；：") + "…"


def parse_iso_datetime(iso_str: str | None) -> datetime | None:
    raw = (iso_str or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def iso_lastmod(iso_str: str | None) -> str:
    dt = parse_iso_datetime(iso_str)
    if dt is None:
        return ""
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def rfc2822_date(iso_str: str | None) -> str:
    dt = parse_iso_datetime(iso_str) or datetime.now(timezone.utc)
    return format_datetime(dt, usegmt=True)


def _display_item_title(item: dict[str, Any], lang: str) -> str:
    if lang == "en":
        return str(item.get("english_title") or item.get("title") or item.get("chinese_title") or "").strip()
    return str(item.get("chinese_title") or item.get("title") or item.get("english_title") or "").strip()


def _display_item_summary(item: dict[str, Any], lang: str) -> str:
    if lang == "en":
        return str(item.get("summary_en") or item.get("why_it_matters") or item.get("summary_zh") or "").strip()
    return str(item.get("summary_zh") or item.get("why_it_matters") or item.get("summary_en") or "").strip()


def _hreflang_tags(origin: str, path: str) -> str:
    zh_url = f"{origin}{path}"
    en_url = f"{origin}{path}?lang=en"
    return "\n".join(
        [
            f'  <link rel="alternate" hreflang="zh-CN" href="{escape_html(zh_url)}" />',
            f'  <link rel="alternate" hreflang="en" href="{escape_html(en_url)}" />',
            f'  <link rel="alternate" hreflang="x-default" href="{escape_html(zh_url)}" />',
        ]
    )


def _canonical_url(origin: str, path: str, lang: str) -> str:
    return f"{origin}{path}?lang=en" if lang == "en" else f"{origin}{path}"


def normalize_site_verifications(tokens: dict[str, str] | None) -> dict[str, str]:
    """Validate and normalize provider-keyed site-verification meta tokens."""
    if not tokens:
        return {}
    out: dict[str, str] = {}
    for key, raw_val in tokens.items():
        if key not in _PROVIDER_META_MAP:
            raise ValueError(f"Unsupported site verification provider: {key!r}")
        norm = normalize_verification_token(raw_val)
        if norm:
            out[key] = norm
    return out


def _social_meta_block(
    *,
    origin: str,
    canonical: str,
    title: str,
    description: str,
    site_name: str,
    lang: str,
    og_type: str = "website",
    published_time: str = "",
    tags: list[str] | None = None,
) -> str:
    og_img = f"{origin}/static/og-cover.png"
    og_locale = "en_US" if lang == "en" else "zh_CN"
    og_alt_locale = "zh_CN" if lang == "en" else "en_US"
    rss_href = f"{origin}/feed.xml?lang=en" if lang == "en" else f"{origin}/feed.xml"
    img_alt = (
        f"{site_name} — Global AI & Open-Source Intelligence Observatory"
        if lang == "en"
        else f"{site_name} — 全球 AI 与开源情报态势台"
    )
    lines = [
        '  <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1" />',
        '  <meta name="applicable-device" content="pc,mobile" />',
        f'  <link rel="canonical" href="{escape_html(canonical)}" />',
        f'  <link rel="alternate" type="application/rss+xml" title="{escape_html(site_name)} RSS" href="{escape_html(rss_href)}" />',
        f'  <meta property="og:type" content="{escape_html(og_type)}" />',
        f'  <meta property="og:site_name" content="{escape_html(site_name)}" />',
        f'  <meta property="og:title" content="{escape_html(title)}" />',
        f'  <meta property="og:description" content="{escape_html(description)}" />',
        f'  <meta property="og:url" content="{escape_html(canonical)}" />',
        f'  <meta property="og:locale" content="{og_locale}" />',
        f'  <meta property="og:locale:alternate" content="{og_alt_locale}" />',
        f'  <meta property="og:image" content="{escape_html(og_img)}" />',
        '  <meta property="og:image:type" content="image/png" />',
        '  <meta property="og:image:width" content="1200" />',
        '  <meta property="og:image:height" content="630" />',
        f'  <meta property="og:image:alt" content="{escape_html(img_alt)}" />',
        '  <meta name="twitter:card" content="summary_large_image" />',
        f'  <meta name="twitter:title" content="{escape_html(title)}" />',
        f'  <meta name="twitter:description" content="{escape_html(description)}" />',
        f'  <meta name="twitter:image" content="{escape_html(og_img)}" />',
        f'  <meta name="twitter:image:alt" content="{escape_html(img_alt)}" />',
    ]
    if og_type == "article" and published_time:
        lines.append(f'  <meta property="article:published_time" content="{escape_html(published_time)}" />')
    if og_type == "article" and tags:
        for tg in tags[:6]:
            if tg:
                lines.append(f'  <meta property="article:tag" content="{escape_html(tg)}" />')
    return "\n".join(lines)


def _topic_display(topic_id: str, lang: str) -> tuple[str, str]:
    meta = PUBLIC_TOPIC_SEO.get(topic_id)
    if meta:
        if lang == "en":
            return meta["en_name"], meta["en_desc"]
        return meta["zh_name"], meta["zh_desc"]
    topic_obj = CANONICAL_TOPIC_MAP.get(topic_id)
    name = topic_obj.name if topic_obj else topic_id
    desc = f"{name} — ARGUS AI Intelligence Topic Archive" if lang == "en" else f"{name} — ARGUS 全球 AI 情报专题归档"
    return name, desc


def inject_public_index_seo(
    html_template: str,
    *,
    origin: str,
    site_title: str,
    lang: str,
    asset_version: str,
    top_items: list[dict[str, Any]],
    recent_briefs: list[dict[str, Any]],
    total_public_items: int,
    active_source_count: int,
    google_site_verification: str = "",
    bing_site_verification: str = "",
    site_verifications: dict[str, str] | None = None,
) -> str:
    """Inject dynamic SEO metadata, JSON-LD, and crawlable semantic index into public `GET /`."""
    is_en = lang == "en"
    eff_title = (
        "ARGUS Global AI & Open-Source Intelligence Observatory"
        if is_en
        else (site_title or "ARGUS 全球 AI 情报态势台")
    )
    if is_en:
        eff_desc = truncate_meta_description(
            f"Real-time public AI & open-source intelligence observatory tracking {active_source_count}+ sources "
            f"and {total_public_items} verified signals with facts vs inferences, 4D astrolabe, and daily briefings."
        )
    else:
        eff_desc = truncate_meta_description(
            f"ARGUS 全球 AI 与开源情报公开态势台：持续监测 {active_source_count}+ 全球高信号信源，"
            f"收录 {total_public_items} 条结构化研判，提供事实溯源、4D 全景星盘与每日简报。"
        )

    canonical = _canonical_url(origin, "/", lang)
    item_list_elements = []
    for idx, it in enumerate(top_items[:12], start=1):
        iid = str(it.get("item_id") or "")
        if not iid:
            continue
        item_url = _canonical_url(origin, f"/items/{quote(iid, safe='')}", lang)
        item_list_elements.append(
            {
                "@type": "ListItem",
                "position": idx,
                "url": item_url,
                "name": _display_item_title(it, lang),
                "description": truncate_meta_description(_display_item_summary(it, lang), 140),
            }
        )

    json_ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "Organization",
                "@id": f"{origin}/#organization",
                "name": "ARGUS Intelligence Observatory",
                "url": f"{origin}/",
                "logo": {
                    "@type": "ImageObject",
                    "url": f"{origin}/static/icon-512.png",
                    "width": 512,
                    "height": 512,
                },
            },
            {
                "@type": "WebSite",
                "@id": f"{origin}/#website",
                "url": f"{origin}/",
                "name": eff_title,
                "alternateName": ["ARGUS", "ARGUS AI Intelligence Observatory", "ARGUS 全球 AI 情报态势台"],
                "description": eff_desc,
                "inLanguage": ["zh-CN", "en"],
                "publisher": {"@id": f"{origin}/#organization"},
                "potentialAction": {
                    "@type": "SearchAction",
                    "target": {
                        "@type": "EntryPoint",
                        "urlTemplate": f"{origin}/?q={{search_term_string}}",
                    },
                    "query-input": "required name=search_term_string",
                },
            },
            {
                "@type": "CollectionPage",
                "@id": f"{canonical}#webpage",
                "url": canonical,
                "name": eff_title,
                "description": eff_desc,
                "inLanguage": lang,
                "isPartOf": {"@id": f"{origin}/#website"},
                "mainEntity": {
                    "@type": "ItemList",
                    "name": "Latest High-Signal AI Intelligence" if is_en else "最新高价值全球 AI 情报",
                    "numberOfItems": len(item_list_elements),
                    "itemListElement": item_list_elements,
                },
            },
        ],
    }

    merged_verifications: dict[str, str] = {}
    if site_verifications:
        merged_verifications.update(site_verifications)
    if google_site_verification:
        merged_verifications["google"] = google_site_verification
    if bing_site_verification:
        merged_verifications["bing"] = bing_site_verification

    verification_lines: list[str] = []
    for key, meta_name, _ in SITE_VERIFICATION_PROVIDERS:
        tok = merged_verifications.get(key, "")
        if tok:
            verification_lines.append(f'  <meta name="{meta_name}" content="{escape_html(tok)}" />')

    head_injection = "\n".join(
        [
            '  <meta name="argus-mode" content="public-showcase" />',
            *verification_lines,
            _social_meta_block(
                origin=origin,
                canonical=canonical,
                title=eff_title,
                description=eff_desc,
                site_name=eff_title,
                lang=lang,
                og_type="website",
            ),
            _hreflang_tags(origin, "/"),
            f'  <link rel="stylesheet" href="/static/seo-page.css?v={escape_html(asset_version)}" />',
            f'  <script type="application/ld+json">{safe_json_ld(json_ld)}</script>',
        ]
    )

    out = html_template
    out = re.sub(r'<html\s+lang="[^"]*"', f'<html lang="{escape_html(lang)}"', out, count=1)
    out = re.sub(r"<title>.*?</title>", f"<title>{escape_html(eff_title)}</title>", out, count=1, flags=re.DOTALL)
    out = re.sub(
        r'<meta\s+name="description"\s+content="[^"]*"\s*/?>',
        f'<meta name="description" content="{escape_html(eff_desc)}" />',
        out,
        count=1,
    )
    if "</head>" in out:
        out = out.replace("</head>", f"{head_injection}\n</head>", 1)
    if "<body>" in out:
        out = out.replace("<body>", '<body class="is-public-showcase">', 1)

    lang_q = "?lang=en" if is_en else ""
    cards_html: list[str] = []
    for it in top_items[:12]:
        iid = str(it.get("item_id") or "")
        if not iid:
            continue
        href = f"/items/{quote(iid, safe='')}{lang_q}"
        it_title = escape_html(_display_item_title(it, lang))
        it_sum = escape_html(truncate_meta_description(_display_item_summary(it, lang), 150))
        src = escape_html(it.get("source") or "")
        tier = escape_html(it.get("priority_tier") or "P2")
        score = float(it.get("score") or 0.0)
        ts_iso = iso_lastmod(it.get("published_at") or it.get("collected_at"))
        ts_short = escape_html(ts_iso[:10] if ts_iso else "")
        time_el = f'<time datetime="{escape_html(ts_iso)}">{ts_short}</time>' if ts_iso else ""
        desc_el = f'<p class="seo-index-desc">{it_sum}</p>' if it_sum else ""
        cards_html.append(
            f'<li class="seo-index-card">'
            f'<div class="seo-index-meta"><span class="seo-tier seo-tier-{tier.lower()}">{tier}</span>'
            f'<span class="seo-mono">{score:.1f}</span><span>{src}</span>{time_el}</div>'
            f'<a class="seo-index-link" href="{escape_html(href)}">{it_title}</a>'
            f"{desc_el}</li>"
        )

    topic_links_html: list[str] = []
    for topic in default_profile_topics():
        tname, _ = _topic_display(topic.id, lang)
        thref = f"/topics/{quote(topic.id, safe='')}{lang_q}"
        topic_links_html.append(f'<a class="seo-topic-pill" href="{escape_html(thref)}">{escape_html(tname)}</a>')

    brief_links_html: list[str] = []
    for b in recent_briefs[:4]:
        bid = str(b.get("brief_id") or "")
        if not bid:
            continue
        bhref = f"/briefs/{quote(bid, safe='')}{lang_q}"
        btitle = escape_html(b.get("title") or bid)
        brief_links_html.append(f'<a class="seo-topic-pill" href="{escape_html(bhref)}">{btitle}</a>')

    sec_heading = "Latest Public Intelligence Archive & Topics" if is_en else "最新公开情报归档与专题索引"
    sec_sub = (
        f"{total_public_items} verified signals from {active_source_count}+ global sources · Permanent permalink pages & RSS"
        if is_en
        else f"已收录 {total_public_items} 条结构化公开情报 · 覆盖 {active_source_count}+ 全球信源 · 支持独立永久链接与 RSS 订阅"
    )
    topics_label = "Intelligence Topics" if is_en else "10 大情报专题"
    briefs_label = "Recent Daily Briefings" if is_en else "近期每日简报"
    rss_label = "RSS Feed" if is_en else "RSS 订阅"
    sitemap_label = "Sitemap" if is_en else "站点地图"

    briefs_block = ""
    if brief_links_html:
        briefs_block = (
            '      <div class="seo-topic-group">\n'
            f'        <span class="seo-group-label">{escape_html(briefs_label)}</span>\n'
            f'        <nav class="seo-topic-row" aria-label="{escape_html(briefs_label)}">{"".join(brief_links_html)}</nav>\n'
            "      </div>\n"
        )
    cards_block = f'      <ul class="seo-index-grid">{"".join(cards_html)}</ul>\n' if cards_html else ""

    seo_section = (
        f'\n    <section id="publicSeoIndex" class="public-seo-index" aria-labelledby="publicSeoIndexHeading">\n'
        '      <div class="seo-index-head">\n'
        "        <div>\n"
        f'          <h2 id="publicSeoIndexHeading" class="seo-index-title">{escape_html(sec_heading)}</h2>\n'
        f'          <p class="seo-index-sub">{escape_html(sec_sub)}</p>\n'
        "        </div>\n"
        '        <div class="seo-index-util-links">\n'
        f'          <a class="seo-util-link" href="/feed.xml{lang_q}">{escape_html(rss_label)}</a>\n'
        f'          <a class="seo-util-link" href="/sitemap.xml">{escape_html(sitemap_label)}</a>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div class="seo-topic-group">\n'
        f'        <span class="seo-group-label">{escape_html(topics_label)}</span>\n'
        f'        <nav class="seo-topic-row" aria-label="{escape_html(topics_label)}">{"".join(topic_links_html)}</nav>\n'
        "      </div>\n"
        f"{briefs_block}"
        f"{cards_block}"
        "    </section>\n"
    )

    footer_marker = '<footer id="publicShowcaseFooter"'
    if footer_marker in out:
        out = out.replace(footer_marker, f"{seo_section}    {footer_marker}", 1)
    elif "</main>" in out:
        out = out.replace("</main>", f"{seo_section}  </main>", 1)

    seo_script = f'  <script src="/static/seo-client.js?v={escape_html(asset_version)}" defer></script>\n'
    if "</body>" in out:
        out = out.replace("</body>", f"{seo_script}</body>", 1)
    return out


def _render_ssr_shell(
    *,
    lang: str,
    title: str,
    description: str,
    site_title: str,
    origin: str,
    path: str,
    asset_version: str,
    og_type: str,
    json_ld: dict[str, Any],
    body_html: str,
    published_time: str = "",
    tags: list[str] | None = None,
) -> str:
    is_en = lang == "en"
    canonical = _canonical_url(origin, path, lang)
    alt_lang_href = path if is_en else f"{path}?lang=en"
    alt_lang_label = "中文" if is_en else "EN"
    alt_lang_code = "zh-CN" if is_en else "en"
    home_href = "/?lang=en" if is_en else "/"
    home_label = "Open Observatory" if is_en else "进入交互态势台"
    feed_href = "/feed.xml?lang=en" if is_en else "/feed.xml"
    footer_note = (
        "ARGUS Global AI Intelligence Public Showcase · Verified facts separated from inferences · Original source attribution only"
        if is_en
        else "ARGUS 全球 AI 情报态势公开展示台 · 事实溯源与推论分离 · 仅展示摘要与原文链接"
    )
    social_meta = _social_meta_block(
        origin=origin,
        canonical=canonical,
        title=title,
        description=description,
        site_name=site_title,
        lang=lang,
        og_type=og_type,
        published_time=published_time,
        tags=tags,
    )
    hreflang_meta = _hreflang_tags(origin, path)

    return f"""<!doctype html>
<html lang="{escape_html(lang)}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <meta name="theme-color" content="#0B0F17" />
  <meta name="argus-mode" content="public-showcase" />
  <title>{escape_html(title)}</title>
  <meta name="description" content="{escape_html(description)}" />
{social_meta}
{hreflang_meta}
  <link rel="icon" type="image/svg+xml" href="/static/favicon.svg" />
  <link rel="apple-touch-icon" sizes="180x180" href="/static/apple-touch-icon.png" />
  <link rel="manifest" href="/manifest.json" />
  <link rel="preload" href="/static/fonts/ibm-plex-sans-latin-400-normal.woff2" as="font" type="font/woff2" crossorigin />
  <link rel="stylesheet" href="/static/seo-page.css?v={escape_html(asset_version)}" />
  <script type="application/ld+json">{safe_json_ld(json_ld)}</script>
</head>
<body class="seo-doc-body">
  <header class="seo-topbar">
    <div class="seo-topbar-inner">
      <a class="seo-brand" href="{escape_html(home_href)}">
        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" aria-hidden="true">
          <circle cx="12" cy="12" r="9" stroke="currentColor" stroke-width="1.6" />
          <circle cx="12" cy="12" r="4.5" stroke="currentColor" stroke-width="1.4" stroke-opacity="0.7" />
          <circle cx="12" cy="12" r="1.8" fill="currentColor" />
        </svg>
        <span>ARGUS</span>
      </a>
      <nav class="seo-topnav" aria-label="Primary">
        <a class="seo-nav-link" href="{escape_html(home_href)}">{escape_html(home_label)}</a>
        <a class="seo-nav-link" href="{escape_html(feed_href)}">RSS</a>
        <a class="seo-nav-link" href="/sitemap.xml">Sitemap</a>
        <a class="seo-nav-pill" href="{escape_html(alt_lang_href)}" hreflang="{alt_lang_code}">{alt_lang_label}</a>
      </nav>
    </div>
  </header>

  <main class="seo-main">
{body_html}
  </main>

  <footer class="seo-footer" role="contentinfo">
    <div class="seo-footer-inner">
      <span>{escape_html(footer_note)}</span>
      <nav class="seo-footer-links" aria-label="Footer">
        <a href="{escape_html(home_href)}">ARGUS</a>
        <a href="{escape_html(feed_href)}">RSS</a>
        <a href="/sitemap.xml">Sitemap</a>
      </nav>
    </div>
  </footer>
</body>
</html>
"""


def render_public_item_page(
    detail: dict[str, Any],
    *,
    origin: str,
    site_title: str,
    lang: str,
    asset_version: str,
) -> str:
    """Render an indexable, zero-JS, CSP-safe SSR detail page for a sanitized public item."""
    is_en = lang == "en"
    item_id = str(detail.get("item_id") or "")
    path = f"/items/{quote(item_id, safe='')}"
    lang_q = "?lang=en" if is_en else ""
    primary_title = _display_item_title(detail, lang) or item_id
    secondary_title = (
        str(detail.get("chinese_title") or "")
        if is_en
        else str(detail.get("english_title") or detail.get("title") or "")
    )
    if secondary_title.strip().lower() == primary_title.strip().lower():
        secondary_title = ""

    summary = _display_item_summary(detail, lang)
    why = str(detail.get("why_it_matters") or "").strip()
    source_name = str(detail.get("source") or "").strip()
    tier = str(detail.get("priority_tier") or "P2")
    score = float(detail.get("score") or 0.0)
    cred = detail.get("credibility")
    pub_iso = iso_lastmod(detail.get("published_at") or detail.get("collected_at"))
    mod_iso = iso_lastmod(detail.get("collected_at") or detail.get("published_at"))
    orig_url = str(detail.get("url") or "").strip()
    if orig_url and not is_safe_http_url(orig_url):
        orig_url = ""
    tags = [str(t) for t in (detail.get("tags") or []) if str(t).strip()]

    matched_topic_id = next((tg for tg in tags if tg in CANONICAL_TOPIC_MAP), "")
    brand_label = "ARGUS AI Intelligence" if is_en else (site_title or "ARGUS 全球 AI 情报态势台")
    page_title = f"{primary_title} — {brand_label}"
    meta_desc = truncate_meta_description(summary or why or f"{primary_title} ({source_name})")

    canonical = _canonical_url(origin, path, lang)
    breadcrumbs = [
        {"@type": "ListItem", "position": 1, "name": "ARGUS", "item": _canonical_url(origin, "/", lang)},
    ]
    if matched_topic_id:
        tname, _ = _topic_display(matched_topic_id, lang)
        breadcrumbs.append(
            {
                "@type": "ListItem",
                "position": 2,
                "name": tname,
                "item": _canonical_url(origin, f"/topics/{quote(matched_topic_id, safe='')}", lang),
            }
        )
    breadcrumbs.append(
        {
            "@type": "ListItem",
            "position": len(breadcrumbs) + 1,
            "name": primary_title,
            "item": canonical,
        }
    )

    json_ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "NewsArticle",
                "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
                "headline": primary_title[:110],
                "description": meta_desc,
                "inLanguage": lang,
                "datePublished": pub_iso or mod_iso,
                "dateModified": mod_iso or pub_iso,
                "image": [f"{origin}/static/og-cover.png"],
                "author": {"@type": "Organization", "name": source_name or "ARGUS"},
                "publisher": {
                    "@type": "Organization",
                    "name": "ARGUS Intelligence Observatory",
                    "logo": {"@type": "ImageObject", "url": f"{origin}/static/icon-512.png"},
                },
                "keywords": ", ".join(tags[:8]),
            },
            {
                "@type": "BreadcrumbList",
                "itemListElement": breadcrumbs,
            },
        ],
    }

    analysis = detail.get("analysis") if isinstance(detail.get("analysis"), dict) else {}
    ev_audit = detail.get("evidence_audit") if isinstance(detail.get("evidence_audit"), dict) else {}
    resolved_sources = ev_audit.get("resolved_sources") if isinstance(ev_audit.get("resolved_sources"), dict) else {}

    facts_items: list[str] = []
    for f in analysis.get("facts") or []:
        if not isinstance(f, dict):
            continue
        stmt = str(f.get("statement") or "").strip()
        if not stmt:
            continue
        cite_links: list[str] = []
        for sid in f.get("source_ids") or []:
            meta = resolved_sources.get(str(sid))
            if isinstance(meta, dict) and is_safe_http_url(str(meta.get("url") or "")):
                cite_links.append(
                    f'<a class="seo-cite-link" href="{escape_html(meta["url"])}" '
                    f'target="_blank" rel="noopener noreferrer nofollow">[{escape_html(sid)}]</a>'
                )
            else:
                cite_links.append(f'<span class="seo-cite-tag">[{escape_html(sid)}]</span>')
        cites_html = f' <span class="seo-cites">{" ".join(cite_links)}</span>' if cite_links else ""
        quote_txt = str(f.get("quote_or_detail") or "").strip()
        quote_html = f'<div class="seo-fact-quote">{escape_html(quote_txt)}</div>' if quote_txt else ""
        facts_items.append(f"<li><span>{escape_html(stmt)}</span>{cites_html}{quote_html}</li>")

    inferences_html = "".join(f"<li>{escape_html(x)}</li>" for x in (analysis.get("inferences") or []) if str(x).strip())
    rumors_html = "".join(f"<li>{escape_html(x)}</li>" for x in (analysis.get("rumors") or []) if str(x).strip())
    actions_html = "".join(f"<li>{escape_html(x)}</li>" for x in (analysis.get("action_items") or []) if str(x).strip())
    judgment = str(analysis.get("model_judgment") or "").strip()

    siblings_html: list[str] = []
    for sib in detail.get("cluster_siblings") or []:
        if not isinstance(sib, dict):
            continue
        sid = str(sib.get("item_id") or "")
        if not sid:
            continue
        stitle = escape_html(_display_item_title(sib, lang))
        ssrc = escape_html(sib.get("source") or "")
        shref = escape_html(f"/items/{quote(sid, safe='')}{lang_q}")
        siblings_html.append(f'<li><a href="{shref}">{stitle}</a> <span class="seo-muted">({ssrc})</span></li>')

    tag_parts: list[str] = []
    for tg in tags[:8]:
        if tg in CANONICAL_TOPIC_MAP:
            thref = escape_html(f"/topics/{quote(tg, safe='')}{lang_q}")
            tlabel = escape_html(_topic_display(tg, lang)[0])
            tag_parts.append(f'<a class="seo-topic-pill" href="{thref}">{tlabel}</a>')
        else:
            tag_parts.append(f'<span class="seo-tag-chip">#{escape_html(tg)}</span>')
    tag_pills = "".join(tag_parts)

    bc_html = f'<a href="/{lang_q}">ARGUS</a>'
    if matched_topic_id:
        tname, _ = _topic_display(matched_topic_id, lang)
        thref = escape_html(f"/topics/{quote(matched_topic_id, safe='')}{lang_q}")
        bc_html += f' <span aria-hidden="true">/</span> <a href="{thref}">{escape_html(tname)}</a>'
    bc_html += f' <span aria-hidden="true">/</span> <span>{escape_html(tier)}</span>'

    app_deep_link = f"/?item={quote(item_id, safe='')}" + ("&lang=en" if is_en else "")
    score_label = "Score" if is_en else "评分"
    cred_label = "Credibility" if is_en else "可信度"
    cred_badge = f'<span class="seo-meta-chip">{cred_label} {float(cred):.2f}</span>' if isinstance(cred, (int, float)) else ""
    pub_time_html = (
        f'      <time class="seo-meta-chip seo-mono" datetime="{escape_html(pub_iso)}">'
        f'{escape_html(pub_iso[:16].replace("T", " "))} UTC</time>'
        if pub_iso
        else ""
    )
    subtitle_html = f'    <p class="seo-subtitle">{escape_html(secondary_title)}</p>' if secondary_title else ""
    cta_inspect_label = "Inspect in Interactive Observatory" if is_en else "在交互态势台中解剖"
    cta_orig_label = "Read Original Source" if is_en else "查看原始出处"
    cta_orig_html = (
        f'      <a class="seo-btn-secondary" href="{escape_html(orig_url)}" '
        f'target="_blank" rel="noopener noreferrer nofollow">{escape_html(cta_orig_label)}</a>'
        if orig_url
        else ""
    )

    body_parts = [
        f'<nav class="seo-breadcrumb" aria-label="Breadcrumb">{bc_html}</nav>',
        '<article class="seo-article">',
        '  <header class="seo-article-head">',
        '    <div class="seo-meta-row">',
        f'      <span class="seo-tier seo-tier-{escape_html(tier.lower())}">{escape_html(tier)}</span>',
        f'      <span class="seo-meta-chip seo-mono">{score_label} {score:.1f}</span>',
        f"      {cred_badge}",
        f'      <span class="seo-meta-chip">{escape_html(source_name)}</span>',
        pub_time_html,
        "    </div>",
        f'    <h1 class="seo-h1">{escape_html(primary_title)}</h1>',
        subtitle_html,
        '    <div class="seo-cta-row">',
        f'      <a class="seo-btn-primary" href="{escape_html(app_deep_link)}">{escape_html(cta_inspect_label)}</a>',
        cta_orig_html,
        "    </div>",
        "  </header>",
    ]

    if why:
        h = "Why It Matters" if is_en else "核心价值与影响"
        body_parts.append(f'  <section class="seo-panel seo-panel-accent"><h2>{escape_html(h)}</h2><p>{escape_html(why)}</p></section>')
    if summary:
        h = "Executive Summary" if is_en else "结构化摘要"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><p>{escape_html(summary)}</p></section>')
    if facts_items:
        h = "Verified Facts (Source-Bound)" if is_en else "已核验事实（来源绑定）"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><ul class="seo-list seo-list-facts">{"".join(facts_items)}</ul></section>')
    if inferences_html:
        h = "Analytical Inferences" if is_en else "分析推论"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><ul class="seo-list">{inferences_html}</ul></section>')
    if rumors_html:
        h = "Unverified Rumors / Community Claims" if is_en else "待证实传闻 / 社区说法"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><ul class="seo-list">{rumors_html}</ul></section>')
    if judgment:
        h = "Model Judgment" if is_en else "研判结论"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><p>{escape_html(judgment)}</p></section>')
    if actions_html:
        h = "Recommended Actions" if is_en else "行动建议"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><ul class="seo-list">{actions_html}</ul></section>')
    if siblings_html:
        h = "Related Coverage in Event Cluster" if is_en else "同事件多源关联报道"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><ul class="seo-list">{"".join(siblings_html)}</ul></section>')
    if tag_pills:
        h = "Topics & Tags" if is_en else "关联专题与标签"
        body_parts.append(f'  <section class="seo-panel"><h2>{escape_html(h)}</h2><div class="seo-topic-row">{tag_pills}</div></section>')
    body_parts.append("</article>")

    return _render_ssr_shell(
        lang=lang,
        title=page_title,
        description=meta_desc,
        site_title=brand_label,
        origin=origin,
        path=path,
        asset_version=asset_version,
        og_type="article",
        json_ld=json_ld,
        body_html="\n".join(p for p in body_parts if p),
        published_time=pub_iso,
        tags=tags,
    )


def render_public_brief_page(
    brief: dict[str, Any],
    *,
    recent_briefs: list[dict[str, Any]],
    origin: str,
    site_title: str,
    lang: str,
    asset_version: str,
) -> str:
    """Render an indexable SSR page for a sanitized public briefing."""
    is_en = lang == "en"
    brief_id = str(brief.get("brief_id") or "")
    path = f"/briefs/{quote(brief_id, safe='')}"
    lang_q = "?lang=en" if is_en else ""
    btitle = str(brief.get("title") or brief_id).strip()
    created_iso = iso_lastmod(brief.get("created_at"))
    brand_label = "ARGUS AI Intelligence" if is_en else (site_title or "ARGUS 全球 AI 情报态势台")
    page_title = f"{btitle} — {brand_label}"

    sections = brief.get("sections") if isinstance(brief.get("sections"), list) else []
    item_titles: list[str] = []
    sections_html: list[str] = []
    src_link_label = "Source" if is_en else "原文链接"
    for sec in sections:
        if not isinstance(sec, dict):
            continue
        sec_title = str(sec.get("title") or "").strip()
        rows: list[str] = []
        for it in sec.get("items") or []:
            if not isinstance(it, dict):
                continue
            iid = str(it.get("item_id") or "")
            it_title = _display_item_title(it, lang)
            if it_title:
                item_titles.append(it_title)
            it_sum = _display_item_summary(it, lang)
            tier = str(it.get("priority_tier") or "P2")
            score = float(it.get("score") or 0.0)
            src = str(it.get("source") or "")
            orig_u = str(it.get("url") or "")
            if orig_u and not is_safe_http_url(orig_u):
                orig_u = ""
            item_href = escape_html(f"/items/{quote(iid, safe='')}{lang_q}")
            desc_html = (
                f'<p class="seo-index-desc">{escape_html(truncate_meta_description(it_sum, 220))}</p>'
                if it_sum
                else ""
            )
            src_link_html = (
                f'<a class="seo-cite-link" href="{escape_html(orig_u)}" '
                f'target="_blank" rel="noopener noreferrer nofollow">{escape_html(src_link_label)}</a>'
                if orig_u
                else ""
            )
            rows.append(
                f'<li class="seo-brief-item">'
                f'<div class="seo-meta-row"><span class="seo-tier seo-tier-{escape_html(tier.lower())}">{escape_html(tier)}</span>'
                f'<span class="seo-mono">{score:.1f}</span><span class="seo-muted">{escape_html(src)}</span></div>'
                f'<a class="seo-index-link" href="{item_href}">{escape_html(it_title)}</a>'
                f"{desc_html}{src_link_html}</li>"
            )
        if rows:
            sections_html.append(
                f'<section class="seo-panel"><h2>{escape_html(sec_title)}</h2>'
                f'<ul class="seo-brief-list">{"".join(rows)}</ul></section>'
            )

    meta_desc = truncate_meta_description(f"{btitle}: " + " · ".join(item_titles[:3]) if item_titles else btitle)
    canonical = _canonical_url(origin, path, lang)
    json_ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "NewsArticle",
                "mainEntityOfPage": {"@type": "WebPage", "@id": canonical},
                "headline": btitle[:110],
                "description": meta_desc,
                "inLanguage": lang,
                "datePublished": created_iso,
                "dateModified": created_iso,
                "image": [f"{origin}/static/og-cover.png"],
                "author": {"@type": "Organization", "name": "ARGUS Intelligence Observatory"},
                "publisher": {
                    "@type": "Organization",
                    "name": "ARGUS Intelligence Observatory",
                    "logo": {"@type": "ImageObject", "url": f"{origin}/static/icon-512.png"},
                },
            },
            {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "ARGUS", "item": _canonical_url(origin, "/", lang)},
                    {"@type": "ListItem", "position": 2, "name": btitle, "item": canonical},
                ],
            },
        ],
    }

    other_briefs: list[str] = []
    for b in recent_briefs[:8]:
        obid = str(b.get("brief_id") or "")
        if obid and obid != brief_id:
            obhref = escape_html(f"/briefs/{quote(obid, safe='')}{lang_q}")
            other_briefs.append(f'<a class="seo-topic-pill" href="{obhref}">{escape_html(b.get("title") or obid)}</a>')

    open_tab_href = "/?tab=briefing" + ("&lang=en" if is_en else "")
    bc_label = "Briefing" if is_en else "情报简报"
    signals_label = "signals" if is_en else "条公开情报"
    open_label = "Open Briefing Reader in Observatory" if is_en else "在态势台查看交互简报"
    recent_heading = "Recent Briefings" if is_en else "往期公开简报"
    created_html = (
        f'<time class="seo-meta-chip seo-mono" datetime="{escape_html(created_iso)}">'
        f'{escape_html(created_iso[:16].replace("T", " "))} UTC</time>'
        if created_iso
        else ""
    )
    other_block = (
        f'\n  <section class="seo-panel"><h2>{escape_html(recent_heading)}</h2>'
        f'<div class="seo-topic-row">{"".join(other_briefs)}</div></section>'
        if other_briefs
        else ""
    )
    kind_chip = escape_html(str(brief.get("kind") or "daily").upper())
    sig_count = len(brief.get("item_ids") or [])

    syn = brief.get("overall_synthesis") if isinstance(brief.get("overall_synthesis"), dict) else {}
    syn_block_html = ""
    if syn.get("overall_judgment") or syn.get("trends"):
        syn_heading = "Overall Judgment & Core Trends" if is_en else "总体判断与核心趋势"
        syn_hl = f'<p><strong>{escape_html(str(syn.get("headline") or ""))}</strong></p>' if syn.get("headline") else ""
        syn_oj = f'<p class="seo-index-desc">{escape_html(str(syn.get("overall_judgment") or ""))}</p>' if syn.get("overall_judgment") else ""
        tr_lis = []
        for tr in (syn.get("trends") or [])[:4]:
            if isinstance(tr, dict) and tr.get("title"):
                tr_lis.append(
                    f'<li><strong>{escape_html(str(tr["title"]))}</strong> — {escape_html(str(tr.get("summary") or ""))}</li>'
                )
        tr_ul = f'<ul class="seo-brief-list">{"".join(tr_lis)}</ul>' if tr_lis else ""
        syn_block_html = f'<section class="seo-panel"><h2>{escape_html(syn_heading)}</h2>{syn_hl}{syn_oj}{tr_ul}</section>\n'

    body_html = (
        f'<nav class="seo-breadcrumb" aria-label="Breadcrumb"><a href="/{lang_q}">ARGUS</a> '
        f'<span aria-hidden="true">/</span> <span>{escape_html(bc_label)}</span></nav>\n'
        '<article class="seo-article">\n'
        '  <header class="seo-article-head">\n'
        f'    <div class="seo-meta-row"><span class="seo-meta-chip">{kind_chip}</span>'
        f"{created_html}"
        f'<span class="seo-meta-chip">{sig_count} {escape_html(signals_label)}</span></div>\n'
        f'    <h1 class="seo-h1">{escape_html(btitle)}</h1>\n'
        f'    <div class="seo-cta-row"><a class="seo-btn-primary" href="{escape_html(open_tab_href)}">'
        f"{escape_html(open_label)}</a></div>\n"
        "  </header>\n"
        + syn_block_html
        + "\n".join(sections_html)
        + other_block
        + "\n</article>"
    )

    return _render_ssr_shell(
        lang=lang,
        title=page_title,
        description=meta_desc,
        site_title=brand_label,
        origin=origin,
        path=path,
        asset_version=asset_version,
        og_type="article",
        json_ld=json_ld,
        body_html=body_html,
        published_time=created_iso,
    )


def render_public_topic_page(
    topic_id: str,
    items: list[dict[str, Any]],
    *,
    origin: str,
    site_title: str,
    lang: str,
    asset_version: str,
) -> str:
    """Render an indexable SSR archive page for one of the 10 canonical public topics."""
    is_en = lang == "en"
    path = f"/topics/{quote(topic_id, safe='')}"
    lang_q = "?lang=en" if is_en else ""
    tname, tdesc = _topic_display(topic_id, lang)
    brand_label = "ARGUS AI Intelligence" if is_en else (site_title or "ARGUS 全球 AI 情报态势台")
    page_title = f"{tname} — {brand_label}"
    meta_desc = truncate_meta_description(tdesc)
    canonical = _canonical_url(origin, path, lang)

    list_elems = []
    rows_html: list[str] = []
    for idx, it in enumerate(items[:40], start=1):
        iid = str(it.get("item_id") or "")
        if not iid:
            continue
        it_title = _display_item_title(it, lang)
        it_sum = _display_item_summary(it, lang)
        tier = str(it.get("priority_tier") or "P2")
        score = float(it.get("score") or 0.0)
        src = str(it.get("source") or "")
        ts_iso = iso_lastmod(it.get("published_at") or it.get("collected_at"))
        item_url = _canonical_url(origin, f"/items/{quote(iid, safe='')}", lang)
        if idx <= 20:
            list_elems.append({"@type": "ListItem", "position": idx, "url": item_url, "name": it_title})
        ts_html = f'<time class="seo-mono seo-muted" datetime="{escape_html(ts_iso)}">{escape_html(ts_iso[:10])}</time>' if ts_iso else ""
        item_href = escape_html(f"/items/{quote(iid, safe='')}{lang_q}")
        desc_html = f'<p class="seo-index-desc">{escape_html(truncate_meta_description(it_sum, 200))}</p>' if it_sum else ""
        rows_html.append(
            f'<li class="seo-brief-item">'
            f'<div class="seo-meta-row"><span class="seo-tier seo-tier-{escape_html(tier.lower())}">{escape_html(tier)}</span>'
            f'<span class="seo-mono">{score:.1f}</span><span class="seo-muted">{escape_html(src)}</span>{ts_html}</div>'
            f'<a class="seo-index-link" href="{item_href}">{escape_html(it_title)}</a>'
            f"{desc_html}</li>"
        )

    json_ld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "CollectionPage",
                "url": canonical,
                "name": page_title,
                "description": meta_desc,
                "inLanguage": lang,
                "mainEntity": {
                    "@type": "ItemList",
                    "name": tname,
                    "numberOfItems": len(list_elems),
                    "itemListElement": list_elems,
                },
            },
            {
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "ARGUS", "item": _canonical_url(origin, "/", lang)},
                    {"@type": "ListItem", "position": 2, "name": tname, "item": canonical},
                ],
            },
        ],
    }

    topic_pills: list[str] = []
    for t in default_profile_topics():
        cur_cls = " is-current" if t.id == topic_id else ""
        thref = escape_html(f"/topics/{quote(t.id, safe='')}{lang_q}")
        topic_pills.append(f'<a class="seo-topic-pill{cur_cls}" href="{thref}">{escape_html(_topic_display(t.id, lang)[0])}</a>')
    all_topic_links = "".join(topic_pills)

    open_topic_href = f"/?topic={quote(topic_id, safe='')}" + ("&lang=en" if is_en else "")
    cta_label = "Filter Topic in Observatory" if is_en else "在态势台筛选此专题"
    list_heading = "Latest Verified Signals" if is_en else "最新结构化公开情报"
    all_heading = "All Public Topics" if is_en else "全部公开情报专题"
    empty_msg = "No public signals recorded in this topic yet." if is_en else "该专题暂未收录公开信号。"
    list_content = f'<ul class="seo-brief-list">{"".join(rows_html)}</ul>' if rows_html else f'<p class="seo-muted">{escape_html(empty_msg)}</p>'

    body_html = (
        f'<nav class="seo-breadcrumb" aria-label="Breadcrumb"><a href="/{lang_q}">ARGUS</a> '
        f'<span aria-hidden="true">/</span> <span>{escape_html(tname)}</span></nav>\n'
        '<article class="seo-article">\n'
        '  <header class="seo-article-head">\n'
        f'    <h1 class="seo-h1">{escape_html(tname)}</h1>\n'
        f'    <p class="seo-subtitle">{escape_html(tdesc)}</p>\n'
        f'    <div class="seo-cta-row"><a class="seo-btn-primary" href="{escape_html(open_topic_href)}">'
        f"{escape_html(cta_label)}</a></div>\n"
        "  </header>\n"
        f'  <section class="seo-panel"><h2>{escape_html(list_heading)} ({len(items)})</h2>{list_content}</section>\n'
        f'  <section class="seo-panel"><h2>{escape_html(all_heading)}</h2>'
        f'<div class="seo-topic-row">{all_topic_links}</div></section>\n'
        "</article>"
    )

    return _render_ssr_shell(
        lang=lang,
        title=page_title,
        description=meta_desc,
        site_title=brand_label,
        origin=origin,
        path=path,
        asset_version=asset_version,
        og_type="website",
        json_ld=json_ld,
        body_html=body_html,
    )


def render_public_robots_txt(origin: str) -> str:
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /api/",
        "Disallow: /healthz",
        "",
    ]
    if origin:
        lines.append(f"Sitemap: {origin}/sitemap.xml")
        lines.append("")
    return "\n".join(lines)


def render_private_robots_txt() -> str:
    return "User-agent: *\nDisallow: /\n"


def render_public_sitemap_xml(
    *,
    origin: str,
    public_items: list[dict[str, Any]],
    public_briefs: list[dict[str, Any]],
) -> str:
    """Build symmetric bilingual XML Sitemap (zh-CN + en `<url>` entries with mutual xhtml:link)."""
    latest_ts = ""
    for it in public_items[:1]:
        latest_ts = iso_lastmod(it.get("collected_at") or it.get("published_at"))

    def _bilingual_entries(path: str, lastmod: str, changefreq: str, priority: str) -> list[str]:
        zh_loc = f"{origin}{path}"
        en_loc = f"{origin}{path}?lang=en"
        alt_links = [
            f'    <xhtml:link rel="alternate" hreflang="zh-CN" href="{escape_xml(zh_loc)}" />',
            f'    <xhtml:link rel="alternate" hreflang="en" href="{escape_xml(en_loc)}" />',
            f'    <xhtml:link rel="alternate" hreflang="x-default" href="{escape_xml(zh_loc)}" />',
        ]
        out_entries: list[str] = []
        for loc in (zh_loc, en_loc):
            parts = [f"  <url>\n    <loc>{escape_xml(loc)}</loc>", *alt_links]
            if lastmod:
                parts.append(f"    <lastmod>{escape_xml(lastmod)}</lastmod>")
            parts.append(f"    <changefreq>{changefreq}</changefreq>")
            parts.append(f"    <priority>{priority}</priority>")
            parts.append("  </url>")
            out_entries.append("\n".join(parts))
        return out_entries

    entries: list[str] = []
    entries.extend(_bilingual_entries("/", latest_ts, "hourly", "1.0"))
    for topic in default_profile_topics():
        entries.extend(_bilingual_entries(f"/topics/{quote(topic.id, safe='')}", latest_ts, "hourly", "0.8"))
    for b in public_briefs[:60]:
        bid = str(b.get("brief_id") or "")
        if not bid:
            continue
        entries.extend(_bilingual_entries(f"/briefs/{quote(bid, safe='')}", iso_lastmod(b.get("created_at")), "daily", "0.8"))
    for it in public_items[:500]:
        iid = str(it.get("item_id") or "")
        if not iid:
            continue
        tier = str(it.get("priority_tier") or "P2")
        prio = "0.9" if tier == "P0" else ("0.7" if tier == "P1" else "0.6")
        lm = iso_lastmod(it.get("collected_at") or it.get("published_at"))
        entries.extend(_bilingual_entries(f"/items/{quote(iid, safe='')}", lm, "weekly", prio))

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"\n'
        '        xmlns:xhtml="http://www.w3.org/1999/xhtml">\n'
        + "\n".join(entries)
        + "\n</urlset>\n"
    )


def render_public_rss_feed(
    *,
    origin: str,
    site_title: str,
    lang: str,
    public_items: list[dict[str, Any]],
) -> str:
    """Build valid RSS 2.0 feed over sanitized public items (never exposes raw scraped content)."""
    is_en = lang == "en"
    lang_q = "?lang=en" if is_en else ""
    channel_title = (
        "ARGUS Global AI & Open-Source Intelligence Feed"
        if is_en
        else (site_title or "ARGUS 全球 AI 情报态势台")
    )
    channel_desc = (
        "Curated high-signal global AI & open-source intelligence with verified facts, priorities, and source links."
        if is_en
        else "全球 AI 与开源行业高信号情报订阅：结构化摘要、事实溯源、优先级评分与原文链接。"
    )
    self_url = f"{origin}/feed.xml{lang_q}"
    home_url = f"{origin}/{lang_q}".rstrip("?")
    last_build = rfc2822_date(
        (public_items[0].get("collected_at") or public_items[0].get("published_at")) if public_items else None
    )

    items_xml: list[str] = []
    for it in public_items[:40]:
        iid = str(it.get("item_id") or "")
        if not iid:
            continue
        title = _display_item_title(it, lang)
        summary = _display_item_summary(it, lang)
        why = str(it.get("why_it_matters") or "").strip()
        src = str(it.get("source") or "").strip()
        tier = str(it.get("priority_tier") or "P2")
        score = float(it.get("score") or 0.0)
        permalink = f"{origin}/items/{quote(iid, safe='')}{lang_q}"
        pub_date = rfc2822_date(it.get("published_at") or it.get("collected_at"))
        desc_parts = [f"[{tier} · {score:.1f} · {src}]"]
        if summary:
            desc_parts.append(summary)
        if why and why not in summary:
            desc_parts.append(why)
        orig_u = str(it.get("url") or "").strip()
        if orig_u and is_safe_http_url(orig_u):
            desc_parts.append(f"Source: {orig_u}")
        cats = "\n".join(
            f"      <category>{escape_xml(tg)}</category>"
            for tg in (it.get("tags") or [])[:6]
            if str(tg).strip()
        )
        cats_block = f"{cats}\n" if cats else ""
        items_xml.append(
            "    <item>\n"
            f"      <title>{escape_xml(title)}</title>\n"
            f"      <link>{escape_xml(permalink)}</link>\n"
            f'      <guid isPermaLink="true">{escape_xml(permalink)}</guid>\n'
            f"      <pubDate>{escape_xml(pub_date)}</pubDate>\n"
            f"      <description>{escape_xml(' — '.join(desc_parts))}</description>\n"
            f"{cats_block}"
            "    </item>"
        )

    lang_code = "en" if is_en else "zh-CN"
    items_block = "\n".join(items_xml) + ("\n" if items_xml else "")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">\n'
        "  <channel>\n"
        f"    <title>{escape_xml(channel_title)}</title>\n"
        f"    <link>{escape_xml(home_url)}</link>\n"
        f'    <atom:link href="{escape_xml(self_url)}" rel="self" type="application/rss+xml" />\n'
        f"    <description>{escape_xml(channel_desc)}</description>\n"
        f"    <language>{lang_code}</language>\n"
        f"    <lastBuildDate>{escape_xml(last_build)}</lastBuildDate>\n"
        f"{items_block}"
        "  </channel>\n"
        "</rss>\n"
    )
