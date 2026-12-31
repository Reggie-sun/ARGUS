"""Independent Read-Only Public Showcase Web Application for ARGUS (VPS Scheme B).

Design invariants:
1. Completely separate FastAPI instance from the private operator dashboard (`argus/web.py`).
   Zero write endpoints, zero admin/ops/mobile/voice endpoints, zero LLM/Obsidian/collection triggers
   are even registered in this app.
2. Enforces database-engine-level read-only mode (`Store(..., read_only=True)` using SQLite URI
   `mode=ro` + `PRAGMA query_only = ON`); rejects any writable `store_override` at construction time.
3. Public analytics (`overview`, `holo`) ALWAYS use a fixed canonical public topic profile
   (`default_profile_topics()`), never exposing custom admin topics, weights, or private preferences.
   Admin mute lists are used strictly as an internal deny filter to keep hidden items out of every
   public surface (`overview`, `holo`, `items`, `search`, `briefs`, `timeline`, `clusters`).
4. Every JSON response passes through explicit recursive allowlist DTO sanitizers AND a runtime
   `PUBLIC_FORBIDDEN_KEYS` invariant assertion so private fields can never slip through.
5. `GET /` injects `<meta name="argus-mode" content="public-showcase" />` so the frontend renders
   fail-closed in public showcase mode synchronously before first API paint.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from .analytics import (
    _is_item_muted_by_profile,
    _matches_filters,
    build_analytics_overview,
    build_entity_timeline,
    build_holo_scene_data,
    classify_item_dimensions,
    is_safe_http_url,
    matches_lens_criteria,
    serialize_item_summary,
)
from .config import Settings, default_profile_topics
from .i18n import detect_request_language, normalize_language
from .intelligence import synthesize_public_overall_from_summaries
from .models import Item, UserProfile
from .security import harden_process
from .seo import (
    CANONICAL_TOPIC_MAP,
    SITE_VERIFICATION_PROVIDERS,
    inject_public_index_seo,
    normalize_public_base_url,
    normalize_seo_lang,
    normalize_site_verifications,
    render_public_brief_page,
    render_public_item_page,
    render_public_robots_txt,
    render_public_rss_feed,
    render_public_sitemap_xml,
    render_public_topic_page,
    resolve_public_origin,
)
from .store import Store
from .web import ASSET_VERSION, CSP_POLICY, SERVICE_WORKER_JS, STATIC_DIR, _build_criteria_from_query

PUBLIC_ALLOWED_ITEM_KINDS = frozenset({"signal", "discovery", "diff"})

PUBLIC_PWA_MANIFEST = {
    "id": "/",
    "name": "ARGUS 全球 AI 情报态势台",
    "short_name": "ARGUS",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#0B0F17",
    "theme_color": "#0B0F17",
    "description": "全球开源与 AI 行业情报公开只读态势展示台：4D 全景星盘、可追溯摘要与每日简报",
    "icons": [
        {"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png"},
    ],
}

# Security audit contract: keys that MUST NEVER appear at any depth in any public JSON response.
PUBLIC_FORBIDDEN_KEYS = frozenset(
    {
        "is_read",
        "unread_signals",
        "unread_only",
        "delivery_status",
        "delivery_channels",
        "sent_channels",
        "delivery_records",
        "delivered_channels",
        "delivery_reconciliation",
        "feedback",
        "is_muted_source",
        "is_muted_keyword",
        "muted_hidden_count",
        "muted_sources",
        "muted_keywords",
        "outbox_pending",
        "outbox_sent",
        "outbox_dead_letter",
        "outbox_rate_limited",
        "outbox_dnd",
        "external_sent",
        "obsidian_archived",
        "candidates_pending",
        "candidates_total",
        "unhealthy_sources",
        "score_breakdown",
        "content",
        "metadata",
        "related_research",
        "system_alerts",
        "watches",
        "source_health",
        "voice_auto_broadcast",
        "missing_evidence_ids",
        "runs_summary",
        "watches_total",
        "watches_baseline",
        "watches_diffs",
        "keywords",
        "work_context",
        "role_title",
        "current_projects",
        "specific_focus",
        "source_doc_name",
        "current_goals",
        "constraints_or_risks",
        "focus_entities",
        "relevance_to_current_work",
        "has_work_context",
        "matched_hooks",
        "profile_bound",
        "concrete_recommendations",
        "direct_advice",
    }
)

_PRIVATE_SANKEY_TOKENS = ("obsidian", "ntfy", "死信", "外部推送", "免打扰", "限流", "归档", "待重试", "已投递")
_PRIVATE_REASON_TOKENS = ("反馈", "偏好", "feedback", "bias")
_CANONICAL_PUBLIC_TOPIC_IDS = frozenset(t.id.strip().lower() for t in default_profile_topics())
_BRIEF_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}|\d{4}-W\d{2}|\d{4}-\d{2})\b")

_PUBLIC_BRIEF_SECTION_LABELS: dict[str, tuple[str, str]] = {
    "p0": ("P0 紧急必看", "P0 Critical Signals"),
    "p1": ("P1 重点信号", "P1 High-Priority Signals"),
    "p2": ("P2 常规动态", "P2 Notable Updates"),
    "competitor": ("竞品与前沿模型动态", "Frontier Labs & Competitors"),
    "competitors": ("竞品与前沿模型动态", "Frontier Labs & Competitors"),
    "frontier": ("前沿模型发布", "Frontier Model Releases"),
    "agent": ("AI Agent 与开源生态", "AI Agents & Open Source"),
    "oss": ("开源项目与版本发布", "Open-Source Releases"),
    "pricing": ("价格与服务条款变更", "Pricing & Service Changes"),
    "policy": ("政策与合规监管", "Policy & Compliance"),
    "diff": ("网页定价与政策变更", "Webpage Policy & Pricing Diffs"),
    "discovery": ("新源与前沿发现", "Emerging Discoveries"),
}


def _filter_public_tags(raw_tags: Any, blocked_tags: set[str] | None = None, *, limit: int = 10) -> list[str]:
    blocked = blocked_tags or set()
    out: list[str] = []
    for t in raw_tags or []:
        s = str(t or "").strip()[:60]
        if not s:
            continue
        if s.lower() in blocked:
            continue
        out.append(s)
        if len(out) >= limit:
            break
    return out


def _safe_public_brief_title(kind: str, window_key: str, created_at: str, language: str) -> str:
    """Synthesize a clean public briefing title strictly from non-private metadata."""
    is_en = normalize_language(language) == "en"
    k = (kind or "daily").strip().lower()
    m = _BRIEF_DATE_RE.search(window_key or "") or _BRIEF_DATE_RE.search(created_at or "")
    date_part = m.group(1) if m else ""
    if k == "weekly":
        base = "Weekly AI Intelligence Briefing" if is_en else "每周核心情报简报"
    elif k == "monthly":
        base = "Monthly AI Intelligence Briefing" if is_en else "月度核心情报简报"
    else:
        base = "Daily AI Intelligence Briefing" if is_en else "今日核心情报简报"
    return f"{date_part} {base}".strip()


def _safe_public_section_id_and_title(raw_sec_id: str, language: str, fallback_index: int) -> tuple[str, str]:
    """Map briefing section IDs to fixed canonical public IDs & labels (never echo arbitrary private section IDs)."""
    is_en = normalize_language(language) == "en"
    key = (raw_sec_id or "").strip().lower()
    pair = _PUBLIC_BRIEF_SECTION_LABELS.get(key)
    if pair is not None:
        return key, (pair[1] if is_en else pair[0])
    return f"section-{fallback_index}", ("Featured Public Signals" if is_en else "公开情报精选")


def assert_no_forbidden_keys(payload: Any, path: str = "$") -> Any:
    """Runtime defense-in-depth check ensuring zero forbidden operational/private keys leak."""
    if isinstance(payload, dict):
        for k, v in payload.items():
            if k in PUBLIC_FORBIDDEN_KEYS:
                raise RuntimeError(f"Public DTO invariant violated: forbidden key {path}.{k}")
            assert_no_forbidden_keys(v, f"{path}.{k}")
    elif isinstance(payload, list):
        for idx, v in enumerate(payload):
            assert_no_forbidden_keys(v, f"{path}[{idx}]")
    return payload


def _safe_url(url: Any) -> str:
    raw = str(url or "").strip()
    return raw if is_safe_http_url(raw) else ""


def _sanitize_match_reasons(reasons: Any) -> list[dict[str, str] | str]:
    if not isinstance(reasons, list):
        return []
    out: list[dict[str, str] | str] = []
    for r in reasons[:6]:
        if isinstance(r, dict):
            zh = str(r.get("zh") or "").strip()[:100]
            en = str(r.get("en") or "").strip()[:100]
            low = f"{zh} {en}".lower()
            if not (zh or en) or any(tok in low for tok in _PRIVATE_REASON_TOKENS):
                continue
            out.append({"zh": zh, "en": en or zh})
        else:
            s = str(r or "").strip()[:100]
            if not s or any(tok in s.lower() for tok in _PRIVATE_REASON_TOKENS):
                continue
            out.append(s)
    return out


_INTERNAL_FALLBACK_JUDGMENT_MARKERS = (
    "当前为确定性降级摘要",
    "已达今日 LLM 调用上限",
    "已自动降级本机免费摘要",
    "Deterministic fallback summary (",
    "Daily LLM call cap (",
)
_INTERNAL_CONSOLE_ACTION_MARKERS = (
    "在面板中标记收藏或忽略",
    "save or dismiss in the console",
)


def _sanitize_public_model_judgment(
    raw_judgment: Any,
    *,
    analysis_mode: str,
    output_language: str,
    max_len: int = 600,
) -> str:
    text = str(raw_judgment or "")[:max_len]
    mode = str(analysis_mode or "").strip().lower()
    has_internal = any(m in text for m in _INTERNAL_FALLBACK_JUDGMENT_MARKERS)
    if mode == "fallback" or has_internal:
        is_en = str(output_language or "").lower().startswith("en")
        replacement = (
            "Original source captured; open the link to verify primary details."
            if is_en
            else "已收录原始信源内容，建议点击原文链接查阅一手细节。"
        )
        return replacement[:max_len]
    return text


def _sanitize_public_action_items(
    raw_actions: Any,
    *,
    analysis_mode: str,
    output_language: str,
    had_internal_judgment: bool = False,
    limit: int = 6,
    max_len: int = 240,
) -> list[str]:
    cleaned_in = [str(x)[:max_len] for x in (raw_actions or [])[:limit] if str(x).strip()]
    filtered = [
        act for act in cleaned_in if not any(m in act for m in _INTERNAL_CONSOLE_ACTION_MARKERS)
    ]
    mode = str(analysis_mode or "").strip().lower()
    if not filtered and (mode == "fallback" or had_internal_judgment or cleaned_in):
        is_en = str(output_language or "").lower().startswith("en")
        filtered = [
            "Open the original link to verify primary details."
            if is_en
            else "查看原文链接以核实一手细节。"
        ]
    return filtered[:limit]


def sanitize_public_item_summary(raw: dict[str, Any], *, blocked_tags: set[str] | None = None) -> dict[str, Any]:
    """Explicit allowlist DTO for public item cards, lists, timeline events, and cluster siblings."""
    out_lang = str(raw.get("output_language") or "zh-CN")
    mode = str(raw.get("analysis_mode") or "fallback")
    out: dict[str, Any] = {
        "item_id": str(raw.get("item_id") or ""),
        "title": str(raw.get("title") or ""),
        "chinese_title": str(raw.get("chinese_title") or raw.get("title") or ""),
        "english_title": str(raw.get("english_title") or ""),
        "why_it_matters": str(raw.get("why_it_matters") or "")[:400],
        "summary_zh": str(raw.get("summary_zh") or "")[:600],
        "summary_en": str(raw.get("summary_en") or "")[:600],
        "output_language": out_lang,
        "source": str(raw.get("source") or ""),
        "source_type": str(raw.get("source_type") or ""),
        "github_stream": str(raw.get("github_stream") or "")[:16],
        "github_repo": str(raw.get("github_repo") or "")[:160],
        "github_branch": str(raw.get("github_branch") or "")[:120],
        "github_ref": str(raw.get("github_ref") or "")[:80],
        "release_available": bool(raw.get("release_available", False)),
        "upgrade_ready": bool(raw.get("upgrade_ready", False)) and not bool(raw.get("is_prerelease", False)),
        "is_prerelease": bool(raw.get("is_prerelease", False)),
        "url": _safe_url(raw.get("url")),
        "published_at": str(raw.get("published_at") or ""),
        "collected_at": str(raw.get("collected_at") or ""),
        "score": round(float(raw.get("score") or 0.0), 2),
        "priority_tier": str(raw.get("priority_tier") or "P2"),
        "cluster_id": str(raw.get("cluster_id") or ""),
        "cluster_size": max(1, int(raw.get("cluster_size") or 1)),
        "cluster_sources": [str(s) for s in (raw.get("cluster_sources") or [])[:4] if str(s).strip()],
        "cluster_updated_at": str(raw.get("cluster_updated_at") or raw.get("published_at") or raw.get("collected_at") or ""),
        "match_reasons": _sanitize_match_reasons(raw.get("match_reasons")),
        "tags": _filter_public_tags(raw.get("tags"), blocked_tags, limit=10),
        "item_kind": str(raw.get("item_kind") or "signal"),
        "analysis_mode": mode,
        "evidence_status": str(raw.get("evidence_status") or "primary_only"),
        "credibility": (
            round(float(raw["credibility"]), 3)
            if isinstance(raw.get("credibility"), (int, float)) and not isinstance(raw.get("credibility"), bool)
            else None
        ),
        "timeliness": str(raw.get("timeliness") or ""),
        "action_items": _sanitize_public_action_items(
            raw.get("action_items"),
            analysis_mode=mode,
            output_language=out_lang,
            limit=4,
            max_len=240,
        ),
        "fact_count": max(0, int(raw.get("fact_count") or 0)),
        "rumor_count": max(0, int(raw.get("rumor_count") or 0)),
        "has_comments": bool(raw.get("has_comments", False)),
    }
    if raw.get("event_day"):
        out["event_day"] = str(raw["event_day"])
    return out


def _sanitize_public_analysis(analysis: Any) -> dict[str, Any]:
    a = analysis if isinstance(analysis, dict) else {}
    facts_out: list[dict[str, Any]] = []
    for f in (a.get("facts") or [])[:10]:
        if isinstance(f, dict):
            stmt = str(f.get("statement") or "").strip()[:360]
            if not stmt:
                continue
            sids = [str(s)[:16] for s in (f.get("source_ids") or [])[:6] if str(s).strip()]
            quote = str(f.get("quote_or_detail") or "").strip()[:240]
            facts_out.append({"statement": stmt, "source_ids": sids, "quote_or_detail": quote})
        elif str(f).strip():
            facts_out.append({"statement": str(f).strip()[:360], "source_ids": [], "quote_or_detail": ""})

    out_lang = str(a.get("output_language") or "zh-CN")
    mode = str(a.get("analysis_mode") or "").strip().lower()
    raw_judgment = str(a.get("model_judgment") or "")[:600]
    has_internal_fallback_judgment = any(m in raw_judgment for m in _INTERNAL_FALLBACK_JUDGMENT_MARKERS)
    model_judgment = _sanitize_public_model_judgment(
        raw_judgment,
        analysis_mode=mode,
        output_language=out_lang,
        max_len=600,
    )
    action_items = _sanitize_public_action_items(
        a.get("action_items"),
        analysis_mode=mode,
        output_language=out_lang,
        had_internal_judgment=has_internal_fallback_judgment,
        limit=6,
        max_len=240,
    )

    return {
        "chinese_title": str(a.get("chinese_title") or ""),
        "english_title": str(a.get("english_title") or ""),
        "summary_zh": str(a.get("summary_zh") or "")[:900],
        "summary_en": str(a.get("summary_en") or "")[:900],
        "why_it_matters": str(a.get("why_it_matters") or "")[:500],
        "output_language": out_lang,
        "timeliness": str(a.get("timeliness") or ""),
        "facts": facts_out,
        "inferences": [str(x)[:300] for x in (a.get("inferences") or [])[:8] if str(x).strip()],
        "rumors": [str(x)[:300] for x in (a.get("rumors") or [])[:8] if str(x).strip()],
        "model_judgment": model_judgment,
        "action_items": action_items,
    }


def _sanitize_public_evidence_audit(audit: Any) -> dict[str, Any]:
    raw = audit if isinstance(audit, dict) else {}
    resolved_in = raw.get("resolved_sources") if isinstance(raw.get("resolved_sources"), dict) else {}
    resolved_out: dict[str, dict[str, str]] = {}
    for sid, meta in list(resolved_in.items())[:16]:
        if not isinstance(meta, dict):
            continue
        safe_u = _safe_url(meta.get("url"))
        if not safe_u:
            continue
        resolved_out[str(sid)[:16]] = {
            "source": str(meta.get("source") or "")[:120],
            "title": str(meta.get("title") or "")[:240],
            "url": safe_u,
        }
    return {
        "evidence_status": str(raw.get("evidence_status") or "primary_only"),
        "resolved_sources": resolved_out,
    }


def sanitize_public_item_detail(
    item: Item,
    dims: dict[str, Any],
    siblings: list[tuple[Item, dict[str, Any]]],
    public_profile: UserProfile,
    *,
    blocked_tags: set[str] | None = None,
) -> dict[str, Any]:
    """Strict public item detail DTO: structured summary + verifiable facts + safe URLs, ZERO scraped full body."""
    base_summary = serialize_item_summary(
        item,
        dims,
        include_body=False,
        is_read=False,
        profile=public_profile,
        cluster_size=len(siblings) + 1,
        cluster_sources=list(dict.fromkeys([item.source, *[s.source for s, _ in siblings if s.source]]))[:4],
    )
    out = sanitize_public_item_summary(base_summary, blocked_tags=blocked_tags)
    out["analysis"] = _sanitize_public_analysis(item.analysis)
    out["evidence_audit"] = _sanitize_public_evidence_audit(dims.get("evidence_audit"))
    out["cluster_siblings"] = [
        sanitize_public_item_summary(
            serialize_item_summary(sib, sdims, include_body=False, is_read=False),
            blocked_tags=blocked_tags,
        )
        for sib, sdims in siblings
    ]
    return assert_no_forbidden_keys(out)


def _sanitize_public_sankey(raw_sankey: Any) -> dict[str, Any]:
    if not isinstance(raw_sankey, dict):
        return {"nodes": [], "links": [], "conserved_total": 0, "structured_total": 0, "legacy_total": 0, "corpus_split": []}
    raw_nodes = raw_sankey.get("nodes") or []
    raw_links = raw_sankey.get("links") or []
    blocked_names: set[str] = set()
    kept_nodes: list[dict[str, Any]] = []
    for n in raw_nodes:
        if not isinstance(n, dict):
            continue
        name = str(n.get("name") or "")
        if any(tok in name.lower() for tok in _PRIVATE_SANKEY_TOKENS):
            blocked_names.add(name)
            continue
        kept_nodes.append({"name": name})
    kept_links: list[dict[str, Any]] = []
    for lk in raw_links:
        if not isinstance(lk, dict):
            continue
        src = str(lk.get("source") or "")
        tgt = str(lk.get("target") or "")
        if src in blocked_names or tgt in blocked_names:
            continue
        kept_links.append({"source": src, "target": tgt, "value": int(lk.get("value") or 0)})
    used_names = {lk["source"] for lk in kept_links} | {lk["target"] for lk in kept_links}
    if used_names:
        kept_nodes = [n for n in kept_nodes if n["name"] in used_names]
    structured = int(raw_sankey.get("structured_total") or 0)
    return {
        "nodes": kept_nodes,
        "links": kept_links,
        "conserved_total": structured,
        "structured_total": structured,
        "legacy_total": 0,
        "corpus_split": [],
    }


class _PublicStoreView:
    """Strict read-only, public-items-only Store facade for analytics builders.

    Guarantees by construction that ZERO muted, legacy, or baseline items and ZERO
    private operational tables (read_items, deliveries, outbox, watches, candidates,
    runs, source_health, scheduler_jobs, backup_audits) ever enter overview, holo,
    or entity timeline aggregations.
    """

    def __init__(self, backing_store: Store, public_items: list[Item], muted_sources_lower: set[str]) -> None:
        self._store = backing_store
        self._public_items = list(public_items)
        self._muted_sources_lower = muted_sources_lower

    def all_items(self) -> list[Item]:
        return list(self._public_items)

    def item_delivery_map(self) -> dict[str, list[dict[str, Any]]]:
        return {}

    def read_item_ids(self) -> set[str]:
        return set()

    def outbox_aggregate_summary(self) -> dict[str, Any]:
        return {"external": {}, "archive": {}, "reconciliation": {}}

    def runs_aggregate_summary(self) -> dict[str, Any]:
        return {}

    def candidates_aggregate_summary(self) -> dict[str, int]:
        return {"total": 0, "pending": 0}

    def watches_aggregate_summary(self) -> dict[str, int]:
        return {"watches_total": 0, "watches_baseline": 0, "watches_diffs": 0}

    def list_source_health(self) -> list[dict[str, Any]]:
        return []

    def list_dynamic_sources(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for ds in self._store.list_dynamic_sources():
            if ds.get("status") != "active":
                continue
            name_l = str(ds.get("name") or "").strip().lower()
            if name_l in self._muted_sources_lower:
                continue
            out.append({"status": "active"})
        return out

    def list_webpage_snapshots_enriched(self, limit: int | None = None) -> list[dict[str, Any]]:
        return []

    def list_scheduler_jobs(self) -> list[dict[str, Any]]:
        return []

    def list_backup_audits(self, limit: int = 1) -> list[dict[str, Any]]:
        return []


def _sanitize_public_graph(raw_graph: Any, *, public_item_ids: set[str], muted_sources_lower: set[str]) -> dict[str, Any]:
    if not isinstance(raw_graph, dict):
        return {"nodes": [], "links": [], "categories": [], "focused": False, "total_sources": 0, "total_events": 0, "total_topics": 0}
    nodes_out: list[dict[str, Any]] = []
    kept_node_ids: set[str] = set()
    for n in raw_graph.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        ntype = str(n.get("node_type") or "")
        iid = str(n.get("item_id") or "")
        src = str(n.get("source") or n.get("filter_key") or "")
        # Fail-closed: every event node MUST carry a valid public item_id
        if ntype == "event" and iid not in public_item_ids:
            continue
        if ntype == "source" and src.strip().lower() in muted_sources_lower:
            continue
        nid = str(n.get("id") or "")
        kept_node_ids.add(nid)
        nodes_out.append(
            {
                "id": nid,
                "name": str(n.get("name") or ""),
                "node_type": ntype,
                "filter_key": str(n.get("filter_key") or ""),
                "category": n.get("category"),
                "value": n.get("value"),
                "symbolSize": n.get("symbolSize"),
                "item_id": iid,
                "priority_tier": str(n.get("priority_tier") or "") if n.get("priority_tier") else "",
                "score": round(float(n["score"]), 2) if isinstance(n.get("score"), (int, float)) else None,
                "source": str(n.get("source") or "") if n.get("source") else "",
            }
        )
    links_out: list[dict[str, Any]] = []
    for lk in raw_graph.get("links") or []:
        if not isinstance(lk, dict):
            continue
        s = str(lk.get("source") or "")
        t = str(lk.get("target") or "")
        if s not in kept_node_ids or t not in kept_node_ids:
            continue
        links_out.append({"source": s, "target": t, "kind": str(lk.get("kind") or "")})
    cats_out = [{"name": str(c.get("name") or "")} for c in (raw_graph.get("categories") or []) if isinstance(c, dict)]
    return {
        "nodes": nodes_out,
        "links": links_out,
        "categories": cats_out,
        "focused": bool(raw_graph.get("focused", False)),
        "total_sources": sum(1 for n in nodes_out if n["node_type"] == "source"),
        "total_events": sum(1 for n in nodes_out if n["node_type"] == "event"),
        "total_topics": sum(1 for n in nodes_out if n["node_type"] == "topic"),
    }


def _sanitize_public_quadrant_point(p: dict[str, Any]) -> dict[str, Any]:
    return {
        "item_id": str(p.get("item_id") or ""),
        "title": str(p.get("title") or ""),
        "orig_title": str(p.get("orig_title") or ""),
        "english_title": str(p.get("english_title") or ""),
        "summary_zh": str(p.get("summary_zh") or "")[:400],
        "summary_en": str(p.get("summary_en") or "")[:400],
        "source": str(p.get("source") or ""),
        "source_type": str(p.get("source_type") or ""),
        "item_kind": str(p.get("item_kind") or "signal"),
        "analysis_mode": str(p.get("analysis_mode") or "fallback"),
        "credibility": round(float(p.get("credibility") or 0.6), 3),
        "score": round(float(p.get("score") or 0.0), 2),
        "tier": str(p.get("tier") or "P2"),
        "evidence_status": str(p.get("evidence_status") or "primary_only"),
        "why_it_matters": str(p.get("why_it_matters") or "")[:300],
        "collected_at": str(p.get("collected_at") or ""),
        "tags": [str(t) for t in (p.get("tags") or [])[:8] if str(t).strip()],
    }


def _sanitize_timeline_bucket(b: dict[str, Any]) -> dict[str, Any]:
    return {
        "hour": str(b.get("hour") or ""),
        "llm": int(b.get("llm") or 0),
        "fallback": int(b.get("fallback") or 0),
        "signal": int(b.get("signal") or 0),
        "total": int(b.get("llm") or 0) + int(b.get("fallback") or 0),
    }


def sanitize_public_overview(
    raw: dict[str, Any],
    *,
    public_item_ids: set[str],
    muted_sources_lower: set[str],
    lang: str = "zh-CN",
) -> dict[str, Any]:
    """Strict recursive allowlist DTO for `/api/analytics/overview` in public showcase mode."""
    ctx_in = raw.get("context") if isinstance(raw.get("context"), dict) else {}
    af_in = ctx_in.get("active_filters") if isinstance(ctx_in.get("active_filters"), dict) else {}
    ev_in = ctx_in.get("evidence_coverage") if isinstance(ctx_in.get("evidence_coverage"), dict) else {}
    kpis_in = raw.get("kpis") if isinstance(raw.get("kpis"), dict) else {}
    quad_in = raw.get("quadrant") if isinstance(raw.get("quadrant"), dict) else {}
    th_in = quad_in.get("thresholds") if isinstance(quad_in.get("thresholds"), dict) else {}
    qm_in = quad_in.get("meta") if isinstance(quad_in.get("meta"), dict) else {}
    tl_in = raw.get("timeline") if isinstance(raw.get("timeline"), dict) else {}

    cov_out: list[dict[str, Any]] = []
    for c in raw.get("profile_coverage") or []:
        if not isinstance(c, dict):
            continue
        cov_out.append(
            {
                "id": str(c.get("id") or ""),
                "name": str(c.get("name") or ""),
                "weight": round(float(c.get("weight") or 1.0), 2),
                "signal_hits": int(c.get("signal_hits") or 0),
                "llm_hits": int(c.get("llm_hits") or 0),
                "distinct_sources": int(c.get("distinct_sources") or 0),
                "max_score": round(float(c.get("max_score") or 0.0), 2),
                "gap_status": str(c.get("gap_status") or "healthy"),
                "gap_label": str(c.get("gap_label") or ""),
            }
        )

    src_matrix_out: list[dict[str, Any]] = []
    for s in raw.get("source_matrix") or []:
        if not isinstance(s, dict):
            continue
        sname = str(s.get("source") or "")
        if sname.strip().lower() in muted_sources_lower:
            continue
        src_matrix_out.append(
            {
                "source": sname,
                "source_type": str(s.get("source_type") or ""),
                "total": int(s.get("total") or 0),
                "signal_count": int(s.get("signal_count") or 0),
                "llm_count": int(s.get("llm_count") or 0),
                "p0_p1_count": int(s.get("p0_p1_count") or 0),
                "avg_score": round(float(s.get("avg_score") or 0.0), 2),
                "last_collected_at": str(s.get("last_collected_at") or ""),
            }
        )

    llm_pts = [
        _sanitize_public_quadrant_point(p)
        for p in (quad_in.get("llm_points") or [])
        if isinstance(p, dict) and str(p.get("item_id") or "") in public_item_ids
    ]
    fb_pts = [
        _sanitize_public_quadrant_point(p)
        for p in (quad_in.get("fallback_points") or [])
        if isinstance(p, dict) and str(p.get("item_id") or "") in public_item_ids
    ]
    queue_out = [
        sanitize_public_item_summary(x)
        for x in (raw.get("decision_queue") or [])
        if isinstance(x, dict) and str(x.get("item_id") or "") in public_item_ids
    ]
    eff_lang = normalize_language(lang)
    hrs_val = int(af_in.get("hours_ago") or 0)
    pub_win_lbl = (
        (f"Last {hrs_val}h" if eff_lang == "en" else f"近 {hrs_val} 小时")
        if hrs_val > 0
        else ("public showcase window" if eff_lang == "en" else "公开态势窗口")
    )
    public_overall_synthesis = synthesize_public_overall_from_summaries(
        queue_out,
        lang=eff_lang,
        window_label=pub_win_lbl,
        max_trends=4,
    )

    result = {
        "public_showcase": True,
        "overall_synthesis": public_overall_synthesis,
        "context": {
            "generated_at": str(ctx_in.get("generated_at") or ""),
            "timezone": str(ctx_in.get("timezone") or "UTC"),
            "window_start": str(ctx_in.get("window_start") or ""),
            "window_end": str(ctx_in.get("window_end") or ""),
            "total_items": len(public_item_ids),
            "active_items": len(public_item_ids),
            "llm_count": int(ctx_in.get("llm_count") or 0),
            "fallback_count": int(ctx_in.get("fallback_count") or 0),
            "signal_count": int(ctx_in.get("signal_count") or 0),
            "discovery_count": int(ctx_in.get("discovery_count") or 0),
            "diff_count": int(ctx_in.get("diff_count") or 0),
            "filtered_count": len(queue_out),
            "distinct_sources": len(src_matrix_out),
            "evidence_coverage": {
                "complete": int(ev_in.get("complete") or 0),
                "primary_only": int(ev_in.get("primary_only") or 0),
                "partial": int(ev_in.get("partial") or 0),
                "llm_total": int(ev_in.get("llm_total") or 0),
            },
            "active_filters": {
                "scope": str(af_in.get("scope") or "signal"),
                "since_iso": str(af_in.get("since_iso") or ""),
                "until_iso": str(af_in.get("until_iso") or ""),
                "topic": str(af_in.get("topic") or ""),
                "source": str(af_in.get("source") or ""),
                "analysis_mode": str(af_in.get("analysis_mode") or ""),
                "tier": str(af_in.get("tier") or ""),
                "hours_ago": int(af_in.get("hours_ago") or 0),
            },
        },
        "kpis": {
            "signals_p0": int(kpis_in.get("signals_p0") or 0),
            "signals_p1": int(kpis_in.get("signals_p1") or 0),
            "signals_p2": int(kpis_in.get("signals_p2") or 0),
            "signals_total": int(kpis_in.get("signals_total") or 0),
            "llm_total": int(kpis_in.get("llm_total") or 0),
            "llm_complete_map": int(kpis_in.get("llm_complete_map") or 0),
            "llm_primary_only": int(kpis_in.get("llm_primary_only") or 0),
            "llm_partial_map": int(kpis_in.get("llm_partial_map") or 0),
            "dynamic_sources_active": int(kpis_in.get("dynamic_sources_active") or 0),
        },
        "decision_queue": queue_out,
        "quadrant": {
            "llm_points": llm_pts,
            "fallback_points": fb_pts,
            "thresholds": {
                "credibility": float(th_in.get("credibility") or 0.68),
                "p0": float(th_in.get("p0") or 8.2),
                "p1": float(th_in.get("p1") or 6.5),
                "p2": float(th_in.get("p2") or 4.5),
            },
            "meta": {
                "llm_n": len(llm_pts),
                "fallback_n": len(fb_pts),
                "excluded_legacy": 0,
                "score_formula": str(qm_in.get("score_formula") or "综合价值分 = 35% 规则预评分 + 65% 模型价值分"),
            },
        },
        "profile_coverage": cov_out,
        "timeline": {
            "by_collected": [_sanitize_timeline_bucket(b) for b in (tl_in.get("by_collected") or []) if isinstance(b, dict)],
            "by_published": [_sanitize_timeline_bucket(b) for b in (tl_in.get("by_published") or []) if isinstance(b, dict)],
            "undated_or_older_published": int(tl_in.get("undated_or_older_published") or 0),
        },
        "sankey": _sanitize_public_sankey(raw.get("sankey")),
        "graph": _sanitize_public_graph(
            raw.get("graph"),
            public_item_ids=public_item_ids,
            muted_sources_lower=muted_sources_lower,
        ),
        "source_matrix": src_matrix_out,
    }
    return assert_no_forbidden_keys(result)


def sanitize_public_holo(raw: dict[str, Any], *, public_item_ids: set[str]) -> dict[str, Any]:
    """Recursive allowlist DTO for `/api/analytics/holo` (4D Astrolabe), intersected with public_item_ids."""
    nodes_out: list[dict[str, Any]] = []
    kept_ids: set[str] = set()
    for n in raw.get("nodes") or []:
        if not isinstance(n, dict):
            continue
        iid = str(n.get("item_id") or n.get("id") or "")
        if iid not in public_item_ids:
            continue
        kept_ids.add(iid)
        nodes_out.append(
            {
                "id": iid,
                "item_id": iid,
                "title": str(n.get("title") or ""),
                "orig_title": str(n.get("orig_title") or ""),
                "english_title": str(n.get("english_title") or ""),
                "summary_zh": str(n.get("summary_zh") or "")[:400],
                "summary_en": str(n.get("summary_en") or "")[:400],
                "output_language": str(n.get("output_language") or "zh-CN"),
                "why_it_matters": str(n.get("why_it_matters") or "")[:300],
                "match_reasons": _sanitize_match_reasons(n.get("match_reasons")),
                "action_items": _sanitize_public_action_items(
                    n.get("action_items"),
                    analysis_mode=str(n.get("analysis_mode") or "fallback"),
                    output_language=str(n.get("output_language") or "zh-CN"),
                    had_internal_judgment=any(
                        m in str(n.get("model_judgment") or "") for m in _INTERNAL_FALLBACK_JUDGMENT_MARKERS
                    ),
                    limit=4,
                    max_len=200,
                ),
                "facts_preview": [str(f)[:160] for f in (n.get("facts_preview") or [])[:2] if str(f).strip()],
                "model_judgment": _sanitize_public_model_judgment(
                    n.get("model_judgment"),
                    analysis_mode=str(n.get("analysis_mode") or "fallback"),
                    output_language=str(n.get("output_language") or "zh-CN"),
                    max_len=200,
                ),
                "tags": [str(t) for t in (n.get("tags") or [])[:8] if str(t).strip()],
                "evidence_status": str(n.get("evidence_status") or "primary_only"),
                "source": str(n.get("source") or ""),
                "source_type": str(n.get("source_type") or ""),
                "tier": str(n.get("tier") or "P2"),
                "score": round(float(n.get("score") or 0.0), 2),
                "credibility": (
                    round(float(n["credibility"]), 3)
                    if isinstance(n.get("credibility"), (int, float)) and not isinstance(n.get("credibility"), bool)
                    else None
                ),
                "item_kind": str(n.get("item_kind") or "signal"),
                "analysis_mode": str(n.get("analysis_mode") or "fallback"),
                "cluster_id": str(n.get("cluster_id") or ""),
                "cluster_size": max(1, int(n.get("cluster_size") or 1)),
                "topic_id": str(n.get("topic_id") or ""),
                "topic_name": str(n.get("topic_name") or ""),
                "sector_index": int(n.get("sector_index") or 0),
                "ring": str(n.get("ring") or "P2"),
                "x": float(n.get("x") or 0.0),
                "y": float(n.get("y") or 0.0),
                "z": float(n.get("z") or 0.0),
                "matched": bool(n.get("matched", True)),
                "published_at": str(n.get("published_at") or ""),
                "collected_at": str(n.get("collected_at") or ""),
                "url": _safe_url(n.get("url")),
            }
        )
    links_out = [
        {
            "source": str(lk.get("source") or ""),
            "target": str(lk.get("target") or ""),
            "kind": str(lk.get("kind") or ""),
            "label": str(lk.get("label") or ""),
        }
        for lk in (raw.get("links") or [])
        if isinstance(lk, dict) and str(lk.get("source") or "") in kept_ids and str(lk.get("target") or "") in kept_ids
    ]
    sectors_out = [
        {
            "index": int(s.get("index") or 0),
            "id": str(s.get("id") or ""),
            "name": str(s.get("name") or ""),
            "short_name": str(s.get("short_name") or ""),
            "angle": float(s.get("angle") or 0.0),
            "weight": float(s.get("weight") or 1.0),
            "hit_count": int(s.get("hit_count") or 0),
            "matched_count": int(s.get("matched_count") or 0),
        }
        for s in (raw.get("sectors") or [])
        if isinstance(s, dict)
    ]
    tel_in = raw.get("telemetry") if isinstance(raw.get("telemetry"), dict) else {}
    return assert_no_forbidden_keys(
        {
            "nodes": nodes_out,
            "links": links_out,
            "sectors": sectors_out,
            "telemetry": {
                "total_nodes": len(nodes_out),
                "total_corpus_nodes": len(public_item_ids),
                "matched_nodes": sum(1 for n in nodes_out if n["matched"]),
                "p0_count": sum(1 for n in nodes_out if n["tier"] == "P0"),
                "p1_count": sum(1 for n in nodes_out if n["tier"] == "P1"),
                "p2_count": sum(1 for n in nodes_out if n["tier"] not in {"P0", "P1"}),
                "link_count": len(links_out),
                "filtered": bool(tel_in.get("filtered", False)),
            },
        }
    )


def _compose_public_brief_markdown(
    title: str,
    sections: list[dict[str, Any]],
    *,
    overall_synthesis: dict[str, Any] | None = None,
    language: str = "zh-CN",
) -> str:
    """Synthesize safe public markdown strictly from filtered public section items (never pass raw markdown)."""
    is_en = normalize_language(language) == "en"
    lines: list[str] = [f"# {title}".strip()]
    syn = overall_synthesis if isinstance(overall_synthesis, dict) else {}
    if syn.get("overall_judgment"):
        lines.append("\n## Overall Judgment & Core Trends" if is_en else "\n## 总体判断与核心趋势")
        if syn.get("headline"):
            lines.append(f"**{syn['headline']}**")
        lines.append(str(syn["overall_judgment"]))
        for tr in (syn.get("trends") or [])[:4]:
            if isinstance(tr, dict) and tr.get("title"):
                lines.append(f"- **{tr['title']}**: {tr.get('summary', '')}")
    for sec in sections:
        lines.append(f"\n## {sec['title']}")
        for it in sec.get("items") or []:
            disp = it.get("chinese_title") or it.get("title") or ""
            src = it.get("source") or ""
            tier = it.get("priority_tier") or "P2"
            score = it.get("score") or 0.0
            summary = it.get("summary_zh") or it.get("why_it_matters") or ""
            url = it.get("url") or ""
            bullet = f"- [{tier} {score:.1f}] **{disp}** ({src})"
            if url:
                bullet += f" — {url}"
            if summary:
                bullet += f"\n  {summary[:240]}"
            lines.append(bullet)
    return "\n".join(lines)[:12000]


def sanitize_public_brief(
    raw: dict[str, Any],
    *,
    public_item_ids: set[str],
    public_items_by_id: dict[str, tuple[Item, dict[str, Any]]],
) -> dict[str, Any] | None:
    """Intersect briefing items & sections strictly with public_item_ids and rebuild safe markdown.

    Returns None if the briefing contains zero surviving public items.
    """
    sections_out: list[dict[str, Any]] = []
    surviving_ids: list[str] = []
    seen_ids: set[str] = set()

    brief_lang = str(raw.get("language") or "zh-CN")
    brief_kind = str(raw.get("kind") or "daily")
    brief_wk = str(raw.get("window_key") or "")
    brief_created = str(raw.get("created_at") or "")

    for sec in raw.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        sec_items: list[dict[str, Any]] = []
        for it in sec.get("items") or []:
            if not isinstance(it, dict):
                continue
            iid = str(it.get("item_id") or "")
            if iid not in public_item_ids:
                continue
            pub_pair = public_items_by_id.get(iid)
            if pub_pair is not None:
                item_obj, dims = pub_pair
                san = sanitize_public_item_summary(
                    serialize_item_summary(item_obj, dims, include_body=False, is_read=False)
                )
            else:
                san = sanitize_public_item_summary(it)
            sec_items.append(
                {
                    "item_id": san["item_id"],
                    "title": san["title"],
                    "chinese_title": san["chinese_title"],
                    "english_title": san["english_title"],
                    "summary_zh": san["summary_zh"][:400],
                    "summary_en": san["summary_en"][:400],
                    "why_it_matters": san["why_it_matters"][:300],
                    "source": san["source"],
                    "priority_tier": san["priority_tier"],
                    "score": san["score"],
                    "url": san["url"],
                    "published_at": san["published_at"],
                }
            )
            if iid not in seen_ids:
                seen_ids.add(iid)
                surviving_ids.append(iid)
        if sec_items:
            safe_sec_id, safe_sec_title = _safe_public_section_id_and_title(
                str(sec.get("id") or ""),
                brief_lang,
                len(sections_out) + 1,
            )
            sections_out.append(
                {
                    "id": safe_sec_id,
                    "title": safe_sec_title,
                    "items": sec_items,
                }
            )

    for iid_raw in raw.get("item_ids") or []:
        iid = str(iid_raw or "")
        if iid in public_item_ids and iid not in seen_ids:
            seen_ids.add(iid)
            surviving_ids.append(iid)

    if not surviving_ids and not sections_out:
        return None

    title = _safe_public_brief_title(brief_kind, brief_wk, brief_created, brief_lang)
    pub_sec_items = [it for sec in sections_out for it in (sec.get("items") or [])]
    pub_syn = synthesize_public_overall_from_summaries(
        pub_sec_items,
        lang=brief_lang,
        window_label=title,
        max_trends=4,
    )
    return assert_no_forbidden_keys(
        {
            "brief_id": str(raw.get("brief_id") or ""),
            "kind": brief_kind,
            "window_key": brief_wk,
            "title": title,
            "language": brief_lang,
            "created_at": brief_created,
            "item_ids": surviving_ids[:80],
            "overall_synthesis": pub_syn,
            "sections": sections_out,
            "markdown": _compose_public_brief_markdown(
                title,
                sections_out,
                overall_synthesis=pub_syn,
                language=brief_lang,
            ),
        }
    )


def sanitize_public_lens(raw: dict[str, Any], *, match_count: int = 0) -> dict[str, Any]:
    crit_in = raw.get("criteria") if isinstance(raw.get("criteria"), dict) else {}
    allowed_crit_keys = {"scope", "include_keywords", "exclude_keywords", "tiers", "topics", "sources", "min_score", "hours_ago", "analysis_mode"}
    crit_out = {k: v for k, v in crit_in.items() if k in allowed_crit_keys}
    return assert_no_forbidden_keys(
        {
            "lens_id": str(raw.get("lens_id") or ""),
            "name": str(raw.get("name") or ""),
            "description": str(raw.get("description") or ""),
            "criteria": crit_out,
            "match_count": max(0, int(match_count)),
            "pinned": bool(raw.get("pinned", True)),
            "is_builtin": bool(raw.get("is_builtin", True)),
        }
    )


def sanitize_public_timeline(raw: dict[str, Any], *, public_item_ids: set[str]) -> dict[str, Any]:
    events_out: list[dict[str, Any]] = []
    by_day: Counter[str] = Counter()
    sources_seen: set[str] = set()
    p0_count = 0
    p1_count = 0
    for ev in raw.get("events") or []:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("item_id") or "") not in public_item_ids:
            continue
        san = sanitize_public_item_summary(ev)
        events_out.append(san)
        day_k = str(san.get("event_day") or san.get("published_at")[:10] or san.get("collected_at")[:10])
        if day_k:
            by_day[day_k] += 1
        if san.get("source"):
            sources_seen.add(san["source"])
        if san.get("priority_tier") == "P0":
            p0_count += 1
        elif san.get("priority_tier") == "P1":
            p1_count += 1

    ent_lbl = str(raw.get("entity") or "")
    days_val = int(raw.get("days") or 30)
    if not events_out:
        pub_ent_judgment = f"近 {days_val} 天公开信号中暂无与「{ent_lbl}」直接相关的记录。"
    else:
        lead_t = str(events_out[0].get("chinese_title") or events_out[0].get("title") or "")[:75]
        pace = "高频突发演进" if p0_count >= 2 else ("持续实质推进" if (p0_count >= 1 or p1_count >= 3) else "常规动态更新")
        pub_ent_judgment = (
            f"总体判断：近 {days_val} 天「{ent_lbl}」呈{pace}态势，共覆盖 {len(events_out)} 起公开事件"
            f"（{len(sources_seen)} 个来源，P0 {p0_count} / P1 {p1_count}）；最新关键节点：《{lead_t}》。"
        )

    return assert_no_forbidden_keys(
        {
            "entity": ent_lbl,
            "query": str(raw.get("query") or ""),
            "terms": [str(t) for t in (raw.get("terms") or [])[:12]],
            "days": days_val,
            "total_events": len(events_out),
            "distinct_sources": len(sources_seen),
            "p0_count": p0_count,
            "p1_count": p1_count,
            "overall_judgment": pub_ent_judgment,
            "daily_series": [{"day": d, "count": by_day[d]} for d in sorted(by_day.keys())],
            "events": events_out,
            "presets": [
                {"id": str(p.get("id") or ""), "label": str(p.get("label") or "")}
                for p in (raw.get("presets") or [])
                if isinstance(p, dict)
            ],
        }
    )


def _valid_ip_str(raw: str) -> str:
    val = (raw or "").strip()[:64]
    if not val:
        return ""
    try:
        return str(ipaddress.ip_address(val))
    except ValueError:
        return ""


def _extract_client_ip(request: Request, *, proxy_mode: str = "none") -> tuple[str, bool]:
    """Return (client_ip_bucket_key, is_conservative_fallback) strictly according to proxy_mode."""
    peer = (request.client.host if request.client else "") or "unknown"
    mode = (proxy_mode or "none").strip().lower()
    if mode == "cloudflare":
        if peer in {"127.0.0.1", "::1", "testclient"}:
            cf_ip = _valid_ip_str(request.headers.get("cf-connecting-ip", ""))
            if cf_ip:
                return cf_ip, False
        # Missing/invalid CF-Connecting-IP under cloudflare mode -> conservative shared fallback bucket
        return "unknown-cf", True
    if mode == "nginx":
        if peer in {"127.0.0.1", "::1", "testclient"}:
            xri = _valid_ip_str(request.headers.get("x-real-ip", ""))
            if xri:
                return xri, False
            xff = request.headers.get("x-forwarded-for", "").strip()
            if xff:
                rightmost = _valid_ip_str(xff.split(",")[-1])
                if rightmost:
                    return rightmost, False
        return peer, False
    return peer, False


def create_public_app(
    config_path: str | None = None,
    *,
    db_path_override: str | Path | None = None,
    store_override: Store | None = None,
    settings_override: Settings | None = None,
    trust_proxy_headers: bool = False,
    proxy_mode: str | None = None,
    site_title: str = "ARGUS 全球 AI 情报态势台",
    public_base_url: str | None = None,
    google_site_verification: str | None = None,
    bing_site_verification: str | None = None,
    site_verifications: dict[str, str] | None = None,
    search_rate_limit_per_min: int = 24,
    global_rate_limit_per_min: int = 180,
    max_concurrent_searches: int = 6,
) -> FastAPI:
    """Create the standalone public read-only showcase FastAPI application."""
    harden_process()
    eff_proxy_mode = (proxy_mode or ("nginx" if trust_proxy_headers else "none")).strip().lower()
    if eff_proxy_mode not in {"none", "nginx", "cloudflare"}:
        raise ValueError(f"Unsupported proxy_mode: {eff_proxy_mode!r}")
    raw_base_url = public_base_url if public_base_url is not None else os.getenv("ARGUS_PUBLIC_BASE_URL", "")
    configured_base_url = normalize_public_base_url(raw_base_url)
    raw_verifications: dict[str, str] = {}
    for pkey, _, env_var in SITE_VERIFICATION_PROVIDERS:
        env_val = os.getenv(env_var, "")
        if env_val.strip():
            raw_verifications[pkey] = env_val
    if site_verifications:
        raw_verifications.update(site_verifications)
    if google_site_verification is not None:
        raw_verifications["google"] = google_site_verification
    if bing_site_verification is not None:
        raw_verifications["bing"] = bing_site_verification
    eff_site_verifications = normalize_site_verifications(raw_verifications)

    settings = settings_override or Settings.load(
        config_path,
        validate_aurelis_host=False,
        load_secrets=False,
        create_dirs=False,
    )
    if store_override is not None:
        if not getattr(store_override, "read_only", False):
            raise ValueError("create_public_app requires a read-only Store (Store(..., read_only=True))")
        store = store_override
    else:
        db_path = Path(db_path_override) if db_path_override else Path(settings.db_path)
        if not db_path.is_file():
            raise FileNotFoundError(
                f"ARGUS SQLite database not found at {db_path}. Run `argus collect` or export a public snapshot first."
            )
        store = Store(db_path, read_only=True)

    app = FastAPI(
        title="ARGUS Public Intelligence Showcase",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    _rate_lock = threading.Lock()
    _global_buckets: dict[str, deque[float]] = {}
    _search_buckets: dict[str, deque[float]] = {}
    _search_sem = asyncio.Semaphore(max(1, int(max_concurrent_searches)))
    _MAX_BUCKETS = 2048

    def _check_rate(buckets: dict[str, deque[float]], key: str, limit: int, window_sec: float = 60.0) -> bool:
        with _rate_lock:
            now_m = time.monotonic()
            dq = buckets.get(key)
            if dq is not None:
                while dq and now_m - dq[0] > window_sec:
                    dq.popleft()
                if not dq:
                    buckets.pop(key, None)
                    dq = None
            if dq is not None and len(dq) >= limit:
                return False
            if dq is None:
                if len(buckets) >= _MAX_BUCKETS:
                    for bk in list(buckets.keys()):
                        bdq = buckets[bk]
                        while bdq and now_m - bdq[0] > window_sec:
                            bdq.popleft()
                        if not bdq:
                            buckets.pop(bk, None)
                    while len(buckets) >= _MAX_BUCKETS:
                        buckets.pop(next(iter(buckets)), None)
                dq = deque()
                buckets[key] = dq
            dq.append(now_m)
            return True

    _cache_lock = threading.Lock()
    _pub_snapshot_cache: dict[str, Any] = {
        "stamp": None,
        "filter_prof": None,
        "muted_src_lower": set(),
        "blocked_tags": set(),
        "pub_map": {},
    }

    def _db_version_stamp() -> tuple[Any, ...]:
        db_p = getattr(store, "db_path", None)
        stat_key: tuple[int, int, int, int, int] = (0, 0, 0, 0, 0)
        if db_p is not None:
            try:
                st = Path(db_p).stat()
                wal_p = Path(f"{db_p}-wal")
                wst = wal_p.stat() if wal_p.exists() else None
                stat_key = (
                    st.st_ino,
                    st.st_mtime_ns,
                    st.st_size,
                    wst.st_mtime_ns if wst else 0,
                    wst.st_size if wst else 0,
                )
            except OSError:
                stat_key = (0, 0, 0, 0, 0)
        db_sig: tuple[Any, ...] = (0, "", 0, 0, "")
        try:
            with store.connection() as conn:
                irow = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(collected_at), ''), COALESCE(MAX(rowid), 0) FROM items"
                ).fetchone()
                prow = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(updated_at), '') FROM user_profiles"
                ).fetchone()
                if irow is not None and prow is not None:
                    db_sig = (int(irow[0]), str(irow[1]), int(irow[2]), int(prow[0]), str(prow[1]))
        except Exception:
            db_sig = (-1, "", -1, -1, "")
        return (stat_key, db_sig)

    def _canonical_public_profile() -> UserProfile:
        """Fixed canonical public topics; never reflects admin's custom topics/weights."""
        return UserProfile(profile_name="argus-public-showcase", topics=default_profile_topics())

    def _analytics_filter_profile() -> tuple[UserProfile, set[str], set[str]]:
        """Fixed public topics + admin's internal mute deny list + private custom topic tag deny set."""
        m_src: list[str] = []
        m_kw: list[str] = []
        private_topic_tokens: set[str] = set()
        try:
            with store.connection() as conn:
                rows = conn.execute("SELECT profile_json FROM user_profiles").fetchall()
            for r in rows:
                try:
                    pobj = UserProfile.model_validate_json(r["profile_json"])
                except Exception:
                    continue
                m_src.extend(pobj.muted_sources)
                m_kw.extend(pobj.muted_keywords)
                for tp in pobj.topics:
                    tid = str(tp.id or "").strip().lower()
                    tname = str(tp.name or "").strip().lower()
                    if tid and tid not in _CANONICAL_PUBLIC_TOPIC_IDS:
                        private_topic_tokens.add(tid)
                        if tname:
                            private_topic_tokens.add(tname)
        except Exception:
            admin_prof = store.load_profile(settings.profile.profile_name)
            if admin_prof:
                m_src.extend(admin_prof.muted_sources)
                m_kw.extend(admin_prof.muted_keywords)
                for tp in admin_prof.topics:
                    tid = str(tp.id or "").strip().lower()
                    tname = str(tp.name or "").strip().lower()
                    if tid and tid not in _CANONICAL_PUBLIC_TOPIC_IDS:
                        private_topic_tokens.add(tid)
                        if tname:
                            private_topic_tokens.add(tname)

        dedup_src = list(dict.fromkeys(m_src))
        dedup_kw = list(dict.fromkeys(m_kw))
        prof = UserProfile(
            profile_name="argus-public-showcase",
            topics=default_profile_topics(),
            muted_sources=dedup_src,
            muted_keywords=dedup_kw,
        )
        muted_src_lower = {s.strip().lower() for s in dedup_src if s.strip()}
        blocked_tags = private_topic_tokens | {k.strip().lower() for k in dedup_kw if k.strip()}
        return prof, muted_src_lower, blocked_tags

    def _scrub_item_private_tags(item: Item, blocked_tags: set[str]) -> Item:
        if not blocked_tags:
            return item
        clean_tags = _filter_public_tags(item.tags, blocked_tags, limit=12)
        raw_a = item.analysis if isinstance(item.analysis, dict) else {}
        if isinstance(raw_a.get("topic_tags"), list):
            clean_a = dict(raw_a)
            clean_a["topic_tags"] = _filter_public_tags(raw_a.get("topic_tags"), blocked_tags, limit=10)
        else:
            clean_a = raw_a
        if clean_tags == item.tags and clean_a is raw_a:
            return item
        return item.model_copy(update={"tags": clean_tags, "analysis": clean_a})

    def _public_scope(scope: str) -> str:
        s = (scope or "signal").strip().lower()
        return s if s in {"signal", "signal_discovery", "discovery", "diff"} else "signal"

    def _is_public_item(item: Item, dims: dict[str, Any], filter_prof: UserProfile) -> bool:
        if dims["item_kind"] not in PUBLIC_ALLOWED_ITEM_KINDS:
            return False
        if dims["analysis_mode"] == "legacy":
            return False
        ms, mk = _is_item_muted_by_profile(item, filter_prof)
        if ms or mk:
            return False
        return True

    def _collect_public_items() -> tuple[UserProfile, set[str], dict[str, tuple[Item, dict[str, Any]]]]:
        stamp = _db_version_stamp()
        with _cache_lock:
            if _pub_snapshot_cache["stamp"] == stamp and _pub_snapshot_cache["filter_prof"] is not None:
                return (
                    _pub_snapshot_cache["filter_prof"],
                    _pub_snapshot_cache["muted_src_lower"],
                    _pub_snapshot_cache["pub_map"],
                )
        filter_prof, muted_src_lower, blocked_tags = _analytics_filter_profile()
        pub_map: dict[str, tuple[Item, dict[str, Any]]] = {}
        for it in store.all_items():
            dims = classify_item_dimensions(it, [])
            if _is_public_item(it, dims, filter_prof):
                clean_it = _scrub_item_private_tags(it, blocked_tags)
                pub_map[clean_it.item_id] = (clean_it, dims)
        with _cache_lock:
            _pub_snapshot_cache["stamp"] = stamp
            _pub_snapshot_cache["filter_prof"] = filter_prof
            _pub_snapshot_cache["muted_src_lower"] = muted_src_lower
            _pub_snapshot_cache["blocked_tags"] = blocked_tags
            _pub_snapshot_cache["pub_map"] = pub_map
        return filter_prof, muted_src_lower, pub_map

    def _safe_origin_or_400(request: Request) -> str:
        try:
            return resolve_public_origin(
                request,
                configured_base_url=configured_base_url,
                proxy_mode=eff_proxy_mode,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.middleware("http")
    async def public_readonly_security_middleware(request: Request, call_next) -> Response:
        path = request.url.path
        if request.method not in {"GET", "HEAD"}:
            response: Response = JSONResponse(
                {"detail": "Method Not Allowed: public showcase is strictly read-only"},
                status_code=405,
            )
        elif path.startswith("/static/") and path.lower().endswith((".html", ".htm")):
            # Block direct access to raw HTML templates (index.html / login.html / mobile.html)
            response = JSONResponse({"detail": "Not Found"}, status_code=404)
        else:
            client_ip, is_conservative = _extract_client_ip(request, proxy_mode=eff_proxy_mode)
            eff_global_rl = max(1, global_rate_limit_per_min // 2) if is_conservative else global_rate_limit_per_min
            eff_search_rl = max(1, search_rate_limit_per_min // 2) if is_conservative else search_rate_limit_per_min
            response = None  # type: ignore[assignment]
            if path.startswith("/api/"):
                if not _check_rate(_global_buckets, client_ip, eff_global_rl, 60.0):
                    response = JSONResponse(
                        {"detail": "Rate limit exceeded; please retry shortly"},
                        status_code=429,
                        headers={"Retry-After": "30"},
                    )
                elif path == "/api/search" and not _check_rate(_search_buckets, client_ip, eff_search_rl, 60.0):
                    response = JSONResponse(
                        {"detail": "Search rate limit exceeded; please retry shortly"},
                        status_code=429,
                        headers={"Retry-After": "30"},
                    )
            if response is None:
                response = await call_next(request)

        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-ARGUS-Mode"] = "public-showcase"

        if response.status_code == 200:
            if path.startswith("/static/"):
                response.headers["Cache-Control"] = "public, max-age=86400"
            elif path == "/api/search":
                response.headers["Cache-Control"] = "public, max-age=30"
                response.headers["Vary"] = "Accept-Language, Accept-Encoding"
                response.headers["X-Robots-Tag"] = "noindex, nofollow"
            elif path.startswith("/api/"):
                response.headers["Cache-Control"] = "public, max-age=60, stale-while-revalidate=180"
                response.headers["Vary"] = "Accept-Language, Accept-Encoding"
                response.headers["X-Robots-Tag"] = "noindex, nofollow"
            elif path in {"/healthz", "/sw.js"}:
                response.headers["Cache-Control"] = "public, max-age=60"
                response.headers["X-Robots-Tag"] = "noindex, nofollow"
            elif path in {"/robots.txt", "/sitemap.xml", "/feed.xml"}:
                response.headers["Cache-Control"] = "public, max-age=300, stale-while-revalidate=600"
                response.headers["Vary"] = "Accept-Encoding"
            elif path == "/" or path.startswith(("/items/", "/briefs/", "/topics/")):
                response.headers["Cache-Control"] = "public, max-age=60, stale-while-revalidate=180"
                response.headers["Vary"] = "Accept-Encoding"
                response.headers["X-Robots-Tag"] = "index, follow"
            elif path == "/manifest.json":
                response.headers["Cache-Control"] = "public, max-age=3600"
        else:
            response.headers["Cache-Control"] = "no-store"
        return response

    def _collect_sorted_public_summaries(
        pub_map: dict[str, tuple[Item, dict[str, Any]]],
        *,
        sort_by: str = "score",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        pub_prof = _canonical_public_profile()
        pairs = list(pub_map.values())
        if sort_by == "newest":
            pairs.sort(
                key=lambda p: (p[0].published_at or p[0].collected_at, float(p[0].score or 0.0)),
                reverse=True,
            )
        else:
            pairs.sort(
                key=lambda p: (float(p[0].score or 0.0), p[0].published_at or p[0].collected_at),
                reverse=True,
            )
        out: list[dict[str, Any]] = []
        for it, dims in pairs[:limit]:
            raw_sum = serialize_item_summary(it, dims, include_body=False, is_read=False, profile=pub_prof)
            out.append(sanitize_public_item_summary(raw_sum))
        return out

    def _collect_public_briefs(
        pub_map: dict[str, tuple[Item, dict[str, Any]]],
        *,
        limit: int = 60,
    ) -> list[dict[str, Any]]:
        pub_ids = set(pub_map.keys())
        scan_limit = max(limit * 5, 200)
        out: list[dict[str, Any]] = []
        for b in store.list_briefings(limit=scan_limit):
            san = sanitize_public_brief(b, public_item_ids=pub_ids, public_items_by_id=pub_map)
            if san is not None:
                out.append(san)
                if len(out) >= limit:
                    break
        return out

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index(request: Request, lang: str | None = Query(None)) -> Response:
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=500, detail="Frontend assets missing")
        html_tpl = index_file.read_text(encoding="utf-8")
        _, _, pub_map = _collect_public_items()
        top_items = _collect_sorted_public_summaries(pub_map, sort_by="score", limit=12)
        recent_briefs = _collect_public_briefs(pub_map, limit=4)
        pub_sources = {it.source for it, _ in pub_map.values() if it.source}
        origin = _safe_origin_or_400(request)
        eff_lang = normalize_seo_lang(lang)
        rendered = inject_public_index_seo(
            html_tpl,
            origin=origin,
            site_title=site_title,
            lang=eff_lang,
            asset_version=ASSET_VERSION,
            top_items=top_items,
            recent_briefs=recent_briefs,
            total_public_items=len(pub_map),
            active_source_count=len(pub_sources),
            site_verifications=eff_site_verifications,
        )
        return HTMLResponse(content=rendered)

    @app.get("/robots.txt", response_class=PlainTextResponse)
    def robots_txt(request: Request) -> PlainTextResponse:
        origin = _safe_origin_or_400(request)
        return PlainTextResponse(render_public_robots_txt(origin), media_type="text/plain; charset=utf-8")

    @app.get("/sitemap.xml")
    def sitemap_xml(request: Request) -> Response:
        _, _, pub_map = _collect_public_items()
        pub_items = _collect_sorted_public_summaries(pub_map, sort_by="newest", limit=500)
        pub_briefs = _collect_public_briefs(pub_map, limit=60)
        origin = _safe_origin_or_400(request)
        xml = render_public_sitemap_xml(origin=origin, public_items=pub_items, public_briefs=pub_briefs)
        return Response(content=xml, media_type="application/xml; charset=utf-8")

    @app.get("/feed.xml")
    def rss_feed(request: Request, lang: str | None = Query(None)) -> Response:
        _, _, pub_map = _collect_public_items()
        pub_items = _collect_sorted_public_summaries(pub_map, sort_by="newest", limit=40)
        origin = _safe_origin_or_400(request)
        eff_lang = normalize_seo_lang(lang)
        xml = render_public_rss_feed(origin=origin, site_title=site_title, lang=eff_lang, public_items=pub_items)
        return Response(content=xml, media_type="application/rss+xml; charset=utf-8")

    @app.get("/items/{item_id}")
    def public_item_page(item_id: str, request: Request, lang: str | None = Query(None)) -> HTMLResponse:
        filter_prof, _, blocked_tags = _analytics_filter_profile()
        pub_prof = _canonical_public_profile()
        item = store.get_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Item not found")
        dims = classify_item_dimensions(item, [])
        if not _is_public_item(item, dims, filter_prof):
            raise HTTPException(status_code=404, detail="Item not found")
        clean_item = _scrub_item_private_tags(item, blocked_tags)
        raw_siblings = store.list_cluster_siblings(item.cluster_id, exclude_item_id=item.item_id, limit=6)
        pub_siblings: list[tuple[Item, dict[str, Any]]] = []
        for sib in raw_siblings:
            sdims = classify_item_dimensions(sib, [])
            if _is_public_item(sib, sdims, filter_prof):
                pub_siblings.append((_scrub_item_private_tags(sib, blocked_tags), sdims))
        detail = sanitize_public_item_detail(clean_item, dims, pub_siblings, pub_prof, blocked_tags=blocked_tags)
        origin = _safe_origin_or_400(request)
        eff_lang = normalize_seo_lang(lang)
        html_doc = render_public_item_page(
            detail,
            origin=origin,
            site_title=site_title,
            lang=eff_lang,
            asset_version=ASSET_VERSION,
        )
        return HTMLResponse(content=html_doc)

    @app.get("/briefs/{brief_id}")
    def public_brief_page(brief_id: str, request: Request, lang: str | None = Query(None)) -> HTMLResponse:
        _, _, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        all_public_briefs = _collect_public_briefs(pub_map, limit=60)
        target = next((b for b in all_public_briefs if b.get("brief_id") == brief_id), None)
        if target is None:
            for raw_b in store.list_briefings(limit=300):
                if str(raw_b.get("brief_id") or "") == brief_id:
                    target = sanitize_public_brief(raw_b, public_item_ids=pub_ids, public_items_by_id=pub_map)
                    break
        if target is None:
            raise HTTPException(status_code=404, detail="Briefing not found")
        origin = _safe_origin_or_400(request)
        eff_lang = normalize_seo_lang(lang)
        html_doc = render_public_brief_page(
            target,
            recent_briefs=all_public_briefs[:8],
            origin=origin,
            site_title=site_title,
            lang=eff_lang,
            asset_version=ASSET_VERSION,
        )
        return HTMLResponse(content=html_doc)

    @app.get("/topics/{topic_id}")
    def public_topic_page(topic_id: str, request: Request, lang: str | None = Query(None)) -> HTMLResponse:
        if topic_id not in CANONICAL_TOPIC_MAP:
            raise HTTPException(status_code=404, detail="Topic not found")
        _, _, pub_map = _collect_public_items()
        pub_prof = _canonical_public_profile()
        matched: list[tuple[Item, dict[str, Any]]] = []
        for it, dims in pub_map.values():
            if _matches_filters(it, dims, scope="signal", topic=topic_id, unread_only=False, read_ids=set()):
                matched.append((it, dims))
        matched.sort(
            key=lambda p: (float(p[0].score or 0.0), p[0].published_at or p[0].collected_at),
            reverse=True,
        )
        items_out = [
            sanitize_public_item_summary(serialize_item_summary(it, dims, include_body=False, is_read=False, profile=pub_prof))
            for it, dims in matched[:40]
        ]
        origin = _safe_origin_or_400(request)
        eff_lang = normalize_seo_lang(lang)
        html_doc = render_public_topic_page(
            topic_id,
            items_out,
            origin=origin,
            site_title=site_title,
            lang=eff_lang,
            asset_version=ASSET_VERSION,
        )
        return HTMLResponse(content=html_doc)

    @app.get("/favicon.ico")
    def favicon() -> Response:
        svg_path = STATIC_DIR / "favicon.svg"
        if svg_path.is_file():
            return FileResponse(svg_path, media_type="image/svg+xml")
        return Response(status_code=204)

    @app.get("/manifest.json")
    def manifest() -> JSONResponse:
        return JSONResponse(PUBLIC_PWA_MANIFEST)

    @app.get("/sw.js", response_class=PlainTextResponse)
    def service_worker() -> PlainTextResponse:
        return PlainTextResponse(SERVICE_WORKER_JS, media_type="application/javascript")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "mode": "public_showcase", "asset_version": ASSET_VERSION}

    @app.get("/api/public/config")
    def public_config() -> dict[str, Any]:
        return assert_no_forbidden_keys(
            {
                "public_showcase": True,
                "readonly": True,
                "site_title": site_title,
                "language": normalize_language(settings.delivery.language),
                "update_interval_minutes": 30,
                "features": {
                    "overview": True,
                    "holo_4d": True,
                    "briefings": True,
                    "stream": True,
                    "search": True,
                    "entity_timeline": True,
                    "ai_ask": False,
                    "deep_research": False,
                    "mobile_pairing": False,
                    "admin_controls": False,
                },
            }
        )

    @app.get("/api/status")
    def public_status() -> dict[str, Any]:
        _, _, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        pub_sources = {it.source for it, _ in pub_map.values() if it.source}
        pub_briefs = sum(
            1
            for b in store.list_briefings(limit=100)
            if sanitize_public_brief(b, public_item_ids=pub_ids, public_items_by_id=pub_map) is not None
        )
        return assert_no_forbidden_keys(
            {
                "mode": "public_showcase",
                "items": len(pub_map),
                "sources_active": len(pub_sources),
                "briefings": pub_briefs,
            }
        )

    @app.get("/api/lenses")
    def public_lenses() -> list[dict[str, Any]]:
        # Expose ONLY built-in public lenses with match_count computed strictly over approved public items.
        _, _, pub_map = _collect_public_items()
        pub_pairs = list(pub_map.values())
        out: list[dict[str, Any]] = []
        for ln in store.list_lenses():
            if not ln.get("is_builtin"):
                continue
            san = sanitize_public_lens(ln, match_count=0)
            crit = san["criteria"]
            cnt = sum(1 for it, dims in pub_pairs if matches_lens_criteria(it, dims, crit, read_ids=set()))
            san["match_count"] = cnt
            out.append(san)
        return out

    def _safe_public_lens_id(lens_id: str | None) -> str | None:
        if not lens_id:
            return None
        ln = store.get_lens(lens_id)
        if not ln or not ln.get("is_builtin"):
            return None
        return lens_id

    @app.get("/api/analytics/overview")
    def public_overview(
        request: Request,
        scope: str = Query("signal"),
        since_iso: str | None = None,
        until_iso: str | None = None,
        topic: str | None = None,
        source: str | None = None,
        analysis_mode: str | None = None,
        tier: str | None = None,
        hours_ago: int | None = Query(None, ge=1, le=720),
        focus_item_id: str = "",
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        min_score: float | None = Query(None, ge=0.0, le=10.0),
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        lang: str | None = Query(None),
    ) -> dict[str, Any]:
        filter_prof, muted_src_lower, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        eff_scope = _public_scope(scope)
        eff_lang = detect_request_language(
            explicit=lang,
            accept_language=request.headers.get("accept-language"),
            default=settings.delivery.language,
        )
        safe_lid = _safe_public_lens_id(lens_id)
        safe_focus = focus_item_id if focus_item_id in pub_ids else ""
        lens_crit = _build_criteria_from_query(
            store,
            lens_id=safe_lid,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=eff_scope,
            analysis_mode=analysis_mode,
            unread_only=False,
        )
        if lens_crit is not None:
            lens_crit.unread_only = False
            lens_crit.scope = _public_scope(lens_crit.scope)
        pub_view = _PublicStoreView(store, [it for it, _ in pub_map.values()], muted_src_lower)
        raw = build_analytics_overview(
            pub_view,  # type: ignore[arg-type]
            _canonical_public_profile(),
            settings.delivery,
            scope=eff_scope,
            since_iso=since_iso,
            until_iso=until_iso,
            topic=topic,
            source=source,
            analysis_mode=analysis_mode,
            tier=tier,
            unread_only=False,
            hours_ago=hours_ago,
            focus_item_id=safe_focus,
            lens_criteria=lens_crit,
            lang=eff_lang,
        )
        return sanitize_public_overview(
            raw,
            public_item_ids=pub_ids,
            muted_sources_lower=muted_src_lower,
            lang=eff_lang,
        )

    @app.get("/api/analytics/holo")
    def public_holo(
        scope: str = Query("signal"),
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        min_score: float | None = Query(None, ge=0.0, le=10.0),
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        hours_ago: int | None = Query(None, ge=1, le=720),
        analysis_mode: str | None = None,
        limit: int = Query(160, ge=20, le=220),
    ) -> dict[str, Any]:
        filter_prof, muted_src_lower, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        eff_scope = _public_scope(scope)
        safe_lid = _safe_public_lens_id(lens_id)
        lens_crit = _build_criteria_from_query(
            store,
            lens_id=safe_lid,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=eff_scope,
            analysis_mode=analysis_mode,
            unread_only=False,
        )
        if lens_crit is not None:
            lens_crit.unread_only = False
            lens_crit.scope = _public_scope(lens_crit.scope)
        pub_view = _PublicStoreView(store, [it for it, _ in pub_map.values()], muted_src_lower)
        raw = build_holo_scene_data(
            pub_view,  # type: ignore[arg-type]
            _canonical_public_profile(),
            scope=eff_scope,
            criteria=lens_crit,
            max_nodes=limit,
        )
        return sanitize_public_holo(raw, public_item_ids=pub_ids)

    @app.get("/api/items")
    def public_items(
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0, le=2000),
        min_score: float = Query(0.0, ge=0.0, le=10.0),
        tier: str | None = None,
        scope: str = Query("signal"),
        analysis_mode: str | None = None,
        topic: str | None = None,
        source: str | None = None,
        since_iso: str | None = None,
        until_iso: str | None = None,
        hours_ago: int | None = Query(None, ge=1, le=720),
        fold_clusters: bool = Query(False),
        lens_id: str | None = None,
        include_kw: str | None = None,
        exclude_kw: str | None = None,
        tiers: str | None = None,
        topics: str | None = None,
        sources: str | None = None,
        sort: str = Query("score"),
    ) -> Response:
        from datetime import datetime, timedelta, timezone

        _, _, pub_map = _collect_public_items()
        pub_prof = _canonical_public_profile()
        eff_scope = _public_scope(scope)
        safe_lid = _safe_public_lens_id(lens_id)
        lens_crit = _build_criteria_from_query(
            store,
            lens_id=safe_lid,
            include_kw=include_kw,
            exclude_kw=exclude_kw,
            min_score=min_score if min_score > 0 else None,
            tiers=tiers,
            topics=topics,
            sources=sources,
            hours_ago=hours_ago,
            scope=eff_scope,
            analysis_mode=analysis_mode,
            unread_only=False,
        )
        if lens_crit is not None:
            lens_crit.unread_only = False
            lens_crit.scope = _public_scope(lens_crit.scope)

        eff_since = since_iso
        if not eff_since and hours_ago:
            eff_since = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).replace(microsecond=0).isoformat()

        cluster_members: dict[str, list[Item]] = {}
        eligible_pairs: list[tuple[Item, dict[str, Any]]] = []
        for it, dims in pub_map.values():
            ck = it.cluster_id or it.item_id
            cluster_members.setdefault(ck, []).append(it)
            if not _matches_filters(
                it,
                dims,
                scope=eff_scope,
                analysis_mode=analysis_mode,
                tier=tier,
                topic=topic,
                source=source,
                since_iso=eff_since,
                until_iso=until_iso,
                unread_only=False,
                read_ids=set(),
            ):
                continue
            if min_score and float(it.score or 0.0) < min_score:
                continue
            if lens_crit is not None and not matches_lens_criteria(it, dims, lens_crit, read_ids=set()):
                continue
            eligible_pairs.append((it, dims))

        if sort == "newest":
            eligible_pairs.sort(key=lambda pair: (pair[0].published_at or pair[0].collected_at, float(pair[0].score or 0.0)), reverse=True)
        elif sort == "collected":
            eligible_pairs.sort(key=lambda pair: (pair[0].collected_at, float(pair[0].score or 0.0)), reverse=True)
        else:
            eligible_pairs.sort(key=lambda pair: (float(pair[0].score or 0.0), pair[0].collected_at), reverse=True)

        if fold_clusters:
            folded: list[tuple[Item, dict[str, Any]]] = []
            seen_ck: set[str] = set()
            for it, dims in eligible_pairs:
                ck = it.cluster_id or it.item_id
                if ck in seen_ck:
                    continue
                seen_ck.add(ck)
                folded.append((it, dims))
            eligible_pairs = folded

        total_matched = len(eligible_pairs)
        page = eligible_pairs[offset : offset + limit]
        payload: list[dict[str, Any]] = []
        for it, dims in page:
            ck = it.cluster_id or it.item_id
            members = cluster_members.get(ck) or [it]
            c_srcs = list(dict.fromkeys(m.source for m in members if m.source))[:4]
            raw_sum = serialize_item_summary(
                it,
                dims,
                include_body=False,
                is_read=False,
                profile=pub_prof,
                cluster_size=len(members),
                cluster_sources=c_srcs,
            )
            payload.append(sanitize_public_item_summary(raw_sum))
        assert_no_forbidden_keys(payload)
        return JSONResponse(payload, headers={"X-Total-Count": str(total_matched)})

    @app.get("/api/items/{item_id}")
    def public_item_detail(item_id: str) -> dict[str, Any]:
        filter_prof, _, blocked_tags = _analytics_filter_profile()
        pub_prof = _canonical_public_profile()
        item = store.get_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Item not found")
        dims = classify_item_dimensions(item, [])
        if not _is_public_item(item, dims, filter_prof):
            raise HTTPException(status_code=404, detail="Item not found")
        clean_item = _scrub_item_private_tags(item, blocked_tags)
        raw_siblings = store.list_cluster_siblings(item.cluster_id, exclude_item_id=item.item_id, limit=6)
        pub_siblings: list[tuple[Item, dict[str, Any]]] = []
        for sib in raw_siblings:
            sdims = classify_item_dimensions(sib, [])
            if _is_public_item(sib, sdims, filter_prof):
                pub_siblings.append((_scrub_item_private_tags(sib, blocked_tags), sdims))
        return sanitize_public_item_detail(clean_item, dims, pub_siblings, pub_prof, blocked_tags=blocked_tags)

    @app.get("/api/search")
    async def public_search(
        q: str = Query(..., min_length=1, max_length=120),
        scope: str = Query("signal"),
        limit: int = Query(30, ge=1, le=100),
    ) -> list[dict[str, Any]]:
        eff_scope = _public_scope(scope)
        capped_limit = min(limit, 50)
        async with _search_sem:
            def _run() -> list[dict[str, Any]]:
                filter_prof, _, blocked_tags = _analytics_filter_profile()
                pub_prof = _canonical_public_profile()
                found = store.search_public_items(q, limit=capped_limit)
                out: list[dict[str, Any]] = []
                for it in found:
                    dims = classify_item_dimensions(it, [])
                    if not _is_public_item(it, dims, filter_prof):
                        continue
                    if not _matches_filters(it, dims, scope=eff_scope):
                        continue
                    clean_it = _scrub_item_private_tags(it, blocked_tags)
                    raw_sum = serialize_item_summary(clean_it, dims, include_body=False, is_read=False, profile=pub_prof)
                    out.append(sanitize_public_item_summary(raw_sum, blocked_tags=blocked_tags))
                    if len(out) >= capped_limit:
                        break
                return assert_no_forbidden_keys(out)

            return await asyncio.to_thread(_run)

    @app.get("/api/briefs")
    def public_briefs(
        kind: str | None = None,
        lang: str | None = Query(None),
        limit: int = Query(20, ge=1, le=40),
    ) -> list[dict[str, Any]]:
        _, _, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        eff_filter = normalize_language(lang) if (lang and lang.strip()) else None
        # Fetch a generous scan window before post-filtering so private-only briefings never starve public ones
        scan_limit = max(limit * 5, 200)
        out: list[dict[str, Any]] = []
        for b in store.list_briefings(kind=kind, language=eff_filter, limit=scan_limit):
            san = sanitize_public_brief(b, public_item_ids=pub_ids, public_items_by_id=pub_map)
            if san is not None:
                out.append(san)
                if len(out) >= limit:
                    break
        return out

    @app.get("/api/briefs/today")
    def public_today_brief(request: Request, lang: str | None = Query(None)) -> dict[str, Any]:
        """Pure read-only lookup for latest pre-generated public daily briefing. NEVER invokes LLM or writes disk."""
        _, _, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        eff_lang = detect_request_language(
            explicit=lang,
            accept_language=request.headers.get("accept-language"),
            default=settings.delivery.language,
        )
        candidates = store.list_briefings(kind="daily", language=eff_lang, limit=60)
        for cand in candidates:
            san = sanitize_public_brief(cand, public_item_ids=pub_ids, public_items_by_id=pub_map)
            if san is not None:
                return san
        # Fallback to any language daily briefing if none survived in preferred language
        for cand in store.list_briefings(kind="daily", limit=60):
            san = sanitize_public_brief(cand, public_item_ids=pub_ids, public_items_by_id=pub_map)
            if san is not None:
                return san
        return {"empty": True, "language": eff_lang, "brief_id": "", "title": "", "sections": [], "item_ids": []}

    @app.get("/api/entities/timeline")
    def public_entity_timeline(
        entity: str = Query("openai", min_length=1, max_length=120),
        days: int = Query(30, ge=1, le=90),
    ) -> dict[str, Any]:
        _, muted_src_lower, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        pub_view = _PublicStoreView(store, [it for it, _ in pub_map.values()], muted_src_lower)
        raw = build_entity_timeline(pub_view, entity, days=days)  # type: ignore[arg-type]
        return sanitize_public_timeline(raw, public_item_ids=pub_ids)

    @app.get("/api/clusters")
    def public_clusters(limit: int = Query(30, ge=1, le=80)) -> list[dict[str, Any]]:
        """Derive public clusters STRICTLY from approved public items (never exposing raw event_clusters rows)."""
        _, _, pub_map = _collect_public_items()
        grouped: dict[str, list[tuple[Item, dict[str, Any]]]] = defaultdict(list)
        for it, dims in pub_map.values():
            cid = (it.cluster_id or "").strip()
            if cid:
                grouped[cid].append((it, dims))

        out: list[dict[str, Any]] = []
        for cid, members in grouped.items():
            members.sort(key=lambda pair: (float(pair[0].score or 0.0), pair[0].collected_at), reverse=True)
            rep, rep_dims = members[0]
            rep_san = sanitize_public_item_summary(serialize_item_summary(rep, rep_dims, include_body=False, is_read=False))
            all_tags: list[str] = []
            seen_tags: set[str] = set()
            timestamps: list[str] = []
            for m, _ in members:
                if m.collected_at:
                    timestamps.append(m.collected_at)
                for tg in m.tags:
                    if tg and tg not in seen_tags:
                        seen_tags.add(tg)
                        all_tags.append(tg)
            out.append(
                {
                    "cluster_id": cid,
                    "title": rep_san["chinese_title"] or rep_san["title"],
                    "summary": rep_san["summary_zh"][:400],
                    "item_count": len(members),
                    "max_score": rep_san["score"],
                    "tags": all_tags[:8],
                    "first_seen_at": min(timestamps) if timestamps else "",
                    "last_seen_at": max(timestamps) if timestamps else "",
                }
            )
        out.sort(key=lambda c: (c["max_score"], c["last_seen_at"]), reverse=True)
        return assert_no_forbidden_keys(out[:limit])

    def _safe_intel_portal_url(raw_val: str | None) -> str:
        from urllib.parse import urlsplit

        default_url = "https://aurelisapi.com/intel"
        candidate = (raw_val or "").strip().rstrip("/")
        if not candidate:
            return default_url
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme != "https"
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or not (host == "aurelisapi.com" or host.endswith(".aurelisapi.com"))
        ):
            return default_url
        return candidate

    raw_intel_portal = _safe_intel_portal_url(os.getenv("ARGUS_INTEL_PORTAL_URL"))

    @app.api_route("/intel", methods=["GET", "HEAD"])
    def public_intel_redirect() -> RedirectResponse:
        return RedirectResponse(url=raw_intel_portal, status_code=302, headers={"Cache-Control": "no-store"})

    @app.api_route("/intel/onboarding", methods=["GET", "HEAD"])
    def public_intel_onboarding_redirect() -> RedirectResponse:
        return RedirectResponse(
            url=f"{raw_intel_portal}/onboarding",
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )

    return app
