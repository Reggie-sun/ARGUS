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
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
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
from .models import Item, UserProfile
from .security import harden_process
from .store import Store
from .web import ASSET_VERSION, CSP_POLICY, SERVICE_WORKER_JS, STATIC_DIR, _build_criteria_from_query

PUBLIC_ALLOWED_ITEM_KINDS = frozenset({"signal", "discovery", "diff"})

PUBLIC_PWA_MANIFEST = {
    "name": "ARGUS 全球 AI 情报态势台",
    "short_name": "ARGUS",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#0B0F17",
    "theme_color": "#0B0F17",
    "description": "全球开源与 AI 行业情报公开只读态势展示台：4D 全景星盘、可追溯摘要与每日简报",
    "icons": [
        {"src": "/static/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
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
    }
)

_PRIVATE_SANKEY_TOKENS = ("obsidian", "ntfy", "死信", "外部推送", "免打扰", "限流", "归档", "待重试", "已投递")
_PRIVATE_REASON_TOKENS = ("反馈", "偏好", "feedback", "bias")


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


def sanitize_public_item_summary(raw: dict[str, Any]) -> dict[str, Any]:
    """Explicit allowlist DTO for public item cards, lists, timeline events, and cluster siblings."""
    out: dict[str, Any] = {
        "item_id": str(raw.get("item_id") or ""),
        "title": str(raw.get("title") or ""),
        "chinese_title": str(raw.get("chinese_title") or raw.get("title") or ""),
        "english_title": str(raw.get("english_title") or ""),
        "why_it_matters": str(raw.get("why_it_matters") or "")[:400],
        "summary_zh": str(raw.get("summary_zh") or "")[:600],
        "summary_en": str(raw.get("summary_en") or "")[:600],
        "output_language": str(raw.get("output_language") or "zh-CN"),
        "source": str(raw.get("source") or ""),
        "source_type": str(raw.get("source_type") or ""),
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
        "tags": [str(t) for t in (raw.get("tags") or [])[:10] if str(t).strip()],
        "item_kind": str(raw.get("item_kind") or "signal"),
        "analysis_mode": str(raw.get("analysis_mode") or "fallback"),
        "evidence_status": str(raw.get("evidence_status") or "primary_only"),
        "credibility": (
            round(float(raw["credibility"]), 3)
            if isinstance(raw.get("credibility"), (int, float)) and not isinstance(raw.get("credibility"), bool)
            else None
        ),
        "timeliness": str(raw.get("timeliness") or ""),
        "action_items": [str(a)[:240] for a in (raw.get("action_items") or [])[:4] if str(a).strip()],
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
    return {
        "chinese_title": str(a.get("chinese_title") or ""),
        "english_title": str(a.get("english_title") or ""),
        "summary_zh": str(a.get("summary_zh") or "")[:900],
        "summary_en": str(a.get("summary_en") or "")[:900],
        "why_it_matters": str(a.get("why_it_matters") or "")[:500],
        "output_language": str(a.get("output_language") or "zh-CN"),
        "timeliness": str(a.get("timeliness") or ""),
        "facts": facts_out,
        "inferences": [str(x)[:300] for x in (a.get("inferences") or [])[:8] if str(x).strip()],
        "rumors": [str(x)[:300] for x in (a.get("rumors") or [])[:8] if str(x).strip()],
        "model_judgment": str(a.get("model_judgment") or "")[:600],
        "action_items": [str(x)[:240] for x in (a.get("action_items") or [])[:6] if str(x).strip()],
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
    out = sanitize_public_item_summary(base_summary)
    out["analysis"] = _sanitize_public_analysis(item.analysis)
    out["evidence_audit"] = _sanitize_public_evidence_audit(dims.get("evidence_audit"))
    out["cluster_siblings"] = [
        sanitize_public_item_summary(serialize_item_summary(sib, sdims, include_body=False, is_read=False))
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

    result = {
        "public_showcase": True,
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
                "action_items": [str(a)[:200] for a in (n.get("action_items") or [])[:4] if str(a).strip()],
                "facts_preview": [str(f)[:160] for f in (n.get("facts_preview") or [])[:2] if str(f).strip()],
                "model_judgment": str(n.get("model_judgment") or "")[:200],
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


def _compose_public_brief_markdown(title: str, sections: list[dict[str, Any]]) -> str:
    """Synthesize safe public markdown strictly from filtered public section items (never pass raw markdown)."""
    lines: list[str] = [f"# {title}".strip()]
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
            sections_out.append(
                {
                    "id": str(sec.get("id") or ""),
                    "title": str(sec.get("title") or ""),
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

    title = str(raw.get("title") or "")[:200]
    return assert_no_forbidden_keys(
        {
            "brief_id": str(raw.get("brief_id") or ""),
            "kind": str(raw.get("kind") or "daily"),
            "window_key": str(raw.get("window_key") or ""),
            "title": title,
            "language": str(raw.get("language") or "zh-CN"),
            "created_at": str(raw.get("created_at") or ""),
            "item_ids": surviving_ids[:80],
            "sections": sections_out,
            "markdown": _compose_public_brief_markdown(title, sections_out),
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

    return assert_no_forbidden_keys(
        {
            "entity": str(raw.get("entity") or ""),
            "query": str(raw.get("query") or ""),
            "terms": [str(t) for t in (raw.get("terms") or [])[:12]],
            "days": int(raw.get("days") or 30),
            "total_events": len(events_out),
            "distinct_sources": len(sources_seen),
            "p0_count": p0_count,
            "p1_count": p1_count,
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
    search_rate_limit_per_min: int = 24,
    global_rate_limit_per_min: int = 180,
    max_concurrent_searches: int = 6,
) -> FastAPI:
    """Create the standalone public read-only showcase FastAPI application."""
    harden_process()
    eff_proxy_mode = (proxy_mode or ("nginx" if trust_proxy_headers else "none")).strip().lower()
    if eff_proxy_mode not in {"none", "nginx", "cloudflare"}:
        raise ValueError(f"Unsupported proxy_mode: {eff_proxy_mode!r}")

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

    def _canonical_public_profile() -> UserProfile:
        """Fixed canonical public topics; never reflects admin's custom topics/weights."""
        return UserProfile(profile_name="argus-public-showcase", topics=default_profile_topics())

    def _analytics_filter_profile() -> tuple[UserProfile, set[str]]:
        """Fixed public topics + admin's internal mute deny list (solely for hiding excluded items)."""
        admin_prof = store.load_profile(settings.profile.profile_name)
        m_src = list(admin_prof.muted_sources) if admin_prof else []
        m_kw = list(admin_prof.muted_keywords) if admin_prof else []
        prof = UserProfile(
            profile_name="argus-public-showcase",
            topics=default_profile_topics(),
            muted_sources=m_src,
            muted_keywords=m_kw,
        )
        return prof, {s.strip().lower() for s in m_src if s.strip()}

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
        filter_prof, muted_src_lower = _analytics_filter_profile()
        pub_map: dict[str, tuple[Item, dict[str, Any]]] = {}
        for it in store.all_items():
            dims = classify_item_dimensions(it, [])
            if _is_public_item(it, dims, filter_prof):
                pub_map[it.item_id] = (it, dims)
        return filter_prof, muted_src_lower, pub_map

    @app.middleware("http")
    async def public_readonly_security_middleware(request: Request, call_next) -> Response:
        path = request.url.path
        if request.method not in {"GET", "HEAD"}:
            response: Response = JSONResponse(
                {"detail": "Method Not Allowed: public showcase is strictly read-only"},
                status_code=405,
            )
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
            elif path.startswith("/api/"):
                response.headers["Cache-Control"] = "public, max-age=60, stale-while-revalidate=180"
                response.headers["Vary"] = "Accept-Language, Accept-Encoding"
            elif path in {"/", "/manifest.json", "/sw.js"}:
                response.headers["Cache-Control"] = "public, max-age=60"
        else:
            response.headers["Cache-Control"] = "no-store"
        return response

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index() -> Response:
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=500, detail="Frontend assets missing")
        html = index_file.read_text(encoding="utf-8")
        marker = '<meta name="argus-mode" content="public-showcase" />'
        if marker not in html and "</head>" in html:
            html = html.replace("</head>", f"  {marker}\n</head>", 1)
        if "<body>" in html:
            html = html.replace("<body>", '<body class="is-public-showcase">', 1)
        return HTMLResponse(content=html)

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
    ) -> dict[str, Any]:
        filter_prof, muted_src_lower, pub_map = _collect_public_items()
        pub_ids = set(pub_map.keys())
        eff_scope = _public_scope(scope)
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
        )
        return sanitize_public_overview(raw, public_item_ids=pub_ids, muted_sources_lower=muted_src_lower)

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
        filter_prof, _ = _analytics_filter_profile()
        pub_prof = _canonical_public_profile()
        item = store.get_item(item_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Item not found")
        dims = classify_item_dimensions(item, [])
        if not _is_public_item(item, dims, filter_prof):
            raise HTTPException(status_code=404, detail="Item not found")
        raw_siblings = store.list_cluster_siblings(item.cluster_id, exclude_item_id=item.item_id, limit=6)
        pub_siblings: list[tuple[Item, dict[str, Any]]] = []
        for sib in raw_siblings:
            sdims = classify_item_dimensions(sib, [])
            if _is_public_item(sib, sdims, filter_prof):
                pub_siblings.append((sib, sdims))
        return sanitize_public_item_detail(item, dims, pub_siblings, pub_prof)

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
                filter_prof, _ = _analytics_filter_profile()
                pub_prof = _canonical_public_profile()
                found = store.search_public_items(q, limit=capped_limit)
                out: list[dict[str, Any]] = []
                for it in found:
                    dims = classify_item_dimensions(it, [])
                    if not _is_public_item(it, dims, filter_prof):
                        continue
                    if not _matches_filters(it, dims, scope=eff_scope):
                        continue
                    raw_sum = serialize_item_summary(it, dims, include_body=False, is_read=False, profile=pub_prof)
                    out.append(sanitize_public_item_summary(raw_sum))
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

    return app
