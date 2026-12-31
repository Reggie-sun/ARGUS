"""Real-data intelligence analytics & 5-dimension classification engine for ARGUS.

All aggregations execute over the full SQLite corpus (no 500-row truncation)
and strictly separate five orthogonal dimensions:
1. Business Class (`item_kind`): signal | discovery | baseline | diff | legacy
2. Analysis Mode (`analysis_mode`): llm | fallback | legacy
3. Priority Tier (`priority_tier`): P0 | P1 | P2
4. Evidence Status (`evidence_status`): complete | primary_only | partial | source_only
5. Delivery Status (`delivery_status`): sent | suppressed_rate_limit | suppressed_dnd | retry_wait | pending | dead_letter | none
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

from .i18n import normalize_language
from .intelligence import (
    build_match_reasons,
    compute_synthesis_cache_key,
    synthesize_overall_judgment_and_trends,
)
from .models import DeliveryPolicy, Item, LensCriteria, UserProfile, utc_now
from .security import UnsafeURLError, validate_http_url_syntax
from .store import Store

_DELIVERY_PRECEDENCE = (
    "sent",
    "suppressed_rate_limit",
    "suppressed_dnd",
    "retry_wait",
    "pending",
    "leased",
    "dead_letter",
)


def is_safe_http_url(url: str) -> bool:
    """Strict external HTTP/HTTPS URL check rejecting embedded userinfo, bad ports, and local/private literals."""
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        validate_http_url_syntax(raw, allow_localhost_ports=None)
        return True
    except UnsafeURLError:
        return False


def resolve_evidence_audit(item: Item) -> dict[str, Any]:
    """Audit fact source_ids against persisted evidence_sources without fabricating missing URLs.

    An item only earns `complete` when it has >=1 cited source_id AND every cited source_id
    maps to an explicit evidence_sources entry with a strictly validated safe HTTP/HTTPS URL.
    Empty/invalid URLs in evidence_sources are flagged as `invalid_url` and demote to `partial`.
    """
    analysis = item.analysis if isinstance(item.analysis, dict) else {}
    mode = str(analysis.get("analysis_mode") or "").strip().lower() or "legacy"

    raw_map = analysis.get("evidence_sources")
    if not isinstance(raw_map, dict) or not raw_map:
        meta_map = item.metadata.get("evidence_sources") if isinstance(item.metadata, dict) else None
        raw_map = meta_map if isinstance(meta_map, dict) else {}

    facts = analysis.get("facts") if isinstance(analysis.get("facts"), list) else []

    cited_ids: list[str] = []
    for fact in facts:
        if isinstance(fact, dict):
            for sid in fact.get("source_ids") or []:
                s = str(sid).strip()
                if s and s not in cited_ids:
                    cited_ids.append(s)

    resolved: dict[str, dict[str, Any]] = {}
    missing_ids: list[str] = []
    invalid_url_ids: list[str] = []
    unreferenced_ids: list[str] = []

    for sid, meta in sorted(raw_map.items()):
        sid_s = str(sid).strip()
        if not sid_s or not isinstance(meta, dict):
            continue
        url = str(meta.get("url") or "").strip()
        safe = is_safe_http_url(url)
        if not safe:
            invalid_url_ids.append(sid_s)
        if sid_s not in cited_ids:
            unreferenced_ids.append(sid_s)
        resolved[sid_s] = {
            "id": sid_s,
            "source": str(meta.get("source") or item.source),
            "title": str(meta.get("title") or item.title) if safe else "证据源链接缺失或不符合安全外链规范",
            "url": url if safe else "",
            "status": "mapped" if safe else "invalid_url",
        }

    for sid in cited_ids:
        if sid in resolved:
            if resolved[sid]["status"] != "mapped":
                missing_ids.append(sid)
            continue
        if sid == "S1" and is_safe_http_url(item.url):
            resolved["S1"] = {
                "id": "S1",
                "source": item.source,
                "title": item.title,
                "url": item.url,
                "status": "primary_item",
            }
        else:
            missing_ids.append(sid)
            resolved[sid] = {
                "id": sid,
                "source": "",
                "title": "历史记录未保存该证据源映射（为防编造不补推链接）",
                "url": "",
                "status": "missing",
            }

    all_cited_explicitly_mapped = bool(cited_ids) and all(
        sid in resolved and resolved[sid]["status"] == "mapped" for sid in cited_ids
    )

    if mode != "llm":
        evidence_status = "source_only"
    elif missing_ids or not cited_ids:
        evidence_status = "partial"
    elif all_cited_explicitly_mapped:
        evidence_status = "complete"
    else:
        evidence_status = "primary_only"

    return {
        "evidence_status": evidence_status,
        "has_explicit_map": bool(raw_map),
        "cited_ids": cited_ids,
        "missing_ids": missing_ids,
        "invalid_url_ids": invalid_url_ids,
        "unreferenced_ids": unreferenced_ids,
        "resolved_sources": resolved,
    }


def classify_item_dimensions(
    item: Item,
    delivery_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compute the 5 orthogonal semantic dimensions for an item."""
    analysis = item.analysis if isinstance(item.analysis, dict) else {}
    raw_mode = str(analysis.get("analysis_mode") or "").strip().lower()
    analysis_mode = raw_mode if raw_mode in {"llm", "fallback"} else "legacy"

    if analysis_mode == "legacy":
        item_kind = "legacy"
    elif item.source_type in {"hunter_github", "hunter_web"}:
        item_kind = "discovery"
    elif item.source_type == "webpage_watch":
        change_type = str((item.metadata or {}).get("change_type") or "").strip().lower()
        item_kind = "diff" if change_type == "diff" else "baseline"
    else:
        item_kind = "signal"

    ev = resolve_evidence_audit(item)

    recs = delivery_records or []
    archive_channels = {"obsidian", "obsidian_brief"}
    ext_recs = [r for r in recs if str(r.get("channel") or "") not in archive_channels]
    arch_recs = [r for r in recs if str(r.get("channel") or "") in archive_channels]

    ext_status_set = {str(r.get("status") or "") for r in ext_recs}
    delivery_status = "none"
    for cand in _DELIVERY_PRECEDENCE:
        if cand in ext_status_set:
            delivery_status = cand
            break
    if delivery_status == "none":
        arch_status_set = {str(r.get("status") or "") for r in arch_recs}
        if "sent" in arch_status_set:
            delivery_status = "archived"
        elif "dead_letter" in arch_status_set:
            delivery_status = "dead_letter"
        elif "retry_wait" in arch_status_set:
            delivery_status = "retry_wait"
        elif "pending" in arch_status_set:
            delivery_status = "pending"
    channels = sorted({str(r.get("channel") or "") for r in recs if r.get("channel")})
    sent_channels = sorted({str(r.get("channel") or "") for r in recs if r.get("status") == "sent" and r.get("channel")})

    cred_raw = analysis.get("source_credibility")
    credibility = float(cred_raw) if isinstance(cred_raw, (int, float)) and not isinstance(cred_raw, bool) else None

    return {
        "item_kind": item_kind,
        "analysis_mode": analysis_mode,
        "priority_tier": item.priority_tier or "P2",
        "evidence_status": ev["evidence_status"],
        "evidence_audit": ev,
        "delivery_status": delivery_status,
        "delivery_channels": channels,
        "sent_channels": sent_channels,
        "credibility": credibility,
    }


def _is_item_muted_by_profile(item: Item, profile: UserProfile | None) -> tuple[bool, bool]:
    """Return (is_muted_source, is_muted_keyword) for an item against the active UserProfile."""
    if profile is None:
        return False, False
    src_l = (item.source or "").strip().lower()
    muted_src = any(ms.strip().lower() == src_l for ms in profile.muted_sources if ms.strip())
    muted_kw = False
    if profile.muted_keywords:
        an = item.analysis if isinstance(item.analysis, dict) else {}
        hay = (
            f"{item.title} {an.get('chinese_title', '')} {an.get('english_title', '')} "
            f"{str(an.get('summary_zh', ''))[:320]} {item.content[:400]}"
        ).lower()
        muted_kw = any(mk.strip().lower() in hay for mk in profile.muted_keywords if mk.strip())
    return muted_src, muted_kw


def serialize_item_summary(
    item: Item,
    dims: dict[str, Any],
    *,
    include_body: bool = False,
    is_read: bool = False,
    profile: UserProfile | None = None,
    cluster_size: int = 1,
    cluster_sources: list[str] | None = None,
    cluster_updated_at: str = "",
) -> dict[str, Any]:
    """Compact summary representation for dashboards/streams; full detail loaded on demand."""
    analysis = item.analysis if isinstance(item.analysis, dict) else {}
    muted_src, muted_kw = _is_item_muted_by_profile(item, profile)
    reasons = build_match_reasons(
        item,
        profile,
        cluster_size=cluster_size,
        cluster_sources=cluster_sources,
    )
    raw_meta = item.metadata if isinstance(item.metadata, dict) else {}
    gh_stream = str(raw_meta.get("github_stream") or "").strip().lower()
    if not gh_stream:
        if item.source_type == "horizon_github_commit":
            gh_stream = "commit"
        elif item.source_type == "horizon_github_release":
            gh_stream = "release"
    gh_repo = str(raw_meta.get("repo") or "").strip() if gh_stream else ""
    gh_branch = str(raw_meta.get("branch") or "").strip() if gh_stream == "commit" else ""
    gh_ref = (
        str(raw_meta.get("short_sha") or "").strip()
        if gh_stream == "commit"
        else (str(raw_meta.get("tag") or "").strip() if gh_stream == "release" else "")
    )
    tracked_commits_raw = raw_meta.get("tracked_commits_since_prev_release")
    tracked_commits = [c for c in tracked_commits_raw if isinstance(c, dict)][:8] if isinstance(tracked_commits_raw, list) else []

    is_pre = bool(raw_meta.get("is_prerelease", False))
    release_avail = bool(raw_meta.get("release_available", gh_stream == "release"))
    upgrade_ready = bool(raw_meta.get("upgrade_ready", gh_stream == "release" and not is_pre))
    if gh_stream == "release" and is_pre:
        upgrade_ready = False

    out: dict[str, Any] = {
        "item_id": item.item_id,
        "title": item.title,
        "chinese_title": str(analysis.get("chinese_title") or item.title),
        "english_title": str(analysis.get("english_title") or ""),
        "why_it_matters": str(analysis.get("why_it_matters") or ""),
        "summary_zh": str(analysis.get("summary_zh") or (item.summary[:320] if item.summary else item.content[:260])),
        "summary_en": str(analysis.get("summary_en") or ""),
        "output_language": str(analysis.get("output_language") or "zh-CN"),
        "source": item.source,
        "source_type": item.source_type,
        "github_stream": gh_stream,
        "github_repo": gh_repo,
        "github_branch": gh_branch,
        "github_ref": gh_ref,
        "release_available": release_avail,
        "upgrade_ready": upgrade_ready,
        "is_prerelease": is_pre,
        "tracked_commits": tracked_commits,
        "url": item.url if is_safe_http_url(item.url) else "",
        "published_at": item.published_at,
        "collected_at": item.collected_at,
        "score": round(float(item.score or 0.0), 2),
        "priority_tier": dims["priority_tier"],
        "cluster_id": item.cluster_id,
        "cluster_size": max(1, int(cluster_size)),
        "cluster_sources": list(cluster_sources or ([item.source] if item.source else []))[:4],
        "cluster_updated_at": cluster_updated_at or item.published_at or item.collected_at,
        "match_reasons": reasons,
        "is_muted_source": muted_src,
        "is_muted_keyword": muted_kw,
        "tags": list(item.tags),
        "item_kind": dims["item_kind"],
        "analysis_mode": dims["analysis_mode"],
        "evidence_status": dims["evidence_status"],
        "missing_evidence_ids": dims["evidence_audit"]["missing_ids"],
        "delivery_status": dims["delivery_status"],
        "delivery_channels": dims["delivery_channels"],
        "sent_channels": dims["sent_channels"],
        "credibility": dims["credibility"],
        "timeliness": str(analysis.get("timeliness") or ""),
        "action_items": list(analysis.get("action_items") or [])[:4],
        "fact_count": len(analysis.get("facts") or []) if isinstance(analysis.get("facts"), list) else 0,
        "rumor_count": len(analysis.get("rumors") or []) if isinstance(analysis.get("rumors"), list) else 0,
        "is_read": bool(is_read),
        "has_comments": "[Community Comments]" in (item.content or ""),
        "content_len": len(item.content or ""),
    }
    if include_body:
        out["content"] = item.content
        out["summary"] = item.summary
        out["metadata"] = item.metadata
        out["analysis"] = analysis
        out["evidence_audit"] = dims["evidence_audit"]
    return out


def _matches_scope(item_kind: str, scope: str) -> bool:
    s = (scope or "signal").strip().lower()
    if s == "all":
        return True
    if s == "active":
        return item_kind in {"signal", "discovery", "baseline", "diff"}
    if s == "signal_discovery":
        return item_kind in {"signal", "discovery", "diff"}
    if s in {"signal", "discovery", "baseline", "diff", "legacy"}:
        return item_kind == s
    return item_kind == "signal"


def _matches_filters(
    item: Item,
    dims: dict[str, Any],
    *,
    scope: str = "all",
    analysis_mode: str | None = None,
    tier: str | None = None,
    topic: str | None = None,
    source: str | None = None,
    source_type: str | None = None,
    evidence_status: str | None = None,
    delivery_status: str | None = None,
    since_iso: str | None = None,
    until_iso: str | None = None,
    unread_only: bool = False,
    read_ids: set[str] | None = None,
) -> bool:
    if not _matches_scope(dims["item_kind"], scope):
        return False
    if unread_only and read_ids is not None and item.item_id in read_ids:
        return False
    if analysis_mode and dims["analysis_mode"] != analysis_mode:
        return False
    if tier and dims["priority_tier"] != tier:
        return False
    if source and item.source != source:
        return False
    if source_type and item.source_type != source_type:
        return False
    if evidence_status and dims["evidence_status"] != evidence_status:
        return False
    if delivery_status and dims["delivery_status"] != delivery_status:
        return False
    if topic:
        t_low = topic.strip().lower()
        item_tags = {t.lower() for t in item.tags}
        if t_low not in item_tags:
            return False
    if since_iso and item.collected_at < since_iso:
        return False
    if until_iso and item.collected_at > until_iso:
        return False
    return True


def _parse_iso_hour(raw: str) -> str:
    if not raw or len(raw) < 13:
        return ""
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2})", raw.strip())
    if not m:
        return ""
    return f"{m.group(1)}T{m.group(2)}:00Z"


def _build_profile_coverage(
    items_with_dims: list[tuple[Item, dict[str, Any]]],
    profile: UserProfile,
) -> list[dict[str, Any]]:
    """Compute honest coverage matrix for every enabled profile direction over regular signals (+ diffs)."""
    # Use regular signals + webpage diffs (exclude legacy noise, hunter discovery candidates, and baseline snapshots)
    corpus = [(it, d) for it, d in items_with_dims if d["item_kind"] in {"signal", "diff"}]
    max_hits = 1
    rows: list[dict[str, Any]] = []

    for topic in sorted(profile.topics, key=lambda t: (-t.weight, t.id)):
        if not topic.enabled:
            continue
        t_id_low = topic.id.lower()
        t_kws = [k.strip().lower() for k in topic.keywords if k.strip()]

        matched: list[tuple[Item, dict[str, Any]]] = []
        for it, d in corpus:
            tags_low = {t.lower() for t in it.tags}
            if t_id_low in tags_low:
                matched.append((it, d))
                continue
            # Check bilingual keyword match across raw title, bilingual titles/summaries, and why_it_matters
            an = it.analysis if isinstance(it.analysis, dict) else {}
            probe_l = (
                f"{it.title} {an.get('chinese_title', '')} {an.get('english_title', '')} "
                f"{str(an.get('summary_zh', ''))[:260]} {str(an.get('summary_en', ''))[:260]} "
                f"{str(an.get('why_it_matters', ''))[:220]}"
            ).lower()
            if any(kw in probe_l for kw in t_kws):
                matched.append((it, d))

        signal_hits = len(matched)
        llm_hits = sum(1 for _, d in matched if d["analysis_mode"] == "llm")
        p0_p1_hits = sum(1 for _, d in matched if d["priority_tier"] in {"P0", "P1"})
        distinct_srcs = sorted({it.source for it, _ in matched})
        avg_score = round(sum(it.score for it, _ in matched) / signal_hits, 2) if signal_hits else 0.0
        top_item = max(matched, key=lambda pair: pair[0].score)[0] if matched else None
        max_hits = max(max_hits, signal_hits)

        if signal_hits == 0:
            gap_status = "blind_spot"
            gap_label = "当前窗口 0 命中（待补充信源）"
        elif llm_hits == 0:
            gap_status = "unverified"
            gap_label = f"已命中 {signal_hits} 条，尚无 LLM 精析"
        elif len(distinct_srcs) <= 1 and topic.weight >= 1.4:
            gap_status = "thin_source"
            gap_label = "高权重方向仅 1 个信源覆盖"
        else:
            gap_status = "healthy"
            gap_label = f"{len(distinct_srcs)} 个信源覆盖"

        rows.append(
            {
                "id": topic.id,
                "name": topic.name,
                "weight": round(float(topic.weight), 2),
                "keywords": list(topic.keywords),
                "signal_hits": signal_hits,
                "llm_hits": llm_hits,
                "p0_p1_hits": p0_p1_hits,
                "distinct_sources": len(distinct_srcs),
                "source_names": distinct_srcs[:6],
                "avg_score": avg_score,
                "top_item_id": top_item.item_id if top_item else "",
                "gap_status": gap_status,
                "gap_label": gap_label,
            }
        )

    for row in rows:
        row["weight_pct"] = round((row["weight"] / 3.0) * 100, 1)
        row["coverage_pct"] = round((row["signal_hits"] / max_hits) * 100, 1) if row["signal_hits"] else 0.0
    return rows


def _build_sankey(
    all_pairs: list[tuple[Item, dict[str, Any]]],
    reconciliation: dict[str, dict[str, int]],
) -> dict[str, Any]:
    """Strictly item-conserving processing pipeline Sankey + full-table Outbox reconciliation."""
    total = len(all_pairs)
    legacy_n = sum(1 for _, d in all_pairs if d["analysis_mode"] == "legacy")
    structured = [(it, d) for it, d in all_pairs if d["analysis_mode"] != "legacy"]
    struct_n = len(structured)

    llm_pairs = [(it, d) for it, d in structured if d["analysis_mode"] == "llm"]
    fb_pairs = [(it, d) for it, d in structured if d["analysis_mode"] == "fallback"]

    links: list[dict[str, Any]] = []
    nodes_seen: list[str] = []

    def _add_link(src: str, tgt: str, val: int) -> None:
        if val <= 0:
            return
        if src not in nodes_seen:
            nodes_seen.append(src)
        if tgt not in nodes_seen:
            nodes_seen.append(tgt)
        links.append({"source": src, "target": tgt, "value": val})

    n_struct = f"结构化分析 ({struct_n})"
    n_llm = f"LLM 精析 ({len(llm_pairs)})"
    n_fb = f"规则初筛 ({len(fb_pairs)})"

    _add_link(n_struct, n_llm, len(llm_pairs))
    _add_link(n_struct, n_fb, len(fb_pairs))

    kind_labels = {
        "signal": "常规情报",
        "discovery": "Hunter 发现",
        "baseline": "网页监控基线",
        "diff": "网页实测变更",
    }
    kind_totals = Counter(d["item_kind"] for _, d in structured)
    kind_node_name = {k: f"{kind_labels[k]} ({v})" for k, v in kind_totals.items() if k in kind_labels and v > 0}

    for mode_label, pairs in ((n_llm, llm_pairs), (n_fb, fb_pairs)):
        sub = Counter(d["item_kind"] for _, d in pairs)
        for k, cnt in sub.items():
            if k in kind_node_name:
                _add_link(mode_label, kind_node_name[k], cnt)

    tier_totals = Counter(d["priority_tier"] for _, d in structured)
    tier_node_name = {
        "P0": f"P0 紧急 ({tier_totals.get('P0', 0)})",
        "P1": f"P1 重要 ({tier_totals.get('P1', 0)})",
        "P2": f"P2 常规 ({tier_totals.get('P2', 0)})",
    }
    for k, k_node in kind_node_name.items():
        sub_t = Counter(d["priority_tier"] for _, d in structured if d["item_kind"] == k)
        for tier in ("P0", "P1", "P2"):
            if sub_t.get(tier, 0) > 0:
                _add_link(k_node, tier_node_name[tier], sub_t[tier])

    full_links = [
        {"source": f"已入库总计 ({total})", "target": f"历史未分析 ({legacy_n})", "value": legacy_n},
        {"source": f"已入库总计 ({total})", "target": n_struct, "value": struct_n},
    ]
    full_links = [x for x in full_links if x["value"] > 0]

    return {
        "nodes": [{"name": n} for n in nodes_seen],
        "links": links,
        "corpus_split": full_links,
        "conserved_total": total,
        "legacy_total": legacy_n,
        "structured_total": struct_n,
        "delivery_reconciliation": reconciliation,
    }


def _build_relationship_graph(
    active_pairs: list[tuple[Item, dict[str, Any]]],
    profile: UserProfile,
    *,
    focus_item_id: str = "",
    max_events: int = 24,
) -> dict[str, Any]:
    """Build Source <-> Event <-> Profile Topic graph honestly (never fabricating cross-source clusters)."""
    topic_name_map = {t.id: t.name for t in profile.topics}

    if not active_pairs:
        return {
            "categories": [
                {"name": "信源 Source"},
                {"name": "精析情报 Event"},
                {"name": "画像方向 Topic"},
            ],
            "nodes": [],
            "links": [],
            "focus_item_id": focus_item_id,
            "event_count": 0,
            "cross_source_cluster_count": 0,
            "honest_caption": "当前筛选条件下无匹配记录（0 条），关联网络已同步置空。",
        }

    # Prioritize LLM-analyzed signals first, then highest score active items
    ranked = sorted(
        active_pairs,
        key=lambda p: (
            0 if p[1]["item_kind"] in {"signal", "diff"} else 1,
            0 if p[1]["analysis_mode"] == "llm" else 1,
            -p[0].score,
        ),
    )

    selected = ranked[:max_events]
    if focus_item_id:
        focus_pair = next((p for p in active_pairs if p[0].item_id == focus_item_id), None)
        if focus_pair:
            f_item, _ = focus_pair
            f_tags = set(f_item.tags)
            neighbors = [
                p
                for p in ranked
                if p[0].item_id != focus_item_id
                and (
                    p[0].source == f_item.source
                    or (f_item.cluster_id and p[0].cluster_id == f_item.cluster_id)
                    or bool(set(p[0].tags) & f_tags)
                )
            ][:14]
            selected = [focus_pair] + neighbors

    nodes: list[dict[str, Any]] = []
    links: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    # Check actual cross-source cluster count across selected items
    cluster_sources: dict[str, set[str]] = defaultdict(set)
    for it, _ in active_pairs:
        if it.cluster_id:
            cluster_sources[it.cluster_id].add(it.source)
    cross_source_clusters = sum(1 for srcs in cluster_sources.values() if len(srcs) > 1)

    source_counts = Counter(it.source for it, _ in selected)
    topic_counts: Counter[str] = Counter()
    for it, _ in selected:
        for tag in it.tags:
            if tag in topic_name_map:
                topic_counts[tag] += 1

    for src, cnt in source_counts.items():
        nid = f"src:{src}"
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append(
                {
                    "id": nid,
                    "name": src,
                    "category": 0,
                    "node_type": "source",
                    "value": cnt,
                    "symbolSize": min(38, 18 + cnt * 3),
                    "filter_key": src,
                }
            )

    for tid, cnt in topic_counts.items():
        nid = f"topic:{tid}"
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            full_name = topic_name_map.get(tid, tid)
            short_name = full_name.split(" / ")[0][:12]
            nodes.append(
                {
                    "id": nid,
                    "name": short_name,
                    "full_title": full_name,
                    "category": 2,
                    "node_type": "topic",
                    "value": cnt,
                    "symbolSize": min(36, 18 + cnt * 2),
                    "filter_key": tid,
                }
            )

    for it, d in selected:
        nid = f"item:{it.item_id}"
        title = str((it.analysis or {}).get("chinese_title") or it.title)
        short_label = title[:24] + ("…" if len(title) > 24 else "")
        seen_nodes.add(nid)
        nodes.append(
            {
                "id": nid,
                "name": short_label,
                "full_title": title,
                "orig_title": it.title,
                "english_title": str((it.analysis or {}).get("english_title") or ""),
                "item_id": it.item_id,
                "category": 1,
                "node_type": "event",
                "priority_tier": d["priority_tier"],
                "analysis_mode": d["analysis_mode"],
                "item_kind": d["item_kind"],
                "value": round(it.score, 2),
                "symbolSize": 28 if it.item_id == focus_item_id else (22 if d["priority_tier"] == "P0" else (18 if d["priority_tier"] == "P1" else 14)),
            }
        )
        links.append({"source": f"src:{it.source}", "target": nid, "edge_kind": "published_by"})
        for tag in it.tags:
            if tag in topic_counts:
                links.append({"source": nid, "target": f"topic:{tag}", "edge_kind": "tagged_topic"})

    return {
        "categories": [
            {"name": "信源 Source"},
            {"name": "精析情报 Event"},
            {"name": "画像方向 Topic"},
        ],
        "nodes": nodes,
        "links": links,
        "focus_item_id": focus_item_id,
        "event_count": len(selected),
        "cross_source_cluster_count": cross_source_clusters,
        "honest_caption": (
            f"当前展示 {len(selected)} 条核心记录的信源与画像归属网络"
            + (
                f"（检测到 {cross_source_clusters} 个跨源同事件聚类）"
                if cross_source_clusters > 0
                else "（当前样本窗口内尚无跨信源同事件聚类，连线表示信源发布与主题归属）"
            )
        ),
    }


def build_analytics_overview(
    store: Store,
    profile: UserProfile,
    delivery_policy: DeliveryPolicy,
    *,
    scope: str = "signal",
    since_iso: str | None = None,
    until_iso: str | None = None,
    topic: str | None = None,
    source: str | None = None,
    analysis_mode: str | None = None,
    tier: str | None = None,
    unread_only: bool = False,
    hours_ago: int | None = None,
    focus_item_id: str = "",
    lens_criteria: LensCriteria | None = None,
    lang: str = "zh-CN",
    llm_enabled: bool = False,
    use_cached_synthesis: bool = False,
) -> dict[str, Any]:
    """Build complete, zero-truncation, self-reconciling analytics payload from SQLite."""
    all_items = store.all_items()
    delivery_map = store.item_delivery_map()
    read_ids = store.read_item_ids()
    outbox_agg = store.outbox_aggregate_summary()
    runs_agg = store.runs_aggregate_summary()
    cand_agg = store.candidates_aggregate_summary()
    watch_agg = store.watches_aggregate_summary()
    source_health = store.list_source_health()
    dynamic_sources = store.list_dynamic_sources()
    watches = store.list_webpage_snapshots_enriched(limit=None)

    effective_since = since_iso
    if hours_ago is not None and hours_ago > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).replace(microsecond=0).isoformat()
        effective_since = max(effective_since, cutoff) if effective_since else cutoff

    all_pairs: list[tuple[Item, dict[str, Any]]] = [
        (it, classify_item_dimensions(it, delivery_map.get(it.item_id, []))) for it in all_items
    ]

    # Global corpus counts (always full DB, never truncated)
    mode_counts = Counter(d["analysis_mode"] for _, d in all_pairs)
    kind_counts = Counter(d["item_kind"] for _, d in all_pairs)
    ev_counts = Counter(d["evidence_status"] for _, d in all_pairs if d["analysis_mode"] == "llm")

    collected_times = [it.collected_at for it in all_items if it.collected_at]
    window_start = min(collected_times) if collected_times else ""
    window_end = max(collected_times) if collected_times else ""

    # Filtered pairs (respecting current dashboard filters, profile mute rules, AND optional custom lens criteria)
    muted_hidden_count = 0
    filtered_pairs: list[tuple[Item, dict[str, Any]]] = []
    enforce_mutes = scope != "all"
    for it, d in all_pairs:
        if not _matches_filters(
            it,
            d,
            scope=scope,
            analysis_mode=analysis_mode,
            tier=tier,
            topic=topic,
            source=source,
            since_iso=effective_since,
            until_iso=until_iso,
            unread_only=unread_only,
            read_ids=read_ids,
        ):
            continue
        if lens_criteria is not None and not matches_lens_criteria(it, d, lens_criteria, read_ids=read_ids):
            continue
        if enforce_mutes:
            ms, mk = _is_item_muted_by_profile(it, profile)
            # Only scope=='all' disables keyword mutes; explicit source filter only unblocks that source's own source-mute
            if mk or (ms and not source):
                muted_hidden_count += 1
                continue
        filtered_pairs.append((it, d))

    # Regular signal breakdown (strictly excluding Hunter discoveries, webpage baselines, and legacy)
    regular_signals = [(it, d) for it, d in all_pairs if d["item_kind"] in {"signal", "diff"}]
    signals_p0 = sum(1 for _, d in regular_signals if d["priority_tier"] == "P0")
    signals_p1 = sum(1 for _, d in regular_signals if d["priority_tier"] == "P1")
    signals_p2 = sum(1 for _, d in regular_signals if d["priority_tier"] == "P2")
    unread_signals = sum(1 for it, _ in regular_signals if it.item_id not in read_ids)

    # Quadrant points (filtered by time/topic/source/scope; separated cleanly into LLM vs fallback)
    llm_points: list[dict[str, Any]] = []
    fallback_points: list[dict[str, Any]] = []
    for it, d in filtered_pairs:
        if d["analysis_mode"] == "legacy":
            continue
        point = {
            "item_id": it.item_id,
            "title": str((it.analysis or {}).get("chinese_title") or it.title),
            "orig_title": it.title,
            "english_title": str((it.analysis or {}).get("english_title") or ""),
            "summary_zh": str((it.analysis or {}).get("summary_zh") or ""),
            "summary_en": str((it.analysis or {}).get("summary_en") or ""),
            "source": it.source,
            "source_type": it.source_type,
            "item_kind": d["item_kind"],
            "analysis_mode": d["analysis_mode"],
            "credibility": round(d["credibility"] if d["credibility"] is not None else 0.6, 3),
            "score": round(float(it.score or 0.0), 2),
            "tier": d["priority_tier"],
            "evidence_status": d["evidence_status"],
            "delivery_status": d["delivery_status"],
            "why_it_matters": str((it.analysis or {}).get("why_it_matters") or ""),
            "collected_at": it.collected_at,
            "tags": list(it.tags),
        }
        if d["analysis_mode"] == "llm":
            llm_points.append(point)
        else:
            fallback_points.append(point)

    # Hourly timelines (collected_at & published_at)
    collected_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"llm": 0, "fallback": 0, "legacy": 0, "signal": 0, "total": 0})
    published_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"llm": 0, "fallback": 0, "legacy": 0, "signal": 0, "total": 0})
    undated_published = 0
    cutoff_pub = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")

    for it, d in all_pairs:
        ch = _parse_iso_hour(it.collected_at)
        if ch:
            b = collected_buckets[ch]
            b[d["analysis_mode"]] += 1
            if d["item_kind"] in {"signal", "diff"}:
                b["signal"] += 1
            b["total"] += 1

        ph = _parse_iso_hour(it.published_at)
        if ph and ph[:10] >= cutoff_pub:
            pb = published_buckets[ph]
            pb[d["analysis_mode"]] += 1
            if d["item_kind"] in {"signal", "diff"}:
                pb["signal"] += 1
            pb["total"] += 1
        else:
            undated_published += 1

    timeline_collected = [{"hour": h, **collected_buckets[h]} for h in sorted(collected_buckets.keys())]
    timeline_published = [{"hour": h, **published_buckets[h]} for h in sorted(published_buckets.keys())]

    # Source contribution matrix (over active structured items)
    active_pairs = [(it, d) for it, d in all_pairs if d["analysis_mode"] != "legacy"]
    by_src: dict[str, list[tuple[Item, dict[str, Any]]]] = defaultdict(list)
    for it, d in active_pairs:
        by_src[it.source].append((it, d))
    source_matrix = []
    for src_name, pairs in sorted(by_src.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        src_types = Counter(it.source_type for it, _ in pairs)
        source_matrix.append(
            {
                "source": src_name,
                "source_type": src_types.most_common(1)[0][0],
                "total": len(pairs),
                "signal_count": sum(1 for _, d in pairs if d["item_kind"] in {"signal", "diff"}),
                "llm_count": sum(1 for _, d in pairs if d["analysis_mode"] == "llm"),
                "p0_p1_count": sum(1 for _, d in pairs if d["priority_tier"] in {"P0", "P1"}),
                "avg_score": round(sum(it.score for it, _ in pairs) / len(pairs), 2),
                "last_collected_at": max(it.collected_at for it, _ in pairs),
            }
        )

    # Decision queue preview (top items matching active filter, sorted by P0/P1 -> LLM -> score -> collected_at)
    tier_rank = {"P0": 0, "P1": 1, "P2": 2}
    decision_sorted = sorted(
        filtered_pairs,
        key=lambda p: (
            tier_rank.get(p[1]["priority_tier"], 3),
            0 if p[1]["analysis_mode"] == "llm" else 1,
            -p[0].score,
            p[0].collected_at,
        ),
    )

    outbox_ext = outbox_agg.get("external") or {}
    outbox_arch = outbox_agg.get("archive") or {}
    unhealthy_sources = [
        sh for sh in source_health
        if sh.get("status") in {"error", "degraded"} or int(sh.get("consecutive_failures") or 0) > 0
    ]

    # Attach cluster group size, distinct source names & latest timestamp so UI can fold Story Threads with full evidence
    cluster_sizes = Counter(it.cluster_id for it, _ in decision_sorted if it.cluster_id)
    cluster_sources_map: dict[str, list[str]] = defaultdict(list)
    cluster_updated_map: dict[str, str] = {}
    for it, _ in decision_sorted:
        if not it.cluster_id:
            continue
        if it.source and it.source not in cluster_sources_map[it.cluster_id]:
            cluster_sources_map[it.cluster_id].append(it.source)
        ts_val = it.published_at or it.collected_at or ""
        if ts_val > cluster_updated_map.get(it.cluster_id, ""):
            cluster_updated_map[it.cluster_id] = ts_val

    queue_payload = []
    for it, d in decision_sorted[:80]:
        c_size = cluster_sizes.get(it.cluster_id, 1) if it.cluster_id else 1
        c_srcs = cluster_sources_map.get(it.cluster_id, [it.source]) if it.cluster_id else [it.source]
        c_upd = cluster_updated_map.get(it.cluster_id, "") if it.cluster_id else ""
        s = serialize_item_summary(
            it,
            d,
            is_read=it.item_id in read_ids,
            profile=profile,
            cluster_size=c_size,
            cluster_sources=c_srcs,
            cluster_updated_at=c_upd,
        )
        queue_payload.append(s)

    eff_lang = normalize_language(lang)
    win_lbl = (
        (f"Last {hours_ago}h" if eff_lang == "en" else f"近 {hours_ago} 小时")
        if hours_ago
        else ("current view window" if eff_lang == "en" else "当前视图窗口")
    )
    syn_items = [it for it, _ in decision_sorted[:40]]
    overall_synthesis: dict[str, Any] | None = None
    has_narrow_lens = bool(
        lens_criteria is not None
        and (
            lens_criteria.include_keywords
            or lens_criteria.exclude_keywords
            or (lens_criteria.min_score is not None and lens_criteria.min_score > 0)
            or lens_criteria.tiers
            or lens_criteria.topics
            or lens_criteria.sources
            or lens_criteria.analysis_mode
        )
    )
    has_narrow_filter = bool(topic or source or analysis_mode or tier or since_iso or until_iso or has_narrow_lens)
    if use_cached_synthesis and not has_narrow_filter and hasattr(store, "get_cached_synthesis"):
        cache_key = compute_synthesis_cache_key(
            profile,
            syn_items,
            lang=eff_lang,
            scope=scope,
            hours_ago=hours_ago,
        )
        cached = store.get_cached_synthesis(cache_key, max_age_seconds=6 * 3600)
        if isinstance(cached, dict) and cached.get("synthesis_mode") == "llm" and cached.get("overall_judgment"):
            overall_synthesis = cached

    if overall_synthesis is None:
        overall_synthesis = synthesize_overall_judgment_and_trends(
            syn_items,
            profile,
            use_llm=False,
            lang=eff_lang,
            window_label=win_lbl,
            max_trends=4,
            include_work_context=True,
        )

    return {
        "overall_synthesis": overall_synthesis,
        "context": {
            "generated_at": utc_now(),
            "timezone": delivery_policy.timezone,
            "llm_enabled": bool(llm_enabled),
            "work_context_updated_at": str(profile.work_context.updated_at or "") if use_cached_synthesis else "",
            "window_start": window_start,
            "window_end": window_end,
            "total_items": len(all_pairs),
            "active_items": len(active_pairs),
            "legacy_count": mode_counts.get("legacy", 0),
            "llm_count": mode_counts.get("llm", 0),
            "fallback_count": mode_counts.get("fallback", 0),
            "signal_count": kind_counts.get("signal", 0),
            "discovery_count": kind_counts.get("discovery", 0),
            "baseline_count": kind_counts.get("baseline", 0),
            "diff_count": kind_counts.get("diff", 0),
            "filtered_count": len(filtered_pairs),
            "muted_hidden_count": muted_hidden_count,
            "distinct_sources": len({it.source for it, _ in active_pairs}),
            "evidence_coverage": {
                "complete": ev_counts.get("complete", 0),
                "primary_only": ev_counts.get("primary_only", 0),
                "partial": ev_counts.get("partial", 0),
                "llm_total": mode_counts.get("llm", 0),
            },
            "runs_summary": runs_agg,
            "active_filters": {
                "scope": scope,
                "since_iso": effective_since or "",
                "until_iso": until_iso or "",
                "topic": topic or "",
                "source": source or "",
                "analysis_mode": analysis_mode or "",
                "tier": tier or "",
                "unread_only": unread_only,
                "hours_ago": hours_ago or 0,
            },
        },
        "kpis": {
            "signals_p0": signals_p0,
            "signals_p1": signals_p1,
            "signals_p2": signals_p2,
            "signals_total": len(regular_signals),
            "unread_signals": unread_signals,
            "llm_total": mode_counts.get("llm", 0),
            "llm_complete_map": ev_counts.get("complete", 0),
            "llm_primary_only": ev_counts.get("primary_only", 0),
            "llm_partial_map": ev_counts.get("partial", 0),
            "watches_total": watch_agg["watches_total"],
            "watches_baseline": watch_agg["watches_baseline"],
            "watches_diffs": watch_agg["watches_diffs"],
            "candidates_total": cand_agg["total"],
            "candidates_pending": cand_agg["pending"],
            "dynamic_sources_active": sum(1 for ds in dynamic_sources if ds.get("status") == "active"),
            "external_sent": outbox_ext.get("sent", 0),
            "obsidian_archived": outbox_arch.get("sent", 0),
            "outbox_sent": outbox_ext.get("sent", 0),
            "outbox_rate_limited": outbox_ext.get("suppressed_rate_limit", 0),
            "outbox_dnd": outbox_ext.get("suppressed_dnd", 0),
            "outbox_dead_letter": outbox_ext.get("dead_letter", 0),
            "unhealthy_sources": len(unhealthy_sources),
        },
        "decision_queue": queue_payload,
        "quadrant": {
            "llm_points": llm_points,
            "fallback_points": fallback_points,
            "thresholds": {
                "credibility": 0.68,
                "p0": delivery_policy.p0_threshold,
                "p1": delivery_policy.p1_threshold,
                "p2": delivery_policy.p2_threshold,
            },
            "meta": {
                "llm_n": len(llm_points),
                "fallback_n": len(fallback_points),
                "excluded_legacy": mode_counts.get("legacy", 0),
                "score_formula": "综合价值分 = 35% 规则预评分 + 65% 模型价值分",
            },
        },
        "profile_coverage": _build_profile_coverage(all_pairs, profile),
        "timeline": {
            "by_collected": timeline_collected,
            "by_published": timeline_published,
            "undated_or_older_published": undated_published,
        },
        "sankey": _build_sankey(all_pairs, outbox_agg["reconciliation"]),
        "graph": _build_relationship_graph(
            filtered_pairs,
            profile,
            focus_item_id=focus_item_id,
        ),
        "source_matrix": source_matrix,
        "source_health": source_health,
        "watches": watches,
        "system_alerts": _build_system_alerts(store, unhealthy_sources, outbox_ext),
    }


def _build_system_alerts(
    store: Store,
    unhealthy_sources: list[dict[str, Any]],
    outbox_ext: dict[str, int],
) -> list[dict[str, str]]:
    """Surface actionable collection, delivery, scheduler, and backup failures prominently in the UI."""
    alerts: list[dict[str, str]] = []
    if unhealthy_sources:
        names = ", ".join(str(s.get("source_name") or "") for s in unhealthy_sources[:3])
        alerts.append({
            "severity": "warn",
            "category": "source_health",
            "title": f"{len(unhealthy_sources)} 个信息源存在抓取异常或降级",
            "detail": f"受影响信源：{names}{' 等' if len(unhealthy_sources) > 3 else ''}",
            "target_workspace": "hunter",
        })
    dead = int(outbox_ext.get("dead_letter") or 0)
    if dead > 0:
        alerts.append({
            "severity": "danger",
            "category": "delivery",
            "title": f"{dead} 条外部推送进入死信队列",
            "detail": "请前往「记忆与运维」检查推送通道配置并点击重试队列。",
            "target_workspace": "memory",
        })
    for job in store.list_scheduler_jobs():
        if job.get("status") == "error":
            alerts.append({
                "severity": "danger",
                "category": "scheduler",
                "title": f"定时任务 {job.get('job_name')} 最近执行失败",
                "detail": str(job.get("last_error") or "未知错误")[:160],
                "target_workspace": "memory",
            })
    audits = store.list_backup_audits(limit=1)
    if audits and not audits[0].get("integrity_ok"):
        alerts.append({
            "severity": "danger",
            "category": "backup",
            "title": "最近一次 SQLite 备份恢复完整性校验失败",
            "detail": str(audits[0].get("error") or "PRAGMA integrity_check 未通过")[:160],
            "target_workspace": "memory",
        })
    return alerts


PRESET_ENTITIES: list[dict[str, Any]] = [
    {"id": "openai", "label": "OpenAI / Codex", "terms": ["openai", "gpt", "codex", "sora", "jalapeño", "jalapeno"]},
    {"id": "anthropic", "label": "Anthropic / Claude", "terms": ["anthropic", "claude", "claude-code", "opus", "sonnet"]},
    {"id": "google", "label": "Google / DeepMind", "terms": ["google", "deepmind", "gemini", "veo", "gemma"]},
    {"id": "deepseek", "label": "DeepSeek", "terms": ["deepseek"]},
    {"id": "qwen", "label": "Qwen / 通义", "terms": ["qwen", "通义"]},
    {"id": "coding-agents", "label": "Coding Agents (Cline/Cursor/OpenHands)", "terms": ["cline", "cursor", "openhands", "aider", "windsurf", "coding agent"]},
    {"id": "video-image", "label": "AI 视频与图像 (ComfyUI/LTX/Flux)", "terms": ["comfyui", "ltx-video", "flux", "runway", "kling", "sora", "veo", "video generation", "diffusion"]},
    {"id": "inference", "label": "推理引擎 (vLLM/SGLang/Ollama)", "terms": ["vllm", "sglang", "ollama", "kv cache", "投机解码"]},
]


def build_entity_timeline(store: Store, entity: str, *, days: int = 30) -> dict[str, Any]:
    """Build chronological multi-day evolution timeline for a named entity or competitor."""
    query = (entity or "").strip()
    preset = next((p for p in PRESET_ENTITIES if p["id"].lower() == query.lower() or p["label"].lower() == query.lower()), None)
    terms = [t.lower() for t in preset["terms"]] if preset else [t.lower() for t in re.split(r"[\s,/|]+", query) if len(t.strip()) >= 2]
    label = preset["label"] if preset else (query or "OpenAI / Codex")
    if not terms:
        terms = PRESET_ENTITIES[0]["terms"]
        label = PRESET_ENTITIES[0]["label"]

    cutoff_day = (datetime.now(timezone.utc) - timedelta(days=max(1, min(days, 90)))).strftime("%Y-%m-%d")
    all_items = store.all_items()
    delivery_map = store.item_delivery_map()
    read_ids = store.read_item_ids()

    candidates: list[tuple[Item, dict[str, Any], str]] = []
    for it in all_items:
        dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
        if dims["analysis_mode"] == "legacy" or dims["item_kind"] == "baseline":
            continue
        event_day = it.published_at[:10] if len(it.published_at) >= 10 and it.published_at[:4].isdigit() else it.collected_at[:10]
        if event_day < cutoff_day:
            continue
        haystack = " ".join([
            it.title,
            str((it.analysis or {}).get("chinese_title") or ""),
            str((it.analysis or {}).get("english_title") or ""),
            str((it.analysis or {}).get("summary_zh") or ""),
            str((it.analysis or {}).get("summary_en") or ""),
            it.source,
            " ".join(it.tags),
        ]).lower()
        if not any(term in haystack for term in terms):
            continue
        candidates.append((it, dims, event_day))

    # First select highest-score representative per event cluster, THEN sort representatives chronologically
    candidates.sort(key=lambda tup: (float(tup[0].score or 0.0), tup[2], tup[0].collected_at), reverse=True)
    rep_tuples: list[tuple[Item, dict[str, Any], str]] = []
    seen_clusters: set[str] = set()
    for it, dims, day_key in candidates:
        ck = it.cluster_id or it.item_id
        if ck in seen_clusters:
            continue
        seen_clusters.add(ck)
        rep_tuples.append((it, dims, day_key))

    rep_tuples.sort(key=lambda tup: (tup[2], float(tup[0].score or 0.0), tup[0].collected_at), reverse=True)
    matched_events: list[dict[str, Any]] = []
    by_day: Counter[str] = Counter()
    sources_seen: set[str] = set()
    tier_counts: Counter[str] = Counter()
    for it, dims, day_key in rep_tuples:
        summary = serialize_item_summary(it, dims, include_body=False, is_read=it.item_id in read_ids)
        summary["event_day"] = day_key
        matched_events.append(summary)
        by_day[day_key] += 1
        sources_seen.add(it.source)
        tier_counts[dims["priority_tier"]] += 1

    daily_series = [{"day": d, "count": by_day[d]} for d in sorted(by_day.keys())]
    if not matched_events:
        entity_judgment = f"近 {days} 天内未监测到与「{label}」直接相关的结构化信号。"
    else:
        p0_n = tier_counts.get("P0", 0)
        p1_n = tier_counts.get("P1", 0)
        lead_ev = matched_events[0]
        lead_t = str(lead_ev.get("chinese_title") or lead_ev.get("title") or "")[:75]
        pace = "高频突发演进" if p0_n >= 2 else ("持续实质推进" if (p0_n >= 1 or p1_n >= 3) else "常规动态更新")
        entity_judgment = (
            f"总体判断：近 {days} 天「{label}」呈{pace}态势，共覆盖 {len(matched_events)} 起独立事件"
            f"（{len(sources_seen)} 个来源，P0 {p0_n} / P1 {p1_n}）；最新关键节点：《{lead_t}》。"
        )
    return {
        "entity": label,
        "query": query or PRESET_ENTITIES[0]["id"],
        "terms": terms,
        "days": days,
        "total_events": len(matched_events),
        "distinct_sources": len(sources_seen),
        "p0_count": tier_counts.get("P0", 0),
        "p1_count": tier_counts.get("P1", 0),
        "overall_judgment": entity_judgment,
        "daily_series": daily_series,
        "events": matched_events[:60],
        "presets": [{"id": p["id"], "label": p["label"]} for p in PRESET_ENTITIES],
    }


def matches_lens_criteria(
    item: Item,
    dims: dict[str, Any],
    criteria: LensCriteria | dict[str, Any] | None,
    *,
    read_ids: set[str] | None = None,
    now_utc: datetime | None = None,
) -> bool:
    """Unified personalized lens predicate shared across 2D views, 3D Jarvis Hologram, and Auto Voice Broadcast."""
    if criteria is None:
        return True
    crit = criteria if isinstance(criteria, LensCriteria) else LensCriteria.model_validate(criteria)
    if not _matches_scope(dims["item_kind"], crit.scope):
        return False
    if crit.unread_only and read_ids is not None and item.item_id in read_ids:
        return False
    if crit.analysis_mode and dims["analysis_mode"] != crit.analysis_mode:
        return False
    if crit.tiers and dims["priority_tier"] not in crit.tiers:
        return False
    if crit.min_score > 0 and float(item.score or 0.0) < crit.min_score:
        return False
    if crit.hours_ago > 0:
        cutoff = ((now_utc or datetime.now(timezone.utc)) - timedelta(hours=crit.hours_ago)).replace(microsecond=0).isoformat()
        ref_ts = item.published_at if (len(item.published_at) >= 19 and item.published_at[:4].isdigit()) else item.collected_at
        if ref_ts < cutoff and item.collected_at < cutoff:
            return False
    if crit.sources:
        src_low = item.source.lower()
        if not any(s.lower() == src_low or s.lower() in src_low for s in crit.sources):
            return False
    if crit.topics:
        item_tags = {t.lower() for t in item.tags}
        wanted_topics = {t.lower() for t in crit.topics}
        if not (item_tags & wanted_topics):
            return False

    analysis = item.analysis if isinstance(item.analysis, dict) else {}
    haystack = " ".join([
        item.title,
        str(analysis.get("chinese_title") or ""),
        str(analysis.get("english_title") or ""),
        str(analysis.get("summary_zh") or ""),
        str(analysis.get("summary_en") or ""),
        str(analysis.get("why_it_matters") or ""),
        item.summary[:400],
        item.source,
        item.source_type,
        " ".join(item.tags),
    ]).lower()

    if crit.exclude_keywords:
        for ex in crit.exclude_keywords:
            if ex.lower() in haystack:
                return False
    if crit.include_keywords:
        if not any(kw.lower() in haystack for kw in crit.include_keywords):
            return False
    return True


_NL_EXCLUDE_PATTERNS = [
    re.compile(r"(?:排除|不要|过滤掉?|剔除|不看|除了)\s*([^，,。.;；]+)", re.IGNORECASE),
    re.compile(r"(?:exclude|without|no|not)\s+([a-z0-9_\-\u4e00-\u9fff]+)", re.IGNORECASE),
]
_NL_SCORE_RE = re.compile(
    r"(?:>=|≥|大于等于?|高于|超过|至少)?\s*(\d+(?:\.\d+)?)\s*(?:分以上|分及以上|分\+|以上|分)|(?:score\s*>=?\s*(\d+(?:\.\d+)?))|(?:\b(\d+(?:\.\d+)?)\+)",
    re.IGNORECASE,
)
_NL_HOURS_RE = re.compile(
    r"(?:(?:近|最近|过去)\s*(\d+)\s*(小时|h|天|日|周))|(?:(?:last|past)\s*(\d+)\s*(hours?|hrs?|h|days?|d|weeks?|w)\b)",
    re.IGNORECASE,
)


_NL_COMPARE_PATTERNS = [
    re.compile(r"(?:对比|比较|对照)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:和|与|跟|vs\.?|VS\.?|/)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})"),
    re.compile(r"\bcompare\s+([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s+(?:and|with|vs\.?|versus|/)\s+([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})", re.IGNORECASE),
    re.compile(r"([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24}?)\s*(?:vs\.?|VS\.?|对比|对照)\s*([A-Za-z0-9\u4e00-\u9fff._\- ]{2,24})"),
]


def _extract_compare_entities(raw: str) -> list[str]:
    text = (raw or "").strip()
    for pat in _NL_COMPARE_PATTERNS:
        m = pat.search(text)
        if not m:
            continue
        a = re.sub(r"^(?:给我|帮我|请)?(?:看看|看下|看)?", "", m.group(1)).strip(" ，,。.;；?？!！")
        b = re.sub(r"(?:的区别|差异|对比|动态|情报|更新|新闻)?$", "", m.group(2)).strip(" ，,。.;；?？!！")
        if len(a) >= 2 and len(b) >= 2 and a.lower() != b.lower():
            return [a[:24], b[:24]]
    return []


def parse_natural_language_lens(
    query: str,
    profile: UserProfile,
    known_sources: list[str],
    *,
    llm: Any = None,
    lang: str = "zh-CN",
) -> dict[str, Any]:
    """Deterministically parse natural-language Chinese/English filter intent into LensCriteria (with optional LLM refine)."""
    eff_lang = normalize_language(lang)
    raw = (query or "").strip()[:300]
    if not raw:
        return {
            "criteria": LensCriteria().model_dump(),
            "explanation": (
                "No filter intent entered; keeping default regular signal view."
                if eff_lang == "en"
                else "未输入筛选意图，保持默认常规情报视图。"
            ),
            "mode": "rule",
            "compare_entities": [],
        }

    compare_entities = _extract_compare_entities(raw)
    work = raw
    exclude_kws: list[str] = []
    for pat in _NL_EXCLUDE_PATTERNS:
        for m in pat.finditer(work):
            chunk = m.group(1).strip()
            for part in re.split(r"[、,，\s/和与及]+", chunk):
                p = part.strip("的吧啊呢")
                if p and len(p) >= 1:
                    if p in {"b站", "B站", "哔哩哔哩"}:
                        exclude_kws.append("bilibili")
                    else:
                        exclude_kws.append(p)
        work = pat.sub(" ", work)

    tiers: list[str] = []
    if re.search(r"\bp0\b|紧急|突发|最高优先|\bcritical\b|\bbreaking\b", work, re.IGNORECASE):
        tiers.append("P0")
    if re.search(r"\bp1\b|重要|高优|重点|\bimportant\b|\bpriority\b", work, re.IGNORECASE):
        tiers.append("P1")
    if re.search(r"\bp2\b|常规|普通|\bregular\b", work, re.IGNORECASE):
        tiers.append("P2")
    if re.search(r"高价值|必看|核心|must[- ]?read|high[- ]?value", work, re.IGNORECASE) and not tiers:
        tiers = ["P0", "P1"]

    min_score = 0.0
    sm = _NL_SCORE_RE.search(work)
    if sm:
        val_s = sm.group(1) or sm.group(2) or sm.group(3)
        if val_s:
            try:
                v = float(val_s)
                if 0.0 <= v <= 10.0:
                    min_score = v
            except ValueError:
                pass
    work = _NL_SCORE_RE.sub(" ", work)

    hours_ago = 0
    hm = _NL_HOURS_RE.search(work)
    if hm:
        n = int(hm.group(1) or hm.group(3))
        unit = (hm.group(2) or hm.group(4)).lower()
        if unit in {"小时", "h", "hr", "hrs", "hour", "hours"}:
            hours_ago = min(2160, max(1, n))
        elif unit in {"天", "日", "d", "day", "days"}:
            hours_ago = min(2160, max(24, n * 24))
        elif unit in {"周", "w", "week", "weeks"}:
            hours_ago = min(2160, max(168, n * 168))
        work = _NL_HOURS_RE.sub(" ", work)
    elif re.search(r"今日|今天|24小时|当天|\btoday\b|\b24h\b", work, re.IGNORECASE):
        hours_ago = 24
    elif re.search(r"本周|这周|一周|\bthis week\b|\b7d\b", work, re.IGNORECASE):
        hours_ago = 168
    elif re.search(r"本月|一个月|30天|\bthis month\b|\b30d\b", work, re.IGNORECASE):
        hours_ago = 720

    unread_only = bool(re.search(r"未读|没看过|新消息|\bunread\b", work, re.IGNORECASE))
    analysis_mode = "llm" if re.search(r"llm|精析|深度分析|模型分析|\banalyzed\b", work, re.IGNORECASE) else ""
    scope = "active" if re.search(r"网页|哨兵|hunter|全部|全库|\bwebwatch\b|\bsentinel\b", work, re.IGNORECASE) else "signal"

    work_low = work.lower()
    matched_topics: list[str] = []
    for t in profile.topics:
        if not t.enabled:
            continue
        if t.id.lower() in work_low or t.name.lower() in work_low:
            matched_topics.append(t.id)

    matched_sources: list[str] = []
    for src in known_sources:
        s_low = src.lower()
        if len(s_low) >= 4 and s_low in work_low and not any(ex.lower() in s_low for ex in exclude_kws):
            matched_sources.append(src)

    # Extract domain/brand/tech entity keywords cleanly
    _KNOWN_ENTITIES = [
        "OpenAI", "Anthropic", "Claude", "Claude Code", "Codex", "Google", "DeepMind", "Gemini",
        "DeepSeek", "Qwen", "通义", "Meta", "Llama", "Mistral", "xAI", "Grok",
        "vLLM", "SGLang", "Ollama", "ComfyUI", "LTX-Video", "Runway", "Sora", "Veo", "Flux",
        "Cursor", "Cline", "OpenHands", "Windsurf", "MCP", "Agent", "Harness", "GitHub",
        "HuggingFace", "LangChain", "NVIDIA", "CUDA", "Rust", "Python",
        "视频", "图像", "推理", "算力", "开源", "定价", "价格", "政策", "合规", "创业", "商业模式", "竞品", "大模型",
        "pricing", "policy", "compliance", "inference", "open source", "video", "image", "startup",
    ]
    include_kws: list[str] = []
    for ent in _KNOWN_ENTITIES:
        if ent.lower() in work_low and not any(ex.lower() == ent.lower() for ex in exclude_kws):
            include_kws.append(ent)

    # Fallback: strip boilerplate filler words and collect leftover meaningful tokens if no known entity/topic/source matched
    if not include_kws and not matched_topics and not matched_sources:
        cleaned = re.sub(
            r"(?:只看|只要|给我看|筛选|过滤|查找|帮我找|关于|相关|的|动态|情报|新闻|更新|消息|内容|最近|今日|今天|本周|本月|高价值|必看|核心|未读|精析|紧急|重要|常规|\bonly\b|\bshow\b|\bfilter\b|\bfind\b|\babout\b|\bnews\b|\bupdates?\b|\bsignals?\b|\bintel\b|\blast\b|\bpast\b|\btoday\b|\bunread\b|\bscore\b|\band\b|\bor\b|\bthe\b|\bin\b|\bof\b|\bfor\b|p0|p1|p2|llm)",
            " ",
            work,
            flags=re.IGNORECASE,
        )
        for tok in re.split(r"[\s,，、。.;；/+和与及|]+", cleaned):
            t_clean = tok.strip()
            if len(t_clean) >= 2 and t_clean.lower() not in {x.lower() for x in exclude_kws}:
                include_kws.append(t_clean)

    crit = LensCriteria(
        scope=scope,
        include_keywords=include_kws[:12],
        exclude_keywords=exclude_kws[:10],
        topics=matched_topics[:8],
        sources=matched_sources[:8],
        tiers=tiers,
        min_score=min_score,
        hours_ago=hours_ago,
        analysis_mode=analysis_mode,
        unread_only=unread_only,
    )

    parts: list[str] = []
    if eff_lang == "en":
        if crit.include_keywords:
            parts.append(f"Keywords: {' / '.join(crit.include_keywords[:6])}")
        if crit.topics:
            parts.append(f"{len(crit.topics)} directions")
        if crit.sources:
            parts.append(f"{len(crit.sources)} sources")
        if crit.tiers:
            parts.append(f"Tiers {'/'.join(crit.tiers)}")
        if crit.min_score > 0:
            parts.append(f"Score >= {crit.min_score:.1f}")
        if crit.hours_ago > 0:
            parts.append(f"Last {crit.hours_ago}h")
        if crit.unread_only:
            parts.append("Unread only")
        if crit.exclude_keywords:
            parts.append(f"Exclude: {' / '.join(crit.exclude_keywords[:4])}")
        explanation = (
            f'Dual-entity comparison detected: "{compare_entities[0]}" vs "{compare_entities[1]}"'
            if compare_entities
            else "Parsed intent: " + (" · ".join(parts) if parts else "All regular signals")
        )
    else:
        if crit.include_keywords:
            parts.append(f"包含关键词「{' / '.join(crit.include_keywords[:6])}」")
        if crit.topics:
            parts.append(f"命中方向 {len(crit.topics)} 个")
        if crit.sources:
            parts.append(f"限定信源 {len(crit.sources)} 个")
        if crit.tiers:
            parts.append(f"优先级 {'/'.join(crit.tiers)}")
        if crit.min_score > 0:
            parts.append(f"评分 ≥ {crit.min_score:.1f}")
        if crit.hours_ago > 0:
            parts.append(f"近 {crit.hours_ago} 小时")
        if crit.unread_only:
            parts.append("仅未读")
        if crit.exclude_keywords:
            parts.append(f"排除「{' / '.join(crit.exclude_keywords[:4])}」")
        explanation = (
            f"已识别双实体对照意图：「{compare_entities[0]}」 vs 「{compare_entities[1]}」"
            if compare_entities
            else "已解析意图：" + (" · ".join(parts) if parts else "默认全部常规情报")
        )

    return {
        "criteria": crit.model_dump(),
        "explanation": explanation,
        "mode": "rule",
        "compare_entities": compare_entities,
    }


def build_holo_scene_data(
    store: Store,
    profile: UserProfile,
    *,
    criteria: LensCriteria | dict[str, Any] | None = None,
    scope: str = "signal",
    max_nodes: int = 240,
) -> dict[str, Any]:
    """Compute real SQLite-backed 3D Jarvis Holographic Orbital Sphere coordinates, topic sectors, and links."""
    import math

    all_items = store.all_items()
    delivery_map = store.item_delivery_map()
    read_ids = store.read_item_ids()

    enabled_topics = [t for t in sorted(profile.topics, key=lambda x: (-x.weight, x.id)) if t.enabled]
    if not enabled_topics:
        enabled_topics = list(profile.topics)
    topic_count = max(1, len(enabled_topics))
    topic_index = {t.id.lower(): idx for idx, t in enumerate(enabled_topics)}
    topic_name_map = {t.id.lower(): t.name for t in enabled_topics}

    crit_obj = (
        criteria
        if isinstance(criteria, LensCriteria)
        else (LensCriteria.model_validate(criteria) if isinstance(criteria, dict) and criteria else None)
    )
    eff_scope = crit_obj.scope if crit_obj is not None else scope

    # Gather structured corpus for 3D scene (exclude legacy & profile-muted noise unless scope == 'all')
    base_pairs: list[tuple[Item, dict[str, Any], bool]] = []
    for it in all_items:
        dims = classify_item_dimensions(it, delivery_map.get(it.item_id, []))
        if not _matches_scope(dims["item_kind"], eff_scope):
            continue
        if eff_scope != "all":
            ms, mk = _is_item_muted_by_profile(it, profile)
            if ms or mk:
                continue
        matched = matches_lens_criteria(it, dims, crit_obj, read_ids=read_ids) if crit_obj is not None else True
        base_pairs.append((it, dims, matched))

    # Rank matched & highest-priority items first so the 3D globe showcases the richest signals cleanly
    base_pairs.sort(
        key=lambda tup: (
            0 if tup[2] else 1,
            {"P0": 0, "P1": 1, "P2": 2}.get(tup[1]["priority_tier"], 3),
            -float(tup[0].score or 0.0),
            tup[0].collected_at,
        )
    )
    selected = base_pairs[:max_nodes]

    sector_hits = Counter()
    sector_matched = Counter()
    ring_buckets: dict[str, list[tuple[Item, dict[str, Any], bool, int, str]]] = {"P0": [], "P1": [], "P2": []}
    topic_kw_map = {t.id.lower(): [k.strip().lower() for k in t.keywords if k.strip()] for t in enabled_topics}
    topic_weight_map = {t.id.lower(): float(t.weight or 1.0) for t in enabled_topics}

    _DOMAIN_INTENT_TOPICS = {
        "pricing-service-changes",
        "policy-compliance",
        "business-models",
        "competitors",
        "ai-products-startups",
        "ai-video-image",
    }

    def _resolve_primary_sector(item: Item) -> tuple[int, str]:
        """Assign most specific matched enabled topic (domain-intent topics beat broad lab/industry catch-alls)."""
        tags_l = {tg.lower() for tg in item.tags}
        an = item.analysis if isinstance(item.analysis, dict) else {}
        title_probe = f"{item.title} {an.get('chinese_title', '')}".lower()
        body_probe = f"{title_probe} {str(an.get('summary_zh', ''))[:260]} {str(an.get('why_it_matters', ''))[:240]}".lower()

        best_key: tuple[int, int, float, int] | None = None
        best_res: tuple[int, str] | None = None
        for idx, t in enumerate(enabled_topics):
            tid = t.id.lower()
            in_tags = 1 if tid in tags_l else 0
            title_hits = sum(1 for kw in topic_kw_map[tid] if kw in title_probe)
            body_hits = sum(1 for kw in topic_kw_map[tid] if kw in body_probe)
            if not in_tags and body_hits == 0:
                continue
            # Domain-intent directions (pricing, policy, business model, competitors, products, video/image)
            # take precedence when explicitly matched in title/tags or >=2 body keywords so broad lab tags don't starve them.
            if tid == "ai-industry":
                specificity_tier = 0
            elif tid in _DOMAIN_INTENT_TOPICS and (in_tags or title_hits >= 1 or body_hits >= 2):
                specificity_tier = 2
            else:
                specificity_tier = 1
            strength = in_tags * 2 + title_hits * 3 + body_hits
            rank_key = (specificity_tier, strength, topic_weight_map[tid], -idx)
            if best_key is None or rank_key > best_key:
                best_key = rank_key
                best_res = (idx, tid)

        if best_res is not None:
            return best_res
        fallback_idx = int(hashlib.sha256(item.item_id.encode()).hexdigest()[:6], 16) % topic_count
        return fallback_idx, (enabled_topics[fallback_idx].id.lower() if enabled_topics else "general")

    for it, dims, matched in selected:
        assigned_idx, assigned_tid = _resolve_primary_sector(it)
        sector_hits[assigned_idx] += 1
        if matched:
            sector_matched[assigned_idx] += 1
        ring_buckets[dims["priority_tier"]].append((it, dims, matched, assigned_idx, assigned_tid))

    nodes: list[dict[str, Any]] = []
    node_by_id: dict[str, dict[str, Any]] = {}
    sector_angle_step = (2.0 * math.pi) / topic_count

    def _place_ring(
        bucket: list[tuple[Item, dict[str, Any], bool, int, str]],
        ring_name: str,
        base_radius: float,
        lat_spread: float,
    ) -> None:
        per_sector_seen: Counter[int] = Counter()
        for idx_in_ring, (it, dims, matched, sec_idx, tid) in enumerate(bucket):
            local_k = per_sector_seen[sec_idx]
            per_sector_seen[sec_idx] += 1
            # Spread nodes gracefully inside their topic azimuth sector + golden-angle elevation
            base_theta = sec_idx * sector_angle_step
            jitter_theta = ((local_k % 5) - 2) * (sector_angle_step * 0.14) + (0.04 * (local_k // 5))
            theta = base_theta + jitter_theta
            # Golden elevation oscillation in [-lat_spread, +lat_spread]
            elev = math.sin((idx_in_ring * 2.399963) + sec_idx * 0.7) * lat_spread
            score_pull = max(-0.55, min(0.55, (5.0 - float(it.score or 5.0)) * 0.11))
            r = base_radius + score_pull + (local_k % 3) * 0.18
            x = round(r * math.cos(elev) * math.cos(theta), 3)
            y = round(r * math.sin(elev), 3)
            z = round(r * math.cos(elev) * math.sin(theta), 3)
            summary = serialize_item_summary(
                it,
                dims,
                include_body=False,
                is_read=it.item_id in read_ids,
                profile=profile,
            )
            an_dict = it.analysis if isinstance(it.analysis, dict) else {}
            facts_raw = an_dict.get("facts") if isinstance(an_dict.get("facts"), list) else []
            facts_preview: list[str] = []
            for f in facts_raw[:2]:
                if isinstance(f, dict):
                    st = str(f.get("statement") or "").strip()
                    if st:
                        facts_preview.append(st[:140])
                elif str(f).strip():
                    facts_preview.append(str(f).strip()[:140])
            judgment_raw = str(an_dict.get("model_judgment") or "").strip()[:180]
            node = {
                "id": it.item_id,
                "item_id": it.item_id,
                "title": summary["chinese_title"],
                "orig_title": summary["title"],
                "english_title": summary["english_title"],
                "summary_zh": summary["summary_zh"],
                "summary_en": summary["summary_en"],
                "output_language": summary["output_language"],
                "why_it_matters": summary["why_it_matters"],
                "match_reasons": summary["match_reasons"],
                "action_items": summary["action_items"],
                "facts_preview": facts_preview,
                "model_judgment": judgment_raw,
                "tags": list(it.tags)[:8],
                "evidence_status": dims["evidence_status"],
                "source": summary["source"],
                "source_type": summary["source_type"],
                "tier": summary["priority_tier"],
                "score": summary["score"],
                "credibility": summary["credibility"],
                "item_kind": summary["item_kind"],
                "analysis_mode": summary["analysis_mode"],
                "cluster_id": summary["cluster_id"],
                "topic_id": tid,
                "topic_name": topic_name_map.get(tid, "综合态势"),
                "sector_index": sec_idx,
                "ring": ring_name,
                "x": x,
                "y": y,
                "z": z,
                "matched": bool(matched),
                "is_read": summary["is_read"],
                "published_at": summary["published_at"],
                "collected_at": summary["collected_at"],
                "url": summary["url"],
            }
            nodes.append(node)
            node_by_id[it.item_id] = node

    _place_ring(ring_buckets["P0"], "P0", base_radius=3.1, lat_spread=0.42)
    _place_ring(ring_buckets["P1"], "P1", base_radius=5.1, lat_spread=0.66)
    _place_ring(ring_buckets["P2"], "P2", base_radius=7.0, lat_spread=0.88)

    # Build genuine 3D orbital links: (1) shared event clusters (2) top cross-source ties within same topic
    links: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str]] = set()

    by_cluster: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_topic: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n in nodes:
        if n["cluster_id"]:
            by_cluster[n["cluster_id"]].append(n)
        by_topic[n["topic_id"]].append(n)
    for n in nodes:
        cid = n["cluster_id"]
        n["cluster_size"] = len(by_cluster[cid]) if cid else 1

    for cid, grp in by_cluster.items():
        if len(grp) < 2:
            continue
        hub = max(grp, key=lambda x: x["score"])
        for peer in grp[:6]:
            if peer["id"] == hub["id"]:
                continue
            ek = tuple(sorted((hub["id"], peer["id"])))
            if ek in seen_edges:
                continue
            seen_edges.add(ek)
            links.append({"source": hub["id"], "target": peer["id"], "kind": "cluster", "label": "同事件簇"})

    for tid, grp in by_topic.items():
        top_grp = sorted([g for g in grp if g["score"] >= 6.5], key=lambda x: -x["score"])[:5]
        for i in range(len(top_grp) - 1):
            a, b = top_grp[i], top_grp[i + 1]
            if a["source"] == b["source"]:
                continue
            ek = tuple(sorted((a["id"], b["id"])))
            if ek in seen_edges:
                continue
            seen_edges.add(ek)
            links.append({"source": a["id"], "target": b["id"], "kind": "topic", "label": a["topic_name"]})
        if len(links) >= 90:
            break

    sectors = [
        {
            "index": idx,
            "id": t.id,
            "name": t.name,
            "short_name": t.name.split(" / ")[0][:14],
            "angle": round(idx * sector_angle_step, 4),
            "weight": round(float(t.weight), 2),
            "hit_count": sector_hits.get(idx, 0),
            "matched_count": sector_matched.get(idx, 0),
        }
        for idx, t in enumerate(enabled_topics)
    ]

    return {
        "nodes": nodes,
        "links": links[:90],
        "sectors": sectors,
        "telemetry": {
            "total_nodes": len(nodes),
            "total_corpus_nodes": len(base_pairs),
            "matched_nodes": sum(1 for n in nodes if n["matched"]),
            "p0_count": len(ring_buckets["P0"]),
            "p1_count": len(ring_buckets["P1"]),
            "p2_count": len(ring_buckets["P2"]),
            "link_count": len(links[:90]),
            "filtered": crit_obj is not None,
        },
    }
