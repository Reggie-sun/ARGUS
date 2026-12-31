"""Gradual, anti-bubble, reversible personalization & evolution engine for ARGUS Route B.

Design invariants:
1. Low-risk weight adjustments require a minimum sample count (`MIN_SAMPLES_FOR_SHIFT = 3`),
   apply exponential time decay (half-life ~21 days), and never hardcode topic exclusions.
2. High-impact structural changes (adding new topics from drift, muting noisy sources)
   NEVER mutate silently — they emit pending reversible suggestion cards that users
   explicitly `apply`, `dismiss`, or `revert`.
3. Every computation is strictly scoped to `(tenant_id, radar_id)`.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from .store import MultiTenantStore

MIN_SAMPLES_FOR_SHIFT = 3
DECAY_DAYS = 21.0
DRIFT_ENTITY_THRESHOLD = 3
NOISY_SOURCE_THRESHOLD = 3

_FEEDBACK_DELTAS: dict[str, float] = {
    "saved": 0.10,
    "relevant": 0.08,
    "deep_research": 0.12,
    "not_interested": -0.10,
    "irrelevant": -0.10,
    "ignored": -0.04,
    "dismissed": -0.04,
}


def _age_decay(ts_iso: str) -> float:
    if not ts_iso:
        return 1.0
    try:
        dt = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age_days = max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0)
        return math.exp(-age_days / DECAY_DAYS)
    except ValueError:
        return 1.0


def _slugify_topic_id(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if not slug:
        slug = f"topic-{abs(hash(name)) % 100000}"
    return f"drift-{slug[:36]}"


def process_tenant_feedback(
    store: MultiTenantStore,
    tenant_id: str,
    radar_id: str,
    item_id: str,
    *,
    label: str,
    note: str = "",
) -> dict[str, Any]:
    """Record tenant feedback, apply guarded weight adaptation, and emit reversible suggestions."""
    rec = store.record_tenant_feedback(tenant_id, radar_id, item_id, label=label, note=note)
    detail = store.get_radar_detail(tenant_id, radar_id)
    if detail is None:
        return {"feedback": rec, "adapted_topics": [], "new_suggestions": []}

    history = store.list_tenant_feedback_history(tenant_id, radar_id)
    topics = detail.get("topics", [])

    # 1. Low-risk topic weight adaptation (min sample threshold + time decay + bounded [0.5, 2.3])
    adapted_topics: list[dict[str, Any]] = []
    for topic in topics:
        tid = str(topic["topic_id"])
        kws_l = {str(k).lower() for k in topic.get("keywords", []) if str(k).strip()}
        matching_events: list[tuple[float, float]] = []
        for ev in history:
            ev_tokens = {str(t).lower() for t in ev.get("tags", []) + ev.get("entities", [])}
            if tid.lower() in ev_tokens or (kws_l & ev_tokens):
                delta = _FEEDBACK_DELTAS.get(str(ev["label"]), 0.0)
                if delta != 0.0:
                    matching_events.append((delta, _age_decay(str(ev.get("feedback_at") or ""))))

        sample_cnt = len(matching_events)
        if sample_cnt >= MIN_SAMPLES_FOR_SHIFT:
            weighted_shift = sum(d * dec for d, dec in matching_events)
            # Dampen shift to avoid rapid lock-in / filter bubble
            bounded_shift = max(-0.45, min(0.45, weighted_shift * 0.6))
            old_w = round(float(topic["weight"]), 2)
            base_w = 1.4
            new_w = round(max(0.5, min(2.3, base_w + bounded_shift)), 2)
            if abs(new_w - old_w) >= 0.02 or sample_cnt != int(topic.get("sample_count", 0)):
                store.update_topic_weight(tenant_id, radar_id, tid, weight=new_w, sample_count=sample_cnt)
                adapted_topics.append(
                    {"topic_id": tid, "name": topic["name"], "old_weight": old_w, "new_weight": new_w, "samples": sample_cnt}
                )

    # 2. High-impact structural suggestions (ALWAYS reversible cards, NEVER silent mutations)
    new_suggestions: list[dict[str, Any]] = []
    existing_kw_pool = {
        str(k).lower()
        for t in topics
        for k in ([t["name"]] + list(t.get("keywords") or []))
    }

    # 2a. Topic drift detector: repeated positive feedback on uncovered entities
    positive_entities: Counter[str] = Counter()
    for ev in history:
        if ev["label"] in {"saved", "relevant", "deep_research"}:
            for ent in ev.get("entities", []):
                e = str(ent).strip()
                if e and e.lower() not in existing_kw_pool:
                    positive_entities[e] += 1

    for ent, cnt in positive_entities.most_common(3):
        if cnt >= DRIFT_ENTITY_THRESHOLD:
            sug = store.create_evolution_suggestion(
                tenant_id,
                radar_id,
                kind="add_topic",
                title=f"新增关注方向：{ent}",
                reason=f"你近期对包含「{ent}」的情报连续给出 {cnt} 次正向反馈，建议将其加入本雷达追踪维度（可随时撤销）。",
                payload={"topic_id": _slugify_topic_id(ent), "name": ent, "keywords": [ent], "weight": 1.4},
            )
            new_suggestions.append(sug)

    # 2b. Noisy source detector: repeated negative feedback with zero positives
    neg_by_source: Counter[tuple[str, str]] = Counter()
    pos_by_source: Counter[str] = Counter()
    for ev in history:
        cid = str(ev.get("canonical_source_id") or "")
        sname = str(ev.get("source_name") or cid)
        if not cid:
            continue
        if ev["label"] in {"saved", "relevant", "deep_research"}:
            pos_by_source[cid] += 1
        elif ev["label"] in {"not_interested", "irrelevant", "dismissed"}:
            neg_by_source[(cid, sname)] += 1

    for (cid, sname), neg_cnt in neg_by_source.most_common(3):
        if neg_cnt >= NOISY_SOURCE_THRESHOLD and pos_by_source[cid] == 0:
            sug = store.create_evolution_suggestion(
                tenant_id,
                radar_id,
                kind="mute_source",
                title=f"建议静音高噪信源：{sname}",
                reason=f"来源「{sname}」近期已有 {neg_cnt} 条被标记为不感兴趣且 0 次正向收藏，建议在本雷达中静音（可一键恢复）。",
                payload={"canonical_source_id": cid, "source_name": sname},
            )
            new_suggestions.append(sug)

    return {
        "feedback": rec,
        "adapted_topics": adapted_topics,
        "new_suggestions": new_suggestions,
    }
