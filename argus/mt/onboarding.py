"""Auto-Radar Blueprint Compiler, Four-Gate Source Verifier, and Personalized Scorer.

Design invariants:
1. LLM may NEVER invent raw URLs — every shared source MUST resolve to a vetted
   `CATALOG_SOURCES` ID, and every user-submitted custom URL is strictly isolated
   as `scope='tenant_private'` (never leaked into the Layer-1 global shared pool).
2. Draft creation atomically reserves tenant quota BEFORE running blueprint
   compilation or trial fetches, and leaves ZERO active subscriptions until the
   user explicitly activates the draft (`activate_radar_draft`).
3. Every proposed source passes 4 explicit gates: SSRF safety, freshness,
   topic relevance, and duplication rate.
4. Cross-domain coverage is reported honestly (`strong` / `moderate` / `insufficient`).
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..config import SourceConfig
from ..horizon_adapter import fetch_source_with_diagnostics
from ..security import SecurityError, validate_http_url_syntax
from .catalog import (
    CATALOG_SOURCES,
    STARTER_PACKS,
    infer_domain_pack,
    match_catalog_sources,
    seed_catalog_into_store,
    validate_and_resolve_pack_facets,
)
from .llm_gateway import complete_tenant_json_async
from .models import (
    OnboardingDraftRequest,
    RadarBlueprint,
    RadarLensSpec,
    RadarTopicSpec,
    SourceTrialSample,
    SourceVerificationResult,
    TenantQuotaPolicy,
)
from .store import MultiTenantStore

_SENSITIVE_QUERY_KEYS = frozenset(
    {"token", "key", "api_key", "apikey", "secret", "sig", "signature", "auth", "access_token", "password", "pwd"}
)

_TOKEN_SPLIT_RE = re.compile(r"[\s,，、;；。!！?？/\\|()（）\[\]【】\"'“”‘’]+")
_STOP_TOKENS = frozenset(
    {
        "我想", "我要", "关注", "追踪", "了解", "看看", "方向", "领域", "最新", "前沿", "不要", "排除",
        "the", "and", "for", "with", "from", "that", "this", "into", "about", "want", "track",
    }
)


def _extract_custom_keywords(intent_text: str) -> list[str]:
    parts = [p.strip() for p in _TOKEN_SPLIT_RE.split(intent_text or "") if p.strip()]
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        if len(p) < 2 or len(p) > 40 or p.lower() in _STOP_TOKENS:
            continue
        if p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out[:14]


def _has_sensitive_url_params(url: str) -> bool:
    parsed = urlsplit(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    for k in qs:
        kl = k.lower().strip()
        if kl in _SENSITIVE_QUERY_KEYS or any(s in kl for s in ("token", "secret", "apikey", "auth")):
            return True
    return bool(parsed.username or parsed.password)


def compile_radar_blueprint(req: OnboardingDraftRequest) -> RadarBlueprint:
    """Compile user intent + domain facets + wizard chips into a strict, URL-hallucination-free RadarBlueprint."""
    domain_pack = infer_domain_pack(req.intent_text, req.starter_pack_id)
    pack = STARTER_PACKS.get(domain_pack)
    resolved_facets, facet_options = validate_and_resolve_pack_facets(domain_pack, req.selected_facets)

    perspective_boost = {
        "research": {"papers", "models", "labs", "vla", "research", "open"},
        "engineering": {"agent", "harness", "inference", "infra", "open", "sim"},
        "business": {"saas", "launches", "monetization", "pricing", "policy", "capex"},
        "investor": {"chips", "capex", "markets", "funding", "monetization", "regulation", "macro", "rates"},
        "trader": {"energy", "supply", "macro", "rates", "gold", "futures", "policy", "agri", "minerals"},
    }.get(req.perspective, set())

    topics: list[RadarTopicSpec] = []
    seen_topic_ids: set[str] = set()
    muted_keywords = list(req.anti_noise)
    hunter_queries: list[tuple[str, str]] = []
    facet_source_ids: list[str] = []
    facet_extra_kws: list[str] = []

    for opt in facet_options:
        for cid in opt.catalog_source_ids:
            if cid not in facet_source_ids:
                facet_source_ids.append(cid)
        for kw in opt.extra_keywords:
            if kw.lower() not in {k.lower() for k in facet_extra_kws}:
                facet_extra_kws.append(kw)

    if pack is not None:
        for raw_t in pack.default_topics:
            w = float(raw_t["weight"])
            tid = str(raw_t["topic_id"])
            if any(hint in tid for hint in perspective_boost):
                w = round(min(2.2, w + 0.15), 2)
            kws = list(raw_t["keywords"])
            topics.append(
                RadarTopicSpec(
                    topic_id=tid,
                    name=str(raw_t["name"]),
                    keywords=kws[:20],
                    weight=w,
                    enabled=True,
                )
            )
            seen_topic_ids.add(tid)
        for opt in facet_options:
            for extra_t in opt.extra_topics:
                tid = str(extra_t["topic_id"])
                if tid in seen_topic_ids:
                    continue
                topics.append(
                    RadarTopicSpec(
                        topic_id=tid,
                        name=str(extra_t["name"]),
                        keywords=list(extra_t["keywords"])[:20],
                        weight=float(extra_t.get("weight", 1.5)),
                        enabled=True,
                    )
                )
                seen_topic_ids.add(tid)
        if facet_extra_kws and topics:
            merged_first = list(topics[0].keywords)
            for kw in facet_extra_kws:
                if kw.lower() not in {k.lower() for k in merged_first}:
                    merged_first.append(kw)
            topics[0] = topics[0].model_copy(update={"keywords": merged_first[:20]})

        for an in pack.default_anti_noise:
            if an not in muted_keywords:
                muted_keywords.append(an)
        hunter_queries.extend(pack.hunter_seeds)
        custom_kws = _extract_custom_keywords(req.intent_text)
        if custom_kws:
            topics.append(
                RadarTopicSpec(
                    topic_id="custom-focus",
                    name="你的重点聚焦词",
                    keywords=custom_kws[:10],
                    weight=1.75,
                    enabled=True,
                )
            )
            if pack.hunter_seeds:
                hunter_queries.append(("hn_algolia", " ".join(custom_kws[:4])))
    else:
        custom_kws = _extract_custom_keywords(req.intent_text)
        if not custom_kws:
            custom_kws = ["前沿动态", "industry update"]
        topics.append(
            RadarTopicSpec(
                topic_id="custom-primary",
                name=(req.radar_name or custom_kws[0])[:40],
                keywords=custom_kws[:12],
                weight=1.7,
                enabled=True,
            )
        )
        hunter_queries.append(("github", " ".join(custom_kws[:3])))
        hunter_queries.append(("hn_algolia", " ".join(custom_kws[:4])))

    matched_catalog = match_catalog_sources(
        domain_pack=domain_pack,
        intent_text=req.intent_text,
        perspective=req.perspective,
        language_pref=req.language_pref,
        facet_source_ids=facet_source_ids,
        max_sources=12,
    )
    catalog_ids = [s.catalog_id for s in matched_catalog]
    # If facets explicitly selected coming_soon-only options with <2 sources, reflect honest coverage
    coming_soon_selected = [o.label_zh for o in facet_options if o.coverage_status == "coming_soon"]
    macro_only_selected = [o.label_zh for o in facet_options if o.coverage_status == "macro_ready"]

    if len(catalog_ids) >= 4 and not coming_soon_selected:
        coverage = "strong"
        coverage_note = f"已从经许可审核的公开一手源目录命中 {len(catalog_ids)} 个高信噪比来源，可立即激活并持续跟踪。"
    elif len(catalog_ids) >= 1 or req.custom_urls:
        coverage = "moderate"
        coverage_note = f"已匹配 {len(catalog_ids)} 个公开一手源"
        if coming_soon_selected:
            coverage_note += f"；其中「{'、'.join(coming_soon_selected[:2])}」的结构化指标将在 Phase 2A 上线，当前支持先补充私有合规 RSS"
        coverage_note += "。"
    else:
        coverage = "insufficient"
        coverage_note = "该细分方向暂未在内置公开目录中深度覆盖，建议先补充 1–3 个常用行业官网或 RSS 链接。"

    if macro_only_selected:
        coverage_note = (coverage_note + " 贵金属方向当前聚焦央行与通胀宏观官方驱动，现货/期货报价与持仓表将在下阶段补齐。")[:300]

    radar_name = req.radar_name.strip()
    if not radar_name:
        if pack is not None:
            radar_name = f"{pack.name_zh} · 专属雷达"
        else:
            radar_name = f"{topics[0].name} · 专属雷达"

    tier_filter = ["P0", "P1"] if req.signal_threshold == "breakthrough" else (["P0", "P1", "P2"] if req.signal_threshold == "comprehensive" else ["P0", "P1"])
    min_score = 7.0 if req.signal_threshold == "breakthrough" else (5.5 if req.signal_threshold == "balanced" else 3.5)
    lenses = [
        RadarLensSpec(
            lens_id="must-read",
            name="今日必看突破",
            description="高信噪比关键进展与核心异动",
            tiers=tier_filter,
            min_score=min_score,
        ),
        RadarLensSpec(
            lens_id="primary-focus",
            name=topics[0].name[:30],
            description="围绕第一优先级方向聚焦",
            include_keywords=topics[0].keywords[:6],
            min_score=4.5,
        ),
    ]

    summary_zh = (
        f"围绕「{radar_name}」生成 {len(topics)} 个追踪维度、{len(catalog_ids)} 个可信目录源"
        + (f"与 {len(req.custom_urls)} 个私有自定义源" if req.custom_urls else "")
        + f"（视角：{req.perspective}，阈值：{req.signal_threshold}）。"
    )

    return RadarBlueprint(
        radar_name=radar_name[:80],
        domain_pack=domain_pack,
        domain_pack_version=pack.version if pack is not None else "1.0",
        selected_facets=resolved_facets,
        report_template_id=pack.report_template_id if pack is not None else "general_intel_brief",
        honest_scope_notice_zh=pack.honest_scope_notice_zh if pack is not None else "",
        summary_zh=summary_zh[:320],
        topics=topics,
        muted_keywords=muted_keywords[:30],
        catalog_source_ids=catalog_ids,
        hunter_queries=hunter_queries[:8],
        starter_lenses=lenses,
        coverage_assessment=coverage,
        coverage_note=coverage_note[:300],
    )


def score_text_against_topics(
    *,
    title: str,
    body: str,
    tags: list[str],
    topics: list[RadarTopicSpec],
    muted_keywords: list[str],
) -> tuple[float, list[str], list[dict[str, str]]]:
    """Deterministic relevance scoring + verifiable match reasons for a single item."""
    title_l = (title or "").lower()
    full_l = f"{title} {body} {' '.join(tags)}".lower()

    for mk in muted_keywords:
        m = mk.strip().lower()
        if m and m in full_l:
            return 0.4, [], [{"kind": "muted", "label": f"命中屏蔽词：{mk}"}]

    score = 2.0
    matched_ids: list[str] = []
    reasons: list[dict[str, str]] = []
    for topic in topics:
        if not topic.enabled:
            continue
        hit_kws: list[str] = []
        for kw in topic.keywords:
            k = kw.strip().lower()
            if not k:
                continue
            if k in title_l:
                score += 1.7 * topic.weight
                hit_kws.append(kw)
            elif k in full_l:
                score += 0.7 * topic.weight
                hit_kws.append(kw)
        if hit_kws:
            matched_ids.append(topic.topic_id)
            reasons.append(
                {
                    "kind": "topic_match",
                    "label": f"命中「{topic.name}」({', '.join(hit_kws[:3])})",
                }
            )
    return round(min(10.0, score), 2), matched_ids, reasons[:4]


def _check_freshness(published_list: list[str], *, max_age_days: int = 30) -> bool:
    if not published_list:
        return False
    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    for raw in published_list:
        if not raw:
            continue
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt >= cutoff:
                return True
        except ValueError:
            continue
    return False


def _duplication_ratio(titles: list[str]) -> float:
    if len(titles) <= 1:
        return 0.0
    norm = [re.sub(r"\W+", "", t.lower()) for t in titles if t.strip()]
    if not norm:
        return 0.0
    unique = len(set(norm))
    return round(1.0 - (unique / len(norm)), 3)


async def verify_blueprint_sources_dry_run(
    *,
    store: MultiTenantStore,
    blueprint: RadarBlueprint,
    custom_urls: list[str],
    run_live_trial: bool = False,
    max_private_sources: int = 6,
) -> list[SourceVerificationResult]:
    """Run side-effect-free four-gate verification for catalog & tenant-private sources.

    Gates:
      1. SSRF reachability (`validate_public_http_url`)
      2. Freshness (<= 30 days)
      3. Relevance to compiled `blueprint.topics`
      4. Duplication rate (<= 0.65)
    """
    results: list[SourceVerificationResult] = []
    cached_items = store.list_global_items_for_sources(blueprint.catalog_source_ids, limit=80)
    by_source: dict[str, list[dict[str, Any]]] = {}
    for item in cached_items:
        by_source.setdefault(str(item["canonical_source_id"]), []).append(item)

    # Track A: Vetted shared catalog sources
    for cid in blueprint.catalog_source_ids:
        cat = CATALOG_SOURCES.get(cid)
        if cat is None:
            continue
        url_ok = True
        if cat.url:
            try:
                validate_http_url_syntax(cat.url)
            except SecurityError:
                url_ok = False

        local_items = by_source.get(cid, [])
        samples: list[SourceTrialSample] = []
        pub_dates: list[str] = []
        titles: list[str] = []
        rel_scores: list[float] = []

        for gi in local_items[:4]:
            sc, m_topics, reasons = score_text_against_topics(
                title=str(gi.get("title", "")),
                body=f"{gi.get('summary_zh', '')} {gi.get('summary_en', '')}",
                tags=list(gi.get("tags") or []),
                topics=blueprint.topics,
                muted_keywords=blueprint.muted_keywords,
            )
            rel_scores.append(sc)
            pub_dates.append(str(gi.get("published_at") or ""))
            titles.append(str(gi.get("title") or ""))
            samples.append(
                SourceTrialSample(
                    title=str(gi.get("title") or ""),
                    url=str(gi.get("url") or ""),
                    published_at=str(gi.get("published_at") or ""),
                    matched_topics=m_topics,
                    relevance_score=sc,
                    reason=reasons[0]["label"] if reasons else "可信目录一手源",
                )
            )

        if run_live_trial and not samples and url_ok:
            cfg = SourceConfig(
                kind=cat.kind,
                name=cat.name,
                url=cat.url,
                repo=cat.repo,
                max_items=4,
                enabled=True,
                tags=list(cat.tags),
            )
            try:
                live_items, errs = await fetch_source_with_diagnostics(cfg, hours=24 * 30, timeout=10.0)
            except Exception:
                live_items, errs = [], ["live_trial_error"]
            if not errs:
                for it in live_items[:4]:
                    sc, m_topics, reasons = score_text_against_topics(
                        title=it.title,
                        body=it.content[:1000],
                        tags=list(it.tags),
                        topics=blueprint.topics,
                        muted_keywords=blueprint.muted_keywords,
                    )
                    rel_scores.append(sc)
                    pub_dates.append(it.published_at)
                    titles.append(it.title)
                    samples.append(
                        SourceTrialSample(
                            title=it.title,
                            url=it.url,
                            published_at=it.published_at,
                            matched_topics=m_topics,
                            relevance_score=sc,
                            reason=reasons[0]["label"] if reasons else "实时试抓样本",
                        )
                    )

        dup_rate = _duplication_ratio(titles)
        dup_ok = dup_rate <= 0.65
        if samples:
            avg_rel = round(sum(rel_scores) / len(rel_scores), 2)
            fresh_ok = _check_freshness(pub_dates, max_age_days=30)
            rel_ok = avg_rel >= 3.2
            live_ok = bool(url_ok and fresh_ok and rel_ok and dup_ok)
            status = "verified" if live_ok else "verifying"
            note = (
                f"实测已验活：命中 {len(samples)} 条近 30 天样本，主题相关度 {avg_rel}/10"
                if live_ok
                else "目录源已收录，当前样本未达验活门槛，等待调度复核"
            )
        else:
            avg_rel = 0.0
            fresh_ok = False
            rel_ok = False
            live_ok = False
            status = "verifying"
            note = "已命中可信公开目录，暂无本地近期样本，待首轮抓取完成真实四重验活"

        results.append(
            SourceVerificationResult(
                binding_id=f"shared-{cat.catalog_id}",
                scope="shared_catalog",
                catalog_id=cat.catalog_id,
                catalog_trusted=True,
                live_verified=live_ok,
                kind=cat.kind,
                name=cat.name,
                url=cat.url,
                repo=cat.repo,
                ssrf_ok=url_ok,
                freshness_ok=fresh_ok,
                relevance_score=avg_rel,
                relevance_ok=rel_ok,
                duplication_rate=dup_rate,
                duplication_ok=dup_ok,
                status=status,
                note=note,
                sample_items=samples,
            )
        )

    # Track B: User-submitted custom URLs (ALWAYS tenant_private, NEVER shared pool!)
    url_slice = custom_urls if int(max_private_sources) <= 0 else custom_urls[: int(max_private_sources)]
    for raw_url in url_slice:
        clean_url = raw_url.strip()
        bid = "priv-" + hashlib.sha256(clean_url.encode("utf-8", "ignore")).hexdigest()[:12]
        host = (urlsplit(clean_url).hostname or clean_url[:40]).strip()
        try:
            validate_http_url_syntax(clean_url)
            ssrf_ok = True
        except SecurityError as exc:
            results.append(
                SourceVerificationResult(
                    binding_id=bid,
                    scope="tenant_private",
                    kind="horizon_rss",
                    name=f"自定义源: {host}",
                    url=clean_url,
                    ssrf_ok=False,
                    freshness_ok=False,
                    relevance_score=0.0,
                    relevance_ok=False,
                    duplication_rate=0.0,
                    duplication_ok=True,
                    status="rejected",
                    note=f"SSRF 安全门禁拦截：{exc}",
                )
            )
            continue

        has_cred = _has_sensitive_url_params(clean_url)
        priv_note = (
            "检测到疑似私人订阅参数，已严格锁定为租户私有源（绝不进入全局共享池）"
            if has_cred
            else "自定义源默认仅本租户私有隔离，激活后独立试抓验活"
        )
        results.append(
            SourceVerificationResult(
                binding_id=bid,
                scope="tenant_private",
                catalog_trusted=False,
                live_verified=False,
                kind="horizon_rss",
                name=f"自定义源: {host}",
                url=clean_url,
                ssrf_ok=ssrf_ok,
                freshness_ok=False,
                relevance_score=0.0,
                relevance_ok=False,
                duplication_rate=0.0,
                duplication_ok=True,
                status="verifying",
                note=priv_note,
            )
        )

    return results


async def create_radar_draft_async(
    *,
    store: MultiTenantStore,
    tenant_id: str,
    req: OnboardingDraftRequest,
    quota_policy: TenantQuotaPolicy,
    llm_runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Atomically reserve quota, compile blueprint, optionally refine via tenant gateway, verify, and save draft."""
    seed_catalog_into_store(store)
    store.prune_expired_drafts(tenant_id)

    # Replay idempotent draft without double-charging quota
    if req.idempotency_key:
        existing = store.find_draft_by_idempotency(tenant_id, req.idempotency_key)
        if existing is not None:
            return existing

    if quota_policy.max_private_sources_per_radar > 0 and len(req.custom_urls) > quota_policy.max_private_sources_per_radar:
        raise ValueError(
            f"Custom private URLs ({len(req.custom_urls)}) exceed plan limit ({quota_policy.max_private_sources_per_radar})"
        )

    # Atomic quota reservation BEFORE blueprint/Hunter/trial work (Codex P0/P1 fix)
    res = store.reserve_quota(
        tenant_id,
        operation="draft_create",
        daily_limit=quota_policy.daily_draft_limit,
        units=1,
        idempotency_key=req.idempotency_key,
    )
    if res.get("replayed"):
        # Re-check draft table; if already cancelled, forbid free re-execution with same key!
        existing_after = store.find_draft_by_idempotency(tenant_id, req.idempotency_key)
        if existing_after is not None:
            return existing_after
        raise ValueError("Idempotency key was already consumed by a cancelled draft; generate a new key")

    blueprint = compile_radar_blueprint(req)

    # Optional LLM topic/keyword enrichment using the tenant's configured AURELIS or BYOK gateway.
    # Strict invariant: LLM may NEVER invent raw URLs; only vetted catalog IDs or keyword refinements are accepted.
    if llm_runtime and llm_runtime.get("api_key"):
        refined = await complete_tenant_json_async(
            mode=str(llm_runtime["mode"]),
            base_url=str(llm_runtime["base_url"]),
            model=str(llm_runtime["model"]),
            api_key=str(llm_runtime["api_key"]),
            system_prompt=(
                "You are an intelligence radar blueprint assistant. Return strict JSON with keys: "
                "extra_keywords (array of <=6 bilingual keywords), extra_muted (array of <=4 noise words), "
                "catalog_source_ids (array of valid catalog IDs from the provided list only). Never output URLs."
            ),
            user_prompt=(
                f"User intent: {req.intent_text}\n"
                f"Perspective: {req.perspective}\n"
                f"Available catalog IDs: {', '.join(sorted(CATALOG_SOURCES.keys()))}"
            ),
            max_tokens=300,
            timeout_seconds=10.0,
            transport=llm_runtime.get("transport"),
        )
        if isinstance(refined, dict):
            extra_kws = [str(k).strip()[:50] for k in (refined.get("extra_keywords") or []) if isinstance(k, str) and str(k).strip()][:6]
            if extra_kws and blueprint.topics:
                merged_kws = list(blueprint.topics[0].keywords)
                for kw in extra_kws:
                    if kw.lower() not in {x.lower() for x in merged_kws}:
                        merged_kws.append(kw)
                blueprint.topics[0] = blueprint.topics[0].model_copy(update={"keywords": merged_kws[:20]})
            extra_muted = [str(m).strip()[:40] for m in (refined.get("extra_muted") or []) if isinstance(m, str) and str(m).strip()][:4]
            for mk in extra_muted:
                if mk.lower() not in {x.lower() for x in blueprint.muted_keywords}:
                    blueprint.muted_keywords.append(mk)
            # Only allow catalog IDs that exist verbatim in vetted CATALOG_SOURCES
            for cid in (refined.get("catalog_source_ids") or [])[:4]:
                if isinstance(cid, str) and cid in CATALOG_SOURCES and cid not in blueprint.catalog_source_ids:
                    blueprint.catalog_source_ids.append(cid)

    verifications = await verify_blueprint_sources_dry_run(
        store=store,
        blueprint=blueprint,
        custom_urls=req.custom_urls,
        run_live_trial=req.run_live_trial,
        max_private_sources=quota_policy.max_private_sources_per_radar,
    )
    return store.save_radar_draft(
        tenant_id,
        intent_text=req.intent_text,
        starter_pack_id=blueprint.domain_pack,
        perspective=req.perspective,
        signal_threshold=req.signal_threshold,
        language_pref=req.language_pref,
        blueprint=blueprint,
        verifications=verifications,
        draft_ttl_hours=quota_policy.draft_ttl_hours,
        idempotency_key=req.idempotency_key,
    )


def _is_exploration_slot(radar_id: str, item_id: str) -> bool:
    """Process-stable deterministic anti-bubble exploration slot (~14% via SHA-256, never Python salted hash())."""
    digest = hashlib.sha256(f"argus-explore:{radar_id}:{item_id}".encode("utf-8")).digest()
    return (digest[0] % 7) == 0


def _score_single_global_item_for_radar(
    radar_id: str,
    gi: dict[str, Any],
    *,
    topics: list[RadarTopicSpec],
    muted_kws: list[str],
    source_weight: float,
) -> dict[str, Any]:
    raw_score, matched_ids, reasons = score_text_against_topics(
        title=str(gi.get("title", "")),
        body=f"{gi.get('summary_zh', '')} {gi.get('summary_en', '')}",
        tags=list(gi.get("tags") or []),
        topics=topics,
        muted_keywords=muted_kws,
    )
    final_score = round(min(10.0, raw_score * source_weight), 2)

    if not matched_ids and final_score >= 2.0 and _is_exploration_slot(radar_id, str(gi["item_id"])):
        final_score = max(final_score, 5.2)
        reasons = [{"kind": "exploration", "label": "防茧房探索席位（订阅源近期新鲜信号）"}]

    if final_score >= 8.2:
        tier = "P0"
    elif final_score >= 6.0:
        tier = "P1"
    else:
        tier = "P2"

    return {
        "item_id": str(gi["item_id"]),
        "item_revision": int(gi.get("item_revision") or 1),
        "score": final_score,
        "priority_tier": tier,
        "match_reasons": reasons,
    }


def score_events_for_radar_incremental(
    store: MultiTenantStore,
    tenant_id: str,
    radar_id: str,
    *,
    only_source_ids: list[str] | None = None,
    full_rescore: bool = False,
    batch_size: int = 200,
    max_batches_per_source: int = 25,
) -> int:
    """Incrementally project Layer-1 global_item_events into a tenant radar via monotonic event_seq cursors.

    - Handles >200 new items across paginated batches (no 100-item truncation ceiling).
    - Captures late-arriving revisions to historical items via append-only `global_item_events`.
    - Guards writes with `radar_config_version` so stale recomputes cannot clobber newer config scores.
    - Atomically commits scores and cursor progression per source batch.
    """
    detail = store.get_radar_detail(tenant_id, radar_id)
    if detail is None or detail["status"] != "active":
        return 0

    cfg_version = int(detail.get("radar_config_version") or 1)
    scoring_ver = int(detail.get("scoring_version") or 0)
    needs_full = bool(full_rescore or scoring_ver < cfg_version)

    active_shared_ids = [
        str(s["canonical_source_id"])
        for s in detail.get("sources", [])
        if s.get("scope") == "shared_catalog" and s.get("canonical_source_id") and not s.get("muted")
    ]
    if not active_shared_ids:
        store.mark_radar_scoring_version(tenant_id, radar_id, scoring_version=cfg_version, scoring_state="ready")
        return 0

    if only_source_ids is not None and not needs_full:
        allowed = set(only_source_ids)
        target_sources = [sid for sid in active_shared_ids if sid in allowed]
    else:
        target_sources = list(active_shared_ids)

    if needs_full:
        store.reset_radar_source_cursors(tenant_id, radar_id)

    topics = [
        RadarTopicSpec(
            topic_id=t["topic_id"],
            name=t["name"],
            keywords=t["keywords"] or [t["name"]],
            weight=t["weight"],
            enabled=t["enabled"],
        )
        for t in detail.get("topics", [])
    ]
    muted_kws = list(detail.get("muted_keywords") or [])
    source_weights = {
        str(s["canonical_source_id"]): float(s.get("signal_weight", 1.0))
        for s in detail.get("sources", [])
        if s.get("canonical_source_id")
    }

    total_scored = 0
    all_caught_up = True

    for src_id in target_sources:
        cursor = store.get_radar_source_cursor(tenant_id, radar_id, src_id)
        last_seq = 0 if needs_full else int(cursor.get("last_event_seq") or 0)
        sw = source_weights.get(src_id, 1.0)
        batches = 0

        while batches < max_batches_per_source:
            events = store.list_global_item_events_since(src_id, after_event_seq=last_seq, limit=batch_size)
            if not events:
                break
            # Deduplicate multiple events for the same item within the same batch (keep latest event)
            by_item: dict[str, dict[str, Any]] = {}
            max_seq = last_seq
            for ev in events:
                ev_seq = int(ev["event_seq"])
                if ev_seq > max_seq:
                    max_seq = ev_seq
                by_item[str(ev["item_id"])] = ev

            scored_rows = [
                _score_single_global_item_for_radar(
                    radar_id,
                    ev,
                    topics=topics,
                    muted_kws=muted_kws,
                    source_weight=sw,
                )
                for ev in by_item.values()
            ]
            written = store.commit_radar_source_scores_and_cursor(
                tenant_id,
                radar_id,
                src_id,
                scored_rows=scored_rows,
                new_last_event_seq=max_seq,
                config_version=cfg_version,
                scoring_algo_version=1,
                backfill_completed=True,
            )
            total_scored += written
            last_seq = max_seq
            batches += 1
            if len(events) < batch_size:
                break
        else:
            all_caught_up = False

        # Fallback: score any pre-migration legacy/sample rows that had no global_item_events yet
        if last_seq == 0 and batches == 0:
            legacy_items = store.list_global_items_for_sources([src_id], limit=200)
            if legacy_items:
                scored_rows = [
                    _score_single_global_item_for_radar(
                        radar_id,
                        gi,
                        topics=topics,
                        muted_kws=muted_kws,
                        source_weight=sw,
                    )
                    for gi in legacy_items
                ]
                total_scored += store.commit_radar_source_scores_and_cursor(
                    tenant_id,
                    radar_id,
                    src_id,
                    scored_rows=scored_rows,
                    new_last_event_seq=0,
                    config_version=cfg_version,
                    scoring_algo_version=1,
                    backfill_completed=True,
                )

    if only_source_ids is None or needs_full:
        store.mark_radar_scoring_version(
            tenant_id,
            radar_id,
            scoring_version=cfg_version,
            scoring_state="ready" if all_caught_up else "rescoring",
        )
    return total_scored


def score_global_items_for_radar(store: MultiTenantStore, tenant_id: str, radar_id: str) -> int:
    """Project Layer-1 global items into a tenant's Layer-2 personalized radar feed (cursor-backed)."""
    return score_events_for_radar_incremental(store, tenant_id, radar_id, full_rescore=True)


def ingest_tenant_private_items(
    store: MultiTenantStore,
    tenant_id: str,
    radar_id: str,
    *,
    binding_id: str,
    source_name: str,
    raw_items: list[dict[str, Any]],
) -> int:
    """Score and store items fetched from a verified active tenant-private binding strictly in Layer 2."""
    detail = store.get_radar_detail(tenant_id, radar_id)
    if detail is None or detail["status"] != "active":
        return 0
    matching_bindings = [
        b
        for b in detail.get("sources", [])
        if b.get("binding_id") == binding_id and b.get("scope") == "tenant_private" and not b.get("muted")
    ]
    if not matching_bindings:
        raise ValueError(f"Binding {binding_id!r} is not an active unmuted tenant_private binding on radar {radar_id!r}")
    topics = [
        RadarTopicSpec(
            topic_id=t["topic_id"],
            name=t["name"],
            keywords=t["keywords"] or [t["name"]],
            weight=t["weight"],
            enabled=t["enabled"],
        )
        for t in detail.get("topics", [])
    ]
    muted_kws = list(detail.get("muted_keywords") or [])
    count = 0
    for raw in raw_items:
        title = str(raw.get("title") or "").strip()
        url = str(raw.get("url") or "").strip()
        if not title or not url:
            continue
        summary_zh = str(raw.get("summary_zh") or "")
        summary_en = str(raw.get("summary_en") or "")
        tags = list(raw.get("tags") or [])
        entities = list(raw.get("entities") or [])
        sc, _, reasons = score_text_against_topics(
            title=title,
            body=f"{summary_zh} {summary_en}",
            tags=tags,
            topics=topics,
            muted_keywords=muted_kws,
        )
        tier = "P0" if sc >= 8.2 else ("P1" if sc >= 6.0 else "P2")
        iid = str(raw.get("item_id") or "") or (
            "pitem-" + hashlib.sha256(f"{tenant_id}|{radar_id}|{binding_id}|{url}|{title}".encode("utf-8", "ignore")).hexdigest()[:16]
        )
        store.upsert_tenant_private_item(
            tenant_id,
            radar_id,
            item_id=iid,
            binding_id=binding_id,
            source_name=source_name,
            title=title,
            url=url,
            summary_zh=summary_zh,
            summary_en=summary_en,
            entities=entities,
            tags=tags,
            score=sc,
            priority_tier=tier,
            match_reasons=reasons or [{"kind": "private_source", "label": f"来自你的私有源「{source_name}」"}],
            published_at=str(raw.get("published_at") or ""),
        )
        count += 1
    return count


async def collect_tenant_private_sources_async(
    store: MultiTenantStore,
    tenant_id: str,
    radar_id: str,
    *,
    hours: int = 72,
    timeout: float = 12.0,
) -> dict[str, Any]:
    """Fetch active tenant-private sources via SSRF-safe transport and ingest strictly into Layer 2."""
    detail = store.get_radar_detail(tenant_id, radar_id)
    if detail is None or detail["status"] != "active":
        return {"ingested": 0, "errors": []}
    priv_bindings = [
        b
        for b in detail.get("sources", [])
        if b.get("scope") == "tenant_private" and not b.get("muted") and b.get("url")
    ]
    total = 0
    errors: list[str] = []
    for b in priv_bindings:
        url = str(b["url"])
        try:
            validate_http_url_syntax(url)
        except SecurityError as exc:
            errors.append(f"{b['binding_id']}: {exc}")
            continue
        cfg = SourceConfig(
            kind=str(b.get("kind") or "horizon_rss"),
            name=str(b.get("name") or url[:60]),
            url=url,
            max_items=8,
            enabled=True,
            tags=["tenant-private"],
        )
        items, errs = await fetch_source_with_diagnostics(cfg, hours=hours, timeout=timeout)
        errors.extend(errs)
        if items:
            raw_list = [
                {
                    "title": it.title,
                    "url": it.url,
                    "summary_en": it.content[:600],
                    "tags": list(it.tags),
                    "published_at": it.published_at,
                }
                for it in items
            ]
            total += ingest_tenant_private_items(
                store,
                tenant_id,
                radar_id,
                binding_id=str(b["binding_id"]),
                source_name=cfg.name,
                raw_items=raw_list,
            )
    return {"ingested": total, "errors": errors}
