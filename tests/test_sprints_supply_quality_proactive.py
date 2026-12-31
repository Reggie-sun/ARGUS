"""Regression and contract tests for ARGUS Sprints 1-3:
- Sprint 1: Multi-resolver DoH singleflight cache + 2-IP failover, zero-rate-limit GitHub releases.atom,
            low-frequency RSS lookback, persistent LLM backfill queue + daily call/token accounting.
- Sprint 2: Anti-starvation sector assignment + bilingual profile coverage + CN/EN event clustering & reclustering.
- Sprint 3: Bounded adaptive feedback learning, Hunter SSRF-safe trial-collect & promotion,
            dynamic-source circuit breaker auto-pause, and orphaned TTS retention cleanup.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from argus.analytics import build_holo_scene_data
from argus.config import Settings, SourceConfig
from argus.horizon_adapter import _fetch_horizon_github_release, _fetch_horizon_rss
from argus.intelligence import (
    apply_analysis_to_item,
    compute_bilingual_event_match_score,
    extract_bilingual_concepts,
)
from argus.llm import AurelisClient, LLMError
from argus.models import (
    DeliveryPolicy,
    FactClaim,
    IntelligenceAnalysis,
    Item,
    PriorityTier,
    ProfileTopic,
    TimelinessLevel,
    UserProfile,
)
from argus.pipeline import Pipeline
from argus.security import SafeAsyncTransport, UnsafeURLError, _DOH_CACHE, _doh_resolve_sync


def _make_settings(tmp_path: Path, *, llm_enabled: bool = False) -> Settings:
    return Settings(
        db_path=tmp_path / "argus.sqlite3",
        obsidian_dir=tmp_path / "obsidian",
        config_path=tmp_path / "argus.config.json",
        llm_enabled=llm_enabled,
        aurelis_api_key="test-key-never-sent" if llm_enabled else "",
        delivery=DeliveryPolicy(
            timezone="Asia/Shanghai",
            obsidian_dir=str(tmp_path / "obsidian"),
            p0_threshold=8.5,
            p1_threshold=7.0,
            p2_threshold=4.5,
        ),
    )


def test_doh_singleflight_cache_fail_closed_and_two_ip_failover() -> None:
    """Verify DoH caches validated public A/AAAA results, fails closed on bad status, and fails over across 2 pinned IPs."""
    _DOH_CACHE._cache.clear()
    calls: list[tuple[str, str]] = []

    def fake_get(self, ep, params=None, headers=None):
        rtype = (params or {}).get("type", "")
        calls.append((ep, rtype))
        resp = MagicMock()
        # Simulate first endpoint timing out, second endpoint succeeding with Status=0 on A & AAAA
        if "223.5.5.5" in ep:
            raise httpx.ConnectTimeout("timeout")
        resp.status_code = 200
        if rtype == "A":
            resp.json.return_value = {"Status": 0, "Answer": [{"type": 1, "data": "93.184.216.34"}, {"type": 1, "data": "93.184.216.35"}]}
        else:
            resp.json.return_value = {"Status": 0, "Answer": []}
        return resp

    with patch.object(httpx.Client, "get", fake_get):
        ips1 = _doh_resolve_sync("example.org", timeout=2.0)
        ips2 = _doh_resolve_sync("example.org", timeout=2.0)

    assert ips1 == ["93.184.216.34", "93.184.216.35"]
    assert ips2 == ips1
    # Cache hit on second call -> no extra HTTP requests beyond first resolution
    assert len(calls) == 3  # 1 failed on 223.5.5.5 + A & AAAA on doh.pub

    # SafeAsyncTransport tries up to 2 validated public IPs on GET ConnectTimeout, always IP-pinned with Host & SNI
    attempted_hosts: list[str] = []
    attempted_sni: list[str] = []

    class _FlakyInner(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            attempted_hosts.append(str(request.url.host))
            attempted_sni.append(str(request.extensions.get("sni_hostname", "")))
            if len(attempted_hosts) == 1:
                raise httpx.ConnectTimeout("edge 1 timed out")
            return httpx.Response(200, content=b"ok", request=request)

    transport = SafeAsyncTransport(
        inner=_FlakyInner(),
        system_resolver=lambda _h, _p: ["198.18.0.10"],  # fake-IP triggers DoH
        doh_resolver=lambda _h: ["93.184.216.34", "93.184.216.35"],
    )

    async def _run_get() -> int:
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            r = await client.get("https://example.org/feed.xml")
            return r.status_code

    assert asyncio.run(_run_get()) == 200
    assert attempted_hosts == ["93.184.216.34", "93.184.216.35"]
    assert attempted_sni == ["example.org", "example.org"]

    # Non-public IP in DoH response must still fail closed!
    bad_transport = SafeAsyncTransport(
        inner=_FlakyInner(),
        system_resolver=lambda _h, _p: ["198.18.0.10"],
        doh_resolver=lambda _h: ["127.0.0.1"],
    )

    async def _run_bad() -> None:
        async with httpx.AsyncClient(transport=bad_transport, trust_env=False) as client:
            await client.get("https://evil.example/feed.xml")

    with pytest.raises(UnsafeURLError):
        asyncio.run(_run_bad())


def test_github_releases_atom_primary_and_low_freq_rss_lookback() -> None:
    """Verify GitHub releases fetch via zero-rate-limit releases.atom and low-frequency blogs use 10-day lookback."""
    now = datetime.now(timezone.utc)
    recent_iso = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    six_days_ago_rfc = (now - timedelta(days=6)).strftime("%a, %d %b %Y %H:%M:%S GMT")

    atom_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Release notes from claude-code</title>
      <entry>
        <id>tag:github.com,2008:Repository/1/v2.9.0</id>
        <updated>{recent_iso}</updated>
        <link rel="alternate" type="text/html" href="https://github.com/anthropics/claude-code/releases/tag/v2.9.0"/>
        <title>v2.9.0</title>
        <content type="html">&lt;p&gt;Added fast agent harness hooks.&lt;/p&gt;</content>
        <author><name>anthropics</name></author>
      </entry>
    </feed>"""

    fake_atom_resp = MagicMock(
        status_code=200,
        headers={"content-type": "application/atom+xml; charset=utf-8"},
        content=atom_xml.encode("utf-8"),
        text=atom_xml,
    )
    src_gh = SourceConfig(
        kind="horizon_github_release",
        name="Claude Code Releases",
        repo="anthropics/claude-code",
        tags=["coding-agent"],
        max_items=5,
    )
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=fake_atom_resp)) as mock_req:
        items, errs = asyncio.run(_fetch_horizon_github_release(src_gh, since=now - timedelta(days=2), timeout=10.0))

    assert errs == []
    assert len(items) == 1
    assert items[0].metadata["via_atom"] is True
    assert items[0].metadata["repo"] == "anthropics/claude-code"
    assert "v2.9.0" in items[0].title
    assert mock_req.await_args.args[2] == "https://github.com/anthropics/claude-code/releases.atom"

    # Low-frequency official blog keeps 6-day-old post even when standard `since` is 2 days ago
    rss_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>OpenAI News</title>
      <item>
        <title>OpenAI Announces Enterprise Pricing Update</title>
        <link>https://openai.com/news/enterprise-pricing/</link>
        <pubDate>{six_days_ago_rfc}</pubDate>
        <description>Updated API pricing tiers for enterprise customers.</description>
      </item>
    </channel></rss>"""
    fake_rss_resp = MagicMock(status_code=200, content=rss_xml.encode("utf-8"), text=rss_xml)
    src_blog = SourceConfig(
        kind="horizon_rss",
        name="OpenAI News",
        url="https://openai.com/news/rss.xml",
        tags=["ai-industry", "major-labs"],
        max_items=5,
    )
    with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=fake_rss_resp)):
        blog_items = asyncio.run(_fetch_horizon_rss(src_blog, since=now - timedelta(days=2), timeout=10.0))

    assert len(blog_items) == 1
    assert "Enterprise Pricing" in blog_items[0].title


def test_persistent_llm_backfill_queue_daily_cap_and_backoff(tmp_path: Path) -> None:
    """Verify fallback items are prioritized P0->score, drained into LLM mode, metered in llm_usage_daily, and backed off after 2 failures."""
    pipe = Pipeline(_make_settings(tmp_path, llm_enabled=True))

    it_hi = Item(
        source="TechCrunch AI",
        source_type="horizon_rss",
        title="Anthropic raises enterprise tier limits",
        url="https://techcrunch.com/2026/12/29/anthropic-pricing",
        content="Anthropic adjusted API rate limits and pricing tiers for Claude.",
        score=8.6,
        priority_tier="P0",
        tags=["pricing-changes"],
        analysis={"analysis_mode": "fallback", "chinese_title": "Anthropic 调价"},
    )
    it_lo = Item(
        source="The Verge AI",
        source_type="horizon_rss",
        title="Smaller startup launches image tool",
        url="https://theverge.com/2026/12/29/startup-tool",
        content="A new AI product launch targeting video creators.",
        score=6.2,
        priority_tier="P2",
        tags=["ai-products"],
        analysis={"analysis_mode": "fallback", "chinese_title": "创业产品发布"},
    )
    pipe.store.upsert_item(it_lo)
    pipe.store.upsert_item(it_hi)
    assert pipe.store.count_fallback_backlog(min_score=4.5) == 2

    def fake_analyze(item: Item, **_kwargs) -> IntelligenceAnalysis:
        pipe._on_llm_usage("deepseek-v4.1", 400, 220, 620, "analyze_item")
        return IntelligenceAnalysis(
            chinese_title=f"精析：{item.title[:28]}",
            summary_zh="已完成大模型深度中文精析与事实验证。",
            why_it_matters="直接影响 API 成本与产品选型。",
            facts=[FactClaim(statement="官方发布定价与限额更新", source_ids=["S1"])],
            model_judgment="建议关注企业级 SLA 变动。",
            timeliness=TimelinessLevel.BREAKING,
            source_credibility=0.88,
            user_value_score=8.7,
            priority_tier=PriorityTier.P0,
            event_key="anthropic-enterprise-pricing",
            analysis_mode="llm",
        )

    # Batch size 1 -> MUST upgrade higher-priority P0 item first and leave it_lo in backlog (daily cap removed)!
    with (
        patch.object(pipe, "_enrich_thin_content_async", new=AsyncMock()),
        patch.object(pipe.llm, "analyze_item", side_effect=fake_analyze),
        patch.object(pipe.dispatcher, "flush_async", new=AsyncMock()),
    ):
        res = asyncio.run(pipe.run_llm_backfill_async(batch_size=1, daily_call_cap=1))

    assert res["upgraded"] == 1
    assert res["cap_reached"] is False
    assert res["remaining_backlog"] == 1
    assert res["usage"]["calls"] == 1
    assert res["usage"]["backfill_calls"] == 1
    assert res["usage"]["total_tokens"] == 620
    assert pipe.store.get_item(it_hi.item_id).analysis["analysis_mode"] == "llm"
    assert pipe.store.get_item(it_lo.item_id).analysis["analysis_mode"] == "fallback"

    # Failure backoff: 2 consecutive LLMError failures exclude it_lo from further automatic retries
    with (
        patch.object(pipe, "_enrich_thin_content_async", new=AsyncMock()),
        patch.object(pipe.llm, "analyze_item", side_effect=LLMError("upstream 502")),
    ):
        asyncio.run(pipe.run_llm_backfill_async(batch_size=4, daily_call_cap=10))
        asyncio.run(pipe.run_llm_backfill_async(batch_size=4, daily_call_cap=10))

    assert pipe.store.get_item(it_lo.item_id).metadata["backfill_attempts"] == 2
    assert pipe.store.count_fallback_backlog(min_score=4.5) == 0


def test_anti_starvation_sectors_bilingual_coverage_and_cross_lingual_clustering(tmp_path: Path) -> None:
    """Verify specific topics outrank catch-all ai-industry, bilingual coverage detects policy/pricing/competitor,
    and EN/ZH reports of the same event merge cleanly while distinct versions stay separate."""
    pipe = Pipeline(_make_settings(tmp_path))

    # 1. Cross-lingual similarity & version guard
    s_same = compute_bilingual_event_match_score(
        "OpenAI eyes trillion-dollar IPO and custom Jalapeno AI chip",
        "OpenAI 筹划万亿估值上市并研发自研芯片 Jalapeño",
    )
    assert s_same >= 0.70

    s_ver_same = compute_bilingual_event_match_score(
        "SGLang v1.0.1 released with speculative decoding",
        "SGLang 发布 1.0.1 正式版支持投机解码",
    )
    assert s_ver_same >= 0.80

    s_ver_diff = compute_bilingual_event_match_score(
        "Anthropic Claude Code v2.1.0 released",
        "Anthropic Claude Code v2.1.1 released",
    )
    assert s_ver_diff == 0.0  # disjoint versions MUST NOT merge!

    # Outage incident vs unrelated blog post mentioning same product MUST NOT merge!
    s_outage_mix = compute_bilingual_event_match_score(
        "How I build and release Datasette plugins with Claude Code",
        "Some Claude Code on the web and Claude Cowork sessions unresponsive",
    )
    assert s_outage_mix == 0.0

    # Cross-source Sony PlayStation privacy policy (HN + Verge) MUST merge!
    s_sony = compute_bilingual_event_match_score(
        "Sony updates PlayStation privacy policy with AI rules users can't opt out of",
        "PlayStation has been training AI on your personal data under Sony privacy policy update",
    )
    assert s_sony >= 0.65

    # Disjoint entities (Google Gemini vs OpenAI ChatGPT quota reset) and unrelated EFF essay MUST NOT merge!
    assert compute_bilingual_event_match_score(
        "Google Antigravity 再次重置全体用户 Gemini 配额",
        "Tibo 称 ChatGPT 今早重置额度，明日还有后续",
    ) == 0.0
    assert compute_bilingual_event_match_score(
        "EFF 年度复盘：提出 2027 年 AI 隐私与政策监管愿景",
        "索尼 PlayStation 隐私政策更新：个人数据被授权用于 AI 训练",
    ) < 0.50

    ent, con, ver = extract_bilingual_concepts("OpenAI 调整 API 定价并出现短暂中断 GPT-5.2")
    assert "ent:openai" in ent and "ev:pricing" in con and "ev:outage" in con and "ver:gpt-5.2" in ver

    # 2. Recluster EN + ZH pair into a single multi-source cluster while keeping different GitHub repos isolated
    it_en = Item(
        source="TechCrunch AI",
        source_type="horizon_rss",
        title="OpenAI targets trillion valuation IPO alongside custom Jalapeno chip",
        url="https://techcrunch.com/openai-ipo-chip",
        content="OpenAI plans IPO and custom AI silicon.",
        score=8.8,
        priority_tier="P0",
        tags=["ai-industry", "major-labs", "business-models"],
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "OpenAI 冲刺万亿估值上市并推出自研芯片 Jalapeño",
            "summary_zh": "报道称 OpenAI 正在筹备创纪录 IPO 并推进自研算力芯片商业化。",
            "why_it_matters": "重塑大模型商业模式与竞争格局。",
            "event_key": "openai-ipo-jalapeno-chip",
        },
    )
    it_zh = Item(
        source="36Kr AI",
        source_type="horizon_rss",
        title="消息称 OpenAI 筹划万亿估值上市，同步研发自研芯片 Jalapeño",
        url="https://36kr.com/p/openai-ipo-chip",
        content="知情人士透露 OpenAI 正在推进自研芯片和上市进程。",
        score=8.1,
        priority_tier="P1",
        tags=["ai-industry"],
        analysis={
            "analysis_mode": "fallback",
            "chinese_title": "OpenAI 筹划万亿估值上市并研发自研芯片",
            "summary_zh": "涉及 OpenAI 估值与自研芯片商业模式。",
            "event_key": "openai-zh-chip-ipo",
        },
    )
    it_policy = Item(
        source="EFF Deeplinks",
        source_type="horizon_rss",
        title="EU AI Act enforcement starts for frontier models",
        url="https://eff.org/deeplinks/ai-act-enforcement",
        content="New regulation and copyright compliance guidance.",
        score=7.6,
        priority_tier="P1",
        tags=["ai-industry", "policy-compliance"],
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "欧盟 AI 法案进入合规执法阶段",
            "summary_zh": "针对大模型数据隐私与版权监管的新规生效。",
        },
    )
    it_gh1 = Item(
        source="vLLM Releases",
        source_type="horizon_github_release",
        title="vllm-project/vllm released v0.36.0",
        url="https://github.com/vllm-project/vllm/releases/tag/v0.36.0",
        content="Release notes",
        score=8.5,
        priority_tier="P0",
        tags=["ai-industry", "github-oss"],
        metadata={"repo": "vllm-project/vllm"},
        analysis={"analysis_mode": "llm", "chinese_title": "vLLM 发布 v0.36.0"},
    )
    it_gh2 = Item(
        source="SGLang Releases",
        source_type="horizon_github_release",
        title="sgl-project/sglang released v0.36.0",
        url="https://github.com/sgl-project/sglang/releases/tag/v0.36.0",
        content="Release notes",
        score=8.4,
        priority_tier="P1",
        tags=["ai-industry", "github-oss"],
        metadata={"repo": "sgl-project/sglang"},
        analysis={"analysis_mode": "llm", "chinese_title": "SGLang 发布 v0.36.0"},
    )
    for it in (it_en, it_zh, it_policy, it_gh1, it_gh2):
        pipe.store.upsert_item(it)

    recl = pipe.recluster_corpus()
    assert recl["multi_source_clusters"] == 1
    assert pipe.store.get_item(it_en.item_id).cluster_id == pipe.store.get_item(it_zh.item_id).cluster_id
    # Different GitHub repos with same version string MUST stay in distinct clusters!
    assert pipe.store.get_item(it_gh1.item_id).cluster_id != pipe.store.get_item(it_gh2.item_id).cluster_id

    # 3. Anti-starvation sector assignment in 4D hologram scene
    holo = build_holo_scene_data(pipe.store, pipe.profile)
    node_by_id = {n["item_id"]: n for n in holo["nodes"]}
    # it_policy had ["ai-industry", "policy-compliance"] -> MUST land in policy-compliance, NOT catch-all ai-industry!
    assert node_by_id[it_policy.item_id]["topic_id"] == "policy-compliance"
    assert node_by_id[it_gh1.item_id]["topic_id"] == "github-oss"
    assert node_by_id[it_en.item_id]["topic_id"] != "ai-industry"


def test_adaptive_feedback_hunter_trial_promote_circuit_breaker_and_retention(tmp_path: Path) -> None:
    """Verify bounded feedback weight learning, SSRF-safe trial-collect promotion, >=6 failure auto-pause, and MP3 cleanup."""
    pipe = Pipeline(_make_settings(tmp_path))

    # 1. Adaptive feedback weight learning (bounded [0.6, 2.2], skips catch-all ai-industry)
    item = Item(
        source="EFF Deeplinks",
        source_type="horizon_rss",
        title="AI Regulation Update",
        url="https://eff.org/ai-reg",
        content="Policy compliance rules",
        score=7.4,
        priority_tier="P1",
        tags=["ai-industry", "policy-compliance"],
        analysis={"analysis_mode": "llm", "chinese_title": "AI 合规监管更新"},
    )
    pipe.store.upsert_item(item)
    w_before = next(t.weight for t in pipe.reload_profile().topics if t.id == "policy-compliance")
    res_pos = pipe.record_feedback_and_adapt(item.item_id, "saved", note="mobile_useful")
    w_after_pos = next(t.weight for t in pipe.reload_profile().topics if t.id == "policy-compliance")
    assert round(w_after_pos - w_before, 2) == 0.05
    assert any(t["id"] == "policy-compliance" for t in res_pos["adapted_topics"])

    res_neg = pipe.record_feedback_and_adapt(item.item_id, "not_interested", note="mobile_mute")
    w_after_neg = next(t.weight for t in pipe.reload_profile().topics if t.id == "policy-compliance")
    assert round(w_after_neg, 2) == round(w_before, 2)
    assert any(t["id"] == "policy-compliance" for t in res_neg["adapted_topics"])

    # 2. Hunter bounded trial-collect & promotion (skips failing/empty candidate, promotes verified live candidate)
    pipe.store.upsert_candidate_source(
        name="GoodRepo",
        url="https://github.com/acme/good-agent",
        source_kind="horizon_github_release",
        discovered_via="coding agent",
        quality_score=9.1,
        quality_notes="High star coding agent",
    )
    pipe.store.upsert_candidate_source(
        name="EmptyRepo",
        url="https://github.com/acme/empty-repo",
        source_kind="horizon_github_release",
        discovered_via="coding agent",
        quality_score=9.3,
        quality_notes="No releases",
    )

    async def fake_trial(src: SourceConfig, *, hours: int, timeout: float):
        if "empty-repo" in src.url:
            return [], []
        return [
            Item(
                source=src.name,
                source_type="horizon_github_release",
                title="acme/good-agent released v1.0.0",
                url="https://github.com/acme/good-agent/releases/tag/v1.0.0",
                content="First release",
            )
        ], []

    promoted_sid: list[str] = []

    async def fake_promote(candidate_id: str):
        pipe.store.update_candidate_status(candidate_id, "approved")
        row = pipe.store.upsert_dynamic_source(
            candidate_id=candidate_id,
            kind="horizon_github_release",
            name="GoodRepo",
            url="https://github.com/acme/good-agent",
            repo="acme/good-agent",
            tags=["hunter-promoted"],
            status="active",
        )
        promoted_sid.append(row["source_id"])
        return {"status": "promoted", "candidate_id": candidate_id}

    with (
        patch("argus.pipeline.fetch_source_with_diagnostics", side_effect=fake_trial),
        patch.object(pipe, "promote_candidate_async", side_effect=fake_promote),
    ):
        t_res = asyncio.run(pipe.trial_and_promote_candidates_async(max_promote=3, min_quality=8.5))

    assert t_res["promoted_count"] == 1
    assert t_res["promoted"][0]["name"] == "GoodRepo"
    assert any(s["name"] == "EmptyRepo" for s in t_res["skipped"])

    # 3. Dynamic source circuit breaker auto-pauses after >= 6 consecutive failures
    for _ in range(6):
        pipe.store.record_source_health("GoodRepo", "horizon_github_release", status="error", error="HTTP 500")
    with (
        patch("argus.pipeline.fetch_all_sources_with_metrics_async", new=AsyncMock(return_value=([], [], []))),
        patch("argus.pipeline.check_all_watches_async", new=AsyncMock(return_value=([], []))),
    ):
        asyncio.run(pipe.collect_async(flush_outbox=False, emit_p1_digest=False))
    dyn_rows = {d["source_id"]: d for d in pipe.store.list_dynamic_sources()}
    assert dyn_rows[promoted_sid[0]]["status"] == "paused"
    assert "自动熔断" in dyn_rows[promoted_sid[0]]["last_error"]

    # 4. Retention cleanup removes orphaned voice MP3s while preserving referenced & newest files
    vdir = pipe.voice_cache_dir
    vdir.mkdir(parents=True, exist_ok=True)
    for i in range(18):
        p = vdir / f"voice_{i:02d}.mp3"
        p.write_bytes(b"ID3test")
    ret = pipe.run_retention_cleanup(keep_voice_files=12)
    assert ret["removed_voice_files"] == 6
    assert ret["kept_voice_files"] == 12


def test_web_sprint_endpoints_and_mobile_feedback_isolation(tmp_path: Path) -> None:
    """Verify /api/mobile/feedback enforces paired mobile session isolation and operator Sprint 1-3 endpoints work."""
    from fastapi.testclient import TestClient
    from argus.web import create_app, create_lan_mobile_app

    pipe = Pipeline(_make_settings(tmp_path))
    item = Item(
        source="EFF Deeplinks",
        source_type="horizon_rss",
        title="AI Policy Enforcement",
        url="https://eff.org/policy-enforcement",
        content="New compliance rules",
        score=7.6,
        priority_tier="P1",
        tags=["ai-industry", "policy-compliance"],
        analysis={"analysis_mode": "llm", "chinese_title": "AI 合规执法生效"},
    )
    pipe.store.upsert_item(item)

    app = create_app(pipeline_override=pipe)
    lan_app = create_lan_mobile_app(app)
    desk = TestClient(app)
    lan = TestClient(lan_app)
    csrf = {"X-ARGUS-CSRF": "1"}

    # 1. Unauthenticated LAN call to /api/mobile/feedback MUST fail closed (401)
    r_unauth = lan.post("/api/mobile/feedback", json={"item_id": item.item_id, "label": "saved"}, headers=csrf)
    assert r_unauth.status_code == 401

    # 2. Pair a mobile session from desktop and verify scoped LAN /api/mobile/feedback succeeds & adapts topic weight
    r_pair = desk.post("/api/mobile/pairing/issue", json={"device_label": "iPhone-Test", "ttl_seconds": 120}, headers=csrf)
    assert r_pair.status_code == 200
    pair_code = r_pair.json()["pair_url_copy"].split("#pair=", 1)[1]
    r_ex = lan.post("/api/mobile/session", json={"pair_code": pair_code}, headers=csrf)
    assert r_ex.status_code == 200

    w_before = next(t.weight for t in pipe.reload_profile().topics if t.id == "policy-compliance")
    r_mfb = lan.post("/api/mobile/feedback", json={"item_id": item.item_id, "label": "saved"}, headers=csrf)
    assert r_mfb.status_code == 200
    assert any(t["id"] == "policy-compliance" for t in r_mfb.json()["adapted_topics"])
    w_after = next(t.weight for t in pipe.reload_profile().topics if t.id == "policy-compliance")
    assert round(w_after - w_before, 2) == 0.05

    # 3. Mobile session CANNOT trigger deep_research label or call desktop operator endpoints!
    r_bad_label = lan.post("/api/mobile/feedback", json={"item_id": item.item_id, "label": "deep_research"}, headers=csrf)
    assert r_bad_label.status_code == 400
    for op_path in ("/api/ops/backfill", "/api/ops/recluster", "/api/ops/retention", "/api/hunter/trial-promote"):
        r_forbid = lan.post(op_path, json={}, headers=csrf)
        assert r_forbid.status_code == 403, f"Mobile session must be blocked from {op_path}"

    # 4. Desktop operator CAN call Sprint 1-3 ops endpoints cleanly
    assert desk.post("/api/ops/backfill", json={"batch_size": 4, "daily_call_cap": 20}, headers=csrf).status_code == 200
    assert desk.post("/api/ops/recluster", json={"limit": 100}, headers=csrf).status_code == 200
    assert desk.post("/api/ops/retention", headers=csrf).status_code == 200
    assert desk.post("/api/hunter/trial-promote", json={"max_promote": 1, "min_quality": 9.9}, headers=csrf).status_code == 200


def test_codex_p1_regressions_clustering_budget_atom_validation(tmp_path: Path) -> None:
    """Targeted regression tests for every Codex Round 1 P1/P2 finding."""
    from concurrent.futures import ThreadPoolExecutor
    from argus.horizon_adapter import SourceError, _fetch_github_releases_atom
    from argus.intelligence import are_event_texts_compatible, find_related_items

    pipe = Pipeline(_make_settings(tmp_path, llm_enabled=True))

    # 1. Word-boundary alias guard: 'ratios' != 'ios' (ent:apple), 'bank' != 'ban' (ev:policy), 'ownership' != 'chip'
    ent, con, _ = extract_bilingual_concepts("Financial ratios and bank ownership report")
    assert "ent:apple" not in ent
    assert "ev:policy" not in con
    assert "ev:chip" not in con

    # 2. SemVer pre-release isolation + same-version outage vs release isolation
    assert are_event_texts_compatible("openai/codex 0.181.0-alpha.33", "openai/codex 0.181.0-alpha.34") is False
    assert compute_bilingual_event_match_score("openai/codex 0.181.0-alpha.33", "openai/codex 0.181.0-alpha.34") == 0.0
    assert are_event_texts_compatible("OpenAI GPT-5.2 released", "OpenAI GPT-5.2 elevated errors outage") is False

    # 3. Online apply_analysis_to_item rejects cross-entity high lexical overlap AND >72h stale clusters
    now = datetime.now(timezone.utc)
    it_google = Item(
        source="TechCrunch AI",
        source_type="horizon_rss",
        title="Google resets weekly coding assistant quota limits for all pro subscribers",
        url="https://techcrunch.com/google-quota",
        content="Quota reset details",
        published_at=now.isoformat(),
        score=8.0,
    )
    apply_analysis_to_item(
        it_google,
        IntelligenceAnalysis(
            chinese_title="Google 重置全体订阅用户每周编程助手配额上限",
            summary_zh="Google 调整配额。",
            why_it_matters="直接影响编程助手周配额与研发成本。",
            facts=[FactClaim(statement="Google 重置配额", source_ids=["S1"])],
            model_judgment="建议跟踪 Google 配额策略变化。",
            timeliness=TimelinessLevel.RECENT,
            source_credibility=0.85,
            user_value_score=8.0,
            priority_tier=PriorityTier.P1,
            event_key="google-weekly-coding-quota-reset",
            analysis_mode="llm",
        ),
        store=pipe.store,
    )
    pipe.store.upsert_item(it_google)

    it_openai = Item(
        source="The Verge AI",
        source_type="horizon_rss",
        title="OpenAI resets weekly coding assistant quota limits for all pro subscribers",
        url="https://theverge.com/openai-quota",
        content="Quota reset details",
        published_at=now.isoformat(),
        score=8.0,
    )
    apply_analysis_to_item(
        it_openai,
        IntelligenceAnalysis(
            chinese_title="OpenAI 重置全体订阅用户每周编程助手配额上限",
            summary_zh="OpenAI 调整配额。",
            why_it_matters="直接影响 OpenAI 编程助手订阅用量。",
            facts=[FactClaim(statement="OpenAI 重置配额", source_ids=["S1"])],
            model_judgment="建议跟踪 OpenAI 配额策略变化。",
            timeliness=TimelinessLevel.RECENT,
            source_credibility=0.85,
            user_value_score=8.0,
            priority_tier=PriorityTier.P1,
            event_key="openai-weekly-coding-quota-reset",
            analysis_mode="llm",
        ),
        store=pipe.store,
    )
    assert it_openai.cluster_id != it_google.cluster_id  # cross-entity high overlap MUST NOT merge!

    # >72h temporal isolation in online apply_analysis_to_item
    old_ts = (now - timedelta(days=6)).replace(microsecond=0).isoformat()
    with pipe.store.connection() as db:
        db.execute("UPDATE event_clusters SET last_seen_at=? WHERE cluster_id=?", (old_ts, it_google.cluster_id))
    it_google_later = Item(
        source="Ars Technica",
        source_type="horizon_rss",
        title="Google resets weekly coding assistant quota limits for all pro subscribers again",
        url="https://arstechnica.com/google-quota-week2",
        content="Second week reset",
        published_at=now.isoformat(),
        score=8.0,
    )
    apply_analysis_to_item(
        it_google_later,
        IntelligenceAnalysis(
            chinese_title="Google 再次重置全体订阅用户每周编程助手配额上限",
            summary_zh="Google 一周后再次重置全体订阅用户编程助手每周配额。",
            why_it_matters="代表新一周期的配额刷新事件。",
            facts=[FactClaim(statement="Google 再次重置配额", source_ids=["S1"])],
            model_judgment="属于不同时间窗口的独立事件。",
            timeliness=TimelinessLevel.RECENT,
            source_credibility=0.85,
            user_value_score=8.0,
            priority_tier=PriorityTier.P1,
            event_key="google-weekly-coding-quota-reset-w2",
            analysis_mode="llm",
        ),
        store=pipe.store,
    )
    assert it_google_later.cluster_id != it_google.cluster_id

    # 4. find_related_items enforces cross-repo isolation on github_trending as well
    gh_a = Item(
        source="GitHub Trending",
        source_type="github_trending",
        title="GitHub Trending: acme/alpha-agent coding harness",
        url="https://github.com/acme/alpha-agent",
        content="Agent harness",
    )
    gh_b = Item(
        source="GitHub Trending",
        source_type="github_trending",
        title="GitHub Trending: acme/beta-agent coding harness",
        url="https://github.com/acme/beta-agent",
        content="Agent harness",
    )
    assert find_related_items(gh_a, [gh_b]) == []

    # 5. Atomic SQLite backfill reservation under concurrency: 4 threads competing for cap=1 -> strictly 1 wins!
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: pipe.store.reserve_llm_backfill_call(daily_call_cap=1, day_key="2026-12-30"), range(4)))
    assert results.count(True) == 1
    assert results.count(False) == 3
    assert pipe.store.get_llm_usage_today("2026-12-30")["calls"] == 1

    # 6. Non-XML Content-Type or malformed XML (even with partial entries, bozo=True) MUST raise SourceError
    bad_responses = [
        MagicMock(
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            content=b"<!doctype html><html><body>Rate limit / Sign in</body></html>",
        ),
        MagicMock(
            status_code=200,
            headers={"content-type": "application/json"},
            content=b'{"message": "rate limited"}',
        ),
        MagicMock(
            status_code=200,
            headers={"content-type": "application/atom+xml"},
            content=b'<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>v1.0</title><unclosed>',
        ),
    ]
    src_gh = SourceConfig(kind="horizon_github_release", name="TestRepo", repo="acme/demo", max_items=5)
    for bad_resp in bad_responses:
        with patch("argus.horizon_adapter.safe_async_request", new=AsyncMock(return_value=bad_resp)):
            with pytest.raises(SourceError):
                asyncio.run(_fetch_github_releases_atom("acme/demo", src_gh, now - timedelta(days=2), 10.0))


