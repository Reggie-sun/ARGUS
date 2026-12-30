"""Tests for Phase B (High-Volume Selection Funnel, Match Reasons, Source/Keyword Muting, Daily LLM Cap)
and Phase A (Isolated Official Antigravity CLI `agy_cli` Analysis Backend & Security Boundaries).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from argus.analytics import build_analytics_overview, build_holo_scene_data
from argus.config import Settings
from argus.intelligence import build_match_reasons, pre_score_item
from argus.llm import AGY_STRICT_ISOLATION_SETTINGS, AgyCliRunner, AurelisClient, LLMError
from argus.models import DeliveryPolicy, Item
from argus.pipeline import Pipeline
from argus.web import create_app, create_lan_mobile_app


def _make_settings(tmp_path: Path, *, llm_enabled: bool = False, daily_cap: int = 120) -> Settings:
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
            p1_threshold=6.5,
            p2_threshold=4.5,
            daily_llm_call_cap=daily_cap,
        ),
    )


def test_phase_b_funnel_match_reasons_mute_source_keyword_and_read_on_negative(tmp_path: Path) -> None:
    """Verify deterministic match reasons, 1-click source/keyword muting, preservation across topic edits,
    immediate funnel/holo hiding, and auto-mark-read on negative feedback."""
    pipe = Pipeline(_make_settings(tmp_path))

    it_keep = Item(
        source="OpenAI News",
        source_type="horizon_rss",
        title="OpenAI cuts API pricing and adjusts rate limit tiers",
        url="https://openai.com/news/pricing-cut",
        content="New API pricing and quota tiers announced today.",
        score=8.8,
        priority_tier="P0",
        tags=["ai-industry", "pricing-service-changes"],
        cluster_id="evt-price-1",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "OpenAI 下调 API 定价并调整速率限额",
            "summary_zh": "OpenAI 宣布 API 降价与新配额。",
            "why_it_matters": "直接降低开发与调用成本。",
            "timeliness": "breaking",
        },
    )
    it_corroborate = Item(
        source="TechCrunch AI",
        source_type="horizon_rss",
        title="OpenAI slashes token pricing across enterprise tiers",
        url="https://techcrunch.com/openai-pricing-cut",
        content="Second independent confirmation of OpenAI pricing cut.",
        score=8.1,
        priority_tier="P1",
        tags=["pricing-service-changes"],
        cluster_id="evt-price-1",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "外媒证实 OpenAI 企业版大幅降价",
            "summary_zh": "多信源印证 OpenAI 降价。",
        },
    )
    it_noisy_src = Item(
        source="Noisy Tabloid RSS",
        source_type="horizon_rss",
        title="Celebrity AI gossip roundup",
        url="https://tabloid.example/gossip",
        content="Low-value celebrity gossip.",
        score=6.8,
        priority_tier="P1",
        tags=["ai-industry"],
        analysis={"analysis_mode": "llm", "chinese_title": "AI 娱乐八卦合集"},
    )
    it_noisy_kw = Item(
        source="GameWire RSS",
        source_type="horizon_rss",
        title="New Crypto Casino NFT Game launches AI NPC",
        url="https://gamewire.example/nft-casino",
        content="Crypto casino gaming token.",
        score=7.0,
        priority_tier="P1",
        tags=["ai-products-startups"],
        analysis={"analysis_mode": "llm", "chinese_title": "链游推出 AI NPC"},
    )
    for it in (it_keep, it_corroborate, it_noisy_src, it_noisy_kw):
        pipe.store.upsert_item(it)

    # 1. Deterministic match reasons show matched topic + weight AND multi-source corroboration
    reasons = build_match_reasons(
        it_keep,
        pipe.profile,
        cluster_size=2,
        cluster_sources=["OpenAI News", "TechCrunch AI"],
    )
    joined_zh = " | ".join(r["zh"] for r in reasons)
    assert "产品价格与服务变化" in joined_zh
    assert "2 个来源" in joined_zh

    app = create_app(pipeline_override=pipe)
    lan_app = create_lan_mobile_app(app)
    desk = TestClient(app)
    lan = TestClient(lan_app)
    csrf = {"X-ARGUS-CSRF": "1"}

    # 2. Mute noisy source & noisy keyword via API; verify immediately hidden from overview, items(signal), and holo!
    r_ms = desk.post("/api/profile/mute-source", json={"source": "Noisy Tabloid RSS", "mute": True}, headers=csrf)
    assert r_ms.status_code == 200
    assert "Noisy Tabloid RSS" in r_ms.json()["muted_sources"]

    r_mk = desk.post("/api/profile/mute-keyword", json={"keyword": "Crypto Casino", "mute": True}, headers=csrf)
    assert r_mk.status_code == 200
    assert "Crypto Casino" in r_mk.json()["muted_keywords"]

    # Updating a topic MUST preserve muted_sources!
    t0 = pipe.reload_profile().topics[0]
    r_tu = desk.post("/api/profile/topics", json=t0.model_dump(), headers=csrf)
    assert r_tu.status_code == 200
    assert "Noisy Tabloid RSS" in r_tu.json()["muted_sources"]

    # Pre-scorer immediately drops muted source to 0.5
    s_muted, tags_muted = pre_score_item(it_noisy_src, pipe.reload_profile(), pipe.store)
    assert s_muted == 0.5 and tags_muted == ["muted_source"]

    ov = build_analytics_overview(pipe.store, pipe.reload_profile(), pipe.settings.delivery, scope="signal")
    q_ids = {x["item_id"] for x in ov["decision_queue"]}
    assert it_keep.item_id in q_ids
    assert it_noisy_src.item_id not in q_ids
    assert it_noisy_kw.item_id not in q_ids
    assert ov["context"]["muted_hidden_count"] == 2
    keep_row = next(x for x in ov["decision_queue"] if x["item_id"] == it_keep.item_id)
    assert keep_row["cluster_size"] == 2
    assert len(keep_row["match_reasons"]) >= 2

    holo = build_holo_scene_data(pipe.store, pipe.reload_profile(), scope="signal")
    holo_ids = {n["item_id"] for n in holo["nodes"]}
    assert it_noisy_src.item_id not in holo_ids
    assert it_noisy_kw.item_id not in holo_ids
    assert it_keep.item_id in holo_ids

    # Scope='all' still allows inspecting muted items so nothing is permanently lost
    r_all = desk.get("/api/items?scope=all&compact=true")
    assert r_all.status_code == 200
    assert len(r_all.json()) == 4

    # 3. Negative feedback adapts weight (-0.05) AND auto-marks item read!
    w_before = next(t.weight for t in pipe.reload_profile().topics if t.id == "pricing-service-changes")
    r_fb = desk.post(f"/api/items/{it_corroborate.item_id}/feedback", json={"label": "not_interested"}, headers=csrf)
    assert r_fb.status_code == 200
    assert it_corroborate.item_id in pipe.store.read_item_ids()
    w_after = next(t.weight for t in pipe.reload_profile().topics if t.id == "pricing-service-changes")
    assert round(w_before - w_after, 2) == 0.05

    # 4. LAN mobile clients MUST be blocked (403) from desktop profile mute & agy-status routes!
    r_pair = desk.post("/api/mobile/pairing/issue", json={"device_label": "Phone", "ttl_seconds": 120}, headers=csrf)
    pair_code = r_pair.json()["pair_url_copy"].split("#pair=", 1)[1]
    assert lan.post("/api/mobile/session", json={"pair_code": pair_code}, headers=csrf).status_code == 200
    assert lan.post("/api/profile/mute-source", json={"source": "X", "mute": True}, headers=csrf).status_code == 403
    assert lan.post("/api/profile/mute-keyword", json={"keyword": "X", "mute": True}, headers=csrf).status_code == 403
    assert lan.get("/api/ops/agy-status").status_code == 403


def test_phase_b_daily_llm_call_cap_enforced_in_collect(tmp_path: Path) -> None:
    """Verify daily_llm_call_cap atomically caps collect_async LLM calls and cleanly falls back to free local summary."""
    pipe = Pipeline(_make_settings(tmp_path, llm_enabled=True, daily_cap=1))
    from argus.models import FactClaim, IntelligenceAnalysis, PriorityTier, TimelinessLevel

    item1 = Item(
        source="OpenAI News",
        source_type="horizon_rss",
        title="OpenAI launches GPT-7 pricing tier update",
        url="https://openai.com/news/gpt7-pricing",
        content="Major OpenAI API pricing update for coding agents.",
    )
    item2 = Item(
        source="DeepMind Blog",
        source_type="horizon_rss",
        title="DeepMind announces Gemini 5 open weights pricing",
        url="https://deepmind.google/gemini5-pricing",
        content="DeepMind releases open weights and new pricing.",
    )

    llm_calls = []

    def fake_analyze(it: Item, **_kwargs):
        llm_calls.append(it.item_id)
        pipe._on_llm_usage("deepseek", 300, 150, 450, "json")
        return IntelligenceAnalysis(
            chinese_title="官方发布重要更新",
            summary_zh="已完成大模型中文深度精析。",
            why_it_matters="直接影响定价与模型选型。",
            facts=[FactClaim(statement="官方发布定价更新", source_ids=["S1"])],
            model_judgment="建议持续关注定价变动。",
            timeliness=TimelinessLevel.BREAKING,
            source_credibility=0.9,
            user_value_score=8.5,
            priority_tier=PriorityTier.P0,
            event_key="pricing-update-1",
            analysis_mode="llm",
        )

    with (
        patch("argus.pipeline.fetch_all_sources_with_metrics_async", new=AsyncMock(return_value=([item1, item2], [], []))),
        patch("argus.pipeline.check_all_watches_async", new=AsyncMock(return_value=([], []))),
        patch.object(pipe.llm, "analyze_item", side_effect=fake_analyze),
    ):
        rep = asyncio.run(pipe.collect_async(flush_outbox=False, emit_p1_digest=False))

    # Strictly 1 LLM call allowed under daily_cap=1; 2nd item fell back to free local summary!
    assert len(llm_calls) == 1
    assert rep.analyzed_llm == 1
    assert rep.analyzed_fallback == 1
    assert pipe.store.get_llm_usage_today()["calls"] == 1


def test_phase_a_agy_cli_strict_isolation_no_silent_paid_fallback_and_usage(tmp_path: Path) -> None:
    """Verify AgyCliRunner enforces exhaustive 7-namespace deny settings, clean env without API keys,
    safe model validation, cooldown on quota exhaustion, and ZERO silent fallback to paid Aurelis by default."""
    fake_bin = tmp_path / "fake-agy"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    captured: dict = {}

    def fake_bounded_run(cmd, *, input_bytes=b"", cwd=None, env=None, timeout=None, max_stdout_bytes=None, max_stderr_bytes=None):
        captured["cmd"] = list(cmd)
        captured["stdin"] = input_bytes.decode("utf-8", errors="replace")
        captured["cwd"] = cwd
        captured["env"] = dict(env or {})
        settings_idx = cmd.index("--settings") + 1
        captured["settings"] = json.loads(Path(cmd[settings_idx]).read_text(encoding="utf-8"))
        out = {
            "event": "result",
            "result": {
                "status": "SUCCESS",
                "structured_output": {
                    "chinese_title": "Anthropic 发布 Claude Code 新版",
                    "english_title": "Anthropic ships Claude Code update",
                    "summary_zh": "本次更新提升了 MCP 流式工具响应速度并优化了沙箱稳定性。",
                    "summary_en": "Improves MCP streaming speed and sandbox stability.",
                    "facts": [{"statement": "Anthropic 发布了新版 Claude Code", "source_ids": ["S1"], "quote_or_detail": "v2.1"}],
                    "inferences": [],
                    "rumors": [],
                    "model_judgment": "值得编码 Agent 用户立即升级体验。",
                    "why_it_matters": "直接提升编码代理日常开发效率。",
                    "action_items": ["升级本机 Claude Code"],
                    "timeliness": "recent",
                    "source_credibility": 0.9,
                    "user_value_score": 8.4,
                    "priority_tier": "P1",
                    "topic_tags": ["ai-agent-harness"],
                    "event_key": "anthropic-claude-code-update",
                },
                "usage": {"input_tokens": 1200, "output_tokens": 310, "total_tokens": 1510},
            },
        }
        return 0, json.dumps(out) + "\n", ""

    usage_events: list = []
    client = AurelisClient(
        base_url="https://aurelisapi.com/v1",
        api_key="sk-secret-must-never-leak-to-agy-env",
        model="deepseek/deepseek-v4.1-flash-1017",
        enabled=True,
        provider="agy_cli",
        agy_model="gemini-4-hydrogen-low",
        agy_fallback_to_aurelis=False,
        agy_bin=str(fake_bin),
        usage_callback=lambda *args: usage_events.append(args),
    )

    sample = Item(
        source="Claude Code Releases",
        source_type="horizon_github_release",
        title="anthropics/claude-code released v2.1.358",
        url="https://github.com/anthropics/claude-code/releases/tag/v2.1.358",
        content="Faster MCP streaming and sandbox hardening.",
    )

    with patch.dict(os.environ, {"AURELIS_API_KEY": "sk-env-secret-1234567890"}):
        with patch("argus.llm._run_bounded_subprocess", side_effect=fake_bounded_run):
            an = client.analyze_item(sample, profile_summary="AI Agent / Coding Agent")

    assert an.analysis_mode == "llm"
    assert an.chinese_title == "Anthropic 发布 Claude Code 新版"
    assert usage_events and usage_events[0][0] == "agy:gemini-4-hydrogen-low" and usage_events[0][3] == 1510

    # Verify strict zero-tool / zero-MCP isolation settings, stdin prompt delivery (zero cmdline leak), & clean env
    st = captured["settings"]
    assert st["toolPermission"] == "strict"
    assert st["allowNonWorkspaceAccess"] is False
    assert st["enableTerminalSandbox"] is True
    assert set(st["permissions"]["deny"]) == set(AGY_STRICT_ISOLATION_SETTINGS["permissions"]["deny"])
    assert "--no-server" in captured["cmd"]
    assert "--sandbox" in captured["cmd"]
    assert "--disable-slash-commands" in captured["cmd"]
    assert "--input-format" in captured["cmd"] and "stream-json" in captured["cmd"]
    assert "-p" not in captured["cmd"]
    assert "v2.1.358" not in " ".join(captured["cmd"])
    assert "v2.1.358" in captured["stdin"]
    assert "--json-schema" in captured["cmd"]
    assert "AURELIS_API_KEY" not in captured["env"]
    assert captured["env"]["CROSS_REVIEW_DEPTH"] == "1"

    # Codex P1: Invalid provider MUST raise ValueError / ValidationError (NEVER silently fall back to paid Aurelis!)
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        DeliveryPolicy(llm_provider="agy_typo")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AurelisClient(base_url="https://aurelisapi.com/v1", api_key="k", model="m", provider="agy_typo")

    # Invalid model slug rejected (no flag injection)
    runner = AgyCliRunner(binary_path=str(fake_bin))
    with pytest.raises(LLMError):
        runner.complete(model="--dangerously-skip-permissions", system_prompt="s", user_prompt="u")

    # Codex P1: Per-actual-request budget cap prevents schema retries from exceeding cap=1!
    budget_calls = [0]

    def cap1_reserver() -> bool:
        if budget_calls[0] >= 1:
            return False
        budget_calls[0] += 1
        return True

    bad_json_resp = (0, json.dumps({"event": "result", "result": {"status": "SUCCESS", "response": "not valid json"}}) + "\n", "")
    capped_cli = AurelisClient(
        base_url="",
        api_key="",
        model="",
        enabled=True,
        provider="agy_cli",
        agy_model="gemini-4-hydrogen-low",
        agy_bin=str(fake_bin),
        budget_reserver=cap1_reserver,
    )
    with patch("argus.llm._run_bounded_subprocess", return_value=bad_json_resp) as mock_sub:
        with pytest.raises(LLMError):
            capped_cli.analyze_item(sample, profile_summary="AI Agent")
        # Attempt 1 consumed the 1 slot; retry attempt 2 was blocked BEFORE spawning subprocess!
        assert mock_sub.call_count == 1
        assert budget_calls[0] == 1

    # Codex P1: Quota exhaustion sets cooldown INSIDE lock so queued concurrent calls abort without spawning 2nd process!
    from concurrent.futures import ThreadPoolExecutor

    quota_fail = (1, "", "Error: Five hour quota limit reached (429)")
    spawn_counter = [0]

    def slow_quota_fail(*_args, **_kwargs):
        import time as _t
        spawn_counter[0] += 1
        _t.sleep(0.05)
        return quota_fail

    with (
        patch("argus.llm._run_bounded_subprocess", side_effect=slow_quota_fail),
        patch("argus.llm.safe_async_request", new=AsyncMock()) as mock_aurelis_http,
    ):
        def _run_one(_i: int) -> str:
            try:
                client.analyze_item(sample, profile_summary="AI Agent")
                return "ok"
            except LLMError as exc:
                return str(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            errs = list(pool.map(_run_one, range(2)))
        assert spawn_counter[0] == 1  # 2nd queued thread immediately hit lock-protected cooldown!
        assert any("cooldown" in e.lower() for e in errs)
        assert mock_aurelis_http.await_count == 0
        assert client.agy_runner.cooldown_remaining_sec > 0

    # Codex Round 2 P1-1: Manual backfill passing daily_call_cap=80 MUST NOT exceed global daily_llm_call_cap=1!
    pipe_cap = Pipeline(_make_settings(tmp_path / "cap_check", llm_enabled=True, daily_cap=1))
    fb_it = Item(
        source="TechCrunch AI",
        source_type="horizon_rss",
        title="Anthropic pricing update",
        url="https://techcrunch.com/anthropic-p",
        content="Pricing details",
        score=8.5,
        priority_tier="P0",
        analysis={"analysis_mode": "fallback", "chinese_title": "调价"},
    )
    pipe_cap.store.upsert_item(fb_it)
    pipe_cap.store.reserve_llm_call(daily_call_cap=1, is_backfill=False)  # global cap=1 already exhausted!
    with patch.object(pipe_cap.llm, "analyze_item") as mock_bf_analyze:
        bf_res = asyncio.run(pipe_cap.run_llm_backfill_async(batch_size=8, daily_call_cap=80))
        assert bf_res["cap_reached"] is True
        assert bf_res["upgraded"] == 0
        assert mock_bf_analyze.call_count == 0

    # Codex Round 2 P1-2: True streaming stdout overflow kills real subprocess immediately and raises LLMError!
    from argus.llm import _run_bounded_subprocess
    with pytest.raises(LLMError, match="safety cap"):
        _run_bounded_subprocess(
            ["/usr/bin/python3", "-c", "import sys; sys.stdout.write('A' * 65536); sys.stdout.flush()"],
            input_bytes=b"",
            cwd=str(tmp_path),
            env={"PATH": "/usr/bin:/bin"},
            timeout=10.0,
            max_stdout_bytes=8192,
            max_stderr_bytes=4096,
        )

    # Codex P2: MutedKeywordsRequest rejects oversized lists (422) instead of silently truncating
    pipe = Pipeline(_make_settings(tmp_path))
    desk = TestClient(create_app(pipeline_override=pipe))
    r_over = desk.post("/api/profile/muted", json={"muted_keywords": [f"kw{i}" for i in range(125)]}, headers={"X-ARGUS-CSRF": "1"})
    assert r_over.status_code == 422

    # ops_status echoes non-secret provider & daily budget cap cleanly after update
    r_set = desk.post(
        "/api/delivery/settings",
        json={"llm_provider": "agy_cli", "agy_model": "gemini-4-hydrogen-low", "daily_llm_call_cap": 60, "agy_fallback_to_aurelis": False},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_set.status_code == 200
    dp = r_set.json()["delivery_policy"]
    assert dp["llm_provider"] == "agy_cli"
    assert dp["agy_model"] == "gemini-4-hydrogen-low"
    assert dp["daily_llm_call_cap"] == 60
    assert dp["agy_fallback_to_aurelis"] is False
    # Verify independent GET /api/ops/status readback matches after refresh
    r_get_ops = desk.get("/api/ops/status")
    assert r_get_ops.status_code == 200
    assert r_get_ops.json()["delivery_policy"]["llm_provider"] == "agy_cli"
    assert r_get_ops.json()["delivery_policy"]["daily_llm_call_cap"] == 60
