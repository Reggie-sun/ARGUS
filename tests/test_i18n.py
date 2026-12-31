"""Comprehensive bilingual (zh-CN / en) internationalization test suite for ARGUS."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from argus.analytics import build_holo_scene_data, parse_natural_language_lens, serialize_item_summary
from argus.config import Settings
from argus.delivery import export_obsidian_card, render_item
from argus.i18n import (
    LENS_LABELS,
    TOPIC_LABELS,
    VOICE_CATALOG,
    default_voice_for_lang,
    detect_request_language,
    format_bilingual_voice_labels,
    has_cjk,
    normalize_language,
    resolve_address_title,
    resolve_item_summary,
    resolve_item_title,
    resolve_voice_for_lang,
    translate_lens_meta,
    translate_topic_name,
)
from argus.intelligence import (
    answer_memory_question,
    apply_analysis_to_item,
    build_structured_briefing,
    format_chinese_intel_card,
    generate_period_report,
    run_deep_research,
)
from argus.llm import AurelisClient
from argus.models import DeliveryPolicy, FactClaim, IntelligenceAnalysis, Item, PriorityTier, TimelinessLevel
from argus.pipeline import Pipeline
from argus.store import Store
from argus.voice import (
    ALLOWED_VOICES,
    ALLOWED_VOICES_META,
    build_briefing_broadcast_script,
    build_items_broadcast_script,
    detect_host_endpoints,
)
from argus.web import create_app, create_lan_mobile_app


def _make_sample_item(
    *,
    item_id: str = "item-bilingual-01",
    title: str = "OpenAI launches Codex v2 autonomous agent runtime",
    chinese_title: str = "OpenAI 发布 Codex v2 自主智能体运行时",
    english_title: str = "OpenAI Launches Codex v2 Autonomous Agent Runtime",
    summary_zh: str = "OpenAI 正式推出 Codex v2，支持多仓库并行沙箱执行与工具编排。",
    summary_en: str = "OpenAI launched Codex v2 with multi-repo sandboxed execution and tool orchestration.",
    output_language: str = "zh-CN",
    score: float = 8.9,
    tier: str = "P0",
) -> Item:
    now = datetime.now(timezone.utc)
    published_iso = (now - timedelta(hours=1)).isoformat()
    collected_iso = (now - timedelta(minutes=55)).isoformat()
    return Item(
        item_id=item_id,
        source="OpenAI Blog",
        source_type="horizon_rss",
        title=title,
        url="https://openai.com/index/codex-v2/",
        published_at=published_iso,
        collected_at=collected_iso,
        content="OpenAI announced Codex v2 with parallel sandbox execution and lower API latency.",
        score=score,
        priority_tier=tier,
        tags=["frontier-labs", "ai-agent-harness"],
        analysis={
            "chinese_title": chinese_title,
            "english_title": english_title,
            "summary_zh": summary_zh,
            "summary_en": summary_en,
            "output_language": output_language,
            "facts": [
                {
                    "statement": "OpenAI released Codex v2 with sandboxed execution.",
                    "source_ids": ["S1"],
                    "quote_or_detail": "parallel sandbox execution",
                }
            ],
            "inferences": ["Coding agent competition will intensify."],
            "rumors": [],
            "model_judgment": "High strategic impact for coding workflows.",
            "why_it_matters": "Directly affects frontier labs and coding agent harness choices.",
            "action_items": ["Benchmark Codex v2 against existing agent workflows."],
            "timeliness": "breaking",
            "source_credibility": 0.92,
            "user_value_score": score,
            "priority_tier": tier,
            "topic_tags": ["frontier-labs", "ai-agent-harness"],
            "event_key": "openai-codex-v2-2026-12",
            "analysis_mode": "llm",
            "evidence_sources": {
                "S1": {
                    "item_id": item_id,
                    "source": "OpenAI Blog",
                    "source_type": "horizon_rss",
                    "title": title,
                    "url": "https://openai.com/index/codex-v2/",
                    "published_at": published_iso,
                }
            },
        },
    )


def _make_isolated_pipeline(tmp_path: Path) -> Pipeline:
    cfg = tmp_path / "argus.config.json"
    settings = Settings.load(str(cfg))
    settings.db_path = tmp_path / "argus.sqlite3"
    settings.obsidian_dir = tmp_path / "obsidian"
    settings.llm_enabled = False
    settings.delivery.voice_engine = "browser_only"
    settings.delivery.apprise_urls_file = str(tmp_path / "apprise.urls")
    settings.delivery.webhook_url_file = str(tmp_path / "webhook.url")
    settings.config_path = cfg
    pipe = Pipeline(settings)
    pipe.store.upsert_item(_make_sample_item())
    return pipe


# ---------- 1. Core i18n Helpers ----------


def test_normalize_and_detect_language() -> None:
    assert normalize_language(None) == "zh-CN"
    assert normalize_language("") == "zh-CN"
    assert normalize_language("zh") == "zh-CN"
    assert normalize_language("zh_Hans") == "zh-CN"
    assert normalize_language("en") == "en"
    assert normalize_language("en-US") == "en"
    assert normalize_language("EN_GB") == "en"
    assert normalize_language("english") == "en"
    assert normalize_language("fr-FR", default="en") == "en"

    assert detect_request_language(explicit="en", accept_language="zh-CN,zh;q=0.9") == "en"
    assert detect_request_language(explicit=None, accept_language="en-US,en;q=0.9,zh-CN;q=0.8") == "en"
    assert detect_request_language(explicit=None, accept_language="zh-CN;q=0.4, en-US;q=0.9") == "en"
    assert detect_request_language(explicit=None, accept_language="en-US;q=0, zh-CN;q=0.8") == "zh-CN"
    assert detect_request_language(explicit=None, accept_language="zh-CN,en;q=0.8") == "zh-CN"
    assert detect_request_language(explicit=None, accept_language=None, default="zh-CN") == "zh-CN"


def test_voice_topic_lens_and_item_resolution() -> None:
    assert default_voice_for_lang("zh-CN") == "zh-CN-YunxiNeural"
    assert default_voice_for_lang("en") == "en-US-AndrewNeural"
    assert resolve_voice_for_lang("zh-CN-YunxiNeural", "en") == "en-US-AndrewNeural"
    assert resolve_voice_for_lang("en-GB-RyanNeural", "en") == "en-GB-RyanNeural"
    assert resolve_voice_for_lang("en-GB-RyanNeural", "zh-CN") == "zh-CN-YunxiNeural"
    assert set(VOICE_CATALOG.keys()) == set(ALLOWED_VOICES)
    assert set(VOICE_CATALOG.keys()) == set(ALLOWED_VOICES_META.keys())
    assert len(format_bilingual_voice_labels("en")) == 8

    for tid in TOPIC_LABELS:
        assert translate_topic_name(tid, "fallback", "en")
        assert translate_topic_name(tid, "fallback", "zh-CN")
    assert translate_topic_name("custom-topic", "My Custom", "en") == "My Custom"

    for lid in LENS_LABELS:
        name_en, desc_en = translate_lens_meta(lid, "fallback", "desc", "en")
        assert name_en and not has_cjk(name_en)
        assert desc_en and not has_cjk(desc_en)

    assert resolve_address_title("指挥官", "en") == "Commander"
    assert resolve_address_title("Captain", "en") == "Captain"
    assert resolve_address_title("", "zh-CN") == "指挥官"

    item = _make_sample_item()
    assert resolve_item_title(item, "en") == "OpenAI Launches Codex v2 Autonomous Agent Runtime"
    assert resolve_item_title(item, "zh-CN") == "OpenAI 发布 Codex v2 自主智能体运行时"
    assert resolve_item_summary(item, "en").startswith("OpenAI launched Codex v2")
    assert resolve_item_summary(item, "zh-CN").startswith("OpenAI 正式推出 Codex v2")


# ---------- 2. Models & Config ----------


def test_models_backwards_compatibility_and_env_language(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Old analysis JSON without english_title / summary_en / output_language must still validate cleanly
    legacy_payload = {
        "chinese_title": "旧版中文情报标题示例测试",
        "summary_zh": "旧版摘要内容，用于验证向后兼容模式在缺少英文字段时仍能正常校验通过。",
        "facts": [{"statement": "原始来源发布了测试公告与产品更新详情。", "source_ids": ["S1"], "quote_or_detail": "release quote"}],
        "inferences": [],
        "rumors": [],
        "model_judgment": "稳健且与核心工作流高度相关，值得持续跟踪。",
        "why_it_matters": "直接关系到用户关注的 AI 工程与行业趋势方向。",
        "action_items": ["继续跟进官方后续版本发布说明。"],
        "timeliness": "recent",
        "source_credibility": 0.8,
        "user_value_score": 7.4,
        "priority_tier": "P1",
        "topic_tags": ["ai-industry"],
        "event_key": "legacy-event",
    }
    parsed = IntelligenceAnalysis.model_validate(legacy_payload)
    assert parsed.english_title == ""
    assert parsed.summary_en == ""
    assert parsed.output_language == "zh-CN"

    pol = DeliveryPolicy(language="en-US")
    assert pol.language == "en"

    monkeypatch.setenv("ARGUS_LANGUAGE", "en")
    s = Settings.load(str(tmp_path / "missing.config.json"))
    assert s.delivery.language == "en"


# ---------- 3. Voice & Delivery Bilingual Rendering ----------


def test_voice_scripts_and_endpoints_bilingual() -> None:
    item = _make_sample_item()
    title_en, script_en, dur_en = build_items_broadcast_script([item], address_title="指挥官", lang="en")
    assert "Commander" in script_en
    assert "OpenAI Launches Codex v2" in script_en
    assert "[P0]" in title_en
    assert dur_en >= 8
    assert not has_cjk(title_en)

    title_zh, script_zh, _ = build_items_broadcast_script([item], address_title="指挥官", lang="zh-CN")
    assert "指挥官" in script_zh
    assert "OpenAI 发布 Codex v2" in script_zh
    assert "[P0]" in title_zh

    brief_en = {
        "title": "ARGUS 5-Minute Core Briefing (2026-12-29)",
        "item_ids": ["item-bilingual-01"],
        "sections": [{"id": "p0", "title": "P0 Critical", "items": [{"title": "Codex v2 launched", "summary": "Parallel sandboxes."}]}],
        "action_items": ["Benchmark Codex v2."],
    }
    _, b_script_en, _ = build_briefing_broadcast_script(brief_en, address_title="指挥官", lang="en")
    assert "Commander" in b_script_en
    assert "Codex v2 launched" in b_script_en
    assert "End of core briefing" in b_script_en

    ep_en = detect_host_endpoints(port=18520, configured_base_url="https://argus.example.ts.net", lang="en")
    assert any("Custom Mobile URL" in o["label"] for o in ep_en["options"])


def test_delivery_render_and_obsidian_export_bilingual(tmp_path: Path) -> None:
    item = _make_sample_item()
    rendered_en = render_item(item, lang="en")
    assert "OpenAI Launches Codex v2 Autonomous Agent Runtime" in rendered_en
    assert "Source:" in rendered_en
    assert "OpenAI launched Codex v2" in rendered_en

    rendered_zh = render_item(item, lang="zh-CN")
    assert "OpenAI 发布 Codex v2 自主智能体运行时" in rendered_zh
    assert "来源：" in rendered_zh

    card_path = export_obsidian_card(item, tmp_path / "obsidian", lang="en")
    card_text = card_path.read_text(encoding="utf-8")
    assert 'language: "en"' in card_text
    assert "original_title:" in card_text
    assert "**Event Cluster**" in card_text


# ---------- 4. LLM, Intelligence & Analytics ----------


def test_llm_fallback_and_mocked_bilingual_analysis(tmp_path: Path) -> None:
    item = _make_sample_item()
    fb_en = AurelisClient.fallback_analysis(item, reason="LLM disabled", lang="en")
    assert fb_en.output_language == "en"
    assert fb_en.english_title
    assert "Deterministic fallback summary" in fb_en.model_judgment

    fb_zh = AurelisClient.fallback_analysis(item, reason="LLM 未启用", lang="zh-CN")
    assert fb_zh.output_language == "zh-CN"
    assert "确定性降级摘要" in fb_zh.model_judgment

    cli = AurelisClient(
        base_url="https://aurelisapi.com/v1",
        api_key="test-key",
        model="test-model",
        enabled=True,
    )
    mock_json = json.dumps(
        {
            "chinese_title": "OpenAI 发布 Codex v2 智能体运行时",
            "english_title": "OpenAI Releases Codex v2",
            "summary_zh": "OpenAI 正式推出 Codex v2，支持多仓库并行沙箱执行与更低 API 延迟。",
            "summary_en": "English executive summary.",
            "facts": [{"statement": "OpenAI launched Codex v2.", "source_ids": ["S1"], "quote_or_detail": "Codex v2"}],
            "inferences": ["Stronger agent workflows."],
            "rumors": [],
            "model_judgment": "Significant coding agent release.",
            "why_it_matters": "Impacts AI engineering workflows.",
            "action_items": ["Evaluate Codex v2."],
            "timeliness": "breaking",
            "source_credibility": 0.9,
            "user_value_score": 8.8,
            "priority_tier": "P0",
            "topic_tags": ["frontier-labs"],
            "event_key": "openai-codex-v2",
        }
    )
    captured_prompts: dict[str, str] = {}

    def _fake_chat(*, system_prompt: str, user_prompt: str, **_kwargs):
        captured_prompts["system"] = system_prompt
        captured_prompts["user"] = user_prompt
        return mock_json, "stop", {"prompt_tokens": 100, "completion_tokens": 80, "total_tokens": 180}

    with patch.object(cli, "_call_chat_completion", side_effect=_fake_chat):
        res = cli.analyze_item(item, profile_summary="Profile: Default", lang="en")
    assert "clear, concise ENGLISH" in captured_prompts["system"]
    assert res.output_language == "en"
    assert res.english_title == "OpenAI Releases Codex v2"
    assert res.chinese_title == "OpenAI 发布 Codex v2 智能体运行时"
    assert res.summary_en == "English executive summary."

    card_en = format_chinese_intel_card(item, res, lang="en")
    assert "### Summary" in card_en
    assert "### Facts" in card_en
    assert "OpenAI Releases Codex v2" in card_en

    store = Store(tmp_path / "intel.sqlite3")
    apply_analysis_to_item(item, res, store=store, lang="en")
    assert "### Recommended Actions" in item.summary


def test_intelligence_briefing_qa_research_and_analytics_en(tmp_path: Path) -> None:
    pipe = _make_isolated_pipeline(tmp_path)
    brief = build_structured_briefing(pipe.store, pipe.llm, kind="daily", days=1, lang="en")
    assert "5-Minute Core Briefing" in brief["title"]
    assert brief["window_key"].endswith("-en")
    assert brief["sections"]
    first_card = brief["sections"][0]["items"][0]
    assert first_card["english_title"] == "OpenAI Launches Codex v2 Autonomous Agent Runtime"
    assert first_card["chinese_title"] == "OpenAI 发布 Codex v2 自主智能体运行时"
    assert first_card["title"] == first_card["english_title"]

    qa_hit = answer_memory_question("Codex", store=pipe.store, llm=pipe.llm, lang="en")
    assert qa_hit["language"] == "en"
    assert "Retrieved" in qa_hit["answer"]
    assert qa_hit["citations"][0]["title"] == "OpenAI Launches Codex v2 Autonomous Agent Runtime"

    qa_miss = answer_memory_question("nonexistentxyztoken12345", store=pipe.store, llm=pipe.llm, lang="en")
    assert "refuses to answer" in qa_miss["answer"]

    with patch("argus.intelligence._safe_external_search", return_value=[]):
        research = asyncio.run(run_deep_research("Codex", store=pipe.store, llm=pipe.llm, lang="en"))
    assert research["language"] == "en"
    assert research["report_markdown"].startswith("# Deep Research:")

    report_md = generate_period_report(pipe.store, pipe.llm, days=7, lang="en")
    assert "ARGUS Periodic Intelligence Briefing" in report_md
    assert "Key Intelligence Items" in report_md

    parsed_lens = parse_natural_language_lens(
        "last 24 hours OpenAI P0/P1 score >= 7 exclude bilibili",
        pipe.profile,
        ["OpenAI Blog"],
        lang="en",
    )
    assert parsed_lens["criteria"]["hours_ago"] == 24
    assert parsed_lens["criteria"]["min_score"] == 7.0
    assert "bilibili" in parsed_lens["criteria"]["exclude_keywords"]
    assert parsed_lens["explanation"].startswith("Parsed intent:")

    parsed_cmp = parse_natural_language_lens("compare Claude vs Codex", pipe.profile, [], lang="en")
    assert parsed_cmp["compare_entities"] == ["Claude", "Codex"]
    assert "Dual-entity comparison" in parsed_cmp["explanation"]

    item = pipe.store.all_items()[0]
    from argus.analytics import classify_item_dimensions

    summ = serialize_item_summary(item, classify_item_dimensions(item, []))
    assert summ["english_title"] == "OpenAI Launches Codex v2 Autonomous Agent Runtime"
    assert summ["summary_en"].startswith("OpenAI launched Codex v2")
    assert summ["output_language"] == "zh-CN"
    # Verify i18n helpers also work on flat serialized dicts (no nested analysis key)
    assert "analysis" not in summ
    assert resolve_item_title(summ, "en") == "OpenAI Launches Codex v2 Autonomous Agent Runtime"
    assert resolve_item_title(summ, "zh-CN") == "OpenAI 发布 Codex v2 自主智能体运行时"
    assert resolve_item_summary(summ, "en").startswith("OpenAI launched Codex v2")

    holo = build_holo_scene_data(pipe.store, pipe.profile)
    assert holo["nodes"][0]["english_title"] == "OpenAI Launches Codex v2 Autonomous Agent Runtime"
    assert holo["nodes"][0]["summary_en"].startswith("OpenAI launched Codex v2")


# ---------- 5. FastAPI Web & Mobile Integration ----------


def test_web_api_and_mobile_lan_gate_i18n(tmp_path: Path) -> None:
    pipe = _make_isolated_pipeline(tmp_path)
    app = create_app(pipeline_override=pipe)
    client = TestClient(app)

    # Desktop & Mobile HTML + shared i18n.js script
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert 'id="langToggleBtn"' in r_index.text
    assert "/static/i18n.js" in r_index.text

    r_mobile = client.get("/mobile")
    assert r_mobile.status_code == 200
    assert 'id="mobLangToggleBtn"' in r_mobile.text
    assert "/static/i18n.js" in r_mobile.text

    r_i18n_js = client.get("/static/i18n.js")
    assert r_i18n_js.status_code == 200
    assert "window.ArgusI18n" in r_i18n_js.text

    # Dedicated LAN mobile ASGI gate must permit /static/i18n.js while still blocking desktop /
    lan_client = TestClient(create_lan_mobile_app(app))
    assert lan_client.get("/static/i18n.js").status_code == 200
    assert lan_client.get("/mobile").status_code == 200
    assert lan_client.get("/").status_code == 403

    # Persist language="en" via delivery settings and confirm voice auto-switching
    r_set = client.post(
        "/api/delivery/settings",
        json={"language": "en"},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_set.status_code == 200
    ops = r_set.json()
    assert ops["delivery_policy"]["language"] == "en"
    assert ops["delivery_policy"]["voice_name"] == "en-US-AndrewNeural"
    assert ops["delivery_policy"]["voice_address_title"] == "Commander"
    assert "voice_catalog_meta" in ops

    # Voice settings & English spoken broadcast
    r_vs = client.get("/api/voice/settings?lang=en")
    assert r_vs.status_code == 200
    vs = r_vs.json()
    assert vs["language"] == "en"
    assert "Edge Neural TTS" in vs["privacy_notice"]

    r_speak = client.post(
        "/api/voice/speak",
        json={"max_items": 3, "lang": "en"},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_speak.status_code == 200
    vb = r_speak.json()
    assert vb["voice_name"] == "en-US-AndrewNeural"
    assert "Commander" in vb["script_text"]
    assert "OpenAI Launches Codex v2" in vb["script_text"]

    # Bilingual briefings, Q&A, lens parse, weekly report
    r_brief = client.get("/api/briefs/today?lang=en")
    assert r_brief.status_code == 200
    assert "5-Minute Core Briefing" in r_brief.json()["title"]

    r_ask = client.post(
        "/api/ask",
        json={"question": "Codex", "lang": "en"},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_ask.status_code == 200
    assert r_ask.json()["language"] == "en"
    assert "Retrieved" in r_ask.json()["answer"]

    r_parse = client.post(
        "/api/lenses/parse",
        json={"query": "compare Claude vs Codex", "lang": "en"},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_parse.status_code == 200
    assert r_parse.json()["compare_entities"] == ["Claude", "Codex"]
    assert "Dual-entity comparison" in r_parse.json()["explanation"]

    r_rep = client.get("/api/reports/weekly?days=7&lang=en")
    assert r_rep.status_code == 200
    assert r_rep.json()["language"] == "en"
    assert "ARGUS Weekly Report" in r_rep.json()["markdown"]


def test_codex_cross_review_regressions_voice_brief_persistence_and_accept_language(tmp_path: Path) -> None:
    """Verify persisted language on voice_broadcasts & briefings plus RFC 9110 Accept-Language HTTP routing."""
    pipe = _make_isolated_pipeline(tmp_path)
    app = create_app(pipeline_override=pipe)
    client = TestClient(app)

    # 1. Seed a zh-CN broadcast first, then request /api/voice/latest.json?lang=en:
    #    MUST NOT return the stale Chinese broadcast; must synthesize and persist an English broadcast!
    r_zh_speak = client.post(
        "/api/voice/speak",
        json={"max_items": 3, "lang": "zh-CN"},
        headers={"X-ARGUS-CSRF": "1"},
    )
    assert r_zh_speak.status_code == 200
    zh_vb = r_zh_speak.json()
    assert zh_vb["language"] == "zh-CN"
    assert "指挥官" in zh_vb["script_text"]

    r_en_latest = client.get("/api/voice/latest.json?lang=en")
    assert r_en_latest.status_code == 200
    en_vb = r_en_latest.json()
    assert en_vb["broadcast_id"] != zh_vb["broadcast_id"]
    assert en_vb["language"] == "en"
    assert "Commander" in en_vb["script_text"]
    assert en_vb["voice_name"].startswith("en-")

    # Subsequent zh-CN query returns the persisted zh-CN broadcast cleanly
    r_zh_latest = client.get("/api/voice/latest.json?lang=zh-CN")
    assert r_zh_latest.status_code == 200
    assert r_zh_latest.json()["broadcast_id"] == zh_vb["broadcast_id"]

    # Language-filtered list endpoint
    en_list = client.get("/api/voice/broadcasts?lang=en").json()
    zh_list = client.get("/api/voice/broadcasts?lang=zh-CN").json()
    assert len(en_list) == 1 and en_list[0]["language"] == "en"
    assert len(zh_list) == 1 and zh_list[0]["language"] == "zh-CN"

    # 2. Explicit briefings.language persistence (no title/suffix heuristic)
    r_br_zh = client.get("/api/briefs/today?lang=zh-CN")
    r_br_en = client.get("/api/briefs/today?lang=en")
    assert r_br_zh.status_code == 200 and r_br_en.status_code == 200
    assert r_br_zh.json()["language"] == "zh-CN"
    assert r_br_en.json()["language"] == "en"
    assert r_br_zh.json()["brief_id"] != r_br_en.json()["brief_id"]
    assert len(client.get("/api/briefs?lang=en").json()) == 1
    assert len(client.get("/api/briefs?lang=zh-CN").json()) == 1

    # 3. Accept-Language HTTP header routing (with q-weight priority) while system default remains zh-CN
    r_hdr_ask = client.post(
        "/api/ask",
        json={"question": "Codex"},
        headers={"X-ARGUS-CSRF": "1", "Accept-Language": "zh-CN;q=0.4, en-US;q=0.9"},
    )
    assert r_hdr_ask.status_code == 200
    assert r_hdr_ask.json()["language"] == "en"
    assert "Retrieved" in r_hdr_ask.json()["answer"]

    r_hdr_vs = client.get("/api/voice/settings", headers={"Accept-Language": "en-GB,en;q=0.9"})
    assert r_hdr_vs.status_code == 200
    assert r_hdr_vs.json()["effective_language"] == "en"
    assert "Edge Neural TTS" in r_hdr_vs.json()["privacy_notice"]

    r_hdr_rep = client.get("/api/reports/weekly?days=7", headers={"Accept-Language": "en-US,en;q=0.8"})
    assert r_hdr_rep.status_code == 200
    assert r_hdr_rep.json()["language"] == "en"
    assert "ARGUS Weekly Report" in r_hdr_rep.json()["markdown"]


def test_codex_round2_migrations_window_key_isolation_brief_voice_and_rfc9110(tmp_path: Path) -> None:
    """Verify legacy DB language backfill, explicit window_key isolation, brief voice alignment, and RFC 9110 q/wildcard rules."""
    import sqlite3

    # 1. RFC 9110 wildcard & out-of-range/malformed q handling
    assert detect_request_language(accept_language="fr;q=0.9, *;q=0.8, en;q=0.5", default="zh-CN") == "zh-CN"
    assert detect_request_language(accept_language="en-US;q=1.5, zh-CN;q=0.8", default="zh-CN") == "zh-CN"
    assert detect_request_language(accept_language="en-US;q=-0.5, zh-CN;q=0.7", default="en") == "zh-CN"
    assert detect_request_language(accept_language="en-US;q=nan, zh-CN;q=0.6", default="en") == "zh-CN"

    # 2. Legacy SQLite DB (created WITHOUT language columns) backfills English rows cleanly on upgrade
    legacy_db = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(
        """
        CREATE TABLE briefings (
            brief_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL DEFAULT 'daily',
            window_key TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            markdown TEXT NOT NULL,
            sections_json TEXT NOT NULL DEFAULT '[]',
            item_ids_json TEXT NOT NULL DEFAULT '[]',
            delivered_channels TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL
        );
        CREATE TABLE voice_broadcasts (
            broadcast_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL DEFAULT 'alert',
            title TEXT NOT NULL,
            script_text TEXT NOT NULL,
            audio_filename TEXT NOT NULL DEFAULT '',
            audio_ready INTEGER NOT NULL DEFAULT 0,
            voice_name TEXT NOT NULL DEFAULT 'zh-CN-YunxiNeural',
            voice_rate TEXT NOT NULL DEFAULT '+6%',
            priority_tier TEXT NOT NULL DEFAULT 'P1',
            lens_id TEXT NOT NULL DEFAULT '',
            item_ids_json TEXT NOT NULL DEFAULT '[]',
            duration_est_sec INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        INSERT INTO briefings VALUES ('brf-zh', 'daily', 'daily-2026-12-29', 'ARGUS 今日 5 分钟核心简报 (2026-12-29)', '# zh', '[]', '[]', '[]', '2026-12-29T01:00:00+00:00');
        INSERT INTO briefings VALUES ('brf-en', 'daily', 'daily-2026-12-29-en', 'ARGUS 5-Minute Core Briefing (2026-12-29)', '# en', '[]', '[]', '[]', '2026-12-29T02:00:00+00:00');
        INSERT INTO voice_broadcasts VALUES ('vb-zh', 'alert', '中文播报', '指挥官您好', '', 0, 'zh-CN-YunxiNeural', '+6%', 'P1', '', '[]', 10, '2026-12-29T01:00:00+00:00');
        INSERT INTO voice_broadcasts VALUES ('vb-en', 'alert', 'English Brief', 'Hello Commander', '', 0, 'en-US-AndrewNeural', '+6%', 'P1', '', '[]', 10, '2026-12-29T02:00:00+00:00');
        """
    )
    conn.commit()
    conn.close()

    upgraded_store = Store(legacy_db)
    assert [b["brief_id"] for b in upgraded_store.list_briefings(language="en")] == ["brf-en"]
    assert [b["brief_id"] for b in upgraded_store.list_briefings(language="zh-CN")] == ["brf-zh"]
    assert upgraded_store.latest_voice_broadcast(language="en")["broadcast_id"] == "vb-en"
    assert upgraded_store.latest_voice_broadcast(language="zh-CN")["broadcast_id"] == "vb-zh"

    # 3. Explicit same window_key stored in both zh-CN and en does not overwrite
    pipe = _make_isolated_pipeline(tmp_path)
    br_zh = asyncio.run(pipe.generate_and_save_briefing_async(kind="daily", window_key="shared-win-1", lang="zh-CN"))
    br_en = asyncio.run(pipe.generate_and_save_briefing_async(kind="daily", window_key="shared-win-1", lang="en"))
    assert br_zh["window_key"] == "shared-win-1"
    assert br_en["window_key"] == "shared-win-1-en"
    assert len(pipe.store.list_briefings(kind="daily")) == 2

    # 4. Speaking a stored zh-CN briefing while requesting lang="en" preserves zh-CN voice alignment
    rec = asyncio.run(pipe.broadcast_voice_for_brief_async(br_zh, lang="en"))
    assert rec["language"] == "zh-CN"
    assert rec["voice_name"].startswith("zh-CN-")
    assert "指挥官" in rec["script_text"]


