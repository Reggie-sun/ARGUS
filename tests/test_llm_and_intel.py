"""Strict JSON schema, reasoning-model edge cases, evidence binding, and intelligence tests."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from argus.intelligence import (
    apply_analysis_to_item,
    is_near_duplicate,
    pre_score_item,
    profile_summary_text,
)
from argus.llm import AurelisClient, LLMError, _enforce_evidence_binding
from argus.models import FactClaim, IntelligenceAnalysis, Item, PriorityTier, ProfileTopic, TimelinessLevel, UserProfile
from argus.store import Store


def _sample_valid_json() -> dict:
    return {
        "chinese_title": "Anthropic 发布新编码代理框架",
        "summary_zh": "Anthropic 发布新版编码代理运行时，新增沙箱隔离与工具审计功能，面向企业研发团队开放。",
        "facts": [
            {"statement": "官方公告确认发布新版运行时并内置沙箱隔离。", "source_ids": ["S1"], "quote_or_detail": "v2.0 release notes"}
        ],
        "inferences": ["可能加剧与 Codex 和 Cursor 在企业合规场景的竞争。"],
        "rumors": ["社区讨论称下月可能调整按量计费阶梯（未经官方证实）。"],
        "model_judgment": "高价值产品迭代，建议评估其工具审计能力与现有 Harness 的差异。",
        "why_it_matters": "直接命中用户 AI Agent / Coding Agent / Harness 关注方向。",
        "action_items": ["阅读官方变更日志并对比 API 定价。"],
        "timeliness": "breaking",
        "source_credibility": 0.9,
        "user_value_score": 8.8,
        "priority_tier": "P0",
        "topic_tags": ["AI Agent", "Anthropic"],
        "event_key": "anthropic-agent-runtime-v2",
    }


def test_evidence_binding_demotes_ungrounded_facts_and_external_urls() -> None:
    ev_map = {
        "S1": {"item_id": "id-1", "source": "OpenAI", "url": "https://openai.com/news/a", "title": "Launch"},
        "S2": {"item_id": "id-2", "source": "HN", "url": "https://news.ycombinator.com/item?id=1", "title": "Discussion"},
    }
    analysis = IntelligenceAnalysis(
        chinese_title="测试标题",
        summary_zh="这是一段符合长度要求的中文情报摘要测试文本。",
        facts=[
            FactClaim(statement="有依据的事实", source_ids=["S1", "S2"], quote_or_detail="原文"),
            FactClaim(statement="编造来源的事实", source_ids=["S99"], quote_or_detail="fabricated"),
            FactClaim(statement="混入伪造编号的事实", source_ids=["S1", "S99"], quote_or_detail="mixed"),
            FactClaim(statement="夹带未核实链接 https://evil.example/fake", source_ids=["S1"], quote_or_detail=""),
        ],
        inferences=[],
        rumors=[],
        model_judgment="模型研判结论文本测试。",
        why_it_matters="关联原因说明。",
        source_credibility=0.8,
        user_value_score=7.5,
        priority_tier=PriorityTier.P1,
        timeliness=TimelinessLevel.RECENT,
    )
    bound = _enforce_evidence_binding(analysis, ev_map)
    assert len(bound.facts) == 1
    assert bound.facts[0].statement == "有依据的事实"
    assert bound.evidence_sources == ev_map
    assert any("含非法证据编号" in inf for inf in bound.inferences)
    assert any("混入伪造编号的事实" in inf for inf in bound.inferences)
    assert any("未验证外部链接" in inf for inf in bound.inferences)


def test_reasoning_model_truncation_tool_calls_strict_types_and_json_rejection() -> None:
    client = AurelisClient("https://aurelisapi.com/v1", "dummy-key", "deepseek/deepseek-v4.1-flash-1017", enabled=True)
    item = Item(source="OpenAI News", title="Test Launch", url="https://openai.com/news/test", content="Release details.")

    # Truncated reasoning output (finish_reason=length) MUST fail
    with patch.object(client, "_call_chat_completion", return_value=('{"chinese_title": "cut off', "length", {})):
        with pytest.raises(LLMError):
            client.analyze_item(item, profile_summary="AI")

    # finish_reason=tool_calls MUST fail
    with patch.object(client, "_call_chat_completion", return_value=(json.dumps(_sample_valid_json()), "tool_calls", {})):
        with pytest.raises(LLMError):
            client.analyze_item(item, profile_summary="AI")

    # Non-numeric source_credibility string MUST fail strict validation (no silent coercion)
    bad_cred = {**_sample_valid_json(), "source_credibility": "high"}
    with patch.object(client, "_call_chat_completion", return_value=(json.dumps(bad_cred), "stop", {})):
        with pytest.raises(LLMError):
            client.analyze_item(item, profile_summary="AI")

    # Non-list inferences field MUST fail strict validation (no silent conversion)
    bad_list = {**_sample_valid_json(), "inferences": "not-a-list"}
    with patch.object(client, "_call_chat_completion", return_value=(json.dumps(bad_list), "stop", {})):
        with pytest.raises(LLMError):
            client.analyze_item(item, profile_summary="AI")

    # Loose prose + JSON braces MUST be rejected
    with patch.object(client, "_call_chat_completion", return_value=('Here is the json: ' + json.dumps(_sample_valid_json()) + ' thanks!', "stop", {})):
        with pytest.raises(LLMError):
            client.analyze_item(item, profile_summary="AI")

    # Valid strict JSON succeeds and persists full S1..S2 evidence source mapping
    rel = Item(source="HN", title="Test Launch discussion", url="https://news.ycombinator.com/item?id=2")
    with patch.object(client, "_call_chat_completion", return_value=(json.dumps(_sample_valid_json(), ensure_ascii=False), "stop", {})):
        out = client.analyze_item(item, profile_summary="AI Agent", related_items=[rel])
        assert out.analysis_mode == "llm"
        assert out.priority_tier == PriorityTier.P0
        assert "S1" in out.evidence_sources and "S2" in out.evidence_sources
        assert out.evidence_sources["S2"]["url"] == rel.url


def test_memory_qa_refuses_when_empty_and_flags_fabricated_citations(tmp_path: Path) -> None:
    from argus.intelligence import answer_memory_question, validate_generated_citations

    store = Store(tmp_path / "empty.sqlite3")
    store.upsert_item(Item(source="HN", title="Rust compiler update", url="https://example.org/rust", content="Compiler speedups"))
    llm = AurelisClient("https://aurelisapi.com/v1", "dummy", "deepseek/deepseek-v4.1-flash-1017", enabled=True)

    # Unrelated query returns 0 search hits -> MUST refuse honestly with citations=[]
    ans = answer_memory_question("quantum_nonexistent_xyz_topic", store=store, llm=llm)
    assert ans["citations"] == []
    assert "未检索到" in ans["answer"]

    # Fabricated [M99] citation is flagged and replaced
    cleaned, invalid = validate_generated_citations("事实 [M1] 与编造 [M99]", {"M1"})
    assert invalid == ["M99"]
    assert "[未核实引用:M99]" in cleaned
    assert "[M1]" in cleaned


def test_profile_scoring_feedback_bias_and_clustering(tmp_path: Path) -> None:
    store = Store(tmp_path / "argus.sqlite3")
    profile = UserProfile(
        topics=[
            ProfileTopic(id="agent", name="AI Agent", keywords=["coding agent", "harness"], weight=1.8),
        ],
        muted_keywords=["casino"],
    )
    assert "AI Agent" in profile_summary_text(profile)

    it1 = Item(source="Simon Willison", title="New open source coding agent harness released", url="https://example.org/a", content="Details on harness.")
    it_muted = Item(source="Spam", title="AI coding agent casino bonus", url="https://example.org/b", content="casino")

    s1, tags1 = pre_score_item(it1, profile, store)
    s_muted, _ = pre_score_item(it_muted, profile, store)
    assert s1 > 5.0
    assert "agent" in tags1
    assert s_muted == 0.5

    analysis = IntelligenceAnalysis.model_validate(_sample_valid_json())
    it1.score = s1
    apply_analysis_to_item(it1, analysis, store=store)
    store.upsert_item(it1)
    assert it1.cluster_id.startswith("evt-")
    assert "事实（Facts）" in it1.summary
    assert "推测（Inferences）" in it1.summary
    assert "传闻（Rumors）" in it1.summary
    assert "模型判断（Model Judgment）" in it1.summary

    # Near duplicate detection works across titles
    it_dup = Item(source="HN", title="New open source coding agent harness released!", url="https://other.org/a")
    assert is_near_duplicate(it_dup, [it1]) is not None
