"""Comprehensive security, leak-prevention, search-privacy, and functional tests for ARGUS Public Showcase (Scheme B)."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from argus.config import Settings, default_profile_topics
from argus.models import Item, ProfileTopic, UserProfile, utc_now
from argus.public_web import PUBLIC_FORBIDDEN_KEYS, create_public_app
from argus.store import Store


def _find_forbidden_keys(obj: Any, path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in PUBLIC_FORBIDDEN_KEYS:
                hits.append(f"{path}.{k}")
            hits.extend(_find_forbidden_keys(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            hits.extend(_find_forbidden_keys(v, f"{path}[{idx}]"))
    return hits


def _seed_showcase_db(tmp_path: Path) -> tuple[Settings, Path, dict[str, str]]:
    db_path = tmp_path / "argus.sqlite3"
    store = Store(db_path)
    now = utc_now()

    custom_topics = list(default_profile_topics()) + [
        ProfileTopic(
            id="private-ma-secret",
            name="Private M&A Secret Watchlist",
            keywords=["PRIVATE_TOPIC_KW_888"],
            weight=2.9,
            enabled=True,
        )
    ]
    profile = UserProfile(
        topics=custom_topics,
        muted_sources=["SpamSource"],
        muted_keywords=["SECRET_MUTED_KW"],
    )
    store.save_profile(profile)

    # 1. Public high-priority LLM-analyzed signal with private annotations & raw scraped body canaries
    pub_item = Item(
        item_id="pub-item-001",
        source="OpenAI News",
        source_type="rss",
        title="OpenAI Releases Public Benchmark Suite",
        url="https://openai.com/news/public-benchmark",
        content="Full scraped body containing RAW_BODY_CANARY_999 that must never leak publicly.",
        published_at=now,
        collected_at=now,
        tags=["frontier-labs", "openai", "ai-industry"],
        metadata={"internal_note": "META_CANARY_555", "scraped_proxy": "127.0.0.1:8080"},
        score=8.9,
        priority_tier="P0",
        cluster_id="evt-pub-cluster",
        summary="OpenAI published an open evaluation benchmark suite for reasoning models.",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "OpenAI 发布公开推理评测基准套件",
            "english_title": "OpenAI Releases Public Benchmark Suite",
            "summary_zh": "OpenAI 发布全新开源推理基准套件，覆盖代码与工具调用评测。",
            "summary_en": "OpenAI released a new open reasoning benchmark covering coding and tool use.",
            "why_it_matters": "行业主流模型将迎来统一评测标准。",
            "output_language": "zh-CN",
            "source_credibility": 0.94,
            "timeliness": "breaking",
            "facts": [
                {
                    "statement": "基准套件以 Apache-2.0 协议开源。",
                    "source_ids": ["S1"],
                    "quote_or_detail": "Published on official OpenAI blog.",
                }
            ],
            "inferences": ["将加速各家模型在工具调用维度的横向对比。"],
            "rumors": [],
            "model_judgment": "高可信官方一手发布。",
            "action_items": ["关注官方评测脚本与排行榜更新。"],
            "evidence_map": {
                "S1": {
                    "source": "OpenAI News",
                    "title": "OpenAI Releases Public Benchmark Suite",
                    "url": "https://openai.com/news/public-benchmark",
                },
                "S2_BAD": {
                    "source": "Internal",
                    "title": "Bad scheme",
                    "url": "javascript:alert(1)",
                },
            },
            "internal_debug_blob": "PRIVATE_ANALYSIS_CANARY_777",
        },
    )
    sib_item = Item(
        item_id="pub-item-002",
        source="Hacker News",
        source_type="hn",
        title="Discussion: OpenAI Public Benchmark Suite",
        url="https://news.ycombinator.com/item?id=999999",
        content="Community discussion RAW_SIB_CANARY_888",
        published_at=now,
        collected_at=now,
        tags=["frontier-labs", "openai"],
        metadata={"hn_score": 320},
        score=7.4,
        priority_tier="P1",
        cluster_id="evt-pub-cluster",
        summary="Developers discuss the new OpenAI benchmark suite.",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "HN 热议 OpenAI 公开评测基准",
            "summary_zh": "开发者社区讨论该基准的评测公平性。",
            "why_it_matters": "一线工程社区反馈。",
            "source_credibility": 0.82,
        },
    )
    # 2. Admin-muted source item
    muted_src_item = Item(
        item_id="muted-src-001",
        source="SpamSource",
        source_type="rss",
        title="OpenAI Spam Rumor from SpamSource",
        url="https://spam.example.com/1",
        content="Spam content",
        published_at=now,
        collected_at=now,
        tags=["ai-industry"],
        score=9.5,
        priority_tier="P0",
        cluster_id="evt-private-only-cluster",
        summary="Should be hidden on public showcase.",
        analysis={"analysis_mode": "llm", "chinese_title": "垃圾来源标题"},
    )
    # 3. Admin-muted keyword item
    muted_kw_item = Item(
        item_id="muted-kw-001",
        source="Tech Blog",
        source_type="rss",
        title="OpenAI Announcement about SECRET_MUTED_KW rollout",
        url="https://tech.example.com/muted",
        content="Muted keyword content",
        published_at=now,
        collected_at=now,
        tags=["ai-industry"],
        score=8.5,
        priority_tier="P0",
        cluster_id="evt-pub-cluster",
        summary="Contains SECRET_MUTED_KW.",
        analysis={"analysis_mode": "llm", "chinese_title": "包含 SECRET_MUTED_KW 的条目"},
    )
    # 4. Legacy unanalyzed item & webpage baseline item (must never be public even when matching OpenAI)
    legacy_item = Item(
        item_id="legacy-001",
        source="Old Feed",
        source_type="rss",
        title="OpenAI Legacy raw item",
        url="https://old.example.com/1",
        content="Legacy body",
        published_at=now,
        collected_at=now,
        tags=["ai-industry"],
        score=6.0,
        priority_tier="P2",
        cluster_id="evt-legacy-cluster",
        summary="OpenAI legacy item",
        analysis={},
    )
    baseline_item = Item(
        item_id="baseline-001",
        source="OpenAI Pricing",
        source_type="webpage_watch",
        title="[基线建立] OpenAI 定价页",
        url="https://api-docs.deepseek.com/quick_start/pricing",
        content="Baseline snapshot",
        published_at=now,
        collected_at=now,
        tags=["webpage_baseline"],
        metadata={"change_type": "baseline"},
        score=5.0,
        priority_tier="P2",
        summary="OpenAI baseline snapshot",
        analysis={"analysis_mode": "fallback"},
    )

    for it in [pub_item, sib_item, muted_src_item, muted_kw_item, legacy_item, baseline_item]:
        store.upsert_item(it)

    store.upsert_cluster(
        "openai-public-benchmark",
        "OpenAI 发布公开评测基准",
        8.9,
        ["frontier-labs", "openai"],
        summary="多源报道 OpenAI 开源评测基准。",
    )
    store.upsert_cluster(
        "private-spam-cluster",
        "PRIVATE_CLUSTER_TITLE_999",
        9.5,
        ["ai-industry"],
        summary="PRIVATE_CLUSTER_SUMMARY_999",
    )
    # Private operational state that MUST NEVER leak publicly
    store.mark_items_read(["pub-item-001"], is_read=True)
    store.record_feedback("pub-item-001", "saved", note="PRIVATE_FEEDBACK_NOTE_123")
    store.mark_delivered("pub-item-001", "ntfy")
    store.save_deep_research(
        topic="Private internal competitor memo",
        item_id="pub-item-001",
        report_markdown="PRIVATE_RESEARCH_SECRET_456",
        citations=[],
    )
    # Custom non-builtin private operator lens
    store.upsert_lens(
        name="Private Custom Lens",
        description="Should not leak",
        criteria={"include_keywords": ["PRIVATE_LENS_KW"]},
        voice_auto_broadcast=True,
    )
    # Pre-generated daily briefing mixing a public item + a private muted item + secret raw markdown prose
    store.save_briefing(
        kind="daily",
        window_key="2026-12-29:zh-CN",
        title="2026-12-29 今日核心简报",
        markdown="# 2026-12-29 今日核心简报\n\n- PRIVATE_BRIEF_MARKDOWN_SECRET_666\n- OpenAI 发布公开推理评测基准套件",
        sections=[
            {
                "id": "p0",
                "title": "P0 紧急必看",
                "items": [
                    {
                        "item_id": "pub-item-001",
                        "title": "OpenAI Releases Public Benchmark Suite",
                        "chinese_title": "OpenAI 发布公开推理评测基准套件",
                        "source": "OpenAI News",
                        "priority_tier": "P0",
                        "score": 8.9,
                        "url": "https://openai.com/news/public-benchmark",
                    },
                    {
                        "item_id": "muted-src-001",
                        "title": "OpenAI Spam Rumor from SpamSource",
                        "chinese_title": "垃圾来源标题",
                        "source": "SpamSource",
                        "priority_tier": "P0",
                        "score": 9.5,
                        "url": "https://spam.example.com/1",
                    },
                ],
            }
        ],
        item_ids=["pub-item-001", "muted-src-001"],
        delivered_channels=["ntfy", "obsidian"],
        language="zh-CN",
    )
    # Private-only briefing (must be omitted completely from public /api/briefs and /api/briefs/today)
    store.save_briefing(
        kind="daily",
        window_key="2026-12-28:zh-CN",
        title="PRIVATE_ONLY_BRIEF_TITLE_777",
        markdown="PRIVATE_ONLY_BRIEF_BODY_777",
        sections=[
            {
                "id": "p0",
                "title": "Hidden Only",
                "items": [
                    {
                        "item_id": "muted-kw-001",
                        "title": "OpenAI Announcement about SECRET_MUTED_KW rollout",
                        "source": "Tech Blog",
                        "priority_tier": "P0",
                        "score": 8.5,
                    }
                ],
            }
        ],
        item_ids=["muted-kw-001"],
        delivered_channels=["ntfy"],
        language="zh-CN",
    )

    settings = Settings(db_path=db_path)
    return settings, db_path, {
        "pub": "pub-item-001",
        "sib": "pub-item-002",
        "muted_src": "muted-src-001",
        "muted_kw": "muted-kw-001",
        "legacy": "legacy-001",
        "baseline": "baseline-001",
    }


def test_readonly_store_enforces_sqlite_engine_query_only_and_reads_wal(tmp_path: Path) -> None:
    db_path = tmp_path / "wal.sqlite3"
    writer = Store(db_path)
    ro = Store(db_path, read_only=True)

    # Writer commits new row in WAL mode; read-only store immediately sees it
    now = utc_now()
    writer.upsert_item(
        Item(
            item_id="wal-001",
            source="OpenAI News",
            title="WAL Live Update",
            url="https://openai.com/wal",
            collected_at=now,
            score=7.5,
            priority_tier="P1",
            analysis={"mode": "llm", "chinese_title": "WAL 实时写入测试"},
        )
    )
    fetched = ro.get_item("wal-001")
    assert fetched is not None
    assert fetched.title == "WAL Live Update"

    # Any write attempt through the read-only store MUST fail at SQLite engine level
    with pytest.raises(sqlite3.OperationalError):
        with ro.connection() as db:
            db.execute("DELETE FROM items WHERE item_id='wal-001'")


def test_public_app_blocks_all_admin_write_and_private_routes_even_with_spoofed_headers(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    app = create_public_app(settings_override=settings, store_override=Store(db_path, read_only=True))
    client = TestClient(app)

    spoof_headers = {
        "Host": "127.0.0.1:18520",
        "X-Forwarded-For": "127.0.0.1",
        "Tailscale-User-Login": "owner@example.com",
        "Authorization": "Bearer fake-token",
    }

    # Private / admin / ops / mobile / docs GET routes must not even exist (404)
    unmounted_get_paths = [
        "/api/ops/status",
        "/api/ops/agy-status",
        "/api/outbox",
        "/api/runs",
        "/api/watches",
        "/api/profile",
        "/api/hunter/candidates",
        "/api/sources",
        "/api/research",
        "/api/reports/weekly",
        "/api/mobile/sessions",
        "/api/voice/settings",
        "/api/voice/broadcasts",
        "/mobile",
        "/docs",
        "/openapi.json",
    ]
    for path in unmounted_get_paths:
        res = client.get(path, headers=spoof_headers)
        assert res.status_code == 404, f"Expected 404 for {path}, got {res.status_code}"

    # Every mutating method must be rejected with 405 by middleware
    mutating_cases = [
        ("POST", "/api/collect"),
        ("POST", "/api/ask"),
        ("POST", "/api/research"),
        ("POST", "/api/lenses/parse"),
        ("POST", "/api/briefs/generate"),
        ("POST", f"/api/items/{ids['pub']}/read"),
        ("POST", f"/api/items/{ids['pub']}/feedback"),
        ("POST", "/api/delivery/settings"),
        ("DELETE", "/api/lenses/any-id"),
        ("PUT", "/api/profile/topics"),
    ]
    for method, path in mutating_cases:
        res = client.request(method, path, headers=spoof_headers, json={})
        assert res.status_code == 405, f"Expected 405 for {method} {path}, got {res.status_code}"


def test_public_endpoints_recursive_zero_leak_and_visibility_isolation(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    app = create_public_app(settings_override=settings, store_override=Store(db_path, read_only=True))
    client = TestClient(app)

    # Muted, legacy, and baseline items must return 404 on detail lookup
    for hidden_key in ("muted_src", "muted_kw", "legacy", "baseline"):
        r = client.get(f"/api/items/{ids[hidden_key]}")
        assert r.status_code == 404, f"Hidden item {hidden_key} leaked with status {r.status_code}"

    endpoints = [
        "/api/public/config",
        "/api/status",
        "/api/lenses",
        "/api/analytics/overview?scope=signal",
        "/api/analytics/holo?scope=signal",
        "/api/items?scope=signal&limit=50",
        f"/api/items/{ids['pub']}",
        "/api/search?q=OpenAI",
        "/api/briefs",
        "/api/briefs/today?lang=zh-CN",
        "/api/entities/timeline?entity=openai&days=30",
        "/api/clusters",
    ]
    forbidden_canaries = [
        "RAW_BODY_CANARY_999",
        "RAW_SIB_CANARY_888",
        "PRIVATE_ANALYSIS_CANARY_777",
        "META_CANARY_555",
        "PRIVATE_FEEDBACK_NOTE_123",
        "PRIVATE_NTFY_DETAIL",
        "PRIVATE_RESEARCH_SECRET_456",
        "PRIVATE_LENS_KW",
        "Private Custom Lens",
        "Private M&A Secret Watchlist",
        "private-ma-secret",
        "PRIVATE_TOPIC_KW_888",
        "PRIVATE_BRIEF_MARKDOWN_SECRET_666",
        "PRIVATE_ONLY_BRIEF_TITLE_777",
        "PRIVATE_ONLY_BRIEF_BODY_777",
        "PRIVATE_CLUSTER_TITLE_999",
        "PRIVATE_CLUSTER_SUMMARY_999",
        "SpamSource",
        "SECRET_MUTED_KW",
        "javascript:alert(1)",
        "obsidian",
        "ntfy",
    ]

    for ep in endpoints:
        res = client.get(ep)
        assert res.status_code == 200, f"{ep} failed: {res.status_code} {res.text}"
        data = res.json()
        bad_keys = _find_forbidden_keys(data)
        assert not bad_keys, f"Forbidden keys leaked in {ep}: {bad_keys}"
        raw_txt = json.dumps(data, ensure_ascii=False)
        for canary in forbidden_canaries:
            assert canary not in raw_txt, f"Canary {canary!r} leaked in {ep}"

    # Verify detail keeps rich public fields (facts, safe URL, cluster sibling) without raw scraped body
    detail = client.get(f"/api/items/{ids['pub']}").json()
    assert detail["chinese_title"] == "OpenAI 发布公开推理评测基准套件"
    assert detail["analysis"]["facts"][0]["statement"].startswith("基准套件")
    assert "S1" in detail["evidence_audit"]["resolved_sources"]
    assert "S2_BAD" not in detail["evidence_audit"]["resolved_sources"]
    assert len(detail["cluster_siblings"]) == 1
    assert detail["cluster_siblings"][0]["item_id"] == ids["sib"]

    # Verify briefing intersection dropped muted item and private-only briefing completely
    briefs = client.get("/api/briefs").json()
    assert len(briefs) == 1
    assert briefs[0]["item_ids"] == [ids["pub"]]
    assert len(briefs[0]["sections"][0]["items"]) == 1
    assert briefs[0]["sections"][0]["items"][0]["item_id"] == ids["pub"]

    # Verify clusters derived strictly from public items (no private cluster, mixed cluster counts only public items)
    clusters = client.get("/api/clusters").json()
    assert len(clusters) == 1
    assert clusters[0]["cluster_id"] == "evt-pub-cluster"
    assert clusters[0]["item_count"] == 2

    # Verify entity timeline excludes muted, legacy, and baseline items even when title contains OpenAI
    tl = client.get("/api/entities/timeline?entity=openai&days=30").json()
    tl_ids = {ev["item_id"] for ev in tl["events"]}
    assert tl_ids == {ids["pub"]}

    # Verify custom admin topic does NOT appear in overview profile_coverage or holo sectors,
    # AND all overview aggregates (kpis, llm_count, sankey, timeline) count ONLY the 2 public items (not muted/legacy/baseline!)
    ov = client.get("/api/analytics/overview?scope=signal").json()
    assert all(c["id"] != "private-ma-secret" for c in ov["profile_coverage"])
    assert ov["context"]["total_items"] == 2
    assert ov["context"]["llm_count"] == 2
    assert ov["kpis"]["signals_total"] == 2
    assert ov["kpis"]["llm_total"] == 2
    assert ov["kpis"]["signals_p0"] == 1
    assert ov["kpis"]["signals_p1"] == 1
    assert ov["sankey"]["structured_total"] == 2
    assert sum(b["total"] for b in ov["timeline"]["by_collected"]) == 2
    holo = client.get("/api/analytics/holo?scope=signal").json()
    assert all(s["id"] != "private-ma-secret" for s in holo["sectors"])
    assert holo["telemetry"]["total_nodes"] == 2

    # Verify GET / injects fail-closed public showcase meta & body class
    root_html = client.get("/")
    assert root_html.status_code == 200
    assert '<meta name="argus-mode" content="public-showcase" />' in root_html.text
    assert '<body class="is-public-showcase">' in root_html.text


def test_public_search_blocks_private_oracles_and_wildcards(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    app = create_public_app(settings_override=settings, store_override=Store(db_path, read_only=True))
    client = TestClient(app)

    # Searching raw body canary, raw analysis_json canary, muted keyword, or SQL wildcard must return []
    for probe in ("RAW_BODY_CANARY_999", "PRIVATE_ANALYSIS_CANARY_777", "SECRET_MUTED_KW", "SpamSource", "%", "_"):
        r = client.get("/api/search", params={"q": probe})
        assert r.status_code == 200
        assert r.json() == [], f"Search oracle leaked for query {probe!r}: {r.json()}"

    # Legitimate public search finds the public item by both English and Chinese titles (including limit=100 clamped cleanly)
    for good_q in ("OpenAI", "推理评测基准"):
        r = client.get("/api/search", params={"q": good_q, "limit": 100})
        assert r.status_code == 200
        found_ids = [x["item_id"] for x in r.json()]
        assert ids["pub"] in found_ids, f"Expected public item for query {good_q!r}, got {found_ids}"


def test_public_today_brief_has_zero_side_effects_when_empty(tmp_path: Path) -> None:
    db_path = tmp_path / "empty_briefs.sqlite3"
    writer = Store(db_path)
    settings = Settings(db_path=db_path)
    app = create_public_app(settings_override=settings, store_override=Store(db_path, read_only=True))
    client = TestClient(app)

    res = client.get("/api/briefs/today?lang=en")
    assert res.status_code == 200
    body = res.json()
    assert body["empty"] is True
    assert writer.list_briefings(limit=10) == []


def test_public_cache_headers_and_unspoofable_rate_limiting(tmp_path: Path) -> None:
    settings, db_path, _ = _seed_showcase_db(tmp_path)
    app = create_public_app(
        settings_override=settings,
        store_override=Store(db_path, read_only=True),
        trust_proxy_headers=True,
        search_rate_limit_per_min=3,
    )
    client = TestClient(app)

    ov = client.get("/api/analytics/overview")
    assert ov.status_code == 200
    assert "public" in ov.headers.get("cache-control", "")
    assert "Accept-Language" in ov.headers.get("vary", "")
    assert ov.headers.get("x-argus-mode") == "public-showcase"
    assert ov.headers.get("x-frame-options") == "DENY"

    # Spoofing leftmost X-Forwarded-For while X-Real-IP is fixed must NOT bypass search rate limit
    for idx in range(3):
        r = client.get(
            "/api/search?q=OpenAI",
            headers={"X-Real-IP": "203.0.113.10", "X-Forwarded-For": f"198.51.100.{idx}, 203.0.113.10"},
        )
        assert r.status_code == 200
    blocked = client.get(
        "/api/search?q=OpenAI",
        headers={"X-Real-IP": "203.0.113.10", "X-Forwarded-For": "198.51.100.99, 203.0.113.10"},
    )
    assert blocked.status_code == 429
    assert blocked.headers.get("cache-control") == "no-store"


def test_admin_app_exposes_non_public_mode_config(tmp_path: Path) -> None:
    from argus.pipeline import Pipeline
    from argus.web import create_app

    settings, _, _ = _seed_showcase_db(tmp_path)
    app = create_app(pipeline_override=Pipeline(settings))
    client = TestClient(app)
    res = client.get("/api/public/config")
    assert res.status_code == 200
    assert res.json() == {"public_showcase": False, "readonly": False}


def test_public_app_rejects_writable_store_override(tmp_path: Path) -> None:
    settings, db_path, _ = _seed_showcase_db(tmp_path)
    writable_store = Store(db_path, read_only=False)
    with pytest.raises(ValueError, match="read-only"):
        create_public_app(settings_override=settings, store_override=writable_store)


def test_readonly_wal_store_reads_from_readonly_directory_permissions(tmp_path: Path) -> None:
    db_dir = tmp_path / "ro_data"
    db_dir.mkdir()
    db_path = db_dir / "argus.sqlite3"
    writer = Store(db_path)
    # Open a persistent WAL connection (simulating argus-scheduler holding WAL open)
    w_conn = sqlite3.connect(db_path)
    w_conn.execute("PRAGMA journal_mode=WAL")
    writer.upsert_item(
        Item(
            item_id="ro-dir-001",
            source="OpenAI News",
            title="RO Directory Test",
            url="https://openai.com/ro",
            collected_at=utc_now(),
            score=8.0,
            priority_tier="P1",
            analysis={"analysis_mode": "llm", "chinese_title": "只读目录 WAL 测试"},
        )
    )
    try:
        for p in db_dir.iterdir():
            os.chmod(p, 0o444)
        os.chmod(db_dir, 0o555)
        ro = Store(db_path, read_only=True)
        got = ro.get_item("ro-dir-001")
        assert got is not None
        assert got.item_id == "ro-dir-001"
    finally:
        os.chmod(db_dir, 0o755)
        for p in db_dir.iterdir():
            os.chmod(p, 0o644)
        w_conn.close()


def test_public_graph_drops_event_nodes_missing_item_id_and_briefs_not_starved_by_private_entries(tmp_path: Path) -> None:
    from argus.public_web import _sanitize_public_graph

    g = _sanitize_public_graph(
        {
            "nodes": [
                {"id": "evt-no-id", "name": "PRIVATE_EVENT_WITHOUT_ID", "node_type": "event", "item_id": ""},
                {"id": "evt-valid", "name": "Public Event", "node_type": "event", "item_id": "pub-item-001"},
            ],
            "links": [{"source": "evt-no-id", "target": "evt-valid", "kind": "topic"}],
            "categories": [{"name": "事件"}],
        },
        public_item_ids={"pub-item-001"},
        muted_sources_lower=set(),
    )
    assert [n["id"] for n in g["nodes"]] == ["evt-valid"]
    assert g["links"] == []

    # Seed 8 newer private-only briefings on top of the older public briefing; /api/briefs & /api/briefs/today must still find the public one
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    writer = Store(db_path)
    for i in range(8):
        writer.save_briefing(
            kind="daily",
            window_key=f"2026-12-30-priv-{i}:zh-CN",
            title=f"PRIVATE_STARVE_{i}",
            markdown=f"PRIVATE_STARVE_BODY_{i}",
            sections=[{"id": "p0", "title": "Hidden", "items": [{"item_id": ids["muted_src"], "title": "Hidden"}]}],
            item_ids=[ids["muted_src"]],
            delivered_channels=["ntfy"],
            language="zh-CN",
        )
    app = create_public_app(settings_override=settings, store_override=Store(db_path, read_only=True))
    client = TestClient(app)

    today = client.get("/api/briefs/today?lang=zh-CN").json()
    assert not today.get("empty")
    assert today["item_ids"] == [ids["pub"]]

    briefs = client.get("/api/briefs?limit=2").json()
    assert len(briefs) == 1
    assert briefs[0]["item_ids"] == [ids["pub"]]


def test_public_snapshot_survives_readonly_dir_with_zero_writers_and_cf_proxy_mode(tmp_path: Path) -> None:
    settings, db_path, ids = _seed_showcase_db(tmp_path)
    pub_dir = tmp_path / "public_snap_dir"
    snap_path = pub_dir / "argus-public.sqlite3"
    Store(db_path).export_public_snapshot(snap_path)

    # Confirm zero -wal/-shm sidecars, scrubbed public-only tables, zero canary bytes, and readable inside 0555 dir!
    assert not Path(f"{snap_path}-wal").exists()
    assert not Path(f"{snap_path}-shm").exists()

    with sqlite3.connect(snap_path) as snap_conn:
        for private_tbl in (
            "user_profiles",
            "feedback",
            "read_items",
            "deliveries",
            "delivery_outbox",
            "runs",
            "llm_usage_daily",
            "mobile_pair_codes",
            "mobile_sessions",
            "voice_broadcasts",
            "deep_research",
            "webpage_snapshots",
            "hunter_runs",
            "candidate_sources",
            "source_health",
            "backup_audits",
            "scheduler_state",
        ):
            cnt = int(snap_conn.execute(f"SELECT COUNT(*) FROM {private_tbl}").fetchone()[0])
            assert cnt == 0, f"Public snapshot must NOT export rows in private table {private_tbl}"
        exported_ids = {r[0] for r in snap_conn.execute("SELECT item_id FROM items").fetchall()}
        assert exported_ids == {ids["pub"], ids["sib"]}

    raw_snap_bytes = snap_path.read_bytes()
    for canary in (
        b"RAW_BODY_CANARY_999",
        b"META_CANARY_555",
        b"SECRET_MUTED_KW",
        b"SpamSource",
        b"PRIVATE_CLUSTER_TITLE_999",
        b"PRIVATE_CLUSTER_SUMMARY_999",
        b"PRIVATE_FEEDBACK_NOTE_123",
        b"PRIVATE_RESEARCH_SECRET_456",
        b"PRIVATE_LENS_KW",
    ):
        assert canary not in raw_snap_bytes, f"Canary {canary!r} must NOT appear in public snapshot bytes!"

    try:
        os.chmod(snap_path, 0o444)
        os.chmod(pub_dir, 0o555)
        cfg_file = tmp_path / "cfg.json"
        cfg_file.write_text(json.dumps({"db_path": str(db_path), "aurelis_key_file": str(tmp_path / "nonexistent.key")}))
        loaded = Settings.load(cfg_file, load_secrets=False, create_dirs=False)
        assert loaded.aurelis_api_key == ""

        app = create_public_app(
            str(cfg_file),
            db_path_override=snap_path,
            proxy_mode="cloudflare",
            search_rate_limit_per_min=4,
        )
        client = TestClient(app)
        assert client.get(f"/api/items/{ids['pub']}").status_code == 200

        # Cloudflare mode: missing CF-Connecting-IP uses conservative half-limit (4 // 2 = 2) and ignores spoofed XFF
        for i in range(2):
            assert client.get("/api/search?q=OpenAI", headers={"X-Forwarded-For": f"1.2.3.{i}"}).status_code == 200
        assert client.get("/api/search?q=OpenAI", headers={"X-Forwarded-For": "9.9.9.9"}).status_code == 429

        # Distinct valid CF-Connecting-IP gets its own fresh bucket (4 req/min)
        for _ in range(4):
            assert client.get("/api/search?q=OpenAI", headers={"CF-Connecting-IP": "198.51.100.42"}).status_code == 200
        assert client.get("/api/search?q=OpenAI", headers={"CF-Connecting-IP": "198.51.100.42"}).status_code == 429
    finally:
        os.chmod(pub_dir, 0o755)
        os.chmod(snap_path, 0o644)

    # Corrupted user_profiles JSON MUST fail closed (abort export & leave existing snapshot intact)
    prev_bytes = snap_path.read_bytes()
    with sqlite3.connect(db_path) as corrupt_conn:
        corrupt_conn.execute(
            "INSERT OR REPLACE INTO user_profiles(profile_name, profile_json, updated_at) VALUES(?,?,?)",
            ("corrupted", "{not valid json", utc_now()),
        )
        corrupt_conn.commit()
    with pytest.raises(RuntimeError, match="corrupted"):
        Store(db_path).export_public_snapshot(snap_path)
    assert snap_path.read_bytes() == prev_bytes


def test_public_showcase_scrubs_internal_fallback_quota_and_console_copy(tmp_path: Path) -> None:
    """Verify legacy ZH/EN fallback items with internal daily-cap or console-action copy are scrubbed across
    both exported snapshots and un-scrubbed legacy DBs, without clobbering real LLM judgments."""
    settings, db_path, _ids = _seed_showcase_db(tmp_path)
    store = Store(db_path)
    now = utc_now()
    fb_zh = Item(
        item_id="pub-fallback-zh",
        source="Google AI Studio",
        source_type="rss",
        title="AI Studio Gemini 2.5 Update",
        url="https://ai.google.dev/news/update",
        content="Raw body",
        published_at=now,
        collected_at=now,
        tags=["frontier-labs"],
        score=7.2,
        priority_tier="P1",
        cluster_id="evt-fallback-zh",
        summary="AI Studio released an update.",
        analysis={
            "analysis_mode": "fallback",
            "chinese_title": "AI Studio 发布更新",
            "summary_zh": "来源「Google AI Studio」发布条目：AI Studio released an update.",
            "output_language": "zh-CN",
            "model_judgment": "当前为确定性降级摘要（已达今日 LLM 调用上限（80 次），已自动降级本机免费摘要），建议查看原文链接核实关键细节。",
            "action_items": ["查看原始链接以核实一手信息，并在面板中标记收藏或忽略。"],
        },
    )
    fb_en = Item(
        item_id="pub-fallback-en",
        source="Anthropic News",
        source_type="rss",
        title="Anthropic Releases Claude Update",
        url="https://anthropic.com/news/claude-update",
        content="Raw body",
        published_at=now,
        collected_at=now,
        tags=["frontier-labs"],
        score=7.1,
        priority_tier="P1",
        cluster_id="evt-fallback-en",
        summary="Anthropic released a Claude update.",
        analysis={
            "analysis_mode": "fallback",
            "chinese_title": "Anthropic Releases Claude Update",
            "english_title": "Anthropic Releases Claude Update",
            "summary_en": 'Source "Anthropic News" published: Anthropic released a Claude update.',
            "output_language": "en",
            "model_judgment": "Deterministic fallback summary (Daily LLM call cap (80) reached — queued for local fallback). Inspect the original source link to verify key details.",
            "action_items": ["Inspect the original link to verify primary details, then save or dismiss in the console."],
        },
    )
    real_llm_quota_news = Item(
        item_id="pub-llm-quota-news",
        source="OpenAI News",
        source_type="rss",
        title="OpenAI Raises API Rate Limit and Call Cap",
        url="https://openai.com/news/api-rate-limit",
        content="Raw body",
        published_at=now,
        collected_at=now,
        tags=["frontier-labs", "openai"],
        score=8.3,
        priority_tier="P0",
        cluster_id="evt-llm-quota-news",
        summary="OpenAI raised enterprise API call limits.",
        analysis={
            "analysis_mode": "llm",
            "chinese_title": "OpenAI 上调企业 API 调用上限",
            "summary_zh": "OpenAI 宣布大幅提高企业级 API 每日调用上限。",
            "output_language": "zh-CN",
            "model_judgment": "官方正式上调 API 调用上限，直接利好高并发生产部署。",
            "action_items": ["核对现有 API 限流配置并评估扩容空间。"],
        },
    )
    for it in (fb_zh, fb_en, real_llm_quota_news):
        store.upsert_item(it)

    cfg_file = tmp_path / "cfg-fb.json"
    cfg_file.write_text(json.dumps({"db_path": str(db_path)}))

    # 1. Direct un-scrubbed DB served by create_public_app MUST still sanitize fallback items at read time
    raw_client = TestClient(create_public_app(str(cfg_file), db_path_override=db_path))
    raw_zh = raw_client.get("/api/items/pub-fallback-zh")
    assert raw_zh.status_code == 200
    raw_zh_an = raw_zh.json()["analysis"]
    assert "确定性降级摘要" not in raw_zh_an["model_judgment"]
    assert "调用上限" not in raw_zh_an["model_judgment"]
    assert raw_zh_an["action_items"] == ["查看原文链接以核实一手细节。"]

    raw_en = raw_client.get("/api/items/pub-fallback-en")
    assert raw_en.status_code == 200
    raw_en_an = raw_en.json()["analysis"]
    assert "Deterministic fallback summary" not in raw_en_an["model_judgment"]
    assert "Daily LLM call cap" not in raw_en_an["model_judgment"]
    assert raw_en_an["action_items"] == ["Open the original link to verify primary details."]

    # Real LLM judgment mentioning "API 调用上限" MUST NOT be falsely clobbered!
    raw_llm = raw_client.get("/api/items/pub-llm-quota-news")
    assert raw_llm.status_code == 200
    assert raw_llm.json()["analysis"]["model_judgment"] == "官方正式上调 API 调用上限，直接利好高并发生产部署。"

    # Holo endpoint against un-scrubbed DB MUST contain and sanitize pub-fallback-zh
    holo = raw_client.get("/api/analytics/holo")
    assert holo.status_code == 200
    holo_nodes = {n["item_id"]: n for n in holo.json().get("nodes") or []}
    assert "pub-fallback-zh" in holo_nodes
    assert "调用上限" not in holo_nodes["pub-fallback-zh"]["model_judgment"]
    assert all("在面板中标记收藏或忽略" not in a for a in holo_nodes["pub-fallback-zh"]["action_items"])
    assert "pub-llm-quota-news" in holo_nodes
    assert "API 调用上限" in holo_nodes["pub-llm-quota-news"]["model_judgment"]

    # 2. Exported public snapshot bytes MUST contain zero internal fallback/console markers
    snap_path = tmp_path / "public" / "argus-public.sqlite3"
    store.export_public_snapshot(snap_path)
    raw_snap = snap_path.read_bytes()
    assert "确定性降级摘要".encode("utf-8") not in raw_snap
    assert "已达今日 LLM 调用上限".encode("utf-8") not in raw_snap
    assert "在面板中标记收藏或忽略".encode("utf-8") not in raw_snap
    assert b"Deterministic fallback summary" not in raw_snap
    assert b"save or dismiss in the console" not in raw_snap


def test_public_intel_redirect_and_method_guard(tmp_path):
    db_path = tmp_path / "intel-redir.sqlite3"
    store = Store(db_path)
    cfg_file = tmp_path / "cfg-redir.json"
    cfg_file.write_text(json.dumps({"db_path": str(db_path)}))

    client = TestClient(create_public_app(str(cfg_file), db_path_override=db_path))
    r1 = client.get("/intel", follow_redirects=False)
    assert r1.status_code == 302
    assert r1.headers.get("location") == "https://aurelisapi.com/intel"
    assert "no-store" in (r1.headers.get("cache-control") or "").lower()

    r2 = client.get("/intel/onboarding", follow_redirects=False)
    assert r2.status_code == 302
    assert r2.headers.get("location") == "https://aurelisapi.com/intel/onboarding"

    # Public showcase strictly rejects non-GET/HEAD methods even on /intel
    r_post = client.post("/intel", follow_redirects=False)
    assert r_post.status_code == 405

    # Untrusted ARGUS_INTEL_PORTAL_URL must fail-closed to canonical https://aurelisapi.com/intel
    import os

    old_env = os.environ.get("ARGUS_INTEL_PORTAL_URL")
    try:
        os.environ["ARGUS_INTEL_PORTAL_URL"] = "https://evil.example.com/phish"
        c_evil = TestClient(create_public_app(str(cfg_file), db_path_override=db_path))
        r_safe = c_evil.get("/intel", follow_redirects=False)
        assert r_safe.status_code == 302
        assert r_safe.headers.get("location") == "https://aurelisapi.com/intel"
    finally:
        if old_env is None:
            os.environ.pop("ARGUS_INTEL_PORTAL_URL", None)
        else:
            os.environ["ARGUS_INTEL_PORTAL_URL"] = old_env
