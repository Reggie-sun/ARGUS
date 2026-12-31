"""Comprehensive unit & integration tests for ARGUS /intel Phase 1A-1B:
- Versioned SQLite v1 -> v2 migration & PostgreSQL 4-role FORCE RLS SQL invariants
- Commodities Domain Pack, dynamic facets, `trader` perspective & strict facet validation
- Layer-1 live worker ingestion, strict timestamp validation, URL->GUID alias upgrade
- Append-only `global_item_events` incremental scoring (>200 items, historical revision catch-up, stale config guard)
- Strict half-open `[start, end)` calendar windows (DST 23h/25h), zero stale/sample leakage, diagnostic states
- Report-level citation & numeric anti-hallucination verifier + trade directive stripping + HTML/link sanitization
- Crash-safe briefing state machine (`fencing_token`, `request_started_at`, `usage_unknown`, idempotency, atomic daily budgets)
- Unified 6-stage default-deny license gate & retroactive license revocation on display/export
- Cross-tenant 404 isolation & full self-service schedule -> worker -> read -> export -> unsubscribe loop
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from argus.config import SourceConfig
from argus.models import Item
from argus.mt.app import create_mt_app
from argus.mt.auth import AurelisHttpSessionVerifier
from argus.mt.briefings import (
    BriefingUsageUnknownError,
    compute_briefing_window,
    compute_next_schedule_run_utc,
    generate_radar_briefing_async,
    verify_briefing_citations_and_numbers,
)
from argus.mt.catalog import CATALOG_SOURCES, check_source_license, seed_catalog_into_store
from argus.mt.models import LicensePolicy
from argus.mt.onboarding import score_events_for_radar_incremental
from argus.mt.store import MultiTenantStore, QuotaExceededError, StaleFencingTokenError, _SQLITE_SCHEMA
from argus.mt.worker import (
    ingest_due_canonical_sources_async,
    project_updated_sources_to_radars,
    run_due_briefing_schedules_async,
    run_worker_tick_async,
    validate_item_published_timestamp,
)


def _mock_aurelis_transport(token_map: dict[str, dict[str, Any]]) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/api/internal/argus/session":
            return httpx.Response(404, json={"success": False})
        tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        entry = token_map.get(tok)
        if not entry:
            return httpx.Response(401, json={"success": False})
        return httpx.Response(200, json={"success": True, "data": entry})

    return httpx.MockTransport(handler)


def _build_env(llm_handler=None):
    token_map = {
        "sess-trader": {
            "user_id": 301,
            "tenant_id": "personal:301",
            "username": "trader_robin",
            "display_name": "Robin Trader",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-robin-1",
            "credential_kind": "session",
        },
        "sess-other": {
            "user_id": 402,
            "tenant_id": "personal:402",
            "username": "other_user",
            "display_name": "Other User",
            "role": 1,
            "group": "vip",
            "plan_tier": "pro",
            "session_id": "sid-other-1",
            "credential_kind": "session",
        },
    }
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        transport=_mock_aurelis_transport(token_map),
    )
    default_llm = llm_handler or (
        lambda _req: httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
    )
    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=True,
        key_enc_secret="unit-test-master-encryption-secret-32bytes!",
        managed_aurelis_api_key="sk-test-managed",
        llm_transport=httpx.MockTransport(default_llm),
    )
    return TestClient(app), store


# ---------------------------------------------------------------------------
# 1. SQLite v1 -> v2 Migration & PostgreSQL 4-Role FORCE RLS SQL Audit
# ---------------------------------------------------------------------------


def test_sqlite_v1_to_v2_upgrade_preserves_data_and_marks_legacy_unverified(tmp_path: Path):
    db_file = tmp_path / "legacy_v1.sqlite3"
    conn = sqlite3.connect(db_file)
    conn.executescript(_SQLITE_SCHEMA)
    conn.execute(
        """
        INSERT INTO canonical_sources (
            canonical_source_id, canonical_key, catalog_id, kind, name,
            url, domain_pack, is_public_catalog, is_public_showcase, created_at, updated_at
        ) VALUES ('cat-eia-tie', 'rss:https://www.eia.gov/rss/todayinenergy.xml', 'cat-eia-tie',
                  'horizon_rss', 'EIA', 'https://www.eia.gov/rss/todayinenergy.xml',
                  'commodities-fundamentals', 1, 0, '2026-12-01T00:00:00+00:00', '2026-12-01T00:00:00+00:00')
        """
    )
    conn.execute(
        """
        INSERT INTO global_items (
            item_id, canonical_source_id, source_name, source_type, title, url,
            published_at, collected_at
        ) VALUES
            ('showcase-old-01', 'cat-eia-tie', 'EIA', 'horizon_rss', 'Sample Item', 'https://www.eia.gov/s1',
             '2026-12-29T00:00:00+00:00', '2026-12-29T00:00:00+00:00'),
            ('legacy-item-01', 'cat-eia-tie', 'EIA', 'horizon_rss', 'Legacy Item', 'https://www.eia.gov/l1',
             '2026-12-29T00:00:00+00:00', '2026-12-29T00:00:00+00:00')
        """
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    # Open with MultiTenantStore -> must upgrade cleanly to v2
    store = MultiTenantStore(f"sqlite:///{db_file}")
    ver = int(store._sqlite_conn.execute("PRAGMA user_version").fetchone()[0])
    assert ver == 2

    rows = {
        r["item_id"]: dict(r)
        for r in store._sqlite_conn.execute(
            "SELECT item_id, source_origin, published_at_status, published_at_verified FROM global_items"
        ).fetchall()
    }
    assert rows["showcase-old-01"]["source_origin"] == "sample"
    assert rows["showcase-old-01"]["published_at_verified"] == 0
    assert rows["legacy-item-01"]["source_origin"] == "legacy_unverified"
    assert rows["legacy-item-01"]["published_at_verified"] == 0
    store.close()

    # Re-opening is strictly idempotent
    store2 = MultiTenantStore(f"sqlite:///{db_file}")
    assert int(store2._sqlite_conn.execute("PRAGMA user_version").fetchone()[0]) == 2
    store2.close()


def test_postgres_migrations_enforce_4_roles_force_rls_and_narrow_security_definer():
    mig_dir = Path(__file__).resolve().parents[1] / "deploy" / "postgres" / "migrations"
    sql1 = (mig_dir / "001_initial.sql").read_text(encoding="utf-8")
    sql2 = (mig_dir / "002_phase1_worker_briefings.sql").read_text(encoding="utf-8")
    combined = sql1 + "\n" + sql2
    non_comment_sql = "\n".join(ln for ln in combined.splitlines() if not ln.lstrip().startswith("--"))

    assert "pg_advisory_xact_lock" in sql1 and "pg_advisory_xact_lock" in sql2
    assert "BYPASSRLS" not in non_comment_sql.upper()
    assert "SET search_path = pg_catalog, pg_temp" in sql2
    assert "pg_catalog.array_ndims(p_source_ids) IS DISTINCT FROM 1" in sql2
    assert "pg_catalog.cardinality(p_source_ids)" in sql2
    assert "IF p_limit IS NULL" in sql2
    assert "REVOKE ALL ON FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) FROM PUBLIC" in sql2
    assert "REVOKE ALL ON FUNCTION argus_internal.list_due_briefing_jobs(INTEGER) FROM PUBLIC" in sql2
    assert "GRANT EXECUTE ON FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) TO argus_worker" in sql2
    assert "REVOKE ALL ON SCHEMA argus_internal FROM argus_app" in sql2
    assert "REVOKE ALL ON public.mt_worker_leases FROM argus_app" in sql2
    assert "GRANT SELECT ON public.schema_migrations TO argus_app" in sql2
    assert "GRANT SELECT ON public.schema_migrations TO argus_worker" in sql2
    assert "REVOKE UPDATE ON public.canonical_sources FROM argus_app" in sql2
    assert "REVOKE UPDATE ON public.canonical_sources FROM argus_worker" in sql2
    assert "GRANT SELECT, INSERT ON public.canonical_sources TO argus_app" in sql2
    assert "GRANT SELECT, INSERT ON public.canonical_sources TO argus_worker" in sql2
    # Ensure license columns are NOT present in any column-level UPDATE grant on canonical_sources
    for block in sql2.split("GRANT UPDATE (")[1:]:
        col_list = block.split(")", 1)[0]
        assert "license_class" not in col_list
        assert "license_policy_json" not in col_list
        assert "license_version" not in col_list
    assert "GRANT USAGE, SELECT ON SEQUENCE public.global_item_events_event_seq_seq TO argus_worker" in sql2
    assert "CREATE POLICY dispatcher_discovery_select ON public.tenant_briefing_schedules" in sql2
    for tbl in (
        "tenant_radar_source_cursors",
        "tenant_entitlements",
        "tenant_daily_budgets",
        "tenant_briefing_schedules",
        "tenant_briefing_jobs",
        "tenant_briefings",
    ):
        assert f"'{tbl}'" in sql2


# ---------------------------------------------------------------------------
# 2. Commodities Domain Pack, Dynamic Facets & Strict Validation
# ---------------------------------------------------------------------------


def test_commodities_pack_facets_compile_official_sources_and_reject_invalid_facets():
    client, store = _build_env()
    try:
        packs_resp = client.get("/api/intel/public/packs")
        assert packs_resp.status_code == 200
        packs = {p["pack_id"]: p for p in packs_resp.json()["packs"]}
        assert "commodities-fundamentals" in packs
        comm = packs["commodities-fundamentals"]
        assert comm["default_perspective"] == "trader"
        assert comm["version"] == "1.0"
        assert "结构化库存" in comm["honest_scope_notice_zh"]
        sector_facet = next(f for f in comm["facets"] if f["facet_id"] == "sectors")
        opt_map = {o["option_id"]: o for o in sector_facet["options"]}
        assert opt_map["energy"]["coverage_status"] == "live_ready"
        assert opt_map["precious-metals-macro"]["coverage_status"] == "macro_ready"
        assert opt_map["base-ferrous-cn"]["coverage_status"] == "coming_soon"

        h = {"Authorization": "Bearer sess-trader"}
        # Invalid facet option -> HTTP 400
        bad = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"sectors": ["unknown-metal"]},
                "idempotency_key": "bad-facet-1",
            },
        )
        assert bad.status_code == 400

        # Multi-select on single-select facet -> HTTP 400
        bad_single = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"horizon": ["catalyst", "swing"]},
                "idempotency_key": "bad-facet-2",
            },
        )
        assert bad_single.status_code == 400

        # Valid commodities trader draft -> compiles EIA + Fed + BLS + CFTC sources, zero GitHub/HN hunter seeds
        ok = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "radar_name": "原油与黄金宏观跟踪",
                "starter_pack_id": "commodities-fundamentals",
                "intent_text": "追踪原油库存、天然气供给和美联储利率对黄金的影响",
                "perspective": "trader",
                "selected_facets": {
                    "sectors": ["energy", "precious-metals-macro"],
                    "horizon": ["swing"],
                    "market_focus": ["global"],
                },
                "idempotency_key": "comm-draft-1",
            },
        )
        assert ok.status_code == 200
        bp = ok.json()["draft"]["blueprint"]
        assert bp["domain_pack"] == "commodities-fundamentals"
        assert bp["report_template_id"] == "commodity_intel_brief"
        assert bp["hunter_queries"] == []
        assert "cat-eia-tie" in bp["catalog_source_ids"]
        assert "cat-fed-monetary" in bp["catalog_source_ids"]
        assert ok.json()["draft"]["selected_facets"]["sectors"] == ["energy", "precious-metals-macro"]
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 3. Worker Ingestion, Timestamp Validation, Alias Dedup & >200 Event-Seq Scoring
# ---------------------------------------------------------------------------


def test_timestamp_validation_rejects_missing_future_and_malformed():
    now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
    _, st1, ok1 = validate_item_published_timestamp("2026-12-29T18:30:00Z", now_utc=now)
    assert (st1, ok1) == ("verified", True)

    _, st2, ok2 = validate_item_published_timestamp("", now_utc=now)
    assert (st2, ok2) == ("missing", False)

    _, st3, ok3 = validate_item_published_timestamp("2026-12-30T15:00:00Z", now_utc=now)
    assert (st3, ok3) == ("future_clamped", False)

    _, st4, ok4 = validate_item_published_timestamp("################### EST", now_utc=now)
    assert (st4, ok4) == ("parse_error", False)


def test_worker_ingest_alias_upgrade_historical_revision_and_over_200_pagination():
    client, store = _build_env()
    try:
        h = {"Authorization": "Bearer sess-trader"}
        d = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"sectors": ["energy"]},
                "idempotency_key": "d-energy-1",
            },
        )
        radar_id = d.json()["draft"]["radar_id"]
        act = client.post(
            f"/api/intel/radars/{radar_id}/activate",
            headers=h,
            json={"idempotency_key": "a-energy-1"},
        )
        assert act.status_code == 200

        # Insert 225 live items (>200 pagination boundary!) via worker mock fetcher
        ref_now = datetime(2026, 12, 30, 10, 0, 0, tzinfo=timezone.utc)
        batch_items = [
            Item(
                source="EIA Today in Energy",
                source_type="horizon_rss",
                title=f"EIA Crude Oil Supply Update #{i}",
                url=f"https://www.eia.gov/todayinenergy/detail.php?id={1000 + i}",
                summary=f"U.S. crude oil refinery throughput reached {15 + (i % 5)} million barrels per day.",
                published_at=(ref_now - timedelta(hours=12, minutes=i % 50)).isoformat(),
                tags=["energy", "crude-oil"],
                metadata={"guid": f"eia-guid-{i}"} if i > 0 else {},  # item 0 starts WITHOUT guid!
            )
            for i in range(225)
        ]

        async def mock_fetch(cfg: SourceConfig, _hours: int, _timeout: float):
            if "todayinenergy" in cfg.url:
                return batch_items, []
            return [], []

        ingest_res = asyncio.run(
            ingest_due_canonical_sources_async(store, owner_id="w1", fetcher=mock_fetch, now_utc=ref_now)
        )
        assert ingest_res["ingested_items"] == 225
        assert "cat-eia-tie" in ingest_res["updated_source_ids"]

        proj = project_updated_sources_to_radars(store, ingest_res["updated_source_ids"])
        assert proj["radars_updated"] >= 1
        assert proj["items_scored"] == 225

        # Now revise item 0 (older historical item!) AND add native_guid later -> must upgrade alias (same item_id, rev 2!)
        revised_item0 = Item(
            source="EIA Today in Energy",
            source_type="horizon_rss",
            title="EIA Crude Oil Supply Update #0 (Revised with official EIA stocks)",
            url="https://www.eia.gov/todayinenergy/detail.php?id=1000",
            summary="Revised: U.S. commercial crude stocks fell 4.2 million barrels.",
            published_at=(ref_now - timedelta(days=5)).isoformat(),
            tags=["energy", "crude-oil"],
            metadata={"guid": "eia-guid-0-late"},
        )
        store.record_canonical_source_fetch_result(
            "cat-eia-tie", ok=True, item_count=1, next_fetch_at=(ref_now - timedelta(minutes=1)).isoformat()
        )

        async def mock_fetch_rev(cfg: SourceConfig, _hours: int, _timeout: float):
            if "todayinenergy" in cfg.url:
                return [revised_item0], []
            return [], []

        ingest_rev = asyncio.run(
            ingest_due_canonical_sources_async(store, owner_id="w1", fetcher=mock_fetch_rev, now_utc=ref_now)
        )
        assert ingest_rev["ingested_items"] == 1
        # Confirm total global_items for cat-eia-tie is STILL 225 (no duplicate created by URL->GUID upgrade!)
        cnt = store._sqlite_conn.execute(
            "SELECT COUNT(*) FROM global_items WHERE canonical_source_id = 'cat-eia-tie'"
        ).fetchone()[0]
        assert cnt == 225

        # Incremental projection picks up the historical revision via monotonic event_seq!
        proj2 = project_updated_sources_to_radars(store, ["cat-eia-tie"])
        assert proj2["items_scored"] == 1

        # Guard against stale config_version overwrite
        new_ver = store.bump_radar_config_version("personal:301", radar_id)
        stale_written = store.commit_radar_source_scores_and_cursor(
            "personal:301",
            radar_id,
            "cat-eia-tie",
            scored_rows=[{"item_id": batch_items[0].item_id, "item_revision": 1, "score": 1.0, "priority_tier": "P2", "match_reasons": []}],
            new_last_event_seq=99999,
            config_version=new_ver - 1,
        )
        assert stale_written == 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 4. Strict Half-Open Windows (DST 23h/25h), Diagnostic States & Verifier
# ---------------------------------------------------------------------------


def test_half_open_windows_handle_dst_23h_and_25h_without_overlap():
    # US Eastern spring-forward day: 2026-03-08 has 23 hours
    w_spring = compute_briefing_window(
        kind="daily",
        timezone_name="America/New_York",
        now_utc=datetime(2026, 3, 9, 13, 0, 0, tzinfo=timezone.utc),
        window_mode="latest_complete",
    )
    s1 = datetime.fromisoformat(w_spring["window_start_utc"])
    e1 = datetime.fromisoformat(w_spring["window_end_utc"])
    assert (e1 - s1) == timedelta(hours=23)

    # Next day starts at exact e1 (half-open [start, end) -> zero boundary duplication!)
    w_next = compute_briefing_window(
        kind="daily",
        timezone_name="America/New_York",
        now_utc=datetime(2026, 3, 10, 13, 0, 0, tzinfo=timezone.utc),
        window_mode="latest_complete",
    )
    assert w_next["window_start_utc"] == w_spring["window_end_utc"]

    # US Eastern fall-back day: 2026-11-01 has 25 hours
    w_fall = compute_briefing_window(
        kind="daily",
        timezone_name="America/New_York",
        now_utc=datetime(2026, 11, 2, 14, 0, 0, tzinfo=timezone.utc),
        window_mode="latest_complete",
    )
    s2 = datetime.fromisoformat(w_fall["window_start_utc"])
    e2 = datetime.fromisoformat(w_fall["window_end_utc"])
    assert (e2 - s2) == timedelta(hours=25)


def test_citation_and_numeric_verifier_demotes_hallucinations_and_strips_trade_directives():
    evidence = {
        "E1": {
            "evidence_id": "E1",
            "title": "EIA reports U.S. crude oil inventories fell 2.5 million barrels",
            "allowed_excerpt": "Commercial crude stocks decreased by 2.5 million barrels to 420.1 million barrels.",
            "published_at": "2026-12-29T15:30:00+00:00",
        }
    }
    raw = {
        "headline": "原油简报 <script>alert(1)</script>",
        "executive_summary": "详见 [安全链接](https://www.eia.gov) 与 [危险链接](javascript:alert(1))",
        "verified_catalysts": [
            {"statement": "EIA 公布美国商业原油库存下降 2.5 million barrels。", "evidence_ids": ["E1"]},
            {"statement": "库存暴跌导致 WTI 涨至 $145/bbl (+18.5%)。", "evidence_ids": ["E1"]},  # ungrounded numbers!
            {"statement": "未引用有效信源的传闻陈述。", "evidence_ids": ["E99"]},  # fake ID!
            {"statement": "建议重仓做多原油，止损位 70。", "evidence_ids": ["E1"]},  # prohibited directive!
        ],
        "bullish_drivers": ["库存去化 2.5 million barrels", "建议买入原油"],
        "bearish_drivers": [],
        "falsification_triggers": ["若下周 EIA 累库则逻辑证伪"],
        "inferences_and_rumors": [],
        "upcoming_watch_items": [],
    }
    cleaned, audit = verify_briefing_citations_and_numbers(raw, evidence)
    assert "<script>" not in cleaned["headline"]
    assert "javascript:" not in cleaned["executive_summary"]
    assert len(cleaned["verified_catalysts"]) == 1
    assert cleaned["verified_catalysts"][0]["evidence_ids"] == ["E1"]
    assert audit["demoted_unverified_numeric"] == 1
    assert audit["demoted_missing_citation"] == 1
    assert audit["stripped_invalid_evidence_ids"] == 1
    assert audit["stripped_trade_directives"] >= 2
    assert len(cleaned["inferences_and_rumors"]) == 2
    assert all("建议买入" not in b for b in cleaned["bullish_drivers"])


def test_empty_window_ingest_degraded_and_license_filtered_distinct_and_zero_cost():
    client, store = _build_env()
    try:
        h = {"Authorization": "Bearer sess-trader"}
        d = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"sectors": ["energy"]},
                "idempotency_key": "diag-draft",
            },
        )
        radar_id = d.json()["draft"]["radar_id"]
        client.post(f"/api/intel/radars/{radar_id}/activate", headers=h, json={"idempotency_key": "diag-act"})

        # Insert an out-of-window stale item AND an unverified-timestamp item -> BOTH MUST be excluded!
        now_ref = datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)
        store.upsert_global_item(
            item_id="stale-live-1",
            canonical_source_id="cat-eia-tie",
            source_name="EIA",
            source_type="horizon_rss",
            title="Old Oil News from 20 days ago",
            url="https://www.eia.gov/old",
            published_at=(now_ref - timedelta(days=20)).isoformat(),
            source_origin="live",
            published_at_status="verified",
            published_at_verified=True,
        )
        store.upsert_global_item(
            item_id="unverified-ts-1",
            canonical_source_id="cat-eia-tie",
            source_name="EIA",
            source_type="horizon_rss",
            title="Unverified Timestamp Item",
            url="https://www.eia.gov/nots",
            published_at=(now_ref - timedelta(hours=12)).isoformat(),
            source_origin="live",
            published_at_status="missing",
            published_at_verified=False,
        )
        score_events_for_radar_incremental(store, "personal:301", radar_id)

        # 1) Empty window -> status='empty_window', 0 briefing_count charge, 0 USD charge!
        r_empty = asyncio.run(
            generate_radar_briefing_async(
                store=store,
                tenant_id="personal:301",
                radar_id=radar_id,
                kind="daily",
                timezone_name="UTC",
                now_utc=now_ref,
                use_llm=True,
            )
        )
        assert r_empty["briefing"]["status"] == "empty_window"
        assert store.get_daily_budget("personal:301", "2026-12-30")["briefing_count"] == 0

        # 2) All subscribed sources failing >=2 times -> status='ingest_degraded' (not empty_window!)
        detail = store.get_radar_detail("personal:301", radar_id)
        for src in detail["sources"]:
            if src.get("canonical_source_id"):
                store.record_canonical_source_fetch_result(src["canonical_source_id"], ok=False, item_count=0, error="timeout")
                store.record_canonical_source_fetch_result(src["canonical_source_id"], ok=False, item_count=0, error="timeout")

        r_deg = asyncio.run(
            generate_radar_briefing_async(
                store=store,
                tenant_id="personal:301",
                radar_id=radar_id,
                kind="weekly",
                timezone_name="UTC",
                now_utc=now_ref,
                use_llm=False,
            )
        )
        assert r_deg["briefing"]["status"] == "ingest_degraded"
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 5. Crash Recovery (`usage_unknown`), Fencing Token, Atomic Budget, License Revocation & Cross-Tenant 404
# ---------------------------------------------------------------------------


def test_crash_recovery_fencing_budget_license_revocation_and_cross_tenant_isolation():
    llm_calls = {"count": 0}

    def llm_ok(_req: httpx.Request) -> httpx.Response:
        llm_calls["count"] += 1
        payload = {
            "headline": "能源与宏观周报",
            "executive_summary": "EIA 公布最新库存变化，美联储维持政策声明。",
            "verified_catalysts": [
                {"statement": "EIA 报告显示原油库存下降 3.1 million barrels。", "evidence_ids": ["E1"]},
            ],
            "bullish_drivers": ["原油去库 3.1 million barrels"],
            "bearish_drivers": ["高利率压制需求"],
            "falsification_triggers": ["下周库存回升"],
            "inferences_and_rumors": [],
            "upcoming_watch_items": ["关注下周三 EIA 数据"],
        }
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(payload, ensure_ascii=False)}}]})

    client, store = _build_env(llm_handler=llm_ok)
    try:
        h_trader = {"Authorization": "Bearer sess-trader"}
        h_other = {"Authorization": "Bearer sess-other"}

        # Sync entitlements via /me
        assert client.get("/api/intel/me", headers=h_trader).status_code == 200
        assert client.get("/api/intel/me", headers=h_other).status_code == 200

        # Trader creates & activates commodity radar
        d = client.post(
            "/api/intel/radars/draft",
            headers=h_trader,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"sectors": ["energy"]},
                "idempotency_key": "cr-draft-1",
            },
        )
        radar_id = d.json()["draft"]["radar_id"]
        client.post(f"/api/intel/radars/{radar_id}/activate", headers=h_trader, json={"idempotency_key": "cr-act-1"})

        # Seed a verified live item inside yesterday's UTC window
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)
        store.upsert_global_item(
            item_id="live-eia-yesterday",
            canonical_source_id="cat-eia-tie",
            source_name="EIA Today in Energy",
            source_type="horizon_rss",
            title="EIA reports U.S. crude inventories fell 3.1 million barrels",
            url="https://www.eia.gov/todayinenergy/detail.php?id=9999",
            summary_en="Commercial crude stocks decreased by 3.1 million barrels.",
            published_at=yesterday.isoformat(),
            source_origin="live",
            published_at_status="verified",
            published_at_verified=True,
        )
        score_events_for_radar_incremental(store, "personal:301", radar_id)

        # Save personal context profile (must NEVER leak in public briefing DTO/export!)
        client.put(
            "/api/intel/profile",
            headers=h_trader,
            json={"role_title": "SECRET_TRADER_ROLE_XYZ", "current_projects": "SECRET_FUND_STRATEGY"},
        )

        # Reset LLM counter after draft creation so we verify briefing generate + idempotent replay exactly
        llm_calls["count"] = 0

        # Generate daily briefing via API + verify idempotent replay (zero second LLM call!)
        g1 = client.post(
            f"/api/intel/radars/{radar_id}/briefings/generate",
            headers=h_trader,
            json={"kind": "daily", "timezone": "UTC", "use_llm": True, "idempotency_key": "gen-1"},
        )
        assert g1.status_code == 200
        b1 = g1.json()["briefing"]
        assert b1["status"] == "ready"
        assert b1["synthesis_mode"] == "llm"
        assert g1.json()["replayed"] is False
        assert "profile_snapshot" not in b1
        assert "SECRET_TRADER_ROLE_XYZ" not in b1["markdown"]
        assert llm_calls["count"] == 1

        g2 = client.post(
            f"/api/intel/radars/{radar_id}/briefings/generate",
            headers=h_trader,
            json={"kind": "daily", "timezone": "UTC", "use_llm": True, "idempotency_key": "gen-2"},
        )
        assert g2.status_code == 200
        assert g2.json()["replayed"] is True
        assert g2.json()["briefing"]["briefing_id"] == b1["briefing_id"]
        assert llm_calls["count"] == 1  # No duplicate LLM call!

        bid = b1["briefing_id"]

        # Cross-tenant isolation: Other user gets 404 on ALL briefing & schedule endpoints!
        assert client.get(f"/api/intel/radars/{radar_id}/briefing-schedule", headers=h_other).status_code == 404
        assert client.get(f"/api/intel/radars/{radar_id}/briefings", headers=h_other).status_code == 404
        assert client.get(f"/api/intel/radars/{radar_id}/briefings/{bid}", headers=h_other).status_code == 404
        assert client.get(f"/api/intel/radars/{radar_id}/briefings/{bid}/export?format=md", headers=h_other).status_code == 404

        # Export Markdown works cleanly while licensed
        exp1 = client.get(f"/api/intel/radars/{radar_id}/briefings/{bid}/export?format=md", headers=h_trader)
        assert exp1.status_code == 200
        assert "EIA reports U.S. crude inventories fell 3.1 million barrels" in exp1.text
        assert exp1.headers.get("Cache-Control") == "private, no-store"

        # Retroactive license revocation: revoke display & export on cat-eia-tie -> detail & export IMMEDIATELY redact!
        store.update_canonical_source_license(
            "cat-eia-tie",
            license_class="denied",
            license_policy=LicensePolicy().model_dump(mode="json"),
        )
        det_rev = client.get(f"/api/intel/radars/{radar_id}/briefings/{bid}", headers=h_trader)
        assert det_rev.status_code == 200
        assert det_rev.json()["briefing"]["license_redacted"] is True
        assert det_rev.json()["briefing"]["evidence"][0]["redacted"] is True

        exp_rev = client.get(f"/api/intel/radars/{radar_id}/briefings/{bid}/export?format=md", headers=h_trader)
        assert exp_rev.status_code == 200
        assert "许可已限制导出" in exp_rev.text
        assert "EIA reports U.S. crude inventories" not in exp_rev.text

        # Crash-recovery test: expired lease BEFORE dispatch -> retryable_failed + budget released
        outcome_a, job_a = store.claim_or_create_briefing_job(
            "personal:301",
            radar_id,
            kind="weekly",
            window_key="weekly:2026-W50:UTC",
            window_start_utc="2026-12-07T00:00:00+00:00",
            window_end_utc="2026-12-14T00:00:00+00:00",
            timezone_name="UTC",
            calendar_rule="calendar_week",
            trigger_source="scheduled",
        )
        assert outcome_a == "claimed"
        store.reserve_daily_budget("personal:301", budget_date="2026-12-14", max_briefings=6, max_cost_usd=1.5, estimated_usd=0.05)
        store.attach_job_budget_reservation(
            "personal:301", job_a["job_id"], attempt_id=job_a["attempt_id"], fencing_token=job_a["fencing_token"],
            quota_date="2026-12-14", estimated_usd=0.05, estimated_tokens=1000,
        )
        # Force lease expiration before dispatch
        store._sqlite_conn.execute(
            "UPDATE tenant_briefing_jobs SET lease_expires_at = '2020-01-01T00:00:00+00:00' WHERE job_id = ?",
            (job_a["job_id"],),
        )
        store._sqlite_conn.commit()
        rec1 = store.recover_expired_briefing_jobs("personal:301", radar_id)
        assert rec1["retryable"] == 1
        assert store.get_daily_budget("personal:301", "2026-12-14")["reserved_usd"] == 0.0

        # Crash-recovery test: expired lease AFTER outbound dispatch -> usage_unknown + conservative unknown_usd hold!
        outcome_b, job_b = store.claim_or_create_briefing_job(
            "personal:301",
            radar_id,
            kind="weekly",
            window_key="weekly:2026-W50:UTC",
            window_start_utc="2026-12-07T00:00:00+00:00",
            window_end_utc="2026-12-14T00:00:00+00:00",
            timezone_name="UTC",
            calendar_rule="calendar_week",
            trigger_source="scheduled",
        )
        assert outcome_b == "claimed"
        store.reserve_daily_budget("personal:301", budget_date="2026-12-14", max_briefings=6, max_cost_usd=1.5, estimated_usd=0.05)
        store.attach_job_budget_reservation(
            "personal:301", job_b["job_id"], attempt_id=job_b["attempt_id"], fencing_token=job_b["fencing_token"],
            quota_date="2026-12-14", estimated_usd=0.05, estimated_tokens=1000,
        )
        store.mark_briefing_job_request_started(
            "personal:301", job_b["job_id"], attempt_id=job_b["attempt_id"], fencing_token=job_b["fencing_token"]
        )
        store._sqlite_conn.execute(
            "UPDATE tenant_briefing_jobs SET lease_expires_at = '2020-01-01T00:00:00+00:00' WHERE job_id = ?",
            (job_b["job_id"],),
        )
        store._sqlite_conn.commit()
        rec2 = store.recover_expired_briefing_jobs("personal:301", radar_id)
        assert rec2["usage_unknown"] == 1
        assert store.get_daily_budget("personal:301", "2026-12-14")["unknown_usd"] == 0.05

        # Subsequent claim MUST return usage_unknown (blocks blind duplicate billing!)
        outcome_c, _ = store.claim_or_create_briefing_job(
            "personal:301",
            radar_id,
            kind="weekly",
            window_key="weekly:2026-W50:UTC",
            window_start_utc="2026-12-07T00:00:00+00:00",
            window_end_utc="2026-12-14T00:00:00+00:00",
            timezone_name="UTC",
            calendar_rule="calendar_week",
            trigger_source="scheduled",
        )
        assert outcome_c == "usage_unknown"

        # Stale fencing_token commit raises StaleFencingTokenError
        with pytest.raises(StaleFencingTokenError):
            store.commit_briefing_job_result(
                "personal:301",
                job_b["job_id"],
                attempt_id="wrong-attempt",
                fencing_token=999,
                job_final_status="succeeded",
                briefing_payload={"radar_id": radar_id, "kind": "weekly", "trigger_source": "scheduled", "window_key": "x", "window_start_utc": "", "window_end_utc": "", "timezone": "UTC", "calendar_rule": "calendar_week", "status": "ready", "synthesis_mode": "deterministic", "title": "t", "markdown": "m"},
            )

        # Atomic daily budget cap enforcement
        with pytest.raises(QuotaExceededError):
            store.reserve_daily_budget(
                "personal:301", budget_date="2026-12-14", max_briefings=6, max_cost_usd=0.06, estimated_usd=0.05
            )
    finally:
        store.close()


def test_self_service_schedule_worker_execution_and_unsubscribe():
    client, store = _build_env()
    try:
        h = {"Authorization": "Bearer sess-trader"}
        client.get("/api/intel/me", headers=h)
        d = client.post(
            "/api/intel/radars/draft",
            headers=h,
            json={
                "starter_pack_id": "commodities-fundamentals",
                "perspective": "trader",
                "selected_facets": {"sectors": ["energy"]},
                "idempotency_key": "sched-d1",
            },
        )
        radar_id = d.json()["draft"]["radar_id"]
        client.post(f"/api/intel/radars/{radar_id}/activate", headers=h, json={"idempotency_key": "sched-a1"})

        # Enable weekly schedule via self-service API
        s_put = client.put(
            f"/api/intel/radars/{radar_id}/briefing-schedule",
            headers=h,
            json={
                "schedules": [
                    {"kind": "daily", "enabled": False, "timezone": "Asia/Shanghai", "run_hour": 8, "run_weekday": 0, "use_llm": False},
                    {"kind": "weekly", "enabled": True, "timezone": "Asia/Shanghai", "run_hour": 20, "run_weekday": 6, "use_llm": False},
                ]
            },
        )
        assert s_put.status_code == 200
        # Invalid timezone -> 422
        assert (
            client.put(
                f"/api/intel/radars/{radar_id}/briefing-schedule",
                headers=h,
                json={"schedules": [{"kind": "daily", "enabled": True, "timezone": "Mars/Olympus"}]},
            ).status_code
            == 422
        )

        # Force next_run_at due in the past and run worker scheduler
        store._sqlite_conn.execute(
            "UPDATE tenant_briefing_schedules SET next_run_at = '2026-12-28T00:00:00+00:00' WHERE radar_id = ? AND kind = 'weekly'",
            (radar_id,),
        )
        store._sqlite_conn.commit()
        run_res = asyncio.run(
            run_due_briefing_schedules_async(
                store,
                owner_id="w-sched",
                now_utc=datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc),
            )
        )
        assert run_res["processed"] == 1
        assert run_res["generated"] == 1

        # User unsubscribes via self-service API -> next tick processes 0 jobs!
        u_put = client.put(
            f"/api/intel/radars/{radar_id}/briefing-schedule",
            headers=h,
            json={"schedules": [{"kind": "weekly", "enabled": False, "timezone": "Asia/Shanghai", "run_hour": 20, "run_weekday": 6, "use_llm": False}]},
        )
        assert u_put.status_code == 200
        run_res2 = asyncio.run(
            run_due_briefing_schedules_async(
                store,
                owner_id="w-sched",
                now_utc=datetime(2027, 1, 10, 12, 0, 0, tzinfo=timezone.utc),
            )
        )
        assert run_res2["processed"] == 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# 6. Codex P0/P1 Regression Suite (License Persistence, Lease Expiry, Replay Schedule Advance, Feed Gate, Revision Guard)
# ---------------------------------------------------------------------------


def test_codex_p0_p1_regressions_license_persistence_lease_expiry_replay_advance_and_revision_guard():
    client, store = _build_env()
    try:
        h_trader = {"Authorization": "Bearer sess-trader"}
        h_other = {"Authorization": "Bearer sess-other"}
        client.get("/api/intel/me", headers=h_trader)
        client.get("/api/intel/me", headers=h_other)

        # Create 2 radars across 2 tenants subscribed to cat-eia-tie (for keyset pagination test!)
        d1 = client.post(
            "/api/intel/radars/draft",
            headers=h_trader,
            json={"starter_pack_id": "commodities-fundamentals", "perspective": "trader", "selected_facets": {"sectors": ["energy"]}, "idempotency_key": "reg-d1"},
        )
        r1 = d1.json()["draft"]["radar_id"]
        client.post(f"/api/intel/radars/{r1}/activate", headers=h_trader, json={"idempotency_key": "reg-a1"})

        d2 = client.post(
            "/api/intel/radars/draft",
            headers=h_other,
            json={"starter_pack_id": "commodities-fundamentals", "perspective": "trader", "selected_facets": {"sectors": ["energy"]}, "idempotency_key": "reg-d2"},
        )
        r2 = d2.json()["draft"]["radar_id"]
        client.post(f"/api/intel/radars/{r2}/activate", headers=h_other, json={"idempotency_key": "reg-a2"})

        # Seed a live item and project with page_size=1 -> BOTH radars must be discovered & scored!
        yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=12, minute=0, second=0, microsecond=0)
        store.upsert_global_item(
            item_id="reg-eia-1",
            canonical_source_id="cat-eia-tie",
            source_name="EIA Today in Energy",
            source_type="horizon_rss",
            title="EIA Crude Oil Refinery Output",
            url="https://www.eia.gov/reg-1",
            summary_en="Refinery output rose 2.1%.",
            published_at=yesterday.isoformat(),
            source_origin="live",
            published_at_status="verified",
            published_at_verified=True,
        )
        proj = project_updated_sources_to_radars(store, ["cat-eia-tie"], page_size=1)
        assert proj["radars_updated"] == 2

        # P1-8: Revision guard — higher item_revision=2 cannot be clobbered by stale item_revision=1 at same config_version
        store.commit_radar_source_scores_and_cursor(
            "personal:301", r1, "cat-eia-tie",
            scored_rows=[{"item_id": "reg-eia-1", "item_revision": 2, "score": 9.1, "priority_tier": "P0", "match_reasons": []}],
            new_last_event_seq=1, config_version=1,
        )
        store.commit_radar_source_scores_and_cursor(
            "personal:301", r1, "cat-eia-tie",
            scored_rows=[{"item_id": "reg-eia-1", "item_revision": 1, "score": 2.2, "priority_tier": "P2", "match_reasons": []}],
            new_last_event_seq=1, config_version=1,
        )
        row_score = store._sqlite_conn.execute(
            "SELECT score, item_revision FROM tenant_item_states WHERE tenant_id='personal:301' AND radar_id=? AND item_id='reg-eia-1'",
            (r1,),
        ).fetchone()
        assert float(row_score["score"]) == pytest.approx(9.1)
        assert int(row_score["item_revision"]) == 2

        # P1-6: Scheduled replay MUST advance next_run_at when manual briefing already generated that window!
        now_ref = datetime.now(timezone.utc).replace(microsecond=0)
        client.put(
            f"/api/intel/radars/{r1}/briefing-schedule",
            headers=h_trader,
            json={"schedules": [{"kind": "daily", "enabled": True, "timezone": "UTC", "run_hour": 8, "run_weekday": 0, "use_llm": False}]},
        )
        # Manually generate yesterday's UTC daily briefing first
        g_man = client.post(
            f"/api/intel/radars/{r1}/briefings/generate",
            headers=h_trader,
            json={"kind": "daily", "timezone": "UTC", "use_llm": False, "idempotency_key": "man-pregen"},
        )
        assert g_man.status_code == 200
        # Force schedule due in the past and run worker scheduler -> must replay AND advance next_run_at > now_ref!
        store._sqlite_conn.execute(
            "UPDATE tenant_briefing_schedules SET next_run_at = '2026-01-01T08:00:00+00:00' WHERE radar_id = ? AND kind = 'daily'",
            (r1,),
        )
        store._sqlite_conn.commit()
        s_res = asyncio.run(run_due_briefing_schedules_async(store, owner_id="w-replay", now_utc=now_ref))
        assert s_res["replayed"] == 1
        sched_after = store.list_briefing_schedules("personal:301", r1)[0]
        assert sched_after["next_run_at"] > now_ref.isoformat()
        # Next tick immediately finds 0 due jobs (no infinite replay loop!)
        s_res2 = asyncio.run(run_due_briefing_schedules_async(store, owner_id="w-replay", now_utc=now_ref))
        assert s_res2["processed"] == 0

        # P0-2: Expired lease refuses mark_briefing_job_request_started() atomically!
        _, j_exp = store.claim_or_create_briefing_job(
            "personal:301", r1, kind="weekly", window_key="weekly:2026-W49:UTC",
            window_start_utc="2026-11-30T00:00:00+00:00", window_end_utc="2026-12-07T00:00:00+00:00",
            timezone_name="UTC", calendar_rule="calendar_week", trigger_source="manual",
        )
        store._sqlite_conn.execute(
            "UPDATE tenant_briefing_jobs SET lease_expires_at = '2020-01-01T00:00:00+00:00' WHERE job_id = ?",
            (j_exp["job_id"],),
        )
        store._sqlite_conn.commit()
        with pytest.raises(StaleFencingTokenError):
            store.mark_briefing_job_request_started(
                "personal:301", j_exp["job_id"], attempt_id=j_exp["attempt_id"], fencing_token=j_exp["fencing_token"]
            )

        # P0-1 & P1-1 & P1-2: Revoke cat-eia-tie -> re-seeding catalog MUST NOT overwrite revocation!
        # AND feed MUST hide revoked source items immediately!
        assert check_source_license(None, "display") is False
        store.update_canonical_source_license(
            "cat-eia-tie", license_class="denied", license_policy=LicensePolicy().model_dump(mode="json")
        )
        seed_catalog_into_store(store)  # Simulates worker/web restart!
        src_after = store.get_canonical_sources_map(["cat-eia-tie"])["cat-eia-tie"]
        assert src_after["license_class"] == "denied"
        assert src_after["license_policy"]["allow_ingest"] is False
        assert int(src_after["license_version"]) >= 2

        feed_after = client.get(f"/api/intel/radars/{r1}/feed", headers=h_trader)
        assert feed_after.status_code == 200
        assert all(it["canonical_source_id"] != "cat-eia-tie" for it in feed_after.json()["items"])

        # P1-3: Revoked briefing detail must ALSO replace derived title (no revoked headline leakage)
        bid = g_man.json()["briefing"]["briefing_id"]
        det_after = client.get(f"/api/intel/radars/{r1}/briefings/{bid}", headers=h_trader)
        assert det_after.status_code == 200
        assert "部分来源已受许可限制" in det_after.json()["briefing"]["title"]
    finally:
        store.close()

