"""Comprehensive unit & integration tests for ARGUS /intel Phase 2C-1:
- PostgreSQL migration 003 SQL invariants (4-role FORCE RLS, composite FKs, argus_internal narrow gates, zero BYPASSRLS)
- Extended CommercialLicensePolicy (audience_scope, snapshot cache, derived distribution, channels, validity window)
- Fail-closed ChinaFuturesTradingCalendar (holidays, weekends, missing-year pause, 15:30 schedule, backfill slots & 16:20 cutoff)
- Four-layer freshness validator (global >=85%, sector min, user watchlist completeness, exact per-symbol today + final)
- Context-bound AES-256-GCM delivery encryption + anti-abuse 6-digit email/WxPusher verification + suppression
- Shared versioned snapshot ingestion -> per-tenant RLS report archive -> reliable Outbox state machine
  (single budget charge across multi-channel, crash lease -> unknown_outcome, timeout -> unknown_outcome,
   retryable backoff -> terminal_failed, live license revocation cancellation, target_version mismatch cancellation)
- End-to-end FastAPI Phase 2C self-service routes + cross-tenant 404 isolation + SQLite composite FK enforcement
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import httpx
import pytest
from fastapi.testclient import TestClient

from argus.mt.app import create_mt_app
from argus.mt.auth import AurelisHttpSessionVerifier
from argus.mt.llm_gateway import KeyEncryptionError, TenantKeyCipher
from argus.mt.market_automation import (
    MarketAutomationStore,
    flush_due_delivery_outbox_async,
    ingest_shared_market_snapshot_async,
    register_phase2c_market_routes,
    run_due_market_automations_async,
)
from argus.mt.market_calendar import (
    ChinaFuturesTradingCalendar,
    CommercialLicensePolicy,
    HttpLicensedMarketProvider,
    INTERNAL_CN_FUTURES_COMMERCIAL_POLICY,
    SinaInternalResearchProvider,
    StaticLicensedProvider,
    evaluate_snapshot_freshness,
    load_market_provider_from_env,
    make_licensed_commercial_policy,
)
from argus.mt.market_data import ALL_DOMESTIC_SYMBOLS, DEFAULT_14_SYMBOLS
from argus.mt.market_delivery import (
    EmailDeliveryAdapter,
    FeishuDeliveryAdapter,
    WxPusherDeliveryAdapter,
    build_feishu_market_card,
    build_official_report_url,
    compute_feishu_webhook_sign,
    decode_feishu_credential_payload,
    decrypt_delivery_destination,
    encode_feishu_credential_payload,
    encrypt_delivery_destination,
    issue_report_access_token,
    mask_feishu_token,
    normalize_and_validate_feishu_hook_token,
    render_safe_market_report_html,
    validate_official_app_url,
    verify_report_access_token,
)
from argus.mt.market_intent import parse_market_config_intent
from argus.mt.models import MarketConfigUpdateRequest
from argus.mt.store import MultiTenantStore, QuotaExceededError
from argus.mt.worker import run_worker_tick_async

_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")
_TEST_SECRET = "test-phase2c-master-secret-32chars!!"


def _make_bars(end_day: date, count: int = 80, *, trend: float = 1.003, is_final: bool = True) -> list[dict[str, Any]]:
    start_d = end_day - timedelta(days=count - 1)
    bars: list[dict[str, Any]] = []
    p = 5000.0
    for i in range(count):
        prev = p
        p = p * trend
        bars.append(
            {
                "date": (start_d + timedelta(days=i)).isoformat(),
                "open": round(prev, 2),
                "high": round(max(prev, p) * 1.002, 2),
                "low": round(min(prev, p) * 0.998, 2),
                "close": round(p, 2),
                "volume": 120_000.0,
                "open_interest": 250_000.0 + i * 1000.0,
                "settlement": round(p, 2),
                "is_final": is_final,
            }
        )
    return bars


def _build_all_63_bars(end_day: date) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for idx, sym in enumerate(ALL_DOMESTIC_SYMBOLS):
        trend = 1.0035 if idx % 3 == 0 else (0.9965 if idx % 3 == 1 else 1.0001)
        out[sym] = _make_bars(end_day, count=80, trend=trend, is_final=True)
    return out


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


def test_pg_migration_003_security_invariants() -> None:
    sql_path = Path("deploy/postgres/migrations/003_phase2c_market_automation_delivery.sql")
    sql = sql_path.read_text(encoding="utf-8")

    # All 5 new tenant tables protected by ENABLE + FORCE RLS and composite FKs
    for tbl in (
        "tenant_market_configs",
        "tenant_delivery_targets",
        "tenant_delivery_suppressions",
        "tenant_market_reports",
        "tenant_delivery_outbox",
    ):
        assert tbl in sql
    sql_no_comments = "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--"))
    assert "ENABLE ROW LEVEL SECURITY" in sql_no_comments
    assert "FORCE ROW LEVEL SECURITY" in sql_no_comments
    assert "current_setting(''app.tenant_id'', true)" in sql_no_comments
    assert "app.current_tenant" not in sql_no_comments
    assert "BYPASSRLS" not in sql_no_comments.upper()
    assert "batch_trade_date" in sql_no_comments
    assert "REFERENCES public.global_market_snapshot_batches(snapshot_version, provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode, revision)" in sql_no_comments
    assert "REFERENCES public.tenant_radars(tenant_id, radar_id)" in sql_no_comments
    assert "REFERENCES public.tenant_market_reports(tenant_id, radar_id, report_id)" in sql_no_comments
    assert "REFERENCES public.tenant_delivery_targets(tenant_id, target_id, channel)" in sql_no_comments
    assert "GRANT USAGE ON SCHEMA public TO argus_dispatcher" in sql_no_comments
    assert "GRANT SELECT (tenant_id, radar_id, status)\n            ON public.tenant_radars TO argus_dispatcher" in sql_no_comments
    assert "lease_fencing_token" in sql_no_comments
    assert "SET search_path = pg_catalog, pg_temp" in sql_no_comments
    assert "REVOKE ALL ON FUNCTION argus_internal.list_due_market_configs(INTEGER) FROM PUBLIC" in sql_no_comments
    assert "REVOKE ALL ON FUNCTION argus_internal.list_due_delivery_outbox(INTEGER) FROM PUBLIC" in sql_no_comments
    assert "REVOKE ALL ON FUNCTION argus_internal.list_due_market_configs(INTEGER) FROM argus_app" in sql_no_comments
    assert "OWNER TO argus_dispatcher" in sql_no_comments
    assert "VALUES (3, '003_phase2c_market_automation_delivery')" in sql_no_comments


def test_commercial_license_policy_and_expiry_gates() -> None:
    now = datetime(2026, 12, 30, 7, 30, tzinfo=timezone.utc)

    # Internal policy blocks public users, cross-tenant cache, copy export, and external delivery!
    assert INTERNAL_CN_FUTURES_COMMERCIAL_POLICY.allows_commercial_action("display_h5", audience="allowlisted", now_utc=now) is True
    assert INTERNAL_CN_FUTURES_COMMERCIAL_POLICY.allows_commercial_action("display_h5", audience="public", now_utc=now) is False
    assert INTERNAL_CN_FUTURES_COMMERCIAL_POLICY.allows_commercial_action("cross_tenant_cache", now_utc=now) is False
    assert INTERNAL_CN_FUTURES_COMMERCIAL_POLICY.allows_commercial_action("copy_export", audience="allowlisted", now_utc=now) is False
    assert INTERNAL_CN_FUTURES_COMMERCIAL_POLICY.allows_commercial_action("deliver_external", channel="email", audience="allowlisted", now_utc=now) is False

    # Commercial licensed policy allows public H5, email, wxpusher, and cross-tenant cache inside valid window
    com = make_licensed_commercial_policy(
        valid_from="2026-01-01T00:00:00+00:00",
        valid_until="2027-01-01T00:00:00+00:00",
    )
    assert com.allows_commercial_action("cross_tenant_cache", now_utc=now) is True
    assert com.allows_commercial_action("display_h5", audience="public", now_utc=now) is True
    assert com.allows_commercial_action("deliver_external", channel="email", audience="public", now_utc=now) is True
    assert com.allows_commercial_action("deliver_external", channel="wxpusher", audience="public", now_utc=now) is True
    assert com.allows_commercial_action("deliver_external", channel="wechat_oa", audience="public", now_utc=now) is False

    # Past expiry -> fail-closed across ALL actions!
    expired_now = datetime(2027, 1, 2, 0, 0, tzinfo=timezone.utc)
    assert com.allows_commercial_action("display_h5", audience="public", now_utc=expired_now) is False
    assert com.allows_commercial_action("deliver_external", channel="email", audience="public", now_utc=expired_now) is False
    assert com.allows_commercial_action("cross_tenant_cache", now_utc=expired_now) is False


def test_trading_calendar_fail_closed_holidays_and_backfill_slots() -> None:
    cal = ChinaFuturesTradingCalendar()
    # Normal trading day
    d_ok = cal.check_trading_day(date(2026, 12, 30))
    assert d_ok.calendar_valid is True and d_ok.is_trading_day is True
    # Official holiday (National Day 2026-10-01)
    d_hol = cal.check_trading_day(date(2026, 10, 1))
    assert d_hol.calendar_valid is True and d_hol.is_trading_day is False and d_hol.reason == "exchange_holiday"
    # Weekend
    d_wk = cal.check_trading_day(date(2026, 12, 27))
    assert d_wk.calendar_valid is True and d_wk.is_trading_day is False and d_wk.reason == "weekend"
    # Uncovered future year -> MUST fail closed (NOT naive Mon-Fri!)
    d_uncov = cal.check_trading_day(date(2031, 6, 4))  # Wednesday
    assert d_uncov.calendar_valid is False and d_uncov.is_trading_day is False
    assert d_uncov.reason == "calendar_missing_fail_closed"

    # Next post-close run skips holiday week (2026-10-01..10-07 -> next trading day 2026-10-08 15:30 CST)
    before_hol = datetime(2026, 9, 30, 16, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    nxt = cal.compute_next_post_close_run_utc(before_hol, schedule_hour=15, schedule_minute=30)
    assert nxt is not None
    assert datetime.fromisoformat(nxt).astimezone(_SHANGHAI_TZ).date() == date(2026, 10, 8)

    # Backfill retry sequence: 15:30 -> 15:40 -> 15:55 -> 16:15 -> None at 16:20 cutoff
    td = date(2026, 12, 30)
    r1 = cal.next_backfill_retry_utc(datetime(2026, 12, 30, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc), td)
    r2 = cal.next_backfill_retry_utc(datetime(2026, 12, 30, 15, 45, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc), td)
    r3 = cal.next_backfill_retry_utc(datetime(2026, 12, 30, 16, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc), td)
    r4 = cal.next_backfill_retry_utc(datetime(2026, 12, 30, 16, 20, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc), td)
    assert datetime.fromisoformat(r1).astimezone(_SHANGHAI_TZ).strftime("%H:%M") == "15:40"
    assert datetime.fromisoformat(r2).astimezone(_SHANGHAI_TZ).strftime("%H:%M") == "15:55"
    assert datetime.fromisoformat(r3).astimezone(_SHANGHAI_TZ).strftime("%H:%M") == "16:15"
    assert r4 is None


def test_four_layer_freshness_catches_missing_watchlist_despite_85_global() -> None:
    td = date(2026, 12, 30)
    bars = _build_all_63_bars(td)

    # All 63 fresh -> passes all 4 layers
    ok = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=list(ALL_DOMESTIC_SYMBOLS),
        bars_by_symbol=bars,
        required_watchlist_symbols=["AU0", "P0", "FU0"],
    )
    assert ok["passed"] is True
    assert ok["global_coverage_pct"] == 100.0

    # Codex P1-3 regression: 61/63 (~96.8% >= 85%!) valid globally, but user's required AU0 is stale -> MUST FAIL!
    bars_stale_au = dict(bars)
    bars_stale_au["AU0"] = _make_bars(td - timedelta(days=1), count=80)
    fail_wl = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=list(ALL_DOMESTIC_SYMBOLS),
        bars_by_symbol=bars_stale_au,
        required_watchlist_symbols=["AU0", "P0"],
    )
    assert fail_wl["global_ok"] is True
    assert fail_wl["watchlist_ok"] is False
    assert fail_wl["missing_watchlist"] == ["AU0"]
    assert fail_wl["passed"] is False

    # Non-final bar fails exact per-symbol layer
    bars_unfinal = dict(bars)
    bars_unfinal["P0"] = _make_bars(td, count=80, is_final=False)
    fail_nf = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=["P0", "Y0"],
        bars_by_symbol=bars_unfinal,
    )
    assert fail_nf["passed"] is False

    # Codex MEDIUM-1 regression: omitted `is_final` MUST fail-closed (never silently treated as True!)
    bars_missing_final = {"AU0": [dict(b) for b in bars["AU0"]]}
    bars_missing_final["AU0"][-1].pop("is_final", None)
    fail_omitted = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=["AU0"],
        bars_by_symbol=bars_missing_final,
    )
    assert fail_omitted["passed"] is False
    assert fail_omitted["missing_or_stale"] == [{"symbol": "AU0", "reason": "not_final"}]

    # Watchlist symbol outside configured_symbols is validated directly (passes when fresh, fails when stale)
    ok_extra_wl = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=["AU0", "AG0"],
        bars_by_symbol=bars,
        required_watchlist_symbols=["SC0"],
    )
    assert ok_extra_wl["passed"] is True
    bars_stale_sc = dict(bars)
    bars_stale_sc["SC0"] = _make_bars(td - timedelta(days=1), count=80)
    fail_extra_wl = evaluate_snapshot_freshness(
        expected_trade_date=td,
        configured_symbols=["AU0", "AG0"],
        bars_by_symbol=bars_stale_sc,
        required_watchlist_symbols=["SC0"],
    )
    assert fail_extra_wl["passed"] is False and fail_extra_wl["missing_watchlist"] == ["SC0"]


def test_context_bound_encryption_and_xss_safe_html() -> None:
    cipher = TenantKeyCipher(master_secret=_TEST_SECRET)
    ct = encrypt_delivery_destination(cipher, "personal:1", "tgt_a", "email", "user@qq.com")
    assert decrypt_delivery_destination(cipher, "personal:1", "tgt_a", "email", ct) == "user@qq.com"
    # Transplanting ciphertext across tenant, target_id, or channel MUST fail AEAD auth tag!
    with pytest.raises(KeyEncryptionError):
        decrypt_delivery_destination(cipher, "personal:2", "tgt_a", "email", ct)
    with pytest.raises(KeyEncryptionError):
        decrypt_delivery_destination(cipher, "personal:1", "tgt_b", "email", ct)
    with pytest.raises(KeyEncryptionError):
        decrypt_delivery_destination(cipher, "personal:1", "tgt_a", "wxpusher", ct)

    # Short-lived report token scoping & expiry
    tok = issue_report_access_token("personal:1", "mrpt_1", ttl_seconds=60, now_ts=1_700_000_000, server_secret=_TEST_SECRET)
    assert verify_report_access_token("personal:1", "mrpt_1", tok, now_ts=1_700_000_030, server_secret=_TEST_SECRET) is True
    assert verify_report_access_token("personal:2", "mrpt_1", tok, now_ts=1_700_000_030, server_secret=_TEST_SECRET) is False
    assert verify_report_access_token("personal:1", "mrpt_2", tok, now_ts=1_700_000_030, server_secret=_TEST_SECRET) is False
    assert verify_report_access_token("personal:1", "mrpt_1", tok, now_ts=1_700_000_120, server_secret=_TEST_SECRET) is False

    # XSS injection in radar name / sector / symbol is escaped
    html_out = render_safe_market_report_html(
        trade_date="2026-12-30",
        radar_name='<script>alert("xss")</script>',
        strength_ranked={"summary_counts": {"bull": 1, "bear": 0, "neutral": 0}},
        unsubscribe_url="https://aurelisapi.com/intel#delivery-targets",
    )
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "https://aurelisapi.com/intel#delivery-targets" in html_out

    # Codex HIGH-3 regression: foreign origin / path traversal URLs strictly rejected!
    with pytest.raises(ValueError, match="not in official allowed origins"):
        render_safe_market_report_html(
            trade_date="2026-12-30",
            radar_name="R",
            unsubscribe_url="https://evil.example/intel/unsubscribe",
        )
    with pytest.raises(ValueError, match="outside allowed official prefixes"):
        validate_official_app_url("https://aurelisapi.com/other/path")
    with pytest.raises(ValueError, match="traversal"):
        validate_official_app_url("https://aurelisapi.com/intel/../admin")

    # WxPusher adapter refuses foreign report_url before making any HTTP call
    wx_called = {"n": 0}

    def _wx_should_not_run(_req: httpx.Request) -> httpx.Response:
        wx_called["n"] += 1
        return httpx.Response(200, json={"code": 1000})

    wx_adapter = WxPusherDeliveryAdapter(app_token="AT_test", http_transport=httpx.MockTransport(_wx_should_not_run))
    bad_wx = asyncio.run(
        wx_adapter.send_ready_alert_async(
            uid="UID_valid_12345678",
            summary="alert",
            report_url="https://attacker.example/intel/market-reports/r1?token=leak",
        )
    )
    assert bad_wx.outcome == "terminal_failed" and bad_wx.error_code == "INVALID_REPORT_URL_ORIGIN"
    assert wx_called["n"] == 0
    official_url = build_official_report_url(report_id="mrpt_1234", radar_id="rad_1234", token="t.n.s")
    assert official_url.startswith("https://aurelisapi.com/intel/market-reports/mrpt_1234?")


def test_sqlite_composite_fk_blocks_cross_tenant_outbox_reference() -> None:
    mt_store = MultiTenantStore("sqlite:///:memory:")
    auto_store = MarketAutomationStore(mt_store)
    cipher = TenantKeyCipher(master_secret=_TEST_SECRET)

    # Create radar for Tenant A and target for Tenant B
    with mt_store._tx("personal:1") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:1', 'rad_a', 'A', 'commodities-fundamentals', 'active', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
        )
    tgt_b = auto_store.create_or_update_target(
        "personal:2", channel="email", destination="b@qq.com", cipher=cipher, server_secret=_TEST_SECRET
    )
    com_pol = make_licensed_commercial_policy()
    rpt_a = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:1",
        radar_id="rad_a",
        trade_date="2026-12-30",
        report_kind="daily_combined",
        trigger_source="manual",
        provider_id="commercial_vendor_licensed",
        snapshot_version="v1",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="text",
        html_body="<div/>",
    )
    # Trying to insert Outbox row under Tenant A pointing to Tenant B's target MUST fail FK!
    with pytest.raises(sqlite3.IntegrityError):
        with mt_store._tx("personal:1") as cur:
            cur.execute(
                """
                INSERT INTO tenant_delivery_outbox (
                    tenant_id, outbox_id, radar_id, report_id, target_id, trade_date,
                    target_version, channel, status, next_attempt_at,
                    provider_idempotency_key, created_at, updated_at
                ) VALUES (?, 'out_bad', 'rad_a', ?, ?, '2026-12-30', 1, 'email', 'pending',
                          '2026-12-30T08:00:00Z', 'idem1', '2026-12-30T08:00:00Z', '2026-12-30T08:00:00Z')
                """,
                ("personal:1", rpt_a["report_id"], tgt_b["target_id"]),
            )

    # Codex HIGH-1 regression: same tenant, mismatched radar_id OR mismatched channel MUST also fail composite FK!
    with mt_store._tx("personal:1") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:1', 'rad_a2', 'A2', 'commodities-fundamentals', 'active', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
        )
    tgt_a_email = auto_store.create_or_update_target(
        "personal:1", channel="email", destination="a@qq.com", cipher=cipher, server_secret=_TEST_SECRET
    )
    # 1) Outbox points radar_id='rad_a2' to report owned by 'rad_a' -> MUST fail!
    with pytest.raises(sqlite3.IntegrityError):
        with mt_store._tx("personal:1") as cur:
            cur.execute(
                """
                INSERT INTO tenant_delivery_outbox (
                    tenant_id, outbox_id, radar_id, report_id, target_id, trade_date,
                    target_version, channel, status, next_attempt_at,
                    provider_idempotency_key, created_at, updated_at
                ) VALUES ('personal:1', 'out_bad_rad', 'rad_a2', ?, ?, '2026-12-30', 1, 'email', 'pending',
                          '2026-12-30T08:00:00Z', 'idem2', '2026-12-30T08:00:00Z', '2026-12-30T08:00:00Z')
                """,
                (rpt_a["report_id"], tgt_a_email["target_id"]),
            )
    # 2) Outbox specifies channel='wxpusher' for an 'email' target -> MUST fail!
    with pytest.raises(sqlite3.IntegrityError):
        with mt_store._tx("personal:1") as cur:
            cur.execute(
                """
                INSERT INTO tenant_delivery_outbox (
                    tenant_id, outbox_id, radar_id, report_id, target_id, trade_date,
                    target_version, channel, status, next_attempt_at,
                    provider_idempotency_key, created_at, updated_at
                ) VALUES ('personal:1', 'out_bad_ch', 'rad_a', ?, ?, '2026-12-30', 1, 'wxpusher', 'pending',
                          '2026-12-30T08:00:00Z', 'idem3', '2026-12-30T08:00:00Z', '2026-12-30T08:00:00Z')
                """,
                (rpt_a["report_id"], tgt_a_email["target_id"]),
            )

    # Codex HIGH-2 regression: snapshot detail row with mismatched provider_id cannot attach to a batch's snapshot_version!
    td = date(2026, 12, 30)
    bars = {"AU0": _make_bars(td, count=30, is_final=True)}
    fr = evaluate_snapshot_freshness(expected_trade_date=td, configured_symbols=["AU0"], bars_by_symbol=bars)
    snap_v = auto_store.upsert_snapshot_batch(
        provider_id="prov_1",
        license_scope_id="scope_1",
        dataset_id="ds_1",
        trade_date=td.isoformat(),
        adjustment_mode="continuous_raw",
        bars_by_symbol=bars,
        freshness=fr,
        license_policy=com_pol,
    )
    with pytest.raises(sqlite3.IntegrityError):
        with mt_store._tx() as cur:
            cur.execute(
                """
                INSERT INTO global_market_snapshots (
                    provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol,
                    adjustment_mode, revision, snapshot_version,
                    open_price, high_price, low_price, close_price, captured_at, is_final
                ) VALUES ('prov_OTHER', 'scope_1', 'ds_1', '2026-12-30', '2026-12-30', 'AG0',
                          'continuous_raw', 1, ?, 10, 11, 9, 10.5, '2026-12-30T08:00:00Z', 1)
                """,
                (snap_v,),
            )


def test_multiday_snapshot_isolation_pruning_and_atomic_config_claim() -> None:
    mt_store = MultiTenantStore("sqlite:///:memory:")
    auto_store = MarketAutomationStore(mt_store)
    cal = ChinaFuturesTradingCalendar()

    d1 = date(2026, 12, 30)
    d2 = date(2026, 12, 31)
    p1 = StaticLicensedProvider(_build_all_63_bars(d1))
    p2 = StaticLicensedProvider(_build_all_63_bars(d2))

    # Pre-capture time (14:30 CST) skips snapshot ingest
    pre = asyncio.run(
        ingest_shared_market_snapshot_async(
            auto_store, p1, calendar=cal, owner_id="w1",
            now_utc=datetime(2026, 12, 30, 14, 30, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    assert pre["skipped"] is True and pre["reason"] == "before_precapture_window"

    # Day 1 ingest at 15:25 CST succeeds; second tick at 15:35 CST skips as already_complete
    r_d1 = asyncio.run(
        ingest_shared_market_snapshot_async(
            auto_store, p1, calendar=cal, owner_id="w1",
            now_utc=datetime(2026, 12, 30, 15, 25, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    assert r_d1["skipped"] is False
    r_d1_dup = asyncio.run(
        ingest_shared_market_snapshot_async(
            auto_store, p1, calendar=cal, owner_id="w1",
            now_utc=datetime(2026, 12, 30, 15, 35, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    assert r_d1_dup["skipped"] is True and r_d1_dup["reason"] == "already_complete"

    # Day 2 ingest at 15:25 CST MUST store full 80 historical bars without Day-1 PK collision!
    r_d2 = asyncio.run(
        ingest_shared_market_snapshot_async(
            auto_store, p2, calendar=cal, owner_id="w1",
            now_utc=datetime(2026, 12, 31, 15, 25, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    assert r_d2["skipped"] is False
    bars_d2 = auto_store.load_snapshot_bars_for_version(r_d2["snapshot_version"], ["AU0", "CU0"])
    assert len(bars_d2["AU0"]) == 80 and bars_d2["AU0"][-1]["date"] == "2026-12-31"

    # Pruning Day 1 batch via CASCADE delete MUST NOT touch Day 2's historical bars!
    with mt_store._tx() as cur:
        cur.execute("DELETE FROM global_market_snapshot_batches WHERE snapshot_version = ?", (r_d1["snapshot_version"],))
    bars_d2_after_prune = auto_store.load_snapshot_bars_for_version(r_d2["snapshot_version"], ["AU0"])
    assert len(bars_d2_after_prune["AU0"]) == 80

    # Codex CRITICAL-1 regression: concurrent per-config atomic claim prevents duplicate runs / double budget charges!
    with mt_store._tx("personal:901") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:901', 'rad_901', 'R901', 'commodities-fundamentals', 'active', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
        )
    t_am = datetime(2026, 12, 31, 10, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    t_run = datetime(2026, 12, 31, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    auto_store.upsert_market_config(
        "personal:901", "rad_901",
        MarketConfigUpdateRequest(enabled=True, scope="custom", custom_symbols=["AU0", "AG0", "CU0"]),
        calendar=cal, now_utc=t_am,
    )
    c1 = auto_store.claim_market_config("personal:901", "rad_901", owner_id="w1", lease_seconds=120, now_utc=t_run)
    assert c1 is not None and c1["lease_fencing_token"] == 1
    # Second concurrent worker CANNOT claim the same config while lease is active, and discovery excludes it!
    assert auto_store.claim_market_config("personal:901", "rad_901", owner_id="w2", lease_seconds=120, now_utc=t_run) is None
    assert auto_store.list_due_market_configs(now_iso=t_run.isoformat()) == []

    # Release lease and run custom scope automation -> passes (does not falsely demand DEFAULT_14_SYMBOLS!)
    auto_store.release_market_config_lease("personal:901", "rad_901", lease_fencing_token=1, now_utc=t_run)
    run_custom = asyncio.run(
        run_due_market_automations_async(auto_store, p2, calendar=cal, owner_id="w1", now_utc=t_run)
    )
    assert run_custom["generated"] == 1
    assert mt_store.get_daily_budget("personal:901", "2026-12-31")["briefing_count"] == 1

    # Re-trigger same day manually via reset config -> replayed report MUST NOT double-charge budget!
    auto_store.upsert_market_config(
        "personal:901", "rad_901",
        MarketConfigUpdateRequest(enabled=True, scope="custom", custom_symbols=["AU0", "AG0", "CU0"]),
        calendar=cal, now_utc=t_am,
    )
    with mt_store._tx("personal:901") as cur:
        cur.execute("UPDATE tenant_market_configs SET last_run_trade_date = '' WHERE tenant_id = 'personal:901' AND radar_id = 'rad_901'")
    run_replay = asyncio.run(
        run_due_market_automations_async(auto_store, p2, calendar=cal, owner_id="w1", now_utc=t_run)
    )
    assert run_replay["generated"] == 0
    assert mt_store.get_daily_budget("personal:901", "2026-12-31")["briefing_count"] == 1


def test_end_to_end_automated_worker_shared_snapshot_multi_channel_and_outbox_recovery() -> None:
    mt_store = MultiTenantStore("sqlite:///:memory:")
    auto_store = MarketAutomationStore(mt_store)
    cipher = TenantKeyCipher(master_secret=_TEST_SECRET)
    cal = ChinaFuturesTradingCalendar()
    td = date(2026, 12, 30)
    run_ts = datetime(2026, 12, 30, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)

    # Seed active commodities radar for a public standard tenant
    with mt_store._tx("personal:601") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:601', 'rad_601', '付费用户大宗台', 'commodities-fundamentals', 'active', '2026-12-29T00:00:00Z', '2026-12-29T00:00:00Z')"
        )
    mt_store.sync_tenant_entitlement(
        "personal:601", plan_tier="standard", daily_briefing_limit=6, max_active_schedules=6, daily_cost_cap_usd=1.5
    )

    # Configure market automation due at 15:30 CST
    cfg_req = MarketConfigUpdateRequest(
        enabled=True,
        scope="all_domestic",
        schedule_hour=15,
        schedule_minute=30,
    )
    auto_store.upsert_market_config(
        "personal:601",
        "rad_601",
        cfg_req,
        calendar=cal,
        now_utc=datetime(2026, 12, 30, 10, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
    )

    # Register & verify BOTH Email AND WxPusher targets for personal:601
    t_email = auto_store.create_or_update_target(
        "personal:601", channel="email", destination="trader601@qq.com", label="QQ邮箱", cipher=cipher, server_secret=_TEST_SECRET
    )
    iss_e = auto_store.issue_target_verification_code("personal:601", t_email["target_id"], cipher=cipher, server_secret=_TEST_SECRET)
    auto_store.confirm_target_verification_code("personal:601", t_email["target_id"], iss_e["code"], server_secret=_TEST_SECRET)

    t_wx = auto_store.create_or_update_target(
        "personal:601", channel="wxpusher", destination="UID_trader601_valid99", label="微信提醒", cipher=cipher, server_secret=_TEST_SECRET
    )
    iss_w = auto_store.issue_target_verification_code("personal:601", t_wx["target_id"], cipher=cipher, server_secret=_TEST_SECRET)
    auto_store.confirm_target_verification_code("personal:601", t_wx["target_id"], iss_w["code"], server_secret=_TEST_SECRET)

    # Mock Email & WxPusher transports to inspect exact outbound payloads
    sent_emails: list[dict[str, Any]] = []
    sent_wx: list[dict[str, Any]] = []

    def _email_handler(req: httpx.Request) -> httpx.Response:
        sent_emails.append({"headers": dict(req.headers), "body": json.loads(req.content.decode("utf-8"))})
        return httpx.Response(200, json={"id": "re_msg_123"})

    def _wx_handler(req: httpx.Request) -> httpx.Response:
        sent_wx.append({"body": json.loads(req.content.decode("utf-8"))})
        return httpx.Response(200, json={"code": 1000, "data": [{"messageId": 99001}]})

    email_adapter = EmailDeliveryAdapter(resend_api_key="re_test_key", http_transport=httpx.MockTransport(_email_handler))
    wx_adapter = WxPusherDeliveryAdapter(app_token="AT_test_token", http_transport=httpx.MockTransport(_wx_handler))
    provider = StaticLicensedProvider(_build_all_63_bars(td))

    # Run full worker tick (shared snapshot -> per-tenant RLS report -> multi-channel Outbox flush)
    tick_res = asyncio.run(
        run_worker_tick_async(
            mt_store,
            owner_id="test-worker-1",
            key_cipher=cipher,
            market_provider=provider,
            market_calendar=cal,
            email_adapter=email_adapter,
            wxpusher_adapter=wx_adapter,
            delivery_server_secret=_TEST_SECRET,
            run_market_automation=True,
            now_utc=run_ts,
        )
    )
    assert tick_res["market_snapshot"]["skipped"] is False
    assert tick_res["market_automation"]["generated"] == 1
    assert tick_res["market_automation"]["outbox_enqueued"] == 2
    assert tick_res["delivery_outbox"]["accepted"] == 2

    # 1. Unified daily briefing budget charged ONLY ONCE across both channels!
    assert mt_store.get_daily_budget("personal:601", "2026-12-30")["briefing_count"] == 1

    # 2. Email carries idempotency-key + HTML + plain text; WxPusher carries ONLY minimal ready alert + H5 link!
    assert len(sent_emails) == 1
    assert "idempotency-key" in {k.lower() for k in sent_emails[0]["headers"]}
    assert "ARGUS 内盘期货每日强弱与板块统计" in sent_emails[0]["body"]["subject"]
    assert len(sent_wx) == 1
    assert "已就绪" in sent_wx[0]["body"]["summary"]
    assert "/market-reports/" in sent_wx[0]["body"]["url"]
    assert "MA20" not in sent_wx[0]["body"]["content"]  # zero raw market quotes leaked to WxPusher!

    # 3. Crash-safe Outbox recovery: simulate worker crash mid-`sending` (expired lease) -> `unknown_outcome` (NEVER resends!)
    rpt2 = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:601",
        radar_id="rad_601",
        trade_date="2026-12-31",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id=provider.provider_id,
        snapshot_version="snap2",
        license_policy=provider.license_policy,
        audience="public",
        summary_payload={},
        wechat_text="t",
        html_body="<div/>",
        now_utc=run_ts,
    )
    ob_id = rpt2["enqueued_outbox_ids"][0]
    claimed = auto_store.claim_or_recover_outbox_item("personal:601", ob_id, lease_seconds=30, now_utc=run_ts)
    assert claimed is not None and claimed["status"] == "sending"

    # Lease expires 60s later -> flush recovers it to `unknown_outcome` with ZERO extra HTTP sends!
    before_sends = len(sent_emails) + len(sent_wx)
    rec = asyncio.run(
        flush_due_delivery_outbox_async(
            auto_store,
            cipher=cipher,
            email_adapter=email_adapter,
            wxpusher_adapter=wx_adapter,
            live_provider_policies={provider.provider_id: provider.license_policy},
            server_secret=_TEST_SECRET,
            now_utc=run_ts + timedelta(seconds=60),
        )
    )
    assert rec["recovered_unknown"] == 1
    assert (len(sent_emails) + len(sent_wx)) == before_sends + 1  # only the OTHER pending channel sent, crashed one NOT resent!
    with mt_store._tx("personal:601") as cur:
        cur.execute("SELECT status FROM tenant_delivery_outbox WHERE tenant_id = 'personal:601' AND outbox_id = ?", (ob_id,))
        assert mt_store._row_dict(cur.fetchone())["status"] == "unknown_outcome"


def test_outbox_license_revocation_timeout_and_unsubscribe_cancellation() -> None:
    mt_store = MultiTenantStore("sqlite:///:memory:")
    auto_store = MarketAutomationStore(mt_store)
    cipher = TenantKeyCipher(master_secret=_TEST_SECRET)
    now = datetime(2026, 12, 30, 8, 0, tzinfo=timezone.utc)

    with mt_store._tx("personal:701") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:701', 'rad_701', 'R701', 'commodities-fundamentals', 'active', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
        )
    tgt = auto_store.create_or_update_target(
        "personal:701", channel="email", destination="rev701@qq.com", cipher=cipher, server_secret=_TEST_SECRET
    )
    iss = auto_store.issue_target_verification_code("personal:701", tgt["target_id"], cipher=cipher, server_secret=_TEST_SECRET)
    auto_store.confirm_target_verification_code("personal:701", tgt["target_id"], iss["code"], server_secret=_TEST_SECRET)

    com_pol = make_licensed_commercial_policy()
    rpt = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:701",
        radar_id="rad_701",
        trade_date="2026-12-30",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="vendor_a",
        snapshot_version="s1",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="hello",
        html_body="<div>hello</div>",
        now_utc=now,
    )
    assert len(rpt["enqueued_outbox_ids"]) == 1

    # Mid-flight license revocation -> flush cancels pending Outbox item without calling Email adapter!
    revoked_pol = CommercialLicensePolicy(license_class="revoked", allow_ingest=False)
    called = {"n": 0}

    def _never_called(_req: httpx.Request) -> httpx.Response:
        called["n"] += 1
        return httpx.Response(200, json={"id": "should_not_send"})

    res_flush = asyncio.run(
        flush_due_delivery_outbox_async(
            auto_store,
            cipher=cipher,
            email_adapter=EmailDeliveryAdapter(resend_api_key="re_x", http_transport=httpx.MockTransport(_never_called)),
            wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_x"),
            live_provider_policies={"vendor_a": revoked_pol},
            server_secret=_TEST_SECRET,
            now_utc=now,
        )
    )
    assert res_flush["cancelled"] == 1
    assert called["n"] == 0

    # Historical report read also fails closed under live revoked policy!
    with pytest.raises(PermissionError, match="blocked by live commercial license"):
        auto_store.get_report(
            "personal:701", "rad_701", rpt["report_id"], live_provider_policy=revoked_pol, audience="public", now_utc=now
        )

    # Timeout from email provider -> settles strictly to `unknown_outcome` (never blindly retried!)
    rpt2 = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:701",
        radar_id="rad_701",
        trade_date="2026-12-31",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="vendor_a",
        snapshot_version="s2",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="hello2",
        html_body="<div>hello2</div>",
        now_utc=now,
    )

    def _timeout_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated post-dispatch timeout")

    res_to = asyncio.run(
        flush_due_delivery_outbox_async(
            auto_store,
            cipher=cipher,
            email_adapter=EmailDeliveryAdapter(resend_api_key="re_x", http_transport=httpx.MockTransport(_timeout_handler)),
            wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_x"),
            live_provider_policies={"vendor_a": com_pol},
            server_secret=_TEST_SECRET,
            now_utc=now,
        )
    )
    assert res_to["unknown_outcome"] == 1

    # Unsubscribe suppression cancels pending Outbox tasks immediately
    rpt3 = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:701",
        radar_id="rad_701",
        trade_date="2027-01-04",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="vendor_a",
        snapshot_version="s3",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="hello3",
        html_body="<div>hello3</div>",
        now_utc=now,
    )
    assert len(rpt3["enqueued_outbox_ids"]) == 1
    unsub = auto_store.add_suppression_and_cancel_outbox(
        "personal:701", channel="email", destination="rev701@qq.com", server_secret=_TEST_SECRET, now_utc=now
    )
    assert unsub["suppressed"] is True and unsub["cancelled_outbox"] == 1


def test_phase2c_api_self_service_lifecycle_anti_abuse_and_isolation() -> None:
    token_map = {
        "tok-u1": {
            "user_id": 801,
            "tenant_id": "personal:801",
            "username": "u1",
            "display_name": "User 1",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-801",
            "credential_kind": "session",
        },
        "tok-u2": {
            "user_id": 802,
            "tenant_id": "personal:802",
            "username": "u2",
            "display_name": "User 2",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-802",
            "credential_kind": "session",
        },
    }
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )
    captured_codes: list[str] = []

    def _mock_email(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        txt = body.get("text", "")
        import re as _re
        m = _re.search(r"(\d{6})", txt)
        if m:
            captured_codes.append(m.group(1))
        return httpx.Response(200, json={"id": "re_ok"})

    # Phase 2C-1 routes are mounted natively by create_mt_app()!
    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_email_adapter=EmailDeliveryAdapter(resend_api_key="re_live", http_transport=httpx.MockTransport(_mock_email)),
        market_wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_live"),
        market_provider_policies={"commercial_vendor_licensed": make_licensed_commercial_policy()},
    )
    auto_store = app.state.market_automation_store
    client = TestClient(app)
    h1 = {"Authorization": "Bearer tok-u1"}
    h2 = {"Authorization": "Bearer tok-u2"}

    # Verify /intel page serves the mounted Phase 2C-1 frontend hook cleanly
    html_page = client.get("/intel")
    assert html_page.status_code == 200
    assert 'id="marketAutomationSection"' in html_page.text
    assert "/intel/static/intel_market.js" in html_page.text

    # Draft & activate commodities radar for u1
    d1 = client.post(
        "/api/intel/radars/draft",
        headers=h1,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    r1 = d1.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r1}/activate", headers=h1, json={}).status_code == 200

    # 1. Self-service PUT/GET market-config + cross-tenant 404
    put_r = client.put(
        f"/api/intel/radars/{r1}/market-config",
        headers=h1,
        json={"enabled": True, "scope": "watchlist_14", "short_weight": 0.2, "medium_weight": 0.5, "long_weight": 0.3},
    )
    assert put_r.status_code == 200
    assert put_r.json()["config"]["scope"] == "watchlist_14"
    assert put_r.json()["config"]["next_run_at"] != ""
    assert client.get(f"/api/intel/radars/{r1}/market-config", headers=h2).status_code == 404

    # 2. Register email target -> send verification code -> anti-abuse cooldown (429) -> wrong code (400) -> right code (200)
    t_resp = client.post(
        "/api/intel/delivery-targets",
        headers=h1,
        json={"channel": "email", "destination": "alice801@qq.com", "label": "我的QQ邮箱"},
    )
    assert t_resp.status_code == 200
    tid = t_resp.json()["target"]["target_id"]
    assert t_resp.json()["target"]["verified"] is False
    assert t_resp.json()["target"]["destination_masked"] == "al***@qq.com"

    # Unverified target cannot send test push -> 400
    assert client.post(f"/api/intel/delivery-targets/{tid}/test-push", headers=h1).status_code == 400

    # Send code -> succeeds and enforces 60s resend cooldown immediately on 2nd call!
    assert client.post(f"/api/intel/delivery-targets/{tid}/send-code", headers=h1).status_code == 200
    assert client.post(f"/api/intel/delivery-targets/{tid}/send-code", headers=h1).status_code == 429
    assert len(captured_codes) == 1

    # Wrong code rejected, correct code verifies & is single-use
    assert client.post(f"/api/intel/delivery-targets/{tid}/verify", headers=h1, json={"code": "000000"}).status_code == 400
    v_ok = client.post(f"/api/intel/delivery-targets/{tid}/verify", headers=h1, json={"code": captured_codes[0]})
    assert v_ok.status_code == 200 and v_ok.json()["target"]["verified"] is True
    assert client.post(f"/api/intel/delivery-targets/{tid}/verify", headers=h1, json={"code": captured_codes[0]}).status_code == 400

    # Verified target allows up to 5 test pushes/day, 6th hits 429!
    for _ in range(5):
        assert client.post(f"/api/intel/delivery-targets/{tid}/test-push", headers=h1).status_code == 200
    assert client.post(f"/api/intel/delivery-targets/{tid}/test-push", headers=h1).status_code == 429

    # 3. Archived report read + short-lived H5 token + cross-tenant 404
    persisted = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:801",
        radar_id=r1,
        trade_date="2026-12-30",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="commercial_vendor_licensed",
        snapshot_version="v1",
        license_policy=make_licensed_commercial_policy(),
        audience="public",
        summary_payload={"ok": True},
        wechat_text="wechat body",
        html_body="<div>safe html</div>",
    )
    rid = persisted["report_id"]
    h5_tok = issue_report_access_token("personal:801", rid, server_secret=_TEST_SECRET)
    get_rpt = client.get(f"/api/intel/radars/{r1}/market-reports/{rid}?token={h5_tok}", headers=h1)
    assert get_rpt.status_code == 200
    assert get_rpt.json()["report"]["allow_copy_export"] is True
    assert "no-store" in get_rpt.headers.get("cache-control", "")
    # Wrong token -> 403; cross-tenant -> 404
    assert client.get(f"/api/intel/radars/{r1}/market-reports/{rid}?token=bad.tok.sig", headers=h1).status_code == 403
    assert client.get(f"/api/intel/radars/{r1}/market-reports/{rid}", headers=h2).status_code == 404

    # H5 deep-link view enforces auth + token + private no-store + strict CSP + cross-tenant 404
    h5_ok = client.get(f"/intel/market-reports/{rid}?radar_id={r1}&token={h5_tok}", headers=h1)
    assert h5_ok.status_code == 200
    assert "safe html" in h5_ok.text
    assert "no-store" in h5_ok.headers.get("cache-control", "")
    csp = h5_ok.headers.get("content-security-policy", "")
    assert "frame-ancestors 'none'" in csp
    assert ("default-src 'none'" in csp) or ("object-src 'none'" in csp)
    assert h5_ok.headers.get("referrer-policy") == "no-referrer"
    assert client.get(f"/intel/market-reports/{rid}?radar_id={r1}&token=bad.tok.sig", headers=h1).status_code == 403
    assert client.get(f"/intel/market-reports/{rid}?radar_id={r1}&token={h5_tok}", headers=h2).status_code == 404
    assert client.get(f"/intel/market-reports/{rid}?radar_id={r1}&token={h5_tok}").status_code == 401

    # 4. Unsubscribe suppresses target cleanly
    unsub = client.post(
        "/api/intel/delivery-targets/unsubscribe",
        headers=h1,
        json={"channel": "email", "destination": "alice801@qq.com"},
    )
    assert unsub.status_code == 200 and unsub.json()["suppressed"] is True

    # H1 API regression: removing provider from live policies blocks BOTH JSON and H5 routes with 403!
    app.state.market_provider_policies.pop("commercial_vendor_licensed", None)
    assert client.get(f"/api/intel/radars/{r1}/market-reports/{rid}", headers=h1).status_code == 403
    assert client.get(f"/intel/market-reports/{rid}?radar_id={r1}&token={h5_tok}", headers=h1).status_code == 403


def test_codex_round2_hardening_h1_h2_h3_h4_m1_and_encoded_url() -> None:
    """Dedicated regressions for Codex Round 2 H1..H5, M1, and percent-encoded URL traversal."""
    mt_store = MultiTenantStore("sqlite:///:memory:")
    auto_store = MarketAutomationStore(mt_store)
    cipher = TenantKeyCipher(master_secret=_TEST_SECRET)
    cal = ChinaFuturesTradingCalendar()
    td = date(2026, 12, 30)
    t_am = datetime(2026, 12, 30, 10, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    t_run = datetime(2026, 12, 30, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    com_pol = make_licensed_commercial_policy()

    # Encoded traversal rejected
    with pytest.raises(ValueError, match="traversal"):
        validate_official_app_url("https://aurelisapi.com/intel/%2e%2e/secret")
    with pytest.raises(ValueError, match="forbidden"):
        validate_official_app_url("https://aurelisapi.com/intel/%5csecret")

    with mt_store._tx("personal:950") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status, created_at, updated_at) "
            "VALUES ('personal:950', 'rad_950', 'R950', 'commodities-fundamentals', 'active', '2026-12-30T00:00:00Z', '2026-12-30T00:00:00Z')"
        )
    auto_store.upsert_market_config(
        "personal:950", "rad_950", MarketConfigUpdateRequest(enabled=True, scope="all_domestic"), calendar=cal, now_utc=t_am
    )

    # H2: User disables/edits config after worker claims -> guarded report commit aborts & stale state update rejected!
    claimed_cfg = auto_store.claim_market_config("personal:950", "rad_950", owner_id="w-old", lease_seconds=120, now_utc=t_run)
    assert claimed_cfg is not None
    auto_store.upsert_market_config(
        "personal:950", "rad_950", MarketConfigUpdateRequest(enabled=False, scope="all_domestic"), calendar=cal, now_utc=t_run
    )
    aborted = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:950",
        radar_id="rad_950",
        trade_date=td.isoformat(),
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="commercial_vendor_licensed",
        snapshot_version="v1",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="should not write",
        html_body="<div/>",
        expected_config_guard={
            "config_version": claimed_cfg["config_version"],
            "lease_owner": "w-old",
            "lease_fencing_token": claimed_cfg["lease_fencing_token"],
        },
        now_utc=t_run,
    )
    assert aborted["aborted_stale_lease"] is True and aborted["report_id"] == ""
    assert auto_store.list_reports("personal:950", "rad_950") == []
    assert auto_store.update_market_config_run_state(
        "personal:950", "rad_950", next_run_at="2026-12-31T07:30:00+00:00", status="succeeded",
        lease_fencing_token=claimed_cfg["lease_fencing_token"], expected_config_version=claimed_cfg["config_version"], now_utc=t_run
    ) is False

    # M1 + H3: 62/63 valid (AU0 is stale yesterday) -> M1 allows backfill revision r2; H3 strictly excludes stale AU0!
    bars_62 = _build_all_63_bars(td)
    bars_62["AU0"] = _make_bars(td - timedelta(days=1), count=80, is_final=True)
    p_partial = StaticLicensedProvider(bars_62)
    ing1 = asyncio.run(ingest_shared_market_snapshot_async(auto_store, p_partial, calendar=cal, owner_id="w1", now_utc=t_run))
    assert ing1["skipped"] is False and ing1["freshness"]["valid_count"] == 62

    # Enable radar & run on the 62/63 snapshot -> AU0 MUST NOT appear in ranking OR brief!
    auto_store.upsert_market_config(
        "personal:950", "rad_950", MarketConfigUpdateRequest(enabled=True, scope="all_domestic"), calendar=cal, now_utc=t_am
    )
    res_62 = asyncio.run(run_due_market_automations_async(auto_store, p_partial, calendar=cal, owner_id="w1", now_utc=t_run))
    assert res_62["generated"] == 1
    rpts = auto_store.list_reports("personal:950", "rad_950")
    assert len(rpts) == 1
    detail_rpt = auto_store.get_report(
        "personal:950", "rad_950", rpts[0]["report_id"], live_provider_policy=com_pol, audience="public", now_utc=t_run
    )
    assert detail_rpt is not None
    # H1 direct store check: missing live_provider_policy fails closed!
    with pytest.raises(PermissionError, match="unavailable or revoked"):
        auto_store.get_report("personal:950", "rad_950", rpts[0]["report_id"], live_provider_policy=None, audience="public", now_utc=t_run)
    # H3 check: stale AU0 excluded from variety ranking & brief top picks!
    all_symbols_in_report = {
        x["symbol"]
        for k in ("variety_bull_top", "variety_bear_top", "brief_top")
        for x in (detail_rpt["summary"].get(k) or [])
    }
    assert "AU0" not in all_symbols_in_report

    # M1 check: next backfill slot with full 63/63 is NOT skipped by 62/63 batch!
    p_full = StaticLicensedProvider(_build_all_63_bars(td))
    ing2 = asyncio.run(
        ingest_shared_market_snapshot_async(
            auto_store, p_full, calendar=cal, owner_id="w1",
            now_utc=datetime(2026, 12, 30, 15, 40, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    assert ing2["skipped"] is False and ing2["freshness"]["valid_count"] == 63

    # H4: Late worker CANNOT overwrite `unknown_outcome` back to `retryable_failed` after lease expiry recovery!
    tgt = auto_store.create_or_update_target(
        "personal:950", channel="email", destination="h4@qq.com", cipher=cipher, server_secret=_TEST_SECRET
    )
    iss = auto_store.issue_target_verification_code("personal:950", tgt["target_id"], cipher=cipher, server_secret=_TEST_SECRET)
    auto_store.confirm_target_verification_code("personal:950", tgt["target_id"], iss["code"], server_secret=_TEST_SECRET)
    rpt_h4 = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:950",
        radar_id="rad_950",
        trade_date="2026-12-31",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id="commercial_vendor_licensed",
        snapshot_version="v2",
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="h4",
        html_body="<div/>",
        now_utc=t_run,
    )
    ob_h4 = rpt_h4["enqueued_outbox_ids"][0]
    claimed_ob = auto_store.claim_or_recover_outbox_item("personal:950", ob_h4, lease_seconds=30, now_utc=t_run)
    assert claimed_ob is not None
    old_att, old_tok = claimed_ob["attempt_id"], claimed_ob["fencing_token"]
    # Lease expires -> recovery transitions to unknown_outcome & bumps fencing_token
    rec = auto_store.claim_or_recover_outbox_item("personal:950", ob_h4, now_utc=t_run + timedelta(seconds=60))
    assert rec is not None and rec["recovered"] is True
    # Late worker attempts to settle with old attempt_id & old fencing_token -> MUST return False & keep unknown_outcome!
    settled_late = auto_store.settle_outbox_item(
        "personal:950", ob_h4, attempt_id=old_att, fencing_token=old_tok, outcome="retryable_failed", now_utc=t_run + timedelta(seconds=65)
    )
    assert settled_late is False
    with mt_store._tx("personal:950") as cur:
        cur.execute("SELECT status, fencing_token FROM tenant_delivery_outbox WHERE tenant_id = 'personal:950' AND outbox_id = ?", (ob_h4,))
        row_h4 = mt_store._row_dict(cur.fetchone())
        assert row_h4["status"] == "unknown_outcome"
        assert int(row_h4["fencing_token"]) == int(old_tok) + 1


def test_commercial_http_provider_env_fail_closed_and_strict_ohlc() -> None:
    # Default env -> internal preview provider (allow_export=False)
    p_def = load_market_provider_from_env(env={})
    assert isinstance(p_def, SinaInternalResearchProvider)
    assert p_def.license_policy.allow_export is False

    # Commercial mode missing contract expiry / terms URL / channels -> MUST fail closed (`denied`)!
    p_bad = load_market_provider_from_env(
        env={
            "ARGUS_MARKET_PROVIDER_MODE": "commercial_http",
            "ARGUS_MARKET_PROVIDER_URL": "https://vendor.example.com/v1/bars",
            "ARGUS_MARKET_PROVIDER_API_KEY": "secret-key",
        }
    )
    assert isinstance(p_bad, HttpLicensedMarketProvider)
    assert p_bad.license_policy.license_class == "denied"
    assert p_bad.license_policy.allow_ingest is False
    bars_denied, errs_denied = asyncio.run(p_bad.fetch_daily_bars_async(["AU0"]))
    assert bars_denied == {} and errs_denied[0]["code"] == "LICENSE_DENIED"

    # Codex P1/P2 regressions: missing channels, unknown channel, non-https terms, naive date, retention<=0, malformed URL -> ALL denied!
    base_good_env = {
        "ARGUS_MARKET_PROVIDER_MODE": "commercial_http",
        "ARGUS_MARKET_PROVIDER_ID": "licensed_futures_vendor",
        "ARGUS_MARKET_PROVIDER_URL": "https://vendor.example.com/v1/futures/daily",
        "ARGUS_MARKET_PROVIDER_API_KEY": "live-vendor-key",
        "ARGUS_MARKET_LICENSE_VALID_FROM": "2026-01-01T00:00:00+00:00",
        "ARGUS_MARKET_LICENSE_VALID_UNTIL": "2028-12-31T23:59:59+00:00",
        "ARGUS_MARKET_LICENSE_AUDIENCE": "public",
        "ARGUS_MARKET_LICENSE_CHANNELS": "h5,email,wxpusher",
        "ARGUS_MARKET_LICENSE_RETENTION_DAYS": "90",
        "ARGUS_MARKET_LICENSE_TERMS_URL": "https://vendor.example.com/license-terms",
    }
    for overrides in (
        {"ARGUS_MARKET_LICENSE_CHANNELS": ""},
        {"ARGUS_MARKET_LICENSE_CHANNELS": "h5,unknown_ch"},
        {"ARGUS_MARKET_LICENSE_TERMS_URL": "http://insecure.example/terms"},
        {"ARGUS_MARKET_LICENSE_VALID_FROM": "2026-01-01T00:00:00"},  # naive datetime
        {"ARGUS_MARKET_LICENSE_VALID_UNTIL": "2025-01-01T00:00:00+00:00"},  # valid_until < valid_from
        {"ARGUS_MARKET_LICENSE_RETENTION_DAYS": "0"},
        {"ARGUS_MARKET_PROVIDER_URL": "https://[::1"},  # malformed IPv6 URL
    ):
        bad_env = dict(base_good_env, **overrides)
        p_fail = load_market_provider_from_env(env=bad_env)
        assert p_fail.license_policy.license_class == "denied", f"Expected denied for {overrides}"

    # Commercial mode with complete valid contract -> parses strict OHLC, drops bool/future/broken bars, preserves is_final
    def _vendor_handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("Authorization") == "Bearer live-vendor-key"
        return httpx.Response(
            200,
            json={
                "bars": {
                    "AU0": [
                        {"date": "2026-12-29", "open": 610, "high": 615, "low": 608, "close": 612, "volume": "bad_vol", "is_final": True},
                        {"date": "2026-12-30", "open": 612, "high": 620, "low": 611, "close": 618, "is_final": True},
                        # Spoofed future date -> MUST be dropped!
                        {"date": "2026-12-31", "open": 620, "high": 630, "low": 619, "close": 625, "is_final": True},
                        # Boolean price -> MUST be dropped!
                        {"date": "2026-12-27", "open": True, "high": True, "low": True, "close": True, "is_final": True},
                        # Trailing garbage in date -> MUST be dropped!
                        {"date": "2026-12-26garbage", "open": 600, "high": 605, "low": 599, "close": 602, "is_final": True},
                        # Broken OHLC (high < close) -> MUST be dropped!
                        {"date": "2026-12-28", "open": 600, "high": 590, "low": 580, "close": 605, "is_final": True},
                    ],
                    "AG0": [
                        # Omitted is_final -> MUST NOT be coerced to True!
                        {"date": "2026-12-30", "open": 7500, "high": 7600, "low": 7480, "close": 7550},
                    ],
                }
            },
        )

    p_ok = load_market_provider_from_env(
        env=base_good_env,
        http_transport=httpx.MockTransport(_vendor_handler),
    )
    assert p_ok.license_policy.allows_commercial_action("deliver_external", channel="email", audience="public") is True
    # Future as_of_date rejected fail-closed before calling upstream!
    fut_bars, fut_errs = asyncio.run(p_ok.fetch_daily_bars_async(["AU0"], as_of_date=date(2035, 1, 1)))
    assert fut_bars == {} and fut_errs == [{"symbol": "*", "code": "FUTURE_AS_OF_DATE"}]
    bars_ok, errs_ok = asyncio.run(p_ok.fetch_daily_bars_async(["AU0", "AG0"], as_of_date=date(2026, 12, 30)))
    assert errs_ok == []
    assert [b["date"] for b in bars_ok["AU0"]] == ["2026-12-29", "2026-12-30"]
    assert bars_ok["AU0"][0]["volume"] is None  # malformed optional volume degraded safely without aborting batch!
    assert bars_ok["AU0"][-1]["is_final"] is True
    assert "is_final" not in bars_ok["AG0"][-1]


def test_run_now_manual_market_report_endpoint_and_budget_safety() -> None:
    token_map = {
        "tok-u1": {
            "user_id": 881,
            "tenant_id": "personal:881",
            "username": "u1",
            "display_name": "SelfHost User",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-881",
            "credential_kind": "session",
        },
        "tok-u2": {
            "user_id": 882,
            "tenant_id": "personal:882",
            "username": "u2",
            "display_name": "Other User",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-882",
            "credential_kind": "session",
        },
    }
    td = date(2026, 12, 30)
    provider = StaticLicensedProvider(_build_all_63_bars(td))
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )
    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_provider=provider,
    )
    client = TestClient(app)
    h1 = {"Authorization": "Bearer tok-u1"}
    h2 = {"Authorization": "Bearer tok-u2"}

    # Activate commodities radar for u1
    d1 = client.post(
        "/api/intel/radars/draft",
        headers=h1,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    r1 = d1.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r1}/activate", headers=h1, json={}).status_code == 200

    # 1. Run-now generates & archives 63-variety / 10-sector + MA20 brief immediately
    res1 = client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1)
    assert res1.status_code == 200
    assert "no-store" in res1.headers.get("cache-control", "")
    body1 = res1.json()
    assert body1["replayed"] is False
    sc = body1["report"]["summary"]["strength_counts"]
    assert sc["bull"] + sc["bear"] + sc["neutral"] == 63
    assert len(body1["report"]["summary"]["sector_bull_top"]) >= 1
    assert len(body1["report"]["summary"]["variety_bull_top"]) >= 1
    assert len(body1["report"]["summary"]["brief_top"]) >= 1

    today_sh_iso = datetime.now(_SHANGHAI_TZ).date().isoformat()
    assert store.get_daily_budget("personal:881", today_sh_iso)["briefing_count"] == 1

    # 2. Second click on same trade_date replays archive cleanly WITHOUT double-charging budget!
    res2 = client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1)
    assert res2.status_code == 200 and res2.json()["replayed"] is True
    assert store.get_daily_budget("personal:881", today_sh_iso)["briefing_count"] == 1

    # 3. Draft (non-active) radar -> 409; invalid persisted symbol -> 400 (no 500, no budget charge!)
    d_draft = client.post(
        "/api/intel/radars/draft",
        headers=h1,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    r_draft = d_draft.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r_draft}/market-reports/run-now", headers=h1).status_code == 409

    with store._tx("personal:881") as cur:
        cur.execute(
            """
            INSERT INTO tenant_market_configs (
                tenant_id, radar_id, enabled, scope, custom_symbols_json, brief_symbols_json, updated_at
            ) VALUES ('personal:881', ?, 1, 'custom', '["UNKNOWN_SYM99"]', '[]', '2026-12-30T00:00:00Z')
            """,
            (r1,),
        )
    assert client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1).status_code == 400
    assert store.get_daily_budget("personal:881", today_sh_iso)["briefing_count"] == 1

    # 4. Empty upstream bars -> 503 and releases daily budget reservation cleanly!
    with store._tx("personal:881") as cur:
        cur.execute("DELETE FROM tenant_market_configs WHERE tenant_id = 'personal:881' AND radar_id = ?", (r1,))
    empty_prov = StaticLicensedProvider({})
    app_empty = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_provider=empty_prov,
    )
    res_empty = TestClient(app_empty).post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1)
    assert res_empty.status_code == 503
    assert store.get_daily_budget("personal:881", today_sh_iso)["briefing_count"] == 1

    # 5. Zero daily_briefing_limit MUST enforce 429 (never silently fall back to default 6!)
    store.sync_tenant_entitlement("personal:881", plan_tier="standard", daily_briefing_limit=0, max_active_schedules=0, daily_cost_cap_usd=0.0)
    assert client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1).status_code == 429

    # 6. Cross-tenant 404 & revoked live license 403
    store.sync_tenant_entitlement("personal:881", plan_tier="standard", daily_briefing_limit=6, max_active_schedules=6, daily_cost_cap_usd=1.5)
    assert client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h2).status_code == 404
    app.state.market_provider_policies.pop(provider.provider_id, None)
    assert client.post(f"/api/intel/radars/{r1}/market-reports/run-now", headers=h1).status_code == 403


def test_phase2d_natural_language_intent_parser_deterministic_whitelist() -> None:
    # 1. User's real 14-variety + full-market ranking + MA20 + long-horizon + daily + group push sentence
    p1 = parse_market_config_intent(
        "关注黄金、白银、碳酸锂、多晶硅、焦煤、棕榈油、燃料油、股指、纯碱、铜、镍、玉米、生猪、豆粕，"
        "主要做20日线中长线趋势，每天15:30做全市场板块强弱排名并推到飞书群"
    )
    cfg1 = p1["proposed_config"]
    assert cfg1["scope"] == "all_domestic"
    assert cfg1["enabled"] is True
    assert cfg1["ma_window"] == 20
    assert (cfg1["short_weight"], cfg1["medium_weight"], cfg1["long_weight"]) == (0.2, 0.5, 0.3)
    assert "AU0" in cfg1["brief_symbols"] and "LC0" in cfg1["brief_symbols"] and "PS0" in cfg1["brief_symbols"]
    assert p1["wants_group_delivery"] is True
    assert any("飞书群机器人" in w for w in p1["warnings"])

    # 2. Sector-only custom + short-style + MA10 + top 3
    p2 = parse_market_config_intent("短线快进快出，只看贵金属和新能源金属，10日线，每日精选前3个品种")
    cfg2 = p2["proposed_config"]
    assert cfg2["scope"] == "custom"
    assert cfg2["ma_window"] == 10
    assert cfg2["include_brief_top_n"] == 3
    assert (cfg2["short_weight"], cfg2["medium_weight"], cfg2["long_weight"]) == (0.4, 0.4, 0.2)
    assert "AU0" in cfg2["custom_symbols"] and "AG0" in cfg2["custom_symbols"] and "LC0" in cfg2["custom_symbols"]
    assert {s["sector"] for s in p2["matched_sectors"]} == {"precious_metals", "new_energy"}

    # 3. Out-of-range MA60 clamped to MA40 with explicit warning; unknown ticker never hallucinated
    p3 = parse_market_config_intent("看60日均线，还有不存在的火星币期货和比特币期货")
    assert p3["proposed_config"]["ma_window"] == 40
    assert p3["proposed_config"]["scope"] == "all_domestic"
    assert len(p3["warnings"]) >= 2
    assert p3["matched_symbols"] == []

    # 4. Too short -> ValueError
    with pytest.raises(ValueError):
        parse_market_config_intent("x")


def test_phase2d_feishu_protocol_ssrf_hmac_card_and_adapter() -> None:
    # Strict URL / token normalization (zero SSRF)
    tok = normalize_and_validate_feishu_hook_token(
        "https://open.feishu.cn/open-apis/bot/v2/hook/12345678-abcd-ef90-1234-567890abcdef"
    )
    assert tok == "12345678-abcd-ef90-1234-567890abcdef"
    assert normalize_and_validate_feishu_hook_token("raw-valid-token-12345678") == "raw-valid-token-12345678"
    assert mask_feishu_token(tok) == "feishu:1234***cdef"

    for bad in (
        "https://evil.example.com/open-apis/bot/v2/hook/12345678-abcd-ef90",
        "http://open.feishu.cn/open-apis/bot/v2/hook/12345678-abcd-ef90",
        "https://open.feishu.cn:8443/open-apis/bot/v2/hook/12345678-abcd-ef90",
        "https://open.feishu.cn/open-apis/bot/v2/hook/12345678-abcd-ef90?x=1",
        "https://open.feishu.cn/open-apis/bot/v2/hook/../../etc/passwd",
        "short",
    ):
        with pytest.raises(ValueError):
            normalize_and_validate_feishu_hook_token(bad)

    enc = encode_feishu_credential_payload(tok, "my-secret-key")
    assert decode_feishu_credential_payload(enc) == (tok, "my-secret-key")
    assert decode_feishu_credential_payload(tok) == (tok, "")

    # Official Feishu Interactive Card builder escapes markdown and enforces official URL origin
    card = build_feishu_market_card(
        trade_date="2026-12-30",
        radar_name="大宗*期货*[测试]",
        summary_payload={
            "strength_counts": {"bull": 12, "bear": 8, "neutral": 43},
            "sector_bull_top": [
                {
                    "direction_rank": 1,
                    "sector_zh": "贵金属",
                    "composite_strength": 68.5,
                    "short_strength": 60.0,
                    "medium_strength": 70.0,
                    "long_strength": 72.0,
                    "breadth_pct": 100.0,
                    "leader_bull": {"name_zh": "黄金", "strength_score": 74.2},
                }
            ],
            "variety_bull_top": [
                {
                    "direction_rank": 1,
                    "name_zh": "黄金",
                    "symbol": "AU0",
                    "sector_zh": "贵金属",
                    "strength_score": 74.2,
                    "short_strength": 62.0,
                    "medium_strength": 78.0,
                    "long_strength": 80.0,
                    "resonance_zh": "三周期共振",
                }
            ],
        },
        report_url="https://aurelisapi.com/intel/market-reports/mrpt_1?radar_id=rad_1&token=t",
    )
    assert card["header"]["title"]["content"].startswith("📊 ARGUS 内盘期货强弱与板块日报")
    assert "大宗＊期货＊【测试】" in card["elements"][0]["content"]
    with pytest.raises(ValueError):
        build_feishu_market_card(
            trade_date="2026-12-30",
            radar_name="R",
            summary_payload={},
            report_url="https://evil.example.com/intel/market-reports/mrpt_1",
        )

    # Adapter outcomes: accepted with verified HMAC-SHA256, rate-limit -> retryable_failed, timeout -> unknown_outcome, >28KB -> terminal_failed
    seen_payloads: list[dict[str, Any]] = []

    def _ok_feishu(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == f"https://open.feishu.cn/open-apis/bot/v2/hook/{tok}"
        body = json.loads(req.content.decode("utf-8"))
        assert body["sign"] == compute_feishu_webhook_sign(int(body["timestamp"]), "my-secret-key")
        seen_payloads.append(body)
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    res_ok = asyncio.run(
        FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_ok_feishu)).send_market_card_async(
            hook_token=tok, signing_secret="my-secret-key", card=card
        )
    )
    assert res_ok.outcome == "accepted" and len(seen_payloads) == 1

    res_rl = asyncio.run(
        FeishuDeliveryAdapter(
            http_transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"code": 11232, "msg": "rate limit"}))
        ).send_market_card_async(hook_token=tok, card=card)
    )
    assert res_rl.outcome == "retryable_failed" and res_rl.error_code == "FEISHU_CODE_11232"

    def _timeout(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    res_to = asyncio.run(
        FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_timeout)).send_market_card_async(
            hook_token=tok, card=card
        )
    )
    assert res_to.outcome == "unknown_outcome"

    huge_card = {"elements": [{"tag": "markdown", "content": "x" * 30000}]}
    res_big = asyncio.run(
        FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_ok_feishu)).send_market_card_async(
            hook_token=tok, card=huge_card
        )
    )
    assert res_big.outcome == "terminal_failed" and res_big.error_code == "FEISHU_PAYLOAD_TOO_LARGE"


def test_phase2d_nl_intent_and_feishu_group_push_end_to_end_api() -> None:
    # Verify self-host allowlist opt-in policy switch (default off; on allows feishu ONLY for allowlisted, public stays denied!)
    p_off = load_market_provider_from_env(env={})
    assert p_off.license_policy.allows_commercial_action("deliver_external", channel="feishu", audience="allowlisted") is False
    p_on = load_market_provider_from_env(env={"ARGUS_SELF_HOST_ALLOWLIST_GROUP_PUSH": "1"})
    assert p_on.license_policy.allows_commercial_action("deliver_external", channel="feishu", audience="allowlisted") is True
    assert p_on.license_policy.allows_commercial_action("deliver_external", channel="feishu", audience="public") is False

    token_map = {
        "tok-u1": {
            "user_id": 901,
            "tenant_id": "personal:901",
            "username": "u1",
            "display_name": "Feishu Trader",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-901",
            "credential_kind": "session",
        },
        "tok-u2": {
            "user_id": 902,
            "tenant_id": "personal:902",
            "username": "u2",
            "display_name": "Other User",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-902",
            "credential_kind": "session",
        },
    }
    td = date(2026, 12, 30)
    provider = StaticLicensedProvider(_build_all_63_bars(td))
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )
    feishu_events: list[dict[str, Any]] = []
    captured_codes: list[str] = []

    def _mock_feishu(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        assert body["sign"] == compute_feishu_webhook_sign(int(body["timestamp"]), "feishu-group-sec-901")
        feishu_events.append(body)
        card_txt = json.dumps(body.get("card") or {}, ensure_ascii=False)
        import re as _re
        m = _re.search(r"\*\*(\d{6})\*\*", card_txt)
        if m:
            captured_codes.append(m.group(1))
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_provider=provider,
        market_feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_mock_feishu)),
    )
    client = TestClient(app)
    h1 = {"Authorization": "Bearer tok-u1"}
    h2 = {"Authorization": "Bearer tok-u2"}

    # Activate commodities radar
    d1 = client.post(
        "/api/intel/radars/draft",
        headers=h1,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    assert d1.status_code == 200, d1.text
    r1 = d1.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{r1}/activate", headers=h1, json={}).status_code == 200

    # 1. Natural-language parse-intent is strictly read-only + cross-tenant isolated
    parsed_res = client.post(
        f"/api/intel/radars/{r1}/market-config/parse-intent",
        headers=h1,
        json={"intent_text": "黄金、白银、碳酸锂，20日线中长线趋势，每天15:30做全市场板块强弱排名并推到飞书群"},
    )
    assert parsed_res.status_code == 200
    parsed = parsed_res.json()
    assert parsed["proposed_config"]["scope"] == "all_domestic"
    assert parsed["proposed_config"]["enabled"] is True
    assert client.get(f"/api/intel/radars/{r1}/market-config", headers=h1).json()["configured"] is False
    assert client.post(
        f"/api/intel/radars/{r1}/market-config/parse-intent",
        headers=h2,
        json={"intent_text": "黄金"},
    ).status_code == 404

    # 2. User confirms proposed_config via PUT /market-config
    put_r = client.put(f"/api/intel/radars/{r1}/market-config", headers=h1, json=parsed["proposed_config"])
    assert put_r.status_code == 200 and put_r.json()["config"]["enabled"] is True

    # 3. Bind Feishu custom group bot (rejects non-Feishu signing_secret cleanly via 422!)
    assert client.post(
        "/api/intel/delivery-targets",
        headers=h1,
        json={"channel": "email", "destination": "u1@qq.com", "signing_secret": "not-allowed"},
    ).status_code == 422

    t_res = client.post(
        "/api/intel/delivery-targets",
        headers=h1,
        json={
            "channel": "feishu",
            "destination": "https://open.feishu.cn/open-apis/bot/v2/hook/901-feishu-hook-token-abcdef",
            "signing_secret": "feishu-group-sec-901",
            "label": "主力期货群",
        },
    )
    assert t_res.status_code == 200
    tid = t_res.json()["target"]["target_id"]
    assert t_res.json()["target"]["channel"] == "feishu"
    assert t_res.json()["target"]["destination_masked"] == "feishu:901-***cdef"
    assert client.get("/api/intel/delivery-targets", headers=h1).json()["feishu_configured"] is True

    # 4. Send 6-digit verification code into Feishu group -> verify -> send test push
    assert client.post(f"/api/intel/delivery-targets/{tid}/send-code", headers=h1).status_code == 200
    assert len(captured_codes) == 1
    v_res = client.post(f"/api/intel/delivery-targets/{tid}/verify", headers=h1, json={"code": captured_codes[0]})
    assert v_res.status_code == 200 and v_res.json()["target"]["verified"] is True
    assert client.post(f"/api/intel/delivery-targets/{tid}/test-push", headers=h1).status_code == 200

    # 5. Generate & immediately deliver Interactive Card to the verified Feishu group!
    run_res = client.post(f"/api/intel/radars/{r1}/market-reports/run-now?deliver_now=true", headers=h1)
    assert run_res.status_code == 200
    body = run_res.json()
    assert body["outbox_enqueued"] == 1
    assert body["delivery_result"]["accepted"] == 1
    # Verify final event sent to Feishu is the Interactive Card with official report button
    last_card = feishu_events[-1]["card"]
    assert "内盘期货强弱与板块日报" in last_card["header"]["title"]["content"]
    assert any(el.get("tag") == "action" for el in last_card["elements"])

    # 6. Second click with deliver_now=true is idempotent (zero duplicate Feishu cards!)
    prev_events = len(feishu_events)
    run_res2 = client.post(f"/api/intel/radars/{r1}/market-reports/run-now?deliver_now=true", headers=h1)
    assert run_res2.status_code == 200 and run_res2.json()["replayed"] is True
    assert run_res2.json()["delivery_result"]["accepted"] == 0
    assert len(feishu_events) == prev_events

    # 7. Unsubscribe Feishu target cleanly
    unsub = client.post(
        "/api/intel/delivery-targets/unsubscribe",
        headers=h1,
        json={"channel": "feishu", "destination": "https://open.feishu.cn/open-apis/bot/v2/hook/901-feishu-hook-token-abcdef"},
    )
    assert unsub.status_code == 200 and unsub.json()["suppressed"] is True

    # 8. Migration 004 & monolithic schema SQL check
    mig004 = (Path(__file__).resolve().parents[1] / "deploy/postgres/migrations/004_phase2d_feishu_group_delivery.sql").read_text(encoding="utf-8")
    mono = (Path(__file__).resolve().parents[1] / "deploy/postgres/argus_mt_schema.sql").read_text(encoding="utf-8")
    for sql_txt in (mig004, mono):
        assert "'feishu'" in sql_txt
        assert "004_phase2d_feishu_group_delivery" in sql_txt


def test_codex_phase2d_hardening_regressions(caplog: pytest.LogCaptureFixture) -> None:
    """Dedicated regressions for every Codex Phase 2D review finding:
    - P0-1: 5 wrong verification codes persist & lock (6th attempt fails even with the real code!)
    - P0-2: Manual run-now with deliver_now=false enqueues ZERO Outbox rows (no silent background push!)
    - P1-4: Same-day config change refreshes archived report content instead of serving stale archive!
    - P1-6/7 & P2-11: Feishu malformed JSON/bool code -> unknown_outcome, zero token leak in logs, strict md escape
    - P1-8 & P2-12: NL negation, MA63 != all_market 63, TOP100 boundary + warning, multi-MA & style conflict warnings
    """
    # 1. NL parser hardening regressions
    p_neg = parse_market_config_intent("不要每天自动推送，只看沪金，MA63")
    assert p_neg["proposed_config"]["enabled"] is False
    assert p_neg["proposed_config"]["scope"] == "custom"
    assert p_neg["proposed_config"]["custom_symbols"] == ["AU0"]
    assert p_neg["proposed_config"]["ma_window"] == 40
    assert p_neg["wants_group_delivery"] is False

    p_top100 = parse_market_config_intent("黄金，短线又想中长线，看10日线和20日线，推荐TOP100")
    assert p_top100["proposed_config"]["include_brief_top_n"] == 10
    assert (p_top100["proposed_config"]["short_weight"], p_top100["proposed_config"]["medium_weight"]) == (0.25, 0.45)
    assert any("100" in w for w in p_top100["warnings"])
    assert any("多个均线" in w for w in p_top100["warnings"])
    assert any("短线" in w and "中长线" in w for w in p_top100["warnings"])

    # 2. Feishu markdown escape, malformed JSON/bool code & zero hook-token log leak
    secret_tok = "9999-super-secret-feishu-token-xyz123"
    card = build_feishu_market_card(
        trade_date="2026-12-30",
        radar_name="<at id=all>测试|名称~_\\*",
        summary_payload={},
    )
    first_md = card["elements"][0]["content"]
    assert "<at" not in first_md and "＜at id=all＞" in first_md and "｜" in first_md

    for bad_resp in (
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"code": False}),
        httpx.Response(200, json={"code": "0"}),
        httpx.Response(200, text="null"),
    ):
        res = asyncio.run(
            FeishuDeliveryAdapter(http_transport=httpx.MockTransport(lambda _r, br=bad_resp: br)).send_market_card_async(
                hook_token=secret_tok, card=card
            )
        )
        assert res.outcome == "unknown_outcome"

    def _boom_with_url(req: httpx.Request) -> httpx.Response:
        raise RuntimeError(f"transport failed for {req.url}")

    with caplog.at_level("WARNING"):
        res_err = asyncio.run(
            FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_boom_with_url)).send_market_card_async(
                hook_token=secret_tok, card=card
            )
        )
    assert res_err.outcome == "unknown_outcome"
    assert secret_tok not in caplog.text

    # 3. Verification brute-force persistence (commits wrong attempts!) + deliver_now=false zero outbox + same-day config update!
    token_map = {
        "tok-h": {
            "user_id": 920,
            "tenant_id": "personal:920",
            "username": "h920",
            "display_name": "Hardening User",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-920",
            "credential_kind": "session",
        }
    }
    td = date(2026, 12, 30)
    provider = StaticLicensedProvider(_build_all_63_bars(td))
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )
    feishu_calls: list[dict[str, Any]] = []
    codes: list[str] = []

    def _fs_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        feishu_calls.append(body)
        import re as _re
        m = _re.search(r"\*\*(\d{6})\*\*", json.dumps(body, ensure_ascii=False))
        if m:
            codes.append(m.group(1))
        return httpx.Response(200, json={"code": 0})

    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_provider=provider,
        market_feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_fs_handler)),
    )
    client = TestClient(app)
    hdr = {"Authorization": "Bearer tok-h"}
    d = client.post(
        "/api/intel/radars/draft",
        headers=hdr,
        json={"starter_pack_id": "commodities-fundamentals", "selected_facets": {"sectors": ["energy"]}, "perspective": "trader"},
    )
    rid = d.json()["draft"]["radar_id"]
    assert client.post(f"/api/intel/radars/{rid}/activate", headers=hdr, json={}).status_code == 200

    # Brute-force lock regression: 5 wrong attempts MUST persist & lock so 6th attempt fails EVEN WITH THE REAL CODE!
    t1 = client.post(
        "/api/intel/delivery-targets",
        headers=hdr,
        json={"channel": "feishu", "destination": "lock-test-feishu-hook-token-1111"},
    ).json()["target"]["target_id"]
    assert client.post(f"/api/intel/delivery-targets/{t1}/send-code", headers=hdr).status_code == 200
    real_code = codes[-1]
    wrong_code = "000000" if real_code != "000000" else "999999"
    for _ in range(5):
        assert client.post(f"/api/intel/delivery-targets/{t1}/verify", headers=hdr, json={"code": wrong_code}).status_code == 400
    # 6th attempt using REAL code MUST be rejected because 5 failed attempts persisted & wiped the hash!
    assert client.post(f"/api/intel/delivery-targets/{t1}/verify", headers=hdr, json={"code": real_code}).status_code == 400

    # Bind & verify a fresh target cleanly
    t2 = client.post(
        "/api/intel/delivery-targets",
        headers=hdr,
        json={"channel": "feishu", "destination": "deliver-check-feishu-token-2222"},
    ).json()["target"]["target_id"]
    assert client.post(f"/api/intel/delivery-targets/{t2}/send-code", headers=hdr).status_code == 200
    assert client.post(f"/api/intel/delivery-targets/{t2}/verify", headers=hdr, json={"code": codes[-1]}).status_code == 200

    # P0-2: Plain run-now (deliver_now=false) MUST enqueue ZERO Outbox rows!
    feishu_calls.clear()
    r_plain = client.post(f"/api/intel/radars/{rid}/market-reports/run-now", headers=hdr)
    assert r_plain.status_code == 200
    assert r_plain.json()["outbox_enqueued"] == 0
    assert app.state.market_automation_store.list_due_outbox_for_tenant("personal:920") == []
    assert feishu_calls == []

    # P1-4: Same-day config change from all_domestic -> custom (AU0/AG0, MA10) MUST regenerate & update report!
    assert client.put(
        f"/api/intel/radars/{rid}/market-config",
        headers=hdr,
        json={"enabled": False, "scope": "custom", "custom_symbols": ["AU0", "AG0"], "ma_window": 10},
    ).status_code == 200
    r_updated = client.post(f"/api/intel/radars/{rid}/market-reports/run-now", headers=hdr)
    assert r_updated.status_code == 200
    ub = r_updated.json()
    assert ub["replayed"] is False and ub["updated_for_config"] is True
    assert ub["report"]["summary"]["scope"] == "custom"
    sc = ub["report"]["summary"]["strength_counts"]
    assert sc["bull"] + sc["bear"] + sc["neutral"] == 2
    assert ub["outbox_enqueued"] == 0

    # Now clicking with deliver_now=true explicitly enqueues & sends the UPDATED custom report to Feishu!
    r_push = client.post(f"/api/intel/radars/{rid}/market-reports/run-now?deliver_now=true", headers=hdr)
    assert r_push.status_code == 200
    assert r_push.json()["replayed"] is True
    assert r_push.json()["outbox_enqueued"] == 1
    assert r_push.json()["delivery_result"]["accepted"] == 1
    assert len(feishu_calls) == 1


def test_phase2e_multi_sublibrary_creation_and_per_radar_group_routing() -> None:
    """End-to-end verification of Phase 2E:
    - All 6 curated commodities sub-library presets resolve strictly to canonical CN_FUTURES_CATALOG symbols
    - 1-click sub-library creation (preset + custom NL + explicit symbols), quota safety & zero orphan drafts
    - Strict per-radar Feishu group routing: Radar A -> Group A only, Radar B -> Group B only, Radar C -> 0 targets (no broadcast!)
    - Live pre-send cancellation when unbinding a target from a radar (`target_unbound_from_radar`)
    - Cross-tenant 404 on delivery routes and 400 on foreign target_id binding
    - Migration 005 & monolithic schema SQL invariants
    """
    token_map = {
        "tok-u1": {
            "user_id": 951,
            "tenant_id": "personal:951",
            "username": "multi_trader",
            "display_name": "Multi Sub-Library Trader",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-951",
            "credential_kind": "session",
        },
        "tok-u2": {
            "user_id": 952,
            "tenant_id": "personal:952",
            "username": "other_trader",
            "display_name": "Other Trader",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-952",
            "credential_kind": "session",
        },
    }
    td = date(2026, 12, 30)
    provider = StaticLicensedProvider(_build_all_63_bars(td))
    store = MultiTenantStore("sqlite:///:memory:")
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )

    feishu_by_hook: dict[str, list[dict[str, Any]]] = {}
    last_code_by_hook: dict[str, str] = {}

    def _feishu_router(req: httpx.Request) -> httpx.Response:
        hook_tok = str(req.url.path).rsplit("/", 1)[-1]
        body = json.loads(req.content.decode("utf-8"))
        feishu_by_hook.setdefault(hook_tok, []).append(body)
        import re as _re
        m = _re.search(r"\*\*(\d{6})\*\*", json.dumps(body, ensure_ascii=False))
        if m:
            last_code_by_hook[hook_tok] = m.group(1)
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_provider=provider,
        market_feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_router)),
    )
    client = TestClient(app)
    h1 = {"Authorization": "Bearer tok-u1"}
    h2 = {"Authorization": "Bearer tok-u2"}

    # 1. Public presets endpoint exposes all 6 curated directions
    pub = client.get("/api/intel/public/commodities-sublibraries")
    assert pub.status_code == 200
    presets = pub.json()["presets"]
    assert len(presets) == 6
    assert {p["preset_id"] for p in presets} == {
        "all-domestic-master",
        "precious-and-macro",
        "metals-and-new-energy",
        "ferrous-and-energy",
        "agri-and-oils",
        "financial-index-bonds",
    }

    # 2. Register & verify two distinct Feishu groups for u1 (Group A & Group B), plus one for u2
    tok_a = "feishu-group-a-precious-1111"
    tok_b = "feishu-group-b-ferrous-2222"
    tok_u2 = "feishu-group-u2-foreign-3333"

    t_a = client.post(
        "/api/intel/delivery-targets",
        headers=h1,
        json={"channel": "feishu", "destination": tok_a, "label": "贵金属飞书群"},
    ).json()["target"]["target_id"]
    assert client.post(f"/api/intel/delivery-targets/{t_a}/send-code", headers=h1).status_code == 200
    assert client.post(f"/api/intel/delivery-targets/{t_a}/verify", headers=h1, json={"code": last_code_by_hook[tok_a]}).status_code == 200

    t_b = client.post(
        "/api/intel/delivery-targets",
        headers=h1,
        json={"channel": "feishu", "destination": tok_b, "label": "黑色能化飞书群"},
    ).json()["target"]["target_id"]
    assert client.post(f"/api/intel/delivery-targets/{t_b}/send-code", headers=h1).status_code == 200
    assert client.post(f"/api/intel/delivery-targets/{t_b}/verify", headers=h1, json={"code": last_code_by_hook[tok_b]}).status_code == 200

    t_u2 = client.post(
        "/api/intel/delivery-targets",
        headers=h2,
        json={"channel": "feishu", "destination": tok_u2, "label": "U2群"},
    ).json()["target"]["target_id"]

    feishu_by_hook.clear()

    # 3. Attempting to bind u2's foreign target_id on sub-library creation -> 400 with ZERO radar created!
    bad_create = client.post(
        "/api/intel/commodities-sublibraries",
        headers=h1,
        json={"preset_id": "precious-and-macro", "delivery_route_mode": "selected_targets", "target_ids": [t_u2]},
    )
    assert bad_create.status_code == 400
    assert client.get("/api/intel/commodities-sublibraries", headers=h1).json()["sublibraries"] == []

    # 4. Create 3 independent commodities sub-libraries for u1:
    #    - Sub-library A: Precious Metals & Macro -> ONLY Group A
    #    - Sub-library B: Ferrous & Energy/Chemicals -> ONLY Group B
    #    - Sub-library C: Custom NL ("只看焦煤、纯碱、玻璃，20日线中长线") -> 0 groups (view-only!)
    res_a = client.post(
        "/api/intel/commodities-sublibraries",
        headers=h1,
        json={
            "preset_id": "precious-and-macro",
            "delivery_route_mode": "selected_targets",
            "target_ids": [t_a],
        },
    )
    assert res_a.status_code == 200, res_a.text
    rad_a = res_a.json()["radar"]["radar_id"]
    assert res_a.json()["config"]["scope"] == "custom"
    assert "AU0" in res_a.json()["config"]["custom_symbols"] and "AG0" in res_a.json()["config"]["custom_symbols"]
    assert res_a.json()["delivery_routes"]["target_ids"] == [t_a]

    res_b = client.post(
        "/api/intel/commodities-sublibraries",
        headers=h1,
        json={
            "preset_id": "ferrous-and-energy",
            "delivery_route_mode": "selected_targets",
            "target_ids": [t_b],
        },
    )
    assert res_b.status_code == 200, res_b.text
    rad_b = res_b.json()["radar"]["radar_id"]
    assert "RB0" in res_b.json()["config"]["custom_symbols"] and "SA0" in res_b.json()["config"]["custom_symbols"]
    assert res_b.json()["delivery_routes"]["target_ids"] == [t_b]

    res_c = client.post(
        "/api/intel/commodities-sublibraries",
        headers=h1,
        json={"name": "焦煤纯碱专题子库", "intent_text": "只看焦煤、纯碱、玻璃，20日线中长线"},
    )
    assert res_c.status_code == 200, res_c.text
    rad_c = res_c.json()["radar"]["radar_id"]
    assert res_c.json()["radar"]["name"] == "焦煤纯碱专题子库"
    assert set(res_c.json()["config"]["custom_symbols"]) == {"JM0", "SA0", "FG0"}
    assert res_c.json()["delivery_routes"]["mode"] == "selected_targets"
    assert res_c.json()["delivery_routes"]["target_ids"] == []

    # 5. Overview lists all 3 sub-libraries with accurate symbol counts & group routing
    overview = client.get("/api/intel/commodities-sublibraries", headers=h1)
    assert overview.status_code == 200
    subs = {s["radar_id"]: s for s in overview.json()["sublibraries"]}
    assert set(subs.keys()) == {rad_a, rad_b, rad_c}
    assert subs[rad_a]["routed_target_ids"] == [t_a]
    assert subs[rad_b]["routed_target_ids"] == [t_b]
    assert subs[rad_c]["routed_target_ids"] == []

    # 6. Strict zero-cross-group delivery verification!
    #    - Run A with deliver_now=true -> ONLY Group A receives a card (Group B receives 0!)
    run_a = client.post(f"/api/intel/radars/{rad_a}/market-reports/run-now?deliver_now=true", headers=h1)
    assert run_a.status_code == 200
    assert run_a.json()["outbox_enqueued"] == 1
    assert run_a.json()["delivery_result"]["accepted"] == 1
    assert len(feishu_by_hook.get(tok_a, [])) == 1
    assert len(feishu_by_hook.get(tok_b, [])) == 0

    #    - Run B with deliver_now=true -> ONLY Group B receives a card (Group A stays 1!)
    run_b = client.post(f"/api/intel/radars/{rad_b}/market-reports/run-now?deliver_now=true", headers=h1)
    assert run_b.status_code == 200
    assert run_b.json()["outbox_enqueued"] == 1
    assert run_b.json()["delivery_result"]["accepted"] == 1
    assert len(feishu_by_hook.get(tok_a, [])) == 1
    assert len(feishu_by_hook.get(tok_b, [])) == 1

    #    - Run C with deliver_now=true (selected_targets with []) -> ZERO outbox, ZERO broadcasts!
    run_c = client.post(f"/api/intel/radars/{rad_c}/market-reports/run-now?deliver_now=true", headers=h1)
    assert run_c.status_code == 200
    assert run_c.json()["outbox_enqueued"] == 0
    assert run_c.json()["delivery_result"]["accepted"] == 0
    assert len(feishu_by_hook.get(tok_a, [])) == 1
    assert len(feishu_by_hook.get(tok_b, [])) == 1

    # 7. Cross-tenant 404 on delivery routes & 400 on foreign target_id
    assert client.get(f"/api/intel/radars/{rad_a}/delivery-routes", headers=h2).status_code == 404
    assert client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h2,
        json={"mode": "selected_targets", "target_ids": []},
    ).status_code == 404
    assert client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": [t_u2]},
    ).status_code == 400

    # 8. Unbinding a target from a radar cancels pending Outbox AND live pre-send check blocks unbound target!
    auto_store = app.state.market_automation_store
    rpt_next = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:951",
        radar_id=rad_a,
        trade_date="2027-01-05",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id=provider.provider_id,
        snapshot_version="v_next",
        license_policy=provider.license_policy,
        audience="public",
        summary_payload={},
        wechat_text="next",
        html_body="<div/>",
    )
    assert len(rpt_next["enqueued_outbox_ids"]) == 1
    unbind_res = client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": []},
    )
    assert unbind_res.status_code == 200
    assert unbind_res.json()["cancelled_outbox"] == 1

    # Re-bind rad_a -> t_a, enqueue another report, then simulate concurrent unbind before flush -> flush MUST cancel!
    assert client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": [t_a]},
    ).status_code == 200
    rpt_race = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:951",
        radar_id=rad_a,
        trade_date="2027-01-06",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id=provider.provider_id,
        snapshot_version="v_race",
        license_policy=provider.license_policy,
        audience="public",
        summary_payload={},
        wechat_text="race",
        html_body="<div/>",
    )
    assert len(rpt_race["enqueued_outbox_ids"]) == 1
    with store._tx("personal:951") as cur:
        cur.execute(
            "DELETE FROM tenant_radar_delivery_routes WHERE tenant_id = 'personal:951' AND radar_id = ?",
            (rad_a,),
        )
    race_flush = asyncio.run(
        flush_due_delivery_outbox_async(
            auto_store,
            cipher=TenantKeyCipher(master_secret=_TEST_SECRET),
            email_adapter=EmailDeliveryAdapter(),
            wxpusher_adapter=WxPusherDeliveryAdapter(),
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_router)),
            live_provider_policies={provider.provider_id: provider.license_policy},
            server_secret=_TEST_SECRET,
            only_tenant_id="personal:951",
            only_report_id=rpt_race["report_id"],
        )
    )
    assert race_flush["cancelled"] == 1 and race_flush["accepted"] == 0
    assert len(feishu_by_hook.get(tok_a, [])) == 1

    # 9. Preset + explicit ma_window/schedule override + intent_text consistency + returned config accuracy
    res_preset_nl = client.post(
        "/api/intel/commodities-sublibraries",
        headers=h1,
        json={
            "preset_id": "precious-and-macro",
            "name": "贵金属备注测试方向",
            "intent_text": "豆粕短线",
            "ma_window": 10,
            "enable_daily_schedule": False,
            "delivery_route_mode": "selected_targets",
            "target_ids": [],
        },
    )
    assert res_preset_nl.status_code == 200
    body_pnl = res_preset_nl.json()
    assert "AU0" in body_pnl["config"]["custom_symbols"] and "M0" not in body_pnl["config"]["custom_symbols"]
    assert body_pnl["config"]["ma_window"] == 10
    assert body_pnl["config"]["enabled"] is False
    assert body_pnl["config"]["delivery_route_mode"] == "selected_targets"
    assert body_pnl["config"]["config_version"] >= 2
    assert "MA10" in body_pnl["meta"]["explanation_zh"] and "手动生成" in body_pnl["meta"]["explanation_zh"]
    assert any("贵金属与宏观利率" in w for w in body_pnl["meta"]["warnings"])

    # 10. Unbinding while an Outbox item is already `sending` reports `in_flight_sending == 1` transparently
    assert client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": [t_a]},
    ).status_code == 200
    rpt_inf = auto_store.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:951",
        radar_id=rad_a,
        trade_date="2027-01-07",
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id=provider.provider_id,
        snapshot_version="v_inf",
        license_policy=provider.license_policy,
        audience="public",
        summary_payload={},
        wechat_text="inf",
        html_body="<div/>",
    )
    ob_inf = rpt_inf["enqueued_outbox_ids"][0]
    assert auto_store.claim_or_recover_outbox_item("personal:951", ob_inf, lease_seconds=60) is not None
    unbind_inf = client.put(
        f"/api/intel/radars/{rad_a}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": []},
    )
    assert unbind_inf.status_code == 200
    assert unbind_inf.json()["in_flight_sending"] == 1

    # 11. Migration 005 & monolithic schema SQL check
    mig005 = (Path(__file__).resolve().parents[1] / "deploy/postgres/migrations/005_phase2e_radar_delivery_routes.sql").read_text(encoding="utf-8")
    mono = (Path(__file__).resolve().parents[1] / "deploy/postgres/argus_mt_schema.sql").read_text(encoding="utf-8")
    for sql_txt in (mig005, mono):
        assert "tenant_radar_delivery_routes" in sql_txt
        assert "delivery_route_mode" in sql_txt
        assert "FORCE ROW LEVEL SECURITY" in sql_txt
        assert "005_phase2e_radar_delivery_routes" in sql_txt


def test_phase3_all_domain_hub_quick_create_cross_domain_routing_and_briefing_push(tmp_path: Path) -> None:
    """Phase 3 end-to-end verification:
    - Same user tracks AI Frontier, Tech/Chips, and arbitrary Custom industry alongside Commodities
    - 1-click quick-create (`POST /api/intel/radar-hub/quick-create`) + hub overview (`GET /api/intel/radar-hub`)
    - Universal per-radar delivery routing (`PUT /api/intel/radars/{id}/delivery-routes`) works on ALL active domains
    - Cross-domain zero-broadcast routing: AI briefing -> AI Feishu group ONLY, Tech -> Tech group ONLY, Custom([]) -> 0 sends
    - At-most-once idempotent delivery (`tenant_briefing_deliveries`), live `allow_export=False` license gate (403),
      `empty_window` skip, worker scheduled AI briefing auto-push, cross-tenant 404, and Migration 006 SQL checks.
    """
    from argus.mt.app import create_mt_app
    from argus.mt.auth import AurelisHttpSessionVerifier
    from argus.mt.catalog import seed_catalog_into_store
    from argus.mt.worker import project_updated_sources_to_radars, run_due_briefing_schedules_async

    token_map = {
        "tok_u1": {
            "user_id": 961,
            "tenant_id": "personal:961",
            "username": "u1_polymath",
            "display_name": "Polymath User",
            "role": 1,
            "group": "pro",
            "plan_tier": "pro",
            "session_id": "sid-961",
            "credential_kind": "session",
        },
        "tok_u2": {
            "user_id": 962,
            "tenant_id": "personal:962",
            "username": "u2_other",
            "display_name": "Other User",
            "role": 1,
            "group": "default",
            "plan_tier": "standard",
            "session_id": "sid-962",
            "credential_kind": "session",
        },
    }
    store = MultiTenantStore(f"sqlite:///{tmp_path / 'phase3.sqlite3'}")
    seed_catalog_into_store(store)
    verifier = AurelisHttpSessionVerifier(
        internal_base_url="http://127.0.0.1:3000",
        internal_secret="int-sec",
        transport=_mock_aurelis_transport(token_map),
    )

    feishu_by_hook: dict[str, list[dict[str, Any]]] = {}
    verify_codes: dict[str, str] = {}

    def _feishu_router(req: httpx.Request) -> httpx.Response:
        import re as _re
        tok = str(req.url.path).rsplit("/hook/", 1)[-1]
        body = json.loads(req.content.decode("utf-8"))
        m = _re.search(r"\*\*(\d{6})\*\*", json.dumps(body, ensure_ascii=False))
        if m:
            verify_codes[tok] = m.group(1)
        else:
            feishu_by_hook.setdefault(tok, []).append(body)
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    feishu_adapter = FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_router))
    app = create_mt_app(
        store=store,
        verifier=verifier,
        seed_samples=False,
        dev_local_auth=False,
        key_enc_secret=_TEST_SECRET,
        market_feishu_adapter=feishu_adapter,
    )
    client = TestClient(app)
    h1 = {"Authorization": "Bearer tok_u1"}
    h2 = {"Authorization": "Bearer tok_u2"}

    # 1. Register & verify 3 separate Feishu groups for Tenant 1 (AI group, Tech group, Futures group) + 1 for Tenant 2
    tok_ai = "p3-ai-group-hook-token-1111"
    tok_tech = "p3-tech-group-hook-token-2222"
    tok_comm = "p3-comm-group-hook-token-3333"
    tok_u2 = "p3-u2-group-hook-token-4444"

    def _reg_and_verify(hdrs: dict[str, str], tok: str, lbl: str) -> str:
        c_res = client.post(
            "/api/intel/delivery-targets",
            headers=hdrs,
            json={"channel": "feishu", "destination": f"https://open.feishu.cn/open-apis/bot/v2/hook/{tok}", "label": lbl},
        )
        assert c_res.status_code == 200, c_res.text
        tid = c_res.json()["target"]["target_id"]
        assert client.post(f"/api/intel/delivery-targets/{tid}/send-code", headers=hdrs).status_code == 200
        assert client.post(f"/api/intel/delivery-targets/{tid}/verify", headers=hdrs, json={"code": verify_codes[tok]}).status_code == 200
        return tid

    t_ai = _reg_and_verify(h1, tok_ai, "AI前沿群")
    t_tech = _reg_and_verify(h1, tok_tech, "科技芯片群")
    t_comm = _reg_and_verify(h1, tok_comm, "期货宏观群")
    t_u2 = _reg_and_verify(h2, tok_u2, "他人飞书群")

    # 2. 1-click quick-create 3 non-commodities directions with isolated group bindings!
    res_ai = client.post(
        "/api/intel/radar-hub/quick-create",
        headers=h1,
        json={
            "starter_pack_id": "ai-frontier",
            "name": "AI 前沿与 Agent 追踪",
            "enable_daily_briefing": True,
            "daily_hour": 8,
            "delivery_route_mode": "selected_targets",
            "target_ids": [t_ai],
        },
    )
    assert res_ai.status_code == 200, res_ai.text
    rad_ai = res_ai.json()["radar"]["radar_id"]
    assert res_ai.json()["delivery_routes"]["mode"] == "selected_targets"
    assert res_ai.json()["delivery_routes"]["target_ids"] == [t_ai]
    assert len(res_ai.json()["schedules"]) == 1 and res_ai.json()["schedules"][0]["enabled"] is True

    res_tech = client.post(
        "/api/intel/radar-hub/quick-create",
        headers=h1,
        json={
            "starter_pack_id": "tech-markets",
            "name": "美股科技与半导体芯片",
            "enable_daily_briefing": False,
            "delivery_route_mode": "selected_targets",
            "target_ids": [t_tech],
        },
    )
    assert res_tech.status_code == 200, res_tech.text
    rad_tech = res_tech.json()["radar"]["radar_id"]

    res_custom = client.post(
        "/api/intel/radar-hub/quick-create",
        headers=h1,
        json={
            "starter_pack_id": "custom",
            "name": "量子计算与商业航天",
            "intent_text": "重点跟踪量子纠错突破与商业航天火箭发射进展",
            "enable_daily_briefing": False,
            "delivery_route_mode": "selected_targets",
            "target_ids": [],
        },
    )
    assert res_custom.status_code == 200, res_custom.text
    rad_custom = res_custom.json()["radar"]["radar_id"]

    # Custom without intent_text must fail 422 validation
    assert client.post(
        "/api/intel/radar-hub/quick-create",
        headers=h1,
        json={"starter_pack_id": "custom", "name": "空自定义"},
    ).status_code == 422

    # Foreign target_id must fail 400 BEFORE creating any radar!
    assert client.post(
        "/api/intel/radar-hub/quick-create",
        headers=h1,
        json={"starter_pack_id": "indie-saas", "delivery_route_mode": "selected_targets", "target_ids": [t_u2]},
    ).status_code == 400

    # 3. Verify GET /api/intel/radar-hub lists ALL 3 domains with accurate routes & schedules
    hub = client.get("/api/intel/radar-hub", headers=h1)
    assert hub.status_code == 200, hub.text
    hub_by_id = {r["radar_id"]: r for r in hub.json()["radars"]}
    assert set(hub_by_id.keys()) == {rad_ai, rad_tech, rad_custom}
    assert hub_by_id[rad_ai]["routed_target_ids"] == [t_ai]
    assert hub_by_id[rad_ai]["daily_schedule_enabled"] is True
    assert hub_by_id[rad_tech]["routed_target_ids"] == [t_tech]
    assert hub_by_id[rad_custom]["routed_target_ids"] == []
    assert hub_by_id[rad_custom]["pack_name_zh"] == "自定义方向"

    # 4. Universal PUT /api/intel/radars/{radar_id}/delivery-routes works on non-commodities radars + rejects cross-tenant!
    upd_route = client.put(
        f"/api/intel/radars/{rad_ai}/delivery-routes",
        headers=h1,
        json={"mode": "selected_targets", "target_ids": [t_ai]},
    )
    assert upd_route.status_code == 200, upd_route.text
    assert client.put(
        f"/api/intel/radars/{rad_ai}/delivery-routes",
        headers=h2,
        json={"mode": "selected_targets", "target_ids": []},
    ).status_code == 404

    # 5. Seed live verified items inside yesterday's Shanghai calendar window for AI & Tech sources
    now_sh = datetime.now(_SHANGHAI_TZ)
    yday_sh = now_sh.date() - timedelta(days=1)
    yday_noon_utc = datetime(yday_sh.year, yday_sh.month, yday_sh.day, 12, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc).isoformat()

    store.upsert_global_item(
        item_id="p3-item-ai-1",
        canonical_source_id="cat-openai-news",
        source_name="OpenAI News",
        source_type="horizon_rss",
        title="OpenAI introduces autonomous multi-agent coding runtime with MCP policies",
        url="https://openai.com/news/agent-runtime",
        summary_zh="OpenAI 发布多智能体编码运行时与 MCP 权限策略。",
        summary_en="OpenAI launches autonomous multi-agent coding runtime.",
        entities=["OpenAI", "Agent", "MCP"],
        tags=["ai-frontier", "openai", "agent"],
        published_at=yday_noon_utc,
        source_origin="live",
        raw_published_at=yday_noon_utc,
        published_at_status="verified",
        published_at_verified=True,
    )
    store.upsert_global_item(
        item_id="p3-item-tech-1",
        canonical_source_id="cat-ars-tech",
        source_name="Ars Technica Tech Lab",
        source_type="horizon_rss",
        title="TSMC & NVIDIA expand 2nm AI accelerator packaging capacity for cloud CapEx",
        url="https://arstechnica.com/tech/2nm-ai-packaging",
        summary_zh="台积电与英伟达扩大 2nm AI 加速芯片先进封装产能。",
        summary_en="TSMC and NVIDIA expand 2nm AI packaging capacity.",
        entities=["TSMC", "NVIDIA", "AI Chips"],
        tags=["tech-markets", "semiconductors", "ai-chips"],
        published_at=yday_noon_utc,
        source_origin="live",
        raw_published_at=yday_noon_utc,
        published_at_status="verified",
        published_at_verified=True,
    )
    project_updated_sources_to_radars(store, ["cat-openai-news", "cat-ars-tech"])

    # Generate daily briefings for AI, Tech, and Custom (Custom has 0 matching live items -> empty_window)
    gen_ai = client.post(
        f"/api/intel/radars/{rad_ai}/briefings/generate",
        headers=h1,
        json={"kind": "daily", "timezone": "Asia/Shanghai", "use_llm": False, "window_mode": "latest_complete"},
    )
    assert gen_ai.status_code == 200, gen_ai.text
    brief_ai = gen_ai.json()["briefing"]
    assert brief_ai["status"] == "ready"

    gen_tech = client.post(
        f"/api/intel/radars/{rad_tech}/briefings/generate",
        headers=h1,
        json={"kind": "daily", "timezone": "Asia/Shanghai", "use_llm": False, "window_mode": "latest_complete"},
    )
    assert gen_tech.status_code == 200, gen_tech.text
    brief_tech = gen_tech.json()["briefing"]
    assert brief_tech["status"] == "ready"

    gen_custom = client.post(
        f"/api/intel/radars/{rad_custom}/briefings/generate",
        headers=h1,
        json={"kind": "daily", "timezone": "Asia/Shanghai", "use_llm": False, "window_mode": "latest_complete"},
    )
    assert gen_custom.status_code == 200, gen_custom.text
    brief_custom = gen_custom.json()["briefing"]
    assert brief_custom["status"] == "empty_window"

    # 6. Deliver AI briefing -> ONLY AI group receives card! Double-click -> strictly idempotent (0 duplicates)!
    del_ai_1 = client.post(f"/api/intel/radars/{rad_ai}/briefings/{brief_ai['briefing_id']}/deliver", headers=h1)
    assert del_ai_1.status_code == 200, del_ai_1.text
    assert del_ai_1.json()["accepted"] == 1
    assert len(feishu_by_hook.get(tok_ai, [])) == 1
    assert len(feishu_by_hook.get(tok_tech, [])) == 0
    assert len(feishu_by_hook.get(tok_comm, [])) == 0
    assert feishu_by_hook[tok_ai][0]["msg_type"] == "interactive"

    del_ai_2 = client.post(f"/api/intel/radars/{rad_ai}/briefings/{brief_ai['briefing_id']}/deliver", headers=h1)
    assert del_ai_2.status_code == 200
    assert del_ai_2.json()["accepted"] == 0
    assert del_ai_2.json()["skipped_already_sent"] == 1
    assert len(feishu_by_hook.get(tok_ai, [])) == 1

    # 7. Deliver Tech briefing -> ONLY Tech group receives card! Futures group still 0!
    del_tech = client.post(f"/api/intel/radars/{rad_tech}/briefings/{brief_tech['briefing_id']}/deliver", headers=h1)
    assert del_tech.status_code == 200, del_tech.text
    assert del_tech.json()["accepted"] == 1
    assert len(feishu_by_hook.get(tok_ai, [])) == 1
    assert len(feishu_by_hook.get(tok_tech, [])) == 1
    assert len(feishu_by_hook.get(tok_comm, [])) == 0

    # 8. Deliver empty_window briefing -> skips cleanly (0 sends)! Cross-tenant deliver -> 404!
    del_custom = client.post(f"/api/intel/radars/{rad_custom}/briefings/{brief_custom['briefing_id']}/deliver", headers=h1)
    assert del_custom.status_code == 200
    assert del_custom.json()["skipped_status"] == "empty_window"
    assert del_custom.json()["sent_count"] == 0
    assert client.post(f"/api/intel/radars/{rad_ai}/briefings/{brief_ai['briefing_id']}/deliver", headers=h2).status_code == 404

    # 9. Worker scheduled briefing auto-delivery: advance clock +1 day, seed fresh AI item, run worker -> auto-pushes to AI group ONLY!
    today_sh = now_sh.date()
    today_noon_utc = datetime(today_sh.year, today_sh.month, today_sh.day, 12, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc).isoformat()
    tomorrow_run_utc = datetime(today_sh.year, today_sh.month, today_sh.day, 23, 59, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc) + timedelta(hours=9)
    store.upsert_global_item(
        item_id="p3-item-ai-2",
        canonical_source_id="cat-openai-news",
        source_name="OpenAI News",
        source_type="horizon_rss",
        title="OpenAI ships next-gen reasoning evals for coding agents",
        url="https://openai.com/news/reasoning-evals",
        summary_zh="OpenAI 发布新一代编码智能体推理评测基准。",
        summary_en="OpenAI ships next-gen reasoning evals.",
        entities=["OpenAI", "Reasoning"],
        tags=["ai-frontier", "openai"],
        published_at=today_noon_utc,
        source_origin="live",
        raw_published_at=today_noon_utc,
        published_at_status="verified",
        published_at_verified=True,
    )
    project_updated_sources_to_radars(store, ["cat-openai-news"])
    # Force AI daily schedule next_run_at due before tomorrow_run_utc & use_llm=False for deterministic test
    store.upsert_briefing_schedules(
        "personal:961",
        rad_ai,
        [
            {
                "kind": "daily",
                "enabled": True,
                "timezone": "Asia/Shanghai",
                "run_hour": 8,
                "run_weekday": 0,
                "use_llm": False,
                "next_run_at": (tomorrow_run_utc - timedelta(minutes=5)).isoformat(),
            }
        ],
        max_active_schedules=10,
    )
    sched_res = asyncio.run(
        run_due_briefing_schedules_async(
            store,
            owner_id="test-p3-worker",
            key_cipher=TenantKeyCipher(master_secret=_TEST_SECRET),
            feishu_adapter=feishu_adapter,
            official_origin="https://aurelisapi.com",
            allowed_origins=("https://aurelisapi.com",),
            now_utc=tomorrow_run_utc,
        )
    )
    assert sched_res["generated"] == 1
    assert sched_res["deliveries_accepted"] == 1
    assert len(feishu_by_hook.get(tok_ai, [])) == 2
    assert len(feishu_by_hook.get(tok_tech, [])) == 1
    assert len(feishu_by_hook.get(tok_comm, [])) == 0

    # 10. Live export license revocation (`allow_export=False`) blocks external delivery with 403!
    with store._tx() as cur:
        cur.execute(
            "UPDATE canonical_sources SET license_policy_json = ? WHERE canonical_source_id = 'cat-openai-news'",
            (
                json.dumps(
                    {
                        "license_class": "public_tech_feed",
                        "allow_ingest": True,
                        "allow_store_full_text": False,
                        "allow_llm_process": True,
                        "allow_display_in_app": True,
                        "allow_export": False,
                    }
                ),
            ),
        )
    rev_del = client.post(f"/api/intel/radars/{rad_ai}/briefings/{brief_ai['briefing_id']}/deliver", headers=h1)
    assert rev_del.status_code == 403
    assert len(feishu_by_hook.get(tok_ai, [])) == 2

    # 11. Codex Round 1 hardening checks:
    #     (a) `sending` lease expiry -> strictly recovers to `unknown_outcome` + fencing_token+1, late settle rejected!
    #     (b) `retryable_failed` enforces exponential backoff & max_attempts=3 -> `terminal_failed`!
    #     (c) Worker `replayed` briefing still compensates/retries a previously `retryable_failed` delivery!
    #     (d) Renderers fail-closed (`PermissionError`) when called directly without verified `for_export=True` DTO!
    from argus.mt.market_delivery import build_feishu_briefing_card, render_safe_briefing_email_html

    for raw_bad in (
        {"status": "ready", "title": "raw db dict without export flag"},
        {"status": "ready", "license_redacted": True, "export_license_verified": True},
        {"status": "empty_window", "license_redacted": False, "export_license_verified": True},
        {"status": "ready", "license_redacted": False, "export_license_verified": True, "evidence": [{"title": "missing redacted flag"}]},
        {"status": "ready", "license_redacted": False, "export_license_verified": True, "evidence": ["not-a-dict"]},
    ):
        with pytest.raises(PermissionError):
            build_feishu_briefing_card(radar_name="AI", briefing_dto=raw_bad)
        with pytest.raises(PermissionError):
            render_safe_briefing_email_html(radar_name="AI", briefing_dto=raw_bad)

    # Restore cat-openai-news export license to test retry/backoff/crash recovery cleanly
    with store._tx() as cur:
        cur.execute(
            "UPDATE canonical_sources SET license_policy_json = ? WHERE canonical_source_id = 'cat-openai-news'",
            (
                json.dumps(
                    {
                        "license_class": "public_tech_feed",
                        "allow_ingest": True,
                        "allow_store_full_text": False,
                        "allow_llm_process": True,
                        "allow_display_in_app": True,
                        "allow_export": True,
                    }
                ),
            ),
        )

    auto_store = app.state.market_automation_store
    # Seed a dedicated briefing for H4 lease expiry & retryable_failed backoff/max_attempts tests
    day_plus2 = today_sh + timedelta(days=2)
    t_h4_base = datetime(day_plus2.year, day_plus2.month, day_plus2.day, 10, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    # 11a: Crash recovery (`sending` lease expires -> `unknown_outcome` + fencing_token=2, late settle rejected!)
    h4_bid = "brf_p3_h4_crash"
    with store._tx("personal:961") as cur:
        cur.execute(
            """
            INSERT INTO tenant_briefings (
                tenant_id, briefing_id, radar_id, kind, trigger_source, window_key,
                window_start_utc, window_end_utc, timezone, calendar_rule, status, synthesis_mode,
                title, markdown, structured_json, evidence_snapshot_json, profile_snapshot_json,
                citation_audit_json, source_license_snapshot_json, created_at
            ) VALUES (
                'personal:961', ?, ?, 'daily', 'manual', 'daily:2027-02-01:Asia/Shanghai',
                ?, ?, 'Asia/Shanghai', 'calendar_day', 'ready', 'deterministic',
                'H4 Test', '# H4', '{}', '[]', '{}', '{}', '{}', ?
            )
            """,
            (h4_bid, rad_ai, (t_h4_base - timedelta(days=1)).isoformat(), t_h4_base.isoformat(), t_h4_base.isoformat()),
        )
    c1 = auto_store.claim_briefing_delivery_target(
        "personal:961", radar_id=rad_ai, briefing_id=h4_bid, target_id=t_ai, lease_seconds=30, now_utc=t_h4_base
    )
    assert c1["claimed"] is True and c1["fencing_token"] == 1
    # Even BEFORE recovery scan, late settle after lease expiration MUST be rejected!
    assert (
        auto_store.settle_briefing_delivery(
            "personal:961",
            c1["delivery_id"],
            attempt_id=c1["attempt_id"],
            fencing_token=c1["fencing_token"],
            outcome="accepted",
            now_utc=t_h4_base + timedelta(seconds=45),
        )
        is False
    )
    c_rec = auto_store.claim_briefing_delivery_target(
        "personal:961", radar_id=rad_ai, briefing_id=h4_bid, target_id=t_ai, retry_failed=True, now_utc=t_h4_base + timedelta(seconds=60)
    )
    assert c_rec["claimed"] is False and c_rec["reason"] == "recovered_unknown"
    assert (
        auto_store.settle_briefing_delivery(
            "personal:961",
            c1["delivery_id"],
            attempt_id=c1["attempt_id"],
            fencing_token=c1["fencing_token"],
            outcome="accepted",
            now_utc=t_h4_base + timedelta(seconds=65),
        )
        is False
    )
    h4_rows = auto_store.list_briefing_deliveries("personal:961", rad_ai, h4_bid)
    assert h4_rows[0]["status"] == "unknown_outcome" and h4_rows[0]["fencing_token"] == 2

    # 11b & 11c: Transient 503 -> `retryable_failed` + backoff blocks immediate retry -> worker `replayed` tick after backoff recovers & delivers!
    day_plus3 = today_sh + timedelta(days=3)
    d3_noon = datetime(day_plus3.year, day_plus3.month, day_plus3.day, 12, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc).isoformat()
    d4_run = datetime(day_plus3.year, day_plus3.month, day_plus3.day, 23, 59, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc) + timedelta(hours=9)
    store.upsert_global_item(
        item_id="p3-item-ai-replay-retry",
        canonical_source_id="cat-openai-news",
        source_name="OpenAI News",
        source_type="horizon_rss",
        title="OpenAI releases durable coding agent checkpoint spec",
        url="https://openai.com/news/agent-checkpoints",
        summary_zh="OpenAI 发布编码智能体持久化检查点规范。",
        summary_en="OpenAI releases durable agent checkpoints.",
        entities=["OpenAI", "Agent"],
        tags=["ai-frontier", "openai"],
        published_at=d3_noon,
        source_origin="live",
        raw_published_at=d3_noon,
        published_at_status="verified",
        published_at_verified=True,
    )
    project_updated_sources_to_radars(store, ["cat-openai-news"])
    store.upsert_briefing_schedules(
        "personal:961",
        rad_ai,
        [
            {
                "kind": "daily",
                "enabled": True,
                "timezone": "Asia/Shanghai",
                "run_hour": 8,
                "run_weekday": 0,
                "use_llm": False,
                "next_run_at": (d4_run - timedelta(minutes=5)).isoformat(),
            }
        ],
        max_active_schedules=10,
    )
    flaky_calls = {"n": 0}

    def _flaky_feishu(req: httpx.Request) -> httpx.Response:
        flaky_calls["n"] += 1
        if flaky_calls["n"] == 1:
            return httpx.Response(503, json={"code": 19002, "msg": "busy"})
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    flaky_adapter = FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_flaky_feishu))
    # Tick 1: generates briefing, Feishu returns 503 -> retryable_failed with 60s backoff
    tick1 = asyncio.run(
        run_due_briefing_schedules_async(
            store,
            owner_id="test-p3-flaky",
            key_cipher=TenantKeyCipher(master_secret=_TEST_SECRET),
            feishu_adapter=flaky_adapter,
            official_origin="https://aurelisapi.com",
            allowed_origins=("https://aurelisapi.com",),
            now_utc=d4_run,
        )
    )
    assert tick1["generated"] == 1 and tick1["deliveries_accepted"] == 0 and tick1["deliveries_failed"] == 1

    # Immediate retry (within 60s backoff) MUST be skipped cleanly (0 extra HTTP calls!)
    d4_brief = store.get_tenant_briefing_by_window(
        "personal:961", rad_ai, "daily", f"daily:{day_plus3.isoformat()}:Asia/Shanghai"
    )
    assert d4_brief is not None
    from argus.mt.market_automation import deliver_briefing_to_radar_targets_async

    too_soon = asyncio.run(
        deliver_briefing_to_radar_targets_async(
            auto_store,
            tenant_id="personal:961",
            radar_id=rad_ai,
            briefing_id=d4_brief["briefing_id"],
            cipher=TenantKeyCipher(master_secret=_TEST_SECRET),
            feishu_adapter=flaky_adapter,
            official_origin="https://aurelisapi.com",
            allowed_origins=("https://aurelisapi.com",),
            retry_failed=True,
            now_utc=d4_run + timedelta(seconds=10),
        )
    )
    assert too_soon["skipped_backoff_or_exhausted"] == 1 and flaky_calls["n"] == 1

    # Tick 2 (after 60s backoff, WITHOUT the daily schedule being due again!):
    # Independent `flush_due_briefing_deliveries_async` inside worker MUST discover & succeed automatically!
    tick2 = asyncio.run(
        run_due_briefing_schedules_async(
            store,
            owner_id="test-p3-flaky",
            key_cipher=TenantKeyCipher(master_secret=_TEST_SECRET),
            feishu_adapter=flaky_adapter,
            official_origin="https://aurelisapi.com",
            allowed_origins=("https://aurelisapi.com",),
            now_utc=d4_run + timedelta(seconds=70),
        )
    )
    assert tick2["processed"] == 0  # Daily schedule itself is NOT due yet (next day 08:00)!
    assert tick2["delivery_retry_flush"]["accepted"] == 1
    assert tick2["deliveries_accepted"] == 1 and flaky_calls["n"] == 2

    # 12. Migration 006 & monolithic schema SQL check
    mig006 = (Path(__file__).resolve().parents[1] / "deploy/postgres/migrations/006_phase3_briefing_deliveries.sql").read_text(encoding="utf-8")
    mono = (Path(__file__).resolve().parents[1] / "deploy/postgres/argus_mt_schema.sql").read_text(encoding="utf-8")
    for sql_txt in (mig006, mono):
        assert "tenant_briefing_deliveries" in sql_txt
        assert "uq_tenant_briefings_tenant_radar_briefing" in sql_txt
        assert "lease_expires_at" in sql_txt
        assert "fencing_token" in sql_txt
        assert "ADD COLUMN IF NOT EXISTS" in sql_txt
        assert "FORCE ROW LEVEL SECURITY" in sql_txt
        assert "006_phase3_briefing_deliveries" in sql_txt
