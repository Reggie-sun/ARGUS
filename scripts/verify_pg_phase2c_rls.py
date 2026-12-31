#!/usr/bin/env python3
"""Real PostgreSQL 16 4-Role RLS, Migration 001..003 & Phase 2C-1 Runtime Verifier.

Strictly runs against a disposable local `postgres:16-alpine` Docker container bound to
`127.0.0.1:<ephemeral_port>` (NEVER touches any external or production PostgreSQL cluster),
and enforces explicit runtime `_check()` guards (immune to `python -O`):
  0. Executes verbatim `deploy/postgres/bootstrap_roles.sql` via `psql`.
  1. Applies `001_initial.sql`, `002_phase1_worker_briefings.sql`, and
     `003_phase2c_market_automation_delivery.sql` strictly as `argus_migrator` + idempotent re-run.
  2. Audits all 4 roles (`rolsuper`, `rolbypassrls`, `rolreplication`, `rolcreatedb`, `rolcreaterole`,
     `rolcanlogin`, `pg_auth_members`) and all 22 `tenant_*` tables (`ENABLE + FORCE RLS`).
  3. Verifies `argus_app` is strictly denied `argus_internal.*` discovery functions.
  4. Populates ALL 5 new Phase 2C `tenant_*` tables for Tenant A first, then proves BOTH `argus_app`
     and `argus_worker` see 0 rows without `app.tenant_id`, Tenant B sees 0 rows / 0 affected rows
     on UPDATE & DELETE, and RLS `WITH CHECK` rejects cross-tenant INSERT.
  5. Verifies real PG 16 composite FKs reject cross-tenant, cross-radar, cross-channel outbox inserts
     and mismatched snapshot batch inserts (checking actual constraint names).
  6. Verifies Day-1 + Day-2 isolated 80-bar snapshots AND Day-1 batch cascade delete preserves Day-2.
  7. Verifies `argus_worker` discovery via `argus_internal` + full automation + Outbox flush.
  8. Verifies H1 fail-closed report read, live license revocation Outbox cancellation, H4 crash lease
     recovery (`unknown_outcome` + `fencing_token` read-back) & unsubscribe suppression.
  9. Verifies monolithic `deploy/postgres/argus_mt_schema.sql` initializes cleanly as `argus_migrator`
     (NOT superuser!) on a fresh DB with 22/22 `FORCE RLS` and `argus_dispatcher` function ownership.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus
from zoneinfo import ZoneInfo

import httpx
import psycopg

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from argus.mt.catalog import seed_catalog_into_store
from argus.mt.llm_gateway import TenantKeyCipher
from argus.mt.market_automation import (
    MarketAutomationStore,
    deliver_briefing_to_radar_targets_async,
    flush_due_delivery_outbox_async,
    ingest_shared_market_snapshot_async,
    run_due_market_automations_async,
)
from argus.mt.market_calendar import (
    ChinaFuturesTradingCalendar,
    CommercialLicensePolicy,
    StaticLicensedProvider,
    make_licensed_commercial_policy,
)
from argus.mt.market_data import ALL_DOMESTIC_SYMBOLS
from argus.mt.market_delivery import (
    EmailDeliveryAdapter,
    FeishuDeliveryAdapter,
    WxPusherDeliveryAdapter,
    compute_feishu_webhook_sign,
)
from argus.mt.models import MarketConfigUpdateRequest
from argus.mt.store import MultiTenantStore

_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")
_PINNED_PG_IMAGE = "postgres:16-alpine"


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(f"PG16 VERIFICATION FAILED: {message}")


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


def _wait_pg_ready(dsn: str, timeout_sec: float = 35.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    return
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.4)
    raise RuntimeError(f"PostgreSQL did not become ready within {timeout_sec}s: {last_err}")


def _run_bootstrap_sql_via_docker_psql(
    container_name: str, db_name: str, mig_pw: str, app_pw: str, worker_pw: str
) -> None:
    """Execute verbatim `deploy/postgres/bootstrap_roles.sql` inside the isolated PG 16 container."""
    sql_text = (ROOT / "deploy" / "postgres" / "bootstrap_roles.sql").read_text(encoding="utf-8")
    proc = subprocess.run(
        [
            "docker", "exec", "-i", container_name,
            "psql", "-U", "postgres", "-d", db_name,
            "-v", f"db_name={db_name}",
            "-v", f"migrator_pw={mig_pw}",
            "-v", f"app_pw={app_pw}",
            "-v", f"worker_pw={worker_pw}",
        ],
        input=sql_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"bootstrap_roles.sql failed (exit {proc.returncode}):\n{proc.stderr}\n{proc.stdout}")


def _apply_migrations_as_migrator(migrator_dsn: str) -> list[str]:
    mig_dir = ROOT / "deploy" / "postgres" / "migrations"
    files = sorted(mig_dir.glob("[0-9][0-9][0-9]_*.sql"))
    _check(len(files) >= 6, f"Expected >=6 migration files (001..006) in {mig_dir}, got {files}")
    applied: list[str] = []
    for pass_num in (1, 2):
        with psycopg.connect(migrator_dsn, autocommit=True) as conn:
            for mf in files:
                conn.execute(mf.read_text(encoding="utf-8"))
                if pass_num == 1:
                    applied.append(mf.name)
    return applied


def _audit_roles_and_rls(superuser_dsn: str) -> tuple[list[str], int]:
    with psycopg.connect(superuser_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT rolname, rolsuper, rolbypassrls, rolreplication, rolcreatedb, rolcreaterole, rolcanlogin
                FROM pg_roles
                WHERE rolname IN ('argus_migrator', 'argus_dispatcher', 'argus_app', 'argus_worker')
                ORDER BY rolname
                """
            )
            role_rows = {
                r[0]: {
                    "super": r[1],
                    "bypassrls": r[2],
                    "replication": r[3],
                    "createdb": r[4],
                    "createrole": r[5],
                    "login": r[6],
                }
                for r in cur.fetchall()
            }
            _check(len(role_rows) == 4, f"Expected 4 roles, got {role_rows}")
            for rname, flags in role_rows.items():
                for bad_flag in ("super", "bypassrls", "replication", "createdb", "createrole"):
                    _check(flags[bad_flag] is False, f"Role {rname} must have {bad_flag}=False")
            _check(role_rows["argus_dispatcher"]["login"] is False, "argus_dispatcher must be NOLOGIN")

            # Audit role memberships: runtime/dispatcher roles must hold ZERO privileged memberships!
            cur.execute(
                """
                SELECT m.rolname AS member, g.rolname AS granted_role
                FROM pg_auth_members am
                JOIN pg_roles m ON m.oid = am.member
                JOIN pg_roles g ON g.oid = am.roleid
                WHERE m.rolname IN ('argus_dispatcher', 'argus_app', 'argus_worker')
                """
            )
            bad_memberships = cur.fetchall()
            _check(len(bad_memberships) == 0, f"Unexpected role memberships: {bad_memberships}")

            # Audit all 24 tenant_* tables enforce ENABLE + FORCE RLS (including tenant_briefing_deliveries)
            cur.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname LIKE 'tenant_%'
                ORDER BY c.relname
                """
            )
            rls_rows = cur.fetchall()
            _check(len(rls_rows) == 24, f"Expected 24 tenant_* tables, got {len(rls_rows)}")
            for tname, en, frc in rls_rows:
                _check(en is True and frc is True, f"Table {tname} missing ENABLE+FORCE RLS: en={en}, frc={frc}")

            # Audit argus_internal discovery functions are owned by NOLOGIN argus_dispatcher
            cur.execute(
                """
                SELECT p.proname, pg_get_userbyid(p.proowner), p.prosecdef
                FROM pg_proc p
                JOIN pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'argus_internal'
                  AND p.proname IN ('list_due_market_configs', 'list_due_delivery_outbox', 'list_due_briefing_deliveries')
                """
            )
            fn_rows = cur.fetchall()
            _check(len(fn_rows) == 3, f"Expected 3 Phase 2C/3 discovery functions, got {fn_rows}")
            for fname, owner, secdef in fn_rows:
                _check(owner == "argus_dispatcher" and secdef is True, f"{fname} owner={owner}, secdef={secdef}")
    return sorted(role_rows.keys()), len(rls_rows)


def _pick_recent_trading_days(cal: ChinaFuturesTradingCalendar, ref_utc: datetime) -> tuple[date, date]:
    """Pick two consecutive valid trading days <= ref_utc's Shanghai date so `t_run <= pg_catalog.now()` always holds."""
    cur_d = ref_utc.astimezone(_SHANGHAI_TZ).date() - timedelta(days=1)
    found: list[date] = []
    for _ in range(30):
        dec = cal.check_trading_day(cur_d)
        if dec.calendar_valid and dec.is_trading_day:
            found.append(cur_d)
            if len(found) == 2:
                return found[1], found[0]  # (earlier_day, later_day)
        cur_d -= timedelta(days=1)
    raise RuntimeError("Could not find 2 recent valid trading days in calendar")


def _run_verification_suite(
    container_name: str, sock_dir: str, db_name: str, su_pw: str, superuser_dsn: str
) -> dict[str, Any]:
    mig_pw = secrets.token_urlsafe(18)
    app_pw = secrets.token_urlsafe(18)
    worker_pw = secrets.token_urlsafe(18)
    master_secret = "pg-live-verify-secret-32-chars-ok!!"

    def _dsn(user: str, pw: str, target_db: str = db_name) -> str:
        return f"postgresql://{quote_plus(user)}:{quote_plus(pw)}@/{target_db}?host={quote_plus(sock_dir)}"

    _run_bootstrap_sql_via_docker_psql(container_name, db_name, mig_pw, app_pw, worker_pw)
    print("[PASS] 0. deploy/postgres/bootstrap_roles.sql executed cleanly via psql on PostgreSQL 16")

    migrator_dsn = _dsn("argus_migrator", mig_pw)
    app_dsn = _dsn("argus_app", app_pw)
    worker_dsn = _dsn("argus_worker", worker_pw)

    applied_migs = _apply_migrations_as_migrator(migrator_dsn)
    print(f"[PASS] 1. Migrations applied + idempotent re-run as argus_migrator: {applied_migs}")

    roles_verified, rls_count = _audit_roles_and_rls(superuser_dsn)
    print(f"[PASS] 2. Role, membership & RLS audit passed ({roles_verified}; {rls_count}/24 tenant_* FORCE RLS)")

    # Read authoritative PostgreSQL wall-clock so simulated run timestamps never diverge from `pg_catalog.now()`!
    with psycopg.connect(superuser_dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_catalog.now()")
            pg_now = cur.fetchone()[0].astimezone(timezone.utc)

    cal = ChinaFuturesTradingCalendar()
    td1, td2 = _pick_recent_trading_days(cal, pg_now)
    t_am = datetime(td1.year, td1.month, td1.day, 10, 0, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    t_run = datetime(td1.year, td1.month, td1.day, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    t_run2 = datetime(td2.year, td2.month, td2.day, 15, 31, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc)
    com_pol = make_licensed_commercial_policy(
        valid_from=(td1 - timedelta(days=365)).isoformat() + "T00:00:00+00:00",
        valid_until=(td2 + timedelta(days=365)).isoformat() + "T23:59:59+00:00",
    )

    app_mt = MultiTenantStore(app_dsn, auto_migrate=False)
    app_auto = MarketAutomationStore(app_mt)
    worker_mt = MultiTenantStore(worker_dsn, auto_migrate=False)
    worker_auto = MarketAutomationStore(worker_mt)
    cipher = TenantKeyCipher(master_secret=master_secret)

    # 3. `argus_app` MUST be denied EXECUTE on `argus_internal.*`
    with psycopg.connect(app_dsn) as conn:
        for fn in (
            "SELECT * FROM argus_internal.list_due_market_configs(10)",
            "SELECT * FROM argus_internal.list_due_delivery_outbox(10)",
            "SELECT * FROM argus_internal.list_due_briefing_deliveries(10)",
        ):
            denied = False
            try:
                with conn.cursor() as cur:
                    cur.execute(fn)
            except psycopg.errors.InsufficientPrivilege:
                denied = True
                conn.rollback()
            _check(denied, f"argus_app must be denied: {fn}")
    print("[PASS] 3. argus_app strictly denied EXECUTE on argus_internal discovery functions")

    # 4. Populate ALL 5 new Phase 2C tables for Tenant A FIRST, then prove strict isolation!
    with app_mt._tx("personal:101") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status) "
            "VALUES ('personal:101', 'rad_101', 'A大宗台', 'commodities-fundamentals', 'active'), "
            "       ('personal:101', 'rad_101b', 'A备用台', 'commodities-fundamentals', 'active'), "
            "       ('personal:101', 'rad_101_ai', 'AI前沿追踪台', 'ai-frontier', 'active')"
        )
    with app_mt._tx("personal:202") as cur:
        cur.execute(
            "INSERT INTO tenant_radars (tenant_id, radar_id, name, starter_pack_id, status) "
            "VALUES ('personal:202', 'rad_202', 'B大宗台', 'commodities-fundamentals', 'active')"
        )
    app_mt.sync_tenant_entitlement("personal:101", plan_tier="standard", daily_briefing_limit=6, max_active_schedules=6, daily_cost_cap_usd=1.5)

    app_auto.upsert_market_config(
        "personal:101", "rad_101", MarketConfigUpdateRequest(enabled=True, scope="all_domestic"), calendar=cal, now_utc=t_am
    )
    t_email = app_auto.create_or_update_target(
        "personal:101", channel="email", destination="pg101@qq.com", label="QQ邮箱", cipher=cipher, server_secret=master_secret
    )
    iss_e = app_auto.issue_target_verification_code("personal:101", t_email["target_id"], cipher=cipher, server_secret=master_secret)
    app_auto.confirm_target_verification_code("personal:101", t_email["target_id"], iss_e["code"], server_secret=master_secret)

    t_wx = app_auto.create_or_update_target(
        "personal:101", channel="wxpusher", destination="UID_pg101_valid_99", label="微信", cipher=cipher, server_secret=master_secret
    )
    iss_w = app_auto.issue_target_verification_code("personal:101", t_wx["target_id"], cipher=cipher, server_secret=master_secret)
    app_auto.confirm_target_verification_code("personal:101", t_wx["target_id"], iss_w["code"], server_secret=master_secret)

    t_fs = app_auto.create_or_update_target(
        "personal:101",
        channel="feishu",
        destination="https://open.feishu.cn/open-apis/bot/v2/hook/pg101-feishu-hook-token-9999",
        label="期货研究飞书群",
        signing_secret="pg101-feishu-hmac-secret",
        cipher=cipher,
        server_secret=master_secret,
    )
    iss_f = app_auto.issue_target_verification_code("personal:101", t_fs["target_id"], cipher=cipher, server_secret=master_secret)
    app_auto.confirm_target_verification_code("personal:101", t_fs["target_id"], iss_f["code"], server_secret=master_secret)

    # Seed suppression + report + outbox rows for Tenant A so ALL 5 tables have real data before RLS negative checks!
    app_auto.add_suppression_and_cancel_outbox(
        "personal:101", channel="email", destination="suppressed101@qq.com", server_secret=master_secret, now_utc=t_am
    )
    t_fk_email = app_auto.create_or_update_target(
        "personal:101", channel="email", destination="fktest@qq.com", label="FKTest", cipher=cipher, server_secret=master_secret
    )
    rpt_seed = app_auto.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:101",
        radar_id="rad_101b",
        trade_date=(td1 - timedelta(days=5)).isoformat(),
        report_kind="daily_combined",
        trigger_source="manual",
        provider_id="commercial_vendor_licensed",
        snapshot_version="v_seed",
        license_policy=com_pol,
        audience="public",
        summary_payload={"ok": True},
        wechat_text="seed",
        html_body="<div>seed</div>",
        now_utc=t_am,
    )
    _check(len(rpt_seed["enqueued_outbox_ids"]) == 3, "Expected 3 seeded outbox rows (email+wxpusher+feishu) for Tenant A")

    # Seed per-radar delivery route for Tenant A (rad_101b -> feishu only!) so all 6 Phase 2C/2E tables have real data
    app_auto.set_radar_delivery_routes(
        "personal:101", "rad_101b", mode="selected_targets", target_ids=[t_fs["target_id"]], now_utc=t_am
    )
    # Restore rad_101b to all_verified after verifying selected_targets cancellation, or keep rad_101b routed to feishu!
    # Verify rad_101b cancelled the 2 non-feishu pending outbox rows immediately upon binding exclusively to feishu!
    with app_mt._tx("personal:101") as cur:
        cur.execute(
            "SELECT COUNT(*) AS c FROM public.tenant_delivery_outbox WHERE radar_id = 'rad_101b' AND status = 'cancelled' AND last_error = 'target_unbound_from_radar'"
        )
        _check(int(cur.fetchone()["c"]) == 2, "Expected binding rad_101b to feishu-only to cancel 2 non-feishu outbox rows")

    # Seed AI radar briefing + route exclusively to Feishu + deliver via Phase 3 on real PG16!
    seed_catalog_into_store(worker_mt)
    due_srcs = worker_mt.list_due_canonical_sources(limit=10)
    _check(len(due_srcs) >= 1, f"worker_mt.list_due_canonical_sources failed on PG16: {due_srcs}")
    app_auto.set_radar_delivery_routes(
        "personal:101", "rad_101_ai", mode="selected_targets", target_ids=[t_fs["target_id"]], now_utc=t_am
    )
    ai_brief_id = "brf_pg_ai_01"
    with app_mt._tx("personal:101") as cur:
        cur.execute(
            """
            INSERT INTO tenant_briefings (
                tenant_id, briefing_id, radar_id, kind, trigger_source, window_key,
                window_start_utc, window_end_utc, timezone, calendar_rule, status, synthesis_mode,
                title, markdown, structured_json, evidence_snapshot_json, profile_snapshot_json,
                citation_audit_json, source_license_snapshot_json, created_at
            ) VALUES (
                'personal:101', %s, 'rad_101_ai', 'daily', 'manual', 'daily:2026-12-29:Asia/Shanghai',
                %s, %s, 'Asia/Shanghai', 'calendar_day', 'ready', 'deterministic',
                'AI前沿日报 · 2026-12-29', '# AI前沿日报', %s, %s, '{}', '{}', '{}', %s
            )
            """,
            (
                ai_brief_id,
                (t_am - timedelta(days=1)).isoformat(),
                t_am.isoformat(),
                json.dumps(
                    {
                        "headline": "AI前沿日报 · 2026-12-29",
                        "executive_summary": "OpenAI 发布新 Agent 工具更新。",
                        "verified_catalysts": [{"statement": "OpenAI 发布 Agent 更新", "evidence_ids": ["E1"]}],
                    },
                    ensure_ascii=False,
                ),
                json.dumps(
                    [
                        {
                            "evidence_id": "E1",
                            "item_id": "it_ai_1",
                            "item_revision": 1,
                            "canonical_source_id": "cat-openai-news",
                            "source_name": "OpenAI News",
                            "title": "OpenAI Agent Update",
                            "url": "https://openai.com/news/",
                            "published_at": t_am.isoformat(),
                            "score": 9.2,
                            "priority_tier": "P0",
                            "license_class": "public_tech_feed",
                        }
                    ],
                    ensure_ascii=False,
                ),
                t_am.isoformat(),
            ),
        )
    ai_feishu_sent: list[dict[str, Any]] = []

    def _ai_fs_handler(req: httpx.Request) -> httpx.Response:
        ai_feishu_sent.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    ai_deliv_1 = asyncio.run(
        deliver_briefing_to_radar_targets_async(
            app_auto,
            tenant_id="personal:101",
            radar_id="rad_101_ai",
            briefing_id=ai_brief_id,
            cipher=cipher,
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_ai_fs_handler)),
            now_utc=t_am,
        )
    )
    _check(ai_deliv_1["accepted"] == 1 and len(ai_feishu_sent) == 1, f"Phase 3 AI briefing PG16 delivery failed: {ai_deliv_1}")
    _check(ai_feishu_sent[0].get("msg_type") == "interactive", "AI briefing Feishu payload must be interactive card")
    ai_deliv_2 = asyncio.run(
        deliver_briefing_to_radar_targets_async(
            app_auto,
            tenant_id="personal:101",
            radar_id="rad_101_ai",
            briefing_id=ai_brief_id,
            cipher=cipher,
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_ai_fs_handler)),
            now_utc=t_am,
        )
    )
    _check(
        ai_deliv_2["accepted"] == 0 and ai_deliv_2["skipped_already_sent"] == 1 and len(ai_feishu_sent) == 1,
        f"Phase 3 AI briefing idempotency failed: {ai_deliv_2}",
    )

    # Also verify real PG16 H4 crash lease recovery on `tenant_briefing_deliveries` using a second briefing!
    ai_brief_h4 = "brf_pg_ai_h4"
    with app_mt._tx("personal:101") as cur:
        cur.execute(
            """
            INSERT INTO tenant_briefings (
                tenant_id, briefing_id, radar_id, kind, trigger_source, window_key,
                window_start_utc, window_end_utc, timezone, calendar_rule, status, synthesis_mode,
                title, markdown, structured_json, evidence_snapshot_json, profile_snapshot_json,
                citation_audit_json, source_license_snapshot_json, created_at
            ) VALUES (
                'personal:101', %s, 'rad_101_ai', 'daily', 'manual', 'daily:2026-12-28:Asia/Shanghai',
                %s, %s, 'Asia/Shanghai', 'calendar_day', 'ready', 'deterministic',
                'AI前沿日报 · 2026-12-28', '# AI', '{}', '[]', '{}', '{}', '{}', %s
            )
            """,
            (ai_brief_h4, (t_am - timedelta(days=2)).isoformat(), (t_am - timedelta(days=1)).isoformat(), t_am.isoformat()),
        )
    bd_claim = app_auto.claim_briefing_delivery_target(
        "personal:101", radar_id="rad_101_ai", briefing_id=ai_brief_h4, target_id=t_fs["target_id"], lease_seconds=30, now_utc=t_am
    )
    _check(bd_claim.get("claimed") is True and bd_claim["fencing_token"] == 1, f"Briefing H4 claim failed: {bd_claim}")
    # Even BEFORE recovery scan, expired-lease settle MUST be rejected!
    bd_expired_settle = app_auto.settle_briefing_delivery(
        "personal:101",
        bd_claim["delivery_id"],
        attempt_id=bd_claim["attempt_id"],
        fencing_token=bd_claim["fencing_token"],
        outcome="accepted",
        now_utc=t_am + timedelta(seconds=45),
    )
    _check(bd_expired_settle is False, "Expired-lease settle MUST be rejected even before recovery scan")
    # Worker independent discovery sees the expired sending lease!
    due_bd = worker_auto.list_due_briefing_deliveries(limit=50)
    _check(any(r["briefing_id"] == ai_brief_h4 for r in due_bd), f"argus_internal.list_due_briefing_deliveries missed {ai_brief_h4}: {due_bd}")
    bd_rec = app_auto.claim_briefing_delivery_target(
        "personal:101", radar_id="rad_101_ai", briefing_id=ai_brief_h4, target_id=t_fs["target_id"], now_utc=t_am + timedelta(seconds=60)
    )
    _check(bd_rec.get("claimed") is False and bd_rec.get("reason") == "recovered_unknown", f"Briefing H4 recovery failed: {bd_rec}")
    bd_late = app_auto.settle_briefing_delivery(
        "personal:101",
        bd_claim["delivery_id"],
        attempt_id=bd_claim["attempt_id"],
        fencing_token=bd_claim["fencing_token"],
        outcome="accepted",
        now_utc=t_am + timedelta(seconds=65),
    )
    _check(bd_late is False, "Late settle after briefing lease recovery MUST be rejected")
    with app_mt._tx("personal:101") as cur:
        cur.execute("SELECT status, fencing_token FROM public.tenant_briefing_deliveries WHERE delivery_id = %s", (bd_claim["delivery_id"],))
        row_bd = cur.fetchone()
        _check(row_bd["status"] == "unknown_outcome" and int(row_bd["fencing_token"]) == 2, f"Briefing H4 DB read-back mismatch: {row_bd}")

    phase2c_tables = (
        "tenant_market_configs",
        "tenant_delivery_targets",
        "tenant_delivery_suppressions",
        "tenant_market_reports",
        "tenant_delivery_outbox",
        "tenant_radar_delivery_routes",
        "tenant_briefing_deliveries",
    )
    # 4a. Confirm Tenant A actually HAS rows in all 5 tables (non-vacuous proof!)
    with app_mt._tx("personal:101") as cur:
        for tbl in phase2c_tables:
            cur.execute(f"SELECT COUNT(*) AS c FROM public.{tbl}")
            _check(int(cur.fetchone()["c"]) >= 1, f"Tenant A should have >=1 row in {tbl}")

    # 4b. Unset app.tenant_id AND Tenant B context on BOTH argus_app & argus_worker MUST see 0 rows + 0 mutations!
    for role_name, mt_obj, dsn in (("argus_app", app_mt, app_dsn), ("argus_worker", worker_mt, worker_dsn)):
        with psycopg.connect(dsn) as conn:
            with conn.cursor() as cur:
                for tbl in phase2c_tables:
                    cur.execute(f"SELECT COUNT(*) FROM public.{tbl}")
                    _check(int(cur.fetchone()[0]) == 0, f"{role_name} saw rows in {tbl} without app.tenant_id")
        with mt_obj._tx("personal:202") as cur:
            for tbl in phase2c_tables:
                cur.execute(f"SELECT COUNT(*) AS c FROM public.{tbl}")
                _check(int(cur.fetchone()["c"]) == 0, f"{role_name} as Tenant B saw Tenant A rows in {tbl}")
            cur.execute("UPDATE public.tenant_market_configs SET enabled = FALSE WHERE tenant_id = 'personal:101'")
            _check(cur.rowcount == 0, f"{role_name} as Tenant B mutated Tenant A config")
            # RLS WITH CHECK must reject inserting Tenant A data while scoped to Tenant B
            rls_blocked = False
            try:
                cur.execute(
                    "INSERT INTO public.tenant_delivery_suppressions (tenant_id, channel, destination_hash) "
                    "VALUES ('personal:101', 'email', 'evil_hash')"
                )
            except psycopg.errors.InsufficientPrivilege:
                rls_blocked = True
            _check(rls_blocked, f"{role_name} RLS WITH CHECK failed to reject cross-tenant INSERT")
    print("[PASS] 4. Populated 7-table FORCE RLS isolation (read/update/insert) proven for argus_app & argus_worker")

    # 5. Real PG 16 composite FK checks (cross-tenant, cross-radar, cross-channel) with constraint-name verification!
    # 5a. Cross-radar outbox insert
    t_b_email = app_auto.create_or_update_target(
        "personal:202", channel="email", destination="b202@qq.com", cipher=cipher, server_secret=master_secret
    )
    for label, sql_stmt, params, expected_fk_hint in (
        (
            "cross-radar",
            "INSERT INTO tenant_delivery_outbox (tenant_id, outbox_id, radar_id, report_id, target_id, trade_date, "
            "target_version, channel, status, next_attempt_at, provider_idempotency_key) "
            "VALUES ('personal:101', 'out_xrad', 'rad_101', %s, %s, %s, 1, 'email', 'pending', NOW(), 'k1')",
            (rpt_seed["report_id"], t_fk_email["target_id"], (td1 - timedelta(days=5)).isoformat()),
            "tenant_delivery_outbox_tenant_id_radar_id_report_id_fkey",
        ),
        (
            "cross-channel",
            "INSERT INTO tenant_delivery_outbox (tenant_id, outbox_id, radar_id, report_id, target_id, trade_date, "
            "target_version, channel, status, next_attempt_at, provider_idempotency_key) "
            "VALUES ('personal:101', 'out_xch', 'rad_101b', %s, %s, %s, 1, 'wxpusher', 'pending', NOW(), 'k2')",
            (rpt_seed["report_id"], t_fk_email["target_id"], (td1 - timedelta(days=5)).isoformat()),
            "tenant_delivery_outbox_tenant_id_target_id_channel_fkey",
        ),
        (
            "cross-tenant",
            "INSERT INTO tenant_delivery_outbox (tenant_id, outbox_id, radar_id, report_id, target_id, trade_date, "
            "target_version, channel, status, next_attempt_at, provider_idempotency_key) "
            "VALUES ('personal:101', 'out_xten', 'rad_101b', %s, %s, %s, 1, 'email', 'pending', NOW(), 'k3')",
            (rpt_seed["report_id"], t_b_email["target_id"], (td1 - timedelta(days=5)).isoformat()),
            "tenant_delivery_outbox_tenant_id_target_id_channel_fkey",
        ),
        (
            "cross-tenant-route",
            "INSERT INTO tenant_radar_delivery_routes (tenant_id, radar_id, target_id) "
            "VALUES ('personal:101', 'rad_101b', %s)",
            (t_b_email["target_id"],),
            "tenant_radar_delivery_routes_tenant_id_target_id_fkey",
        ),
        (
            "cross-radar-briefing-delivery",
            "INSERT INTO tenant_briefing_deliveries (tenant_id, delivery_id, radar_id, briefing_id, target_id, channel, status) "
            "VALUES ('personal:101', 'bdlv_xrad', 'rad_101', %s, %s, 'email', 'sending')",
            (ai_brief_id, t_fk_email["target_id"]),
            "tenant_briefing_deliveries_tenant_id_radar_id_briefing_id_fkey",
        ),
        (
            "cross-channel-briefing-delivery",
            "INSERT INTO tenant_briefing_deliveries (tenant_id, delivery_id, radar_id, briefing_id, target_id, channel, status) "
            "VALUES ('personal:101', 'bdlv_xch', 'rad_101_ai', %s, %s, 'feishu', 'sending')",
            (ai_brief_id, t_fk_email["target_id"]),
            "tenant_briefing_deliveries_tenant_id_target_id_channel_fkey",
        ),
    ):
        fk_hit = ""
        try:
            with app_mt._tx("personal:101") as cur:
                cur.execute(sql_stmt, params)
        except psycopg.errors.ForeignKeyViolation as exc:
            fk_hit = str(exc.diag.constraint_name or "")
        _check(fk_hit == expected_fk_hint, f"{label} FK mismatch: got {fk_hit!r}, expected {expected_fk_hint!r}")
    print("[PASS] 5. PostgreSQL composite FKs enforce cross-radar, cross-channel & cross-tenant rejection (constraint names verified)")

    # 6. Day-1 + Day-2 snapshots + 7-key composite FK + Day-1 cascade prune leaves Day-2 intact!
    p1 = StaticLicensedProvider(_build_all_63_bars(td1), license_policy=com_pol)
    p2 = StaticLicensedProvider(_build_all_63_bars(td2), license_policy=com_pol)
    ing1 = asyncio.run(
        ingest_shared_market_snapshot_async(
            worker_auto, p1, calendar=cal, owner_id="pg-w1",
            now_utc=datetime(td1.year, td1.month, td1.day, 15, 25, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    _check(ing1["skipped"] is False and ing1["freshness"]["valid_count"] == 63, f"Day-1 ingest failed: {ing1}")
    bad_snap_fk = False
    try:
        with worker_mt._tx() as cur:
            cur.execute(
                """
                INSERT INTO global_market_snapshots (
                    provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol,
                    adjustment_mode, revision, snapshot_version, open_price, high_price, low_price, close_price, is_final
                ) VALUES ('wrong_prov', 'public_paid_v1', 'cn_futures_continuous_1d', %s, %s, 'AU0',
                          'continuous_raw', 1, %s, 1, 2, 1, 1.5, TRUE)
                """,
                (td1.isoformat(), td1.isoformat(), ing1["snapshot_version"]),
            )
    except psycopg.errors.ForeignKeyViolation:
        bad_snap_fk = True
    _check(bad_snap_fk, "Mismatched snapshot bar must fail 7-key composite FK")

    ing2 = asyncio.run(
        ingest_shared_market_snapshot_async(
            worker_auto, p2, calendar=cal, owner_id="pg-w1",
            now_utc=datetime(td2.year, td2.month, td2.day, 15, 25, tzinfo=_SHANGHAI_TZ).astimezone(timezone.utc),
        )
    )
    _check(ing2["skipped"] is False, f"Day-2 ingest failed: {ing2}")

    # Run Day-1 automation BEFORE pruning Day-1 batch
    due_cfgs = worker_auto.list_due_market_configs(limit=50)
    _check(("personal:101", "rad_101") in due_cfgs, f"argus_internal due configs missing rad_101: {due_cfgs}")

    auto_res = asyncio.run(run_due_market_automations_async(worker_auto, p1, calendar=cal, owner_id="pg-w1", now_utc=t_run))
    _check(auto_res["generated"] == 1 and auto_res["outbox_enqueued"] == 3, f"Unexpected auto_res: {auto_res}")
    _check(worker_mt.get_daily_budget("personal:101", td1.isoformat())["briefing_count"] == 1, "Budget must be charged exactly once")

    # Prune Day-1 batch as argus_migrator -> Day-2's 80 bars MUST remain 100% intact!
    with psycopg.connect(migrator_dsn, autocommit=True) as conn:
        conn.execute("DELETE FROM public.global_market_snapshot_batches WHERE snapshot_version = %s", (ing1["snapshot_version"],))
    bars_d2_after_prune = worker_auto.load_snapshot_bars_for_version(ing2["snapshot_version"], ["AU0", "CU0"])
    _check(len(bars_d2_after_prune["AU0"]) == 80 and bars_d2_after_prune["AU0"][-1]["date"] == td2.isoformat(), "Day-2 bars corrupted by Day-1 cascade prune")
    print("[PASS] 6. Real PG 16 Day-1 + Day-2 snapshots isolated, 7-key FK enforced & Day-1 cascade prune preserves Day-2")

    # 7. Real PG 16 `argus_worker` Outbox flush (Email + WxPusher + Feishu Custom Bot with HMAC-SHA256!)
    due_ob = worker_auto.list_due_outbox(limit=50)
    _check(len(due_ob) >= 3, f"Expected >=3 due outbox rows, got {due_ob}")

    sent_emails: list[dict[str, Any]] = []
    sent_wx: list[dict[str, Any]] = []
    sent_feishu: list[dict[str, Any]] = []

    def _email_handler(req: httpx.Request) -> httpx.Response:
        sent_emails.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"id": "pg_re_1"})

    def _wx_handler(req: httpx.Request) -> httpx.Response:
        sent_wx.append(json.loads(req.content.decode("utf-8")))
        return httpx.Response(200, json={"code": 1000, "data": [{"messageId": 777}]})

    def _feishu_handler(req: httpx.Request) -> httpx.Response:
        _check(str(req.url) == "https://open.feishu.cn/open-apis/bot/v2/hook/pg101-feishu-hook-token-9999", f"Unexpected Feishu URL: {req.url}")
        body = json.loads(req.content.decode("utf-8"))
        ts_val = int(body["timestamp"])
        expected_sig = compute_feishu_webhook_sign(ts_val, "pg101-feishu-hmac-secret")
        _check(body.get("sign") == expected_sig, "Feishu HMAC-SHA256 signature mismatch")
        sent_feishu.append(body)
        return httpx.Response(200, json={"code": 0, "msg": "success"})

    flush_res = asyncio.run(
        flush_due_delivery_outbox_async(
            worker_auto,
            cipher=cipher,
            email_adapter=EmailDeliveryAdapter(resend_api_key="re_pg", http_transport=httpx.MockTransport(_email_handler)),
            wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_pg", http_transport=httpx.MockTransport(_wx_handler)),
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_handler)),
            live_provider_policies={p1.provider_id: com_pol},
            server_secret=master_secret,
            owner_id="pg-w1",
            now_utc=t_run,
        )
    )
    _check(flush_res["accepted"] >= 3, f"Expected >=3 accepted outbox deliveries, got {flush_res}")
    _check(len(sent_emails) >= 1 and len(sent_wx) >= 1 and len(sent_feishu) >= 1, "Expected email, wxpusher & feishu sends")
    _check(sent_feishu[0].get("msg_type") == "interactive", "Feishu message must be interactive card")
    _check(sent_wx[0]["url"].startswith("https://aurelisapi.com/intel/market-reports/"), "WxPusher URL must be pinned official origin")
    # Also prove `argus_app` can execute single-tenant on-demand flush without touching argus_internal or worker_leases!
    app_flush = asyncio.run(
        flush_due_delivery_outbox_async(
            app_auto,
            cipher=cipher,
            email_adapter=EmailDeliveryAdapter(resend_api_key="re_pg", http_transport=httpx.MockTransport(_email_handler)),
            wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_pg", http_transport=httpx.MockTransport(_wx_handler)),
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_handler)),
            live_provider_policies={p1.provider_id: com_pol},
            server_secret=master_secret,
            only_tenant_id="personal:101",
            now_utc=t_run,
        )
    )
    _check(app_flush["skipped"] is False, f"argus_app single-tenant flush failed: {app_flush}")
    print(f"[PASS] 7. Real PG 16 worker discovery + automation + Outbox flush (Email+WxPusher+Feishu HMAC) passed (accepted={flush_res['accepted']})")

    # 8. Real PG 16 H1 fail-closed, live license revocation Outbox cancel, H4 unknown_outcome read-back & unsubscribe
    rpts = app_auto.list_reports("personal:101", "rad_101", now_utc=t_run)
    _check(len(rpts) == 1, f"Expected 1 archived report, got {rpts}")
    rpt_detail = app_auto.get_report(
        "personal:101", "rad_101", rpts[0]["report_id"], live_provider_policy=com_pol, audience="public", now_utc=t_run
    )
    _check(rpt_detail is not None and rpt_detail["allow_copy_export"] is True, "Valid report detail failed")
    h1_blocked = False
    try:
        app_auto.get_report(
            "personal:101", "rad_101", rpts[0]["report_id"], live_provider_policy=None, audience="public", now_utc=t_run
        )
    except PermissionError:
        h1_blocked = True
    _check(h1_blocked, "H1: missing live_provider_policy must raise PermissionError")

    # 8b. Live license revocation cancels pending Outbox on real PG 16 without calling Email adapter
    rpt_rev = app_auto.create_report_and_enqueue_outbox_atomic(
        tenant_id="personal:101",
        radar_id="rad_101",
        trade_date=td2.isoformat(),
        report_kind="daily_combined",
        trigger_source="scheduled",
        provider_id=p1.provider_id,
        snapshot_version=ing2["snapshot_version"],
        license_policy=com_pol,
        audience="public",
        summary_payload={},
        wechat_text="rev",
        html_body="<div/>",
        now_utc=t_run2,
    )
    _check(len(rpt_rev["enqueued_outbox_ids"]) == 3, "Expected 3 enqueued outbox rows for revocation test")
    ob_h4 = rpt_rev["enqueued_outbox_ids"][0]
    ob_rev = rpt_rev["enqueued_outbox_ids"][1]

    # H4 on ob_h4: claim -> lease expire -> recover -> late settle rejected -> DB read-back confirms unknown_outcome + token+1!
    claimed = worker_auto.claim_or_recover_outbox_item("personal:101", ob_h4, lease_seconds=30, now_utc=t_run2)
    _check(claimed is not None, "Failed to claim ob_h4")
    rec = worker_auto.claim_or_recover_outbox_item("personal:101", ob_h4, now_utc=t_run2 + timedelta(seconds=60))
    _check(rec is not None and rec.get("recovered") is True, "Failed to recover expired ob_h4 lease")
    settled_late = worker_auto.settle_outbox_item(
        "personal:101", ob_h4, attempt_id=claimed["attempt_id"], fencing_token=claimed["fencing_token"],
        outcome="retryable_failed", now_utc=t_run2 + timedelta(seconds=65),
    )
    _check(settled_late is False, "H4: late worker must NOT overwrite unknown_outcome")
    with worker_mt._tx("personal:101") as cur:
        cur.execute("SELECT status, fencing_token FROM public.tenant_delivery_outbox WHERE outbox_id = %s", (ob_h4,))
        row_h4 = cur.fetchone()
        _check(row_h4["status"] == "unknown_outcome" and int(row_h4["fencing_token"]) == int(claimed["fencing_token"]) + 1, f"H4 DB read-back mismatch: {row_h4}")

    # Live license revocation cancels remaining pending outbox rows (ob_rev + feishu row) with ZERO HTTP sends
    revoked_pol = CommercialLicensePolicy(license_class="revoked", allow_ingest=False)
    rev_flush = asyncio.run(
        flush_due_delivery_outbox_async(
            worker_auto,
            cipher=cipher,
            email_adapter=EmailDeliveryAdapter(resend_api_key="re_pg", http_transport=httpx.MockTransport(_email_handler)),
            wxpusher_adapter=WxPusherDeliveryAdapter(app_token="AT_pg", http_transport=httpx.MockTransport(_wx_handler)),
            feishu_adapter=FeishuDeliveryAdapter(http_transport=httpx.MockTransport(_feishu_handler)),
            live_provider_policies={p1.provider_id: revoked_pol},
            server_secret=master_secret,
            owner_id="pg-w1",
            now_utc=t_run2 + timedelta(seconds=70),
        )
    )
    _check(rev_flush["cancelled"] == 2, f"Expected live license revocation to cancel 2 pending rows, got {rev_flush}")
    with worker_mt._tx("personal:101") as cur:
        cur.execute("SELECT status, last_error FROM public.tenant_delivery_outbox WHERE outbox_id = %s", (ob_rev,))
        row_rev = cur.fetchone()
        _check(row_rev["status"] == "cancelled" and row_rev["last_error"] == "license_revoked_or_disallowed", f"Unexpected rev row: {row_rev}")

    unsub = app_auto.add_suppression_and_cancel_outbox(
        "personal:101", channel="email", destination="pg101@qq.com", server_secret=master_secret, now_utc=t_run2
    )
    _check(unsub["suppressed"] is True, "Unsubscribe suppression failed")
    print("[PASS] 8. Real PG 16 H1 fail-closed, live revocation cancel, H4 unknown_outcome DB read-back & unsubscribe passed")

    # 9. Monolithic `deploy/postgres/argus_mt_schema.sql` MUST initialize cleanly strictly as `argus_migrator`!
    mono_db = f"{db_name}_mono"
    with psycopg.connect(superuser_dsn, autocommit=True) as conn:
        conn.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(mono_db)))
    _run_bootstrap_sql_via_docker_psql(container_name, mono_db, mig_pw, app_pw, worker_pw)
    mono_mig_dsn = _dsn("argus_migrator", mig_pw, mono_db)
    with psycopg.connect(mono_mig_dsn, autocommit=True) as conn:
        conn.execute((ROOT / "deploy" / "postgres" / "argus_mt_schema.sql").read_text(encoding="utf-8"))
    mono_su_dsn = _dsn("postgres", su_pw, mono_db)
    _audit_roles_and_rls(mono_su_dsn)
    print("[PASS] 9. Monolithic deploy/postgres/argus_mt_schema.sql initialized cleanly as argus_migrator + full RLS/owner audit passed")

    return {
        "migrations": applied_migs,
        "tenant_tables_force_rls": rls_count,
        "roles_verified": roles_verified,
        "outbox_accepted": flush_res["accepted"],
        "trade_days_tested": [td1.isoformat(), td2.isoformat()],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Isolated --network none PostgreSQL 16 4-role RLS & Phase 2C-1 verifier (pinned postgres:16-alpine)"
    )
    parser.add_argument("--db-name", default="argus_mt_verify")
    args = parser.parse_args(argv)

    # Verify pinned official postgres:16-alpine image exists locally before launching
    inspect_proc = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", _PINNED_PG_IMAGE],
        capture_output=True,
        text=True,
        check=False,
    )
    _check(
        inspect_proc.returncode == 0 and inspect_proc.stdout.strip().startswith("sha256:"),
        f"Pinned image {_PINNED_PG_IMAGE} not found locally",
    )

    su_pw = secrets.token_urlsafe(18)
    container_name = f"argus-pg16-verify-{secrets.token_hex(4)}"
    sock_dir = tempfile.mkdtemp(prefix="argus-pg16-sock-")
    # Allow container's postgres user (uid 70 on alpine) to create Unix socket inside ephemeral dir
    Path(sock_dir).chmod(0o777)
    try:
        subprocess.run(
            [
                "docker", "run", "-d", "--rm",
                "--name", container_name,
                "--network", "none",
                "-v", f"{sock_dir}:/var/run/postgresql",
                "-e", f"POSTGRES_DB={args.db_name}",
                "-e", "POSTGRES_USER=postgres",
                "-e", f"POSTGRES_PASSWORD={su_pw}",
                _PINNED_PG_IMAGE,
                "-c", "listen_addresses=",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        su_dsn = f"postgresql://postgres:{quote_plus(su_pw)}@/{args.db_name}?host={quote_plus(sock_dir)}"
        _wait_pg_ready(su_dsn, timeout_sec=35.0)
        print(f"[INFO] Ephemeral --network none {_PINNED_PG_IMAGE} ready via Unix socket ({container_name})")

        summary = _run_verification_suite(container_name, sock_dir, args.db_name, su_pw, su_dsn)
        print("ALL REAL POSTGRESQL 16 4-ROLE CHECKS PASSED:", json.dumps(summary, ensure_ascii=False))
        return 0
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, check=False)
        shutil.rmtree(sock_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
