"""Phase 2C-1 Multi-Tenant Self-Service Market Automation, Versioned Snapshots,
Reliable Delivery Outbox & FastAPI Route Registrar.

Security & Isolation Invariants:
1. All Layer-2 tenant_* tables execute strictly inside `MultiTenantStore._tx(tenant_id)`
   (PostgreSQL `set_config('app.tenant_id', ...)` + `FORCE RLS`, composite tenant-scoped FKs).
2. Layer-1 public snapshots are strictly gated by `CommercialLicensePolicy.allows_commercial_action("cross_tenant_cache")`
   and isolated by `(provider_id, license_scope_id, dataset_id, trade_date, symbol, adjustment_mode, revision)`.
3. Automated daily generation enforces:
   - Fail-closed ChinaFuturesTradingCalendar (missing year pauses rather than guessing Mon–Fri)
   - Four-layer freshness validator (global >=85%, sector min, watchlist complete, per-symbol exact today + final)
   - Post-close backfill retry slots (15:40 / 15:55 / 16:15) and 16:20 cutoff (never re-sends yesterday's report!)
   - Single daily budget charge per combined report regardless of channel count (keyed by Shanghai trade_date)
4. Reliable Delivery Outbox enforces:
   - Unique idempotency key `(tenant_id, report_id, target_id)`
   - State machine `pending -> sending -> accepted/delivered/retryable_failed/terminal_failed/unknown_outcome/cancelled`
   - Expired `sending` leases transition strictly to `unknown_outcome` (zero blind resends!)
   - Live pre-send recheck of target_version, verified_at, unsubscribe suppression, report retention, and provider license!
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import secrets
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable
from zoneinfo import ZoneInfo

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse

from ..models import utc_now
from ..security import redact_secrets
from .auth import SessionVerifier, require_aurelis_session
from .briefings import build_public_briefing_dto, compute_next_schedule_run_utc
from .catalog import CATALOG_SOURCES, STARTER_PACKS, list_starter_packs_public
from .llm_gateway import KeyEncryptionError, TenantKeyCipher
from .market_calendar import (
    AudienceScopeKind,
    ChinaFuturesTradingCalendar,
    CommercialLicensePolicy,
    INTERNAL_CN_FUTURES_COMMERCIAL_POLICY,
    MarketDataProvider,
    POST_CLOSE_CUTOFF_SLOT,
    POST_CLOSE_PRECAPTURE_SLOT,
    SinaInternalResearchProvider,
    evaluate_snapshot_freshness,
    load_market_provider_from_env,
)
from .market_data import (
    ALL_DOMESTIC_SYMBOLS,
    CN_FUTURES_CATALOG,
    DEFAULT_14_SYMBOLS,
    compute_multi_horizon_strength,
    compute_trend_heat_metrics,
    rank_hot_trend_instruments,
    rank_sectors_and_varieties_multi_horizon,
    render_wechat_daily_brief,
    render_wechat_strength_ranking,
    validate_and_normalize_symbols,
)
from .market_delivery import (
    TEST_PUSH_MAX_DAILY_PER_TENANT,
    VERIFY_CODE_TTL_SECONDS,
    VERIFY_MAX_DAILY_PER_EMAIL,
    VERIFY_MAX_WRONG_ATTEMPTS,
    VERIFY_RESEND_COOLDOWN_SECONDS,
    EmailDeliveryAdapter,
    FeishuDeliveryAdapter,
    WxPusherDeliveryAdapter,
    build_feishu_briefing_card,
    build_feishu_market_card,
    build_official_intel_url,
    build_official_report_url,
    decode_feishu_credential_payload,
    decrypt_delivery_destination,
    encode_feishu_credential_payload,
    encrypt_delivery_destination,
    generate_email_verify_code,
    hash_destination,
    hash_verify_code,
    issue_report_access_token,
    mask_email,
    mask_feishu_token,
    mask_wxpusher_uid,
    normalize_and_validate_email,
    normalize_and_validate_feishu_hook_token,
    normalize_and_validate_wxpusher_uid,
    render_safe_briefing_email_html,
    render_safe_market_report_html,
    verify_code_digest,
    verify_report_access_token,
)
from .market_intent import parse_market_config_intent
from .market_sublibraries import (
    list_commodities_sublibrary_presets_public,
    resolve_sublibrary_creation,
)
from .models import (
    AurelisSessionIdentity,
    CommoditiesSublibraryCreateRequest,
    DeliveryTargetCreateRequest,
    DeliveryTargetVerifyRequest,
    DeliveryUnsubscribeRequest,
    MarketConfigUpdateRequest,
    MarketIntentParseRequest,
    OnboardingDraftRequest,
    QuickRadarCreateRequest,
    RadarDeliveryRoutesUpdateRequest,
    SourceVerificationResult,
    TenantQuotaPolicy,
    quota_for_plan,
)
from .onboarding import compile_radar_blueprint, score_global_items_for_radar
from .store import MultiTenantStore, QuotaExceededError

logger = logging.getLogger(__name__)
_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")


_SQLITE_PHASE2C_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS global_market_snapshot_batches (
    snapshot_version    TEXT PRIMARY KEY,
    provider_id         TEXT NOT NULL,
    license_scope_id    TEXT NOT NULL,
    dataset_id          TEXT NOT NULL,
    trade_date          TEXT NOT NULL,
    adjustment_mode     TEXT NOT NULL DEFAULT 'continuous_raw',
    revision            INTEGER NOT NULL DEFAULT 1,
    configured_count    INTEGER NOT NULL DEFAULT 0,
    valid_count         INTEGER NOT NULL DEFAULT 0,
    coverage_pct        REAL NOT NULL DEFAULT 0.0,
    is_final            INTEGER NOT NULL DEFAULT 0,
    quality_status      TEXT NOT NULL DEFAULT 'incomplete',
    license_class       TEXT NOT NULL DEFAULT 'denied',
    license_version     INTEGER NOT NULL DEFAULT 1,
    license_policy_json TEXT NOT NULL DEFAULT '{}',
    captured_at         TEXT NOT NULL,
    error_summary       TEXT NOT NULL DEFAULT '',
    UNIQUE (snapshot_version, provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode, revision)
);

CREATE TABLE IF NOT EXISTS global_market_snapshots (
    provider_id         TEXT NOT NULL,
    license_scope_id    TEXT NOT NULL,
    dataset_id          TEXT NOT NULL,
    batch_trade_date    TEXT NOT NULL,
    trade_date          TEXT NOT NULL,
    symbol              TEXT NOT NULL,
    adjustment_mode     TEXT NOT NULL DEFAULT 'continuous_raw',
    revision            INTEGER NOT NULL DEFAULT 1,
    snapshot_version    TEXT NOT NULL,
    open_price          REAL NOT NULL,
    high_price          REAL NOT NULL,
    low_price           REAL NOT NULL,
    close_price         REAL NOT NULL,
    volume              REAL,
    open_interest       REAL,
    settlement          REAL,
    captured_at         TEXT NOT NULL,
    source_updated_at   TEXT NOT NULL DEFAULT '',
    is_final            INTEGER NOT NULL DEFAULT 0,
    quality_status      TEXT NOT NULL DEFAULT 'ok',
    PRIMARY KEY (provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol, adjustment_mode, revision),
    FOREIGN KEY (snapshot_version, provider_id, license_scope_id, dataset_id, batch_trade_date, adjustment_mode, revision)
        REFERENCES global_market_snapshot_batches(snapshot_version, provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode, revision)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_global_market_snapshots_version
    ON global_market_snapshots (snapshot_version, symbol, trade_date);

CREATE TABLE IF NOT EXISTS tenant_market_configs (
    tenant_id                      TEXT NOT NULL,
    radar_id                       TEXT NOT NULL,
    enabled                        INTEGER NOT NULL DEFAULT 0,
    scope                          TEXT NOT NULL DEFAULT 'all_domestic',
    custom_symbols_json            TEXT NOT NULL DEFAULT '[]',
    brief_symbols_json             TEXT NOT NULL DEFAULT '[]',
    ma_window                      INTEGER NOT NULL DEFAULT 20,
    short_weight                   REAL NOT NULL DEFAULT 0.25,
    medium_weight                  REAL NOT NULL DEFAULT 0.45,
    long_weight                    REAL NOT NULL DEFAULT 0.30,
    top_n_per_direction            INTEGER NOT NULL DEFAULT 10,
    include_brief_top_n            INTEGER NOT NULL DEFAULT 5,
    include_fundamentals           INTEGER NOT NULL DEFAULT 0,
    include_watchlist_14_highlight INTEGER NOT NULL DEFAULT 1,
    timezone                       TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    schedule_hour                  INTEGER NOT NULL DEFAULT 15,
    schedule_minute                INTEGER NOT NULL DEFAULT 30,
    next_run_at                    TEXT NOT NULL DEFAULT '',
    last_run_trade_date            TEXT NOT NULL DEFAULT '',
    last_run_at                    TEXT NOT NULL DEFAULT '',
    last_status                    TEXT NOT NULL DEFAULT '',
    last_error                     TEXT NOT NULL DEFAULT '',
    lease_owner                    TEXT NOT NULL DEFAULT '',
    lease_fencing_token            INTEGER NOT NULL DEFAULT 0,
    lease_expires_at               TEXT NOT NULL DEFAULT '',
    delivery_route_mode            TEXT NOT NULL DEFAULT 'all_verified',
    config_version                 INTEGER NOT NULL DEFAULT 1,
    updated_at                     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_radar_delivery_routes (
    tenant_id             TEXT NOT NULL,
    radar_id              TEXT NOT NULL,
    target_id             TEXT NOT NULL,
    created_at            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, target_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id) REFERENCES tenant_delivery_targets(tenant_id, target_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_delivery_targets (
    tenant_id             TEXT NOT NULL,
    target_id             TEXT NOT NULL,
    channel               TEXT NOT NULL,
    label                 TEXT NOT NULL DEFAULT '',
    destination_masked    TEXT NOT NULL DEFAULT '',
    destination_hash      TEXT NOT NULL,
    secret_ciphertext     TEXT NOT NULL,
    enabled               INTEGER NOT NULL DEFAULT 0,
    verified_at           TEXT NOT NULL DEFAULT '',
    target_version        INTEGER NOT NULL DEFAULT 1,
    verify_code_hash      TEXT NOT NULL DEFAULT '',
    verify_expires_at     TEXT NOT NULL DEFAULT '',
    verify_attempts       INTEGER NOT NULL DEFAULT 0,
    verify_sent_at        TEXT NOT NULL DEFAULT '',
    verify_daily_count    INTEGER NOT NULL DEFAULT 0,
    verify_daily_date     TEXT NOT NULL DEFAULT '',
    test_daily_count      INTEGER NOT NULL DEFAULT 0,
    test_daily_date       TEXT NOT NULL DEFAULT '',
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, target_id),
    UNIQUE (tenant_id, target_id, channel),
    UNIQUE (tenant_id, channel, destination_hash)
);

CREATE TABLE IF NOT EXISTS tenant_delivery_suppressions (
    tenant_id             TEXT NOT NULL,
    channel               TEXT NOT NULL,
    destination_hash      TEXT NOT NULL,
    reason                TEXT NOT NULL DEFAULT 'user_unsubscribed',
    suppressed_at         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, channel, destination_hash)
);

CREATE TABLE IF NOT EXISTS tenant_market_reports (
    tenant_id             TEXT NOT NULL,
    report_id             TEXT NOT NULL,
    radar_id              TEXT NOT NULL,
    trade_date            TEXT NOT NULL,
    report_kind           TEXT NOT NULL DEFAULT 'daily_combined',
    trigger_source        TEXT NOT NULL DEFAULT 'scheduled',
    provider_id           TEXT NOT NULL,
    snapshot_version      TEXT NOT NULL DEFAULT '',
    license_class         TEXT NOT NULL DEFAULT 'denied',
    license_version       INTEGER NOT NULL DEFAULT 1,
    license_policy_json   TEXT NOT NULL DEFAULT '{}',
    status                TEXT NOT NULL DEFAULT 'ready',
    summary_json          TEXT NOT NULL DEFAULT '{}',
    wechat_text           TEXT NOT NULL DEFAULT '',
    html_body             TEXT NOT NULL DEFAULT '',
    expires_at            TEXT NOT NULL DEFAULT '',
    created_at            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, report_id),
    UNIQUE (tenant_id, radar_id, report_id),
    UNIQUE (tenant_id, radar_id, trade_date, report_kind),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_delivery_outbox (
    tenant_id                TEXT NOT NULL,
    outbox_id                TEXT NOT NULL,
    radar_id                 TEXT NOT NULL,
    report_id                TEXT NOT NULL,
    target_id                TEXT NOT NULL,
    trade_date               TEXT NOT NULL,
    target_version           INTEGER NOT NULL DEFAULT 1,
    channel                  TEXT NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'pending',
    attempt_id               TEXT NOT NULL DEFAULT '',
    fencing_token            INTEGER NOT NULL DEFAULT 0,
    attempt_count            INTEGER NOT NULL DEFAULT 0,
    max_attempts             INTEGER NOT NULL DEFAULT 3,
    lease_expires_at         TEXT NOT NULL DEFAULT '',
    next_attempt_at          TEXT NOT NULL,
    provider_idempotency_key TEXT NOT NULL,
    provider_msg_id          TEXT NOT NULL DEFAULT '',
    last_error               TEXT NOT NULL DEFAULT '',
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    sent_at                  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, outbox_id),
    UNIQUE (tenant_id, report_id, target_id),
    FOREIGN KEY (tenant_id, radar_id, report_id) REFERENCES tenant_market_reports(tenant_id, radar_id, report_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id, channel) REFERENCES tenant_delivery_targets(tenant_id, target_id, channel) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_briefing_deliveries (
    tenant_id        TEXT NOT NULL,
    delivery_id      TEXT NOT NULL,
    radar_id         TEXT NOT NULL,
    briefing_id      TEXT NOT NULL,
    target_id        TEXT NOT NULL,
    channel          TEXT NOT NULL,
    status           TEXT NOT NULL DEFAULT 'sending',
    attempt_id       TEXT NOT NULL DEFAULT '',
    fencing_token    INTEGER NOT NULL DEFAULT 1,
    attempt_count    INTEGER NOT NULL DEFAULT 1,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    lease_expires_at TEXT NOT NULL DEFAULT '',
    next_attempt_at  TEXT NOT NULL DEFAULT '',
    provider_msg_id  TEXT NOT NULL DEFAULT '',
    last_error       TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    sent_at          TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, delivery_id),
    UNIQUE (tenant_id, briefing_id, target_id),
    FOREIGN KEY (tenant_id, briefing_id) REFERENCES tenant_briefings(tenant_id, briefing_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id, channel) REFERENCES tenant_delivery_targets(tenant_id, target_id, channel) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_briefing_deliveries_briefing
    ON tenant_briefing_deliveries (tenant_id, radar_id, briefing_id);
"""


def _jloads(val: Any, default: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if not val:
        return default
    try:
        return json.loads(str(val))
    except Exception:
        return default


def _parse_iso_dt(raw: Any) -> datetime | None:
    if isinstance(raw, datetime):
        return raw.astimezone(timezone.utc) if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso_or_none(store: MultiTenantStore, val: str) -> str | None:
    if store.backend == "postgres":
        return val or None
    return val or ""


class MarketAutomationStore:
    """Phase 2C-1 repository layered cleanly over MultiTenantStore's RLS transactions."""

    def __init__(self, mt_store: MultiTenantStore) -> None:
        self.mt_store = mt_store
        if self.mt_store.backend == "sqlite":
            self.ensure_sqlite_schema()

    def ensure_sqlite_schema(self) -> None:
        if self.mt_store.backend != "sqlite":
            return
        with self.mt_store._lock:
            assert self.mt_store._sqlite_conn is not None
            self.mt_store._sqlite_conn.executescript(_SQLITE_PHASE2C_SCHEMA)
            cols = {
                str(r[1])
                for r in self.mt_store._sqlite_conn.execute("PRAGMA table_info(tenant_market_configs)").fetchall()
            }
            if "delivery_route_mode" not in cols:
                self.mt_store._sqlite_conn.execute(
                    "ALTER TABLE tenant_market_configs ADD COLUMN delivery_route_mode TEXT NOT NULL DEFAULT 'all_verified'"
                )
            bd_cols = {
                str(r[1])
                for r in self.mt_store._sqlite_conn.execute("PRAGMA table_info(tenant_briefing_deliveries)").fetchall()
            }
            for col_name, col_ddl in (
                ("attempt_id", "TEXT NOT NULL DEFAULT ''"),
                ("fencing_token", "INTEGER NOT NULL DEFAULT 1"),
                ("attempt_count", "INTEGER NOT NULL DEFAULT 1"),
                ("max_attempts", "INTEGER NOT NULL DEFAULT 3"),
                ("lease_expires_at", "TEXT NOT NULL DEFAULT ''"),
                ("next_attempt_at", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in bd_cols:
                    self.mt_store._sqlite_conn.execute(
                        f"ALTER TABLE tenant_briefing_deliveries ADD COLUMN {col_name} {col_ddl}"
                    )
            self.mt_store._sqlite_conn.execute(
                """
                UPDATE tenant_briefing_deliveries
                SET status = 'unknown_outcome',
                    fencing_token = fencing_token + 1,
                    last_error = 'legacy_sending_without_lease',
                    updated_at = ?
                WHERE status = 'sending' AND (lease_expires_at IS NULL OR lease_expires_at = '')
                """,
                (utc_now(),),
            )
            self.mt_store._sqlite_conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_tenant_briefing_deliveries_retry_lease
                    ON tenant_briefing_deliveries (tenant_id, status, next_attempt_at, lease_expires_at)
                """
            )
            self.mt_store._sqlite_conn.commit()

    # ------------------------------------------------------------------
    # Layer-1 Public Versioned Snapshots (Cache-Licensed Data ONLY)
    # ------------------------------------------------------------------

    def upsert_snapshot_batch(
        self,
        *,
        provider_id: str,
        license_scope_id: str,
        dataset_id: str,
        trade_date: str,
        adjustment_mode: str,
        bars_by_symbol: dict[str, list[dict[str, Any]]],
        freshness: dict[str, Any],
        license_policy: CommercialLicensePolicy,
        now_utc: datetime | None = None,
        error_summary: str = "",
    ) -> str:
        """Persist versioned public market snapshots strictly when license allows cross-tenant cache."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        if not license_policy.allows_commercial_action("cross_tenant_cache", now_utc=ref_now):
            raise PermissionError("Provider license does not permit cross-tenant public snapshot storage")

        with self.mt_store._tx() as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT COALESCE(MAX(revision), 0) AS max_rev
                    FROM global_market_snapshot_batches
                    WHERE provider_id = ? AND license_scope_id = ? AND dataset_id = ?
                      AND trade_date = ? AND adjustment_mode = ?
                    """
                ),
                (provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode),
            )
            max_rev = int((self.mt_store._row_dict(cur.fetchone()) or {}).get("max_rev") or 0)
            rev = max_rev + 1
            snap_ver = f"{provider_id}:{license_scope_id}:{trade_date}:r{rev}:{secrets.token_hex(4)}"
            now_iso = ref_now.isoformat()

            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO global_market_snapshot_batches (
                        snapshot_version, provider_id, license_scope_id, dataset_id, trade_date,
                        adjustment_mode, revision, configured_count, valid_count, coverage_pct,
                        is_final, quality_status, license_class, license_version,
                        license_policy_json, captured_at, error_summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """
                ),
                (
                    snap_ver,
                    provider_id,
                    license_scope_id,
                    dataset_id,
                    trade_date,
                    adjustment_mode,
                    rev,
                    int(freshness.get("configured_count") or 0),
                    int(freshness.get("valid_count") or 0),
                    float(freshness.get("global_coverage_pct") or 0.0),
                    bool(freshness.get("passed")) if self.mt_store.backend == "postgres" else (1 if freshness.get("passed") else 0),
                    str(freshness.get("quality_status") or "incomplete"),
                    license_policy.license_class,
                    int(license_policy.license_version),
                    license_policy.model_dump_json(),
                    now_iso,
                    (error_summary or "")[:300],
                ),
            )

            for sym, rows in bars_by_symbol.items():
                for b in rows[-90:]:
                    b_date = str(b.get("date") or "")[:10]
                    if not b_date or b_date > trade_date:
                        continue
                    is_fin = b.get("is_final") is True
                    cur.execute(
                        self.mt_store._ph(
                            """
                            INSERT INTO global_market_snapshots (
                                provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol,
                                adjustment_mode, revision, snapshot_version,
                                open_price, high_price, low_price, close_price,
                                volume, open_interest, settlement,
                                captured_at, source_updated_at, is_final, quality_status
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT (provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol, adjustment_mode, revision)
                            DO NOTHING
                            """
                        ),
                        (
                            provider_id,
                            license_scope_id,
                            dataset_id,
                            trade_date,
                            b_date,
                            sym,
                            adjustment_mode,
                            rev,
                            snap_ver,
                            float(b["open"]),
                            float(b["high"]),
                            float(b["low"]),
                            float(b["close"]),
                            float(b["volume"]) if b.get("volume") is not None else None,
                            float(b["open_interest"]) if b.get("open_interest") is not None else None,
                            float(b["settlement"]) if b.get("settlement") is not None else None,
                            now_iso,
                            _iso_or_none(self.mt_store, now_iso),
                            is_fin if self.mt_store.backend == "postgres" else (1 if is_fin else 0),
                            "ok",
                        ),
                    )
        return snap_ver

    def get_latest_snapshot_batch(
        self,
        *,
        provider_id: str,
        license_scope_id: str,
        dataset_id: str,
        trade_date: str,
        adjustment_mode: str = "continuous_raw",
    ) -> dict[str, Any] | None:
        with self.mt_store._tx() as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT * FROM global_market_snapshot_batches
                    WHERE provider_id = ? AND license_scope_id = ? AND dataset_id = ?
                      AND trade_date = ? AND adjustment_mode = ?
                    ORDER BY revision DESC
                    LIMIT 1
                    """
                ),
                (provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode),
            )
            row = cur.fetchone()
            if row is None:
                return None
            d = self.mt_store._row_dict(row)
            d["license_policy"] = _jloads(d.get("license_policy_json"), {})
            d["is_final"] = bool(d.get("is_final"))
            return d

    def load_snapshot_bars_for_version(
        self,
        snapshot_version: str,
        symbols: list[str],
    ) -> dict[str, list[dict[str, Any]]]:
        """Load immutable bar series pinned strictly to a single snapshot_version."""
        sym_set = set(symbols)
        out: dict[str, list[dict[str, Any]]] = {s: [] for s in symbols}
        with self.mt_store._tx() as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT symbol, trade_date, open_price, high_price, low_price, close_price,
                           volume, open_interest, settlement, is_final
                    FROM global_market_snapshots
                    WHERE snapshot_version = ?
                    ORDER BY symbol ASC, trade_date ASC
                    """
                ),
                (snapshot_version,),
            )
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                sym = str(d["symbol"])
                if sym not in sym_set:
                    continue
                out[sym].append(
                    {
                        "date": str(d["trade_date"])[:10],
                        "open": float(d["open_price"]),
                        "high": float(d["high_price"]),
                        "low": float(d["low_price"]),
                        "close": float(d["close_price"]),
                        "volume": float(d["volume"]) if d.get("volume") is not None else None,
                        "open_interest": float(d["open_interest"]) if d.get("open_interest") is not None else None,
                        "settlement": float(d["settlement"]) if d.get("settlement") is not None else float(d["close_price"]),
                        "is_final": bool(d.get("is_final")),
                    }
                )
        return out

    # ------------------------------------------------------------------
    # Layer-2 Per-Radar Market Automation Config (FORCE RLS + Composite FK)
    # ------------------------------------------------------------------

    def get_market_config(self, tenant_id: str, radar_id: str) -> dict[str, Any] | None:
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    "SELECT * FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?"
                ),
                (tenant_id, radar_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            return self._fmt_config(self.mt_store._row_dict(row))

    def _fmt_config(self, d: dict[str, Any]) -> dict[str, Any]:
        return {
            "tenant_id": str(d["tenant_id"]),
            "radar_id": str(d["radar_id"]),
            "enabled": bool(d.get("enabled")),
            "scope": str(d.get("scope") or "all_domestic"),
            "custom_symbols": _jloads(d.get("custom_symbols_json"), []),
            "brief_symbols": _jloads(d.get("brief_symbols_json"), []),
            "ma_window": int(d.get("ma_window") or 20),
            "short_weight": float(d.get("short_weight") or 0.25),
            "medium_weight": float(d.get("medium_weight") or 0.45),
            "long_weight": float(d.get("long_weight") or 0.30),
            "top_n_per_direction": int(d.get("top_n_per_direction") or 10),
            "include_brief_top_n": int(d.get("include_brief_top_n") or 5),
            "include_fundamentals": bool(d.get("include_fundamentals")),
            "include_watchlist_14_highlight": bool(d.get("include_watchlist_14_highlight", True)),
            "timezone": str(d.get("timezone") or "Asia/Shanghai"),
            "schedule_hour": int(d.get("schedule_hour") if d.get("schedule_hour") is not None else 15),
            "schedule_minute": int(d.get("schedule_minute") if d.get("schedule_minute") is not None else 30),
            "next_run_at": str(d.get("next_run_at") or ""),
            "last_run_trade_date": str(d.get("last_run_trade_date") or "")[:10],
            "last_run_at": str(d.get("last_run_at") or ""),
            "last_status": str(d.get("last_status") or ""),
            "last_error": str(d.get("last_error") or ""),
            "delivery_route_mode": str(d.get("delivery_route_mode") or "all_verified"),
            "config_version": int(d.get("config_version") or 1),
            "updated_at": str(d.get("updated_at") or ""),
        }

    def upsert_market_config(
        self,
        tenant_id: str,
        radar_id: str,
        req: MarketConfigUpdateRequest,
        *,
        calendar: ChinaFuturesTradingCalendar,
        initial_delivery_route_mode: str = "all_verified",
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        # Validate symbols strictly against CN_FUTURES_CATALOG before writing
        if initial_delivery_route_mode not in {"all_verified", "selected_targets"}:
            raise ValueError(f"Unsupported initial_delivery_route_mode: {initial_delivery_route_mode}")
        custom_syms: list[str] = []
        if req.scope == "custom":
            custom_syms = validate_and_normalize_symbols(req.custom_symbols, max_count=len(CN_FUTURES_CATALOG))
        brief_syms: list[str] = []
        if req.brief_symbols is not None:
            brief_syms = validate_and_normalize_symbols(req.brief_symbols, max_count=20)

        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        next_run = ""
        if req.enabled:
            computed = calendar.compute_next_post_close_run_utc(
                ref_now,
                schedule_hour=req.schedule_hour,
                schedule_minute=req.schedule_minute,
                tz_name=req.timezone,
            )
            next_run = computed or ""

        now_iso = ref_now.isoformat()
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO tenant_market_configs (
                        tenant_id, radar_id, enabled, scope, custom_symbols_json, brief_symbols_json,
                        ma_window, short_weight, medium_weight, long_weight,
                        top_n_per_direction, include_brief_top_n, include_fundamentals,
                        include_watchlist_14_highlight, timezone, schedule_hour, schedule_minute,
                        next_run_at, lease_expires_at, delivery_route_mode, config_version, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    ON CONFLICT (tenant_id, radar_id) DO UPDATE SET
                        enabled = excluded.enabled,
                        scope = excluded.scope,
                        custom_symbols_json = excluded.custom_symbols_json,
                        brief_symbols_json = excluded.brief_symbols_json,
                        ma_window = excluded.ma_window,
                        short_weight = excluded.short_weight,
                        medium_weight = excluded.medium_weight,
                        long_weight = excluded.long_weight,
                        top_n_per_direction = excluded.top_n_per_direction,
                        include_brief_top_n = excluded.include_brief_top_n,
                        include_fundamentals = excluded.include_fundamentals,
                        include_watchlist_14_highlight = excluded.include_watchlist_14_highlight,
                        timezone = excluded.timezone,
                        schedule_hour = excluded.schedule_hour,
                        schedule_minute = excluded.schedule_minute,
                        next_run_at = excluded.next_run_at,
                        lease_owner = '',
                        lease_fencing_token = tenant_market_configs.lease_fencing_token + 1,
                        lease_expires_at = excluded.lease_expires_at,
                        config_version = tenant_market_configs.config_version + 1,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    tenant_id,
                    radar_id,
                    bool(req.enabled) if self.mt_store.backend == "postgres" else (1 if req.enabled else 0),
                    req.scope,
                    json.dumps(custom_syms),
                    json.dumps(brief_syms),
                    int(req.ma_window),
                    float(req.short_weight),
                    float(req.medium_weight),
                    float(req.long_weight),
                    int(req.top_n_per_direction),
                    int(req.include_brief_top_n),
                    bool(req.include_fundamentals) if self.mt_store.backend == "postgres" else (1 if req.include_fundamentals else 0),
                    bool(req.include_watchlist_14_highlight) if self.mt_store.backend == "postgres" else (1 if req.include_watchlist_14_highlight else 0),
                    req.timezone,
                    int(req.schedule_hour),
                    int(req.schedule_minute),
                    _iso_or_none(self.mt_store, next_run),
                    _iso_or_none(self.mt_store, ""),
                    initial_delivery_route_mode,
                    now_iso,
                ),
            )
            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?"),
                (tenant_id, radar_id),
            )
            return self._fmt_config(self.mt_store._row_dict(cur.fetchone()))

    def list_due_market_configs(self, *, limit: int = 200, now_iso: str | None = None) -> list[tuple[str, str]]:
        ref_iso = now_iso or utc_now()
        with self.mt_store._tx() as cur:
            if self.mt_store.backend == "postgres":
                cur.execute("SELECT tenant_id, radar_id FROM argus_internal.list_due_market_configs(%s)", (int(limit),))
            else:
                cur.execute(
                    """
                    SELECT c.tenant_id, c.radar_id
                    FROM tenant_market_configs AS c
                    JOIN tenant_radars AS r
                      ON r.tenant_id = c.tenant_id AND r.radar_id = c.radar_id
                    WHERE c.enabled = 1
                      AND r.status = 'active'
                      AND c.next_run_at != ''
                      AND c.next_run_at <= ?
                      AND (c.lease_expires_at = '' OR c.lease_expires_at <= ?)
                    ORDER BY c.next_run_at ASC, c.tenant_id ASC, c.radar_id ASC
                    LIMIT ?
                    """,
                    (ref_iso, ref_iso, int(limit)),
                )
            return [(str(self.mt_store._row_dict(r)["tenant_id"]), str(self.mt_store._row_dict(r)["radar_id"])) for r in cur.fetchall()]

    def claim_market_config(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        owner_id: str,
        lease_seconds: int = 120,
        now_utc: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Atomically claim a due market automation config with a fencing token + lease to prevent duplicate runs/charges."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()
        lease_exp = (ref_now + timedelta(seconds=max(30, int(lease_seconds)))).isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?"),
                (tenant_id, radar_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            d = self.mt_store._row_dict(row)
            if not bool(d.get("enabled")):
                return None
            nxt_dt = _parse_iso_dt(d.get("next_run_at"))
            if nxt_dt is None or nxt_dt > ref_now:
                return None
            lease_dt = _parse_iso_dt(d.get("lease_expires_at"))
            if lease_dt is not None and lease_dt > ref_now:
                return None

            prev_tok = int(d.get("lease_fencing_token") or 0)
            prev_ver = int(d.get("config_version") or 1)
            new_tok = prev_tok + 1
            if self.mt_store.backend == "postgres":
                lease_cond = "(lease_expires_at IS NULL OR lease_expires_at <= %s)"
            else:
                lease_cond = "(lease_expires_at = '' OR lease_expires_at <= ?)"

            cur.execute(
                self.mt_store._ph(
                    f"""
                    UPDATE tenant_market_configs
                    SET lease_owner = ?, lease_fencing_token = ?, lease_expires_at = ?, updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ? AND enabled = ?
                      AND config_version = ? AND lease_fencing_token = ?
                      AND {lease_cond}
                    """
                ),
                (
                    owner_id[:120],
                    new_tok,
                    lease_exp,
                    now_iso,
                    tenant_id,
                    radar_id,
                    True if self.mt_store.backend == "postgres" else 1,
                    prev_ver,
                    prev_tok,
                    now_iso,
                ),
            )
            if not cur.rowcount:
                return None
            cfg = self._fmt_config(d)
            cfg["lease_owner"] = owner_id[:120]
            cfg["lease_fencing_token"] = new_tok
            cfg["lease_expires_at"] = lease_exp
            return cfg

    def release_market_config_lease(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        lease_fencing_token: int,
        now_utc: datetime | None = None,
    ) -> None:
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_market_configs
                    SET lease_owner = '', lease_expires_at = ?, updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ? AND lease_fencing_token = ?
                    """
                ),
                (_iso_or_none(self.mt_store, ""), now_iso, tenant_id, radar_id, int(lease_fencing_token)),
            )

    def update_market_config_run_state(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        next_run_at: str | None,
        status: str,
        last_run_trade_date: str | None = None,
        error: str = "",
        lease_fencing_token: int | None = None,
        expected_config_version: int | None = None,
        now_utc: datetime | None = None,
    ) -> bool:
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()
        extra_clauses: list[str] = []
        extra_params: list[Any] = []
        if lease_fencing_token is not None:
            extra_clauses.append(" AND lease_fencing_token = ?")
            extra_params.append(int(lease_fencing_token))
        if expected_config_version is not None:
            extra_clauses.append(" AND config_version = ?")
            extra_params.append(int(expected_config_version))
        guard_sql = "".join(extra_clauses)
        with self.mt_store._tx(tenant_id) as cur:
            if last_run_trade_date:
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        UPDATE tenant_market_configs
                        SET next_run_at = ?, last_run_trade_date = ?, last_run_at = ?,
                            last_status = ?, last_error = ?, lease_owner = '',
                            lease_expires_at = ?, updated_at = ?
                        WHERE tenant_id = ? AND radar_id = ?{guard_sql}
                        """
                    ),
                    (
                        _iso_or_none(self.mt_store, next_run_at or ""),
                        last_run_trade_date,
                        now_iso,
                        status[:40],
                        (error or "")[:240],
                        _iso_or_none(self.mt_store, ""),
                        now_iso,
                        tenant_id,
                        radar_id,
                        *extra_params,
                    ),
                )
            else:
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        UPDATE tenant_market_configs
                        SET next_run_at = ?, last_run_at = ?, last_status = ?, last_error = ?,
                            lease_owner = '', lease_expires_at = ?, updated_at = ?
                        WHERE tenant_id = ? AND radar_id = ?{guard_sql}
                        """
                    ),
                    (
                        _iso_or_none(self.mt_store, next_run_at or ""),
                        now_iso,
                        status[:40],
                        (error or "")[:240],
                        _iso_or_none(self.mt_store, ""),
                        now_iso,
                        tenant_id,
                        radar_id,
                        *extra_params,
                    ),
                )
            return bool(cur.rowcount)

    # ------------------------------------------------------------------
    # Layer-2 Delivery Targets, Keyed-Hash Verification & Suppression
    # ------------------------------------------------------------------

    def _fmt_target_public(self, d: dict[str, Any]) -> dict[str, Any]:
        return {
            "target_id": str(d["target_id"]),
            "channel": str(d["channel"]),
            "label": str(d.get("label") or ""),
            "destination_masked": str(d.get("destination_masked") or ""),
            "enabled": bool(d.get("enabled")),
            "verified": bool(d.get("verified_at")),
            "verified_at": str(d.get("verified_at") or ""),
            "target_version": int(d.get("target_version") or 1),
            "created_at": str(d.get("created_at") or ""),
            "updated_at": str(d.get("updated_at") or ""),
        }

    def create_or_update_target(
        self,
        tenant_id: str,
        *,
        channel: str,
        destination: str,
        label: str = "",
        signing_secret: str = "",
        enabled: bool = True,
        cipher: TenantKeyCipher,
        server_secret: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        ch = channel.strip().lower()
        if ch == "email":
            norm_dest = normalize_and_validate_email(destination)
            masked = mask_email(norm_dest)
            secret_payload = norm_dest
        elif ch == "wxpusher":
            norm_dest = normalize_and_validate_wxpusher_uid(destination)
            masked = mask_wxpusher_uid(norm_dest)
            secret_payload = norm_dest
        elif ch == "feishu":
            norm_dest = normalize_and_validate_feishu_hook_token(destination)
            masked = mask_feishu_token(norm_dest)
            secret_payload = encode_feishu_credential_payload(norm_dest, signing_secret)
        else:
            raise ValueError(f"Unsupported delivery channel: {channel}")

        dest_hash = hash_destination(ch, norm_dest, server_secret=server_secret)
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT target_id FROM tenant_delivery_targets
                    WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                    """
                ),
                (tenant_id, ch, dest_hash),
            )
            existing = cur.fetchone()
            if existing is not None:
                tid = str(self.mt_store._row_dict(existing)["target_id"])
                ct = encrypt_delivery_destination(cipher, tenant_id, tid, ch, secret_payload)
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_delivery_targets
                        SET label = ?, destination_masked = ?, secret_ciphertext = ?,
                            enabled = ?, target_version = target_version + 1, updated_at = ?
                        WHERE tenant_id = ? AND target_id = ?
                        """
                    ),
                    (
                        (label or "")[:60],
                        masked,
                        ct,
                        bool(enabled) if self.mt_store.backend == "postgres" else (1 if enabled else 0),
                        now_iso,
                        tenant_id,
                        tid,
                    ),
                )
            else:
                tid = "tgt_" + secrets.token_hex(8)
                ct = encrypt_delivery_destination(cipher, tenant_id, tid, ch, secret_payload)
                cur.execute(
                    self.mt_store._ph(
                        """
                        INSERT INTO tenant_delivery_targets (
                            tenant_id, target_id, channel, label, destination_masked,
                            destination_hash, secret_ciphertext, enabled, verified_at,
                            target_version, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """
                    ),
                    (
                        tenant_id,
                        tid,
                        ch,
                        (label or "")[:60],
                        masked,
                        dest_hash,
                        ct,
                        bool(enabled) if self.mt_store.backend == "postgres" else (1 if enabled else 0),
                        _iso_or_none(self.mt_store, ""),
                        now_iso,
                        now_iso,
                    ),
                )
            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?"),
                (tenant_id, tid),
            )
            return self._fmt_target_public(self.mt_store._row_dict(cur.fetchone()))

    def list_targets(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    "SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? ORDER BY created_at DESC"
                ),
                (tenant_id,),
            )
            return [self._fmt_target_public(self.mt_store._row_dict(r)) for r in cur.fetchall()]

    def delete_target(self, tenant_id: str, target_id: str) -> bool:
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph("DELETE FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?"),
                (tenant_id, target_id),
            )
            return bool(cur.rowcount)

    def get_radar_delivery_routes(self, tenant_id: str, radar_id: str) -> dict[str, Any]:
        """Return explicit per-radar delivery routing mode and bound target_ids."""
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    "SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?"
                ),
                (tenant_id, radar_id),
            )
            crow = cur.fetchone()
            mode = (
                str(self.mt_store._row_dict(crow).get("delivery_route_mode") or "all_verified")
                if crow is not None
                else "all_verified"
            )
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT target_id FROM tenant_radar_delivery_routes
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY created_at ASC, target_id ASC
                    """
                ),
                (tenant_id, radar_id),
            )
            routed_ids = [str(self.mt_store._row_dict(r)["target_id"]) for r in cur.fetchall()]
            cur.execute(
                self.mt_store._ph(
                    "SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? ORDER BY created_at DESC"
                ),
                (tenant_id,),
            )
            routed_set = set(routed_ids)
            targets = []
            for r in cur.fetchall():
                pub = self._fmt_target_public(self.mt_store._row_dict(r))
                pub["routed"] = True if mode == "all_verified" else (pub["target_id"] in routed_set)
                targets.append(pub)
        return {
            "radar_id": radar_id,
            "mode": mode,
            "target_ids": routed_ids if mode == "selected_targets" else [],
            "targets": targets,
        }

    def set_radar_delivery_routes(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        mode: str,
        target_ids: list[str],
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically update per-radar delivery route mode + bindings, and cancel stale unbound outbox rows.

        Locks the radar config row on PostgreSQL (`FOR UPDATE`) to serialize route changes against
        worker pre-send authorization checks, and reports any already in-flight `sending` outbox rows
        whose external HTTP dispatch cannot be recalled once on the wire.
        """
        clean_mode = (mode or "").strip()
        if clean_mode not in {"all_verified", "selected_targets"}:
            raise ValueError(f"Unsupported delivery_route_mode: {mode}")
        clean_ids = list(dict.fromkeys(str(t).strip() for t in (target_ids or []) if str(t).strip()))
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()
        cancelled_outbox = 0
        in_flight_sending = 0

        with self.mt_store._tx(tenant_id) as cur:
            lock_suffix = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(f"SELECT 1 FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?{lock_suffix}"),
                (tenant_id, radar_id),
            )
            if cur.fetchone() is None:
                raise KeyError("Radar not found")

            if clean_mode == "selected_targets" and clean_ids:
                placeholders = ", ".join(["?"] * len(clean_ids))
                cur.execute(
                    self.mt_store._ph(
                        f"SELECT target_id FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id IN ({placeholders})"
                    ),
                    (tenant_id, *clean_ids),
                )
                found = {str(self.mt_store._row_dict(r)["target_id"]) for r in cur.fetchall()}
                missing = [tid for tid in clean_ids if tid not in found]
                if missing:
                    raise ValueError(f"Unknown or inaccessible delivery target_id(s): {', '.join(missing[:5])}")

            # Ensure tenant_market_configs row exists & atomically lock/persist delivery_route_mode
            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO tenant_market_configs (
                        tenant_id, radar_id, enabled, scope, custom_symbols_json, brief_symbols_json,
                        delivery_route_mode, config_version, updated_at
                    ) VALUES (?, ?, ?, 'all_domestic', '[]', '[]', ?, 1, ?)
                    ON CONFLICT (tenant_id, radar_id) DO UPDATE SET
                        delivery_route_mode = excluded.delivery_route_mode,
                        config_version = tenant_market_configs.config_version + 1,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    tenant_id,
                    radar_id,
                    False if self.mt_store.backend == "postgres" else 0,
                    clean_mode,
                    now_iso,
                ),
            )

            cur.execute(
                self.mt_store._ph(
                    "DELETE FROM tenant_radar_delivery_routes WHERE tenant_id = ? AND radar_id = ?"
                ),
                (tenant_id, radar_id),
            )
            if clean_mode == "selected_targets":
                for tid in clean_ids:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            INSERT INTO tenant_radar_delivery_routes (tenant_id, radar_id, target_id, created_at)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT (tenant_id, radar_id, target_id) DO NOTHING
                            """
                        ),
                        (tenant_id, radar_id, tid, now_iso),
                    )
                if clean_ids:
                    placeholders = ", ".join(["?"] * len(clean_ids))
                    cur.execute(
                        self.mt_store._ph(
                            f"""
                            UPDATE tenant_delivery_outbox
                            SET status = 'cancelled', last_error = 'target_unbound_from_radar', updated_at = ?
                            WHERE tenant_id = ? AND radar_id = ?
                              AND status IN ('pending', 'retryable_failed')
                              AND target_id NOT IN ({placeholders})
                            """
                        ),
                        (now_iso, tenant_id, radar_id, *clean_ids),
                    )
                    cancelled_outbox = int(cur.rowcount or 0)
                    cur.execute(
                        self.mt_store._ph(
                            f"""
                            SELECT COUNT(*) AS cnt FROM tenant_delivery_outbox
                            WHERE tenant_id = ? AND radar_id = ?
                              AND status = 'sending'
                              AND target_id NOT IN ({placeholders})
                            """
                        ),
                        (tenant_id, radar_id, *clean_ids),
                    )
                    in_flight_sending = int((self.mt_store._row_dict(cur.fetchone()) or {}).get("cnt") or 0)
                else:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_delivery_outbox
                            SET status = 'cancelled', last_error = 'target_unbound_from_radar', updated_at = ?
                            WHERE tenant_id = ? AND radar_id = ?
                              AND status IN ('pending', 'retryable_failed')
                            """
                        ),
                        (now_iso, tenant_id, radar_id),
                    )
                    cancelled_outbox = int(cur.rowcount or 0)
                    cur.execute(
                        self.mt_store._ph(
                            """
                            SELECT COUNT(*) AS cnt FROM tenant_delivery_outbox
                            WHERE tenant_id = ? AND radar_id = ?
                              AND status = 'sending'
                            """
                        ),
                        (tenant_id, radar_id),
                    )
                    in_flight_sending = int((self.mt_store._row_dict(cur.fetchone()) or {}).get("cnt") or 0)

        dto = self.get_radar_delivery_routes(tenant_id, radar_id)
        dto["cancelled_outbox"] = cancelled_outbox
        dto["in_flight_sending"] = in_flight_sending
        return dto

    def list_commodities_sublibraries_summary(self, tenant_id: str) -> list[dict[str, Any]]:
        """List all active commodities-fundamentals sub-libraries with their config, delivery routes & latest report date."""
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT radar_id, name, intent_text, status, created_at, updated_at
                    FROM tenant_radars
                    WHERE tenant_id = ? AND starter_pack_id = 'commodities-fundamentals' AND status = 'active'
                    ORDER BY updated_at DESC
                    """
                ),
                (tenant_id,),
            )
            radars = [self.mt_store._row_dict(r) for r in cur.fetchall()]
            if not radars:
                return []

            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_market_configs WHERE tenant_id = ?"),
                (tenant_id,),
            )
            cfg_by_radar = {
                str(self.mt_store._row_dict(r)["radar_id"]): self._fmt_config(self.mt_store._row_dict(r))
                for r in cur.fetchall()
            }

            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ?"),
                (tenant_id,),
            )
            tgt_by_id = {
                str(self.mt_store._row_dict(r)["target_id"]): self._fmt_target_public(self.mt_store._row_dict(r))
                for r in cur.fetchall()
            }

            cur.execute(
                self.mt_store._ph(
                    "SELECT radar_id, target_id FROM tenant_radar_delivery_routes WHERE tenant_id = ? ORDER BY created_at ASC"
                ),
                (tenant_id,),
            )
            routes_by_radar: dict[str, list[str]] = {}
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                routes_by_radar.setdefault(str(d["radar_id"]), []).append(str(d["target_id"]))

            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT radar_id, MAX(trade_date) AS latest_trade_date
                    FROM tenant_market_reports
                    WHERE tenant_id = ?
                    GROUP BY radar_id
                    """
                ),
                (tenant_id,),
            )
            latest_by_radar = {
                str(self.mt_store._row_dict(r)["radar_id"]): str(self.mt_store._row_dict(r).get("latest_trade_date") or "")[:10]
                for r in cur.fetchall()
            }

        out: list[dict[str, Any]] = []
        for rd in radars:
            rid = str(rd["radar_id"])
            cfg = cfg_by_radar.get(rid)
            mode = str((cfg or {}).get("delivery_route_mode") or "all_verified")
            r_tids = routes_by_radar.get(rid, [])
            if mode == "selected_targets":
                bound_targets = [tgt_by_id[tid] for tid in r_tids if tid in tgt_by_id]
            else:
                bound_targets = [t for t in tgt_by_id.values() if t["enabled"] and t["verified"]]
            scope = str((cfg or {}).get("scope") or "all_domestic")
            sym_count = (
                len((cfg or {}).get("custom_symbols") or [])
                if scope == "custom"
                else (len(DEFAULT_14_SYMBOLS) if scope == "watchlist_14" else len(ALL_DOMESTIC_SYMBOLS))
            )
            out.append(
                {
                    "radar_id": rid,
                    "name": str(rd["name"]),
                    "intent_text": str(rd.get("intent_text") or ""),
                    "status": str(rd["status"]),
                    "enabled_schedule": bool((cfg or {}).get("enabled")),
                    "scope": scope,
                    "symbol_count": sym_count,
                    "ma_window": int((cfg or {}).get("ma_window") or 20),
                    "short_weight": float((cfg or {}).get("short_weight") or 0.25),
                    "medium_weight": float((cfg or {}).get("medium_weight") or 0.45),
                    "long_weight": float((cfg or {}).get("long_weight") or 0.30),
                    "next_run_at": str((cfg or {}).get("next_run_at") or ""),
                    "delivery_route_mode": mode,
                    "routed_target_ids": r_tids if mode == "selected_targets" else [],
                    "routed_targets": bound_targets,
                    "latest_report_trade_date": latest_by_radar.get(rid, ""),
                    "updated_at": str(rd.get("updated_at") or ""),
                }
            )
        return out

    def list_all_radars_routing_summary(self, tenant_id: str) -> list[dict[str, Any]]:
        """List ALL active radars across ALL domains with schedules, per-radar delivery routes & latest briefing/market report."""
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT radar_id, name, starter_pack_id, intent_text, perspective, status, created_at, updated_at
                    FROM tenant_radars
                    WHERE tenant_id = ? AND status = 'active'
                    ORDER BY updated_at DESC, created_at DESC
                    """
                ),
                (tenant_id,),
            )
            radars = [self.mt_store._row_dict(r) for r in cur.fetchall()]
            if not radars:
                return []

            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_market_configs WHERE tenant_id = ?"),
                (tenant_id,),
            )
            cfg_by_radar = {
                str(self.mt_store._row_dict(r)["radar_id"]): self._fmt_config(self.mt_store._row_dict(r))
                for r in cur.fetchall()
            }

            cur.execute(
                self.mt_store._ph(
                    "SELECT radar_id, kind, enabled, run_hour, run_weekday, timezone, next_run_at FROM tenant_briefing_schedules WHERE tenant_id = ?"
                ),
                (tenant_id,),
            )
            sched_by_radar: dict[str, dict[str, dict[str, Any]]] = {}
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                sched_by_radar.setdefault(str(d["radar_id"]), {})[str(d["kind"])] = d

            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ?"),
                (tenant_id,),
            )
            tgt_by_id = {
                str(self.mt_store._row_dict(r)["target_id"]): self._fmt_target_public(self.mt_store._row_dict(r))
                for r in cur.fetchall()
            }

            cur.execute(
                self.mt_store._ph(
                    "SELECT radar_id, target_id FROM tenant_radar_delivery_routes WHERE tenant_id = ? ORDER BY created_at ASC"
                ),
                (tenant_id,),
            )
            routes_by_radar: dict[str, list[str]] = {}
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                routes_by_radar.setdefault(str(d["radar_id"]), []).append(str(d["target_id"]))

            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT radar_id, briefing_id, kind, window_key, status, title, created_at
                    FROM tenant_briefings
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC, briefing_id DESC
                    """
                ),
                (tenant_id,),
            )
            latest_briefing_by_radar: dict[str, dict[str, Any]] = {}
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                rid = str(d["radar_id"])
                if rid not in latest_briefing_by_radar:
                    latest_briefing_by_radar[rid] = d

            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT radar_id, MAX(trade_date) AS latest_trade_date
                    FROM tenant_market_reports
                    WHERE tenant_id = ?
                    GROUP BY radar_id
                    """
                ),
                (tenant_id,),
            )
            latest_mkt_by_radar = {
                str(self.mt_store._row_dict(r)["radar_id"]): str(self.mt_store._row_dict(r).get("latest_trade_date") or "")[:10]
                for r in cur.fetchall()
            }

        out: list[dict[str, Any]] = []
        for rd in radars:
            rid = str(rd["radar_id"])
            pack_id = str(rd.get("starter_pack_id") or "custom")
            pack_spec = STARTER_PACKS.get(pack_id)
            pack_name_zh = pack_spec.name_zh if pack_spec is not None else "自定义方向"
            cfg = cfg_by_radar.get(rid)
            mode = str((cfg or {}).get("delivery_route_mode") or "all_verified")
            r_tids = routes_by_radar.get(rid, [])
            if mode == "selected_targets":
                bound_targets = [tgt_by_id[tid] for tid in r_tids if tid in tgt_by_id]
            else:
                bound_targets = [t for t in tgt_by_id.values() if t["enabled"] and t["verified"]]
            sc_map = sched_by_radar.get(rid, {})
            d_sc = sc_map.get("daily") or {}
            w_sc = sc_map.get("weekly") or {}
            lb = latest_briefing_by_radar.get(rid) or {}
            out.append(
                {
                    "radar_id": rid,
                    "name": str(rd["name"]),
                    "starter_pack_id": pack_id,
                    "pack_name_zh": pack_name_zh,
                    "intent_text": str(rd.get("intent_text") or ""),
                    "perspective": str(rd.get("perspective") or "engineering"),
                    "status": str(rd["status"]),
                    "daily_schedule_enabled": bool(d_sc.get("enabled")),
                    "daily_run_hour": int(d_sc.get("run_hour") if d_sc.get("run_hour") is not None else 8),
                    "weekly_schedule_enabled": bool(w_sc.get("enabled")),
                    "market_schedule_enabled": bool((cfg or {}).get("enabled")) if pack_id == "commodities-fundamentals" else False,
                    "delivery_route_mode": mode,
                    "routed_target_ids": r_tids if mode == "selected_targets" else [],
                    "routed_targets": bound_targets,
                    "latest_briefing_id": str(lb.get("briefing_id") or ""),
                    "latest_briefing_title": str(lb.get("title") or ""),
                    "latest_briefing_status": str(lb.get("status") or ""),
                    "latest_briefing_kind": str(lb.get("kind") or ""),
                    "latest_briefing_window_key": str(lb.get("window_key") or ""),
                    "latest_briefing_at": str(lb.get("created_at") or ""),
                    "latest_market_report_date": latest_mkt_by_radar.get(rid, ""),
                    "updated_at": str(rd.get("updated_at") or ""),
                }
            )
        return out

    def list_routed_verified_targets_for_radar(self, tenant_id: str, radar_id: str) -> list[dict[str, Any]]:
        """Return enabled, verified, non-suppressed targets currently routed to `radar_id`."""
        verified_cond = (
            "t.verified_at IS NOT NULL"
            if self.mt_store.backend == "postgres"
            else "t.verified_at IS NOT NULL AND t.verified_at != ''"
        )
        en_val: Any = True if self.mt_store.backend == "postgres" else 1
        with self.mt_store._tx(tenant_id) as cur:
            share_lock = " FOR SHARE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?{share_lock}"
                ),
                (tenant_id, radar_id),
            )
            mc_row = cur.fetchone()
            route_mode = (
                str(self.mt_store._row_dict(mc_row).get("delivery_route_mode") or "all_verified")
                if mc_row is not None
                else "all_verified"
            )
            if route_mode == "selected_targets":
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT t.target_id, t.channel, t.label, t.destination_masked
                        FROM tenant_delivery_targets AS t
                        JOIN tenant_radar_delivery_routes AS r
                          ON r.tenant_id = t.tenant_id
                         AND r.radar_id = ?
                         AND r.target_id = t.target_id
                        WHERE t.tenant_id = ?
                          AND t.enabled = ?
                          AND {verified_cond}
                          AND NOT EXISTS (
                              SELECT 1 FROM tenant_delivery_suppressions AS s
                              WHERE s.tenant_id = t.tenant_id
                                AND s.channel = t.channel
                                AND s.destination_hash = t.destination_hash
                          )
                        ORDER BY r.created_at ASC, t.target_id ASC
                        """
                    ),
                    (radar_id, tenant_id, en_val),
                )
            else:
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT t.target_id, t.channel, t.label, t.destination_masked
                        FROM tenant_delivery_targets AS t
                        WHERE t.tenant_id = ?
                          AND t.enabled = ?
                          AND {verified_cond}
                          AND NOT EXISTS (
                              SELECT 1 FROM tenant_delivery_suppressions AS s
                              WHERE s.tenant_id = t.tenant_id
                                AND s.channel = t.channel
                                AND s.destination_hash = t.destination_hash
                          )
                        ORDER BY t.created_at ASC, t.target_id ASC
                        """
                    ),
                    (tenant_id, en_val),
                )
            return [self.mt_store._row_dict(r) for r in cur.fetchall()]

    def claim_briefing_delivery_target(
        self,
        tenant_id: str,
        *,
        radar_id: str,
        briefing_id: str,
        target_id: str,
        retry_failed: bool = False,
        lease_seconds: int = 90,
        max_attempts: int = 3,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically re-check live route/target/suppression and claim `(tenant_id, briefing_id, target_id)` at-most-once.

        Crash-safety & retry invariants (mirroring H4 Outbox discipline):
        - Fresh insert acquires a bounded `lease_expires_at` + unique `attempt_id` + `fencing_token = 1`.
        - An expired `sending` lease transitions strictly to `unknown_outcome` with `fencing_token + 1`
          (NEVER blindly resends an ambiguous in-flight external webhook/email!).
        - `retryable_failed` may only retry when `retry_failed=True`, `attempt_count < max_attempts`,
          and `next_attempt_at <= now_utc` via atomic CAS on `(status, fencing_token)`.
        """
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()
        lease_exp = (ref_now + timedelta(seconds=max(15, int(lease_seconds)))).isoformat()
        eff_max_attempts = max(1, min(int(max_attempts), 10))

        with self.mt_store._tx(tenant_id) as cur:
            share_lock = " FOR SHARE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?{share_lock}"
                ),
                (tenant_id, radar_id),
            )
            mc_row = cur.fetchone()
            route_mode = (
                str(self.mt_store._row_dict(mc_row).get("delivery_route_mode") or "all_verified")
                if mc_row is not None
                else "all_verified"
            )
            if route_mode == "selected_targets":
                cur.execute(
                    self.mt_store._ph(
                        """
                        SELECT 1 FROM tenant_radar_delivery_routes
                        WHERE tenant_id = ? AND radar_id = ? AND target_id = ?
                        """
                    ),
                    (tenant_id, radar_id, target_id),
                )
                if cur.fetchone() is None:
                    return {"claimed": False, "reason": "target_unbound_from_radar"}

            cur.execute(
                self.mt_store._ph(
                    f"SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?{share_lock}"
                ),
                (tenant_id, target_id),
            )
            t_row = cur.fetchone()
            if t_row is None:
                return {"claimed": False, "reason": "target_missing"}
            td = self.mt_store._row_dict(t_row)
            if not bool(td.get("enabled")) or not td.get("verified_at"):
                return {"claimed": False, "reason": "target_disabled_or_unverified"}

            channel = str(td["channel"])
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT 1 FROM tenant_delivery_suppressions
                    WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                    """
                ),
                (tenant_id, channel, str(td["destination_hash"])),
            )
            if cur.fetchone() is not None:
                return {"claimed": False, "reason": "target_suppressed"}

            delivery_id = "bdlv_" + secrets.token_hex(8)
            first_attempt_id = "batt_" + secrets.token_hex(8)
            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO tenant_briefing_deliveries (
                        tenant_id, delivery_id, radar_id, briefing_id, target_id,
                        channel, status, attempt_id, fencing_token, attempt_count,
                        max_attempts, lease_expires_at, next_attempt_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'sending', ?, 1, 1, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, briefing_id, target_id) DO NOTHING
                    """
                ),
                (
                    tenant_id,
                    delivery_id,
                    radar_id,
                    briefing_id,
                    target_id,
                    channel,
                    first_attempt_id,
                    eff_max_attempts,
                    lease_exp,
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )
            if cur.rowcount:
                return {
                    "claimed": True,
                    "delivery_id": delivery_id,
                    "attempt_id": first_attempt_id,
                    "fencing_token": 1,
                    "attempt_count": 1,
                    "channel": channel,
                    "secret_ciphertext": str(td["secret_ciphertext"]),
                    "destination_masked": str(td.get("destination_masked") or ""),
                    "label": str(td.get("label") or ""),
                }

            lock_upd = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"""
                    SELECT delivery_id, status, attempt_id, fencing_token, attempt_count,
                           max_attempts, lease_expires_at, next_attempt_at
                    FROM tenant_briefing_deliveries
                    WHERE tenant_id = ? AND briefing_id = ? AND target_id = ?{lock_upd}
                    """
                ),
                (tenant_id, briefing_id, target_id),
            )
            ex_row = cur.fetchone()
            ex = self.mt_store._row_dict(ex_row) if ex_row is not None else {}
            ex_status = str(ex.get("status") or "")
            ex_id = str(ex.get("delivery_id") or "")
            ex_tok = int(ex.get("fencing_token") or 0)
            ex_att_id = str(ex.get("attempt_id") or "")
            ex_cnt = int(ex.get("attempt_count") or 0)
            ex_max = int(ex.get("max_attempts") or eff_max_attempts)

            # Crash-safe recovery (H4): expired or missing-lease `sending` -> strictly `unknown_outcome` + fencing_token + 1 (NEVER resend!)
            if ex_id and ex_status == "sending":
                lease_dt = _parse_iso_dt(ex.get("lease_expires_at"))
                if lease_dt is None or lease_dt <= ref_now:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_briefing_deliveries
                            SET status = 'unknown_outcome',
                                fencing_token = fencing_token + 1,
                                lease_expires_at = ?,
                                last_error = ?,
                                updated_at = ?
                            WHERE tenant_id = ? AND delivery_id = ?
                              AND status = 'sending' AND attempt_id = ? AND fencing_token = ?
                            """
                        ),
                        (
                            _iso_or_none(self.mt_store, ""),
                            "legacy_sending_without_lease" if lease_dt is None else "worker_lease_expired_in_flight",
                            now_iso,
                            tenant_id,
                            ex_id,
                            ex_att_id,
                            ex_tok,
                        ),
                    )
                    if cur.rowcount:
                        return {"claimed": False, "reason": "recovered_unknown", "existing_status": "unknown_outcome"}
                return {"claimed": False, "reason": "already_in_flight", "existing_status": "sending"}

            # Bounded retry with exponential backoff on `retryable_failed` ONLY
            if retry_failed and ex_id and ex_status == "retryable_failed":
                if ex_cnt >= ex_max:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_briefing_deliveries
                            SET status = 'terminal_failed', last_error = 'max_attempts_exhausted', updated_at = ?
                            WHERE tenant_id = ? AND delivery_id = ? AND status = 'retryable_failed' AND fencing_token = ?
                            """
                        ),
                        (now_iso, tenant_id, ex_id, ex_tok),
                    )
                    return {"claimed": False, "reason": "retry_exhausted", "existing_status": "terminal_failed"}

                next_dt = _parse_iso_dt(ex.get("next_attempt_at"))
                if next_dt is not None and next_dt > ref_now:
                    return {
                        "claimed": False,
                        "reason": "retry_backoff_active",
                        "existing_status": "retryable_failed",
                        "next_attempt_at": next_dt.isoformat(),
                    }

                new_tok = ex_tok + 1
                new_att_id = "batt_" + secrets.token_hex(8)
                new_cnt = ex_cnt + 1
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_briefing_deliveries
                        SET status = 'sending',
                            attempt_id = ?,
                            fencing_token = ?,
                            attempt_count = ?,
                            lease_expires_at = ?,
                            last_error = '',
                            updated_at = ?
                        WHERE tenant_id = ? AND delivery_id = ?
                          AND status = 'retryable_failed' AND fencing_token = ? AND attempt_count < max_attempts
                        """
                    ),
                    (new_att_id, new_tok, new_cnt, lease_exp, now_iso, tenant_id, ex_id, ex_tok),
                )
                if cur.rowcount:
                    return {
                        "claimed": True,
                        "delivery_id": ex_id,
                        "attempt_id": new_att_id,
                        "fencing_token": new_tok,
                        "attempt_count": new_cnt,
                        "channel": channel,
                        "secret_ciphertext": str(td["secret_ciphertext"]),
                        "destination_masked": str(td.get("destination_masked") or ""),
                        "label": str(td.get("label") or ""),
                    }
            return {"claimed": False, "reason": "already_attempted", "existing_status": ex_status}

    def settle_briefing_delivery(
        self,
        tenant_id: str,
        delivery_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        outcome: str,
        provider_msg_id: str = "",
        error_code: str = "",
        base_retry_delay_seconds: int = 60,
        now_utc: datetime | None = None,
    ) -> bool:
        """Atomically settle a `sending` briefing delivery guarded by `(attempt_id, fencing_token)` AND unexpired lease."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()
        lease_valid_cond = (
            "lease_expires_at IS NOT NULL AND lease_expires_at > ?"
            if self.mt_store.backend == "postgres"
            else "lease_expires_at != '' AND lease_expires_at > ?"
        )
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    f"""
                    SELECT attempt_count, max_attempts FROM tenant_briefing_deliveries
                    WHERE tenant_id = ? AND delivery_id = ? AND status = 'sending'
                      AND attempt_id = ? AND fencing_token = ?
                      AND {lease_valid_cond}
                    """
                ),
                (tenant_id, delivery_id, attempt_id, int(fencing_token), now_iso),
            )
            row = cur.fetchone()
            if row is None:
                return False
            d = self.mt_store._row_dict(row)
            att_cnt = int(d.get("attempt_count") or 1)
            max_att = int(d.get("max_attempts") or 3)

            eff_status = outcome[:40]
            sent_at = now_iso if eff_status in {"accepted", "delivered"} else ""
            next_at = now_iso
            if eff_status == "retryable_failed":
                if att_cnt >= max_att:
                    eff_status = "terminal_failed"
                else:
                    backoff = min(600, max(15, int(base_retry_delay_seconds)) * (2 ** max(0, att_cnt - 1)))
                    next_at = (ref_now + timedelta(seconds=backoff)).isoformat()

            cur.execute(
                self.mt_store._ph(
                    f"""
                    UPDATE tenant_briefing_deliveries
                    SET status = ?, provider_msg_id = ?, last_error = ?,
                        next_attempt_at = ?, lease_expires_at = ?, sent_at = ?, updated_at = ?
                    WHERE tenant_id = ? AND delivery_id = ? AND status = 'sending'
                      AND attempt_id = ? AND fencing_token = ?
                      AND {lease_valid_cond}
                    """
                ),
                (
                    eff_status,
                    (provider_msg_id or "")[:120],
                    (error_code or "")[:240],
                    next_at,
                    _iso_or_none(self.mt_store, ""),
                    _iso_or_none(self.mt_store, sent_at),
                    now_iso,
                    tenant_id,
                    delivery_id,
                    attempt_id,
                    int(fencing_token),
                    now_iso,
                ),
            )
            return bool(cur.rowcount)

    def list_due_briefing_deliveries(
        self,
        *,
        limit: int = 200,
        now_iso: str | None = None,
    ) -> list[dict[str, str]]:
        """Discover `(tenant_id, radar_id, briefing_id)` tuples with due retries or expired `sending` leases."""
        ref_iso = now_iso or utc_now()
        with self.mt_store._tx() as cur:
            if self.mt_store.backend == "postgres":
                cur.execute(
                    "SELECT tenant_id, radar_id, briefing_id FROM argus_internal.list_due_briefing_deliveries(%s)",
                    (int(limit),),
                )
            else:
                cur.execute(
                    """
                    SELECT DISTINCT tenant_id, radar_id, briefing_id
                    FROM tenant_briefing_deliveries
                    WHERE (status = 'retryable_failed' AND attempt_count < max_attempts AND (next_attempt_at = '' OR next_attempt_at <= ?))
                       OR (status = 'sending' AND (lease_expires_at IS NULL OR lease_expires_at = '' OR lease_expires_at <= ?))
                    ORDER BY tenant_id ASC, radar_id ASC, briefing_id ASC
                    LIMIT ?
                    """,
                    (ref_iso, ref_iso, max(1, min(int(limit), 500))),
                )
            return [
                {
                    "tenant_id": str(self.mt_store._row_dict(r)["tenant_id"]),
                    "radar_id": str(self.mt_store._row_dict(r)["radar_id"]),
                    "briefing_id": str(self.mt_store._row_dict(r)["briefing_id"]),
                }
                for r in cur.fetchall()
            ]

    def release_quota_reservation(self, tenant_id: str, reservation_id: str) -> bool:
        """Compensating release for a quota reservation when draft creation/activation fails."""
        if not reservation_id:
            return False
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    "DELETE FROM tenant_quota_reservations WHERE tenant_id = ? AND reservation_id = ?"
                ),
                (tenant_id, reservation_id),
            )
            return bool(cur.rowcount)

    def list_briefing_deliveries(
        self,
        tenant_id: str,
        radar_id: str,
        briefing_id: str,
    ) -> list[dict[str, Any]]:
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT delivery_id, radar_id, briefing_id, target_id, channel,
                           status, attempt_count, max_attempts, fencing_token,
                           next_attempt_at, lease_expires_at,
                           provider_msg_id, last_error, created_at, updated_at, sent_at
                    FROM tenant_briefing_deliveries
                    WHERE tenant_id = ? AND radar_id = ? AND briefing_id = ?
                    ORDER BY created_at ASC
                    """
                ),
                (tenant_id, radar_id, briefing_id),
            )
            return [self.mt_store._row_dict(r) for r in cur.fetchall()]

    def issue_target_verification_code(
        self,
        tenant_id: str,
        target_id: str,
        *,
        cipher: TenantKeyCipher,
        server_secret: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Issue a 6-digit single-use keyed-hash verification code enforcing cooldown & daily cap."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        today_str = ref_now.astimezone(_SHANGHAI_TZ).date().isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            lock_suffix = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?{lock_suffix}"
                ),
                (tenant_id, target_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError("Delivery target not found")
            d = self.mt_store._row_dict(row)

            last_sent = _parse_iso_dt(d.get("verify_sent_at"))
            if last_sent is not None and (ref_now - last_sent).total_seconds() < VERIFY_RESEND_COOLDOWN_SECONDS:
                raise QuotaExceededError(
                    f"Verification resend cooldown active ({VERIFY_RESEND_COOLDOWN_SECONDS}s)"
                )

            prev_date = str(d.get("verify_daily_date") or "")[:10]
            daily_cnt = int(d.get("verify_daily_count") or 0) if prev_date == today_str else 0
            if daily_cnt >= VERIFY_MAX_DAILY_PER_EMAIL:
                raise QuotaExceededError(
                    f"Daily verification code limit reached ({VERIFY_MAX_DAILY_PER_EMAIL}/day)"
                )

            code = generate_email_verify_code()
            code_hash = hash_verify_code(
                tenant_id, target_id, str(d["destination_hash"]), code, server_secret=server_secret
            )
            exp_iso = (ref_now + timedelta(seconds=VERIFY_CODE_TTL_SECONDS)).isoformat()
            now_iso = ref_now.isoformat()
            plaintext_dest = decrypt_delivery_destination(
                cipher, tenant_id, target_id, str(d["channel"]), str(d["secret_ciphertext"])
            )

            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_delivery_targets
                    SET verify_code_hash = ?, verify_expires_at = ?, verify_attempts = 0,
                        verify_sent_at = ?, verify_daily_count = ?, verify_daily_date = ?, updated_at = ?
                    WHERE tenant_id = ? AND target_id = ?
                    """
                ),
                (
                    code_hash,
                    exp_iso,
                    now_iso,
                    daily_cnt + 1,
                    today_str,
                    now_iso,
                    tenant_id,
                    target_id,
                ),
            )
            return {
                "target_id": target_id,
                "channel": str(d["channel"]),
                "destination": plaintext_dest,
                "destination_masked": str(d["destination_masked"]),
                "code": code,
                "expires_at": exp_iso,
            }

    def confirm_target_verification_code(
        self,
        tenant_id: str,
        target_id: str,
        candidate_code: str,
        *,
        server_secret: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify 6-digit code (max 5 attempts, 10m TTL, single-use) and mark target verified.

        Commits failed-attempt counter increments BEFORE raising ValueError so transaction rollback
        never resets brute-force protection; enforces PG row-lock + CAS on (verify_code_hash, target_version).
        """
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()
        verify_err: str | None = None
        verified_dto: dict[str, Any] | None = None

        with self.mt_store._tx(tenant_id) as cur:
            lock_suffix = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?{lock_suffix}"
                ),
                (tenant_id, target_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError("Delivery target not found")
            d = self.mt_store._row_dict(row)

            code_hash = str(d.get("verify_code_hash") or "")
            t_ver = int(d.get("target_version") or 1)
            exp_dt = _parse_iso_dt(d.get("verify_expires_at"))
            attempts = int(d.get("verify_attempts") or 0)
            if not code_hash or exp_dt is None or ref_now > exp_dt:
                raise ValueError("Verification code expired or not issued")
            if attempts >= VERIFY_MAX_WRONG_ATTEMPTS:
                raise ValueError("Verification code locked after too many wrong attempts; request a new code")

            ok = verify_code_digest(
                code_hash,
                tenant_id,
                target_id,
                str(d["destination_hash"]),
                candidate_code,
                server_secret=server_secret,
            )
            if not ok:
                new_attempts = attempts + 1
                wipe = "" if new_attempts >= VERIFY_MAX_WRONG_ATTEMPTS else code_hash
                exp_val = _iso_or_none(self.mt_store, "") if new_attempts >= VERIFY_MAX_WRONG_ATTEMPTS else d.get("verify_expires_at")
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_delivery_targets
                        SET verify_attempts = ?, verify_code_hash = ?, verify_expires_at = ?, updated_at = ?
                        WHERE tenant_id = ? AND target_id = ?
                          AND verify_code_hash = ? AND target_version = ?
                        """
                    ),
                    (new_attempts, wipe, exp_val, now_iso, tenant_id, target_id, code_hash, t_ver),
                )
                verify_err = (
                    "Verification code locked after too many wrong attempts; request a new code"
                    if new_attempts >= VERIFY_MAX_WRONG_ATTEMPTS
                    else "Invalid verification code"
                )
            else:
                # Valid! Atomically consume single-use hash (CAS on verify_code_hash & target_version), mark verified, lift suppression
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_delivery_targets
                        SET verified_at = ?, verify_code_hash = '', verify_expires_at = ?, verify_attempts = 0,
                            target_version = target_version + 1, updated_at = ?
                        WHERE tenant_id = ? AND target_id = ?
                          AND verify_code_hash = ? AND target_version = ?
                        """
                    ),
                    (now_iso, _iso_or_none(self.mt_store, ""), now_iso, tenant_id, target_id, code_hash, t_ver),
                )
                if not cur.rowcount:
                    verify_err = "Verification code expired or already used"
                else:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            DELETE FROM tenant_delivery_suppressions
                            WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                            """
                        ),
                        (tenant_id, str(d["channel"]), str(d["destination_hash"])),
                    )
                    cur.execute(
                        self.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?"),
                        (tenant_id, target_id),
                    )
                    verified_dto = self._fmt_target_public(self.mt_store._row_dict(cur.fetchone()))

        if verify_err is not None:
            raise ValueError(verify_err)
        assert verified_dto is not None
        return verified_dto

    def add_suppression_and_cancel_outbox(
        self,
        tenant_id: str,
        *,
        channel: str,
        destination: str,
        reason: str = "user_unsubscribed",
        server_secret: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Record permanent suppression, disable matching target, and cancel pending Outbox rows."""
        ch = channel.strip().lower()
        if ch == "email":
            norm_dest = normalize_and_validate_email(destination)
        elif ch == "wxpusher":
            norm_dest = normalize_and_validate_wxpusher_uid(destination)
        elif ch == "feishu":
            norm_dest = normalize_and_validate_feishu_hook_token(destination)
        else:
            raise ValueError(f"Unsupported delivery channel: {channel}")
        dest_hash = hash_destination(ch, norm_dest, server_secret=server_secret)
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO tenant_delivery_suppressions (tenant_id, channel, destination_hash, reason, suppressed_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, channel, destination_hash) DO UPDATE SET
                        reason = excluded.reason,
                        suppressed_at = excluded.suppressed_at
                    """
                ),
                (tenant_id, ch, dest_hash, (reason or "user_unsubscribed")[:120], now_iso),
            )
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT target_id FROM tenant_delivery_targets
                    WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                    """
                ),
                (tenant_id, ch, dest_hash),
            )
            t_row = cur.fetchone()
            cancelled = 0
            if t_row is not None:
                tid = str(self.mt_store._row_dict(t_row)["target_id"])
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_delivery_targets
                        SET enabled = ?, target_version = target_version + 1, updated_at = ?
                        WHERE tenant_id = ? AND target_id = ?
                        """
                    ),
                    (False if self.mt_store.backend == "postgres" else 0, now_iso, tenant_id, tid),
                )
                cur.execute(
                    self.mt_store._ph(
                        """
                        UPDATE tenant_delivery_outbox
                        SET status = 'cancelled', last_error = 'target_unsubscribed', updated_at = ?
                        WHERE tenant_id = ? AND target_id = ? AND status IN ('pending', 'retryable_failed')
                        """
                    ),
                    (now_iso, tenant_id, tid),
                )
                cancelled = int(cur.rowcount or 0)
        return {"suppressed": True, "channel": ch, "cancelled_outbox": cancelled}

    def check_and_record_test_push(
        self,
        tenant_id: str,
        target_id: str,
        *,
        cipher: TenantKeyCipher,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Enforce tenant-wide daily test-push cap (5/day), verified status, and non-suppression."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        today_str = ref_now.astimezone(_SHANGHAI_TZ).date().isoformat()
        now_iso = ref_now.isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT COALESCE(SUM(CASE WHEN test_daily_date = ? THEN test_daily_count ELSE 0 END), 0) AS used
                    FROM tenant_delivery_targets
                    WHERE tenant_id = ?
                    """
                ),
                (today_str, tenant_id),
            )
            used_today = int((self.mt_store._row_dict(cur.fetchone()) or {}).get("used") or 0)
            if used_today >= TEST_PUSH_MAX_DAILY_PER_TENANT:
                raise QuotaExceededError(
                    f"Daily test push limit reached ({TEST_PUSH_MAX_DAILY_PER_TENANT}/day)"
                )

            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?"),
                (tenant_id, target_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError("Delivery target not found")
            d = self.mt_store._row_dict(row)
            if not d.get("verified_at"):
                raise ValueError("Delivery target must be verified before sending test push")

            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT 1 FROM tenant_delivery_suppressions
                    WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                    """
                ),
                (tenant_id, str(d["channel"]), str(d["destination_hash"])),
            )
            if cur.fetchone() is not None:
                raise ValueError("Delivery target is suppressed / unsubscribed")

            prev_date = str(d.get("test_daily_date") or "")[:10]
            new_cnt = (int(d.get("test_daily_count") or 0) if prev_date == today_str else 0) + 1
            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_delivery_targets
                    SET test_daily_count = ?, test_daily_date = ?, updated_at = ?
                    WHERE tenant_id = ? AND target_id = ?
                    """
                ),
                (new_cnt, today_str, now_iso, tenant_id, target_id),
            )
            plaintext_dest = decrypt_delivery_destination(
                cipher, tenant_id, target_id, str(d["channel"]), str(d["secret_ciphertext"])
            )
            return {
                "target_id": target_id,
                "channel": str(d["channel"]),
                "destination": plaintext_dest,
                "destination_masked": str(d["destination_masked"]),
                "remaining_today": max(0, TEST_PUSH_MAX_DAILY_PER_TENANT - (used_today + 1)),
            }

    # ------------------------------------------------------------------
    # Layer-2 Atomic Report Archive + Outbox Enqueue & State Machine
    # ------------------------------------------------------------------

    def create_report_and_enqueue_outbox_atomic(
        self,
        *,
        tenant_id: str,
        radar_id: str,
        trade_date: str,
        report_kind: str,
        trigger_source: str,
        provider_id: str,
        snapshot_version: str,
        license_policy: CommercialLicensePolicy,
        audience: AudienceScopeKind,
        summary_payload: dict[str, Any],
        wechat_text: str,
        html_body: str,
        expected_config_guard: dict[str, Any] | None = None,
        enqueue_outbox: bool = True,
        allow_replace_on_config_change: bool = False,
        config_fingerprint: str = "",
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically verify active config lease (when guarded), persist/upsert report archive, AND optionally enqueue Outbox."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()
        exp_iso = (
            (ref_now + timedelta(days=int(license_policy.retention_days))).isoformat()
            if int(license_policy.retention_days) > 0
            else ""
        )
        eff_summary = dict(summary_payload)
        if config_fingerprint:
            eff_summary["config_fingerprint"] = config_fingerprint
        summary_json_str = json.dumps(eff_summary, ensure_ascii=False)
        pol_json_str = license_policy.model_dump_json()

        with self.mt_store._tx(tenant_id) as cur:
            # H2 guard: re-verify inside the SAME commit transaction that config wasn't disabled/modified or lease expired!
            if expected_config_guard is not None:
                lock_suffix = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT enabled, config_version, lease_owner, lease_fencing_token, lease_expires_at
                        FROM tenant_market_configs
                        WHERE tenant_id = ? AND radar_id = ?{lock_suffix}
                        """
                    ),
                    (tenant_id, radar_id),
                )
                crow = cur.fetchone()
                if crow is None:
                    return {"report_id": "", "replayed": False, "aborted_stale_lease": True, "enqueued_outbox_ids": []}
                cd = self.mt_store._row_dict(crow)
                lease_dt = _parse_iso_dt(cd.get("lease_expires_at"))
                guard_ok = (
                    bool(cd.get("enabled"))
                    and int(cd.get("config_version") or 0) == int(expected_config_guard["config_version"])
                    and str(cd.get("lease_owner") or "") == str(expected_config_guard["lease_owner"])
                    and int(cd.get("lease_fencing_token") or 0) == int(expected_config_guard["lease_fencing_token"])
                    and lease_dt is not None
                    and lease_dt > ref_now
                )
                if not guard_ok:
                    return {"report_id": "", "replayed": False, "aborted_stale_lease": True, "enqueued_outbox_ids": []}

            candidate_report_id = "mrpt_" + secrets.token_hex(8)
            cur.execute(
                self.mt_store._ph(
                    """
                    INSERT INTO tenant_market_reports (
                        tenant_id, report_id, radar_id, trade_date, report_kind, trigger_source,
                        provider_id, snapshot_version, license_class, license_version,
                        license_policy_json, status, summary_json, wechat_text, html_body,
                        expires_at, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready', ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, radar_id, trade_date, report_kind) DO NOTHING
                    """
                ),
                (
                    tenant_id,
                    candidate_report_id,
                    radar_id,
                    trade_date,
                    report_kind,
                    trigger_source,
                    provider_id,
                    snapshot_version,
                    license_policy.license_class,
                    int(license_policy.license_version),
                    pol_json_str,
                    summary_json_str,
                    wechat_text,
                    html_body,
                    _iso_or_none(self.mt_store, exp_iso),
                    now_iso,
                ),
            )
            updated_for_config = False
            if cur.rowcount:
                report_id = candidate_report_id
                replayed = False
            else:
                lock_suffix = " FOR UPDATE" if self.mt_store.backend == "postgres" else ""
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT report_id, summary_json FROM tenant_market_reports
                        WHERE tenant_id = ? AND radar_id = ? AND trade_date = ? AND report_kind = ?{lock_suffix}
                        """
                    ),
                    (tenant_id, radar_id, trade_date, report_kind),
                )
                ex_row = self.mt_store._row_dict(cur.fetchone())
                report_id = str(ex_row["report_id"])
                ex_fp = str(_jloads(ex_row.get("summary_json"), {}).get("config_fingerprint") or "")
                if allow_replace_on_config_change and config_fingerprint and ex_fp != config_fingerprint:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_market_reports
                            SET trigger_source = ?, provider_id = ?, snapshot_version = ?,
                                license_class = ?, license_version = ?, license_policy_json = ?,
                                status = 'ready', summary_json = ?, wechat_text = ?, html_body = ?,
                                expires_at = ?, created_at = ?
                            WHERE tenant_id = ? AND report_id = ?
                            """
                        ),
                        (
                            trigger_source,
                            provider_id,
                            snapshot_version,
                            license_policy.license_class,
                            int(license_policy.license_version),
                            pol_json_str,
                            summary_json_str,
                            wechat_text,
                            html_body,
                            _iso_or_none(self.mt_store, exp_iso),
                            now_iso,
                            tenant_id,
                            report_id,
                        ),
                    )
                    replayed = False
                    updated_for_config = True
                else:
                    replayed = True

            enqueued_outbox_ids: list[str] = []
            if enqueue_outbox:
                cur.execute(
                    self.mt_store._ph(
                        "SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?"
                    ),
                    (tenant_id, radar_id),
                )
                rm_row = cur.fetchone()
                route_mode = (
                    str(self.mt_store._row_dict(rm_row).get("delivery_route_mode") or "all_verified")
                    if rm_row is not None
                    else "all_verified"
                )
                # Enqueue ONLY enabled, verified, non-suppressed targets allowed by BOTH radar route & license!
                verified_cond = (
                    "t.verified_at IS NOT NULL"
                    if self.mt_store.backend == "postgres"
                    else "t.verified_at IS NOT NULL AND t.verified_at != ''"
                )
                if route_mode == "selected_targets":
                    cur.execute(
                        self.mt_store._ph(
                            f"""
                            SELECT t.target_id, t.channel, t.target_version, t.destination_hash
                            FROM tenant_delivery_targets AS t
                            JOIN tenant_radar_delivery_routes AS r
                              ON r.tenant_id = t.tenant_id
                             AND r.radar_id = ?
                             AND r.target_id = t.target_id
                            WHERE t.tenant_id = ?
                              AND t.enabled = ?
                              AND {verified_cond}
                              AND NOT EXISTS (
                                  SELECT 1 FROM tenant_delivery_suppressions AS s
                                  WHERE s.tenant_id = t.tenant_id
                                    AND s.channel = t.channel
                                    AND s.destination_hash = t.destination_hash
                              )
                            """
                        ),
                        (radar_id, tenant_id, True if self.mt_store.backend == "postgres" else 1),
                    )
                else:
                    cur.execute(
                        self.mt_store._ph(
                            f"""
                            SELECT t.target_id, t.channel, t.target_version, t.destination_hash
                            FROM tenant_delivery_targets AS t
                            WHERE t.tenant_id = ?
                              AND t.enabled = ?
                              AND {verified_cond}
                              AND NOT EXISTS (
                                  SELECT 1 FROM tenant_delivery_suppressions AS s
                                  WHERE s.tenant_id = t.tenant_id
                                    AND s.channel = t.channel
                                    AND s.destination_hash = t.destination_hash
                              )
                            """
                        ),
                        (tenant_id, True if self.mt_store.backend == "postgres" else 1),
                    )
                targets = [self.mt_store._row_dict(r) for r in cur.fetchall()]
                for t in targets:
                    ch = str(t["channel"])
                    if not license_policy.allows_commercial_action(
                        "deliver_external",
                        channel=ch,  # type: ignore[arg-type]
                        audience=audience,
                        now_utc=ref_now,
                    ):
                        continue
                    tid = str(t["target_id"])
                    t_ver = int(t["target_version"] or 1)
                    ob_id = "out_" + secrets.token_hex(8)
                    prov_idem = hashlib.sha256(
                        f"{tenant_id}|{report_id}|{tid}|{t_ver}".encode("utf-8")
                    ).hexdigest()[:40]
                    cur.execute(
                        self.mt_store._ph(
                            """
                            INSERT INTO tenant_delivery_outbox (
                                tenant_id, outbox_id, radar_id, report_id, target_id, trade_date,
                                target_version, channel, status, next_attempt_at,
                                provider_idempotency_key, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
                            ON CONFLICT (tenant_id, report_id, target_id) DO NOTHING
                            """
                        ),
                        (
                            tenant_id,
                            ob_id,
                            radar_id,
                            report_id,
                            tid,
                            trade_date,
                            t_ver,
                            ch,
                            now_iso,
                            prov_idem,
                            now_iso,
                            now_iso,
                        ),
                    )
                    if cur.rowcount:
                        enqueued_outbox_ids.append(ob_id)

        return {
            "report_id": report_id,
            "replayed": replayed,
            "updated_for_config": updated_for_config,
            "aborted_stale_lease": False,
            "enqueued_outbox_ids": enqueued_outbox_ids,
        }

    def list_reports(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        limit: int = 20,
        now_utc: datetime | None = None,
    ) -> list[dict[str, Any]]:
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT report_id, radar_id, trade_date, report_kind, trigger_source,
                           provider_id, snapshot_version, license_class, license_version,
                           status, expires_at, created_at
                    FROM tenant_market_reports
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY trade_date DESC, created_at DESC
                    LIMIT ?
                    """
                ),
                (tenant_id, radar_id, max(1, min(int(limit), 50))),
            )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self.mt_store._row_dict(r)
                exp_dt = _parse_iso_dt(d.get("expires_at"))
                if exp_dt is not None and ref_now > exp_dt:
                    continue
                out.append(
                    {
                        "report_id": str(d["report_id"]),
                        "radar_id": str(d["radar_id"]),
                        "trade_date": str(d["trade_date"])[:10],
                        "report_kind": str(d["report_kind"]),
                        "trigger_source": str(d["trigger_source"]),
                        "provider_id": str(d["provider_id"]),
                        "snapshot_version": str(d.get("snapshot_version") or ""),
                        "license_class": str(d["license_class"]),
                        "status": str(d["status"]),
                        "created_at": str(d["created_at"]),
                    }
                )
            return out

    def get_report(
        self,
        tenant_id: str,
        radar_id: str,
        report_id: str,
        *,
        live_provider_policy: CommercialLicensePolicy | None = None,
        audience: AudienceScopeKind = "public",
        now_utc: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Fetch archived report enforcing live retention & strict intersection of live + stored commercial licenses!"""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT * FROM tenant_market_reports
                    WHERE tenant_id = ? AND radar_id = ? AND report_id = ?
                    """
                ),
                (tenant_id, radar_id, report_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            d = self.mt_store._row_dict(row)

        if str(d.get("status") or "") == "license_blocked":
            raise PermissionError("Report is marked license_blocked")

        exp_dt = _parse_iso_dt(d.get("expires_at"))
        if exp_dt is not None and ref_now > exp_dt:
            raise PermissionError("Report has exceeded licensed retention window")

        # H1 fail-closed: missing live provider policy MUST block access (never fall back to stale stored policy!)
        if live_provider_policy is None:
            raise PermissionError("Live commercial license policy is unavailable or revoked")

        stored_policy_raw = _jloads(d.get("license_policy_json"), {})
        try:
            stored_policy = CommercialLicensePolicy(**stored_policy_raw)
        except Exception:
            stored_policy = CommercialLicensePolicy(license_class="denied")

        # Strict intersection: BOTH live policy AND stored capture-time policy must allow display/copy
        if not (
            live_provider_policy.allows_commercial_action("display_h5", audience=audience, now_utc=ref_now)
            and stored_policy.allows_commercial_action("display_h5", audience=audience, now_utc=ref_now)
        ):
            raise PermissionError("Report display blocked by live commercial license policy")

        allow_copy = bool(
            live_provider_policy.allows_commercial_action("copy_export", audience=audience, now_utc=ref_now)
            and stored_policy.allows_commercial_action("copy_export", audience=audience, now_utc=ref_now)
        )
        return {
            "report_id": str(d["report_id"]),
            "radar_id": str(d["radar_id"]),
            "trade_date": str(d["trade_date"])[:10],
            "report_kind": str(d["report_kind"]),
            "trigger_source": str(d["trigger_source"]),
            "provider_id": str(d["provider_id"]),
            "snapshot_version": str(d.get("snapshot_version") or ""),
            "license_class": live_provider_policy.license_class,
            "allow_copy_export": allow_copy,
            "status": str(d["status"]),
            "summary": _jloads(d.get("summary_json"), {}),
            # Enforce license boundary: omit copy-export WeChat text when copy_export is forbidden!
            "wechat_text": str(d.get("wechat_text") or "") if allow_copy else "",
            "html_body": str(d.get("html_body") or ""),
            "created_at": str(d["created_at"]),
        }

    def list_due_outbox(self, *, limit: int = 200, now_iso: str | None = None) -> list[dict[str, str]]:
        ref_iso = now_iso or utc_now()
        with self.mt_store._tx() as cur:
            if self.mt_store.backend == "postgres":
                cur.execute(
                    "SELECT tenant_id, outbox_id, status FROM argus_internal.list_due_delivery_outbox(%s)",
                    (int(limit),),
                )
            else:
                cur.execute(
                    """
                    SELECT tenant_id, outbox_id, status
                    FROM tenant_delivery_outbox
                    WHERE (status IN ('pending', 'retryable_failed') AND next_attempt_at <= ?)
                       OR (status = 'sending' AND lease_expires_at != '' AND lease_expires_at <= ?)
                    ORDER BY next_attempt_at ASC
                    LIMIT ?
                    """,
                    (ref_iso, ref_iso, int(limit)),
                )
            return [
                {
                    "tenant_id": str(self.mt_store._row_dict(r)["tenant_id"]),
                    "outbox_id": str(self.mt_store._row_dict(r)["outbox_id"]),
                    "status": str(self.mt_store._row_dict(r)["status"]),
                }
                for r in cur.fetchall()
            ]

    def list_due_outbox_for_tenant(
        self,
        tenant_id: str,
        *,
        report_id: str | None = None,
        limit: int = 50,
        now_iso: str | None = None,
    ) -> list[dict[str, str]]:
        """Least-privilege per-tenant due outbox lookup (runs strictly inside tenant RLS tx for argus_app)."""
        ref_iso = now_iso or utc_now()
        lease_cond = (
            "lease_expires_at IS NOT NULL AND lease_expires_at <= ?"
            if self.mt_store.backend == "postgres"
            else "lease_expires_at != '' AND lease_expires_at <= ?"
        )
        with self.mt_store._tx(tenant_id) as cur:
            if report_id:
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT tenant_id, outbox_id, status
                        FROM tenant_delivery_outbox
                        WHERE tenant_id = ? AND report_id = ?
                          AND (
                              (status IN ('pending', 'retryable_failed') AND next_attempt_at <= ?)
                              OR (status = 'sending' AND {lease_cond})
                          )
                        ORDER BY next_attempt_at ASC
                        LIMIT ?
                        """
                    ),
                    (tenant_id, report_id, ref_iso, ref_iso, max(1, min(int(limit), 200))),
                )
            else:
                cur.execute(
                    self.mt_store._ph(
                        f"""
                        SELECT tenant_id, outbox_id, status
                        FROM tenant_delivery_outbox
                        WHERE tenant_id = ?
                          AND (
                              (status IN ('pending', 'retryable_failed') AND next_attempt_at <= ?)
                              OR (status = 'sending' AND {lease_cond})
                          )
                        ORDER BY next_attempt_at ASC
                        LIMIT ?
                        """
                    ),
                    (tenant_id, ref_iso, ref_iso, max(1, min(int(limit), 200))),
                )
            return [
                {
                    "tenant_id": str(self.mt_store._row_dict(r)["tenant_id"]),
                    "outbox_id": str(self.mt_store._row_dict(r)["outbox_id"]),
                    "status": str(self.mt_store._row_dict(r)["status"]),
                }
                for r in cur.fetchall()
            ]

    def claim_or_recover_outbox_item(
        self,
        tenant_id: str,
        outbox_id: str,
        *,
        lease_seconds: int = 90,
        now_utc: datetime | None = None,
    ) -> dict[str, Any] | None:
        """Recover expired `sending` lease to `unknown_outcome` (NEVER resend!), else atomically claim."""
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph("SELECT * FROM tenant_delivery_outbox WHERE tenant_id = ? AND outbox_id = ?"),
                (tenant_id, outbox_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            d = self.mt_store._row_dict(row)
            st = str(d["status"])

            # Crash-safe recovery (H4): expired in-flight send -> strictly `unknown_outcome` + bump fencing_token!
            if st == "sending":
                lease_dt = _parse_iso_dt(d.get("lease_expires_at"))
                if lease_dt is not None and lease_dt <= ref_now:
                    prev_tok = int(d.get("fencing_token") or 0)
                    prev_att = str(d.get("attempt_id") or "")
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_delivery_outbox
                            SET status = 'unknown_outcome',
                                fencing_token = fencing_token + 1,
                                lease_expires_at = ?,
                                last_error = 'worker_lease_expired_in_flight',
                                updated_at = ?
                            WHERE tenant_id = ? AND outbox_id = ?
                              AND status = 'sending'
                              AND attempt_id = ?
                              AND fencing_token = ?
                            """
                        ),
                        (_iso_or_none(self.mt_store, ""), now_iso, tenant_id, outbox_id, prev_att, prev_tok),
                    )
                    if cur.rowcount:
                        return {"recovered": True, "outbox_id": outbox_id, "status": "unknown_outcome"}
                return None

            if st not in {"pending", "retryable_failed"}:
                return None
            next_dt = _parse_iso_dt(d.get("next_attempt_at"))
            if next_dt is not None and next_dt > ref_now:
                return None

            # Atomically enforce per-radar delivery route authorization BEFORE entering irreversible `sending` state!
            share_lock = " FOR SHARE" if self.mt_store.backend == "postgres" else ""
            cur.execute(
                self.mt_store._ph(
                    f"SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?{share_lock}"
                ),
                (tenant_id, str(d["radar_id"])),
            )
            mc_row = cur.fetchone()
            if mc_row is not None and str(self.mt_store._row_dict(mc_row).get("delivery_route_mode") or "") == "selected_targets":
                cur.execute(
                    self.mt_store._ph(
                        """
                        SELECT 1 FROM tenant_radar_delivery_routes
                        WHERE tenant_id = ? AND radar_id = ? AND target_id = ?
                        """
                    ),
                    (tenant_id, str(d["radar_id"]), str(d["target_id"])),
                )
                if cur.fetchone() is None:
                    cur.execute(
                        self.mt_store._ph(
                            """
                            UPDATE tenant_delivery_outbox
                            SET status = 'cancelled', last_error = 'target_unbound_from_radar', updated_at = ?
                            WHERE tenant_id = ? AND outbox_id = ? AND status = ? AND fencing_token = ?
                            """
                        ),
                        (now_iso, tenant_id, outbox_id, st, int(d.get("fencing_token") or 0)),
                    )
                    if cur.rowcount:
                        return {"cancelled": True, "outbox_id": outbox_id, "reason": "target_unbound_from_radar"}
                    return None

            new_token = int(d.get("fencing_token") or 0) + 1
            new_attempt_id = "att_" + secrets.token_hex(8)
            new_attempt_cnt = int(d.get("attempt_count") or 0) + 1
            lease_exp = (ref_now + timedelta(seconds=max(15, int(lease_seconds)))).isoformat()

            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_delivery_outbox
                    SET status = 'sending', attempt_id = ?, fencing_token = ?,
                        attempt_count = ?, lease_expires_at = ?, updated_at = ?
                    WHERE tenant_id = ? AND outbox_id = ? AND status = ? AND fencing_token = ?
                    """
                ),
                (
                    new_attempt_id,
                    new_token,
                    new_attempt_cnt,
                    lease_exp,
                    now_iso,
                    tenant_id,
                    outbox_id,
                    st,
                    int(d.get("fencing_token") or 0),
                ),
            )
            if not cur.rowcount:
                return None
            d["status"] = "sending"
            d["attempt_id"] = new_attempt_id
            d["fencing_token"] = new_token
            d["attempt_count"] = new_attempt_cnt
            d["lease_expires_at"] = lease_exp
            return d

    def settle_outbox_item(
        self,
        tenant_id: str,
        outbox_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        outcome: str,
        provider_msg_id: str = "",
        error_code: str = "",
        retry_delay_seconds: int = 300,
        now_utc: datetime | None = None,
    ) -> bool:
        ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
        now_iso = ref_now.isoformat()

        with self.mt_store._tx(tenant_id) as cur:
            # H4: strictly require status = 'sending' AND exact (attempt_id, fencing_token) so late workers NEVER overwrite unknown_outcome!
            cur.execute(
                self.mt_store._ph(
                    """
                    SELECT attempt_count, max_attempts FROM tenant_delivery_outbox
                    WHERE tenant_id = ? AND outbox_id = ? AND status = 'sending'
                      AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (tenant_id, outbox_id, attempt_id, int(fencing_token)),
            )
            row = cur.fetchone()
            if row is None:
                return False
            d = self.mt_store._row_dict(row)
            eff_status = outcome
            next_at = now_iso
            sent_at = ""
            if outcome in {"accepted", "delivered"}:
                sent_at = now_iso
            elif outcome == "retryable_failed":
                if int(d.get("attempt_count") or 0) >= int(d.get("max_attempts") or 3):
                    eff_status = "terminal_failed"
                else:
                    next_at = (ref_now + timedelta(seconds=max(30, int(retry_delay_seconds)))).isoformat()

            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_delivery_outbox
                    SET status = ?, provider_msg_id = ?, last_error = ?,
                        next_attempt_at = ?, lease_expires_at = ?, sent_at = ?, updated_at = ?
                    WHERE tenant_id = ? AND outbox_id = ? AND status = 'sending'
                      AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (
                    eff_status,
                    (provider_msg_id or "")[:120],
                    (error_code or "")[:240],
                    next_at,
                    _iso_or_none(self.mt_store, ""),
                    _iso_or_none(self.mt_store, sent_at),
                    now_iso,
                    tenant_id,
                    outbox_id,
                    attempt_id,
                    int(fencing_token),
                ),
            )
            return bool(cur.rowcount)

    def cancel_pending_outbox_for_license_revocation(
        self,
        tenant_id: str,
        *,
        provider_id: str,
        now_utc: datetime | None = None,
    ) -> int:
        now_iso = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0).isoformat()
        with self.mt_store._tx(tenant_id) as cur:
            cur.execute(
                self.mt_store._ph(
                    """
                    UPDATE tenant_delivery_outbox
                    SET status = 'cancelled', last_error = 'license_revoked', updated_at = ?
                    WHERE tenant_id = ?
                      AND status IN ('pending', 'retryable_failed')
                      AND report_id IN (
                          SELECT report_id FROM tenant_market_reports
                          WHERE tenant_id = ? AND provider_id = ?
                      )
                    """
                ),
                (now_iso, tenant_id, tenant_id, provider_id),
            )
            return int(cur.rowcount or 0)


# ---------------------------------------------------------------------------
# Worker Automation Loops (Shared Snapshot -> Per-Tenant RLS -> Outbox Flush)
# ---------------------------------------------------------------------------

async def ingest_shared_market_snapshot_async(
    auto_store: MarketAutomationStore,
    provider: MarketDataProvider,
    *,
    calendar: ChinaFuturesTradingCalendar,
    owner_id: str,
    symbols: list[str] | None = None,
    now_utc: datetime | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Lease-protected single-cycle shared snapshot collection (cache-licensed providers ONLY).

    Enforces the official post-close window (`15:20`..`16:20` Asia/Shanghai) and skips redundant
    fetches once a complete final batch for `today_sh` is already persisted (unless `force=True`).
    """
    ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    local_sh = ref_now.astimezone(_SHANGHAI_TZ)
    today_sh = local_sh.date()
    day_dec = calendar.check_trading_day(today_sh)
    if not day_dec.calendar_valid:
        return {"skipped": True, "reason": "calendar_missing_fail_closed", "trade_date": today_sh.isoformat()}
    if not day_dec.is_trading_day:
        return {"skipped": True, "reason": day_dec.reason, "trade_date": today_sh.isoformat()}
    if not provider.license_policy.allows_commercial_action("cross_tenant_cache", now_utc=ref_now):
        return {"skipped": True, "reason": "cache_not_licensed", "trade_date": today_sh.isoformat()}

    if not force:
        hm = (local_sh.hour, local_sh.minute)
        if hm < POST_CLOSE_PRECAPTURE_SLOT:
            return {"skipped": True, "reason": "before_precapture_window", "trade_date": today_sh.isoformat()}
        if hm >= POST_CLOSE_CUTOFF_SLOT:
            return {"skipped": True, "reason": "after_cutoff_window", "trade_date": today_sh.isoformat()}

    token = auto_store.mt_store.acquire_worker_lease("market_snapshot_ingest", owner_id, ttl_seconds=240)
    if token is None:
        return {"skipped": True, "reason": "lease_held", "trade_date": today_sh.isoformat()}

    target_syms = list(symbols or ALL_DOMESTIC_SYMBOLS)
    try:
        if not force:
            existing = auto_store.get_latest_snapshot_batch(
                provider_id=provider.provider_id,
                license_scope_id=provider.license_scope_id,
                dataset_id=provider.dataset_id,
                trade_date=today_sh.isoformat(),
                adjustment_mode=provider.adjustment_mode,
            )
            # M1: Only skip backfill when 100% of configured symbols are captured & final;
            # 85%..99% batches remain eligible for later backfill slots so missing tenant watchlist symbols can recover!
            if (
                existing is not None
                and existing.get("is_final")
                and existing.get("quality_status") == "complete"
                and int(existing.get("configured_count") or 0) >= len(target_syms)
                and int(existing.get("valid_count") or 0) >= int(existing.get("configured_count") or 0)
            ):
                return {
                    "skipped": True,
                    "reason": "already_complete",
                    "snapshot_version": str(existing["snapshot_version"]),
                    "trade_date": today_sh.isoformat(),
                }

        bars_map, errors = await provider.fetch_daily_bars_async(target_syms, as_of_date=today_sh)
        freshness = evaluate_snapshot_freshness(
            expected_trade_date=today_sh,
            configured_symbols=target_syms,
            bars_by_symbol=bars_map,
        )
        snap_ver = auto_store.upsert_snapshot_batch(
            provider_id=provider.provider_id,
            license_scope_id=provider.license_scope_id,
            dataset_id=provider.dataset_id,
            trade_date=today_sh.isoformat(),
            adjustment_mode=provider.adjustment_mode,
            bars_by_symbol=bars_map,
            freshness=freshness,
            license_policy=provider.license_policy,
            now_utc=ref_now,
            error_summary=",".join(f"{e['symbol']}:{e.get('code', 'ERR')}" for e in errors[:8]),
        )
        return {
            "skipped": False,
            "snapshot_version": snap_ver,
            "trade_date": today_sh.isoformat(),
            "freshness": freshness,
            "error_count": len(errors),
        }
    finally:
        auto_store.mt_store.release_worker_lease("market_snapshot_ingest", owner_id, token)


async def run_due_market_automations_async(
    auto_store: MarketAutomationStore,
    provider: MarketDataProvider,
    *,
    calendar: ChinaFuturesTradingCalendar,
    owner_id: str,
    allowed_internal_tenants: set[str] | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    now_utc: datetime | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Execute due per-radar market automations with atomic per-config lease claims, RLS & budget boundaries."""
    def _clock() -> datetime:
        if now_utc is not None:
            return now_utc.astimezone(timezone.utc).replace(microsecond=0)
        return datetime.now(timezone.utc).replace(microsecond=0)

    ref_now = _clock()
    today_sh = ref_now.astimezone(_SHANGHAI_TZ).date()
    today_iso = today_sh.isoformat()

    token = auto_store.mt_store.acquire_worker_lease("market_automation_runner", owner_id, ttl_seconds=240)
    if token is None:
        return {"skipped": True, "reason": "lease_held", "generated": 0}

    allow_internal = allowed_internal_tenants or set()
    generated = 0
    deferred_backfill = 0
    skipped_non_trading = 0
    blocked_license = 0
    failed = 0
    outbox_enqueued = 0
    cache_licensed = provider.license_policy.allows_commercial_action("cross_tenant_cache", now_utc=ref_now)

    try:
        due_pairs = auto_store.list_due_market_configs(limit=limit, now_iso=ref_now.isoformat())
        day_dec = calendar.check_trading_day(today_sh)

        # Resolve latest shared snapshot once if provider permits cross-tenant cache
        shared_batch: dict[str, Any] | None = None
        shared_bars_cache: dict[str, list[dict[str, Any]]] | None = None
        if day_dec.is_trading_day and cache_licensed:
            shared_batch = auto_store.get_latest_snapshot_batch(
                provider_id=provider.provider_id,
                license_scope_id=provider.license_scope_id,
                dataset_id=provider.dataset_id,
                trade_date=today_iso,
                adjustment_mode=provider.adjustment_mode,
            )

        for tenant_id, radar_id in due_pairs:
            item_now = _clock()
            # Atomic per-config claim with fencing token: prevents duplicate concurrent execution/budget charges!
            cfg = auto_store.claim_market_config(
                tenant_id, radar_id, owner_id=owner_id, lease_seconds=120, now_utc=item_now
            )
            if cfg is None:
                continue
            cfg_token = int(cfg["lease_fencing_token"])
            cfg_ver = int(cfg["config_version"])
            state_settled = False

            try:
                # 1. Fail-closed trading calendar check
                if not day_dec.calendar_valid:
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=None, status="calendar_missing_fail_closed",
                        lease_fencing_token=cfg_token, expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    skipped_non_trading += 1
                    continue

                if not day_dec.is_trading_day:
                    nxt = calendar.compute_next_post_close_run_utc(
                        item_now,
                        schedule_hour=cfg["schedule_hour"],
                        schedule_minute=cfg["schedule_minute"],
                        tz_name=cfg["timezone"],
                    )
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=nxt, status=f"skipped_{day_dec.reason}",
                        lease_fencing_token=cfg_token, expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    skipped_non_trading += 1
                    continue

                # Already generated for today's trade_date -> advance cleanly
                if cfg.get("last_run_trade_date") == today_iso:
                    nxt = calendar.compute_next_post_close_run_utc(
                        item_now + timedelta(minutes=1),
                        schedule_hour=cfg["schedule_hour"],
                        schedule_minute=cfg["schedule_minute"],
                        tz_name=cfg["timezone"],
                    )
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=nxt, status="already_completed",
                        lease_fencing_token=cfg_token, expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    continue

                # 2. Re-verify radar status, pack, and tenant entitlement + provider license!
                detail = auto_store.mt_store.get_radar_detail(tenant_id, radar_id)
                if detail is None or detail.get("status") != "active" or detail.get("starter_pack_id") != "commodities-fundamentals":
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=None, status="radar_ineligible",
                        lease_fencing_token=cfg_token, expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    blocked_license += 1
                    continue

                ent = auto_store.mt_store.get_tenant_entitlement(tenant_id)
                plan_tier = str((ent or {}).get("plan_tier") or "standard")
                audience: AudienceScopeKind = (
                    "allowlisted" if (plan_tier == "admin" or tenant_id in allow_internal) else "public"
                )
                if not provider.license_policy.allows_commercial_action("display_h5", audience=audience, now_utc=item_now):
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=None, status="license_blocked",
                        error="provider_license_denied_for_audience", lease_fencing_token=cfg_token,
                        expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    blocked_license += 1
                    continue

                # 3. Determine symbols & load pinned snapshot (cache-licensed providers never thundering-herd per-tenant!)
                if cfg["scope"] == "custom":
                    ranking_syms = list(cfg["custom_symbols"] or DEFAULT_14_SYMBOLS)
                    brief_syms = list(cfg["brief_symbols"] or ranking_syms[:14])
                    req_watchlist = list(dict.fromkeys(ranking_syms + list(cfg["brief_symbols"] or [])))
                elif cfg["scope"] == "watchlist_14":
                    ranking_syms = list(DEFAULT_14_SYMBOLS)
                    brief_syms = list(cfg["brief_symbols"] or DEFAULT_14_SYMBOLS)
                    req_watchlist = list(dict.fromkeys(ranking_syms + list(cfg["brief_symbols"] or [])))
                else:
                    ranking_syms = list(ALL_DOMESTIC_SYMBOLS)
                    brief_syms = list(cfg["brief_symbols"] or DEFAULT_14_SYMBOLS)
                    req_watchlist = list(cfg["brief_symbols"] or [])
                needed_syms = list(dict.fromkeys(ranking_syms + brief_syms))

                snap_ver = ""
                if cache_licensed:
                    if shared_batch is None:
                        retry_at = calendar.next_backfill_retry_utc(item_now, today_sh, tz_name=cfg["timezone"])
                        nxt_wait = retry_at or calendar.compute_next_post_close_run_utc(
                            item_now + timedelta(minutes=1),
                            schedule_hour=cfg["schedule_hour"],
                            schedule_minute=cfg["schedule_minute"],
                            tz_name=cfg["timezone"],
                        )
                        auto_store.update_market_config_run_state(
                            tenant_id,
                            radar_id,
                            next_run_at=nxt_wait,
                            status="backfill_pending" if retry_at else "degraded_cutoff",
                            error="shared_snapshot_not_ready",
                            lease_fencing_token=cfg_token,
                            expected_config_version=cfg_ver,
                            now_utc=item_now,
                        )
                        state_settled = True
                        if retry_at:
                            deferred_backfill += 1
                        else:
                            failed += 1
                        continue
                    snap_ver = str(shared_batch["snapshot_version"])
                    if shared_bars_cache is None:
                        shared_bars_cache = auto_store.load_snapshot_bars_for_version(snap_ver, list(ALL_DOMESTIC_SYMBOLS))
                    bars_map = {s: shared_bars_cache.get(s) or [] for s in needed_syms}
                else:
                    bars_map, _ = await provider.fetch_daily_bars_async(needed_syms, as_of_date=today_sh)

                # 4. Four-layer freshness check (global, sector, required watchlist, per-symbol exact today + is_final is True!)
                freshness = evaluate_snapshot_freshness(
                    expected_trade_date=today_sh,
                    configured_symbols=ranking_syms,
                    bars_by_symbol=bars_map,
                    required_watchlist_symbols=req_watchlist,
                )
                if not freshness["passed"]:
                    retry_at = calendar.next_backfill_retry_utc(item_now, today_sh, tz_name=cfg["timezone"])
                    if retry_at is not None:
                        auto_store.update_market_config_run_state(
                            tenant_id,
                            radar_id,
                            next_run_at=retry_at,
                            status="backfill_pending",
                            error=f"coverage={freshness['global_coverage_pct']}% weak={freshness['weak_sectors']} missing_wl={freshness['missing_watchlist']}",
                            lease_fencing_token=cfg_token,
                            expected_config_version=cfg_ver,
                            now_utc=item_now,
                        )
                        state_settled = True
                        deferred_backfill += 1
                    else:
                        nxt = calendar.compute_next_post_close_run_utc(
                            item_now + timedelta(minutes=1),
                            schedule_hour=cfg["schedule_hour"],
                            schedule_minute=cfg["schedule_minute"],
                            tz_name=cfg["timezone"],
                        )
                        auto_store.update_market_config_run_state(
                            tenant_id,
                            radar_id,
                            next_run_at=nxt,
                            status="degraded_cutoff",
                            error=f"cutoff_reached_coverage={freshness['global_coverage_pct']}%",
                            lease_fencing_token=cfg_token,
                            expected_config_version=cfg_ver,
                            now_utc=item_now,
                        )
                        state_settled = True
                        failed += 1
                    continue

                # 5. Reserve 1 unified daily briefing budget unit keyed by Shanghai trade_date (never double-charged!)
                raw_bl = (ent or {}).get("daily_briefing_limit")
                raw_cc = (ent or {}).get("daily_cost_cap_usd")
                max_briefings = 6 if raw_bl is None else int(raw_bl)
                max_cost = 1.5 if raw_cc is None else float(raw_cc)
                try:
                    if max_briefings <= 0:
                        raise QuotaExceededError("Daily briefing limit is 0")
                    auto_store.mt_store.reserve_daily_budget(
                        tenant_id,
                        budget_date=today_iso,
                        max_briefings=max_briefings,
                        max_cost_usd=max_cost,
                        estimated_usd=0.0,
                        count_briefing=True,
                    )
                except QuotaExceededError as exc:
                    nxt = calendar.compute_next_post_close_run_utc(
                        item_now + timedelta(minutes=1),
                        schedule_hour=cfg["schedule_hour"],
                        schedule_minute=cfg["schedule_minute"],
                        tz_name=cfg["timezone"],
                    )
                    auto_store.update_market_config_run_state(
                        tenant_id, radar_id, next_run_at=nxt, status="quota_exceeded", error=str(exc),
                        lease_fencing_token=cfg_token, expected_config_version=cfg_ver, now_utc=item_now,
                    )
                    state_settled = True
                    failed += 1
                    continue

                budget_committed = False
                try:
                    # H3: Strictly exclude ANY symbol that failed exact today + is_final=True freshness!
                    valid_ranking_set = set(freshness["valid_symbols"])
                    valid_ranking_syms = [s for s in ranking_syms if s in valid_ranking_set]
                    valid_brief_syms = [
                        s for s in brief_syms
                        if (bars_map.get(s) and str(bars_map[s][-1].get("date") or "")[:10] == today_iso and bars_map[s][-1].get("is_final") is True)
                    ]

                    # Deterministic multi-horizon strength & sector ranking
                    cfg_by_sec: dict[str, int] = {}
                    for s in ranking_syms:
                        sec = CN_FUTURES_CATALOG[s].sector
                        cfg_by_sec[sec] = cfg_by_sec.get(sec, 0) + 1

                    strength_rows = []
                    for s in valid_ranking_syms:
                        row = compute_multi_horizon_strength(
                            CN_FUTURES_CATALOG[s],
                            bars_map.get(s) or [],
                            short_weight=cfg["short_weight"],
                            medium_weight=cfg["medium_weight"],
                            long_weight=cfg["long_weight"],
                            max_trade_date=today_sh,
                        )
                        if row is not None:
                            strength_rows.append(row)

                    strength_ranked = rank_sectors_and_varieties_multi_horizon(
                        strength_rows,
                        top_n_per_direction=cfg["top_n_per_direction"],
                        as_of_date=today_sh,
                        max_stale_calendar_days=0,  # H3: ZERO stale/yesterday substitution in automated daily mode!
                        configured_counts_by_sector=cfg_by_sec,
                    )

                    # Watchlist MA-trend heat brief (strictly validated fresh final symbols ONLY!)
                    brief_metrics = []
                    for s in valid_brief_syms:
                        m = compute_trend_heat_metrics(
                            CN_FUTURES_CATALOG[s],
                            bars_map.get(s) or [],
                            ma_window=cfg["ma_window"],
                            max_trade_date=today_sh,
                        )
                        if m is not None:
                            brief_metrics.append(m)
                    brief_ranked = rank_hot_trend_instruments(
                        brief_metrics,
                        {},
                        top_n=cfg["include_brief_top_n"],
                        as_of_date=today_sh,
                        max_stale_calendar_days=0,
                    )

                    wechat_rank_text = render_wechat_strength_ranking(
                        strength_ranked,
                        scope=cfg["scope"],  # type: ignore[arg-type]
                        top_n_per_direction=cfg["top_n_per_direction"],
                        weights=(cfg["short_weight"], cfg["medium_weight"], cfg["long_weight"]),
                        include_watchlist_14_highlight=cfg["include_watchlist_14_highlight"],
                        license_policy=provider.license_policy,
                    )
                    wechat_brief_text = render_wechat_daily_brief(
                        brief_ranked,
                        ma_window=cfg["ma_window"],
                        top_n=cfg["include_brief_top_n"],
                        fundamentals_status="disabled",
                        license_policy=provider.license_policy,
                    )
                    combined_text = f"{wechat_rank_text}\n\n{'─' * 24}\n\n{wechat_brief_text}"
                    unsub_url = build_official_intel_url(
                        path="/intel#delivery-targets",
                        official_origin=official_origin,
                        allowed_origins=allowed_origins,
                    )
                    html_body = render_safe_market_report_html(
                        trade_date=today_iso,
                        radar_name=str(detail.get("name") or radar_id),
                        strength_ranked=strength_ranked,
                        brief_ranked=brief_ranked,
                        unsubscribe_url=unsub_url,
                        allowed_origins=allowed_origins,
                    )
                    summary_payload = {
                        "trade_date": today_iso,
                        "snapshot_version": snap_ver,
                        "scope": cfg["scope"],
                        "strength_counts": strength_ranked["summary_counts"],
                        "sector_bull_top": strength_ranked["sector_bull_ranking"][:3],
                        "sector_bear_top": strength_ranked["sector_bear_ranking"][:3],
                        "variety_bull_top": strength_ranked["variety_bull_ranking"][:5],
                        "variety_bear_top": strength_ranked["variety_bear_ranking"][:5],
                        "brief_top": brief_ranked["top_picks"][:5],
                    }

                    commit_now = _clock()
                    persist_res = auto_store.create_report_and_enqueue_outbox_atomic(
                        tenant_id=tenant_id,
                        radar_id=radar_id,
                        trade_date=today_iso,
                        report_kind="daily_combined",
                        trigger_source="scheduled",
                        provider_id=provider.provider_id,
                        snapshot_version=snap_ver,
                        license_policy=provider.license_policy,
                        audience=audience,
                        summary_payload=summary_payload,
                        wechat_text=combined_text,
                        html_body=html_body,
                        expected_config_guard={
                            "config_version": cfg_ver,
                            "lease_owner": owner_id[:120],
                            "lease_fencing_token": cfg_token,
                        },
                        now_utc=commit_now,
                    )
                    if persist_res.get("aborted_stale_lease"):
                        # Config was disabled/updated or lease expired -> abort cleanly & release budget!
                        continue

                    # H5: Immediately mark budget committed once new report is durably persisted (BEFORE run-state update!)
                    if not persist_res["replayed"]:
                        budget_committed = True
                        generated += 1
                    outbox_enqueued += len(persist_res["enqueued_outbox_ids"])

                    nxt = calendar.compute_next_post_close_run_utc(
                        commit_now + timedelta(minutes=1),
                        schedule_hour=cfg["schedule_hour"],
                        schedule_minute=cfg["schedule_minute"],
                        tz_name=cfg["timezone"],
                    )
                    auto_store.update_market_config_run_state(
                        tenant_id,
                        radar_id,
                        next_run_at=nxt,
                        last_run_trade_date=today_iso,
                        status="succeeded",
                        lease_fencing_token=cfg_token,
                        expected_config_version=cfg_ver,
                        now_utc=commit_now,
                    )
                    state_settled = True
                except Exception as exc:
                    logger.warning("Market automation error for %s/%s: %s", tenant_id, radar_id, redact_secrets(str(exc))[:200])
                    failed += 1
                finally:
                    if not budget_committed:
                        auto_store.mt_store.settle_daily_budget(
                            tenant_id,
                            budget_date=today_iso,
                            estimated_usd=0.0,
                            outcome="released",
                            release_briefing_count=True,
                        )
            finally:
                if not state_settled:
                    auto_store.release_market_config_lease(
                        tenant_id, radar_id, lease_fencing_token=cfg_token, now_utc=_clock()
                    )
    finally:
        auto_store.mt_store.release_worker_lease("market_automation_runner", owner_id, token)

    return {
        "skipped": False,
        "trade_date": today_iso,
        "generated": generated,
        "deferred_backfill": deferred_backfill,
        "skipped_non_trading": skipped_non_trading,
        "blocked_license": blocked_license,
        "failed": failed,
        "outbox_enqueued": outbox_enqueued,
    }


async def flush_due_delivery_outbox_async(
    auto_store: MarketAutomationStore,
    *,
    cipher: TenantKeyCipher,
    email_adapter: EmailDeliveryAdapter,
    wxpusher_adapter: WxPusherDeliveryAdapter,
    live_provider_policies: dict[str, CommercialLicensePolicy],
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    allowed_internal_tenants: set[str] | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    server_secret: str | None = None,
    owner_id: str = "worker-outbox",
    only_tenant_id: str | None = None,
    only_report_id: str | None = None,
    now_utc: datetime | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Flush due Outbox delivery entries with live target/suppression/license recheck and crash-safe recovery."""
    def _clock() -> datetime:
        if now_utc is not None:
            return now_utc.astimezone(timezone.utc).replace(microsecond=0)
        return datetime.now(timezone.utc).replace(microsecond=0)

    eff_feishu = feishu_adapter or FeishuDeliveryAdapter()
    token: int | None = None
    # Single-tenant on-demand flushes (argus_app) rely on atomic row-level fencing in tenant_delivery_outbox
    # so argus_app never needs global_worker_leases or argus_internal privileges.
    if only_tenant_id is None:
        token = auto_store.mt_store.acquire_worker_lease("delivery_outbox_flush", owner_id, ttl_seconds=240)
        if token is None:
            return {"skipped": True, "reason": "lease_held", "accepted": 0}

    allow_internal = allowed_internal_tenants or set()
    counts = {"accepted": 0, "retryable_failed": 0, "terminal_failed": 0, "unknown_outcome": 0, "cancelled": 0, "recovered_unknown": 0}

    try:
        if only_tenant_id is not None:
            due = auto_store.list_due_outbox_for_tenant(
                only_tenant_id,
                report_id=only_report_id,
                limit=limit,
                now_iso=_clock().isoformat(),
            )
        else:
            due = auto_store.list_due_outbox(limit=limit, now_iso=_clock().isoformat())
        for item in due:
            item_now = _clock()
            tid = item["tenant_id"]
            ob_id = item["outbox_id"]
            if item["status"] == "sending":
                rec = auto_store.claim_or_recover_outbox_item(tid, ob_id, now_utc=item_now)
                if rec and rec.get("recovered"):
                    counts["recovered_unknown"] += 1
                continue

            claimed = auto_store.claim_or_recover_outbox_item(tid, ob_id, lease_seconds=90, now_utc=item_now)
            if claimed is None or claimed.get("recovered") or claimed.get("cancelled"):
                if claimed and claimed.get("recovered"):
                    counts["recovered_unknown"] += 1
                elif claimed and claimed.get("cancelled"):
                    counts["cancelled"] += 1
                continue

            att_id = str(claimed["attempt_id"])
            f_tok = int(claimed["fencing_token"])
            target_id = str(claimed["target_id"])
            report_id = str(claimed["report_id"])
            radar_id = str(claimed["radar_id"])
            channel = str(claimed["channel"])
            expected_t_ver = int(claimed.get("target_version") or 1)

            # Live pre-send rechecks inside per-tenant RLS transaction
            radar_name = radar_id
            with auto_store.mt_store._tx(tid) as cur:
                cur.execute(
                    auto_store.mt_store._ph("SELECT * FROM tenant_delivery_targets WHERE tenant_id = ? AND target_id = ?"),
                    (tid, target_id),
                )
                t_row = cur.fetchone()
                t_dict = auto_store.mt_store._row_dict(t_row) if t_row is not None else None

                suppressed = False
                if t_dict is not None:
                    cur.execute(
                        auto_store.mt_store._ph(
                            """
                            SELECT 1 FROM tenant_delivery_suppressions
                            WHERE tenant_id = ? AND channel = ? AND destination_hash = ?
                            """
                        ),
                        (tid, channel, str(t_dict["destination_hash"])),
                    )
                    suppressed = cur.fetchone() is not None

                cur.execute(
                    auto_store.mt_store._ph("SELECT * FROM tenant_market_reports WHERE tenant_id = ? AND report_id = ?"),
                    (tid, report_id),
                )
                r_row = cur.fetchone()
                r_dict = auto_store.mt_store._row_dict(r_row) if r_row is not None else None

                cur.execute(
                    auto_store.mt_store._ph("SELECT name FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                    (tid, radar_id),
                )
                rd_row = cur.fetchone()
                if rd_row is not None:
                    radar_name = str(auto_store.mt_store._row_dict(rd_row).get("name") or radar_id)

                route_allowed = True
                share_lock = " FOR SHARE" if auto_store.mt_store.backend == "postgres" else ""
                cur.execute(
                    auto_store.mt_store._ph(
                        f"SELECT delivery_route_mode FROM tenant_market_configs WHERE tenant_id = ? AND radar_id = ?{share_lock}"
                    ),
                    (tid, radar_id),
                )
                mc_row = cur.fetchone()
                if mc_row is not None and str(auto_store.mt_store._row_dict(mc_row).get("delivery_route_mode") or "") == "selected_targets":
                    cur.execute(
                        auto_store.mt_store._ph(
                            """
                            SELECT 1 FROM tenant_radar_delivery_routes
                            WHERE tenant_id = ? AND radar_id = ? AND target_id = ?
                            """
                        ),
                        (tid, radar_id, target_id),
                    )
                    route_allowed = cur.fetchone() is not None

            check_now = _clock()
            cancel_reason = ""
            if t_dict is None or not bool(t_dict.get("enabled")) or not t_dict.get("verified_at"):
                cancel_reason = "target_disabled_or_unverified"
            elif not route_allowed:
                cancel_reason = "target_unbound_from_radar"
            elif int(t_dict.get("target_version") or 0) != expected_t_ver:
                cancel_reason = "target_version_changed"
            elif suppressed:
                cancel_reason = "target_suppressed"
            elif r_dict is None:
                cancel_reason = "report_missing"
            elif str(r_dict.get("status") or "") == "license_blocked":
                cancel_reason = "report_license_blocked"
            else:
                exp_dt = _parse_iso_dt(r_dict.get("expires_at"))
                if exp_dt is not None and check_now > exp_dt:
                    cancel_reason = "report_expired"

            if not cancel_reason and r_dict is not None:
                prov_id = str(r_dict.get("provider_id") or "")
                live_pol = live_provider_policies.get(prov_id)
                if live_pol is None:
                    cancel_reason = "provider_policy_missing"
                else:
                    ent = auto_store.mt_store.get_tenant_entitlement(tid)
                    plan_tier = str((ent or {}).get("plan_tier") or "standard")
                    aud: AudienceScopeKind = "allowlisted" if (plan_tier == "admin" or tid in allow_internal) else "public"
                    if not live_pol.allows_commercial_action("deliver_external", channel=channel, audience=aud, now_utc=check_now):  # type: ignore[arg-type]
                        cancel_reason = "license_revoked_or_disallowed"

            if cancel_reason:
                if auto_store.settle_outbox_item(
                    tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                    outcome="cancelled", error_code=cancel_reason, now_utc=_clock(),
                ):
                    counts["cancelled"] += 1
                continue

            assert t_dict is not None and r_dict is not None
            try:
                plaintext_dest = decrypt_delivery_destination(
                    cipher, tid, target_id, channel, str(t_dict["secret_ciphertext"])
                )
            except KeyEncryptionError:
                if auto_store.settle_outbox_item(
                    tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                    outcome="terminal_failed", error_code="DECRYPT_FAILED", now_utc=_clock(),
                ):
                    counts["terminal_failed"] += 1
                continue

            t_date_str = str(r_dict["trade_date"])[:10]
            try:
                h5_tok = issue_report_access_token(
                    tid,
                    report_id,
                    ttl_seconds=86400,
                    now_ts=int(_clock().timestamp()),
                    server_secret=server_secret,
                )
            except KeyEncryptionError:
                if auto_store.settle_outbox_item(
                    tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                    outcome="terminal_failed", error_code="TOKEN_SECRET_MISSING", now_utc=_clock(),
                ):
                    counts["terminal_failed"] += 1
                continue
            try:
                report_link = build_official_report_url(
                    report_id=report_id,
                    radar_id=radar_id,
                    token=h5_tok,
                    official_origin=official_origin,
                    allowed_origins=allowed_origins,
                )
            except ValueError:
                if auto_store.settle_outbox_item(
                    tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                    outcome="terminal_failed", error_code="INVALID_OFFICIAL_ORIGIN", now_utc=_clock(),
                ):
                    counts["terminal_failed"] += 1
                continue

            try:
                if channel == "email":
                    send_res = await email_adapter.send_email_async(
                        to_email=plaintext_dest,
                        subject=f"ARGUS 内盘期货每日强弱与板块统计｜{t_date_str}",
                        text_body=str(r_dict.get("wechat_text") or ""),
                        html_body=str(r_dict.get("html_body") or ""),
                        idempotency_key=str(claimed["provider_idempotency_key"]),
                    )
                elif channel == "feishu":
                    try:
                        hook_tok, sig_sec = decode_feishu_credential_payload(plaintext_dest)
                        card = build_feishu_market_card(
                            trade_date=t_date_str,
                            radar_name=radar_name,
                            summary_payload=_jloads(r_dict.get("summary_json"), {}),
                            report_url=report_link,
                            allowed_origins=allowed_origins,
                        )
                    except ValueError:
                        if auto_store.settle_outbox_item(
                            tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                            outcome="terminal_failed", error_code="FEISHU_PAYLOAD_INVALID", now_utc=_clock(),
                        ):
                            counts["terminal_failed"] += 1
                        continue
                    send_res = await eff_feishu.send_market_card_async(
                        hook_token=hook_tok,
                        signing_secret=sig_sec,
                        card=card,
                    )
                else:
                    # WxPusher strictly sends minimal ready-notification + protected H5 link ONLY!
                    send_res = await wxpusher_adapter.send_ready_alert_async(
                        uid=plaintext_dest,
                        summary=f"ARGUS 内盘期货统计报告已就绪（{t_date_str}）",
                        report_url=report_link,
                    )
            except Exception as exc:
                logger.warning("Outbox adapter unexpected error for %s/%s: %s", tid, ob_id, type(exc).__name__)
                if auto_store.settle_outbox_item(
                    tid, ob_id, attempt_id=att_id, fencing_token=f_tok,
                    outcome="unknown_outcome", error_code=f"ADAPTER_ERR_{type(exc).__name__}"[:60], now_utc=_clock(),
                ):
                    counts["unknown_outcome"] += 1
                continue

            if auto_store.settle_outbox_item(
                tid,
                ob_id,
                attempt_id=att_id,
                fencing_token=f_tok,
                outcome=send_res.outcome,
                provider_msg_id=send_res.provider_msg_id,
                error_code=send_res.error_code,
                now_utc=_clock(),
            ):
                counts[send_res.outcome] = counts.get(send_res.outcome, 0) + 1
    finally:
        if token is not None:
            auto_store.mt_store.release_worker_lease("delivery_outbox_flush", owner_id, token)

    return {"skipped": False, **counts}


async def deliver_briefing_to_radar_targets_async(
    auto_store: MarketAutomationStore,
    *,
    tenant_id: str,
    radar_id: str,
    briefing_id: str,
    cipher: TenantKeyCipher,
    email_adapter: EmailDeliveryAdapter | None = None,
    wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    retry_failed: bool = False,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Deliver ANY domain's daily/weekly briefing (`tenant_briefings`) to the radar's routed verified targets.

    Enforces:
    1. Live `for_export=True` source-license gate via `build_public_briefing_dto` (fail-closed on any revocation).
    2. Explicit per-radar delivery routing (`delivery_route_mode` + `tenant_radar_delivery_routes`).
    3. At-most-once idempotency via `tenant_briefing_deliveries` (`UNIQUE (tenant_id, briefing_id, target_id)`).
    4. Per-target exception isolation (transport errors settle to `unknown_outcome` without leaking secrets).
    """
    detail = auto_store.mt_store.get_radar_detail(tenant_id, radar_id)
    if detail is None:
        raise KeyError("Radar not found")
    if detail.get("status") != "active":
        raise ValueError("Radar must be active before delivering briefings")

    briefing = auto_store.mt_store.get_tenant_briefing(tenant_id, radar_id, briefing_id)
    if briefing is None:
        raise KeyError("Briefing not found")

    dto = build_public_briefing_dto(
        auto_store.mt_store,
        briefing,
        include_markdown=True,
        for_export=True,
        tenant_id=tenant_id,
    )
    if dto.get("status") == "license_filtered" or dto.get("license_redacted"):
        return {
            "briefing_id": briefing_id,
            "radar_id": radar_id,
            "blocked_license": True,
            "status": "license_filtered",
            "eligible_targets": 0,
            "sent_count": 0,
            "accepted": 0,
            "retryable_failed": 0,
            "terminal_failed": 0,
            "unknown_outcome": 0,
            "recovered_unknown": 0,
            "cancelled": 0,
            "skipped_already_sent": 0,
            "skipped_backoff_or_exhausted": 0,
        }

    if dto.get("status") != "ready":
        return {
            "briefing_id": briefing_id,
            "radar_id": radar_id,
            "blocked_license": False,
            "skipped_status": str(dto.get("status") or ""),
            "eligible_targets": 0,
            "sent_count": 0,
            "accepted": 0,
            "retryable_failed": 0,
            "terminal_failed": 0,
            "unknown_outcome": 0,
            "recovered_unknown": 0,
            "cancelled": 0,
            "skipped_already_sent": 0,
            "skipped_backoff_or_exhausted": 0,
        }

    # Explicit stamp proving DTO passed live `for_export=True` license gate (checked inside renderers!)
    dto["export_license_verified"] = True

    def _clock() -> datetime:
        if now_utc is not None:
            return now_utc.astimezone(timezone.utc).replace(microsecond=0)
        return datetime.now(timezone.utc).replace(microsecond=0)

    eff_email = email_adapter or EmailDeliveryAdapter()
    eff_wx = wxpusher_adapter or WxPusherDeliveryAdapter(allowed_report_origins=allowed_origins)
    eff_feishu = feishu_adapter or FeishuDeliveryAdapter()
    intel_url = build_official_intel_url(
        path="/intel", official_origin=official_origin, allowed_origins=allowed_origins
    )

    radar_name = str(detail.get("name") or radar_id)
    kind_zh = "周报复盘" if str(dto.get("kind") or "daily") == "weekly" else "情报日报"
    eligible = auto_store.list_routed_verified_targets_for_radar(tenant_id, radar_id)

    counts = {
        "accepted": 0,
        "retryable_failed": 0,
        "terminal_failed": 0,
        "unknown_outcome": 0,
        "recovered_unknown": 0,
        "cancelled": 0,
        "skipped_already_sent": 0,
        "skipped_backoff_or_exhausted": 0,
    }
    for tgt in eligible:
        tid = str(tgt["target_id"])
        claim = auto_store.claim_briefing_delivery_target(
            tenant_id,
            radar_id=radar_id,
            briefing_id=briefing_id,
            target_id=tid,
            retry_failed=retry_failed,
            now_utc=_clock(),
        )
        if not claim.get("claimed"):
            reason = str(claim.get("reason") or "")
            if reason == "recovered_unknown":
                counts["recovered_unknown"] += 1
            elif reason in {"retry_backoff_active", "retry_exhausted"}:
                counts["skipped_backoff_or_exhausted"] += 1
            elif reason in {"already_attempted", "already_in_flight"}:
                counts["skipped_already_sent"] += 1
            else:
                counts["cancelled"] += 1
            continue

        delivery_id = str(claim["delivery_id"])
        att_id = str(claim["attempt_id"])
        f_tok = int(claim["fencing_token"])
        channel = str(claim["channel"])
        try:
            plaintext_dest = decrypt_delivery_destination(
                cipher, tenant_id, tid, channel, str(claim["secret_ciphertext"])
            )
        except KeyEncryptionError:
            if auto_store.settle_briefing_delivery(
                tenant_id,
                delivery_id,
                attempt_id=att_id,
                fencing_token=f_tok,
                outcome="terminal_failed",
                error_code="DECRYPT_FAILED",
                now_utc=_clock(),
            ):
                counts["terminal_failed"] += 1
            continue

        try:
            if channel == "feishu":
                try:
                    hook_tok, sig_sec = decode_feishu_credential_payload(plaintext_dest)
                    card = build_feishu_briefing_card(
                        radar_name=radar_name,
                        briefing_dto=dto,
                        intel_url=intel_url,
                        allowed_origins=allowed_origins,
                    )
                except (ValueError, PermissionError) as exc:
                    if auto_store.settle_briefing_delivery(
                        tenant_id,
                        delivery_id,
                        attempt_id=att_id,
                        fencing_token=f_tok,
                        outcome="terminal_failed",
                        error_code="LICENSE_BLOCKED" if isinstance(exc, PermissionError) else "FEISHU_PAYLOAD_INVALID",
                        now_utc=_clock(),
                    ):
                        counts["terminal_failed"] += 1
                    continue
                send_res = await eff_feishu.send_market_card_async(
                    hook_token=hook_tok,
                    signing_secret=sig_sec,
                    card=card,
                )
            elif channel == "email":
                try:
                    html_body = render_safe_briefing_email_html(
                        radar_name=radar_name,
                        briefing_dto=dto,
                        intel_url=intel_url,
                        allowed_origins=allowed_origins,
                    )
                except (ValueError, PermissionError) as exc:
                    if auto_store.settle_briefing_delivery(
                        tenant_id,
                        delivery_id,
                        attempt_id=att_id,
                        fencing_token=f_tok,
                        outcome="terminal_failed",
                        error_code="LICENSE_BLOCKED" if isinstance(exc, PermissionError) else "EMAIL_PAYLOAD_INVALID",
                        now_utc=_clock(),
                    ):
                        counts["terminal_failed"] += 1
                    continue
                idem_key = hashlib.sha256(f"brief|{tenant_id}|{briefing_id}|{tid}".encode("utf-8")).hexdigest()[:40]
                send_res = await eff_email.send_email_async(
                    to_email=plaintext_dest,
                    subject=f"ARGUS {radar_name} · {kind_zh}（{dto.get('window_key', '')}）",
                    text_body=str(dto.get("markdown") or ""),
                    html_body=html_body,
                    idempotency_key=idem_key,
                )
            else:
                send_res = await eff_wx.send_ready_alert_async(
                    uid=plaintext_dest,
                    summary=f"ARGUS「{radar_name}」{kind_zh}已就绪",
                    report_url=intel_url,
                )
        except Exception as exc:
            logger.warning("Briefing delivery unexpected error for %s/%s: %s", tenant_id, delivery_id, type(exc).__name__)
            if auto_store.settle_briefing_delivery(
                tenant_id,
                delivery_id,
                attempt_id=att_id,
                fencing_token=f_tok,
                outcome="unknown_outcome",
                error_code=f"ADAPTER_ERR_{type(exc).__name__}"[:60],
                now_utc=_clock(),
            ):
                counts["unknown_outcome"] += 1
            continue

        if auto_store.settle_briefing_delivery(
            tenant_id,
            delivery_id,
            attempt_id=att_id,
            fencing_token=f_tok,
            outcome=send_res.outcome,
            provider_msg_id=send_res.provider_msg_id,
            error_code=send_res.error_code,
            now_utc=_clock(),
        ):
            counts[send_res.outcome] = counts.get(send_res.outcome, 0) + 1

    return {
        "briefing_id": briefing_id,
        "radar_id": radar_id,
        "blocked_license": False,
        "eligible_targets": len(eligible),
        "sent_count": counts["accepted"],
        **counts,
    }


async def flush_due_briefing_deliveries_async(
    auto_store: MarketAutomationStore,
    *,
    cipher: TenantKeyCipher,
    email_adapter: EmailDeliveryAdapter | None = None,
    wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
    owner_id: str = "worker-briefing-delivery",
    now_utc: datetime | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Independent worker loop scanning due `retryable_failed` briefings & expired `sending` leases.

    Ensures transient delivery failures retry promptly once their backoff expires (and crashed
    `sending` leases recover to `unknown_outcome`) WITHOUT waiting for the next daily/weekly schedule!
    """
    ref_now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    token = auto_store.mt_store.acquire_worker_lease("briefing_delivery_flush", owner_id, ttl_seconds=240)
    if token is None:
        return {"skipped": True, "reason": "lease_held", "processed": 0, "accepted": 0, "recovered_unknown": 0}

    totals = {
        "processed": 0,
        "accepted": 0,
        "retryable_failed": 0,
        "terminal_failed": 0,
        "unknown_outcome": 0,
        "recovered_unknown": 0,
        "cancelled": 0,
        "blocked_license": 0,
    }
    try:
        due_items = auto_store.list_due_briefing_deliveries(limit=limit, now_iso=ref_now.isoformat())
        for row in due_items:
            totals["processed"] += 1
            try:
                res = await deliver_briefing_to_radar_targets_async(
                    auto_store,
                    tenant_id=row["tenant_id"],
                    radar_id=row["radar_id"],
                    briefing_id=row["briefing_id"],
                    cipher=cipher,
                    email_adapter=email_adapter,
                    wxpusher_adapter=wxpusher_adapter,
                    feishu_adapter=feishu_adapter,
                    official_origin=official_origin,
                    allowed_origins=allowed_origins,
                    retry_failed=True,
                    now_utc=ref_now,
                )
                if res.get("blocked_license"):
                    totals["blocked_license"] += 1
                else:
                    for k in ("accepted", "retryable_failed", "terminal_failed", "unknown_outcome", "recovered_unknown", "cancelled"):
                        totals[k] += int(res.get(k) or 0)
            except (KeyError, ValueError):
                totals["cancelled"] += 1
            except Exception as exc:
                logger.warning(
                    "Due briefing delivery flush error for %s/%s: %s",
                    row["tenant_id"],
                    row["briefing_id"],
                    type(exc).__name__,
                )
                totals["unknown_outcome"] += 1
    finally:
        auto_store.mt_store.release_worker_lease("briefing_delivery_flush", owner_id, token)

    return {"skipped": False, **totals}


# ---------------------------------------------------------------------------
# Self-Contained FastAPI Route Registrar for Phase 2C-1 Endpoints
# ---------------------------------------------------------------------------

def register_phase2c_market_routes(
    app: FastAPI,
    *,
    mt_store: MultiTenantStore,
    session_verifier: SessionVerifier,
    key_cipher: TenantKeyCipher,
    calendar: ChinaFuturesTradingCalendar | None = None,
    market_provider: MarketDataProvider | None = None,
    provider_policies: dict[str, CommercialLicensePolicy] | None = None,
    email_adapter: EmailDeliveryAdapter | None = None,
    wxpusher_adapter: WxPusherDeliveryAdapter | None = None,
    feishu_adapter: FeishuDeliveryAdapter | None = None,
    allowed_internal_tenants: set[str] | None = None,
    is_dev_issued_fn: Callable[[AurelisSessionIdentity], bool] | None = None,
    server_secret: str | None = None,
    official_origin: str | None = None,
    allowed_origins: tuple[str, ...] | None = None,
) -> MarketAutomationStore:
    """Mount all Phase 2C-1/2D self-service market config, NL intent, archive & delivery routes onto `app`."""
    auto_store = MarketAutomationStore(mt_store)
    eff_calendar = calendar or ChinaFuturesTradingCalendar.from_env_or_builtin()
    eff_provider: MarketDataProvider = market_provider or load_market_provider_from_env()
    eff_email = email_adapter or EmailDeliveryAdapter()
    eff_wx = wxpusher_adapter or WxPusherDeliveryAdapter(allowed_report_origins=allowed_origins)
    eff_feishu = feishu_adapter or FeishuDeliveryAdapter()
    eff_allow = set(allowed_internal_tenants or set())
    eff_policies: dict[str, CommercialLicensePolicy] = dict(provider_policies or {})
    eff_policies.setdefault(eff_provider.provider_id, eff_provider.license_policy)
    eff_policies.setdefault(
        SinaInternalResearchProvider.provider_id,
        INTERNAL_CN_FUTURES_COMMERCIAL_POLICY,
    )
    official_intel_home = build_official_intel_url(
        path="/intel", official_origin=official_origin, allowed_origins=allowed_origins
    )

    app.state.market_automation_store = auto_store
    app.state.market_calendar = eff_calendar
    app.state.market_provider = eff_provider
    app.state.market_provider_policies = eff_policies

    def _audience_for(identity: AurelisSessionIdentity) -> AudienceScopeKind:
        if identity.plan_tier == "admin" or identity.tenant_id in eff_allow:
            return "allowlisted"
        if is_dev_issued_fn is not None and is_dev_issued_fn(identity):
            return "allowlisted"
        return "public"

    @app.get("/api/intel/radars/{radar_id}/market-config")
    async def get_radar_market_config(radar_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        cfg = auto_store.get_market_config(identity.tenant_id, radar_id)
        return {
            "radar_id": radar_id,
            "configured": cfg is not None,
            "config": cfg or {
                "radar_id": radar_id,
                "enabled": False,
                "scope": "all_domestic",
                "custom_symbols": [],
                "brief_symbols": list(DEFAULT_14_SYMBOLS),
                "ma_window": 20,
                "short_weight": 0.25,
                "medium_weight": 0.45,
                "long_weight": 0.30,
                "top_n_per_direction": 10,
                "include_brief_top_n": 5,
                "include_fundamentals": False,
                "include_watchlist_14_highlight": True,
                "timezone": "Asia/Shanghai",
                "schedule_hour": 15,
                "schedule_minute": 30,
                "next_run_at": "",
            },
            "calendar_covered_years": list(eff_calendar.covered_years),
        }

    @app.put("/api/intel/radars/{radar_id}/market-config")
    async def put_radar_market_config(
        radar_id: str,
        req: MarketConfigUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before configuring market automation")
        if detail.get("starter_pack_id") != "commodities-fundamentals":
            raise HTTPException(status_code=403, detail="Market automation requires a commodities-fundamentals radar")
        try:
            saved = auto_store.upsert_market_config(
                identity.tenant_id, radar_id, req, calendar=eff_calendar
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"radar_id": radar_id, "config": saved}

    @app.post("/api/intel/radars/{radar_id}/market-config/parse-intent")
    async def parse_radar_market_intent(
        radar_id: str,
        req: MarketIntentParseRequest,
        request: Request,
    ) -> dict[str, Any]:
        """Read-only deterministic NL parser: turns plain-Chinese demand into a validated config preview."""
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before configuring market automation")
        if detail.get("starter_pack_id") != "commodities-fundamentals":
            raise HTTPException(status_code=403, detail="Market automation requires a commodities-fundamentals radar")
        try:
            parsed = parse_market_config_intent(req.intent_text)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"radar_id": radar_id, **parsed}

    @app.get("/api/intel/radars/{radar_id}/market-reports")
    async def list_radar_market_reports(
        radar_id: str,
        request: Request,
        response: Response,
        limit: int = Query(20, ge=1, le=50),
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        rows = auto_store.list_reports(identity.tenant_id, radar_id, limit=limit)
        return {"radar_id": radar_id, "reports": rows}

    @app.post("/api/intel/radars/{radar_id}/market-reports/run-now")
    async def run_radar_market_report_now(
        radar_id: str,
        request: Request,
        response: Response,
        deliver_now: bool = Query(False),
    ) -> dict[str, Any]:
        """On-demand self-service generation & archive of the combined multi-horizon strength & MA-trend report."""
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before generating a market report")
        if detail.get("starter_pack_id") != "commodities-fundamentals":
            raise HTTPException(status_code=403, detail="Market report requires a commodities-fundamentals radar")

        aud = _audience_for(identity)
        ref_now = datetime.now(timezone.utc).replace(microsecond=0)
        today_sh = ref_now.astimezone(_SHANGHAI_TZ).date()
        today_iso = today_sh.isoformat()
        live_pol = eff_policies.get(eff_provider.provider_id)
        if live_pol is None or not live_pol.allows_commercial_action("display_h5", audience=aud, now_utc=ref_now):
            raise HTTPException(
                status_code=403,
                detail="Market report generation is restricted to allowlisted self-host accounts or a licensed provider",
            )

        default_cfg: dict[str, Any] = {
            "scope": "all_domestic",
            "custom_symbols": [],
            "brief_symbols": list(DEFAULT_14_SYMBOLS),
            "ma_window": 20,
            "short_weight": 0.25,
            "medium_weight": 0.45,
            "long_weight": 0.30,
            "top_n_per_direction": 10,
            "include_brief_top_n": 5,
            "include_watchlist_14_highlight": True,
        }
        saved_cfg = auto_store.get_market_config(identity.tenant_id, radar_id)
        cfg = dict(default_cfg)
        if saved_cfg:
            for k, v in saved_cfg.items():
                if v is not None:
                    cfg[k] = v

        scope_val = str(cfg.get("scope") or "all_domestic")
        if scope_val not in {"all_domestic", "watchlist_14", "custom"}:
            raise HTTPException(status_code=400, detail=f"Invalid saved market scope: {scope_val}")
        try:
            ma_win = int(cfg["ma_window"])
            sw = float(cfg["short_weight"])
            mw = float(cfg["medium_weight"])
            lw = float(cfg["long_weight"])
            top_n_dir = int(cfg["top_n_per_direction"])
            brief_top_n = int(cfg["include_brief_top_n"])
            if not (5 <= ma_win <= 40 and 1 <= top_n_dir <= len(CN_FUTURES_CATALOG) and 1 <= brief_top_n <= 10):
                raise ValueError("Numeric market config parameter out of allowed bounds")
            if not all(math.isfinite(w) and 0.0 < w <= 1.0 for w in (sw, mw, lw)):
                raise ValueError("Horizon weights must be finite and within (0, 1]")
            w_sum = sw + mw + lw
            sw, mw, lw = sw / w_sum, mw / w_sum, lw / w_sum
            if scope_val == "custom":
                ranking_syms = validate_and_normalize_symbols(
                    list(cfg.get("custom_symbols") or []), max_count=len(CN_FUTURES_CATALOG)
                )
                raw_brief = list(cfg.get("brief_symbols") or [])
                brief_syms = (
                    validate_and_normalize_symbols(raw_brief, max_count=20)
                    if raw_brief
                    else ranking_syms[:14]
                )
            elif scope_val == "watchlist_14":
                ranking_syms = list(DEFAULT_14_SYMBOLS)
                raw_brief = list(cfg.get("brief_symbols") or [])
                brief_syms = (
                    validate_and_normalize_symbols(raw_brief, max_count=20)
                    if raw_brief
                    else list(DEFAULT_14_SYMBOLS)
                )
            else:
                ranking_syms = list(ALL_DOMESTIC_SYMBOLS)
                raw_brief = list(cfg.get("brief_symbols") or [])
                brief_syms = (
                    validate_and_normalize_symbols(raw_brief, max_count=20)
                    if raw_brief
                    else list(DEFAULT_14_SYMBOLS)
                )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid saved market config: {exc}") from exc
        needed_syms = list(dict.fromkeys(ranking_syms + brief_syms))

        ent = mt_store.get_tenant_entitlement(identity.tenant_id)
        raw_bl = (ent or {}).get("daily_briefing_limit")
        raw_cc = (ent or {}).get("daily_cost_cap_usd")
        max_briefings = 6 if raw_bl is None else int(raw_bl)
        max_cost = 1.5 if raw_cc is None else float(raw_cc)
        try:
            if max_briefings <= 0:
                raise QuotaExceededError("Daily briefing limit is 0")
            mt_store.reserve_daily_budget(
                identity.tenant_id,
                budget_date=today_iso,
                max_briefings=max_briefings,
                max_cost_usd=max_cost,
                estimated_usd=0.0,
                count_briefing=True,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        budget_committed = False
        try:
            bars_map, fetch_errors = await eff_provider.fetch_daily_bars_async(needed_syms, as_of_date=today_sh)
            cfg_by_sec: dict[str, int] = {}
            for s in ranking_syms:
                spec = CN_FUTURES_CATALOG.get(s)
                if spec is None:
                    continue
                cfg_by_sec[spec.sector] = cfg_by_sec.get(spec.sector, 0) + 1

            strength_rows = []
            for s in ranking_syms:
                spec = CN_FUTURES_CATALOG.get(s)
                if spec is None:
                    continue
                row = compute_multi_horizon_strength(
                    spec,
                    bars_map.get(s) or [],
                    short_weight=sw,
                    medium_weight=mw,
                    long_weight=lw,
                    max_trade_date=today_sh,
                )
                if row is not None:
                    strength_rows.append(row)

            if not strength_rows:
                raise HTTPException(
                    status_code=503,
                    detail=f"Unable to fetch valid domestic futures daily bars (errors={len(fetch_errors)})",
                )

            strength_ranked = rank_sectors_and_varieties_multi_horizon(
                strength_rows,
                top_n_per_direction=top_n_dir,
                as_of_date=today_sh,
                max_stale_calendar_days=10,
                configured_counts_by_sector=cfg_by_sec,
            )
            brief_metrics = []
            for s in brief_syms:
                spec = CN_FUTURES_CATALOG.get(s)
                if spec is None:
                    continue
                m = compute_trend_heat_metrics(
                    spec,
                    bars_map.get(s) or [],
                    ma_window=ma_win,
                    max_trade_date=today_sh,
                )
                if m is not None:
                    brief_metrics.append(m)
            brief_ranked = rank_hot_trend_instruments(
                brief_metrics,
                {},
                top_n=brief_top_n,
                as_of_date=today_sh,
                max_stale_calendar_days=10,
            )

            eff_trade_date = str(strength_ranked.get("latest_trade_date") or today_iso)[:10]
            wechat_rank_text = render_wechat_strength_ranking(
                strength_ranked,
                scope=scope_val,  # type: ignore[arg-type]
                top_n_per_direction=top_n_dir,
                weights=(sw, mw, lw),
                include_watchlist_14_highlight=bool(cfg.get("include_watchlist_14_highlight", True)),
                license_policy=live_pol,
            )
            wechat_brief_text = render_wechat_daily_brief(
                brief_ranked,
                ma_window=ma_win,
                top_n=brief_top_n,
                fundamentals_status="disabled",
                license_policy=live_pol,
            )
            combined_text = f"{wechat_rank_text}\n\n{'─' * 24}\n\n{wechat_brief_text}"
            unsub_url = build_official_intel_url(
                path="/intel#delivery-targets",
                official_origin=official_origin,
                allowed_origins=allowed_origins,
            )
            html_body = render_safe_market_report_html(
                trade_date=eff_trade_date,
                radar_name=str(detail.get("name") or radar_id),
                strength_ranked=strength_ranked,
                brief_ranked=brief_ranked,
                unsubscribe_url=unsub_url,
                allowed_origins=allowed_origins,
            )
            summary_payload = {
                "trade_date": eff_trade_date,
                "snapshot_version": "",
                "scope": scope_val,
                "strength_counts": strength_ranked["summary_counts"],
                "sector_bull_top": strength_ranked["sector_bull_ranking"][:5],
                "sector_bear_top": strength_ranked["sector_bear_ranking"][:5],
                "variety_bull_top": strength_ranked["variety_bull_ranking"][:10],
                "variety_bear_top": strength_ranked["variety_bear_ranking"][:10],
                "brief_top": brief_ranked["top_picks"][:5],
                "fetch_error_count": len(fetch_errors),
            }
            cfg_fp = hashlib.sha256(
                json.dumps(
                    {
                        "scope": scope_val,
                        "ranking_syms": ranking_syms,
                        "brief_syms": brief_syms,
                        "ma_window": ma_win,
                        "weights": [round(sw, 4), round(mw, 4), round(lw, 4)],
                        "top_n_dir": top_n_dir,
                        "brief_top_n": brief_top_n,
                        "wl14_hl": bool(cfg.get("include_watchlist_14_highlight", True)),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()[:24]
            persist_now = datetime.now(timezone.utc).replace(microsecond=0)
            persist_res = auto_store.create_report_and_enqueue_outbox_atomic(
                tenant_id=identity.tenant_id,
                radar_id=radar_id,
                trade_date=eff_trade_date,
                report_kind="daily_combined",
                trigger_source="manual",
                provider_id=eff_provider.provider_id,
                snapshot_version="",
                license_policy=live_pol,
                audience=aud,
                summary_payload=summary_payload,
                wechat_text=combined_text,
                html_body=html_body,
                enqueue_outbox=bool(deliver_now),
                allow_replace_on_config_change=True,
                config_fingerprint=cfg_fp,
                now_utc=persist_now,
            )
            if not persist_res["replayed"]:
                budget_committed = True
            report = auto_store.get_report(
                identity.tenant_id,
                radar_id,
                persist_res["report_id"],
                live_provider_policy=live_pol,
                audience=aud,
                now_utc=persist_now,
            )
        finally:
            if not budget_committed:
                mt_store.settle_daily_budget(
                    identity.tenant_id,
                    budget_date=today_iso,
                    estimated_usd=0.0,
                    outcome="released",
                    release_briefing_count=True,
                )

        delivery_result: dict[str, Any] | None = None
        if deliver_now:
            eff_allow_for_req = set(eff_allow)
            if aud == "allowlisted":
                eff_allow_for_req.add(identity.tenant_id)
            delivery_result = await flush_due_delivery_outbox_async(
                auto_store,
                cipher=key_cipher,
                email_adapter=eff_email,
                wxpusher_adapter=eff_wx,
                feishu_adapter=eff_feishu,
                live_provider_policies=eff_policies,
                allowed_internal_tenants=eff_allow_for_req,
                official_origin=official_origin,
                allowed_origins=allowed_origins,
                server_secret=server_secret,
                owner_id=f"web-ondemand-{identity.tenant_id}",
                only_tenant_id=identity.tenant_id,
                only_report_id=persist_res["report_id"],
            )

        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        out_payload: dict[str, Any] = {
            "report": report,
            "replayed": persist_res["replayed"],
            "updated_for_config": bool(persist_res.get("updated_for_config")),
            "outbox_enqueued": len(persist_res["enqueued_outbox_ids"]),
        }
        if delivery_result is not None:
            out_payload["delivery_result"] = delivery_result
        return out_payload

    @app.get("/api/intel/radars/{radar_id}/market-reports/{report_id}")
    async def get_radar_market_report_detail(
        radar_id: str,
        report_id: str,
        request: Request,
        response: Response,
        token: str = Query(""),
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if token and not verify_report_access_token(identity.tenant_id, report_id, token, server_secret=server_secret):
            raise HTTPException(status_code=403, detail="Invalid or expired report access token")

        aud = _audience_for(identity)
        with mt_store._tx(identity.tenant_id) as cur:
            cur.execute(
                mt_store._ph(
                    "SELECT provider_id FROM tenant_market_reports WHERE tenant_id = ? AND radar_id = ? AND report_id = ?"
                ),
                (identity.tenant_id, radar_id, report_id),
            )
            prow = cur.fetchone()
            if prow is None:
                raise HTTPException(status_code=404, detail="Market report not found")
            prov_id = str(mt_store._row_dict(prow)["provider_id"])

        live_pol = eff_policies.get(prov_id)
        if live_pol is None:
            raise HTTPException(status_code=403, detail="Live commercial license policy unavailable or revoked")
        try:
            report = auto_store.get_report(
                identity.tenant_id,
                radar_id,
                report_id,
                live_provider_policy=live_pol,
                audience=aud,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if report is None:
            raise HTTPException(status_code=404, detail="Market report not found")
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        return {"report": report}

    @app.get("/intel/market-reports/{report_id}", response_class=HTMLResponse)
    async def view_market_report_h5(
        report_id: str,
        request: Request,
        radar_id: str = Query(..., min_length=3, max_length=80),
        token: str = Query(""),
    ) -> HTMLResponse:
        """Authenticated mobile-friendly H5 deep-link page (enforces session + optional token + live license + no-store)."""
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if token and not verify_report_access_token(identity.tenant_id, report_id, token, server_secret=server_secret):
            raise HTTPException(status_code=403, detail="Invalid or expired report access token")

        aud = _audience_for(identity)
        with mt_store._tx(identity.tenant_id) as cur:
            cur.execute(
                mt_store._ph(
                    "SELECT provider_id FROM tenant_market_reports WHERE tenant_id = ? AND radar_id = ? AND report_id = ?"
                ),
                (identity.tenant_id, radar_id, report_id),
            )
            prow = cur.fetchone()
            if prow is None:
                raise HTTPException(status_code=404, detail="Market report not found")
            prov_id = str(mt_store._row_dict(prow)["provider_id"])

        live_pol = eff_policies.get(prov_id)
        if live_pol is None:
            raise HTTPException(status_code=403, detail="Live commercial license policy unavailable or revoked")
        try:
            report = auto_store.get_report(
                identity.tenant_id,
                radar_id,
                report_id,
                live_provider_policy=live_pol,
                audience=aud,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if report is None:
            raise HTTPException(status_code=404, detail="Market report not found")

        doc = (
            "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>ARGUS 内盘期货每日强弱与板块统计</title></head>"
            f"<body style='margin:0;background:#f8fafc;'>{report['html_body']}</body></html>"
        )
        return HTMLResponse(
            content=doc,
            headers={
                "Cache-Control": "private, no-store, max-age=0",
                "Vary": "Cookie, Authorization",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )

    @app.get("/api/intel/delivery-targets")
    async def list_delivery_targets(request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        return {
            "targets": auto_store.list_targets(identity.tenant_id),
            "feishu_configured": eff_feishu.configured,
            "email_configured": eff_email.configured,
            "wxpusher_configured": eff_wx.configured,
            "encryption_ready": key_cipher.configured,
        }

    @app.post("/api/intel/delivery-targets")
    async def upsert_delivery_target(
        req: DeliveryTargetCreateRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            target = auto_store.create_or_update_target(
                identity.tenant_id,
                channel=req.channel,
                destination=req.destination,
                label=req.label,
                signing_secret=req.signing_secret,
                enabled=req.enabled,
                cipher=key_cipher,
                server_secret=server_secret,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyEncryptionError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return {"target": target}

    @app.delete("/api/intel/delivery-targets/{target_id}")
    async def remove_delivery_target(target_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        ok = auto_store.delete_target(identity.tenant_id, target_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Delivery target not found")
        return {"deleted": True, "target_id": target_id}

    @app.post("/api/intel/delivery-targets/{target_id}/send-code")
    async def send_delivery_verification_code(target_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            issued = auto_store.issue_target_verification_code(
                identity.tenant_id,
                target_id,
                cipher=key_cipher,
                server_secret=server_secret,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Delivery target not found") from exc
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except KeyEncryptionError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        if issued["channel"] == "email":
            res = await eff_email.send_email_async(
                to_email=issued["destination"],
                subject="ARGUS 情报台邮箱绑定验证码",
                text_body=f"您的 ARGUS 邮箱绑定验证码为：{issued['code']}（10 分钟内有效，请勿转发他人）。",
            )
        elif issued["channel"] == "feishu":
            try:
                hook_tok, sig_sec = decode_feishu_credential_payload(issued["destination"])
            except ValueError as exc:
                raise HTTPException(status_code=500, detail="Stored Feishu target credential invalid") from exc
            res = await eff_feishu.send_text_notice_async(
                hook_token=hook_tok,
                signing_secret=sig_sec,
                title="ARGUS 飞书群机器人绑定验证码",
                body_text=(
                    f"您的 ARGUS 飞书群绑定验证码为：**{issued['code']}**\n\n"
                    "有效期 10 分钟，请回到 ARGUS 网页端填写验证码完成群归属确认。"
                ),
            )
        else:
            res = await eff_wx.send_ready_alert_async(
                uid=issued["destination"],
                summary=f"ARGUS 绑定验证码：{issued['code']}（10分钟内有效）",
                report_url=official_intel_home,
            )
        if res.outcome != "accepted":
            raise HTTPException(status_code=502, detail=f"Verification send failed: {res.error_code}")
        return {
            "sent": True,
            "target_id": target_id,
            "destination_masked": issued["destination_masked"],
            "expires_at": issued["expires_at"],
        }

    @app.post("/api/intel/delivery-targets/{target_id}/verify")
    async def verify_delivery_target(
        target_id: str,
        req: DeliveryTargetVerifyRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            target = auto_store.confirm_target_verification_code(
                identity.tenant_id,
                target_id,
                req.code,
                server_secret=server_secret,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Delivery target not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"target": target}

    @app.post("/api/intel/delivery-targets/{target_id}/test-push")
    async def test_push_delivery_target(target_id: str, request: Request) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            info = auto_store.check_and_record_test_push(
                identity.tenant_id,
                target_id,
                cipher=key_cipher,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Delivery target not found") from exc
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyEncryptionError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        # Strictly sends synthetic test notice only (NEVER leaks internal market quotes!)
        if info["channel"] == "email":
            res = await eff_email.send_email_async(
                to_email=info["destination"],
                subject="ARGUS 情报台测试推送（连通性验证）",
                text_body="这是一条 ARGUS 多租户推送连通性测试消息，不含任何真实行情数据。",
            )
        elif info["channel"] == "feishu":
            try:
                hook_tok, sig_sec = decode_feishu_credential_payload(info["destination"])
            except ValueError as exc:
                raise HTTPException(status_code=500, detail="Stored Feishu target credential invalid") from exc
            res = await eff_feishu.send_text_notice_async(
                hook_token=hook_tok,
                signing_secret=sig_sec,
                title="ARGUS 飞书群连通性测试成功",
                body_text="这是一条 ARGUS 飞书群机器人连通性测试卡片（不含真实行情数据），验证通过后将在交易日 15:30 自动推送日报。",
            )
        else:
            res = await eff_wx.send_ready_alert_async(
                uid=info["destination"],
                summary="ARGUS 推送通道连通性测试成功",
                report_url=official_intel_home,
            )
        if res.outcome != "accepted":
            raise HTTPException(status_code=502, detail=f"Test push failed: {res.error_code}")
        return {
            "sent": True,
            "target_id": target_id,
            "channel": info["channel"],
            "destination_masked": info["destination_masked"],
            "remaining_today": info["remaining_today"],
        }

    @app.post("/api/intel/delivery-targets/unsubscribe")
    async def unsubscribe_delivery_target(
        req: DeliveryUnsubscribeRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        try:
            res = auto_store.add_suppression_and_cancel_outbox(
                identity.tenant_id,
                channel=req.channel,
                destination=req.destination,
                reason=req.reason,
                server_secret=server_secret,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return res

    # ------------------------------------------------------------------
    # Phase 2E: Multi-Sublibrary Presets, 1-Click Creation & Per-Radar Routing
    # ------------------------------------------------------------------

    def _effective_tenant_quota(identity: AurelisSessionIdentity) -> TenantQuotaPolicy:
        cfg = mt_store.get_tenant_llm_config(identity.tenant_id)
        unlimited_env = os.getenv("ARGUS_MT_UNLIMITED_QUOTAS", "").strip().lower() in {"1", "true", "yes"}
        return quota_for_plan(
            identity.plan_tier,
            llm_mode=str(cfg["mode"]) if cfg else "aurelis_managed",
            has_own_key=bool(cfg and cfg.get("has_api_key")),
            unlimited_override=unlimited_env,
        )

    @app.get("/api/intel/public/commodities-sublibraries")
    def public_commodities_sublibrary_presets() -> dict[str, Any]:
        return {"presets": list_commodities_sublibrary_presets_public()}

    @app.get("/api/intel/commodities-sublibraries")
    async def list_tenant_commodities_sublibraries(request: Request, response: Response) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_tenant_quota(identity)
        all_active = mt_store.list_radars(identity.tenant_id, include_drafts=False)
        sublibs = auto_store.list_commodities_sublibraries_summary(identity.tenant_id)
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        return {
            "sublibraries": sublibs,
            "active_radar_count": len(all_active),
            "max_active_radars": int(policy.max_active_radars),
            "presets": list_commodities_sublibrary_presets_public(),
        }

    @app.post("/api/intel/commodities-sublibraries")
    async def create_commodities_sublibrary(
        req: CommoditiesSublibraryCreateRequest,
        request: Request,
    ) -> dict[str, Any]:
        """1-click create + activate + configure an independent commodities sub-library radar with optional group routing."""
        identity = await require_aurelis_session(request, session_verifier)
        try:
            draft_req, market_cfg_req, meta = resolve_sublibrary_creation(req)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        route_mode = req.delivery_route_mode or "selected_targets"
        route_target_ids = list(req.target_ids or []) if route_mode == "selected_targets" else []

        # Pre-validate target_ids BEFORE reserving quota or creating any radar!
        if route_mode == "selected_targets" and route_target_ids:
            existing_ids = {t["target_id"] for t in auto_store.list_targets(identity.tenant_id)}
            missing = [tid for tid in route_target_ids if tid not in existing_ids]
            if missing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unknown or inaccessible delivery target_id(s): {', '.join(missing[:5])}",
                )

        policy = _effective_tenant_quota(identity)
        active_now = mt_store.list_radars(identity.tenant_id, include_drafts=False)
        if int(policy.max_active_radars) > 0 and len(active_now) >= int(policy.max_active_radars):
            raise HTTPException(
                status_code=429,
                detail=f"Active radar limit reached ({len(active_now)}/{policy.max_active_radars})",
            )

        try:
            mt_store.reserve_quota(
                identity.tenant_id,
                operation="draft_create",
                daily_limit=policy.daily_draft_limit,
                units=1,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        bp = compile_radar_blueprint(draft_req)
        verifications: list[SourceVerificationResult] = []
        for cid in bp.catalog_source_ids:
            csrc = CATALOG_SOURCES.get(cid)
            if csrc is None:
                continue
            verifications.append(
                SourceVerificationResult(
                    binding_id=csrc.catalog_id,
                    scope="shared_catalog",
                    catalog_id=csrc.catalog_id,
                    kind=csrc.kind,
                    name=csrc.name,
                    url=csrc.url,
                    status="verified",
                    note="已通过 ARGUS 公开目录许可与 SSRF 校验",
                )
            )

        draft = mt_store.save_radar_draft(
            identity.tenant_id,
            intent_text=draft_req.intent_text,
            starter_pack_id="commodities-fundamentals",
            perspective=draft_req.perspective,
            signal_threshold=draft_req.signal_threshold,
            language_pref=draft_req.language_pref,
            blueprint=bp,
            verifications=verifications,
            draft_ttl_hours=policy.draft_ttl_hours,
        )
        radar_id = str(draft["radar_id"])
        # Write market config (explicit initial_delivery_route_mode) & delivery routes BEFORE activating the draft:
        # zero transient all_verified broadcast window and clean draft cascade-delete on any setup failure!
        try:
            auto_store.upsert_market_config(
                identity.tenant_id,
                radar_id,
                market_cfg_req,
                calendar=eff_calendar,
                initial_delivery_route_mode=route_mode,
            )
            routes_dto = auto_store.set_radar_delivery_routes(
                identity.tenant_id,
                radar_id,
                mode=route_mode,
                target_ids=route_target_ids,
            )
            activated = mt_store.activate_radar_draft(
                identity.tenant_id,
                radar_id,
                max_active_radars=policy.max_active_radars,
                radar_name_override=bp.radar_name,
            )
        except QuotaExceededError as exc:
            mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception:
            mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            raise

        # Re-read authoritative config AFTER route update so delivery_route_mode & config_version are 100% consistent
        saved_cfg = auto_store.get_market_config(identity.tenant_id, radar_id)
        try:
            score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
        except Exception as exc:
            logger.warning("Initial scoring skipped for new sub-library %s: %s", radar_id, type(exc).__name__)

        return {
            "radar": activated,
            "config": saved_cfg,
            "delivery_routes": routes_dto,
            "meta": meta,
        }

    @app.get("/api/intel/radars/{radar_id}/delivery-routes")
    async def get_radar_delivery_routes_api(
        radar_id: str,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        return auto_store.get_radar_delivery_routes(identity.tenant_id, radar_id)

    @app.put("/api/intel/radars/{radar_id}/delivery-routes")
    async def put_radar_delivery_routes_api(
        radar_id: str,
        req: RadarDeliveryRoutesUpdateRequest,
        request: Request,
    ) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        detail = mt_store.get_radar_detail(identity.tenant_id, radar_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Radar not found")
        if detail["status"] != "active":
            raise HTTPException(status_code=409, detail="Radar must be active before configuring delivery routes")
        try:
            dto = auto_store.set_radar_delivery_routes(
                identity.tenant_id,
                radar_id,
                mode=req.mode,
                target_ids=req.target_ids,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Radar not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return dto

    # ------------------------------------------------------------------
    # Phase 3: All-Domain Focus Hub, 1-Click Multi-Domain Creator &
    #          Universal General-Briefing Delivery (AI / Tech / Robotics /
    #          SaaS / Commodities / Custom -> Feishu / Email / WxPusher)
    # ------------------------------------------------------------------

    @app.get("/api/intel/radar-hub")
    async def get_all_domain_radar_hub(request: Request, response: Response) -> dict[str, Any]:
        identity = await require_aurelis_session(request, session_verifier)
        policy = _effective_tenant_quota(identity)
        radars_summary = auto_store.list_all_radars_routing_summary(identity.tenant_id)
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        return {
            "radars": radars_summary,
            "active_radar_count": len(radars_summary),
            "max_active_radars": int(policy.max_active_radars),
            "max_active_briefing_schedules": int(policy.max_active_briefing_schedules),
            "packs": list_starter_packs_public(),
        }

    @app.post("/api/intel/radar-hub/quick-create")
    async def quick_create_any_domain_radar(
        req: QuickRadarCreateRequest,
        request: Request,
    ) -> dict[str, Any]:
        """1-click create + activate + schedule + bind delivery routes for ANY industry/domain radar."""
        identity = await require_aurelis_session(request, session_verifier)
        pack_id = str(req.starter_pack_id)
        pack = STARTER_PACKS.get(pack_id)
        route_mode = req.delivery_route_mode or "selected_targets"
        route_target_ids = list(req.target_ids or []) if route_mode == "selected_targets" else []

        # Pre-validate target_ids BEFORE reserving quota or creating any draft!
        if route_mode == "selected_targets" and route_target_ids:
            existing_ids = {t["target_id"] for t in auto_store.list_targets(identity.tenant_id)}
            missing = [tid for tid in route_target_ids if tid not in existing_ids]
            if missing:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unknown or inaccessible delivery target_id(s): {', '.join(missing[:5])}",
                )

        policy = _effective_tenant_quota(identity)
        active_now = mt_store.list_radars(identity.tenant_id, include_drafts=False)
        if int(policy.max_active_radars) > 0 and len(active_now) >= int(policy.max_active_radars):
            raise HTTPException(
                status_code=429,
                detail=f"Active radar limit reached ({len(active_now)}/{policy.max_active_radars})",
            )

        # Compile & validate blueprint BEFORE reserving quota so invalid inputs never burn daily quota!
        eff_intent = req.intent_text.strip() or (pack.example_intent_zh if pack is not None else req.name.strip())
        eff_name = req.name.strip() or (pack.name_zh if pack is not None else eff_intent[:24])
        eff_perspective = req.perspective or (pack.default_perspective if pack is not None else "engineering")
        draft_req = OnboardingDraftRequest(
            radar_name=eff_name[:80],
            intent_text=eff_intent[:600],
            starter_pack_id="" if pack_id == "custom" else pack_id,
            perspective=eff_perspective,
            signal_threshold="breakthrough",
            language_pref="global_zh",
        )
        bp = compile_radar_blueprint(draft_req)
        verifications: list[SourceVerificationResult] = []
        for cid in bp.catalog_source_ids:
            csrc = CATALOG_SOURCES.get(cid)
            if csrc is None:
                continue
            verifications.append(
                SourceVerificationResult(
                    binding_id=csrc.catalog_id,
                    scope="shared_catalog",
                    catalog_id=csrc.catalog_id,
                    kind=csrc.kind,
                    name=csrc.name,
                    url=csrc.url,
                    status="verified",
                    note="已通过 ARGUS 公开目录许可与 SSRF 校验",
                )
            )

        try:
            q_res = mt_store.reserve_quota(
                identity.tenant_id,
                operation="draft_create",
                daily_limit=policy.daily_draft_limit,
                units=1,
            )
        except QuotaExceededError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        res_id = str(q_res.get("reservation_id") or "")

        radar_id = ""
        try:
            draft = mt_store.save_radar_draft(
                identity.tenant_id,
                intent_text=draft_req.intent_text,
                starter_pack_id=pack_id,
                perspective=draft_req.perspective,
                signal_threshold=draft_req.signal_threshold,
                language_pref=draft_req.language_pref,
                blueprint=bp,
                verifications=verifications,
                draft_ttl_hours=policy.draft_ttl_hours,
            )
            radar_id = str(draft["radar_id"])
            # Persist delivery routing BEFORE activation (zero transient all_verified window!)
            routes_dto = auto_store.set_radar_delivery_routes(
                identity.tenant_id,
                radar_id,
                mode=route_mode,
                target_ids=route_target_ids,
            )
            activated = mt_store.activate_radar_draft(
                identity.tenant_id,
                radar_id,
                max_active_radars=policy.max_active_radars,
                radar_name_override=eff_name[:80],
            )
        except QuotaExceededError as exc:
            try:
                if radar_id:
                    mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            finally:
                if res_id and not auto_store.release_quota_reservation(identity.tenant_id, res_id):
                    logger.warning("Failed to release quota reservation %s for %s", res_id, identity.tenant_id)
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except ValueError as exc:
            try:
                if radar_id:
                    mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            finally:
                if res_id and not auto_store.release_quota_reservation(identity.tenant_id, res_id):
                    logger.warning("Failed to release quota reservation %s for %s", res_id, identity.tenant_id)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception:
            try:
                if radar_id:
                    mt_store.delete_radar_draft(identity.tenant_id, radar_id)
            finally:
                if res_id and not auto_store.release_quota_reservation(identity.tenant_id, res_id):
                    logger.warning("Failed to release quota reservation %s for %s", res_id, identity.tenant_id)
            raise

        warnings: list[str] = []
        schedules_out: list[dict[str, Any]] = []
        if req.enable_daily_briefing or req.enable_weekly_briefing:
            sched_items: list[dict[str, Any]] = []
            if req.enable_daily_briefing:
                sched_items.append(
                    {
                        "kind": "daily",
                        "enabled": True,
                        "timezone": req.timezone,
                        "run_hour": int(req.daily_hour),
                        "run_weekday": 0,
                        "use_llm": True,
                        "next_run_at": compute_next_schedule_run_utc(
                            kind="daily",
                            timezone_name=req.timezone,
                            run_hour=int(req.daily_hour),
                            run_weekday=0,
                        ),
                    }
                )
            if req.enable_weekly_briefing:
                sched_items.append(
                    {
                        "kind": "weekly",
                        "enabled": True,
                        "timezone": req.timezone,
                        "run_hour": 20,
                        "run_weekday": 6,
                        "use_llm": True,
                        "next_run_at": compute_next_schedule_run_utc(
                            kind="weekly",
                            timezone_name=req.timezone,
                            run_hour=20,
                            run_weekday=6,
                        ),
                    }
                )
            try:
                schedules_out = mt_store.upsert_briefing_schedules(
                    identity.tenant_id,
                    radar_id,
                    sched_items,
                    max_active_schedules=policy.max_active_briefing_schedules,
                )
            except QuotaExceededError:
                warnings.append("定时简报开关数量已达当前账号上限，新方向已创建成功，可随时在「每日/周度简报」中手动开启。")

        try:
            score_global_items_for_radar(mt_store, identity.tenant_id, radar_id)
        except Exception as exc:
            logger.warning("Initial scoring skipped for quick-created radar %s: %s", radar_id, type(exc).__name__)

        return {
            "radar": activated,
            "delivery_routes": routes_dto,
            "schedules": schedules_out,
            "warnings": warnings,
        }

    @app.post("/api/intel/radars/{radar_id}/briefings/{briefing_id}/deliver")
    async def deliver_radar_briefing_api(
        radar_id: str,
        briefing_id: str,
        request: Request,
        response: Response,
        retry_failed: bool = Query(True),
    ) -> dict[str, Any]:
        """Deliver any domain radar's daily/weekly briefing to its routed Feishu group(s) / Email / WxPusher."""
        identity = await require_aurelis_session(request, session_verifier)
        try:
            res = await deliver_briefing_to_radar_targets_async(
                auto_store,
                tenant_id=identity.tenant_id,
                radar_id=radar_id,
                briefing_id=briefing_id,
                cipher=key_cipher,
                email_adapter=eff_email,
                wxpusher_adapter=eff_wx,
                feishu_adapter=eff_feishu,
                official_origin=official_origin,
                allowed_origins=allowed_origins,
                retry_failed=bool(retry_failed),
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc).strip("'")) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if res.get("blocked_license"):
            raise HTTPException(
                status_code=403,
                detail="Briefing export delivery blocked by live source license policy",
            )
        response.headers["Cache-Control"] = "private, no-store, max-age=0"
        response.headers["Vary"] = "Cookie, Authorization"
        return res

    return auto_store
