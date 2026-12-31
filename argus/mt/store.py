"""Multi-tenant persistence layer for ARGUS Route B (PostgreSQL + RLS prod, SQLite WAL local/test).

Design invariants:
1. Every tenant-scoped operation requires an explicit non-empty `tenant_id`
   originating strictly from verified AURELIS session introspection.
2. PostgreSQL mode sets `SELECT set_config('app.tenant_id', %s, true)` inside
   every tenant transaction to engage database-level Row-Level Security (RLS).
3. Draft radars live strictly in `status='draft'` with a TTL and NEVER register
   active source subscriptions or mutate `canonical_sources.subscriber_count`
   until idempotent activation (`activate_radar_draft`).
4. Quota reservations execute atomically inside a write transaction before any
   draft blueprint/Hunter/trial work begins.
5. Public showcase reads touch ONLY `global_items` / `canonical_sources` where
   `is_public_showcase = 1`, never any `tenant_*` table.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from ..models import utc_now
from .models import (
    RadarBlueprint,
    RadarLensSpec,
    RadarTopicSpec,
    SourceVerificationResult,
)

MT_SCHEMA_VERSION = 2


def _now_dt() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _parse_utc_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00").replace(" ", "T"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _iso_after_hours(hours: int) -> str:
    return (_now_dt() + timedelta(hours=max(1, int(hours)))).isoformat()


def _require_tenant(tenant_id: str) -> str:
    tid = str(tenant_id or "").strip()
    if not tid or len(tid) > 80:
        raise ValueError("Valid authoritative tenant_id is required")
    return tid


def _today_utc() -> str:
    return _now_dt().strftime("%Y-%m-%d")


_SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS canonical_sources (
    canonical_source_id TEXT PRIMARY KEY,
    canonical_key       TEXT NOT NULL UNIQUE,
    catalog_id          TEXT NOT NULL DEFAULT '',
    kind                TEXT NOT NULL,
    name                TEXT NOT NULL,
    url                 TEXT NOT NULL DEFAULT '',
    repo                TEXT NOT NULL DEFAULT '',
    channel             TEXT NOT NULL DEFAULT '',
    domain_pack         TEXT NOT NULL DEFAULT '',
    tags_json           TEXT NOT NULL DEFAULT '[]',
    is_public_catalog   INTEGER NOT NULL DEFAULT 0,
    is_public_showcase  INTEGER NOT NULL DEFAULT 0,
    subscriber_count    INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'active',
    last_fetched_at     TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS global_items (
    item_id             TEXT PRIMARY KEY,
    canonical_source_id TEXT NOT NULL,
    source_name         TEXT NOT NULL,
    source_type         TEXT NOT NULL DEFAULT 'rss',
    title               TEXT NOT NULL,
    url                 TEXT NOT NULL,
    summary_zh          TEXT NOT NULL DEFAULT '',
    summary_en          TEXT NOT NULL DEFAULT '',
    facts_json          TEXT NOT NULL DEFAULT '[]',
    entities_json       TEXT NOT NULL DEFAULT '[]',
    tags_json           TEXT NOT NULL DEFAULT '[]',
    cluster_id          TEXT NOT NULL DEFAULT '',
    is_public_showcase  INTEGER NOT NULL DEFAULT 0,
    published_at        TEXT NOT NULL,
    collected_at        TEXT NOT NULL,
    FOREIGN KEY (canonical_source_id) REFERENCES canonical_sources(canonical_source_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_radars (
    tenant_id                TEXT NOT NULL,
    radar_id                 TEXT NOT NULL,
    name                     TEXT NOT NULL,
    intent_text              TEXT NOT NULL DEFAULT '',
    starter_pack_id          TEXT NOT NULL DEFAULT '',
    perspective              TEXT NOT NULL DEFAULT 'engineering',
    signal_threshold         TEXT NOT NULL DEFAULT 'breakthrough',
    language_pref            TEXT NOT NULL DEFAULT 'global_zh',
    status                   TEXT NOT NULL DEFAULT 'draft',
    draft_idempotency_key    TEXT NOT NULL DEFAULT '',
    activate_idempotency_key TEXT NOT NULL DEFAULT '',
    blueprint_json           TEXT NOT NULL DEFAULT '{}',
    preview_json             TEXT NOT NULL DEFAULT '{}',
    muted_keywords_json      TEXT NOT NULL DEFAULT '[]',
    draft_expires_at         TEXT,
    created_at               TEXT NOT NULL,
    updated_at               TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id)
);

CREATE TABLE IF NOT EXISTS tenant_topics (
    tenant_id     TEXT NOT NULL,
    radar_id      TEXT NOT NULL,
    topic_id      TEXT NOT NULL,
    name          TEXT NOT NULL,
    keywords_json TEXT NOT NULL DEFAULT '[]',
    weight        REAL NOT NULL DEFAULT 1.2,
    enabled       INTEGER NOT NULL DEFAULT 1,
    sample_count  INTEGER NOT NULL DEFAULT 0,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, topic_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_source_bindings (
    tenant_id           TEXT NOT NULL,
    radar_id            TEXT NOT NULL,
    binding_id          TEXT NOT NULL,
    scope               TEXT NOT NULL,
    canonical_source_id TEXT,
    private_kind        TEXT NOT NULL DEFAULT '',
    private_name        TEXT NOT NULL DEFAULT '',
    private_url         TEXT NOT NULL DEFAULT '',
    muted               INTEGER NOT NULL DEFAULT 0,
    signal_weight       REAL NOT NULL DEFAULT 1.0,
    verification_json   TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, binding_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (canonical_source_id) REFERENCES canonical_sources(canonical_source_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS tenant_lenses (
    tenant_id            TEXT NOT NULL,
    radar_id             TEXT NOT NULL,
    lens_id              TEXT NOT NULL,
    name                 TEXT NOT NULL,
    description          TEXT NOT NULL DEFAULT '',
    criteria_json        TEXT NOT NULL DEFAULT '{}',
    voice_auto_broadcast INTEGER NOT NULL DEFAULT 0,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, lens_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_item_states (
    tenant_id          TEXT NOT NULL,
    radar_id           TEXT NOT NULL,
    item_id            TEXT NOT NULL,
    score              REAL NOT NULL DEFAULT 0.0,
    priority_tier      TEXT NOT NULL DEFAULT 'P2',
    match_reasons_json TEXT NOT NULL DEFAULT '[]',
    is_read            INTEGER NOT NULL DEFAULT 0,
    feedback_label     TEXT NOT NULL DEFAULT '',
    feedback_note      TEXT NOT NULL DEFAULT '',
    feedback_at        TEXT,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, item_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES global_items(item_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_quota_reservations (
    tenant_id       TEXT NOT NULL,
    reservation_id  TEXT NOT NULL,
    operation       TEXT NOT NULL,
    quota_date      TEXT NOT NULL,
    units           INTEGER NOT NULL DEFAULT 1,
    idempotency_key TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL,
    PRIMARY KEY (tenant_id, reservation_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_quota_idem
    ON tenant_quota_reservations (tenant_id, operation, quota_date, idempotency_key)
    WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS tenant_private_items (
    tenant_id          TEXT NOT NULL,
    radar_id           TEXT NOT NULL,
    item_id            TEXT NOT NULL,
    binding_id         TEXT NOT NULL,
    source_name        TEXT NOT NULL,
    source_type        TEXT NOT NULL DEFAULT 'tenant_private',
    title              TEXT NOT NULL,
    url                TEXT NOT NULL,
    summary_zh         TEXT NOT NULL DEFAULT '',
    summary_en         TEXT NOT NULL DEFAULT '',
    entities_json      TEXT NOT NULL DEFAULT '[]',
    tags_json          TEXT NOT NULL DEFAULT '[]',
    score              REAL NOT NULL DEFAULT 0.0,
    priority_tier      TEXT NOT NULL DEFAULT 'P2',
    match_reasons_json TEXT NOT NULL DEFAULT '[]',
    is_read            INTEGER NOT NULL DEFAULT 0,
    feedback_label     TEXT NOT NULL DEFAULT '',
    feedback_note      TEXT NOT NULL DEFAULT '',
    feedback_at        TEXT,
    published_at       TEXT NOT NULL,
    collected_at       TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, item_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, radar_id, binding_id) REFERENCES tenant_source_bindings(tenant_id, radar_id, binding_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_llm_configs (
    tenant_id          TEXT PRIMARY KEY,
    mode               TEXT NOT NULL DEFAULT 'aurelis_managed',
    base_url           TEXT NOT NULL DEFAULT 'https://aurelisapi.com/v1',
    model              TEXT NOT NULL DEFAULT 'deepseek/deepseek-v4.1-flash-1017',
    api_key_ciphertext TEXT NOT NULL DEFAULT '',
    api_key_masked     TEXT NOT NULL DEFAULT '',
    last_test_ok       INTEGER,
    last_test_message  TEXT NOT NULL DEFAULT '',
    last_test_at       TEXT,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_context_profiles (
    tenant_id            TEXT PRIMARY KEY,
    role_title           TEXT NOT NULL DEFAULT '',
    current_projects     TEXT NOT NULL DEFAULT '',
    current_goals        TEXT NOT NULL DEFAULT '',
    focus_entities_json  TEXT NOT NULL DEFAULT '[]',
    constraints_or_risks TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_trend_reports (
    tenant_id             TEXT NOT NULL,
    report_id             TEXT NOT NULL,
    radar_id              TEXT NOT NULL,
    synthesis_mode        TEXT NOT NULL DEFAULT 'deterministic',
    window_hours          INTEGER NOT NULL DEFAULT 72,
    headline              TEXT NOT NULL DEFAULT '',
    executive_brief       TEXT NOT NULL DEFAULT '',
    trends_json           TEXT NOT NULL DEFAULT '[]',
    profile_snapshot_json TEXT NOT NULL DEFAULT '{}',
    created_at            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, report_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_evolution_suggestions (
    tenant_id            TEXT NOT NULL,
    radar_id             TEXT NOT NULL,
    suggestion_id        TEXT NOT NULL,
    kind                 TEXT NOT NULL,
    title                TEXT NOT NULL,
    reason               TEXT NOT NULL,
    payload_json         TEXT NOT NULL DEFAULT '{}',
    snapshot_before_json TEXT NOT NULL DEFAULT '{}',
    status               TEXT NOT NULL DEFAULT 'pending',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, suggestion_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);
"""


class QuotaExceededError(RuntimeError):
    """Raised when a tenant exceeds its plan quota during atomic reservation."""


class StaleFencingTokenError(RuntimeError):
    """Raised when a worker attempts to commit a job whose lease/fencing_token was superseded."""


class ProfileVersionMismatchError(RuntimeError):
    """Raised when a tenant's context profile changed or was cleared before an atomic commit."""


class LLMConfigVersionConflictError(RuntimeError):
    """Raised when a tenant's LLM gateway config changed concurrently or key-clear confirmation/version failed."""


_SQLITE_V2_TABLES = """
CREATE TABLE IF NOT EXISTS global_item_aliases (
    canonical_source_id TEXT NOT NULL,
    alias_type          TEXT NOT NULL,
    alias_value         TEXT NOT NULL,
    item_id             TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    PRIMARY KEY (canonical_source_id, alias_type, alias_value),
    FOREIGN KEY (canonical_source_id) REFERENCES canonical_sources(canonical_source_id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES global_items(item_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_global_item_aliases_item ON global_item_aliases (item_id);

CREATE TABLE IF NOT EXISTS global_item_events (
    event_seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_source_id TEXT NOT NULL,
    item_id             TEXT NOT NULL,
    item_revision       INTEGER NOT NULL DEFAULT 1,
    event_type          TEXT NOT NULL,
    occurred_at         TEXT NOT NULL,
    FOREIGN KEY (canonical_source_id) REFERENCES canonical_sources(canonical_source_id) ON DELETE CASCADE,
    FOREIGN KEY (item_id) REFERENCES global_items(item_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_global_item_events_src_seq
    ON global_item_events (canonical_source_id, event_seq ASC);

CREATE TABLE IF NOT EXISTS mt_worker_leases (
    lease_name    TEXT PRIMARY KEY,
    owner_id      TEXT NOT NULL,
    fencing_token INTEGER NOT NULL DEFAULT 1,
    lease_until   TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_radar_source_cursors (
    tenant_id           TEXT NOT NULL,
    radar_id            TEXT NOT NULL,
    canonical_source_id TEXT NOT NULL,
    last_event_seq      INTEGER NOT NULL DEFAULT 0,
    backfill_completed  INTEGER NOT NULL DEFAULT 0,
    updated_at          TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, canonical_source_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (canonical_source_id) REFERENCES canonical_sources(canonical_source_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_entitlements (
    tenant_id            TEXT PRIMARY KEY,
    plan_tier            TEXT NOT NULL DEFAULT 'standard',
    entitlement_version  INTEGER NOT NULL DEFAULT 1,
    daily_briefing_limit INTEGER NOT NULL DEFAULT 6,
    max_active_schedules INTEGER NOT NULL DEFAULT 6,
    daily_cost_cap_usd   REAL NOT NULL DEFAULT 1.5,
    entitlement_source   TEXT NOT NULL DEFAULT 'aurelis_session',
    synced_at            TEXT NOT NULL,
    expires_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenant_daily_budgets (
    tenant_id      TEXT NOT NULL,
    budget_date    TEXT NOT NULL,
    briefing_count INTEGER NOT NULL DEFAULT 0,
    reserved_usd   REAL NOT NULL DEFAULT 0.0,
    settled_usd    REAL NOT NULL DEFAULT 0.0,
    unknown_usd    REAL NOT NULL DEFAULT 0.0,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, budget_date)
);

CREATE TABLE IF NOT EXISTS tenant_briefing_schedules (
    tenant_id       TEXT NOT NULL,
    radar_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 0,
    timezone        TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule   TEXT NOT NULL DEFAULT 'calendar_day',
    run_hour        INTEGER NOT NULL DEFAULT 8,
    run_weekday     INTEGER NOT NULL DEFAULT 6,
    use_llm         INTEGER NOT NULL DEFAULT 1,
    last_window_key TEXT NOT NULL DEFAULT '',
    last_run_at     TEXT,
    last_status     TEXT NOT NULL DEFAULT '',
    next_run_at     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (tenant_id, radar_id, kind),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_briefing_jobs (
    tenant_id               TEXT NOT NULL,
    job_id                  TEXT NOT NULL,
    radar_id                TEXT NOT NULL,
    kind                    TEXT NOT NULL,
    window_key              TEXT NOT NULL,
    window_start_utc        TEXT NOT NULL,
    window_end_utc          TEXT NOT NULL,
    timezone                TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule           TEXT NOT NULL DEFAULT 'calendar_day',
    trigger_source          TEXT NOT NULL DEFAULT 'manual',
    request_idempotency_key TEXT NOT NULL DEFAULT '',
    status                  TEXT NOT NULL DEFAULT 'pending',
    attempt_id              TEXT NOT NULL DEFAULT '',
    attempt_count           INTEGER NOT NULL DEFAULT 0,
    max_attempts            INTEGER NOT NULL DEFAULT 3,
    fencing_token           INTEGER NOT NULL DEFAULT 0,
    lease_expires_at        TEXT,
    request_started_at      TEXT,
    provider_request_id     TEXT NOT NULL DEFAULT '',
    reservation_id          TEXT NOT NULL DEFAULT '',
    quota_date              TEXT NOT NULL DEFAULT '',
    budget_state            TEXT NOT NULL DEFAULT 'none',
    estimated_usd           REAL NOT NULL DEFAULT 0.0,
    actual_usd              REAL NOT NULL DEFAULT 0.0,
    estimated_tokens        INTEGER NOT NULL DEFAULT 0,
    actual_tokens           INTEGER NOT NULL DEFAULT 0,
    error_code              TEXT NOT NULL DEFAULT '',
    error_detail            TEXT NOT NULL DEFAULT '',
    briefing_id             TEXT NOT NULL DEFAULT '',
    retry_at                TEXT,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    PRIMARY KEY (tenant_id, job_id),
    UNIQUE (tenant_id, radar_id, kind, window_key),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tenant_briefings (
    tenant_id                    TEXT NOT NULL,
    briefing_id                  TEXT NOT NULL,
    radar_id                     TEXT NOT NULL,
    kind                         TEXT NOT NULL,
    trigger_source               TEXT NOT NULL DEFAULT 'manual',
    window_key                   TEXT NOT NULL,
    window_start_utc             TEXT NOT NULL,
    window_end_utc               TEXT NOT NULL,
    timezone                     TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule                TEXT NOT NULL DEFAULT 'calendar_day',
    status                       TEXT NOT NULL DEFAULT 'ready',
    synthesis_mode               TEXT NOT NULL DEFAULT 'deterministic',
    title                        TEXT NOT NULL DEFAULT '',
    markdown                     TEXT NOT NULL DEFAULT '',
    structured_json              TEXT NOT NULL DEFAULT '{}',
    evidence_snapshot_json       TEXT NOT NULL DEFAULT '[]',
    profile_snapshot_json        TEXT NOT NULL DEFAULT '{}',
    citation_audit_json          TEXT NOT NULL DEFAULT '{}',
    source_license_snapshot_json TEXT NOT NULL DEFAULT '{}',
    created_at                   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, briefing_id),
    UNIQUE (tenant_id, radar_id, kind, window_key),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_briefings_radar_created
    ON tenant_briefings (tenant_id, radar_id, created_at DESC, briefing_id DESC);
"""


def _sqlite_existing_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r[1]) for r in rows}


def _ensure_sqlite_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
    if column not in _sqlite_existing_columns(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def _migrate_sqlite_database(conn: sqlite3.Connection) -> None:
    """Explicit versioned SQLite migration using PRAGMA user_version (safe for fresh and v1 upgrades)."""
    conn.executescript(_SQLITE_SCHEMA)
    cur_ver = int(conn.execute("PRAGMA user_version").fetchone()[0] or 0)
    if cur_ver < 2:
        now = utc_now()
        default_denied = '{"allow_ingest":false,"allow_store_full_text":false,"allow_llm_process":false,"allow_display_in_app":false,"allow_export":false}'
        for col, cdef in (
            ("license_class", "TEXT NOT NULL DEFAULT 'denied'"),
            ("license_version", "INTEGER NOT NULL DEFAULT 1"),
            ("license_policy_json", f"TEXT NOT NULL DEFAULT '{default_denied}'"),
            ("fetch_interval_minutes", "INTEGER NOT NULL DEFAULT 60"),
            ("next_fetch_at", "TEXT"),
            ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
            ("last_error", "TEXT NOT NULL DEFAULT ''"),
            ("last_item_count", "INTEGER NOT NULL DEFAULT 0"),
            ("last_success_at", "TEXT"),
        ):
            _ensure_sqlite_column(conn, "canonical_sources", col, cdef)

        for col, cdef in (
            ("source_origin", "TEXT NOT NULL DEFAULT 'legacy_unverified'"),
            ("raw_published_at", "TEXT NOT NULL DEFAULT ''"),
            ("published_at_status", "TEXT NOT NULL DEFAULT 'legacy_unverified'"),
            ("published_at_verified", "INTEGER NOT NULL DEFAULT 0"),
            ("native_guid", "TEXT NOT NULL DEFAULT ''"),
            ("canonical_url", "TEXT NOT NULL DEFAULT ''"),
            ("content_fingerprint", "TEXT NOT NULL DEFAULT ''"),
            ("item_revision", "INTEGER NOT NULL DEFAULT 1"),
            ("updated_at", f"TEXT NOT NULL DEFAULT '{now}'"),
        ):
            _ensure_sqlite_column(conn, "global_items", col, cdef)

        # Mark built-in showcase samples explicitly as 'sample' (never 'live')
        conn.execute(
            """
            UPDATE global_items
            SET source_origin = 'sample',
                published_at_status = 'legacy_unverified',
                published_at_verified = 0
            WHERE item_id LIKE 'showcase-%' AND source_origin = 'legacy_unverified'
            """
        )

        for col, cdef in (
            ("domain_pack_version", "TEXT NOT NULL DEFAULT '1.0'"),
            ("facets_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("radar_config_version", "INTEGER NOT NULL DEFAULT 1"),
            ("scoring_version", "INTEGER NOT NULL DEFAULT 0"),
            ("scoring_state", "TEXT NOT NULL DEFAULT 'ready'"),
        ):
            _ensure_sqlite_column(conn, "tenant_radars", col, cdef)

        for col, cdef in (
            ("item_revision", "INTEGER NOT NULL DEFAULT 1"),
            ("scored_config_version", "INTEGER NOT NULL DEFAULT 1"),
            ("scoring_algo_version", "INTEGER NOT NULL DEFAULT 1"),
        ):
            _ensure_sqlite_column(conn, "tenant_item_states", col, cdef)

        conn.executescript(_SQLITE_V2_TABLES)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_global_items_strict_window "
            "ON global_items (canonical_source_id, source_origin, published_at_verified, published_at DESC)"
        )
        conn.execute(f"PRAGMA user_version = {MT_SCHEMA_VERSION}")
        conn.commit()


class MultiTenantStore:
    """Multi-tenant store supporting PostgreSQL (with RLS) and SQLite WAL (local/test)."""

    def __init__(
        self,
        database_url: str = "sqlite:///data/argus_mt.sqlite3",
        *,
        auto_migrate: bool | None = None,
    ) -> None:
        import os

        self.database_url = database_url.strip()
        self._lock = threading.RLock()
        if self.database_url.startswith(("postgresql://", "postgres://")):
            self.backend = "postgres"
            try:
                import psycopg  # type: ignore[import-not-found]
                from psycopg.rows import dict_row  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError("psycopg is required for PostgreSQL mode; install `psycopg[binary]`") from exc
            self._psycopg = psycopg
            self._pg_dict_row = dict_row
            self._sqlite_conn = None
            should_migrate = (
                bool(auto_migrate)
                if auto_migrate is not None
                else os.getenv("ARGUS_MT_AUTO_MIGRATE", "").strip().lower() in {"1", "true", "yes"}
            )
            if should_migrate:
                self._init_postgres_schema()
            else:
                self._verify_postgres_schema_ready()
        else:
            self.backend = "sqlite"
            self._psycopg = None
            self._pg_dict_row = None
            db_path = self.database_url.removeprefix("sqlite:///") if self.database_url.startswith("sqlite:///") else self.database_url
            if db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            self._sqlite_conn = sqlite3.connect(db_path, check_same_thread=False, timeout=30.0)
            self._sqlite_conn.row_factory = sqlite3.Row
            self._sqlite_tx_depth = 0
            with self._lock:
                _migrate_sqlite_database(self._sqlite_conn)
                self._sqlite_conn.execute("PRAGMA busy_timeout = 30000")
                if db_path != ":memory:":
                    self._sqlite_conn.execute("PRAGMA journal_mode = WAL")
                self._sqlite_conn.isolation_level = None

    def close(self) -> None:
        with self._lock:
            if self._sqlite_conn is not None:
                self._sqlite_conn.close()
                self._sqlite_conn = None

    def _b(self, value: bool) -> Any:
        return bool(value) if self.backend == "postgres" else (1 if value else 0)

    def _init_postgres_schema(self) -> None:
        mig_dir = Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "migrations"
        mig_files = sorted(mig_dir.glob("[0-9][0-9][0-9]_*.sql")) if mig_dir.is_dir() else []
        if mig_files:
            with self._psycopg.connect(self.database_url) as conn:
                for mf in mig_files:
                    conn.execute(mf.read_text(encoding="utf-8"))
                conn.commit()
            return
        schema_path = Path(__file__).resolve().parents[2] / "deploy" / "postgres" / "argus_mt_schema.sql"
        if schema_path.is_file():
            ddl = schema_path.read_text(encoding="utf-8")
            with self._psycopg.connect(self.database_url) as conn:
                conn.execute(ddl)
                conn.commit()

    def _verify_postgres_schema_ready(self) -> None:
        """Read-only schema readiness check safe for least-privilege non-owner `argus_app` / `argus_worker` roles."""
        with self._psycopg.connect(self.database_url) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT to_regclass('public.schema_migrations'),
                           to_regclass('public.canonical_sources'),
                           to_regclass('public.global_item_events'),
                           to_regclass('public.global_item_aliases'),
                           to_regclass('public.mt_worker_leases'),
                           to_regclass('public.tenant_radars'),
                           to_regclass('public.tenant_radar_source_cursors'),
                           to_regclass('public.tenant_entitlements'),
                           to_regclass('public.tenant_daily_budgets'),
                           to_regclass('public.tenant_briefing_schedules'),
                           to_regclass('public.tenant_briefing_jobs'),
                           to_regclass('public.tenant_briefings')
                    """
                )
                row = cur.fetchone()
                if not row or any(v is None for v in row):
                    raise RuntimeError(
                        "PostgreSQL schema not initialized to v2; apply deploy/postgres/migrations/*.sql with argus_migrator first"
                    )
                cur.execute("SELECT COALESCE(MAX(version), 0) FROM public.schema_migrations")
                ver = int((cur.fetchone() or [0])[0] or 0)
                if ver < MT_SCHEMA_VERSION:
                    raise RuntimeError(
                        f"PostgreSQL schema version {ver} < required {MT_SCHEMA_VERSION}; run migrations first"
                    )

    @contextmanager
    def _tx(self, tenant_id: str | None = None, *, immediate: bool = False) -> Iterator[Any]:
        if self.backend == "postgres":
            with self._psycopg.connect(self.database_url, row_factory=self._pg_dict_row) as conn:
                with conn.cursor() as cur:
                    if tenant_id is not None:
                        tid = _require_tenant(tenant_id)
                        cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tid,))
                    yield cur
                conn.commit()
        else:
            with self._lock:
                assert self._sqlite_conn is not None
                cur = self._sqlite_conn.cursor()
                outer = self._sqlite_tx_depth == 0
                sp_name = ""
                if outer:
                    cur.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
                else:
                    sp_name = f"sp_{self._sqlite_tx_depth}"
                    cur.execute(f"SAVEPOINT {sp_name}")
                self._sqlite_tx_depth += 1
                try:
                    yield cur
                    if outer:
                        cur.execute("COMMIT")
                    else:
                        cur.execute(f"RELEASE SAVEPOINT {sp_name}")
                except BaseException:
                    if outer:
                        if self._sqlite_conn.in_transaction:
                            cur.execute("ROLLBACK")
                    else:
                        cur.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                        cur.execute(f"RELEASE SAVEPOINT {sp_name}")
                    raise
                finally:
                    self._sqlite_tx_depth -= 1

    def _ph(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.backend == "postgres" else sql

    def _row_dict(self, row: Any) -> dict[str, Any]:
        return dict(row) if row is not None else {}

    def _load_json(self, value: Any, default: Any) -> Any:
        if value is None:
            return default
        if isinstance(value, (dict, list)):
            return value
        if isinstance(value, str):
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                return default
        return default

    # ------------------------------------------------------------------
    # Layer 1: Global Shared Corpus (Strictly Public / Verified Catalog)
    # ------------------------------------------------------------------

    def upsert_canonical_source(
        self,
        *,
        canonical_source_id: str,
        canonical_key: str,
        catalog_id: str,
        kind: str,
        name: str,
        url: str = "",
        repo: str = "",
        channel: str = "",
        domain_pack: str = "",
        tags: list[str] | None = None,
        is_public_catalog: bool = True,
        is_public_showcase: bool = False,
        license_class: str | None = None,
        license_policy: dict[str, Any] | None = None,
        fetch_interval_minutes: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now()
        tags_str = json.dumps(tags or [], ensure_ascii=False)
        eff_lic_class = (license_class or "denied").strip() or "denied"
        eff_lic_json = json.dumps(
            license_policy
            if license_policy is not None
            else {
                "license_class": eff_lic_class,
                "allow_ingest": False,
                "allow_store_full_text": False,
                "allow_llm_process": False,
                "allow_display_in_app": False,
                "allow_export": False,
            },
            ensure_ascii=False,
        )
        eff_interval = max(10, min(int(fetch_interval_minutes or 60), 1440))
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    INSERT INTO canonical_sources (
                        canonical_source_id, canonical_key, catalog_id, kind, name,
                        url, repo, channel, domain_pack, tags_json,
                        is_public_catalog, is_public_showcase,
                        license_class, license_policy_json, fetch_interval_minutes,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (canonical_key) DO UPDATE SET
                        catalog_id = excluded.catalog_id,
                        name = excluded.name,
                        url = excluded.url,
                        repo = excluded.repo,
                        channel = excluded.channel,
                        domain_pack = excluded.domain_pack,
                        tags_json = excluded.tags_json,
                        is_public_catalog = excluded.is_public_catalog,
                        is_public_showcase = excluded.is_public_showcase,
                        fetch_interval_minutes = CASE WHEN ? THEN excluded.fetch_interval_minutes ELSE canonical_sources.fetch_interval_minutes END,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    canonical_source_id,
                    canonical_key,
                    catalog_id,
                    kind,
                    name,
                    url,
                    repo,
                    channel,
                    domain_pack,
                    tags_str,
                    self._b(is_public_catalog),
                    self._b(is_public_showcase),
                    eff_lic_class,
                    eff_lic_json,
                    eff_interval,
                    now,
                    now,
                    self._b(fetch_interval_minutes is not None),
                ),
            )
            cur.execute(self._ph("SELECT * FROM canonical_sources WHERE canonical_key = ?"), (canonical_key,))
            return self._inflate_canonical_source(self._row_dict(cur.fetchone()))

    def _inflate_canonical_source(self, row: dict[str, Any]) -> dict[str, Any]:
        if not row:
            return {}
        d = dict(row)
        d["tags"] = self._load_json(d.get("tags_json"), [])
        d["license_policy"] = self._load_json(d.get("license_policy_json"), {})
        d["is_public_catalog"] = bool(d.get("is_public_catalog"))
        d["is_public_showcase"] = bool(d.get("is_public_showcase"))
        d["license_version"] = int(d.get("license_version") or 1)
        d["fetch_interval_minutes"] = int(d.get("fetch_interval_minutes") or 60)
        d["consecutive_failures"] = int(d.get("consecutive_failures") or 0)
        d["last_item_count"] = int(d.get("last_item_count") or 0)
        return d

    def update_canonical_source_license(
        self,
        canonical_source_id: str,
        *,
        license_class: str,
        license_policy: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Atomically update a shared source's license policy and bump license_version (supports live revocation)."""
        now = utc_now()
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE canonical_sources
                    SET license_class = ?,
                        license_policy_json = ?,
                        license_version = license_version + 1,
                        updated_at = ?
                    WHERE canonical_source_id = ?
                    """
                ),
                (license_class, json.dumps(license_policy, ensure_ascii=False), now, canonical_source_id),
            )
            cur.execute(
                self._ph("SELECT * FROM canonical_sources WHERE canonical_source_id = ?"),
                (canonical_source_id,),
            )
            row = cur.fetchone()
            return self._inflate_canonical_source(self._row_dict(row)) if row is not None else None

    def get_canonical_sources_map(self, canonical_source_ids: list[str]) -> dict[str, dict[str, Any]]:
        ids = [s for s in canonical_source_ids if s]
        if not ids:
            return {}
        placeholders = ",".join("?" for _ in ids)
        with self._tx(None) as cur:
            cur.execute(
                self._ph(f"SELECT * FROM canonical_sources WHERE canonical_source_id IN ({placeholders})"),
                tuple(ids),
            )
            return {
                str(self._row_dict(r)["canonical_source_id"]): self._inflate_canonical_source(self._row_dict(r))
                for r in cur.fetchall()
            }

    def list_canonical_sources_with_events(self, *, limit: int = 100) -> list[str]:
        """Return active subscribed shared sources that have persisted change events (supports failed-radar catch-up)."""
        lim = max(1, min(int(limit), 200))
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT DISTINCT c.canonical_source_id
                    FROM canonical_sources c
                    JOIN global_item_events e ON e.canonical_source_id = c.canonical_source_id
                    WHERE c.status = 'active' AND c.subscriber_count > 0
                    ORDER BY c.canonical_source_id ASC
                    LIMIT ?
                    """
                ),
                (lim,),
            )
            return [str(self._row_dict(r)["canonical_source_id"]) for r in cur.fetchall()]

    def list_due_canonical_sources(self, *, now_iso: str | None = None, limit: int = 40) -> list[dict[str, Any]]:
        eff_now = now_iso or utc_now()
        lim = max(1, min(int(limit), 100))
        order_clause = (
            "last_fetched_at ASC NULLS FIRST"
            if self.backend == "postgres"
            else "COALESCE(last_fetched_at, '') ASC"
        )
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    f"""
                    SELECT * FROM canonical_sources
                    WHERE status = 'active'
                      AND (subscriber_count > 0 OR is_public_showcase = ?)
                      AND (next_fetch_at IS NULL OR next_fetch_at <= ?)
                    ORDER BY {order_clause}, canonical_source_id ASC
                    LIMIT ?
                    """
                ),
                (self._b(True), eff_now, lim),
            )
            return [self._inflate_canonical_source(self._row_dict(r)) for r in cur.fetchall()]

    def record_canonical_source_fetch_result(
        self,
        canonical_source_id: str,
        *,
        ok: bool,
        item_count: int,
        error: str = "",
        next_fetch_at: str = "",
    ) -> None:
        now = utc_now()
        with self._tx(None) as cur:
            if ok:
                cur.execute(
                    self._ph(
                        """
                        UPDATE canonical_sources
                        SET last_fetched_at = ?,
                            last_success_at = ?,
                            next_fetch_at = ?,
                            consecutive_failures = 0,
                            last_error = '',
                            last_item_count = ?,
                            updated_at = ?
                        WHERE canonical_source_id = ?
                        """
                    ),
                    (now, now, next_fetch_at or now, int(item_count), now, canonical_source_id),
                )
            else:
                cur.execute(
                    self._ph(
                        """
                        UPDATE canonical_sources
                        SET last_fetched_at = ?,
                            next_fetch_at = ?,
                            consecutive_failures = consecutive_failures + 1,
                            last_error = ?,
                            updated_at = ?
                        WHERE canonical_source_id = ?
                        """
                    ),
                    (now, next_fetch_at or now, (error or "")[:400], now, canonical_source_id),
                )

    def upsert_global_item(
        self,
        *,
        item_id: str,
        canonical_source_id: str,
        source_name: str,
        source_type: str,
        title: str,
        url: str,
        summary_zh: str = "",
        summary_en: str = "",
        facts: list[dict[str, Any]] | None = None,
        entities: list[str] | None = None,
        tags: list[str] | None = None,
        cluster_id: str = "",
        is_public_showcase: bool = False,
        published_at: str = "",
        source_origin: str = "legacy_unverified",
        raw_published_at: str = "",
        published_at_status: str = "legacy_unverified",
        published_at_verified: bool = False,
        native_guid: str = "",
        canonical_url: str = "",
        content_fingerprint: str = "",
    ) -> dict[str, Any]:
        """Upsert a Layer-1 global item with alias resolution, revision bumping, and append-only event log."""
        now = utc_now()
        pub = published_at or now
        clean_guid = (native_guid or "").strip()[:300]
        clean_canon = (canonical_url or "").strip()[:1000]
        clean_fp = (content_fingerprint or "").strip()[:128]
        if not clean_fp:
            fp_blob = f"{title.strip().lower()}|{summary_zh.strip()}|{summary_en.strip()}".encode("utf-8", "ignore")
            clean_fp = hashlib.sha256(fp_blob).hexdigest()[:32]

        facts_str = json.dumps(facts or [], ensure_ascii=False)
        entities_str = json.dumps(entities or [], ensure_ascii=False)
        tags_str = json.dumps(tags or [], ensure_ascii=False)

        alias_pairs: list[tuple[str, str]] = []
        if clean_guid:
            alias_pairs.append(("native_guid", clean_guid))
        if clean_canon:
            alias_pairs.append(("canonical_url", clean_canon))
        if clean_fp:
            alias_pairs.append(("content_fingerprint", clean_fp))

        with self._tx(None) as cur:
            # Resolve gradual identity upgrades (URL first -> GUID later) via per-source alias table
            resolved_id = item_id
            for a_type, a_val in alias_pairs:
                cur.execute(
                    self._ph(
                        """
                        SELECT item_id FROM global_item_aliases
                        WHERE canonical_source_id = ? AND alias_type = ? AND alias_value = ?
                        """
                    ),
                    (canonical_source_id, a_type, a_val),
                )
                hit = cur.fetchone()
                if hit is not None:
                    resolved_id = str(self._row_dict(hit)["item_id"])
                    break

            cur.execute(
                self._ph("SELECT * FROM global_items WHERE item_id = ?"),
                (resolved_id,),
            )
            existing_row = cur.fetchone()

            if existing_row is None:
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO global_items (
                            item_id, canonical_source_id, source_name, source_type,
                            title, url, summary_zh, summary_en, facts_json,
                            entities_json, tags_json, cluster_id, is_public_showcase,
                            published_at, collected_at, source_origin, raw_published_at,
                            published_at_status, published_at_verified, native_guid,
                            canonical_url, content_fingerprint, item_revision, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                        """
                    ),
                    (
                        resolved_id,
                        canonical_source_id,
                        source_name,
                        source_type,
                        title,
                        url,
                        summary_zh,
                        summary_en,
                        facts_str,
                        entities_str,
                        tags_str,
                        cluster_id,
                        self._b(is_public_showcase),
                        pub,
                        now,
                        source_origin,
                        raw_published_at[:120],
                        published_at_status,
                        self._b(published_at_verified),
                        clean_guid,
                        clean_canon,
                        clean_fp,
                        now,
                    ),
                )
                for a_type, a_val in alias_pairs:
                    cur.execute(
                        self._ph(
                            """
                            INSERT INTO global_item_aliases (
                                canonical_source_id, alias_type, alias_value, item_id, created_at
                            ) VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT (canonical_source_id, alias_type, alias_value) DO NOTHING
                            """
                        ),
                        (canonical_source_id, a_type, a_val, resolved_id, now),
                    )
                event_seq = self._append_global_item_event_in_cur(
                    cur,
                    canonical_source_id=canonical_source_id,
                    item_id=resolved_id,
                    item_revision=1,
                    event_type="insert",
                    occurred_at=now,
                )
                return {
                    "item_id": resolved_id,
                    "event_type": "insert",
                    "item_revision": 1,
                    "event_seq": event_seq,
                }

            ex = self._row_dict(existing_row)
            old_rev = int(ex.get("item_revision") or 1)
            changed = (
                str(ex.get("title") or "") != title
                or str(ex.get("summary_zh") or "") != summary_zh
                or str(ex.get("summary_en") or "") != summary_en
                or str(ex.get("content_fingerprint") or "") != clean_fp
                or (bool(published_at_verified) and not bool(ex.get("published_at_verified")))
                or (source_origin == "live" and str(ex.get("source_origin") or "") != "live")
            )
            # Record any newly learned aliases (e.g. GUID added on subsequent fetch)
            for a_type, a_val in alias_pairs:
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO global_item_aliases (
                            canonical_source_id, alias_type, alias_value, item_id, created_at
                        ) VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT (canonical_source_id, alias_type, alias_value) DO NOTHING
                        """
                    ),
                    (canonical_source_id, a_type, a_val, resolved_id, now),
                )
            if not changed:
                return {
                    "item_id": resolved_id,
                    "event_type": "unchanged",
                    "item_revision": old_rev,
                    "event_seq": 0,
                }

            new_rev = old_rev + 1
            eff_pub = pub if (published_at_verified or not bool(ex.get("published_at_verified"))) else str(ex["published_at"])
            eff_verified = bool(published_at_verified) or bool(ex.get("published_at_verified"))
            eff_status = published_at_status if published_at_verified else str(ex.get("published_at_status") or published_at_status)
            eff_origin = "live" if (source_origin == "live" or str(ex.get("source_origin") or "") == "live") else source_origin
            cur.execute(
                self._ph(
                    """
                    UPDATE global_items
                    SET title = ?,
                        url = ?,
                        summary_zh = ?,
                        summary_en = ?,
                        facts_json = ?,
                        entities_json = ?,
                        tags_json = ?,
                        cluster_id = ?,
                        is_public_showcase = ?,
                        published_at = ?,
                        source_origin = ?,
                        raw_published_at = CASE WHEN ? <> '' THEN ? ELSE raw_published_at END,
                        published_at_status = ?,
                        published_at_verified = ?,
                        native_guid = CASE WHEN ? <> '' THEN ? ELSE native_guid END,
                        canonical_url = CASE WHEN ? <> '' THEN ? ELSE canonical_url END,
                        content_fingerprint = ?,
                        item_revision = ?,
                        updated_at = ?
                    WHERE item_id = ?
                    """
                ),
                (
                    title,
                    url,
                    summary_zh,
                    summary_en,
                    facts_str,
                    entities_str,
                    tags_str,
                    cluster_id,
                    self._b(is_public_showcase or bool(ex.get("is_public_showcase"))),
                    eff_pub,
                    eff_origin,
                    raw_published_at[:120],
                    raw_published_at[:120],
                    eff_status,
                    self._b(eff_verified),
                    clean_guid,
                    clean_guid,
                    clean_canon,
                    clean_canon,
                    clean_fp,
                    new_rev,
                    now,
                    resolved_id,
                ),
            )
            event_seq = self._append_global_item_event_in_cur(
                cur,
                canonical_source_id=canonical_source_id,
                item_id=resolved_id,
                item_revision=new_rev,
                event_type="revise",
                occurred_at=now,
            )
            return {
                "item_id": resolved_id,
                "event_type": "revise",
                "item_revision": new_rev,
                "event_seq": event_seq,
            }

    def _append_global_item_event_in_cur(
        self,
        cur: Any,
        *,
        canonical_source_id: str,
        item_id: str,
        item_revision: int,
        event_type: str,
        occurred_at: str,
    ) -> int:
        if self.backend == "postgres":
            cur.execute(
                """
                INSERT INTO global_item_events (
                    canonical_source_id, item_id, item_revision, event_type, occurred_at
                ) VALUES (%s, %s, %s, %s, %s)
                RETURNING event_seq
                """,
                (canonical_source_id, item_id, int(item_revision), event_type, occurred_at),
            )
            return int(self._row_dict(cur.fetchone()).get("event_seq") or 0)
        cur.execute(
            """
            INSERT INTO global_item_events (
                canonical_source_id, item_id, item_revision, event_type, occurred_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (canonical_source_id, item_id, int(item_revision), event_type, occurred_at),
        )
        return int(cur.lastrowid or 0)

    def list_global_item_events_since(
        self,
        canonical_source_id: str,
        *,
        after_event_seq: int = 0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Read ordered append-only item change events joined with current global_items state."""
        lim = max(1, min(int(limit), 500))
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT e.event_seq, e.event_type, e.item_revision AS event_revision, e.occurred_at,
                           g.item_id, g.canonical_source_id, g.source_name, g.source_type,
                           g.title, g.url, g.summary_zh, g.summary_en,
                           g.facts_json, g.entities_json, g.tags_json,
                           g.published_at, g.collected_at, g.source_origin,
                           g.published_at_status, g.published_at_verified, g.item_revision
                    FROM global_item_events e
                    JOIN global_items g ON g.item_id = e.item_id
                    WHERE e.canonical_source_id = ? AND e.event_seq > ?
                    ORDER BY e.event_seq ASC
                    LIMIT ?
                    """
                ),
                (canonical_source_id, int(after_event_seq), lim),
            )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self._row_dict(r)
                d["facts"] = self._load_json(d.pop("facts_json", "[]"), [])
                d["entities"] = self._load_json(d.pop("entities_json", "[]"), [])
                d["tags"] = self._load_json(d.pop("tags_json", "[]"), [])
                d["event_seq"] = int(d["event_seq"])
                d["item_revision"] = int(d.get("item_revision") or 1)
                d["published_at_verified"] = bool(d.get("published_at_verified"))
                out.append(d)
            return out

    def list_public_showcase_items(self, *, limit: int = 12) -> list[dict[str, Any]]:
        """Read-only public showcase feed touching ONLY explicit public global items."""
        lim = max(1, min(int(limit), 50))
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT item_id, canonical_source_id, source_name, source_type,
                           title, url, summary_zh, summary_en, entities_json,
                           tags_json, published_at
                    FROM global_items
                    WHERE is_public_showcase = ?
                    ORDER BY published_at DESC
                    LIMIT ?
                    """
                ),
                (True if self.backend == "postgres" else 1, lim),
            )
            out: list[dict[str, Any]] = []
            for row in cur.fetchall():
                d = self._row_dict(row)
                out.append(
                    {
                        "item_id": d["item_id"],
                        "source_name": d["source_name"],
                        "source_type": d["source_type"],
                        "title": d["title"],
                        "url": d["url"],
                        "summary_zh": d["summary_zh"],
                        "summary_en": d["summary_en"],
                        "entities": self._load_json(d["entities_json"], []),
                        "tags": self._load_json(d["tags_json"], []),
                        "published_at": str(d["published_at"]),
                    }
                )
            return out

    def list_global_items_for_sources(self, canonical_source_ids: list[str], *, limit: int = 60) -> list[dict[str, Any]]:
        ids = [s for s in canonical_source_ids if s]
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        lim = max(1, min(int(limit), 200))
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    f"""
                    SELECT * FROM global_items
                    WHERE canonical_source_id IN ({placeholders})
                    ORDER BY published_at DESC
                    LIMIT ?
                    """
                ),
                tuple(ids) + (lim,),
            )
            out: list[dict[str, Any]] = []
            for row in cur.fetchall():
                d = self._row_dict(row)
                d["facts"] = self._load_json(d.pop("facts_json", "[]"), [])
                d["entities"] = self._load_json(d.pop("entities_json", "[]"), [])
                d["tags"] = self._load_json(d.pop("tags_json", "[]"), [])
                out.append(d)
            return out

    # ------------------------------------------------------------------
    # Layer 2: Atomic Tenant Quota Reservations
    # ------------------------------------------------------------------

    def reserve_quota(
        self,
        tenant_id: str,
        *,
        operation: str,
        daily_limit: int,
        units: int = 1,
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        today = _today_utc()
        req_units = max(1, int(units))
        idem = (idempotency_key or "").strip()[:120]
        now = utc_now()

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"quota:{tid}:{operation}:{today}",))
            if idem:
                cur.execute(
                    self._ph(
                        """
                        SELECT reservation_id, units FROM tenant_quota_reservations
                        WHERE tenant_id = ? AND operation = ? AND quota_date = ? AND idempotency_key = ?
                        """
                    ),
                    (tid, operation, today, idem),
                )
                existing = cur.fetchone()
                if existing is not None:
                    ex = self._row_dict(existing)
                    return {
                        "reservation_id": ex["reservation_id"],
                        "replayed": True,
                        "operation": operation,
                        "quota_date": today,
                    }

            cur.execute(
                self._ph(
                    """
                    SELECT COALESCE(SUM(units), 0) AS used
                    FROM tenant_quota_reservations
                    WHERE tenant_id = ? AND operation = ? AND quota_date = ?
                    """
                ),
                (tid, operation, today),
            )
            used = int(self._row_dict(cur.fetchone()).get("used") or 0)
            if int(daily_limit) > 0 and used + req_units > int(daily_limit):
                raise QuotaExceededError(
                    f"Daily quota exceeded for {operation}: used {used}/{daily_limit}"
                )

            res_id = "qres-" + uuid.uuid4().hex[:14]
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_quota_reservations (
                        tenant_id, reservation_id, operation, quota_date,
                        units, idempotency_key, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """
                ),
                (tid, res_id, operation, today, req_units, idem, now),
            )
            return {
                "reservation_id": res_id,
                "replayed": False,
                "operation": operation,
                "quota_date": today,
                "used": used + req_units,
                "limit": int(daily_limit),
            }

    def get_daily_quota_usage(self, tenant_id: str) -> dict[str, int]:
        tid = _require_tenant(tenant_id)
        today = _today_utc()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT operation, COALESCE(SUM(units), 0) AS used
                    FROM tenant_quota_reservations
                    WHERE tenant_id = ? AND quota_date = ?
                    GROUP BY operation
                    """
                ),
                (tid, today),
            )
            return {str(self._row_dict(r)["operation"]): int(self._row_dict(r)["used"]) for r in cur.fetchall()}

    # ------------------------------------------------------------------
    # Layer 2: Tenant Radar Draft -> Idempotent Activation Lifecycle
    # ------------------------------------------------------------------

    def prune_expired_drafts(self, tenant_id: str) -> int:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    DELETE FROM tenant_radars
                    WHERE tenant_id = ? AND status = 'draft' AND draft_expires_at IS NOT NULL AND draft_expires_at < ?
                    """
                ),
                (tid, now),
            )
            return int(cur.rowcount or 0)

    def count_active_radars(self, tenant_id: str) -> int:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT COUNT(*) AS cnt FROM tenant_radars WHERE tenant_id = ? AND status = 'active'"),
                (tid,),
            )
            return int(self._row_dict(cur.fetchone()).get("cnt") or 0)

    def find_draft_by_idempotency(self, tenant_id: str, idempotency_key: str) -> dict[str, Any] | None:
        tid = _require_tenant(tenant_id)
        idem = (idempotency_key or "").strip()
        if not idem:
            return None
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    "SELECT * FROM tenant_radars WHERE tenant_id = ? AND draft_idempotency_key = ? LIMIT 1"
                ),
                (tid, idem),
            )
            row = cur.fetchone()
            return self._inflate_radar(self._row_dict(row)) if row is not None else None

    def save_radar_draft(
        self,
        tenant_id: str,
        *,
        intent_text: str,
        starter_pack_id: str,
        perspective: str,
        signal_threshold: str,
        language_pref: str,
        blueprint: RadarBlueprint,
        verifications: list[SourceVerificationResult],
        draft_ttl_hours: int = 24,
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        """Persist a side-effect-free draft radar. Does NOT touch active bindings or subscriber counts."""
        tid = _require_tenant(tenant_id)
        idem = (idempotency_key or "").strip()[:120]
        if idem:
            existing = self.find_draft_by_idempotency(tid, idem)
            if existing is not None:
                return existing

        radar_id = "rad-" + uuid.uuid4().hex[:12]
        now = utc_now()
        expires_at = _iso_after_hours(draft_ttl_hours)
        preview_payload = {
            "verifications": [v.model_dump(mode="json") for v in verifications],
            "coverage_assessment": blueprint.coverage_assessment,
            "coverage_note": blueprint.coverage_note,
        }
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_radars (
                        tenant_id, radar_id, name, intent_text, starter_pack_id,
                        domain_pack_version, facets_json,
                        perspective, signal_threshold, language_pref, status,
                        draft_idempotency_key, blueprint_json, preview_json,
                        muted_keywords_json, draft_expires_at,
                        radar_config_version, scoring_version, scoring_state,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, 1, 0, 'ready', ?, ?)
                    """
                ),
                (
                    tid,
                    radar_id,
                    blueprint.radar_name,
                    intent_text,
                    starter_pack_id,
                    blueprint.domain_pack_version,
                    json.dumps(blueprint.selected_facets or {}, ensure_ascii=False),
                    perspective,
                    signal_threshold,
                    language_pref,
                    idem,
                    json.dumps(blueprint.model_dump(mode="json"), ensure_ascii=False),
                    json.dumps(preview_payload, ensure_ascii=False),
                    json.dumps(blueprint.muted_keywords, ensure_ascii=False),
                    expires_at,
                    now,
                    now,
                ),
            )
            cur.execute(
                self._ph("SELECT * FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                (tid, radar_id),
            )
            return self._inflate_radar(self._row_dict(cur.fetchone()))

    def delete_radar_draft(self, tenant_id: str, radar_id: str) -> bool:
        """Cancel and cleanly erase an unactivated draft with zero residual bindings."""
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("DELETE FROM tenant_radars WHERE tenant_id = ? AND radar_id = ? AND status = 'draft'"),
                (tid, radar_id),
            )
            return int(cur.rowcount or 0) > 0

    def activate_radar_draft(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        max_active_radars: int,
        radar_name_override: str | None = None,
        topics_override: list[RadarTopicSpec] | None = None,
        muted_keywords_override: list[str] | None = None,
        selected_binding_ids: list[str] | None = None,
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        """Idempotently promote a tenant's draft radar to active and commit topics, bindings, and lenses."""
        tid = _require_tenant(tenant_id)
        idem = (idempotency_key or "").strip()[:120]
        now = utc_now()

        expired_deleted = False
        result_detail: dict[str, Any] | None = None

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"activate:{tid}",))
            now_dt = _now_dt()
            now = now_dt.isoformat()
            cur.execute(
                self._ph("SELECT * FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                (tid, radar_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError(radar_id)
            raw_row = self._row_dict(row)
            radar = self._inflate_radar(raw_row)

            # Idempotent replay if already activated with same key (or already active)
            if radar["status"] == "active":
                if not idem or radar.get("activate_idempotency_key") == idem:
                    result_detail = self._get_radar_detail_in_cur(cur, tid, radar_id)
                else:
                    raise ValueError("Radar already active with a different activation key")
            elif radar["status"] != "draft":
                raise ValueError(f"Radar {radar_id} is {radar['status']} and cannot be activated")
            else:
                expires_dt = _parse_utc_dt(raw_row.get("draft_expires_at"))
                if expires_dt is not None and expires_dt < now_dt:
                    cur.execute(
                        self._ph("DELETE FROM tenant_radars WHERE tenant_id = ? AND radar_id = ? AND status = 'draft'"),
                        (tid, radar_id),
                    )
                    expired_deleted = True
                else:
                    # Enforce active radar count limit atomically (0 = unlimited)
                    if int(max_active_radars) > 0:
                        cur.execute(
                            self._ph("SELECT COUNT(*) AS cnt FROM tenant_radars WHERE tenant_id = ? AND status = 'active'"),
                            (tid,),
                        )
                        active_cnt = int(self._row_dict(cur.fetchone()).get("cnt") or 0)
                        if active_cnt >= int(max_active_radars):
                            raise QuotaExceededError(f"Active radar limit reached ({active_cnt}/{max_active_radars})")

                    bp = RadarBlueprint.model_validate(radar["blueprint"])
                    final_name = (radar_name_override or bp.radar_name).strip()[:80] or bp.radar_name
                    final_topics = topics_override if topics_override is not None else bp.topics
                    final_muted = muted_keywords_override if muted_keywords_override is not None else bp.muted_keywords

                    verifications = [
                        SourceVerificationResult.model_validate(v)
                        for v in radar["preview"].get("verifications", [])
                    ]
                    selected_set = set(selected_binding_ids) if selected_binding_ids is not None else None
                    chosen_verifications = [
                        v
                        for v in verifications
                        if v.status in {"verified", "verifying"}
                        and (selected_set is None or v.binding_id in selected_set)
                    ]

                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_radars
                            SET name = ?, status = 'active', activate_idempotency_key = ?,
                                muted_keywords_json = ?, draft_expires_at = NULL, updated_at = ?
                            WHERE tenant_id = ? AND radar_id = ? AND status = 'draft'
                            """
                        ),
                        (final_name, idem, json.dumps(final_muted, ensure_ascii=False), now, tid, radar_id),
                    )
                    if int(cur.rowcount or 0) != 1:
                        raise ValueError(f"Concurrent state change prevented activating radar {radar_id}")

                    # Commit topics
                    cur.execute(self._ph("DELETE FROM tenant_topics WHERE tenant_id = ? AND radar_id = ?"), (tid, radar_id))
                    for topic in final_topics:
                        cur.execute(
                            self._ph(
                                """
                                INSERT INTO tenant_topics (
                                    tenant_id, radar_id, topic_id, name, keywords_json,
                                    weight, enabled, sample_count, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                                """
                            ),
                            (
                                tid,
                                radar_id,
                                topic.topic_id,
                                topic.name,
                                json.dumps(topic.keywords, ensure_ascii=False),
                                float(topic.weight),
                                bool(topic.enabled) if self.backend == "postgres" else int(bool(topic.enabled)),
                                now,
                            ),
                        )

                    # Commit verified source bindings (shared catalog vs tenant-private)
                    cur.execute(
                        self._ph("DELETE FROM tenant_source_bindings WHERE tenant_id = ? AND radar_id = ?"),
                        (tid, radar_id),
                    )
                    for v in chosen_verifications:
                        if v.scope == "shared_catalog":
                            canon_id = v.catalog_id or v.binding_id
                            cur.execute(
                                self._ph("SELECT canonical_source_id FROM canonical_sources WHERE canonical_source_id = ?"),
                                (canon_id,),
                            )
                            if cur.fetchone() is None:
                                continue
                            cur.execute(
                                self._ph(
                                    """
                                    INSERT INTO tenant_source_bindings (
                                        tenant_id, radar_id, binding_id, scope, canonical_source_id,
                                        private_kind, private_name, private_url, muted, signal_weight,
                                        verification_json, created_at, updated_at
                                    ) VALUES (?, ?, ?, 'shared_catalog', ?, '', '', '', ?, 1.0, ?, ?, ?)
                                    """
                                ),
                                (
                                    tid,
                                    radar_id,
                                    v.binding_id,
                                    canon_id,
                                    False if self.backend == "postgres" else 0,
                                    json.dumps(v.model_dump(mode="json"), ensure_ascii=False),
                                    now,
                                    now,
                                ),
                            )
                            cur.execute(
                                self._ph(
                                    """
                                    UPDATE canonical_sources
                                    SET subscriber_count = subscriber_count + 1, status = 'active', updated_at = ?
                                    WHERE canonical_source_id = ?
                                    """
                                ),
                                (now, canon_id),
                            )
                        else:
                            cur.execute(
                                self._ph(
                                    """
                                    INSERT INTO tenant_source_bindings (
                                        tenant_id, radar_id, binding_id, scope, canonical_source_id,
                                        private_kind, private_name, private_url, muted, signal_weight,
                                        verification_json, created_at, updated_at
                                    ) VALUES (?, ?, ?, 'tenant_private', NULL, ?, ?, ?, ?, 1.0, ?, ?, ?)
                                    """
                                ),
                                (
                                    tid,
                                    radar_id,
                                    v.binding_id,
                                    v.kind,
                                    v.name,
                                    v.url,
                                    False if self.backend == "postgres" else 0,
                                    json.dumps(v.model_dump(mode="json"), ensure_ascii=False),
                                    now,
                                    now,
                                ),
                            )

                    # Commit starter lenses
                    cur.execute(self._ph("DELETE FROM tenant_lenses WHERE tenant_id = ? AND radar_id = ?"), (tid, radar_id))
                    for lens in bp.starter_lenses:
                        cur.execute(
                            self._ph(
                                """
                                INSERT INTO tenant_lenses (
                                    tenant_id, radar_id, lens_id, name, description,
                                    criteria_json, voice_auto_broadcast, updated_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                                """
                            ),
                            (
                                tid,
                                radar_id,
                                lens.lens_id,
                                lens.name,
                                lens.description,
                                json.dumps(lens.model_dump(mode="json"), ensure_ascii=False),
                                False if self.backend == "postgres" else 0,
                                now,
                            ),
                        )

                    result_detail = self._get_radar_detail_in_cur(cur, tid, radar_id)

        if expired_deleted:
            raise ValueError("Draft radar has expired; please generate a new preview")
        assert result_detail is not None
        return result_detail

    def list_radars(self, tenant_id: str, *, include_drafts: bool = True) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            if include_drafts:
                cur.execute(
                    self._ph(
                        "SELECT * FROM tenant_radars WHERE tenant_id = ? AND status IN ('active', 'draft') ORDER BY updated_at DESC"
                    ),
                    (tid,),
                )
            else:
                cur.execute(
                    self._ph(
                        "SELECT * FROM tenant_radars WHERE tenant_id = ? AND status = 'active' ORDER BY updated_at DESC"
                    ),
                    (tid,),
                )
            return [self._inflate_radar(self._row_dict(r)) for r in cur.fetchall()]

    def get_radar_detail(self, tenant_id: str, radar_id: str) -> dict[str, Any] | None:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            return self._get_radar_detail_in_cur(cur, tid, radar_id)

    def _get_radar_detail_in_cur(self, cur: Any, tid: str, radar_id: str) -> dict[str, Any] | None:
        cur.execute(
            self._ph("SELECT * FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
            (tid, radar_id),
        )
        row = cur.fetchone()
        if row is None:
            return None
        radar = self._inflate_radar(self._row_dict(row))

        cur.execute(
            self._ph("SELECT * FROM tenant_topics WHERE tenant_id = ? AND radar_id = ? ORDER BY weight DESC, topic_id ASC"),
            (tid, radar_id),
        )
        radar["topics"] = [
            {
                "topic_id": self._row_dict(r)["topic_id"],
                "name": self._row_dict(r)["name"],
                "keywords": self._load_json(self._row_dict(r)["keywords_json"], []),
                "weight": float(self._row_dict(r)["weight"]),
                "enabled": bool(self._row_dict(r)["enabled"]),
                "sample_count": int(self._row_dict(r)["sample_count"]),
            }
            for r in cur.fetchall()
        ]

        cur.execute(
            self._ph(
                """
                SELECT b.*, c.name AS canonical_name, c.kind AS canonical_kind,
                       c.url AS canonical_url, c.repo AS canonical_repo
                FROM tenant_source_bindings b
                LEFT JOIN canonical_sources c ON b.canonical_source_id = c.canonical_source_id
                WHERE b.tenant_id = ? AND b.radar_id = ?
                ORDER BY b.created_at ASC
                """
            ),
            (tid, radar_id),
        )
        bindings: list[dict[str, Any]] = []
        for r in cur.fetchall():
            d = self._row_dict(r)
            bindings.append(
                {
                    "binding_id": d["binding_id"],
                    "scope": d["scope"],
                    "canonical_source_id": d["canonical_source_id"],
                    "kind": d["canonical_kind"] if d["scope"] == "shared_catalog" else d["private_kind"],
                    "name": d["canonical_name"] if d["scope"] == "shared_catalog" else d["private_name"],
                    "url": d["canonical_url"] if d["scope"] == "shared_catalog" else d["private_url"],
                    "repo": d["canonical_repo"] or "",
                    "muted": bool(d["muted"]),
                    "signal_weight": float(d["signal_weight"]),
                    "verification": self._load_json(d["verification_json"], {}),
                }
            )
        radar["sources"] = bindings

        cur.execute(
            self._ph("SELECT * FROM tenant_lenses WHERE tenant_id = ? AND radar_id = ? ORDER BY lens_id ASC"),
            (tid, radar_id),
        )
        radar["lenses"] = [
            {
                "lens_id": self._row_dict(r)["lens_id"],
                "name": self._row_dict(r)["name"],
                "description": self._row_dict(r)["description"],
                "criteria": self._load_json(self._row_dict(r)["criteria_json"], {}),
                "voice_auto_broadcast": bool(self._row_dict(r)["voice_auto_broadcast"]),
            }
            for r in cur.fetchall()
        ]
        return radar

    def _inflate_radar(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "radar_id": row["radar_id"],
            "name": row["name"],
            "intent_text": row["intent_text"],
            "starter_pack_id": row["starter_pack_id"],
            "domain_pack_version": str(row.get("domain_pack_version") or "1.0"),
            "selected_facets": self._load_json(row.get("facets_json"), {}),
            "radar_config_version": int(row.get("radar_config_version") or 1),
            "scoring_version": int(row.get("scoring_version") or 0),
            "scoring_state": str(row.get("scoring_state") or "ready"),
            "perspective": row["perspective"],
            "signal_threshold": row["signal_threshold"],
            "language_pref": row["language_pref"],
            "status": row["status"],
            "draft_idempotency_key": row.get("draft_idempotency_key", ""),
            "activate_idempotency_key": row.get("activate_idempotency_key", ""),
            "blueprint": self._load_json(row.get("blueprint_json"), {}),
            "preview": self._load_json(row.get("preview_json"), {}),
            "muted_keywords": self._load_json(row.get("muted_keywords_json"), []),
            "draft_expires_at": str(row.get("draft_expires_at") or ""),
            "created_at": str(row.get("created_at") or ""),
            "updated_at": str(row.get("updated_at") or ""),
        }

    # ------------------------------------------------------------------
    # Layer 2: Tenant Item States, Feedback & Reversible Evolution
    # ------------------------------------------------------------------

    def upsert_tenant_item_state(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        item_id: str,
        score: float,
        priority_tier: str,
        match_reasons: list[dict[str, str]],
    ) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_item_states (
                        tenant_id, radar_id, item_id, score, priority_tier,
                        match_reasons_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, radar_id, item_id) DO UPDATE SET
                        score = excluded.score,
                        priority_tier = excluded.priority_tier,
                        match_reasons_json = excluded.match_reasons_json,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    tid,
                    radar_id,
                    item_id,
                    float(score),
                    priority_tier,
                    json.dumps(match_reasons, ensure_ascii=False),
                    now,
                ),
            )

    def upsert_tenant_private_item(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        item_id: str,
        binding_id: str,
        source_name: str,
        title: str,
        url: str,
        summary_zh: str = "",
        summary_en: str = "",
        entities: list[str] | None = None,
        tags: list[str] | None = None,
        score: float = 5.0,
        priority_tier: str = "P2",
        match_reasons: list[dict[str, str]] | None = None,
        published_at: str = "",
    ) -> None:
        """Persist an item fetched from a tenant-private source strictly inside Layer 2 (never enters global_items)."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        pub = published_at or now
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_private_items (
                        tenant_id, radar_id, item_id, binding_id, source_name, source_type,
                        title, url, summary_zh, summary_en, entities_json, tags_json,
                        score, priority_tier, match_reasons_json, published_at, collected_at
                    ) VALUES (?, ?, ?, ?, ?, 'tenant_private', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, radar_id, item_id) DO UPDATE SET
                        summary_zh = excluded.summary_zh,
                        summary_en = excluded.summary_en,
                        entities_json = excluded.entities_json,
                        tags_json = excluded.tags_json,
                        score = excluded.score,
                        priority_tier = excluded.priority_tier,
                        match_reasons_json = excluded.match_reasons_json
                    """
                ),
                (
                    tid,
                    radar_id,
                    item_id,
                    binding_id,
                    source_name,
                    title,
                    url,
                    summary_zh,
                    summary_en,
                    json.dumps(entities or [], ensure_ascii=False),
                    json.dumps(tags or [], ensure_ascii=False),
                    float(score),
                    priority_tier,
                    json.dumps(match_reasons or [], ensure_ascii=False),
                    pub,
                    now,
                ),
            )

    def list_radar_feed(self, tenant_id: str, radar_id: str, *, limit: int = 40) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        lim = max(1, min(int(limit), 100))
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT s.item_id, s.score, s.priority_tier, s.match_reasons_json,
                           s.is_read, s.feedback_label, s.feedback_note,
                           g.source_name, g.source_type, g.title, g.url,
                           g.summary_zh, g.summary_en, g.entities_json, g.tags_json,
                           g.published_at, g.canonical_source_id, g.source_origin,
                           g.published_at_verified, c.license_policy_json,
                           'shared_catalog' AS scope
                    FROM tenant_item_states s
                    JOIN global_items g ON s.item_id = g.item_id
                    JOIN tenant_source_bindings b
                      ON b.tenant_id = s.tenant_id
                     AND b.radar_id = s.radar_id
                     AND b.canonical_source_id = g.canonical_source_id
                     AND b.scope = 'shared_catalog'
                     AND b.muted = ?
                    JOIN canonical_sources c ON c.canonical_source_id = g.canonical_source_id
                    WHERE s.tenant_id = ? AND s.radar_id = ?
                    ORDER BY s.score DESC, g.published_at DESC
                    LIMIT ?
                    """
                ),
                (self._b(False), tid, radar_id, lim),
            )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self._row_dict(r)
                lic = self._load_json(d.get("license_policy_json"), {})
                if not (isinstance(lic, dict) and bool(lic.get("allow_ingest")) and bool(lic.get("allow_display_in_app"))):
                    continue
                out.append(
                    {
                        "item_id": d["item_id"],
                        "scope": "shared_catalog",
                        "canonical_source_id": d["canonical_source_id"],
                        "source_name": d["source_name"],
                        "source_type": d["source_type"],
                        "title": d["title"],
                        "url": d["url"],
                        "summary_zh": d["summary_zh"],
                        "summary_en": d["summary_en"],
                        "entities": self._load_json(d["entities_json"], []),
                        "tags": self._load_json(d["tags_json"], []),
                        "published_at": str(d["published_at"]),
                        "score": float(d["score"]),
                        "priority_tier": d["priority_tier"],
                        "match_reasons": self._load_json(d["match_reasons_json"], []),
                        "is_read": bool(d["is_read"]),
                        "feedback_label": d["feedback_label"],
                    }
                )

            cur.execute(
                self._ph(
                    """
                    SELECT item_id, binding_id, source_name, source_type, title, url,
                           summary_zh, summary_en, entities_json, tags_json,
                           score, priority_tier, match_reasons_json, is_read,
                           feedback_label, published_at
                    FROM tenant_private_items
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY score DESC, published_at DESC
                    LIMIT ?
                    """
                ),
                (tid, radar_id, lim),
            )
            for r in cur.fetchall():
                d = self._row_dict(r)
                out.append(
                    {
                        "item_id": d["item_id"],
                        "scope": "tenant_private",
                        "canonical_source_id": "",
                        "binding_id": d["binding_id"],
                        "source_name": d["source_name"],
                        "source_type": d["source_type"],
                        "title": d["title"],
                        "url": d["url"],
                        "summary_zh": d["summary_zh"],
                        "summary_en": d["summary_en"],
                        "entities": self._load_json(d["entities_json"], []),
                        "tags": self._load_json(d["tags_json"], []),
                        "published_at": str(d["published_at"]),
                        "score": float(d["score"]),
                        "priority_tier": d["priority_tier"],
                        "match_reasons": self._load_json(d["match_reasons_json"], []),
                        "is_read": bool(d["is_read"]),
                        "feedback_label": d["feedback_label"],
                    }
                )
            out.sort(key=lambda x: (-float(x["score"]), str(x["published_at"])), reverse=False)
            return out[:lim]

    def record_tenant_feedback(
        self,
        tenant_id: str,
        radar_id: str,
        item_id: str,
        *,
        label: str,
        note: str = "",
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        mark_read = label in {"not_interested", "ignored", "irrelevant", "dismissed"}
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT s.item_id, g.canonical_source_id, g.source_name, g.tags_json, g.entities_json
                    FROM tenant_item_states s
                    JOIN global_items g ON s.item_id = g.item_id
                    WHERE s.tenant_id = ? AND s.radar_id = ? AND s.item_id = ?
                    """
                ),
                (tid, radar_id, item_id),
            )
            row = cur.fetchone()
            if row is None:
                # Fallback to tenant_private_items so private-source items support feedback too
                cur.execute(
                    self._ph(
                        """
                        SELECT item_id, binding_id, source_name, tags_json, entities_json
                        FROM tenant_private_items
                        WHERE tenant_id = ? AND radar_id = ? AND item_id = ?
                        """
                    ),
                    (tid, radar_id, item_id),
                )
                prow = cur.fetchone()
                if prow is None:
                    raise KeyError(item_id)
                pinfo = self._row_dict(prow)
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_private_items
                        SET feedback_label = ?, feedback_note = ?, feedback_at = ?,
                            is_read = CASE WHEN ? THEN ? ELSE is_read END
                        WHERE tenant_id = ? AND radar_id = ? AND item_id = ?
                        """
                    ),
                    (
                        label,
                        note[:240],
                        now,
                        bool(mark_read) if self.backend == "postgres" else (1 if mark_read else 0),
                        True if self.backend == "postgres" else 1,
                        tid,
                        radar_id,
                        item_id,
                    ),
                )
                return {
                    "item_id": item_id,
                    "canonical_source_id": "",
                    "binding_id": pinfo["binding_id"],
                    "source_name": pinfo["source_name"],
                    "tags": self._load_json(pinfo["tags_json"], []),
                    "entities": self._load_json(pinfo["entities_json"], []),
                    "label": label,
                }
            info = self._row_dict(row)
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_item_states
                    SET feedback_label = ?, feedback_note = ?, feedback_at = ?,
                        is_read = CASE WHEN ? THEN ? ELSE is_read END,
                        updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ? AND item_id = ?
                    """
                ),
                (
                    label,
                    note[:240],
                    now,
                    bool(mark_read) if self.backend == "postgres" else (1 if mark_read else 0),
                    True if self.backend == "postgres" else 1,
                    now,
                    tid,
                    radar_id,
                    item_id,
                ),
            )
            return {
                "item_id": item_id,
                "canonical_source_id": info["canonical_source_id"],
                "source_name": info["source_name"],
                "tags": self._load_json(info["tags_json"], []),
                "entities": self._load_json(info["entities_json"], []),
                "label": label,
            }

    def list_tenant_feedback_history(self, tenant_id: str, radar_id: str) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT s.item_id, s.feedback_label, s.feedback_at,
                           g.canonical_source_id, g.source_name, g.tags_json, g.entities_json
                    FROM tenant_item_states s
                    JOIN global_items g ON s.item_id = g.item_id
                    WHERE s.tenant_id = ? AND s.radar_id = ? AND s.feedback_label <> ''
                    ORDER BY s.feedback_at DESC
                    """
                ),
                (tid, radar_id),
            )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self._row_dict(r)
                out.append(
                    {
                        "item_id": d["item_id"],
                        "label": d["feedback_label"],
                        "feedback_at": str(d["feedback_at"] or ""),
                        "canonical_source_id": d["canonical_source_id"],
                        "source_name": d["source_name"],
                        "tags": self._load_json(d["tags_json"], []),
                        "entities": self._load_json(d["entities_json"], []),
                    }
                )
            cur.execute(
                self._ph(
                    """
                    SELECT item_id, feedback_label, feedback_at,
                           binding_id, source_name, tags_json, entities_json
                    FROM tenant_private_items
                    WHERE tenant_id = ? AND radar_id = ? AND feedback_label <> ''
                    ORDER BY feedback_at DESC
                    """
                ),
                (tid, radar_id),
            )
            for r in cur.fetchall():
                d = self._row_dict(r)
                out.append(
                    {
                        "item_id": d["item_id"],
                        "label": d["feedback_label"],
                        "feedback_at": str(d["feedback_at"] or ""),
                        "canonical_source_id": "",
                        "binding_id": d["binding_id"],
                        "source_name": d["source_name"],
                        "tags": self._load_json(d["tags_json"], []),
                        "entities": self._load_json(d["entities_json"], []),
                    }
                )
            out.sort(key=lambda x: str(x.get("feedback_at") or ""), reverse=True)
            return out

    def update_topic_weight(
        self,
        tenant_id: str,
        radar_id: str,
        topic_id: str,
        *,
        weight: float,
        sample_count: int,
    ) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_topics
                    SET weight = ?, sample_count = ?, updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ? AND topic_id = ?
                    """
                ),
                (round(max(0.4, min(2.4, float(weight))), 3), int(sample_count), now, tid, radar_id, topic_id),
            )
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_radars
                    SET radar_config_version = radar_config_version + 1,
                        scoring_state = 'rescoring',
                        updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ?
                    """
                ),
                (now, tid, radar_id),
            )

    def create_evolution_suggestion(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        kind: str,
        title: str,
        reason: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        sid = "sug-" + uuid.uuid4().hex[:12]
        with self._tx(tid) as cur:
            # Avoid duplicate pending suggestions with identical kind + title
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_evolution_suggestions
                    WHERE tenant_id = ? AND radar_id = ? AND kind = ? AND title = ? AND status = 'pending'
                    LIMIT 1
                    """
                ),
                (tid, radar_id, kind, title),
            )
            existing = cur.fetchone()
            if existing is not None:
                return self._inflate_suggestion(self._row_dict(existing))

            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_evolution_suggestions (
                        tenant_id, radar_id, suggestion_id, kind, title, reason,
                        payload_json, snapshot_before_json, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, '{}', 'pending', ?, ?)
                    """
                ),
                (tid, radar_id, sid, kind, title, reason, json.dumps(payload, ensure_ascii=False), now, now),
            )
            cur.execute(
                self._ph(
                    "SELECT * FROM tenant_evolution_suggestions WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?"
                ),
                (tid, radar_id, sid),
            )
            return self._inflate_suggestion(self._row_dict(cur.fetchone()))

    def list_evolution_suggestions(self, tenant_id: str, radar_id: str) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_evolution_suggestions
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY created_at DESC
                    """
                ),
                (tid, radar_id),
            )
            return [self._inflate_suggestion(self._row_dict(r)) for r in cur.fetchall()]

    def act_on_evolution_suggestion(
        self,
        tenant_id: str,
        radar_id: str,
        suggestion_id: str,
        *,
        action: str,
    ) -> dict[str, Any]:
        """Apply, dismiss, or revert a structural suggestion safely with snapshot rollback."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_evolution_suggestions
                    WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?
                    """
                ),
                (tid, radar_id, suggestion_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError(suggestion_id)
            sug = self._inflate_suggestion(self._row_dict(row))
            payload = sug["payload"]

            if action == "dismiss":
                cur.execute(
                    self._ph(
                        "UPDATE tenant_evolution_suggestions SET status = 'dismissed', updated_at = ? WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?"
                    ),
                    (now, tid, radar_id, suggestion_id),
                )
            elif action == "apply":
                if sug["status"] == "applied":
                    return sug
                snapshot: dict[str, Any] = {}
                if sug["kind"] == "add_topic":
                    topic_id = str(payload["topic_id"])
                    snapshot = {"existed": False, "topic_id": topic_id}
                    cur.execute(
                        self._ph(
                            """
                            INSERT INTO tenant_topics (
                                tenant_id, radar_id, topic_id, name, keywords_json,
                                weight, enabled, sample_count, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                            ON CONFLICT (tenant_id, radar_id, topic_id) DO UPDATE SET
                                enabled = excluded.enabled,
                                updated_at = excluded.updated_at
                            """
                        ),
                        (
                            tid,
                            radar_id,
                            topic_id,
                            str(payload["name"]),
                            json.dumps(payload.get("keywords") or [payload["name"]], ensure_ascii=False),
                            float(payload.get("weight", 1.3)),
                            True if self.backend == "postgres" else 1,
                            now,
                        ),
                    )
                elif sug["kind"] in {"mute_source", "retire_source"}:
                    canon_id = str(payload.get("canonical_source_id") or "")
                    cur.execute(
                        self._ph(
                            """
                            SELECT binding_id, muted FROM tenant_source_bindings
                            WHERE tenant_id = ? AND radar_id = ? AND canonical_source_id = ?
                            """
                        ),
                        (tid, radar_id, canon_id),
                    )
                    b = cur.fetchone()
                    if b is not None:
                        bd = self._row_dict(b)
                        snapshot = {"binding_id": bd["binding_id"], "prev_muted": bool(bd["muted"])}
                        cur.execute(
                            self._ph(
                                """
                                UPDATE tenant_source_bindings
                                SET muted = ?, updated_at = ?
                                WHERE tenant_id = ? AND radar_id = ? AND binding_id = ?
                                """
                            ),
                            (True if self.backend == "postgres" else 1, now, tid, radar_id, bd["binding_id"]),
                        )
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_evolution_suggestions
                        SET status = 'applied', snapshot_before_json = ?, updated_at = ?
                        WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?
                        """
                    ),
                    (json.dumps(snapshot, ensure_ascii=False), now, tid, radar_id, suggestion_id),
                )
            elif action == "revert":
                if sug["status"] != "applied":
                    raise ValueError("Only applied suggestions can be reverted")
                snap = sug.get("snapshot_before") or {}
                if sug["kind"] == "add_topic" and snap.get("topic_id"):
                    cur.execute(
                        self._ph("DELETE FROM tenant_topics WHERE tenant_id = ? AND radar_id = ? AND topic_id = ?"),
                        (tid, radar_id, str(snap["topic_id"])),
                    )
                elif sug["kind"] in {"mute_source", "retire_source"} and snap.get("binding_id"):
                    prev_m = bool(snap.get("prev_muted", False))
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_source_bindings
                            SET muted = ?, updated_at = ?
                            WHERE tenant_id = ? AND radar_id = ? AND binding_id = ?
                            """
                        ),
                        (
                            prev_m if self.backend == "postgres" else int(prev_m),
                            now,
                            tid,
                            radar_id,
                            str(snap["binding_id"]),
                        ),
                    )
                cur.execute(
                    self._ph(
                        "UPDATE tenant_evolution_suggestions SET status = 'reverted', updated_at = ? WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?"
                    ),
                    (now, tid, radar_id, suggestion_id),
                )
            else:
                raise ValueError(f"Unsupported action: {action}")

            if action in {"apply", "revert"}:
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_radars
                        SET radar_config_version = radar_config_version + 1,
                            scoring_state = 'rescoring',
                            updated_at = ?
                        WHERE tenant_id = ? AND radar_id = ?
                        """
                    ),
                    (now, tid, radar_id),
                )
            cur.execute(
                self._ph(
                    "SELECT * FROM tenant_evolution_suggestions WHERE tenant_id = ? AND radar_id = ? AND suggestion_id = ?"
                ),
                (tid, radar_id, suggestion_id),
            )
            return self._inflate_suggestion(self._row_dict(cur.fetchone()))

    # ------------------------------------------------------------------
    # Layer 2: Per-Tenant LLM Gateway Config (AURELIS Official / BYOK)
    # ------------------------------------------------------------------

    def get_tenant_llm_config(self, tenant_id: str) -> dict[str, Any] | None:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT * FROM tenant_llm_configs WHERE tenant_id = ?"),
                (tid,),
            )
            row = cur.fetchone()
            if row is None:
                return None
            d = self._row_dict(row)
            return {
                "tenant_id": d["tenant_id"],
                "mode": d["mode"],
                "base_url": d["base_url"],
                "model": d["model"],
                "api_key_ciphertext": d.get("api_key_ciphertext") or "",
                "api_key_masked": d.get("api_key_masked") or "",
                "has_api_key": bool(d.get("api_key_ciphertext")),
                "last_test_ok": None if d.get("last_test_ok") is None else bool(d["last_test_ok"]),
                "last_test_message": d.get("last_test_message") or "",
                "last_test_at": str(d.get("last_test_at") or ""),
                "updated_at": str(d.get("updated_at") or ""),
            }

    def upsert_tenant_llm_config(
        self,
        tenant_id: str,
        *,
        mode: str,
        base_url: str,
        model: str,
        api_key_ciphertext: str,
        api_key_masked: str,
        expected_updated_at: str | None = None,
        require_confirm_clear_saved_key: bool = False,
        confirm_clear_saved_key: bool = False,
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        now_dt = datetime.now(timezone.utc)
        new_ver = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self._tx(tid) as cur:
            lock_sql = (
                "SELECT mode, api_key_ciphertext, updated_at FROM tenant_llm_configs WHERE tenant_id = ? FOR UPDATE"
                if self.backend == "postgres"
                else "SELECT mode, api_key_ciphertext, updated_at FROM tenant_llm_configs WHERE tenant_id = ?"
            )
            cur.execute(self._ph(lock_sql), (tid,))
            row = cur.fetchone()
            existing = self._row_dict(row) if row is not None else None
            current_ver = str((existing or {}).get("updated_at") or "")
            if expected_updated_at is not None and current_ver != expected_updated_at:
                raise LLMConfigVersionConflictError(
                    "Model gateway configuration changed concurrently; please refresh and retry"
                )
            has_existing_own_key = bool(
                existing
                and existing.get("api_key_ciphertext")
                and existing.get("mode") != "aurelis_managed"
            )
            if require_confirm_clear_saved_key and mode == "aurelis_managed" and has_existing_own_key:
                if not confirm_clear_saved_key:
                    raise LLMConfigVersionConflictError(
                        "Switching to aurelis_managed clears your saved API Key; set confirm_clear_saved_key=true to confirm"
                    )
                if not expected_updated_at or expected_updated_at != current_ver:
                    raise LLMConfigVersionConflictError(
                        "Clearing a saved API Key requires matching expected_updated_at config version"
                    )
            if current_ver and new_ver <= current_ver:
                try:
                    prev_dt = datetime.fromisoformat(current_ver.replace("Z", "+00:00"))
                    new_ver = (prev_dt + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                except ValueError:
                    new_ver = f"{new_ver}-{secrets.token_hex(3)}"
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_llm_configs (
                        tenant_id, mode, base_url, model, api_key_ciphertext,
                        api_key_masked, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id) DO UPDATE SET
                        mode = excluded.mode,
                        base_url = excluded.base_url,
                        model = excluded.model,
                        api_key_ciphertext = excluded.api_key_ciphertext,
                        api_key_masked = excluded.api_key_masked,
                        updated_at = excluded.updated_at
                    """
                ),
                (tid, mode, base_url, model, api_key_ciphertext, api_key_masked, new_ver, new_ver),
            )
        res = self.get_tenant_llm_config(tid)
        assert res is not None
        return res

    def record_tenant_llm_test_result(
        self,
        tenant_id: str,
        *,
        ok: bool,
        message: str,
        expected_updated_at: str | None = None,
    ) -> None:
        """Persist connectivity test metadata without mutating config version (`updated_at`)."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            if expected_updated_at is not None:
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_llm_configs
                        SET last_test_ok = ?, last_test_message = ?, last_test_at = ?
                        WHERE tenant_id = ? AND updated_at = ?
                        """
                    ),
                    (
                        bool(ok) if self.backend == "postgres" else (1 if ok else 0),
                        (message or "")[:240],
                        now,
                        tid,
                        expected_updated_at,
                    ),
                )
            else:
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_llm_configs
                        SET last_test_ok = ?, last_test_message = ?, last_test_at = ?
                        WHERE tenant_id = ?
                        """
                    ),
                    (
                        bool(ok) if self.backend == "postgres" else (1 if ok else 0),
                        (message or "")[:240],
                        now,
                        tid,
                    ),
                )

    # ------------------------------------------------------------------
    # Layer 2: Self-Filled Tenant Personal Context Profile & Trend Reports
    # ------------------------------------------------------------------

    def get_tenant_context_profile(self, tenant_id: str) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT * FROM tenant_context_profiles WHERE tenant_id = ?"),
                (tid,),
            )
            row = cur.fetchone()
            if row is None:
                return {
                    "tenant_id": tid,
                    "role_title": "",
                    "current_projects": "",
                    "current_goals": "",
                    "focus_entities": [],
                    "constraints_or_risks": "",
                    "is_filled": False,
                    "updated_at": "",
                }
            d = self._row_dict(row)
            ents = self._load_json(d.get("focus_entities_json"), [])
            is_filled = bool(
                (d.get("role_title") or "").strip()
                or (d.get("current_projects") or "").strip()
                or (d.get("current_goals") or "").strip()
                or ents
                or (d.get("constraints_or_risks") or "").strip()
            )
            return {
                "tenant_id": tid,
                "role_title": d.get("role_title") or "",
                "current_projects": d.get("current_projects") or "",
                "current_goals": d.get("current_goals") or "",
                "focus_entities": ents,
                "constraints_or_risks": d.get("constraints_or_risks") or "",
                "is_filled": is_filled,
                "updated_at": str(d.get("updated_at") or ""),
            }

    def _acquire_tenant_profile_lock(self, cur: Any, tid: str) -> None:
        """Serialize profile updates/clears against trend & briefing commits for the same tenant."""
        if self.backend == "postgres":
            cur.execute("SELECT pg_advisory_xact_lock(hashtext('tenant_profile:' || %s))", (tid,))

    def upsert_tenant_context_profile(
        self,
        tenant_id: str,
        *,
        role_title: str,
        current_projects: str,
        current_goals: str,
        focus_entities: list[str],
        constraints_or_risks: str,
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        clean_role = (role_title or "").strip()[:120]
        clean_projects = (current_projects or "").strip()[:1200]
        clean_goals = (current_goals or "").strip()[:1200]
        clean_entities = list(focus_entities or [])
        clean_risks = (constraints_or_risks or "").strip()[:800]
        is_cleared = not (clean_role or clean_projects or clean_goals or clean_entities or clean_risks)
        with self._tx(tid, immediate=True) as cur:
            self._acquire_tenant_profile_lock(cur, tid)
            # Strictly monotonic microsecond-precision UTC ISO revision serialized under tenant profile lock
            cur.execute(
                self._ph("SELECT updated_at FROM tenant_context_profiles WHERE tenant_id = ?"),
                (tid,),
            )
            prev_row = cur.fetchone()
            now_dt = datetime.now(timezone.utc)
            if prev_row is not None:
                prev_raw = str(self._row_dict(prev_row).get("updated_at") or "")
                try:
                    prev_dt = datetime.fromisoformat(prev_raw.replace("Z", "+00:00"))
                    if prev_dt.tzinfo is None:
                        prev_dt = prev_dt.replace(tzinfo=timezone.utc)
                    if now_dt <= prev_dt:
                        now_dt = prev_dt + timedelta(microseconds=1)
                except ValueError:
                    pass
            now = now_dt.isoformat()
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_context_profiles (
                        tenant_id, role_title, current_projects, current_goals,
                        focus_entities_json, constraints_or_risks, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id) DO UPDATE SET
                        role_title = excluded.role_title,
                        current_projects = excluded.current_projects,
                        current_goals = excluded.current_goals,
                        focus_entities_json = excluded.focus_entities_json,
                        constraints_or_risks = excluded.constraints_or_risks,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    tid,
                    clean_role,
                    clean_projects,
                    clean_goals,
                    json.dumps(clean_entities, ensure_ascii=False),
                    clean_risks,
                    now,
                    now,
                ),
            )
            if is_cleared:
                # Atomic Right-to-Erase (serialized under tenant profile lock):
                # 1. Delete historical personalized trend reports that embedded old personal context
                cur.execute(
                    self._ph("DELETE FROM tenant_trend_reports WHERE tenant_id = ?"),
                    (tid,),
                )
                # 2. Rebuild ALL historical personalized briefings strictly from frozen evidence
                #    (NEVER reusing any LLM-derived headline, executive_summary, trends, or inferences_and_rumors!)
                cur.execute(
                    self._ph(
                        """
                        SELECT b.briefing_id, b.radar_id, b.kind, b.window_key, b.window_start_utc,
                               b.window_end_utc, b.timezone, b.status, b.synthesis_mode, b.title,
                               b.structured_json, b.evidence_snapshot_json,
                               b.profile_snapshot_json, b.citation_audit_json, b.source_license_snapshot_json,
                               r.name AS radar_name
                        FROM tenant_briefings b
                        LEFT JOIN tenant_radars r
                          ON r.tenant_id = b.tenant_id AND r.radar_id = b.radar_id
                        WHERE b.tenant_id = ?
                        """
                    ),
                    (tid,),
                )
                from .briefings import rebuild_neutral_briefing_from_evidence

                for raw_b in cur.fetchall():
                    bd = self._row_dict(raw_b)
                    psnap = self._load_json(bd.get("profile_snapshot_json"), {})
                    st = self._load_json(bd.get("structured_json"), {})
                    already_scrubbed = bool(psnap.get("profile_cleared")) and not psnap.get("is_filled")
                    has_personal = bool(
                        psnap.get("is_filled")
                        or str(psnap.get("role_title") or "").strip()
                        or str(st.get("relevance_to_your_work") or "").strip()
                        or (str(bd.get("synthesis_mode") or "") == "llm" and not already_scrubbed)
                    )
                    if not has_personal:
                        continue
                    ev_snap = self._load_json(bd.get("evidence_snapshot_json"), [])
                    src_lics = self._load_json(bd.get("source_license_snapshot_json"), {})
                    rebuilt = rebuild_neutral_briefing_from_evidence(
                        radar_name=str(bd.get("radar_name") or "专属雷达"),
                        kind=str(bd.get("kind") or "daily"),
                        status=str(bd.get("status") or "ready"),
                        window={
                            "window_key": str(bd.get("window_key") or ""),
                            "window_start_utc": str(bd.get("window_start_utc") or ""),
                            "window_end_utc": str(bd.get("window_end_utc") or ""),
                            "timezone": str(bd.get("timezone") or "Asia/Shanghai"),
                        },
                        evidence_snapshot=ev_snap if isinstance(ev_snap, list) else [],
                        live_licenses_by_source=src_lics if isinstance(src_lics, dict) else None,
                    )
                    new_psnap = {"is_filled": False, "profile_cleared": True}
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_briefings
                            SET synthesis_mode = ?,
                                title = ?,
                                structured_json = ?,
                                citation_audit_json = ?,
                                profile_snapshot_json = ?,
                                markdown = ?
                            WHERE tenant_id = ? AND briefing_id = ?
                            """
                        ),
                        (
                            "deterministic" if str(bd.get("status") or "ready") == "ready" else "empty",
                            rebuilt["title"][:240],
                            json.dumps(rebuilt["structured"], ensure_ascii=False),
                            json.dumps(rebuilt["citation_audit"], ensure_ascii=False),
                            json.dumps(new_psnap, ensure_ascii=False),
                            rebuilt["markdown"],
                            tid,
                            str(bd["briefing_id"]),
                        ),
                    )
        return self.get_tenant_context_profile(tid)

    def save_tenant_trend_report(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        synthesis_mode: str,
        window_hours: int,
        headline: str,
        executive_brief: str,
        trends: list[dict[str, Any]],
        profile_snapshot: dict[str, Any],
        expected_profile_updated_at: str | None = None,
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        report_id = "trd-" + uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc).isoformat()
        with self._tx(tid, immediate=True) as cur:
            self._acquire_tenant_profile_lock(cur, tid)
            if expected_profile_updated_at is not None:
                cur.execute(
                    self._ph("SELECT updated_at FROM tenant_context_profiles WHERE tenant_id = ?"),
                    (tid,),
                )
                prow = cur.fetchone()
                cur_upd = str(self._row_dict(prow).get("updated_at") or "") if prow is not None else ""
                if cur_upd != expected_profile_updated_at:
                    raise ProfileVersionMismatchError("Personal profile changed during trend synthesis; stale report discarded")
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_trend_reports (
                        tenant_id, report_id, radar_id, synthesis_mode, window_hours,
                        headline, executive_brief, trends_json, profile_snapshot_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """
                ),
                (
                    tid,
                    report_id,
                    radar_id,
                    synthesis_mode,
                    int(window_hours),
                    (headline or "")[:240],
                    (executive_brief or "")[:2000],
                    json.dumps(trends, ensure_ascii=False),
                    json.dumps(profile_snapshot, ensure_ascii=False),
                    now,
                ),
            )
            cur.execute(
                self._ph("SELECT * FROM tenant_trend_reports WHERE tenant_id = ? AND report_id = ?"),
                (tid, report_id),
            )
            return self._inflate_trend_report(self._row_dict(cur.fetchone()))

    def list_tenant_trend_reports(self, tenant_id: str, radar_id: str, *, limit: int = 5) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        lim = max(1, min(int(limit), 20))
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_trend_reports
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY created_at DESC, report_id DESC
                    LIMIT ?
                    """
                ),
                (tid, radar_id, lim),
            )
            return [self._inflate_trend_report(self._row_dict(r)) for r in cur.fetchall()]

    def _inflate_trend_report(self, row: dict[str, Any]) -> dict[str, Any]:
        psnap = self._load_json(row.get("profile_snapshot_json"), {})
        exec_brief = row.get("executive_brief") or ""
        return {
            "report_id": row["report_id"],
            "radar_id": row["radar_id"],
            "synthesis_mode": row["synthesis_mode"],
            "window_hours": int(row.get("window_hours") or 72),
            "headline": row.get("headline") or "",
            "executive_brief": exec_brief,
            "overall_judgment": str(psnap.get("overall_judgment") or exec_brief),
            "overall_recommendation": str(psnap.get("overall_recommendation") or ""),
            "trends": self._load_json(row.get("trends_json"), []),
            "profile_snapshot": psnap,
            "created_at": str(row.get("created_at") or ""),
        }

    def _inflate_suggestion(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "suggestion_id": row["suggestion_id"],
            "radar_id": row["radar_id"],
            "kind": row["kind"],
            "title": row["title"],
            "reason": row["reason"],
            "payload": self._load_json(row.get("payload_json"), {}),
            "snapshot_before": self._load_json(row.get("snapshot_before_json"), {}),
            "status": row["status"],
            "created_at": str(row.get("created_at") or ""),
            "updated_at": str(row.get("updated_at") or ""),
        }

    # ------------------------------------------------------------------
    # Worker Leases & Least-Privilege Cross-Tenant Discovery (Zero BYPASSRLS)
    # ------------------------------------------------------------------

    def acquire_worker_lease(
        self,
        lease_name: str,
        owner_id: str,
        *,
        ttl_seconds: int = 120,
    ) -> int | None:
        """Atomically acquire or renew a global worker lease; returns fencing_token or None if held."""
        now_dt = _now_dt()
        now = now_dt.isoformat()
        until = (now_dt + timedelta(seconds=max(10, int(ttl_seconds)))).isoformat()
        with self._tx(None) as cur:
            cur.execute(
                self._ph("SELECT * FROM mt_worker_leases WHERE lease_name = ?"),
                (lease_name,),
            )
            row = cur.fetchone()
            if row is None:
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO mt_worker_leases (lease_name, owner_id, fencing_token, lease_until, updated_at)
                        VALUES (?, ?, 1, ?, ?)
                        """
                    ),
                    (lease_name, owner_id, until, now),
                )
                return 1
            d = self._row_dict(row)
            cur_until = _parse_utc_dt(d.get("lease_until"))
            if str(d.get("owner_id")) != owner_id and cur_until is not None and cur_until > now_dt:
                return None
            new_tok = int(d.get("fencing_token") or 0) + 1
            cur.execute(
                self._ph(
                    """
                    UPDATE mt_worker_leases
                    SET owner_id = ?, fencing_token = ?, lease_until = ?, updated_at = ?
                    WHERE lease_name = ? AND fencing_token = ?
                    """
                ),
                (owner_id, new_tok, until, now, lease_name, int(d.get("fencing_token") or 0)),
            )
            if int(cur.rowcount or 0) != 1:
                return None
            return new_tok

    def release_worker_lease(self, lease_name: str, owner_id: str, fencing_token: int) -> None:
        now = utc_now()
        with self._tx(None) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE mt_worker_leases
                    SET lease_until = ?, updated_at = ?
                    WHERE lease_name = ? AND owner_id = ? AND fencing_token = ?
                    """
                ),
                (now, now, lease_name, owner_id, int(fencing_token)),
            )

    def find_active_radars_for_sources(
        self,
        canonical_source_ids: list[str],
        *,
        limit: int = 500,
        after_tenant_id: str = "",
        after_radar_id: str = "",
    ) -> list[tuple[str, str]]:
        """Discover (tenant_id, radar_id) pairs subscribed to any of canonical_source_ids with keyset pagination.

        On PostgreSQL, delegates strictly to `argus_internal.find_active_radars_for_sources`
        (owned by NOLOGIN `argus_dispatcher`, executable ONLY by `argus_worker`, ZERO BYPASSRLS).
        """
        clean_ids = [str(s).strip() for s in canonical_source_ids if str(s or "").strip()]
        if not clean_ids:
            return []
        if len(clean_ids) > 100:
            raise ValueError("canonical_source_ids length cannot exceed 100")
        lim = int(limit)
        if lim < 1 or lim > 1000:
            raise ValueError("limit must be between 1 and 1000")
        after_tid = str(after_tenant_id or "")
        after_rid = str(after_radar_id or "")

        with self._tx(None) as cur:
            if self.backend == "postgres":
                cur.execute(
                    "SELECT tenant_id, radar_id FROM argus_internal.find_active_radars_for_sources(%s, %s, %s, %s)",
                    (clean_ids, lim, after_tid, after_rid),
                )
            else:
                placeholders = ",".join("?" for _ in clean_ids)
                cur.execute(
                    f"""
                    SELECT DISTINCT r.tenant_id, r.radar_id
                    FROM tenant_radars r
                    JOIN tenant_source_bindings b
                      ON b.tenant_id = r.tenant_id AND b.radar_id = r.radar_id
                    WHERE r.status = 'active'
                      AND b.scope = 'shared_catalog'
                      AND b.muted = 0
                      AND b.canonical_source_id IN ({placeholders})
                      AND (r.tenant_id > ? OR (r.tenant_id = ? AND r.radar_id > ?))
                    ORDER BY r.tenant_id ASC, r.radar_id ASC
                    LIMIT ?
                    """,
                    tuple(clean_ids) + (after_tid, after_tid, after_rid, lim),
                )
            return [(str(self._row_dict(r)["tenant_id"]), str(self._row_dict(r)["radar_id"])) for r in cur.fetchall()]

    def list_due_briefing_jobs(self, *, now_iso: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Discover due (tenant_id, radar_id, kind, next_run_at) schedule markers via narrow discovery gate."""
        lim = int(limit)
        if lim < 1 or lim > 200:
            raise ValueError("limit must be between 1 and 200")
        eff_now = now_iso or utc_now()
        with self._tx(None) as cur:
            if self.backend == "postgres":
                cur.execute(
                    "SELECT tenant_id, radar_id, kind, next_run_at FROM argus_internal.list_due_briefing_jobs(%s)",
                    (lim,),
                )
            else:
                cur.execute(
                    """
                    SELECT s.tenant_id, s.radar_id, s.kind, s.next_run_at
                    FROM tenant_briefing_schedules s
                    JOIN tenant_radars r
                      ON r.tenant_id = s.tenant_id AND r.radar_id = s.radar_id
                    WHERE r.status = 'active'
                      AND s.enabled = 1
                      AND s.next_run_at IS NOT NULL
                      AND s.next_run_at <= ?
                    ORDER BY s.next_run_at ASC, s.tenant_id ASC, s.radar_id ASC
                    LIMIT ?
                    """,
                    (eff_now, lim),
                )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self._row_dict(r)
                out.append(
                    {
                        "tenant_id": str(d["tenant_id"]),
                        "radar_id": str(d["radar_id"]),
                        "kind": str(d["kind"]),
                        "next_run_at": str(d["next_run_at"]),
                    }
                )
            return out

    # ------------------------------------------------------------------
    # Layer 2: Event-Seq Incremental Scoring & Config-Versioned Cursors
    # ------------------------------------------------------------------

    def get_radar_source_cursor(
        self,
        tenant_id: str,
        radar_id: str,
        canonical_source_id: str,
    ) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_radar_source_cursors
                    WHERE tenant_id = ? AND radar_id = ? AND canonical_source_id = ?
                    """
                ),
                (tid, radar_id, canonical_source_id),
            )
            row = cur.fetchone()
            if row is None:
                return {
                    "canonical_source_id": canonical_source_id,
                    "last_event_seq": 0,
                    "backfill_completed": False,
                    "updated_at": "",
                }
            d = self._row_dict(row)
            return {
                "canonical_source_id": canonical_source_id,
                "last_event_seq": int(d.get("last_event_seq") or 0),
                "backfill_completed": bool(d.get("backfill_completed")),
                "updated_at": str(d.get("updated_at") or ""),
            }

    def commit_radar_source_scores_and_cursor(
        self,
        tenant_id: str,
        radar_id: str,
        canonical_source_id: str,
        *,
        scored_rows: list[dict[str, Any]],
        new_last_event_seq: int,
        config_version: int,
        scoring_algo_version: int = 1,
        backfill_completed: bool = True,
    ) -> int:
        """Atomically upsert version-guarded item scores and advance the per-source event_seq cursor."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        written = 0
        with self._tx(tid) as cur:
            # Guard against stale recomputes: verify radar hasn't advanced past config_version
            cur.execute(
                self._ph("SELECT radar_config_version FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                (tid, radar_id),
            )
            rrow = cur.fetchone()
            if rrow is None:
                return 0
            cur_cfg_ver = int(self._row_dict(rrow).get("radar_config_version") or 1)
            if int(config_version) < cur_cfg_ver:
                return 0

            for sr in scored_rows:
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO tenant_item_states (
                            tenant_id, radar_id, item_id, score, priority_tier,
                            match_reasons_json, item_revision, scored_config_version,
                            scoring_algo_version, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (tenant_id, radar_id, item_id) DO UPDATE SET
                            score = excluded.score,
                            priority_tier = excluded.priority_tier,
                            match_reasons_json = excluded.match_reasons_json,
                            item_revision = excluded.item_revision,
                            scored_config_version = excluded.scored_config_version,
                            scoring_algo_version = excluded.scoring_algo_version,
                            updated_at = excluded.updated_at
                        WHERE tenant_item_states.scored_config_version < excluded.scored_config_version
                           OR (
                               tenant_item_states.scored_config_version = excluded.scored_config_version
                               AND tenant_item_states.item_revision <= excluded.item_revision
                           )
                        """
                    ),
                    (
                        tid,
                        radar_id,
                        str(sr["item_id"]),
                        float(sr["score"]),
                        str(sr["priority_tier"]),
                        json.dumps(sr.get("match_reasons") or [], ensure_ascii=False),
                        int(sr.get("item_revision") or 1),
                        int(config_version),
                        int(scoring_algo_version),
                        now,
                    ),
                )
                written += int(cur.rowcount or 0)

            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_radar_source_cursors (
                        tenant_id, radar_id, canonical_source_id,
                        last_event_seq, backfill_completed, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, radar_id, canonical_source_id) DO UPDATE SET
                        last_event_seq = CASE
                            WHEN excluded.last_event_seq > tenant_radar_source_cursors.last_event_seq
                            THEN excluded.last_event_seq
                            ELSE tenant_radar_source_cursors.last_event_seq
                        END,
                        backfill_completed = CASE
                            WHEN excluded.backfill_completed THEN excluded.backfill_completed
                            ELSE tenant_radar_source_cursors.backfill_completed
                        END,
                        updated_at = excluded.updated_at
                    """
                ),
                (
                    tid,
                    radar_id,
                    canonical_source_id,
                    int(new_last_event_seq),
                    self._b(backfill_completed),
                    now,
                ),
            )
        return written

    def mark_radar_scoring_version(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        scoring_version: int,
        scoring_state: str = "ready",
    ) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_radars
                    SET scoring_version = CASE
                            WHEN ? >= scoring_version THEN ?
                            ELSE scoring_version
                        END,
                        scoring_state = CASE
                            WHEN ? >= radar_config_version THEN ?
                            ELSE 'rescoring'
                        END,
                        updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ?
                    """
                ),
                (int(scoring_version), int(scoring_version), int(scoring_version), scoring_state, now, tid, radar_id),
            )

    def bump_radar_config_version(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        scoring_state: str = "rescoring",
    ) -> int:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_radars
                    SET radar_config_version = radar_config_version + 1,
                        scoring_state = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ?
                    """
                ),
                (scoring_state, now, tid, radar_id),
            )
            cur.execute(
                self._ph("SELECT radar_config_version FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                (tid, radar_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError(radar_id)
            return int(self._row_dict(row).get("radar_config_version") or 1)

    def reset_radar_source_cursors(self, tenant_id: str, radar_id: str) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_radar_source_cursors
                    SET last_event_seq = 0, backfill_completed = ?, updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ?
                    """
                ),
                (self._b(False), now, tid, radar_id),
            )

    # ------------------------------------------------------------------
    # Layer 2: Trusted Entitlements & Atomic Daily Budget Guardrails
    # ------------------------------------------------------------------

    def sync_tenant_entitlement(
        self,
        tenant_id: str,
        *,
        plan_tier: str,
        daily_briefing_limit: int,
        max_active_schedules: int,
        daily_cost_cap_usd: float,
        entitlement_source: str = "aurelis_session",
        ttl_hours: int = 168,
    ) -> dict[str, Any]:
        """Server-auth-only entitlement sync. Never call with user-supplied plan values."""
        tid = _require_tenant(tenant_id)
        now_dt = _now_dt()
        now = now_dt.isoformat()
        exp = (now_dt + timedelta(hours=max(1, int(ttl_hours)))).isoformat()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_entitlements (
                        tenant_id, plan_tier, entitlement_version,
                        daily_briefing_limit, max_active_schedules, daily_cost_cap_usd,
                        entitlement_source, synced_at, expires_at
                    ) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id) DO UPDATE SET
                        plan_tier = excluded.plan_tier,
                        entitlement_version = tenant_entitlements.entitlement_version + 1,
                        daily_briefing_limit = excluded.daily_briefing_limit,
                        max_active_schedules = excluded.max_active_schedules,
                        daily_cost_cap_usd = excluded.daily_cost_cap_usd,
                        entitlement_source = excluded.entitlement_source,
                        synced_at = excluded.synced_at,
                        expires_at = excluded.expires_at
                    """
                ),
                (
                    tid,
                    plan_tier,
                    int(daily_briefing_limit),
                    int(max_active_schedules),
                    float(daily_cost_cap_usd),
                    entitlement_source,
                    now,
                    exp,
                ),
            )
            cur.execute(self._ph("SELECT * FROM tenant_entitlements WHERE tenant_id = ?"), (tid,))
            return self._inflate_entitlement(self._row_dict(cur.fetchone()))

    def get_tenant_entitlement(self, tenant_id: str) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(self._ph("SELECT * FROM tenant_entitlements WHERE tenant_id = ?"), (tid,))
            row = cur.fetchone()
            if row is None:
                return {
                    "tenant_id": tid,
                    "plan_tier": "standard",
                    "entitlement_version": 0,
                    "daily_briefing_limit": 6,
                    "max_active_schedules": 6,
                    "daily_cost_cap_usd": 1.5,
                    "synced_at": "",
                    "expires_at": "",
                    "is_expired": True,
                }
            return self._inflate_entitlement(self._row_dict(row))

    def _inflate_entitlement(self, row: dict[str, Any]) -> dict[str, Any]:
        exp_dt = _parse_utc_dt(row.get("expires_at"))
        is_expired = exp_dt is None or exp_dt < _now_dt()
        raw_bl = row.get("daily_briefing_limit")
        raw_ms = row.get("max_active_schedules")
        raw_cc = row.get("daily_cost_cap_usd")
        return {
            "tenant_id": str(row["tenant_id"]),
            "plan_tier": str(row.get("plan_tier") or "standard"),
            "entitlement_version": int(row.get("entitlement_version") or 1),
            "daily_briefing_limit": 6 if raw_bl is None else int(raw_bl),
            "max_active_schedules": 6 if raw_ms is None else int(raw_ms),
            "daily_cost_cap_usd": 1.5 if raw_cc is None else float(raw_cc),
            "synced_at": str(row.get("synced_at") or ""),
            "expires_at": str(row.get("expires_at") or ""),
            "is_expired": is_expired,
        }

    def reserve_daily_budget(
        self,
        tenant_id: str,
        *,
        budget_date: str,
        max_briefings: int,
        max_cost_usd: float,
        estimated_usd: float,
        count_briefing: bool = True,
    ) -> dict[str, Any]:
        """Atomically reserve briefing count and estimated USD budget under per-tenant row lock."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        est = max(0.0, float(estimated_usd))
        inc_cnt = 1 if count_briefing else 0

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"budget:{tid}:{budget_date}",))
            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_daily_budgets (
                        tenant_id, budget_date, briefing_count, reserved_usd,
                        settled_usd, unknown_usd, updated_at
                    ) VALUES (?, ?, 0, 0.0, 0.0, 0.0, ?)
                    ON CONFLICT (tenant_id, budget_date) DO NOTHING
                    """
                ),
                (tid, budget_date, now),
            )
            if self.backend == "postgres":
                cur.execute(
                    "SELECT * FROM tenant_daily_budgets WHERE tenant_id = %s AND budget_date = %s FOR UPDATE",
                    (tid, budget_date),
                )
            else:
                cur.execute(
                    "SELECT * FROM tenant_daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                    (tid, budget_date),
                )
            row = self._row_dict(cur.fetchone())
            cur_cnt = int(row.get("briefing_count") or 0)
            cur_res = float(row.get("reserved_usd") or 0.0)
            cur_set = float(row.get("settled_usd") or 0.0)
            cur_unk = float(row.get("unknown_usd") or 0.0)

            if int(max_briefings) > 0 and (cur_cnt + inc_cnt) > int(max_briefings):
                raise QuotaExceededError(
                    f"Daily briefing generation limit reached ({cur_cnt}/{max_briefings})"
                )
            if float(max_cost_usd) > 0.0 and est > 0.0 and (cur_res + cur_set + cur_unk + est) > float(max_cost_usd) + 1e-9:
                raise QuotaExceededError(
                    f"Daily briefing LLM cost ceiling exceeded ({cur_res + cur_set + cur_unk:.4f}/{max_cost_usd:.4f} USD)"
                )

            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_daily_budgets
                    SET briefing_count = briefing_count + ?,
                        reserved_usd = reserved_usd + ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND budget_date = ?
                    """
                ),
                (inc_cnt, est, now, tid, budget_date),
            )
            return {
                "budget_date": budget_date,
                "briefing_count": cur_cnt + inc_cnt,
                "reserved_usd": round(cur_res + est, 6),
                "settled_usd": round(cur_set, 6),
                "unknown_usd": round(cur_unk, 6),
            }

    def settle_daily_budget(
        self,
        tenant_id: str,
        *,
        budget_date: str,
        estimated_usd: float,
        actual_usd: float = 0.0,
        outcome: str = "settled",
        release_briefing_count: bool = False,
    ) -> None:
        """Transition a prior reservation into settled, released, or unknown (conservative hold)."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        est = max(0.0, float(estimated_usd))
        act = max(0.0, float(actual_usd))
        dec_cnt = 1 if release_briefing_count else 0

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"budget:{tid}:{budget_date}",))
            if outcome == "settled":
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_daily_budgets
                        SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                            settled_usd = settled_usd + ?,
                            briefing_count = CASE WHEN briefing_count >= ? THEN briefing_count - ? ELSE 0 END,
                            updated_at = ?
                        WHERE tenant_id = ? AND budget_date = ?
                        """
                    ),
                    (est, est, act, dec_cnt, dec_cnt, now, tid, budget_date),
                )
            elif outcome == "unknown":
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_daily_budgets
                        SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                            unknown_usd = unknown_usd + ?,
                            updated_at = ?
                        WHERE tenant_id = ? AND budget_date = ?
                        """
                    ),
                    (est, est, est, now, tid, budget_date),
                )
            elif outcome == "released":
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_daily_budgets
                        SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                            briefing_count = CASE WHEN briefing_count >= ? THEN briefing_count - ? ELSE 0 END,
                            updated_at = ?
                        WHERE tenant_id = ? AND budget_date = ?
                        """
                    ),
                    (est, est, dec_cnt, dec_cnt, now, tid, budget_date),
                )

    def get_daily_budget(self, tenant_id: str, budget_date: str | None = None) -> dict[str, Any]:
        tid = _require_tenant(tenant_id)
        bdate = budget_date or _today_utc()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT * FROM tenant_daily_budgets WHERE tenant_id = ? AND budget_date = ?"),
                (tid, bdate),
            )
            row = cur.fetchone()
            if row is None:
                return {
                    "budget_date": bdate,
                    "briefing_count": 0,
                    "reserved_usd": 0.0,
                    "settled_usd": 0.0,
                    "unknown_usd": 0.0,
                }
            d = self._row_dict(row)
            return {
                "budget_date": str(d["budget_date"]),
                "briefing_count": int(d.get("briefing_count") or 0),
                "reserved_usd": round(float(d.get("reserved_usd") or 0.0), 6),
                "settled_usd": round(float(d.get("settled_usd") or 0.0), 6),
                "unknown_usd": round(float(d.get("unknown_usd") or 0.0), 6),
            }

    # ------------------------------------------------------------------
    # Layer 2: Per-Radar Briefing Schedules, Crash-Safe Jobs & Briefings
    # ------------------------------------------------------------------

    def list_briefing_schedules(self, tenant_id: str, radar_id: str) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefing_schedules
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY kind ASC
                    """
                ),
                (tid, radar_id),
            )
            return [self._inflate_briefing_schedule(self._row_dict(r)) for r in cur.fetchall()]

    def upsert_briefing_schedules(
        self,
        tenant_id: str,
        radar_id: str,
        schedules: list[dict[str, Any]],
        *,
        max_active_schedules: int,
    ) -> list[dict[str, Any]]:
        """Atomically save per-radar daily/weekly schedule configs enforcing tenant-wide active schedule cap."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"sched:{tid}",))
            cur.execute(
                self._ph("SELECT status FROM tenant_radars WHERE tenant_id = ? AND radar_id = ?"),
                (tid, radar_id),
            )
            rrow = cur.fetchone()
            if rrow is None:
                raise KeyError(radar_id)
            if str(self._row_dict(rrow).get("status")) != "active":
                raise ValueError("Radar must be active before configuring briefing schedules")

            # Compute resulting total enabled schedules across ALL radars for this tenant
            cur.execute(
                self._ph(
                    """
                    SELECT radar_id, kind, enabled FROM tenant_briefing_schedules
                    WHERE tenant_id = ?
                    """
                ),
                (tid,),
            )
            existing_map: dict[tuple[str, str], bool] = {
                (str(self._row_dict(r)["radar_id"]), str(self._row_dict(r)["kind"])): bool(self._row_dict(r)["enabled"])
                for r in cur.fetchall()
            }
            for sc in schedules:
                existing_map[(radar_id, str(sc["kind"]))] = bool(sc.get("enabled", False))
            total_enabled = sum(1 for v in existing_map.values() if v)
            if int(max_active_schedules) > 0 and total_enabled > int(max_active_schedules):
                raise QuotaExceededError(
                    f"Active briefing schedule limit reached ({total_enabled}/{max_active_schedules})"
                )

            for sc in schedules:
                kind = str(sc["kind"])
                cal_rule = "calendar_day" if kind == "daily" else "calendar_week"
                enabled = bool(sc.get("enabled", False))
                next_run = str(sc.get("next_run_at") or "") if enabled else None
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO tenant_briefing_schedules (
                            tenant_id, radar_id, kind, enabled, timezone, calendar_rule,
                            run_hour, run_weekday, use_llm, next_run_at, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (tenant_id, radar_id, kind) DO UPDATE SET
                            enabled = excluded.enabled,
                            timezone = excluded.timezone,
                            calendar_rule = excluded.calendar_rule,
                            run_hour = excluded.run_hour,
                            run_weekday = excluded.run_weekday,
                            use_llm = excluded.use_llm,
                            next_run_at = excluded.next_run_at,
                            updated_at = excluded.updated_at
                        """
                    ),
                    (
                        tid,
                        radar_id,
                        kind,
                        self._b(enabled),
                        str(sc.get("timezone") or "Asia/Shanghai"),
                        cal_rule,
                        int(sc.get("run_hour", 8)),
                        int(sc.get("run_weekday", 6)),
                        self._b(bool(sc.get("use_llm", True))),
                        next_run,
                        now,
                        now,
                    ),
                )
        return self.list_briefing_schedules(tid, radar_id)

    def _inflate_briefing_schedule(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "radar_id": str(row["radar_id"]),
            "kind": str(row["kind"]),
            "enabled": bool(row.get("enabled")),
            "timezone": str(row.get("timezone") or "Asia/Shanghai"),
            "calendar_rule": str(row.get("calendar_rule") or ("calendar_day" if row["kind"] == "daily" else "calendar_week")),
            "run_hour": int(row.get("run_hour") if row.get("run_hour") is not None else 8),
            "run_weekday": int(row.get("run_weekday") if row.get("run_weekday") is not None else 6),
            "use_llm": bool(row.get("use_llm", True)),
            "last_window_key": str(row.get("last_window_key") or ""),
            "last_run_at": str(row.get("last_run_at") or ""),
            "last_status": str(row.get("last_status") or ""),
            "next_run_at": str(row.get("next_run_at") or ""),
            "updated_at": str(row.get("updated_at") or ""),
        }

    def query_strict_window_items(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        window_start_utc: str,
        window_end_utc: str,
        limit: int = 40,
    ) -> list[dict[str, Any]]:
        """Query strictly verified LIVE items in half-open [window_start_utc, window_end_utc), filtered BEFORE ranking."""
        tid = _require_tenant(tenant_id)
        lim = max(1, min(int(limit), 100))
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT s.item_id, s.score, s.priority_tier, s.match_reasons_json,
                           s.item_revision AS scored_revision, s.scored_config_version,
                           g.canonical_source_id, g.source_name, g.source_type,
                           g.title, g.url, g.summary_zh, g.summary_en,
                           g.facts_json, g.entities_json, g.tags_json,
                           g.published_at, g.raw_published_at, g.collected_at,
                           g.content_fingerprint, g.item_revision,
                           c.license_class, c.license_version, c.license_policy_json
                    FROM tenant_item_states s
                    JOIN tenant_radars r
                      ON r.tenant_id = s.tenant_id
                     AND r.radar_id = s.radar_id
                    JOIN global_items g ON s.item_id = g.item_id
                    JOIN tenant_source_bindings b
                      ON b.tenant_id = s.tenant_id
                     AND b.radar_id = s.radar_id
                     AND b.canonical_source_id = g.canonical_source_id
                     AND b.scope = 'shared_catalog'
                     AND b.muted = ?
                    JOIN canonical_sources c ON c.canonical_source_id = g.canonical_source_id
                    WHERE s.tenant_id = ?
                      AND s.radar_id = ?
                      AND s.scored_config_version >= r.radar_config_version
                      AND g.source_origin = 'live'
                      AND g.published_at_verified = ?
                      AND g.published_at >= ?
                      AND g.published_at < ?
                    ORDER BY s.score DESC, g.published_at DESC, g.item_id ASC
                    LIMIT ?
                    """
                ),
                (self._b(False), tid, radar_id, self._b(True), window_start_utc, window_end_utc, lim),
            )
            out: list[dict[str, Any]] = []
            for r in cur.fetchall():
                d = self._row_dict(r)
                out.append(
                    {
                        "item_id": str(d["item_id"]),
                        "canonical_source_id": str(d["canonical_source_id"]),
                        "source_name": str(d["source_name"]),
                        "source_type": str(d["source_type"]),
                        "title": str(d["title"]),
                        "url": str(d["url"]),
                        "summary_zh": str(d.get("summary_zh") or ""),
                        "summary_en": str(d.get("summary_en") or ""),
                        "facts": self._load_json(d.get("facts_json"), []),
                        "entities": self._load_json(d.get("entities_json"), []),
                        "tags": self._load_json(d.get("tags_json"), []),
                        "published_at": str(d["published_at"]),
                        "raw_published_at": str(d.get("raw_published_at") or ""),
                        "collected_at": str(d.get("collected_at") or ""),
                        "content_fingerprint": str(d.get("content_fingerprint") or ""),
                        "item_revision": int(d.get("item_revision") or 1),
                        "score": float(d.get("score") or 0.0),
                        "priority_tier": str(d.get("priority_tier") or "P2"),
                        "match_reasons": self._load_json(d.get("match_reasons_json"), []),
                        "license_class": str(d.get("license_class") or "denied"),
                        "license_version": int(d.get("license_version") or 1),
                        "license_policy": self._load_json(d.get("license_policy_json"), {}),
                    }
                )
            return out

    def advance_briefing_schedule_next_run(
        self,
        tenant_id: str,
        radar_id: str,
        kind: str,
        *,
        window_key: str,
        status: str,
        next_run_at: str,
    ) -> None:
        """Advance schedule next_run_at atomically (used when a scheduled tick replays a pre-generated window)."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_schedules
                    SET last_window_key = ?,
                        last_run_at = ?,
                        last_status = ?,
                        next_run_at = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND radar_id = ? AND kind = ?
                    """
                ),
                (window_key, now, status, next_run_at, now, tid, radar_id, kind),
            )

    def recover_expired_briefing_jobs(self, tenant_id: str, radar_id: str | None = None) -> dict[str, int]:
        """Single-transaction crash recovery for expired leases (zero TOCTOU race, atomic budget settlement):
        - request_started_at IS NULL  -> retryable_failed (releases reserved budget on SAME cursor)
        - request_started_at NOT NULL -> usage_unknown (moves reserved -> unknown on SAME cursor; forbids blind retry)
        """
        tid = _require_tenant(tenant_id)
        now = utc_now()
        recovered_retryable = 0
        marked_unknown = 0
        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"recover:{tid}:{radar_id or '*'}",))
            where_rad = "AND radar_id = ?" if radar_id else ""
            params: tuple[Any, ...] = (tid, now, radar_id) if radar_id else (tid, now)
            for_upd = " FOR UPDATE" if self.backend == "postgres" else ""
            cur.execute(
                self._ph(
                    f"""
                    SELECT * FROM tenant_briefing_jobs
                    WHERE tenant_id = ?
                      AND status IN ('claimed', 'generating')
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at <= ?
                      {where_rad}
                    {for_upd}
                    """
                ),
                params,
            )
            expired_rows = [self._row_dict(r) for r in cur.fetchall()]

            for job in expired_rows:
                jid = str(job["job_id"])
                aid = str(job.get("attempt_id") or "")
                ftok = int(job.get("fencing_token") or 0)
                qdate = str(job.get("quota_date") or "")
                est = max(0.0, float(job.get("estimated_usd") or 0.0))
                bstate = str(job.get("budget_state") or "none")
                req_started = str(job.get("request_started_at") or "").strip()

                if req_started:
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_briefing_jobs
                            SET status = 'usage_unknown',
                                budget_state = CASE WHEN budget_state = 'reserved' THEN 'unknown' ELSE budget_state END,
                                error_code = 'LEASE_EXPIRED_AFTER_DISPATCH',
                                error_detail = 'Worker lease expired after outbound LLM dispatch; manual reconciliation required before retry',
                                updated_at = ?
                            WHERE tenant_id = ? AND job_id = ? AND attempt_id = ? AND fencing_token = ?
                              AND request_started_at IS NOT NULL
                              AND status IN ('claimed', 'generating')
                            """
                        ),
                        (now, tid, jid, aid, ftok),
                    )
                    if int(cur.rowcount or 0) == 1:
                        marked_unknown += 1
                        if bstate == "reserved" and qdate:
                            if self.backend == "postgres":
                                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"budget:{tid}:{qdate}",))
                            cur.execute(
                                self._ph(
                                    """
                                    UPDATE tenant_daily_budgets
                                    SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                        unknown_usd = unknown_usd + ?,
                                        updated_at = ?
                                    WHERE tenant_id = ? AND budget_date = ?
                                    """
                                ),
                                (est, est, est, now, tid, qdate),
                            )
                else:
                    next_status = "terminal_failed" if int(job.get("attempt_count") or 0) >= int(job.get("max_attempts") or 3) else "retryable_failed"
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_briefing_jobs
                            SET status = ?,
                                budget_state = CASE WHEN budget_state = 'reserved' THEN 'released' ELSE budget_state END,
                                error_code = 'LEASE_EXPIRED_BEFORE_DISPATCH',
                                error_detail = 'Worker lease expired before external LLM call; safe to retry',
                                retry_at = ?,
                                updated_at = ?
                            WHERE tenant_id = ? AND job_id = ? AND attempt_id = ? AND fencing_token = ?
                              AND request_started_at IS NULL
                              AND status IN ('claimed', 'generating')
                            """
                        ),
                        (next_status, now, now, tid, jid, aid, ftok),
                    )
                    if int(cur.rowcount or 0) == 1:
                        recovered_retryable += 1
                        if bstate == "reserved" and qdate:
                            if self.backend == "postgres":
                                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"budget:{tid}:{qdate}",))
                            cur.execute(
                                self._ph(
                                    """
                                    UPDATE tenant_daily_budgets
                                    SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                        briefing_count = CASE WHEN briefing_count >= 1 THEN briefing_count - 1 ELSE 0 END,
                                        updated_at = ?
                                    WHERE tenant_id = ? AND budget_date = ?
                                    """
                                ),
                                (est, est, now, tid, qdate),
                            )
        return {"retryable": recovered_retryable, "usage_unknown": marked_unknown}

    def claim_or_create_briefing_job(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        kind: str,
        window_key: str,
        window_start_utc: str,
        window_end_utc: str,
        timezone_name: str,
        calendar_rule: str,
        trigger_source: str,
        request_idempotency_key: str = "",
        lease_seconds: int = 180,
        max_attempts: int = 3,
    ) -> tuple[str, dict[str, Any]]:
        """Atomically create or claim a briefing job by business idempotency key (tenant, radar, kind, window_key).

        Returns `(outcome, job_dict)` where outcome is one of:
        - `'claimed'`: caller owns `(attempt_id, fencing_token)`
        - `'existing_terminal'`: already succeeded / empty_window (return existing briefing, 0 recharge)
        - `'usage_unknown'`: prior outbound LLM call outcome unknown (forbid blind retry)
        - `'busy'`: active unexpired lease held by another worker
        - `'terminal_failed'`: exhausted attempts
        """
        tid = _require_tenant(tenant_id)
        self.recover_expired_briefing_jobs(tid, radar_id)

        now_dt = _now_dt()
        now = now_dt.isoformat()
        lease_exp = (now_dt + timedelta(seconds=max(30, int(lease_seconds)))).isoformat()
        new_attempt_id = "att-" + uuid.uuid4().hex[:12]

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (f"bjob:{tid}:{radar_id}:{kind}:{window_key}",),
                )
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefing_jobs
                    WHERE tenant_id = ? AND radar_id = ? AND kind = ? AND window_key = ?
                    """
                ),
                (tid, radar_id, kind, window_key),
            )
            row = cur.fetchone()
            if row is None:
                job_id = "bjob-" + uuid.uuid4().hex[:12]
                cur.execute(
                    self._ph(
                        """
                        INSERT INTO tenant_briefing_jobs (
                            tenant_id, job_id, radar_id, kind, window_key,
                            window_start_utc, window_end_utc, timezone, calendar_rule,
                            trigger_source, request_idempotency_key, status,
                            attempt_id, attempt_count, max_attempts, fencing_token,
                            lease_expires_at, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'claimed', ?, 1, ?, 1, ?, ?, ?)
                        """
                    ),
                    (
                        tid,
                        job_id,
                        radar_id,
                        kind,
                        window_key,
                        window_start_utc,
                        window_end_utc,
                        timezone_name,
                        calendar_rule,
                        trigger_source,
                        (request_idempotency_key or "")[:120],
                        new_attempt_id,
                        int(max_attempts),
                        lease_exp,
                        now,
                        now,
                    ),
                )
                cur.execute(
                    self._ph("SELECT * FROM tenant_briefing_jobs WHERE tenant_id = ? AND job_id = ?"),
                    (tid, job_id),
                )
                return "claimed", self._row_dict(cur.fetchone())

            job = self._row_dict(row)
            st = str(job["status"])
            if st in {"succeeded", "empty_window"}:
                return "existing_terminal", job
            if st == "usage_unknown":
                return "usage_unknown", job
            if st == "terminal_failed":
                return "terminal_failed", job
            if st in {"claimed", "generating"}:
                exp_dt = _parse_utc_dt(job.get("lease_expires_at"))
                if exp_dt is not None and exp_dt > now_dt:
                    return "busy", job
                if str(job.get("request_started_at") or "").strip():
                    return "usage_unknown", job

            # Claimable (pending or retryable_failed)
            cur_att = int(job.get("attempt_count") or 0)
            max_att = int(job.get("max_attempts") or max_attempts)
            if cur_att >= max_att:
                return "terminal_failed", job
            new_tok = int(job.get("fencing_token") or 0) + 1
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET status = 'claimed',
                        attempt_id = ?,
                        attempt_count = attempt_count + 1,
                        fencing_token = ?,
                        lease_expires_at = ?,
                        request_started_at = NULL,
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ? AND fencing_token = ?
                    """
                ),
                (new_attempt_id, new_tok, lease_exp, now, tid, job["job_id"], int(job.get("fencing_token") or 0)),
            )
            if int(cur.rowcount or 0) != 1:
                return "busy", job
            cur.execute(
                self._ph("SELECT * FROM tenant_briefing_jobs WHERE tenant_id = ? AND job_id = ?"),
                (tid, job["job_id"]),
            )
            return "claimed", self._row_dict(cur.fetchone())

    def reserve_and_attach_job_budget(
        self,
        tenant_id: str,
        job_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        budget_date: str,
        max_briefings: int,
        max_cost_usd: float,
        estimated_usd: float,
        estimated_tokens: int,
        reservation_id: str = "",
        count_briefing: bool = True,
    ) -> dict[str, Any]:
        """Single-transaction atomic daily budget reservation + job reservation attachment (zero orphan hold on crash)."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        est = max(0.0, float(estimated_usd))
        inc_cnt = 1 if count_briefing else 0

        with self._tx(tid) as cur:
            if self.backend == "postgres":
                cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"budget:{tid}:{budget_date}",))
            # Verify job lease is still valid and unclaimed before touching budget!
            cur.execute(
                self._ph(
                    """
                    SELECT status, lease_expires_at, budget_state FROM tenant_briefing_jobs
                    WHERE tenant_id = ? AND job_id = ? AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (tid, job_id, attempt_id, int(fencing_token)),
            )
            jrow = cur.fetchone()
            if jrow is None:
                raise StaleFencingTokenError(f"Job {job_id} lease superseded before budget reservation")
            jd = self._row_dict(jrow)
            if str(jd.get("status")) != "claimed" or (jd.get("lease_expires_at") and str(jd["lease_expires_at"]) <= now):
                raise StaleFencingTokenError(f"Job {job_id} lease expired before budget reservation")
            if str(jd.get("budget_state") or "none") == "reserved":
                return self.get_daily_budget(tid, budget_date)

            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_daily_budgets (
                        tenant_id, budget_date, briefing_count, reserved_usd,
                        settled_usd, unknown_usd, updated_at
                    ) VALUES (?, ?, 0, 0.0, 0.0, 0.0, ?)
                    ON CONFLICT (tenant_id, budget_date) DO NOTHING
                    """
                ),
                (tid, budget_date, now),
            )
            if self.backend == "postgres":
                cur.execute(
                    "SELECT * FROM tenant_daily_budgets WHERE tenant_id = %s AND budget_date = %s FOR UPDATE",
                    (tid, budget_date),
                )
            else:
                cur.execute(
                    "SELECT * FROM tenant_daily_budgets WHERE tenant_id = ? AND budget_date = ?",
                    (tid, budget_date),
                )
            row = self._row_dict(cur.fetchone())
            cur_cnt = int(row.get("briefing_count") or 0)
            cur_res = float(row.get("reserved_usd") or 0.0)
            cur_set = float(row.get("settled_usd") or 0.0)
            cur_unk = float(row.get("unknown_usd") or 0.0)

            if int(max_briefings) > 0 and (cur_cnt + inc_cnt) > int(max_briefings):
                raise QuotaExceededError(
                    f"Daily briefing generation limit reached ({cur_cnt}/{max_briefings})"
                )
            if float(max_cost_usd) > 0.0 and est > 0.0 and (cur_res + cur_set + cur_unk + est) > float(max_cost_usd) + 1e-9:
                raise QuotaExceededError(
                    f"Daily briefing LLM cost ceiling exceeded ({cur_res + cur_set + cur_unk:.4f}/{max_cost_usd:.4f} USD)"
                )

            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_daily_budgets
                    SET briefing_count = briefing_count + ?,
                        reserved_usd = reserved_usd + ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND budget_date = ?
                    """
                ),
                (inc_cnt, est, now, tid, budget_date),
            )
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET quota_date = ?,
                        budget_state = 'reserved',
                        estimated_usd = ?,
                        estimated_tokens = ?,
                        reservation_id = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ? AND status = 'claimed'
                      AND attempt_id = ? AND fencing_token = ?
                      AND (lease_expires_at IS NULL OR lease_expires_at > ?)
                    """
                ),
                (budget_date, est, int(estimated_tokens), reservation_id, now, tid, job_id, attempt_id, int(fencing_token), now),
            )
            if int(cur.rowcount or 0) != 1:
                raise StaleFencingTokenError(f"Job {job_id} lease superseded while attaching budget; rolled back")
            return {
                "budget_date": budget_date,
                "briefing_count": cur_cnt + inc_cnt,
                "reserved_usd": round(cur_res + est, 6),
                "settled_usd": round(cur_set, 6),
                "unknown_usd": round(cur_unk, 6),
            }

    def attach_job_budget_reservation(
        self,
        tenant_id: str,
        job_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        quota_date: str,
        estimated_usd: float,
        estimated_tokens: int,
        reservation_id: str = "",
    ) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET quota_date = ?,
                        budget_state = 'reserved',
                        estimated_usd = ?,
                        estimated_tokens = ?,
                        reservation_id = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ? AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (quota_date, float(estimated_usd), int(estimated_tokens), reservation_id, now, tid, job_id, attempt_id, int(fencing_token)),
            )
            if int(cur.rowcount or 0) != 1:
                raise StaleFencingTokenError(f"Job {job_id} lease superseded while attaching reservation")

    def mark_briefing_job_request_started(
        self,
        tenant_id: str,
        job_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        provider_request_id: str = "",
    ) -> None:
        """Atomically verify unexpired lease and persist outbound LLM dispatch intent BEFORE making the external HTTP call."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET status = 'generating',
                        request_started_at = ?,
                        provider_request_id = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ? AND status = 'claimed'
                      AND attempt_id = ? AND fencing_token = ?
                      AND (lease_expires_at IS NULL OR lease_expires_at > ?)
                    """
                ),
                (now, (provider_request_id or "")[:120], now, tid, job_id, attempt_id, int(fencing_token), now),
            )
            if int(cur.rowcount or 0) != 1:
                raise StaleFencingTokenError(f"Job {job_id} lease expired or superseded before LLM dispatch")

    def commit_briefing_job_result(
        self,
        tenant_id: str,
        job_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        job_final_status: str,
        briefing_payload: dict[str, Any],
        actual_usd: float = 0.0,
        actual_tokens: int = 0,
        budget_outcome: str = "settled",
        release_briefing_count: bool = False,
        schedule_next_run_at: str | None = None,
        expected_profile_updated_at: str | None = None,
    ) -> dict[str, Any]:
        """Atomically verify tenant profile revision + fencing_token + attempt_id, persist briefing, settle budget, and advance schedule."""
        tid = _require_tenant(tenant_id)
        now = utc_now()
        briefing_id = str(briefing_payload.get("briefing_id") or ("brf-" + uuid.uuid4().hex[:12]))

        with self._tx(tid, immediate=True) as cur:
            self._acquire_tenant_profile_lock(cur, tid)
            if expected_profile_updated_at is not None:
                cur.execute(
                    self._ph("SELECT updated_at FROM tenant_context_profiles WHERE tenant_id = ?"),
                    (tid,),
                )
                prow = cur.fetchone()
                cur_upd = str(self._row_dict(prow).get("updated_at") or "") if prow is not None else ""
                if cur_upd != expected_profile_updated_at:
                    raise ProfileVersionMismatchError(
                        "Personal profile changed or was cleared before briefing commit; rolled back"
                    )
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefing_jobs
                    WHERE tenant_id = ? AND job_id = ?
                    """
                ),
                (tid, job_id),
            )
            jrow = cur.fetchone()
            if jrow is None:
                raise KeyError(job_id)
            job = self._row_dict(jrow)
            qdate = str(job.get("quota_date") or "")
            est = float(job.get("estimated_usd") or 0.0)
            prev_bstate = str(job.get("budget_state") or "none")

            # Strict fencing check BEFORE mutating briefing or schedule
            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET status = ?,
                        briefing_id = ?,
                        actual_usd = ?,
                        actual_tokens = ?,
                        budget_state = ?,
                        error_code = '',
                        error_detail = '',
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ?
                      AND status IN ('claimed', 'generating')
                      AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (
                    job_final_status,
                    briefing_id,
                    float(actual_usd),
                    int(actual_tokens),
                    budget_outcome if prev_bstate == "reserved" else prev_bstate,
                    now,
                    tid,
                    job_id,
                    attempt_id,
                    int(fencing_token),
                ),
            )
            if int(cur.rowcount or 0) != 1:
                raise StaleFencingTokenError(f"Briefing job {job_id} fencing_token/attempt_id mismatch; rolled back")

            cur.execute(
                self._ph(
                    """
                    INSERT INTO tenant_briefings (
                        tenant_id, briefing_id, radar_id, kind, trigger_source,
                        window_key, window_start_utc, window_end_utc, timezone, calendar_rule,
                        status, synthesis_mode, title, markdown,
                        structured_json, evidence_snapshot_json, profile_snapshot_json,
                        citation_audit_json, source_license_snapshot_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, radar_id, kind, window_key) DO UPDATE SET
                        status = excluded.status,
                        synthesis_mode = excluded.synthesis_mode,
                        title = excluded.title,
                        markdown = excluded.markdown,
                        structured_json = excluded.structured_json,
                        evidence_snapshot_json = excluded.evidence_snapshot_json,
                        profile_snapshot_json = excluded.profile_snapshot_json,
                        citation_audit_json = excluded.citation_audit_json,
                        source_license_snapshot_json = excluded.source_license_snapshot_json
                    """
                ),
                (
                    tid,
                    briefing_id,
                    str(briefing_payload["radar_id"]),
                    str(briefing_payload["kind"]),
                    str(briefing_payload["trigger_source"]),
                    str(briefing_payload["window_key"]),
                    str(briefing_payload["window_start_utc"]),
                    str(briefing_payload["window_end_utc"]),
                    str(briefing_payload["timezone"]),
                    str(briefing_payload["calendar_rule"]),
                    str(briefing_payload["status"]),
                    str(briefing_payload["synthesis_mode"]),
                    str(briefing_payload["title"])[:240],
                    str(briefing_payload["markdown"]),
                    json.dumps(briefing_payload.get("structured") or {}, ensure_ascii=False),
                    json.dumps(briefing_payload.get("evidence_snapshot") or [], ensure_ascii=False),
                    json.dumps(briefing_payload.get("profile_snapshot") or {}, ensure_ascii=False),
                    json.dumps(briefing_payload.get("citation_audit") or {}, ensure_ascii=False),
                    json.dumps(briefing_payload.get("source_license_snapshot") or {}, ensure_ascii=False),
                    now,
                ),
            )

            # Budget settlement inside the EXACT SAME transaction!
            if prev_bstate == "reserved" and qdate:
                dec_cnt = 1 if release_briefing_count else 0
                if budget_outcome == "settled":
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_daily_budgets
                            SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                settled_usd = settled_usd + ?,
                                briefing_count = CASE WHEN briefing_count >= ? THEN briefing_count - ? ELSE 0 END,
                                updated_at = ?
                            WHERE tenant_id = ? AND budget_date = ?
                            """
                        ),
                        (est, est, max(0.0, float(actual_usd)), dec_cnt, dec_cnt, now, tid, qdate),
                    )
                elif budget_outcome == "released":
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_daily_budgets
                            SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                briefing_count = CASE WHEN briefing_count >= ? THEN briefing_count - ? ELSE 0 END,
                                updated_at = ?
                            WHERE tenant_id = ? AND budget_date = ?
                            """
                        ),
                        (est, est, dec_cnt, dec_cnt, now, tid, qdate),
                    )

            if schedule_next_run_at is not None:
                cur.execute(
                    self._ph(
                        """
                        UPDATE tenant_briefing_schedules
                        SET last_window_key = ?,
                            last_run_at = ?,
                            last_status = ?,
                            next_run_at = ?,
                            updated_at = ?
                        WHERE tenant_id = ? AND radar_id = ? AND kind = ?
                        """
                    ),
                    (
                        str(briefing_payload["window_key"]),
                        now,
                        str(briefing_payload["status"]),
                        schedule_next_run_at,
                        now,
                        tid,
                        str(briefing_payload["radar_id"]),
                        str(briefing_payload["kind"]),
                    ),
                )

            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefings
                    WHERE tenant_id = ? AND radar_id = ? AND kind = ? AND window_key = ?
                    """
                ),
                (tid, str(briefing_payload["radar_id"]), str(briefing_payload["kind"]), str(briefing_payload["window_key"])),
            )
            return self._inflate_briefing(self._row_dict(cur.fetchone()))

    def fail_briefing_job(
        self,
        tenant_id: str,
        job_id: str,
        *,
        attempt_id: str,
        fencing_token: int,
        status: str,
        error_code: str,
        error_detail: str,
        budget_outcome: str = "released",
        release_briefing_count: bool = False,
        retry_at: str | None = None,
    ) -> None:
        tid = _require_tenant(tenant_id)
        now = utc_now()
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT quota_date, estimated_usd, budget_state FROM tenant_briefing_jobs WHERE tenant_id = ? AND job_id = ?"),
                (tid, job_id),
            )
            jrow = cur.fetchone()
            if jrow is None:
                return
            job = self._row_dict(jrow)
            qdate = str(job.get("quota_date") or "")
            est = float(job.get("estimated_usd") or 0.0)
            prev_bstate = str(job.get("budget_state") or "none")

            cur.execute(
                self._ph(
                    """
                    UPDATE tenant_briefing_jobs
                    SET status = ?,
                        budget_state = ?,
                        error_code = ?,
                        error_detail = ?,
                        retry_at = ?,
                        updated_at = ?
                    WHERE tenant_id = ? AND job_id = ?
                      AND status IN ('claimed', 'generating')
                      AND attempt_id = ? AND fencing_token = ?
                    """
                ),
                (
                    status,
                    budget_outcome if prev_bstate == "reserved" else prev_bstate,
                    (error_code or "")[:80],
                    (error_detail or "")[:400],
                    retry_at,
                    now,
                    tid,
                    job_id,
                    attempt_id,
                    int(fencing_token),
                ),
            )
            if int(cur.rowcount or 0) != 1:
                raise StaleFencingTokenError(f"Job {job_id} fencing_token mismatch on failure update")

            if prev_bstate == "reserved" and qdate:
                dec_cnt = 1 if release_briefing_count else 0
                if budget_outcome == "unknown":
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_daily_budgets
                            SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                unknown_usd = unknown_usd + ?,
                                updated_at = ?
                            WHERE tenant_id = ? AND budget_date = ?
                            """
                        ),
                        (est, est, est, now, tid, qdate),
                    )
                elif budget_outcome == "released":
                    cur.execute(
                        self._ph(
                            """
                            UPDATE tenant_daily_budgets
                            SET reserved_usd = CASE WHEN reserved_usd >= ? THEN reserved_usd - ? ELSE 0.0 END,
                                briefing_count = CASE WHEN briefing_count >= ? THEN briefing_count - ? ELSE 0 END,
                                updated_at = ?
                            WHERE tenant_id = ? AND budget_date = ?
                            """
                        ),
                        (est, est, dec_cnt, dec_cnt, now, tid, qdate),
                    )

    def get_briefing_job(self, tenant_id: str, job_id: str) -> dict[str, Any] | None:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph("SELECT * FROM tenant_briefing_jobs WHERE tenant_id = ? AND job_id = ?"),
                (tid, job_id),
            )
            row = cur.fetchone()
            return self._row_dict(row) if row is not None else None

    def list_tenant_briefings(
        self,
        tenant_id: str,
        radar_id: str,
        *,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        tid = _require_tenant(tenant_id)
        lim = max(1, min(int(limit), 50))
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefings
                    WHERE tenant_id = ? AND radar_id = ?
                    ORDER BY created_at DESC, briefing_id DESC
                    LIMIT ?
                    """
                ),
                (tid, radar_id, lim),
            )
            return [self._inflate_briefing(self._row_dict(r)) for r in cur.fetchall()]

    def get_tenant_briefing(
        self,
        tenant_id: str,
        radar_id: str,
        briefing_id: str,
    ) -> dict[str, Any] | None:
        """Strict 3-key object authorization: tenant_id + radar_id + briefing_id."""
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefings
                    WHERE tenant_id = ? AND radar_id = ? AND briefing_id = ?
                    """
                ),
                (tid, radar_id, briefing_id),
            )
            row = cur.fetchone()
            return self._inflate_briefing(self._row_dict(row)) if row is not None else None

    def get_tenant_briefing_by_window(
        self,
        tenant_id: str,
        radar_id: str,
        kind: str,
        window_key: str,
    ) -> dict[str, Any] | None:
        tid = _require_tenant(tenant_id)
        with self._tx(tid) as cur:
            cur.execute(
                self._ph(
                    """
                    SELECT * FROM tenant_briefings
                    WHERE tenant_id = ? AND radar_id = ? AND kind = ? AND window_key = ?
                    """
                ),
                (tid, radar_id, kind, window_key),
            )
            row = cur.fetchone()
            return self._inflate_briefing(self._row_dict(row)) if row is not None else None

    def _inflate_briefing(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "briefing_id": str(row["briefing_id"]),
            "radar_id": str(row["radar_id"]),
            "kind": str(row["kind"]),
            "trigger_source": str(row.get("trigger_source") or "manual"),
            "window_key": str(row["window_key"]),
            "window_start_utc": str(row["window_start_utc"]),
            "window_end_utc": str(row["window_end_utc"]),
            "timezone": str(row.get("timezone") or "Asia/Shanghai"),
            "calendar_rule": str(row.get("calendar_rule") or "calendar_day"),
            "status": str(row.get("status") or "ready"),
            "synthesis_mode": str(row.get("synthesis_mode") or "deterministic"),
            "title": str(row.get("title") or ""),
            "markdown": str(row.get("markdown") or ""),
            "structured": self._load_json(row.get("structured_json"), {}),
            "evidence_snapshot": self._load_json(row.get("evidence_snapshot_json"), []),
            "profile_snapshot": self._load_json(row.get("profile_snapshot_json"), {}),
            "citation_audit": self._load_json(row.get("citation_audit_json"), {}),
            "source_license_snapshot": self._load_json(row.get("source_license_snapshot_json"), {}),
            "created_at": str(row.get("created_at") or ""),
        }
