-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 003
-- Phase 2C-1: Versioned Public Market Snapshots, Per-Tenant Market Automation
--             Configs, Verified Delivery Targets, Unsubscribe Suppressions,
--             Report Archives & Reliable Idempotent Delivery Outbox
--
-- Security & Isolation Invariants:
--   1. Layer-1 public snapshots are keyed by (provider_id, license_scope_id,
--      dataset_id, batch_trade_date, trade_date, symbol, adjustment_mode, revision)
--      with a composite FK tying every snapshot bar to its exact batch identity
--      so distinct contracts/tiers/days never collide or mix. Only cache-licensed
--      public data may enter Layer-1.
--   2. Every Layer-2 tenant_* table enforces ENABLE + FORCE ROW LEVEL SECURITY
--      and composite tenant-scoped foreign keys (tenant_id, radar_id, report_id)
--      and (tenant_id, target_id, channel) so cross-tenant, cross-radar, or
--      cross-channel links are impossible at the database layer.
--   3. Narrow discovery functions in `argus_internal` run as SECURITY DEFINER
--      (owned by NOLOGIN `argus_dispatcher`, fixed search_path = pg_catalog, pg_temp),
--      returning ONLY task locator keys (zero PII, zero secrets, zero report text).
--   4. ZERO BYPASSRLS on argus_app / argus_worker.
-- =============================================================================

BEGIN;

SELECT pg_advisory_xact_lock(728391003);

-- =============================================================================
-- 1. Layer-1 Public Versioned Market Snapshots (Shared ONLY when licensed)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.global_market_snapshot_batches (
    snapshot_version    TEXT PRIMARY KEY,
    provider_id         TEXT NOT NULL,
    license_scope_id    TEXT NOT NULL,
    dataset_id          TEXT NOT NULL,
    trade_date          DATE NOT NULL,
    adjustment_mode     TEXT NOT NULL DEFAULT 'continuous_raw',
    revision            INTEGER NOT NULL DEFAULT 1,
    configured_count    INTEGER NOT NULL DEFAULT 0,
    valid_count         INTEGER NOT NULL DEFAULT 0,
    coverage_pct        DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    is_final            BOOLEAN NOT NULL DEFAULT FALSE,
    quality_status      TEXT NOT NULL DEFAULT 'incomplete'
                        CHECK (quality_status IN ('complete', 'partial', 'incomplete', 'failed')),
    license_class       TEXT NOT NULL DEFAULT 'denied',
    license_version     INTEGER NOT NULL DEFAULT 1,
    license_policy_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    captured_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    error_summary       TEXT NOT NULL DEFAULT '',
    UNIQUE (snapshot_version, provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode, revision)
);

CREATE INDEX IF NOT EXISTS idx_global_market_batches_lookup
    ON public.global_market_snapshot_batches (provider_id, license_scope_id, dataset_id, trade_date DESC, revision DESC);

CREATE TABLE IF NOT EXISTS public.global_market_snapshots (
    provider_id         TEXT NOT NULL,
    license_scope_id    TEXT NOT NULL,
    dataset_id          TEXT NOT NULL,
    batch_trade_date    DATE NOT NULL,
    trade_date          DATE NOT NULL,
    symbol              TEXT NOT NULL,
    adjustment_mode     TEXT NOT NULL DEFAULT 'continuous_raw',
    revision            INTEGER NOT NULL DEFAULT 1,
    snapshot_version    TEXT NOT NULL,
    open_price          DOUBLE PRECISION NOT NULL,
    high_price          DOUBLE PRECISION NOT NULL,
    low_price           DOUBLE PRECISION NOT NULL,
    close_price         DOUBLE PRECISION NOT NULL,
    volume              DOUBLE PRECISION,
    open_interest       DOUBLE PRECISION,
    settlement          DOUBLE PRECISION,
    captured_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_updated_at   TIMESTAMPTZ,
    is_final            BOOLEAN NOT NULL DEFAULT FALSE,
    quality_status      TEXT NOT NULL DEFAULT 'ok'
                        CHECK (quality_status IN ('ok', 'suspect', 'incomplete')),
    PRIMARY KEY (provider_id, license_scope_id, dataset_id, batch_trade_date, trade_date, symbol, adjustment_mode, revision),
    FOREIGN KEY (snapshot_version, provider_id, license_scope_id, dataset_id, batch_trade_date, adjustment_mode, revision)
        REFERENCES public.global_market_snapshot_batches(snapshot_version, provider_id, license_scope_id, dataset_id, trade_date, adjustment_mode, revision)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_global_market_snapshots_version
    ON public.global_market_snapshots (snapshot_version, symbol, trade_date);

-- =============================================================================
-- 2. Layer-2 Tenant Market Automation Config (Per-Radar, Composite FK + RLS)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.tenant_market_configs (
    tenant_id                      TEXT NOT NULL,
    radar_id                       TEXT NOT NULL,
    enabled                        BOOLEAN NOT NULL DEFAULT FALSE,
    scope                          TEXT NOT NULL DEFAULT 'all_domestic'
                                   CHECK (scope IN ('all_domestic', 'watchlist_14', 'custom')),
    custom_symbols_json            JSONB NOT NULL DEFAULT '[]'::jsonb,
    brief_symbols_json             JSONB NOT NULL DEFAULT '[]'::jsonb,
    ma_window                      INTEGER NOT NULL DEFAULT 20 CHECK (ma_window >= 5 AND ma_window <= 40),
    short_weight                   DOUBLE PRECISION NOT NULL DEFAULT 0.25 CHECK (short_weight > 0 AND short_weight <= 1),
    medium_weight                  DOUBLE PRECISION NOT NULL DEFAULT 0.45 CHECK (medium_weight > 0 AND medium_weight <= 1),
    long_weight                    DOUBLE PRECISION NOT NULL DEFAULT 0.30 CHECK (long_weight > 0 AND long_weight <= 1),
    top_n_per_direction            INTEGER NOT NULL DEFAULT 10 CHECK (top_n_per_direction >= 1 AND top_n_per_direction <= 63),
    include_brief_top_n            INTEGER NOT NULL DEFAULT 5 CHECK (include_brief_top_n >= 1 AND include_brief_top_n <= 10),
    include_fundamentals           BOOLEAN NOT NULL DEFAULT FALSE,
    include_watchlist_14_highlight BOOLEAN NOT NULL DEFAULT TRUE,
    timezone                       TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    schedule_hour                  INTEGER NOT NULL DEFAULT 15 CHECK (schedule_hour >= 0 AND schedule_hour <= 23),
    schedule_minute                INTEGER NOT NULL DEFAULT 30 CHECK (schedule_minute >= 0 AND schedule_minute <= 59),
    next_run_at                    TIMESTAMPTZ,
    last_run_trade_date            DATE,
    last_run_at                    TIMESTAMPTZ,
    last_status                    TEXT NOT NULL DEFAULT '',
    last_error                     TEXT NOT NULL DEFAULT '',
    lease_owner                    TEXT NOT NULL DEFAULT '',
    lease_fencing_token            BIGINT NOT NULL DEFAULT 0,
    lease_expires_at               TIMESTAMPTZ,
    config_version                 INTEGER NOT NULL DEFAULT 1,
    updated_at                     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id),
    FOREIGN KEY (tenant_id, radar_id)
        REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_market_configs_due
    ON public.tenant_market_configs (enabled, next_run_at)
    WHERE enabled = TRUE;

-- =============================================================================
-- 3. Layer-2 Tenant Delivery Targets & Unsubscribe Suppressions
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.tenant_delivery_targets (
    tenant_id             TEXT NOT NULL,
    target_id             TEXT NOT NULL,
    channel               TEXT NOT NULL CHECK (channel IN ('email', 'wxpusher')),
    label                 TEXT NOT NULL DEFAULT '',
    destination_masked    TEXT NOT NULL DEFAULT '',
    destination_hash      TEXT NOT NULL,
    secret_ciphertext     TEXT NOT NULL,
    enabled               BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at           TIMESTAMPTZ,
    target_version        INTEGER NOT NULL DEFAULT 1,
    verify_code_hash      TEXT NOT NULL DEFAULT '',
    verify_expires_at     TIMESTAMPTZ,
    verify_attempts       INTEGER NOT NULL DEFAULT 0,
    verify_sent_at        TIMESTAMPTZ,
    verify_daily_count    INTEGER NOT NULL DEFAULT 0,
    verify_daily_date     DATE,
    test_daily_count      INTEGER NOT NULL DEFAULT 0,
    test_daily_date       DATE,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, target_id),
    UNIQUE (tenant_id, target_id, channel),
    UNIQUE (tenant_id, channel, destination_hash)
);

CREATE TABLE IF NOT EXISTS public.tenant_delivery_suppressions (
    tenant_id             TEXT NOT NULL,
    channel               TEXT NOT NULL CHECK (channel IN ('email', 'wxpusher')),
    destination_hash      TEXT NOT NULL,
    reason                TEXT NOT NULL DEFAULT 'user_unsubscribed',
    suppressed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, channel, destination_hash)
);

-- =============================================================================
-- 4. Layer-2 Tenant Market Reports Archive (Composite FK + Retention + License)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.tenant_market_reports (
    tenant_id             TEXT NOT NULL,
    report_id             TEXT NOT NULL,
    radar_id              TEXT NOT NULL,
    trade_date            DATE NOT NULL,
    report_kind           TEXT NOT NULL DEFAULT 'daily_combined'
                          CHECK (report_kind IN ('daily_combined', 'strength_ranking', 'market_brief')),
    trigger_source        TEXT NOT NULL DEFAULT 'scheduled'
                          CHECK (trigger_source IN ('scheduled', 'manual')),
    provider_id           TEXT NOT NULL,
    snapshot_version      TEXT NOT NULL DEFAULT '',
    license_class         TEXT NOT NULL DEFAULT 'denied',
    license_version       INTEGER NOT NULL DEFAULT 1,
    license_policy_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    status                TEXT NOT NULL DEFAULT 'ready'
                          CHECK (status IN ('ready', 'degraded', 'license_blocked')),
    summary_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    wechat_text           TEXT NOT NULL DEFAULT '',
    html_body             TEXT NOT NULL DEFAULT '',
    expires_at            TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, report_id),
    UNIQUE (tenant_id, radar_id, report_id),
    UNIQUE (tenant_id, radar_id, trade_date, report_kind),
    FOREIGN KEY (tenant_id, radar_id)
        REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_market_reports_radar
    ON public.tenant_market_reports (tenant_id, radar_id, trade_date DESC);

-- =============================================================================
-- 5. Layer-2 Reliable Delivery Outbox (Composite FKs + Idempotent State Machine)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.tenant_delivery_outbox (
    tenant_id                TEXT NOT NULL,
    outbox_id                TEXT NOT NULL,
    radar_id                 TEXT NOT NULL,
    report_id                TEXT NOT NULL,
    target_id                TEXT NOT NULL,
    trade_date               DATE NOT NULL,
    target_version           INTEGER NOT NULL DEFAULT 1,
    channel                  TEXT NOT NULL CHECK (channel IN ('email', 'wxpusher')),
    status                   TEXT NOT NULL DEFAULT 'pending'
                             CHECK (status IN (
                                 'pending', 'sending', 'accepted', 'delivered',
                                 'retryable_failed', 'terminal_failed', 'unknown_outcome', 'cancelled'
                             )),
    attempt_id               TEXT NOT NULL DEFAULT '',
    fencing_token            BIGINT NOT NULL DEFAULT 0,
    attempt_count            INTEGER NOT NULL DEFAULT 0,
    max_attempts             INTEGER NOT NULL DEFAULT 3,
    lease_expires_at         TIMESTAMPTZ,
    next_attempt_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    provider_idempotency_key TEXT NOT NULL,
    provider_msg_id          TEXT NOT NULL DEFAULT '',
    last_error               TEXT NOT NULL DEFAULT '',
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at                  TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, outbox_id),
    UNIQUE (tenant_id, report_id, target_id),
    FOREIGN KEY (tenant_id, radar_id, report_id)
        REFERENCES public.tenant_market_reports(tenant_id, radar_id, report_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id, channel)
        REFERENCES public.tenant_delivery_targets(tenant_id, target_id, channel) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_delivery_outbox_due
    ON public.tenant_delivery_outbox (status, next_attempt_at)
    WHERE status IN ('pending', 'retryable_failed', 'sending');

-- =============================================================================
-- 6. Strict ENABLE + FORCE ROW LEVEL SECURITY on all 5 new tenant_* tables
-- =============================================================================

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'tenant_market_configs',
        'tenant_delivery_targets',
        'tenant_delivery_suppressions',
        'tenant_market_reports',
        'tenant_delivery_outbox'
    ]
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON public.%I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON public.%I '
            'USING (tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))',
            tbl
        );
    END LOOP;
END $$;

-- =============================================================================
-- 7. Narrow Discovery Gates in argus_internal (NOLOGIN argus_dispatcher)
-- =============================================================================

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher') THEN
        -- Self-contained minimal discovery grants: schema USAGE + locator-only columns
        GRANT USAGE ON SCHEMA public TO argus_dispatcher;
        GRANT USAGE, CREATE ON SCHEMA argus_internal TO argus_dispatcher;
        GRANT SELECT (tenant_id, radar_id, status)
            ON public.tenant_radars TO argus_dispatcher;
        GRANT SELECT (tenant_id, radar_id, enabled, next_run_at, lease_expires_at)
            ON public.tenant_market_configs TO argus_dispatcher;
        GRANT SELECT (tenant_id, outbox_id, status, next_attempt_at, lease_expires_at)
            ON public.tenant_delivery_outbox TO argus_dispatcher;

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_radars;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_radars
            FOR SELECT TO argus_dispatcher
            USING (status = 'active');

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_market_configs;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_market_configs
            FOR SELECT TO argus_dispatcher
            USING (enabled = TRUE);

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_delivery_outbox;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_delivery_outbox
            FOR SELECT TO argus_dispatcher
            USING (status IN ('pending', 'retryable_failed', 'sending'));
    END IF;
END $$;

CREATE OR REPLACE FUNCTION argus_internal.list_due_market_configs(
    p_limit INTEGER DEFAULT 200
)
RETURNS TABLE(tenant_id TEXT, radar_id TEXT, next_run_at TIMESTAMPTZ)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 1000';
    END IF;

    RETURN QUERY
    SELECT c.tenant_id, c.radar_id, c.next_run_at
    FROM public.tenant_market_configs AS c
    JOIN public.tenant_radars AS r
      ON r.tenant_id = c.tenant_id
     AND r.radar_id = c.radar_id
    WHERE c.enabled = TRUE
      AND r.status = 'active'
      AND c.next_run_at IS NOT NULL
      AND c.next_run_at <= pg_catalog.now()
      AND (c.lease_expires_at IS NULL OR c.lease_expires_at <= pg_catalog.now())
    ORDER BY c.next_run_at ASC, c.tenant_id ASC, c.radar_id ASC
    LIMIT p_limit;
END;
$$;

CREATE OR REPLACE FUNCTION argus_internal.list_due_delivery_outbox(
    p_limit INTEGER DEFAULT 200
)
RETURNS TABLE(tenant_id TEXT, outbox_id TEXT, status TEXT, next_attempt_at TIMESTAMPTZ)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 1000';
    END IF;

    RETURN QUERY
    SELECT o.tenant_id, o.outbox_id, o.status, o.next_attempt_at
    FROM public.tenant_delivery_outbox AS o
    WHERE (o.status IN ('pending', 'retryable_failed') AND o.next_attempt_at <= pg_catalog.now())
       OR (o.status = 'sending' AND o.lease_expires_at IS NOT NULL AND o.lease_expires_at <= pg_catalog.now())
    ORDER BY o.next_attempt_at ASC, o.tenant_id ASC, o.outbox_id ASC
    LIMIT p_limit;
END;
$$;

REVOKE ALL ON FUNCTION argus_internal.list_due_market_configs(INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION argus_internal.list_due_delivery_outbox(INTEGER) FROM PUBLIC;

-- Bind ownership to NOLOGIN argus_dispatcher and least-privilege grants to argus_app & argus_worker
DO $$
DECLARE
    tbl TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher') THEN
        ALTER FUNCTION argus_internal.list_due_market_configs(INTEGER) OWNER TO argus_dispatcher;
        ALTER FUNCTION argus_internal.list_due_delivery_outbox(INTEGER) OWNER TO argus_dispatcher;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_app') THEN
        GRANT SELECT ON public.global_market_snapshot_batches, public.global_market_snapshots TO argus_app;
        REVOKE ALL ON FUNCTION argus_internal.list_due_market_configs(INTEGER) FROM argus_app;
        REVOKE ALL ON FUNCTION argus_internal.list_due_delivery_outbox(INTEGER) FROM argus_app;
        FOREACH tbl IN ARRAY ARRAY[
            'tenant_market_configs',
            'tenant_delivery_targets',
            'tenant_delivery_suppressions',
            'tenant_market_reports',
            'tenant_delivery_outbox'
        ]
        LOOP
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO argus_app', tbl);
        END LOOP;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker') THEN
        GRANT USAGE ON SCHEMA public TO argus_worker;
        GRANT USAGE ON SCHEMA argus_internal TO argus_worker;
        GRANT SELECT, INSERT, UPDATE ON public.global_market_snapshot_batches, public.global_market_snapshots TO argus_worker;
        GRANT EXECUTE ON FUNCTION argus_internal.list_due_market_configs(INTEGER) TO argus_worker;
        GRANT EXECUTE ON FUNCTION argus_internal.list_due_delivery_outbox(INTEGER) TO argus_worker;
        FOREACH tbl IN ARRAY ARRAY[
            'tenant_market_configs',
            'tenant_delivery_targets',
            'tenant_delivery_suppressions',
            'tenant_market_reports',
            'tenant_delivery_outbox'
        ]
        LOOP
            EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.%I TO argus_worker', tbl);
        END LOOP;
    END IF;
END $$;

INSERT INTO public.schema_migrations (version, name)
VALUES (3, '003_phase2c_market_automation_delivery')
ON CONFLICT (version) DO NOTHING;

COMMIT;
