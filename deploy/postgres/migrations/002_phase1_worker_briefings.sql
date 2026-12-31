-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 002
-- Phase 1A -> 1B: 4-Role FORCE RLS Worker Isolation, Event-Seq Incremental Scoring,
-- Versioned Domain Facets, Crash-Safe Briefing Jobs, Atomic Daily Budgets & Strict Briefings.
--
-- Prerequisites:
--   Roles created by DBA/migrator without SUPERUSER or BYPASSRLS:
--     * argus_app        (Web runtime; NO access to argus_internal discovery functions)
--     * argus_worker     (Worker runtime; EXECUTE on argus_internal discovery functions only)
--     * argus_dispatcher (NOLOGIN owner of discovery functions; narrow column SELECT + RLS SELECT policy)
--     * argus_migrator   (Offline DDL/migrations only)

BEGIN;

SELECT pg_advisory_xact_lock(hashtext('argus_mt_schema_migration'));

CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 1. LAYER-1 SHARED EXTENSIONS (Default-Deny Licensing, Change Events, Aliases)
-- ============================================================================

ALTER TABLE public.canonical_sources
    ADD COLUMN IF NOT EXISTS license_class          TEXT NOT NULL DEFAULT 'denied',
    ADD COLUMN IF NOT EXISTS license_version        INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS license_policy_json    JSONB NOT NULL DEFAULT '{"allow_ingest":false,"allow_store_full_text":false,"allow_llm_process":false,"allow_display_in_app":false,"allow_export":false}'::jsonb,
    ADD COLUMN IF NOT EXISTS fetch_interval_minutes INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS next_fetch_at          TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS consecutive_failures   INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_error             TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_item_count        INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS last_success_at        TIMESTAMPTZ;

ALTER TABLE public.global_items
    ADD COLUMN IF NOT EXISTS source_origin          TEXT NOT NULL DEFAULT 'legacy_unverified',
    ADD COLUMN IF NOT EXISTS raw_published_at       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS published_at_status    TEXT NOT NULL DEFAULT 'legacy_unverified',
    ADD COLUMN IF NOT EXISTS published_at_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS native_guid            TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS canonical_url          TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS content_fingerprint    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS item_revision          INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Mark known built-in showcase sample IDs explicitly as 'sample' (never 'live')
UPDATE public.global_items
SET source_origin = 'sample',
    published_at_status = 'legacy_unverified',
    published_at_verified = FALSE
WHERE item_id LIKE 'showcase-%'
  AND source_origin = 'legacy_unverified';

CREATE INDEX IF NOT EXISTS idx_global_items_strict_window
    ON public.global_items (canonical_source_id, source_origin, published_at_verified, published_at DESC);

CREATE TABLE IF NOT EXISTS public.global_item_aliases (
    canonical_source_id TEXT NOT NULL REFERENCES public.canonical_sources(canonical_source_id) ON DELETE CASCADE,
    alias_type          TEXT NOT NULL CHECK (alias_type IN ('native_guid', 'canonical_url', 'content_fingerprint')),
    alias_value         TEXT NOT NULL,
    item_id             TEXT NOT NULL REFERENCES public.global_items(item_id) ON DELETE CASCADE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (canonical_source_id, alias_type, alias_value)
);

CREATE INDEX IF NOT EXISTS idx_global_item_aliases_item ON public.global_item_aliases (item_id);

CREATE TABLE IF NOT EXISTS public.global_item_events (
    event_seq           BIGSERIAL PRIMARY KEY,
    canonical_source_id TEXT NOT NULL REFERENCES public.canonical_sources(canonical_source_id) ON DELETE CASCADE,
    item_id             TEXT NOT NULL REFERENCES public.global_items(item_id) ON DELETE CASCADE,
    item_revision       INTEGER NOT NULL DEFAULT 1,
    event_type          TEXT NOT NULL CHECK (event_type IN ('insert', 'revise', 'retract')),
    occurred_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_global_item_events_src_seq
    ON public.global_item_events (canonical_source_id, event_seq ASC);

CREATE TABLE IF NOT EXISTS public.mt_worker_leases (
    lease_name    TEXT PRIMARY KEY,
    owner_id      TEXT NOT NULL,
    fencing_token BIGINT NOT NULL DEFAULT 1,
    lease_until   TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 2. LAYER-2 TENANT EXTENSIONS & NEW RLS TABLES
-- ============================================================================

ALTER TABLE public.tenant_radars
    ADD COLUMN IF NOT EXISTS domain_pack_version  TEXT NOT NULL DEFAULT '1.0',
    ADD COLUMN IF NOT EXISTS facets_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS radar_config_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS scoring_version      INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS scoring_state        TEXT NOT NULL DEFAULT 'ready';

ALTER TABLE public.tenant_item_states
    ADD COLUMN IF NOT EXISTS item_revision         INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS scored_config_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS scoring_algo_version  INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS public.tenant_radar_source_cursors (
    tenant_id           TEXT NOT NULL,
    radar_id            TEXT NOT NULL,
    canonical_source_id TEXT NOT NULL REFERENCES public.canonical_sources(canonical_source_id) ON DELETE CASCADE,
    last_event_seq      BIGINT NOT NULL DEFAULT 0,
    backfill_completed  BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, canonical_source_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_entitlements (
    tenant_id            TEXT PRIMARY KEY,
    plan_tier            TEXT NOT NULL DEFAULT 'standard' CHECK (plan_tier IN ('standard', 'pro', 'admin')),
    entitlement_version  INTEGER NOT NULL DEFAULT 1,
    daily_briefing_limit INTEGER NOT NULL DEFAULT 6 CHECK (daily_briefing_limit >= 0),
    max_active_schedules INTEGER NOT NULL DEFAULT 6 CHECK (max_active_schedules >= 0),
    daily_cost_cap_usd   DOUBLE PRECISION NOT NULL DEFAULT 1.5 CHECK (daily_cost_cap_usd >= 0.0),
    entitlement_source   TEXT NOT NULL DEFAULT 'aurelis_session',
    synced_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at           TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '7 days')
);

CREATE TABLE IF NOT EXISTS public.tenant_daily_budgets (
    tenant_id      TEXT NOT NULL,
    budget_date    TEXT NOT NULL,
    briefing_count INTEGER NOT NULL DEFAULT 0 CHECK (briefing_count >= 0),
    reserved_usd   DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (reserved_usd >= 0.0),
    settled_usd    DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (settled_usd >= 0.0),
    unknown_usd    DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (unknown_usd >= 0.0),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, budget_date)
);

CREATE TABLE IF NOT EXISTS public.tenant_briefing_schedules (
    tenant_id       TEXT NOT NULL,
    radar_id        TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('daily', 'weekly')),
    enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    timezone        TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule   TEXT NOT NULL DEFAULT 'calendar_day' CHECK (calendar_rule IN ('calendar_day', 'calendar_week')),
    run_hour        INTEGER NOT NULL DEFAULT 8 CHECK (run_hour BETWEEN 0 AND 23),
    run_weekday     INTEGER NOT NULL DEFAULT 6 CHECK (run_weekday BETWEEN 0 AND 6),
    use_llm         BOOLEAN NOT NULL DEFAULT TRUE,
    last_window_key TEXT NOT NULL DEFAULT '',
    last_run_at     TIMESTAMPTZ,
    last_status     TEXT NOT NULL DEFAULT '',
    next_run_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, kind),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_briefing_schedules_due
    ON public.tenant_briefing_schedules (enabled, next_run_at)
    WHERE enabled = TRUE;

CREATE TABLE IF NOT EXISTS public.tenant_briefing_jobs (
    tenant_id               TEXT NOT NULL,
    job_id                  TEXT NOT NULL,
    radar_id                TEXT NOT NULL,
    kind                    TEXT NOT NULL CHECK (kind IN ('daily', 'weekly')),
    window_key              TEXT NOT NULL,
    window_start_utc        TIMESTAMPTZ NOT NULL,
    window_end_utc          TIMESTAMPTZ NOT NULL,
    timezone                TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule           TEXT NOT NULL DEFAULT 'calendar_day',
    trigger_source          TEXT NOT NULL DEFAULT 'manual' CHECK (trigger_source IN ('manual', 'scheduled')),
    request_idempotency_key TEXT NOT NULL DEFAULT '',
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK (
        status IN (
            'pending', 'claimed', 'generating', 'succeeded',
            'empty_window', 'retryable_failed', 'terminal_failed', 'usage_unknown'
        )
    ),
    attempt_id              TEXT NOT NULL DEFAULT '',
    attempt_count           INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts            INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    fencing_token           BIGINT NOT NULL DEFAULT 0,
    lease_expires_at        TIMESTAMPTZ,
    request_started_at      TIMESTAMPTZ,
    provider_request_id     TEXT NOT NULL DEFAULT '',
    reservation_id          TEXT NOT NULL DEFAULT '',
    quota_date              TEXT NOT NULL DEFAULT '',
    budget_state            TEXT NOT NULL DEFAULT 'none' CHECK (budget_state IN ('none', 'reserved', 'settled', 'released', 'unknown')),
    estimated_usd           DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    actual_usd              DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    estimated_tokens        INTEGER NOT NULL DEFAULT 0,
    actual_tokens           INTEGER NOT NULL DEFAULT 0,
    error_code              TEXT NOT NULL DEFAULT '',
    error_detail            TEXT NOT NULL DEFAULT '',
    briefing_id             TEXT NOT NULL DEFAULT '',
    retry_at                TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, job_id),
    UNIQUE (tenant_id, radar_id, kind, window_key),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_briefings (
    tenant_id                    TEXT NOT NULL,
    briefing_id                  TEXT NOT NULL,
    radar_id                     TEXT NOT NULL,
    kind                         TEXT NOT NULL CHECK (kind IN ('daily', 'weekly')),
    trigger_source               TEXT NOT NULL DEFAULT 'manual' CHECK (trigger_source IN ('manual', 'scheduled')),
    window_key                   TEXT NOT NULL,
    window_start_utc             TIMESTAMPTZ NOT NULL,
    window_end_utc               TIMESTAMPTZ NOT NULL,
    timezone                     TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    calendar_rule                TEXT NOT NULL DEFAULT 'calendar_day',
    status                       TEXT NOT NULL DEFAULT 'ready' CHECK (
        status IN ('ready', 'empty_window', 'ingest_degraded', 'scoring_pending', 'license_filtered')
    ),
    synthesis_mode               TEXT NOT NULL DEFAULT 'deterministic' CHECK (synthesis_mode IN ('llm', 'deterministic', 'empty')),
    title                        TEXT NOT NULL DEFAULT '',
    markdown                     TEXT NOT NULL DEFAULT '',
    structured_json              JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence_snapshot_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    profile_snapshot_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    citation_audit_json          JSONB NOT NULL DEFAULT '{}'::jsonb,
    source_license_snapshot_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at                   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, briefing_id),
    UNIQUE (tenant_id, radar_id, kind, window_key),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_briefings_radar_created
    ON public.tenant_briefings (tenant_id, radar_id, created_at DESC, briefing_id DESC);

-- ============================================================================
-- 3. ENABLE + FORCE ROW LEVEL SECURITY ON ALL NEW TENANT TABLES
-- ============================================================================

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'tenant_radar_source_cursors',
        'tenant_entitlements',
        'tenant_daily_budgets',
        'tenant_briefing_schedules',
        'tenant_briefing_jobs',
        'tenant_briefings'
    ]
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON public.%I', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON public.%I USING (tenant_id = current_setting(''app.tenant_id'', true)) WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))',
            tbl
        );
    END LOOP;
END $$;

-- ============================================================================
-- 4. FOUR-ROLE LEAST-PRIVILEGE DISCOVERY SCHEMA & FUNCTIONS (ZERO BYPASSRLS)
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS argus_internal;
REVOKE ALL ON SCHEMA argus_internal FROM PUBLIC;

-- When the 4 dedicated roles exist in production PostgreSQL, bind strict least-privilege grants
-- and explicit permissive SELECT policies ONLY for NOLOGIN `argus_dispatcher`.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher') THEN
        -- Narrow column-level SELECT grants for discovery ONLY (zero PII, zero private URLs, zero secrets)
        GRANT USAGE ON SCHEMA public TO argus_dispatcher;
        GRANT USAGE, CREATE ON SCHEMA argus_internal TO argus_dispatcher;
        GRANT SELECT (tenant_id, radar_id, status) ON public.tenant_radars TO argus_dispatcher;
        GRANT SELECT (tenant_id, radar_id, scope, canonical_source_id, muted) ON public.tenant_source_bindings TO argus_dispatcher;
        GRANT SELECT (tenant_id, radar_id, kind, enabled, next_run_at) ON public.tenant_briefing_schedules TO argus_dispatcher;

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_radars;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_radars
            FOR SELECT TO argus_dispatcher
            USING (status = 'active');

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_source_bindings;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_source_bindings
            FOR SELECT TO argus_dispatcher
            USING (scope = 'shared_catalog' AND muted = FALSE);

        DROP POLICY IF EXISTS dispatcher_discovery_select ON public.tenant_briefing_schedules;
        CREATE POLICY dispatcher_discovery_select ON public.tenant_briefing_schedules
            FOR SELECT TO argus_dispatcher
            USING (enabled = TRUE);
    END IF;
END $$;

CREATE OR REPLACE FUNCTION argus_internal.find_active_radars_for_sources(
    p_source_ids TEXT[],
    p_limit INTEGER DEFAULT 500,
    p_after_tenant_id TEXT DEFAULT '',
    p_after_radar_id TEXT DEFAULT ''
)
RETURNS TABLE(tenant_id TEXT, radar_id TEXT)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_after_tid TEXT := COALESCE(p_after_tenant_id, '');
    v_after_rid TEXT := COALESCE(p_after_radar_id, '');
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 1000';
    END IF;
    IF p_source_ids IS NULL
       OR pg_catalog.array_ndims(p_source_ids) IS DISTINCT FROM 1
       OR pg_catalog.cardinality(p_source_ids) < 1
       OR pg_catalog.cardinality(p_source_ids) > 100 THEN
        RAISE EXCEPTION 'p_source_ids must be a 1-D array with 1..100 elements';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_catalog.unnest(p_source_ids) AS u(val)
        WHERE u.val IS NULL OR pg_catalog.btrim(u.val) = ''
    ) THEN
        RAISE EXCEPTION 'p_source_ids cannot contain NULL or empty values';
    END IF;

    RETURN QUERY
    SELECT DISTINCT r.tenant_id, r.radar_id
    FROM public.tenant_radars AS r
    JOIN public.tenant_source_bindings AS b
      ON b.tenant_id = r.tenant_id
     AND b.radar_id = r.radar_id
    WHERE r.status = 'active'
      AND b.scope = 'shared_catalog'
      AND b.muted = FALSE
      AND b.canonical_source_id = ANY (p_source_ids)
      AND (r.tenant_id, r.radar_id) > (v_after_tid, v_after_rid)
    ORDER BY r.tenant_id ASC, r.radar_id ASC
    LIMIT p_limit;
END;
$$;

CREATE OR REPLACE FUNCTION argus_internal.list_due_briefing_jobs(
    p_limit INTEGER DEFAULT 50
)
RETURNS TABLE(tenant_id TEXT, radar_id TEXT, kind TEXT, next_run_at TIMESTAMPTZ)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 200 THEN
        RAISE EXCEPTION 'p_limit must be between 1 and 200';
    END IF;

    RETURN QUERY
    SELECT s.tenant_id, s.radar_id, s.kind, s.next_run_at
    FROM public.tenant_briefing_schedules AS s
    JOIN public.tenant_radars AS r
      ON r.tenant_id = s.tenant_id
     AND r.radar_id = s.radar_id
    WHERE r.status = 'active'
      AND s.enabled = TRUE
      AND s.next_run_at IS NOT NULL
      AND s.next_run_at <= pg_catalog.now()
    ORDER BY s.next_run_at ASC, s.tenant_id ASC, s.radar_id ASC
    LIMIT p_limit;
END;
$$;

DROP FUNCTION IF EXISTS argus_internal.find_active_radars_for_sources(TEXT[], INTEGER);
REVOKE ALL ON FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION argus_internal.list_due_briefing_jobs(INTEGER) FROM PUBLIC;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher') THEN
        ALTER FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) OWNER TO argus_dispatcher;
        ALTER FUNCTION argus_internal.list_due_briefing_jobs(INTEGER) OWNER TO argus_dispatcher;
    END IF;

    -- Least-privilege runtime table & sequence grants for `argus_app` (Web) and `argus_worker` (Worker).
    -- Note: Layer-1 tables (`canonical_sources`, `global_items`, `global_item_aliases`,
    -- `global_item_events`, `mt_worker_leases`) are intentionally global non-RLS tables;
    -- all 17 `tenant_*` tables enforce ENABLE + FORCE ROW LEVEL SECURITY.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_app') THEN
        GRANT USAGE ON SCHEMA public TO argus_app;
        GRANT SELECT ON public.schema_migrations TO argus_app;
        REVOKE UPDATE ON public.canonical_sources FROM argus_app;
        GRANT SELECT, INSERT ON public.canonical_sources TO argus_app;
        -- Column-level UPDATE only: excludes license_class, license_policy_json, license_version so runtime roles cannot bypass versioned license admin updates
        GRANT UPDATE (
            catalog_id, name, url, repo, channel, domain_pack, tags_json,
            is_public_catalog, is_public_showcase, subscriber_count, status,
            fetch_interval_minutes, updated_at
        ) ON public.canonical_sources TO argus_app;
        GRANT SELECT, INSERT, UPDATE ON public.global_items, public.global_item_aliases, public.global_item_events TO argus_app;
        GRANT USAGE, SELECT ON SEQUENCE public.global_item_events_event_seq_seq TO argus_app;
        REVOKE ALL ON public.mt_worker_leases FROM argus_app;
        REVOKE ALL ON SCHEMA argus_internal FROM argus_app;
        REVOKE ALL ON FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) FROM argus_app;
        REVOKE ALL ON FUNCTION argus_internal.list_due_briefing_jobs(INTEGER) FROM argus_app;
        FOREACH tbl IN ARRAY ARRAY[
            'tenant_radars', 'tenant_topics', 'tenant_source_bindings', 'tenant_lenses',
            'tenant_item_states', 'tenant_quota_reservations', 'tenant_private_items',
            'tenant_llm_configs', 'tenant_context_profiles', 'tenant_trend_reports',
            'tenant_evolution_suggestions', 'tenant_radar_source_cursors', 'tenant_entitlements',
            'tenant_daily_budgets', 'tenant_briefing_schedules', 'tenant_briefing_jobs', 'tenant_briefings'
        ]
        LOOP
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO argus_app', tbl);
        END LOOP;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker') THEN
        GRANT USAGE ON SCHEMA public TO argus_worker;
        GRANT SELECT ON public.schema_migrations TO argus_worker;
        REVOKE UPDATE ON public.canonical_sources FROM argus_worker;
        GRANT SELECT, INSERT ON public.canonical_sources TO argus_worker;
        -- Column-level UPDATE only: excludes license_class, license_policy_json, license_version
        GRANT UPDATE (
            catalog_id, name, url, repo, channel, domain_pack, tags_json,
            is_public_catalog, is_public_showcase, subscriber_count, status,
            fetch_interval_minutes, last_fetched_at, next_fetch_at,
            consecutive_failures, last_error, last_item_count, last_success_at, updated_at
        ) ON public.canonical_sources TO argus_worker;
        GRANT SELECT, INSERT, UPDATE ON public.global_items, public.global_item_aliases, public.global_item_events, public.mt_worker_leases TO argus_worker;
        GRANT USAGE, SELECT ON SEQUENCE public.global_item_events_event_seq_seq TO argus_worker;
        GRANT USAGE ON SCHEMA argus_internal TO argus_worker;
        REVOKE CREATE ON SCHEMA argus_internal FROM argus_worker;
        GRANT EXECUTE ON FUNCTION argus_internal.find_active_radars_for_sources(TEXT[], INTEGER, TEXT, TEXT) TO argus_worker;
        GRANT EXECUTE ON FUNCTION argus_internal.list_due_briefing_jobs(INTEGER) TO argus_worker;
        FOREACH tbl IN ARRAY ARRAY[
            'tenant_radars', 'tenant_topics', 'tenant_source_bindings', 'tenant_lenses',
            'tenant_item_states', 'tenant_quota_reservations', 'tenant_private_items',
            'tenant_llm_configs', 'tenant_context_profiles', 'tenant_trend_reports',
            'tenant_evolution_suggestions', 'tenant_radar_source_cursors', 'tenant_entitlements',
            'tenant_daily_budgets', 'tenant_briefing_schedules', 'tenant_briefing_jobs', 'tenant_briefings'
        ]
        LOOP
            EXECUTE format('GRANT SELECT, INSERT, UPDATE ON public.%I TO argus_worker', tbl);
        END LOOP;
    END IF;
END $$;

INSERT INTO public.schema_migrations (version, name)
VALUES (2, '002_phase1_worker_briefings')
ON CONFLICT (version) DO NOTHING;

COMMIT;
