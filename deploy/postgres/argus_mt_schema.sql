-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 001 (Baseline Schema)
-- Execute with dedicated offline migration role (`argus_migrator`), NEVER by runtime processes.

BEGIN;

SELECT pg_advisory_xact_lock(hashtext('argus_mt_schema_migration'));

CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- LAYER 1: GLOBAL SHARED SIGNAL CORPUS (Strictly Public / Verified Catalog Only)
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.canonical_sources (
    canonical_source_id TEXT PRIMARY KEY,
    canonical_key       TEXT NOT NULL UNIQUE,
    catalog_id          TEXT NOT NULL DEFAULT '',
    kind                TEXT NOT NULL,
    name                TEXT NOT NULL,
    url                 TEXT NOT NULL DEFAULT '',
    repo                TEXT NOT NULL DEFAULT '',
    channel             TEXT NOT NULL DEFAULT '',
    domain_pack         TEXT NOT NULL DEFAULT '',
    tags_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_public_catalog   BOOLEAN NOT NULL DEFAULT FALSE,
    is_public_showcase  BOOLEAN NOT NULL DEFAULT FALSE,
    subscriber_count    INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'dormant', 'disabled')),
    last_fetched_at     TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_canonical_sources_pack ON public.canonical_sources (domain_pack, status);

CREATE TABLE IF NOT EXISTS public.global_items (
    item_id             TEXT PRIMARY KEY,
    canonical_source_id TEXT NOT NULL REFERENCES public.canonical_sources(canonical_source_id) ON DELETE CASCADE,
    source_name         TEXT NOT NULL,
    source_type         TEXT NOT NULL DEFAULT 'rss',
    title               TEXT NOT NULL,
    url                 TEXT NOT NULL,
    summary_zh          TEXT NOT NULL DEFAULT '',
    summary_en          TEXT NOT NULL DEFAULT '',
    facts_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    entities_json       JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    cluster_id          TEXT NOT NULL DEFAULT '',
    is_public_showcase  BOOLEAN NOT NULL DEFAULT FALSE,
    published_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    collected_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_global_items_source_pub ON public.global_items (canonical_source_id, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_global_items_showcase ON public.global_items (is_public_showcase, published_at DESC);

-- ============================================================================
-- LAYER 2: PER-TENANT PERSONALIZATION LAYER (Composite Keys + PostgreSQL RLS)
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.tenant_radars (
    tenant_id                TEXT NOT NULL,
    radar_id                 TEXT NOT NULL,
    name                     TEXT NOT NULL,
    intent_text              TEXT NOT NULL DEFAULT '',
    starter_pack_id          TEXT NOT NULL DEFAULT '',
    perspective              TEXT NOT NULL DEFAULT 'engineering',
    signal_threshold         TEXT NOT NULL DEFAULT 'breakthrough',
    language_pref            TEXT NOT NULL DEFAULT 'global_zh',
    status                   TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'archived')),
    draft_idempotency_key    TEXT NOT NULL DEFAULT '',
    activate_idempotency_key TEXT NOT NULL DEFAULT '',
    blueprint_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    preview_json             JSONB NOT NULL DEFAULT '{}'::jsonb,
    muted_keywords_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    draft_expires_at         TIMESTAMPTZ,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_radars_draft_idem
    ON public.tenant_radars (tenant_id, draft_idempotency_key)
    WHERE draft_idempotency_key <> '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_radars_activate_idem
    ON public.tenant_radars (tenant_id, activate_idempotency_key)
    WHERE activate_idempotency_key <> '';

CREATE TABLE IF NOT EXISTS public.tenant_topics (
    tenant_id     TEXT NOT NULL,
    radar_id      TEXT NOT NULL,
    topic_id      TEXT NOT NULL,
    name          TEXT NOT NULL,
    keywords_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    weight        DOUBLE PRECISION NOT NULL DEFAULT 1.2 CHECK (weight >= 0.2 AND weight <= 3.0),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    sample_count  INTEGER NOT NULL DEFAULT 0,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, topic_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_source_bindings (
    tenant_id           TEXT NOT NULL,
    radar_id            TEXT NOT NULL,
    binding_id          TEXT NOT NULL,
    scope               TEXT NOT NULL CHECK (scope IN ('shared_catalog', 'tenant_private')),
    canonical_source_id TEXT REFERENCES public.canonical_sources(canonical_source_id) ON DELETE RESTRICT,
    private_kind        TEXT NOT NULL DEFAULT '',
    private_name        TEXT NOT NULL DEFAULT '',
    private_url         TEXT NOT NULL DEFAULT '',
    muted               BOOLEAN NOT NULL DEFAULT FALSE,
    signal_weight       DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (signal_weight >= 0.2 AND signal_weight <= 2.5),
    verification_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, binding_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    CHECK (
        (scope = 'shared_catalog' AND canonical_source_id IS NOT NULL)
        OR (scope = 'tenant_private' AND canonical_source_id IS NULL AND private_url <> '')
    )
);

CREATE TABLE IF NOT EXISTS public.tenant_lenses (
    tenant_id            TEXT NOT NULL,
    radar_id             TEXT NOT NULL,
    lens_id              TEXT NOT NULL,
    name                 TEXT NOT NULL,
    description          TEXT NOT NULL DEFAULT '',
    criteria_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
    voice_auto_broadcast BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, lens_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_item_states (
    tenant_id          TEXT NOT NULL,
    radar_id           TEXT NOT NULL,
    item_id            TEXT NOT NULL REFERENCES public.global_items(item_id) ON DELETE CASCADE,
    score              DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    priority_tier      TEXT NOT NULL DEFAULT 'P2' CHECK (priority_tier IN ('P0', 'P1', 'P2')),
    match_reasons_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_read            BOOLEAN NOT NULL DEFAULT FALSE,
    feedback_label     TEXT NOT NULL DEFAULT '',
    feedback_note      TEXT NOT NULL DEFAULT '',
    feedback_at        TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, item_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_quota_reservations (
    tenant_id       TEXT NOT NULL,
    reservation_id  TEXT NOT NULL,
    operation       TEXT NOT NULL,
    quota_date      TEXT NOT NULL,
    units           INTEGER NOT NULL DEFAULT 1 CHECK (units > 0),
    idempotency_key TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, reservation_id)
);

CREATE INDEX IF NOT EXISTS idx_tenant_quota_day ON public.tenant_quota_reservations (tenant_id, operation, quota_date);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_quota_idem
    ON public.tenant_quota_reservations (tenant_id, operation, quota_date, idempotency_key)
    WHERE idempotency_key <> '';

CREATE TABLE IF NOT EXISTS public.tenant_private_items (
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
    entities_json      JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags_json          JSONB NOT NULL DEFAULT '[]'::jsonb,
    score              DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    priority_tier      TEXT NOT NULL DEFAULT 'P2' CHECK (priority_tier IN ('P0', 'P1', 'P2')),
    match_reasons_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_read            BOOLEAN NOT NULL DEFAULT FALSE,
    feedback_label     TEXT NOT NULL DEFAULT '',
    feedback_note      TEXT NOT NULL DEFAULT '',
    feedback_at        TIMESTAMPTZ,
    published_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    collected_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, item_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, radar_id, binding_id) REFERENCES public.tenant_source_bindings(tenant_id, radar_id, binding_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS public.tenant_llm_configs (
    tenant_id          TEXT PRIMARY KEY,
    mode               TEXT NOT NULL DEFAULT 'aurelis_managed' CHECK (mode IN ('aurelis_managed', 'aurelis_user_key', 'custom_byok')),
    base_url           TEXT NOT NULL DEFAULT 'https://aurelisapi.com/v1',
    model              TEXT NOT NULL DEFAULT 'deepseek/deepseek-v4.1-flash-1017',
    api_key_ciphertext TEXT NOT NULL DEFAULT '',
    api_key_masked     TEXT NOT NULL DEFAULT '',
    last_test_ok       BOOLEAN,
    last_test_message  TEXT NOT NULL DEFAULT '',
    last_test_at       TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.tenant_context_profiles (
    tenant_id            TEXT PRIMARY KEY,
    role_title           TEXT NOT NULL DEFAULT '',
    current_projects     TEXT NOT NULL DEFAULT '',
    current_goals        TEXT NOT NULL DEFAULT '',
    focus_entities_json  JSONB NOT NULL DEFAULT '[]'::jsonb,
    constraints_or_risks TEXT NOT NULL DEFAULT '',
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.tenant_trend_reports (
    tenant_id             TEXT NOT NULL,
    report_id             TEXT NOT NULL,
    radar_id              TEXT NOT NULL,
    synthesis_mode        TEXT NOT NULL DEFAULT 'deterministic',
    window_hours          INTEGER NOT NULL DEFAULT 72,
    headline              TEXT NOT NULL DEFAULT '',
    executive_brief       TEXT NOT NULL DEFAULT '',
    trends_json           JSONB NOT NULL DEFAULT '[]'::jsonb,
    profile_snapshot_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, report_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_trend_reports_radar ON public.tenant_trend_reports (tenant_id, radar_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.tenant_evolution_suggestions (
    tenant_id            TEXT NOT NULL,
    radar_id             TEXT NOT NULL,
    suggestion_id        TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('add_topic', 'mute_source', 'retire_source', 'add_source')),
    title                TEXT NOT NULL,
    reason               TEXT NOT NULL,
    payload_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    snapshot_before_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status               TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'applied', 'dismissed', 'reverted')),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, suggestion_id),
    FOREIGN KEY (tenant_id, radar_id) REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE
);

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'tenant_radars',
        'tenant_topics',
        'tenant_source_bindings',
        'tenant_lenses',
        'tenant_item_states',
        'tenant_quota_reservations',
        'tenant_private_items',
        'tenant_llm_configs',
        'tenant_context_profiles',
        'tenant_trend_reports',
        'tenant_evolution_suggestions'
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

INSERT INTO public.schema_migrations (version, name)
VALUES (1, '001_initial')
ON CONFLICT (version) DO NOTHING;

COMMIT;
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
-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 004
-- Phase 2D: Official Feishu Group Bot Delivery Channel (`channel = 'feishu'`)
--
-- Security & Isolation Invariants:
--   - Extends channel CHECK constraints on `tenant_delivery_targets`,
--     `tenant_delivery_suppressions`, and `tenant_delivery_outbox` cleanly
--     without touching RLS policies or composite foreign keys.
--   - Idempotent: safe to re-run as `argus_migrator`.
-- =============================================================================

BEGIN;

SELECT pg_advisory_xact_lock(728391004);

ALTER TABLE public.tenant_delivery_targets
    DROP CONSTRAINT IF EXISTS tenant_delivery_targets_channel_check;
ALTER TABLE public.tenant_delivery_targets
    ADD CONSTRAINT tenant_delivery_targets_channel_check
    CHECK (channel IN ('email', 'wxpusher', 'feishu'));

ALTER TABLE public.tenant_delivery_suppressions
    DROP CONSTRAINT IF EXISTS tenant_delivery_suppressions_channel_check;
ALTER TABLE public.tenant_delivery_suppressions
    ADD CONSTRAINT tenant_delivery_suppressions_channel_check
    CHECK (channel IN ('email', 'wxpusher', 'feishu'));

ALTER TABLE public.tenant_delivery_outbox
    DROP CONSTRAINT IF EXISTS tenant_delivery_outbox_channel_check;
ALTER TABLE public.tenant_delivery_outbox
    ADD CONSTRAINT tenant_delivery_outbox_channel_check
    CHECK (channel IN ('email', 'wxpusher', 'feishu'));

INSERT INTO public.schema_migrations (version, name)
VALUES (4, '004_phase2d_feishu_group_delivery')
ON CONFLICT (version) DO NOTHING;

COMMIT;
-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 005
-- Phase 2E: Multi-Sublibrary Per-Radar Delivery Target Routing
-- =============================================================================

BEGIN;

SELECT pg_advisory_xact_lock(728391005);

ALTER TABLE public.tenant_market_configs
    ADD COLUMN IF NOT EXISTS delivery_route_mode TEXT NOT NULL DEFAULT 'all_verified';

ALTER TABLE public.tenant_market_configs
    DROP CONSTRAINT IF EXISTS tenant_market_configs_delivery_route_mode_check;
ALTER TABLE public.tenant_market_configs
    ADD CONSTRAINT tenant_market_configs_delivery_route_mode_check
    CHECK (delivery_route_mode IN ('all_verified', 'selected_targets'));

CREATE TABLE IF NOT EXISTS public.tenant_radar_delivery_routes (
    tenant_id   TEXT NOT NULL,
    radar_id    TEXT NOT NULL,
    target_id   TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, radar_id, target_id),
    FOREIGN KEY (tenant_id, radar_id)
        REFERENCES public.tenant_radars(tenant_id, radar_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id)
        REFERENCES public.tenant_delivery_targets(tenant_id, target_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tenant_radar_delivery_routes_target
    ON public.tenant_radar_delivery_routes (tenant_id, target_id);

ALTER TABLE public.tenant_radar_delivery_routes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_radar_delivery_routes FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON public.tenant_radar_delivery_routes;
CREATE POLICY tenant_isolation ON public.tenant_radar_delivery_routes
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.tenant_radar_delivery_routes TO argus_app;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker') THEN
        GRANT SELECT ON public.tenant_radar_delivery_routes TO argus_worker;
    END IF;
END $$;

INSERT INTO public.schema_migrations (version, name)
VALUES (5, '005_phase2e_radar_delivery_routes')
ON CONFLICT (version) DO NOTHING;

COMMIT;
-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 006
-- Phase 3: Universal All-Domain Briefing Delivery Ledger
-- =============================================================================

BEGIN;

SELECT pg_advisory_xact_lock(728391006);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'uq_tenant_briefings_tenant_radar_briefing'
          AND conrelid = 'public.tenant_briefings'::regclass
    ) THEN
        ALTER TABLE public.tenant_briefings
            ADD CONSTRAINT uq_tenant_briefings_tenant_radar_briefing
            UNIQUE (tenant_id, radar_id, briefing_id);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.tenant_briefing_deliveries (
    tenant_id        TEXT NOT NULL,
    delivery_id      TEXT NOT NULL,
    radar_id         TEXT NOT NULL,
    briefing_id      TEXT NOT NULL,
    target_id        TEXT NOT NULL,
    channel          TEXT NOT NULL CHECK (channel IN ('email', 'wxpusher', 'feishu')),
    status           TEXT NOT NULL DEFAULT 'sending' CHECK (
        status IN ('sending', 'accepted', 'delivered', 'retryable_failed', 'terminal_failed', 'unknown_outcome', 'cancelled')
    ),
    attempt_id       TEXT NOT NULL DEFAULT '',
    fencing_token    BIGINT NOT NULL DEFAULT 1,
    attempt_count    INTEGER NOT NULL DEFAULT 1,
    max_attempts     INTEGER NOT NULL DEFAULT 3,
    lease_expires_at TIMESTAMPTZ,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    provider_msg_id  TEXT NOT NULL DEFAULT '',
    last_error       TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at          TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, delivery_id),
    UNIQUE (tenant_id, briefing_id, target_id),
    FOREIGN KEY (tenant_id, radar_id, briefing_id)
        REFERENCES public.tenant_briefings(tenant_id, radar_id, briefing_id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, target_id, channel)
        REFERENCES public.tenant_delivery_targets(tenant_id, target_id, channel) ON DELETE CASCADE
);

ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS attempt_id TEXT NOT NULL DEFAULT '';
ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS fencing_token BIGINT NOT NULL DEFAULT 1;
ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS attempt_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 3;
ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS lease_expires_at TIMESTAMPTZ;
ALTER TABLE public.tenant_briefing_deliveries
    ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_tenant_briefing_deliveries_attempt_count'
          AND conrelid = 'public.tenant_briefing_deliveries'::regclass
    ) THEN
        ALTER TABLE public.tenant_briefing_deliveries
            ADD CONSTRAINT chk_tenant_briefing_deliveries_attempt_count
            CHECK (attempt_count >= 0 AND attempt_count <= 20);
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_tenant_briefing_deliveries_max_attempts'
          AND conrelid = 'public.tenant_briefing_deliveries'::regclass
    ) THEN
        ALTER TABLE public.tenant_briefing_deliveries
            ADD CONSTRAINT chk_tenant_briefing_deliveries_max_attempts
            CHECK (max_attempts >= 1 AND max_attempts <= 10);
    END IF;
END $$;

UPDATE public.tenant_briefing_deliveries
SET status = 'unknown_outcome',
    fencing_token = fencing_token + 1,
    last_error = 'legacy_sending_without_lease',
    updated_at = NOW()
WHERE status = 'sending' AND lease_expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_tenant_briefing_deliveries_briefing
    ON public.tenant_briefing_deliveries (tenant_id, radar_id, briefing_id);
CREATE INDEX IF NOT EXISTS idx_tenant_briefing_deliveries_retry_lease
    ON public.tenant_briefing_deliveries (tenant_id, status, next_attempt_at, lease_expires_at);

ALTER TABLE public.tenant_briefing_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_briefing_deliveries FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON public.tenant_briefing_deliveries;
CREATE POLICY tenant_isolation ON public.tenant_briefing_deliveries
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS dispatcher_select_briefing_deliveries ON public.tenant_briefing_deliveries;
CREATE POLICY dispatcher_select_briefing_deliveries ON public.tenant_briefing_deliveries
    FOR SELECT TO argus_dispatcher
    USING (TRUE);

CREATE OR REPLACE FUNCTION argus_internal.list_due_briefing_deliveries(p_limit INTEGER DEFAULT 200)
RETURNS TABLE(tenant_id TEXT, radar_id TEXT, briefing_id TEXT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT DISTINCT d.tenant_id, d.radar_id, d.briefing_id
    FROM public.tenant_briefing_deliveries AS d
    WHERE (d.status = 'retryable_failed' AND d.attempt_count < d.max_attempts AND d.next_attempt_at <= pg_catalog.now())
       OR (d.status = 'sending' AND (d.lease_expires_at IS NULL OR d.lease_expires_at <= pg_catalog.now()))
    ORDER BY d.tenant_id ASC, d.radar_id ASC, d.briefing_id ASC
    LIMIT GREATEST(1, LEAST(COALESCE(p_limit, 200), 500));
$$;

ALTER FUNCTION argus_internal.list_due_briefing_deliveries(INTEGER) OWNER TO argus_dispatcher;
REVOKE ALL ON FUNCTION argus_internal.list_due_briefing_deliveries(INTEGER) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher') THEN
        GRANT SELECT ON public.tenant_briefing_deliveries TO argus_dispatcher;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_app') THEN
        GRANT SELECT, INSERT, UPDATE ON public.tenant_briefing_deliveries TO argus_app;
        REVOKE ALL ON FUNCTION argus_internal.list_due_briefing_deliveries(INTEGER) FROM argus_app;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker') THEN
        GRANT SELECT, INSERT, UPDATE ON public.tenant_briefing_deliveries TO argus_worker;
        GRANT EXECUTE ON FUNCTION argus_internal.list_due_briefing_deliveries(INTEGER) TO argus_worker;
    END IF;
END $$;

INSERT INTO public.schema_migrations (version, name)
VALUES (6, '006_phase3_briefing_deliveries')
ON CONFLICT (version) DO NOTHING;

COMMIT;
