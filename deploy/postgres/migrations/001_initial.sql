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
