-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 006
-- Phase 3: Universal All-Domain Briefing Delivery Ledger (AI / Tech / Robotics /
--          SaaS / Commodities / Custom -> Feishu Group / Email / WxPusher)
--
-- Security & Isolation Invariants:
--   - Adds composite UNIQUE (tenant_id, radar_id, briefing_id) on `tenant_briefings`
--     and enforces 3-column composite FKs on `tenant_briefing_deliveries`
--     against BOTH `tenant_briefings` AND `tenant_delivery_targets(tenant_id, target_id, channel)`.
--   - Enforces UNIQUE (tenant_id, briefing_id, target_id) for at-most-once delivery
--     idempotency across manual and scheduled pushes.
--   - Enforces ENABLE + FORCE ROW LEVEL SECURITY with `current_setting('app.tenant_id', true)`.
--   - Idempotent: safe to re-run as `argus_migrator`.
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

-- Idempotent forward-upgrade columns & named CHECK constraints for databases that applied an earlier 006 revision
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

-- Conservatively transition any legacy lease-less `sending` rows to `unknown_outcome` so they never deadlock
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
