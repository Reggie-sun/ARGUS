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
