-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL Migration 005
-- Phase 2E: Multi-Sublibrary Per-Radar Delivery Target Routing
--
-- Security & Isolation Invariants:
--   - Adds explicit `delivery_route_mode` ('all_verified' | 'selected_targets')
--     to `tenant_market_configs` so empty explicit selections NEVER silently
--     fall back to broadcasting to all groups.
--   - Creates `tenant_radar_delivery_routes` with composite tenant-scoped FKs
--     to BOTH `tenant_radars(tenant_id, radar_id)` and
--     `tenant_delivery_targets(tenant_id, target_id)` plus ENABLE + FORCE RLS.
--   - Grants least-privilege permissions (`argus_app` CRUD, `argus_worker` SELECT).
--   - Idempotent: safe to re-run as `argus_migrator`.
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
