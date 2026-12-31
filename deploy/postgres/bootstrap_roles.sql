-- =============================================================================
-- ARGUS Route B × AURELIS Multi-Tenant PostgreSQL 4-Role Least-Privilege Bootstrap
--
-- Execute ONCE as PostgreSQL superuser (`postgres`) against the target database
-- BEFORE running `deploy/postgres/migrations/001..003_*.sql` as `argus_migrator`.
--
-- Usage example (with psql variables — NEVER hardcode production passwords in Git):
--   psql -U postgres -d argus_mt \
--     -v db_name=argus_mt \
--     -v migrator_pw='<strong-random-migrator-password>' \
--     -v app_pw='<strong-random-app-password>' \
--     -v worker_pw='<strong-random-worker-password>' \
--     -f deploy/postgres/bootstrap_roles.sql
--
-- Roles provisioned:
--   1. argus_migrator   : Offline schema migration owner ONLY (NOSUPERUSER, NOBYPASSRLS)
--   2. argus_dispatcher : NOLOGIN owner of `argus_internal` narrow SECURITY DEFINER gates
--   3. argus_app        : FastAPI web runtime role (NOSUPERUSER, NOBYPASSRLS, FORCE RLS)
--   4. argus_worker     : Background worker runtime role (NOSUPERUSER, NOBYPASSRLS, FORCE RLS)
-- =============================================================================

\set ON_ERROR_STOP on

SELECT format(
    'CREATE ROLE argus_migrator LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION',
    :'migrator_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_migrator')
\gexec

SELECT format(
    'CREATE ROLE argus_dispatcher NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_dispatcher')
\gexec

SELECT format(
    'CREATE ROLE argus_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION',
    :'app_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_app')
\gexec

SELECT format(
    'CREATE ROLE argus_worker LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION',
    :'worker_pw'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'argus_worker')
\gexec

-- Ensure strict non-privileged attributes even if roles already existed
ALTER ROLE argus_migrator   LOGIN   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
ALTER ROLE argus_dispatcher NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
ALTER ROLE argus_app        LOGIN   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;
ALTER ROLE argus_worker     LOGIN   NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION;

-- Allow offline `argus_migrator` to create schemas (`argus_internal`) and bind function ownership to `argus_dispatcher`
GRANT CONNECT, CREATE ON DATABASE :"db_name" TO argus_migrator;
GRANT USAGE, CREATE ON SCHEMA public TO argus_migrator;
GRANT argus_dispatcher TO argus_migrator;

-- Runtime roles receive CONNECT only here; least-privilege table/function grants are applied by migrations 001..003
GRANT CONNECT ON DATABASE :"db_name" TO argus_app;
GRANT CONNECT ON DATABASE :"db_name" TO argus_worker;

-- Lock down default PUBLIC schema create privilege on PG 15+
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
