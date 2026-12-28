-- ================================================================
-- Veyonix PostgreSQL Init Script
-- Runs once when the Docker container is first created.
-- Sets up extensions and base configuration.
-- ================================================================

-- Enable required extensions
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";   -- For trigram text search
CREATE EXTENSION IF NOT EXISTS "btree_gin"; -- For composite GIN indexes

-- Provision least-privilege non-superuser, NOBYPASSRLS runtime and maintenance roles.
-- Passwords MUST NEVER be hardcoded in committed SQL; they are injected at container
-- initialization via 02-provision-roles.sh from environment/secrets management.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_app') THEN
    CREATE ROLE veyonix_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_runtime') THEN
    CREATE ROLE veyonix_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_maintenance') THEN
    CREATE ROLE veyonix_maintenance LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
  GRANT veyonix_app TO veyonix_runtime;
  REVOKE veyonix_app FROM veyonix_maintenance;
  -- T0K-DB-001: Revoke TEMP on database so non-owner roles cannot shadow public tables in pg_temp
  EXECUTE format(
    'REVOKE TEMP ON DATABASE %I FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance',
    current_database()
  );
END $$;

-- Persist UTC cluster timezone across all sessions & restarts (T0K-DB-009)
ALTER SYSTEM SET timezone = 'UTC';
SET timezone = 'UTC';

-- Optimize for OLTP workloads
ALTER SYSTEM SET shared_buffers = '256MB';
ALTER SYSTEM SET effective_cache_size = '768MB';
ALTER SYSTEM SET maintenance_work_mem = '64MB';
ALTER SYSTEM SET checkpoint_completion_target = '0.9';
ALTER SYSTEM SET wal_buffers = '16MB';
ALTER SYSTEM SET default_statistics_target = '100';
ALTER SYSTEM SET random_page_cost = '1.1';
ALTER SYSTEM SET effective_io_concurrency = '200';
ALTER SYSTEM SET min_wal_size = '1GB';
ALTER SYSTEM SET max_wal_size = '4GB';

-- Logging configuration
ALTER SYSTEM SET log_min_duration_statement = '500'; -- Log queries > 500ms
ALTER SYSTEM SET log_checkpoints = 'on';
ALTER SYSTEM SET log_connections = 'off';
ALTER SYSTEM SET log_disconnections = 'off';
ALTER SYSTEM SET log_lock_waits = 'on';
ALTER SYSTEM SET log_temp_files = '0';
ALTER SYSTEM SET log_autovacuum_min_duration = '0';

SELECT pg_reload_conf();
