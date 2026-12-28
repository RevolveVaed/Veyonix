#!/bin/sh
set -eu

# ================================================================
# Veyonix PostgreSQL Least-Privilege Role Password Provisioning
# Runs during fresh container initialization after 01-init.sql.
# Requires environment-injected passwords (zero hardcoded defaults).
# ================================================================

if [ -z "${POSTGRES_RUNTIME_PASSWORD:-}" ]; then
  echo "ERROR: POSTGRES_RUNTIME_PASSWORD must be set to initialize veyonix_runtime" >&2
  exit 1
fi

if [ -z "${POSTGRES_MAINTENANCE_PASSWORD:-}" ]; then
  echo "ERROR: POSTGRES_MAINTENANCE_PASSWORD must be set to initialize veyonix_maintenance" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  -v runtime_pw="${POSTGRES_RUNTIME_PASSWORD}" \
  -v maint_pw="${POSTGRES_MAINTENANCE_PASSWORD}" <<'EOSQL'
SELECT format('ALTER ROLE veyonix_runtime WITH PASSWORD %L', :'runtime_pw') \gexec
SELECT format('ALTER ROLE veyonix_maintenance WITH PASSWORD %L', :'maint_pw') \gexec
EOSQL
