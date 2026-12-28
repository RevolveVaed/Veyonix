# 02 — Database Privilege Isolation (`DEF-016` & `DEF-017`)

**Status:**

- `DEF-016` (3-role credential isolation): **Fixed and verified** _(Docker container live boot **Blocked by external infrastructure**)_
- `DEF-017` (`pg.Pool` error listener & timeouts): **Fixed and verified**

---

## 1. Root Cause

Prior to Tier 0C:

1. `apps/backend/src/config/index.ts` required the migration-owner `DATABASE_URL` in runtime processes, and `docker-compose.yml` passed migration-owner credentials into both the `api` and `worker` containers, undermining least-privilege separation between `veyonix_runtime` and `veyonix_maintenance`.
2. `pg.Pool` instances created in `bootstrap/prisma.ts` lacked an explicit `pool.on('error', ...)` listener and explicit `connectionTimeoutMillis`, `idleTimeoutMillis`, and `statement_timeout` bounds, risking unhandled idle-client error crashes or hung pool checkouts during database restarts.
3. Structured logging redaction paths did not explicitly redact `connectionString`, `DATABASE_*_URL`, or mail/verification secret fields.

---

## 2. Implemented Architecture

### 3-Role Database Separation

- **`veyonix_runtime` (`DATABASE_RUNTIME_URL`)**: Exclusively used by the HTTP API and BullMQ worker application pools. Strictly enforces PostgreSQL RLS (`RLS_ENFORCE_RUNTIME_ROLE=true` in production/staging) with zero DDL and zero global cleanup privileges.
- **`veyonix_maintenance` (`DATABASE_MAINTENANCE_URL`)**: Exclusively used by the worker's dedicated maintenance pool for bounded, explicitly authorized cleanup via `veyonix_cleanup_expired_records(...)`. Zero tenant table DML and zero DDL.
- **Migration Owner (`DATABASE_URL`)**: Restricted exclusively to the one-shot `migrate` profile service in `docker-compose.yml` and CLI migration execution.

### Exact Code & Config Changes

- **`apps/backend/src/config/index.ts`**: Added `PROCESS_ROLE` (`api` / `worker` / `migrate`), made `DATABASE_URL` optional with PostgreSQL URL regex validation, added pool timeout env vars, and added strict production/staging guards for `api`/`worker` that fail closed when:
  - owner `DATABASE_URL` is injected into a runtime container,
  - `DATABASE_RUNTIME_URL` is missing, or
  - runtime and maintenance URLs resolve to the same database username.
- **`apps/backend/src/config/database.ts`**: Added `redactDatabaseUrl`, `resolveRuntimeDatabaseUrl`, `resolveMaintenanceDatabaseUrl`, and `resolveMigrationDatabaseUrl` with zero silent fallback from runtime to owner credentials.
- **`apps/backend/src/config/logger.ts`**: Added Pino redaction paths for `connectionString`, `DATABASE_URL`, `DATABASE_RUNTIME_URL`, `DATABASE_MAINTENANCE_URL`, `verificationToken`, `verificationUrl`, and `smtpPass`.
- **`apps/backend/src/bootstrap/prisma.ts`**: Added `pool.on('error', ...)` listener, `connectionTimeoutMillis`, `idleTimeoutMillis`, `statement_timeout`, `assertMaintenanceDatabaseRole()`, and `assertTelemetryPartitionsHardened()`.
- **`apps/backend/src/bootstrap/container.ts`**: Switched API DI container to `resolveRuntimeDatabaseUrl` with pool error/timeout options and strict-mode partition-hardening assertion.
- **`apps/backend/src/workers/worker-runtime.ts`**: Uses `resolveRuntimeDatabaseUrl` and `resolveMaintenanceDatabaseUrl` with zero fallback, enforces `assertMaintenanceDatabaseRole`, `assertRuntimeDatabaseRole`, and `assertTelemetryPartitionsHardened`, and configures pool error/timeout options.
- **`docker-compose.yml`**: Removed owner `DATABASE_URL` from `api` and `worker` services, added `PROCESS_ROLE`, and introduced a dedicated one-shot `migrate` profile service.
- **`apps/backend/.env.example`**: Documented 3-role credential separation and pool timeout configuration.

---

## 3. Verification Evidence

- **Unit Tests:** `apps/backend/tests/unit/security/Tier0CSecurityRemediation.test.ts` (`14/14` passed, part of `69/69` unit tests) covers URL redaction, missing runtime URL rejection, owner credential rejection in `api`/`worker`, and same-user runtime/maintenance rejection.
- **Integration Tests (`RLS_ENFORCE_RUNTIME_ROLE=true`):** `apps/backend/tests/integration/security/PostgresRlsIsolation.test.ts` (`12/12` passed) connects live as both `veyonix_runtime` and `veyonix_maintenance` on PostgreSQL `18.6`, confirming `veyonix_runtime` cannot call `veyonix_cleanup_expired_records(...)` or `veyonix_create_telemetry_partition(...)` and `veyonix_maintenance` cannot read tenant tables or invoke `veyonix_create_telemetry_partition(...)`.
- **Static & Build Checks:** `typecheck`, `lint`, `format:check`, `pnpm -r build`, and hardcoded secret scan all **PASS**.
- **Unverified / Blocked:** Live Docker Compose multi-container startup with separate env files (`api`, `worker`, `migrate`) is **Blocked by external infrastructure** (no Docker daemon locally). It is also tested inside the CI `docker` job in `.github/workflows/ci.yml`.
