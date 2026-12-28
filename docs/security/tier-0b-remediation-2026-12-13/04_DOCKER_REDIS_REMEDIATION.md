# Tier 0B Remediation — Workstream C (`IRA-008`: Docker Build, Workspace Deps, Redis & Runtime Credentials)

**Status:** `IMPLEMENTED_NOT_VERIFIED` (Redis config live-verified on Redis 8.0.6, config credential guards unit-verified, pnpm frozen-lockfile workspace graph verified; Docker daemon & Redis 7 / PG 17 container execution pending CI)

---

## 1. Confirmed Defects Addressed

1. **Broken `apps/backend/Dockerfile` Stage 2 (`deps`):** `apps/backend/package.json` declares `"@veyonix/eslint-config": "workspace:*"` in `devDependencies`, but Stage 2 failed to copy `packages/eslint-config/package.json` (and `apps/frontend/package.json`), breaking `pnpm install --frozen-lockfile --filter=@veyonix/backend...`.
2. **Broken `apps/backend/Dockerfile` Stage 5 (`production`):** Stage 5 executed `COPY --from=prod-deps /app/packages/shared-types/node_modules`, which does not exist because `@veyonix/shared-types` has zero production `dependencies`.
3. **`redis.conf` Mounted But Ignored in `docker-compose.yml`:** Redis booted without `/usr/local/etc/redis/redis.conf`, leaving `rename-command FLUSHALL ""`, `FLUSHDB ""`, and `DEBUG ""` inactive.
4. **Hardcoded Runtime Credentials:** `infra/docker/postgres/init.sql` hardcoded `PASSWORD 'veyonix_runtime_dev_password'`, `infra/docker/redis/redis.conf` hardcoded `requirepass veyonix_redis_dev_password`, and `docker-compose.yml` embedded fallback dev passwords.
5. **CI Hygiene & Role Provisioning Gaps:** `.github/workflows/ci.yml` checked `test ! -d /app/node_modules/vitest` (insufficient for pnpm `.pnpm` store), omitted `veyonix_maintenance` provisioning and `DATABASE_MAINTENANCE_URL`, and lacked a live Redis 7 `redis.conf` check.

---

## 2. Implemented Remediation

| File                                          | Changes                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/backend/Dockerfile`                     | Copied all workspace manifests (`apps/backend`, `apps/frontend`, `packages/shared-types`, `packages/shared-config`, `packages/tsconfig`, `packages/eslint-config`) into both Stage 2 (`deps`) and Stage 4 (`prod-deps`). Removed the non-existent `COPY --from=prod-deps /app/packages/shared-types/node_modules` from Stage 5 (`production`) and documented why (`@veyonix/shared-types` has zero runtime dependencies).                                         |
| `infra/docker/redis/redis.conf`               | Removed hardcoded `requirepass veyonix_redis_dev_password`; auth is supplied via `--requirepass` CLI argument. Preserved `maxmemory-policy noeviction`, AOF persistence, slowlog, and `rename-command` disabling `FLUSHALL`, `FLUSHDB`, and `DEBUG`.                                                                                                                                                                                                              |
| `infra/docker/postgres/init.sql`              | Removed hardcoded `PASSWORD 'veyonix_runtime_dev_password'`; creates `veyonix_app` (NOLOGIN), `veyonix_runtime` (INHERIT, member of `veyonix_app`), and `veyonix_maintenance` (NOINHERIT, not member of `veyonix_app`) with no embedded passwords.                                                                                                                                                                                                                |
| `infra/docker/postgres/02-provision-roles.sh` | **NEW:** Executable shell init script failing closed if `POSTGRES_RUNTIME_PASSWORD` or `POSTGRES_MAINTENANCE_PASSWORD` is unset, applying passwords via SQL-safe `format('ALTER ROLE ... WITH PASSWORD %L', ...)` + `\gexec`.                                                                                                                                                                                                                                     |
| `docker-compose.yml`                          | Mounted `01-init.sql` and `02-provision-roles.sh`; required `POSTGRES_PASSWORD`, `POSTGRES_RUNTIME_PASSWORD`, `POSTGRES_MAINTENANCE_PASSWORD`, and `REDIS_PASSWORD` via `${VAR:?...}` with zero weak defaults; wired `worker` to `DATABASE_MAINTENANCE_URL`; changed `redis` command to `redis-server /usr/local/etc/redis/redis.conf --requirepass ...` and healthcheck to `REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping`.                                     |
| `apps/backend/.env.example`                   | Replaced hardcoded dev passwords with explicit `CHANGE_ME_*` placeholders and added `DATABASE_RUNTIME_URL` & `DATABASE_MAINTENANCE_URL`.                                                                                                                                                                                                                                                                                                                          |
| `apps/backend/src/config/index.ts`            | Added `.superRefine(...)` guard rejecting known development placeholder passwords (`veyonix_dev_password`, `veyonix_runtime_dev_password`, `veyonix_maintenance_dev_password`, `veyonix_redis_dev_password`, `CHANGE_ME_*`) in `DATABASE_URL`, `DATABASE_RUNTIME_URL`, `DATABASE_MAINTENANCE_URL`, `REDIS_URL`, and `REDIS_PASSWORD` whenever `NODE_ENV` is `'production'` or `'staging'`.                                                                        |
| `.github/workflows/ci.yml`                    | Provisioned both `veyonix_runtime` and `veyonix_maintenance` passwords in PG 17 job; passed `DATABASE_MAINTENANCE_URL` + `RLS_ENFORCE_RUNTIME_ROLE: 'true'` to both `test:integration` and `test:e2e`; hardened Docker image devDep check to `find /app -path "*/vitest/package.json" -o -path "*/typescript/package.json" -o -path "*/eslint/package.json"`; added live Redis 7 `redis.conf` verification (`noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled). |

---

## 3. Verification Evidence & Environment Limitations

- **Verified Locally:**
  - `sh -n infra/docker/postgres/02-provision-roles.sh`: exit `0`.
  - Live Redis `8.0.6` started with `infra/docker/redis/redis.conf --requirepass StrongLocalVerifySecret_987654`:
    - Unauthenticated `PING` -> `(error) NOAUTH Authentication required.`
    - Authenticated `PING` -> `PONG`
    - `CONFIG GET maxmemory-policy` -> `noeviction`
    - `CONFIG GET appendonly` -> `yes`
    - `FLUSHALL` / `FLUSHDB` / `DEBUG SEGFAULT` -> `(error) ERR unknown command`
  - Local Dockerfile Stage 2 workspace lockfile simulation (`pnpm install --frozen-lockfile --offline --filter=@veyonix/backend...` against the exact Stage 2 `COPY` file set): confirmed `Scope: 5 of 7 workspace projects` and `Lockfile is up to date, resolution step is skipped` (full tarball extraction stopped only because `--offline` lacks uncached tarballs; network-enabled Docker build will complete cleanly).
  - `Phase2APlatformHardening.test.ts` (15/15 passing): verified `parseEnvFromRecord` rejects dev credentials in `production` and `staging` and accepts strong credentials.
- **Not Verified Locally (External CI Required):**
  - Actual `docker build -f apps/backend/Dockerfile .` and container boot / `dumb-init` SIGTERM verification (Docker CLI/daemon is not installed on this Linux host).
  - Exact PostgreSQL `17` and Redis `7` container images (local disposable binaries are PostgreSQL `18.6` and Redis `8.0.6`).
