# Veyonix Tier 0 Critical Remediation — Docker, Redis & CI Verification Record

**Reference Findings:** `IRA-008` (Docker Build, Worker Healthcheck, Redis `noeviction`), `IRA-010` (CI Pipeline & Non-Mutating Format Check)  
**Date:** 2026-12-12

---

## 1. Honest Local vs Pending CI Verification Boundaries

| Verification Target                                                   | Local Status                   | Reason / Evidence                                                                                                                                                                                                                          |
| --------------------------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Worker `/health/live` & `/health/ready` probes + SIGTERM              | **VERIFIED**                   | Executed real compiled `node dist/worker.js` over TCP (`WorkerAndObservability.e2e.test.ts`: `/health/live` = `200`, `/health/ready` = `200`, `postgres: true`, `redis: true`, `workersRunning: 8`, duplicate SIGTERM exit `0`)            |
| Non-mutating `format:check` (`IRA-010`)                               | **VERIFIED**                   | `pnpm --filter=@veyonix/backend format:check` exited `0`; probe on unformatted `/tmp/veyonix_fmt_probe.ts` exited `1` with identical SHA-256 before/after                                                                                  |
| Rust `fmt --check` & `clippy --all-targets -- -D warnings`            | **VERIFIED (Linux)**           | Passed locally on Linux `x86_64`; `windows-latest` leg added in `.github/workflows/ci.yml` (`IMPLEMENTED_NOT_VERIFIED` until CI runs)                                                                                                      |
| Redis `noeviction` configuration (`IRA-008`)                          | **VERIFIED (Config)**          | Updated `docker-compose.yml` (`--maxmemory-policy noeviction`) and `infra/docker/redis/redis.conf` (`maxmemory-policy noeviction`)                                                                                                         |
| Docker production multi-stage image build (`apps/backend/Dockerfile`) | **`IMPLEMENTED_NOT_VERIFIED`** | `docker` CLI is not installed on this local host; Dockerfile fixed (`prod-deps`, `PRISMA_BUILD_DATABASE_URL`, `exec prisma generate`, `.map`/`.d.ts` strip) and CI `docker` job enabled on PRs + `main` with automated image hygiene check |
| PostgreSQL 17 + Redis 7 CI execution                                  | **`IMPLEMENTED_NOT_VERIFIED`** | Local disposable daemons are PostgreSQL **18.6** and Redis **8.0.6**; `.github/workflows/ci.yml` executes `postgres:17-alpine` + `redis:7-alpine` + `veyonix_runtime` on PR/push                                                           |
| Container-level `dumb-init` SIGTERM behavior                          | **`IMPLEMENTED_NOT_VERIFIED`** | Requires Docker runtime execution (verified locally at Node process level for both `dist/server.js` and `dist/worker.js`)                                                                                                                  |

---

## 2. Exact Dockerfile, Compose, Redis & CI Changes Implemented

### `apps/backend/Dockerfile`

1. Added `ARG PRISMA_BUILD_DATABASE_URL="postgresql://build:build@127.0.0.1:5432/build"` and passed `DATABASE_URL` into both `exec prisma generate` and `build` steps so `prisma.config.ts` never crashes during `docker build` without embedding any real secret.
2. Fixed invalid `pnpm --filter=@veyonix/backend prisma generate` -> `pnpm --filter=@veyonix/backend exec prisma generate`.
3. Added dedicated `prod-deps` stage running `pnpm install --prod --frozen-lockfile --filter=@veyonix/backend...` so the final production stage omits devDependencies (`vitest`, `typescript`, `eslint`, `prettier`).
4. Stripped `*.map` and `*.d.ts` from `/app/apps/backend/dist` and `*.map` from shared workspace `dist` directories.
5. Kept non-root `USER veyonix` (UID `1001`), `dumb-init` entrypoint, and `exec node dist/server.js`.

### `docker-compose.yml`, `infra/docker/redis/redis.conf`, `infra/docker/postgres/init.sql`

1. Changed Redis `maxmemory-policy` from `allkeys-lru` to `noeviction` in both `docker-compose.yml` and `infra/docker/redis/redis.conf`.
2. Added dedicated `worker` HTTP `healthcheck` probing `http://127.0.0.1:${WORKER_HEALTH_PORT:-3001}/health/ready`.
3. Wired `DATABASE_RUNTIME_URL` (`veyonix_runtime`), `RLS_ENFORCE_RUNTIME_ROLE=true`, and `SWAGGER_ENABLED=false` for both `api` and `worker`.
4. Provisioned `veyonix_app` / `veyonix_runtime` in local dev `infra/docker/postgres/init.sql` (documenting that staging/production must inject strong credentials via secrets manager).

### `.github/workflows/ci.yml`

1. Pinned `PNPM_VERSION: '9.15.9'`.
2. Replaced mutating `format --check` with non-mutating `format:check`.
3. Fixed `exec prisma migrate deploy` and `exec prisma validate`.
4. Configured `veyonix_runtime` CI password and passed `DATABASE_RUNTIME_URL` + `RLS_ENFORCE_RUNTIME_ROLE=true` into the PostgreSQL 17 + Redis 7 integration & E2E job.
5. Added `windows-latest` to the `rust-agent` matrix alongside `ubuntu-latest`, running `cargo fmt --all -- --check`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D warnings`.
6. Removed `if: github.ref == 'refs/heads/main'` from the `docker` job so every PR builds and verifies production image hygiene (UID 1001, zero `vitest`, zero `.map`/`.d.ts`, valid Prisma 7 ESM import).

---

## 3. Staging / CI Docker Acceptance Runbook

Once running on a Docker-enabled CI runner or staging host:

```bash
# 1. Build backend production image without host secrets
docker build -f apps/backend/Dockerfile -t veyonix/backend:tier0-check .

# 2. Verify production hygiene (non-root UID 1001, no devDeps, no maps, Prisma 7 ESM)
docker run --rm --entrypoint sh veyonix/backend:tier0-check -c '
  test "$(id -u)" = "1001" &&
  test ! -d /app/node_modules/vitest &&
  test -z "$(find /app/apps/backend/dist -name "*.map" -o -name "*.d.ts")" &&
  node --input-type=module -e "import(\"./dist/generated/prisma/client.js\")"
'

# 3. Verify Redis noeviction + API & Worker health + dumb-init SIGTERM in Compose
docker compose --profile app up -d postgres redis api worker
docker exec veyonix-redis redis-cli -a "${REDIS_PASSWORD:-veyonix_redis_dev_password}" CONFIG GET maxmemory-policy
docker inspect --format='{{.State.Health.Status}}' veyonix-api veyonix-worker
docker stop -t 10 veyonix-api veyonix-worker
```

**Pass Criteria:** `maxmemory-policy` returns `noeviction`; both containers reach `healthy`; `docker stop` exits `0` cleanly via `dumb-init`.
