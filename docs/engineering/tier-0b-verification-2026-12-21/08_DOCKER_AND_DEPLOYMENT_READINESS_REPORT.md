# 08 — Docker and Deployment Readiness Report

**Document title:** Veyonix Tier 0B — Docker and Deployment Readiness Report
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Multi-stage `apps/backend/Dockerfile` dependency & artifact review, pnpm lockfile simulation (`task-3336`), `docker-compose.yml` service wiring, `infra/docker/redis/redis.conf` live verification (`task-3335`), `infra/docker/postgres/{init.sql,02-provision-roles.sh}`, production environment credential guard, `.github/workflows/ci.yml`, healthchecks, and explicit deployment-readiness boundaries.

**Deployment Notice:** **NO deployment has been performed.** Docker CLI/daemon is not installed in this local Linux environment; only static inspection, pnpm `--lockfile-only` simulations, shell syntax checking, and non-containerized live Redis 8.0.6 / Node.js 22 compiled-server checks were executed.

---

## Evidence References

- `task-3336` (`tasks/task-3336.log`, exit `0`, `2026-12-21T08:38:27Z`): Stage 2 & Stage 4 `pnpm install [--prod] --frozen-lockfile --lockfile-only --filter=@veyonix/backend...` (`Scope: 5 of 7 workspace projects`, `415ms` / `379ms`).
- Historical `task-3224` (`steps/3224/output.txt`, exit `1`): `--offline` check confirmed `Lockfile is up to date, resolution step is skipped`, failing only due to uncached tarball `@fastify/cookie@11.0.2`.
- `task-3335` (`steps/3335/output.txt`, exit `0`, `2026-12-21T08:38:12Z`): `sh -n infra/docker/postgres/02-provision-roles.sh` (`SYNTAX_OK`) and live Redis `8.0.6` boot with `infra/docker/redis/redis.conf --requirepass StrongVerifySecret_20261221` (`NOAUTH`, `PONG`, `maxmemory-policy = noeviction`, `appendonly = yes`, `FLUSHALL`/`FLUSHDB`/`DEBUG SEGFAULT` all `ERR unknown command`).
- `task-3334` (`steps/3334/output.txt`, exit `0`): `Phase2APlatformHardening.test.ts` (`15/15`, incl. `IRA-008` dev-credential rejection in `production`/`staging`), `CompiledServerLifecycle.e2e.test.ts` (`2/2`), `WorkerAndObservability.e2e.test.ts` (`4/4`).
- Source files inspected: `apps/backend/Dockerfile`, `docker-compose.yml`, `infra/docker/redis/redis.conf`, `infra/docker/postgres/init.sql`, `infra/docker/postgres/02-provision-roles.sh`, `.github/workflows/ci.yml`, `apps/backend/.env.example`, `apps/backend/src/config/index.ts`.

---

## Findings

### 1. Dockerfile Stage-by-Stage Readiness (`apps/backend/Dockerfile`)

- **Stage 1 (`base`):** `node:22-alpine`, `libc6-compat`, `openssl`, `corepack` pinned to `pnpm@9.15.9`.
- **Stage 2 (`deps`) & Stage 4 (`prod-deps`):** Copy all required workspace manifests (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`, `apps/backend`, `apps/frontend`, `packages/shared-types`, `packages/shared-config`, `packages/tsconfig`, `packages/eslint-config`). Both Stage 2 and Stage 4 passed `--frozen-lockfile --lockfile-only` cleanly in `task-3336`.
- **Stage 3 (`builder`):** Generates Prisma 7 ESM client using non-secret build placeholder `PRISMA_BUILD_DATABASE_URL`, builds `@veyonix/shared-types`, `@veyonix/shared-config`, and `@veyonix/backend`, and deletes `*.map` / `*.d.ts` from runtime artifacts.
- **Stage 5 (`production`):** Non-root user `veyonix` (`UID/GID 1001`), `dumb-init` entrypoint for PID 1 signal forwarding, removed invalid `COPY /app/packages/shared-types/node_modules` (since `@veyonix/shared-types` has zero runtime dependencies), verifies Prisma ESM import before `exec node dist/server.js`.
- **Blocker (P0 — Blocked by infrastructure):** Actual `docker build`, layer inspection, `id -u = 1001`, pnpm store devDep scan, and container-level `dumb-init` `SIGTERM` test have **not** been executed locally (no Docker daemon).

### 2. Compose, Redis & PostgreSQL Init Hardening (`IRA-008`)

- **`docker-compose.yml`:**
  - `postgres` (`postgres:17-alpine`): requires `POSTGRES_PASSWORD`, `POSTGRES_RUNTIME_PASSWORD`, and `POSTGRES_MAINTENANCE_PASSWORD` via `${VAR:?...}`; mounts `01-init.sql` and `02-provision-roles.sh`.
  - `redis` (`redis:7-alpine`): executes `redis-server /usr/local/etc/redis/redis.conf --requirepass ${REDIS_PASSWORD:?...}` and healthchecks with `REDISCLI_AUTH="$$REDIS_PASSWORD" redis-cli ping` (avoids leaking password on CLI args during healthcheck).
  - `api` & `worker` (profile `app`): require strong credentials (`:?`), enforce `RLS_ENFORCE_RUNTIME_ROLE=true`, `SWAGGER_ENABLED=false`; `worker` also receives `DATABASE_MAINTENANCE_URL` and overrides healthcheck to port `3001` (`/health/ready`).
- **Live Redis Config Check (`task-3335`):** Passed on Redis `8.0.6`; exact Redis `7` (`redis:7-alpine`) validation is wired into `.github/workflows/ci.yml` (`docker` job).
- **Environment Variable Validation (`config/index.ts`):** `.superRefine()` rejects known dev/placeholder passwords (`veyonix_dev_password`, `veyonix_runtime_dev_password`, `veyonix_maintenance_dev_password`, `veyonix_redis_dev_password`, `CHANGE_ME_*`) across DB and Redis fields whenever `NODE_ENV` is `production` or `staging`. Verified in unit tests.

### 3. Health Checks & Graceful Shutdown

- Compiled `dist/server.js` TCP boot + HTTP + duplicate `SIGTERM` clean shutdown verified locally outside Docker (`CompiledServerLifecycle.e2e.test.ts`, `2/2`).
- Compiled `dist/worker.js` HTTP `/health/live` (`200 alive`), `/health/ready` (`200 ready`, `8/8` workers), and duplicate `SIGTERM` exit `0` verified locally outside Docker (`WorkerAndObservability.e2e.test.ts`, `4/4`).

### 4. CI Workflow (`.github/workflows/ci.yml`)

- Covers `lint`, `unit-tests`, `integration-tests` (`postgres:17-alpine` + `redis:7-alpine` with both `veyonix_runtime` and `veyonix_maintenance` + `RLS_ENFORCE_RUNTIME_ROLE=true`), `build`, `rust-agent` (`ubuntu-latest` + `windows-latest`), and `docker` (Buildx image build + non-root/devDep/sourcemap/Prisma ESM check + live Redis 7 `redis.conf` check).
- **Not yet executed remotely** because pushes are prohibited until authorized.

---

## Conclusion

All identified Dockerfile, Compose, Redis config, hardcoded-credential, and CI defects are remediated in code and verified via non-containerized local simulations. **Actual Docker image build, container runtime security hygiene, `dumb-init` SIGTERM forwarding, and exact PG 17 / Redis 7 container runs remain unverified** and block deployment readiness.

---

## Outstanding Actions

1. Execute `.github/workflows/ci.yml` `docker` and `integration-tests` jobs on GitHub Actions to verify real container builds, image hygiene, PG 17, and Redis 7.
2. Add an explicit container-boot + `dumb-init` `SIGTERM` smoke test to CI for both `api` (`dist/server.js`) and `worker` (`dist/worker.js`).
3. Confirm environment-specific `TRUST_PROXY` CIDRs, TLS termination, and external secrets manager injection prior to any staging deployment.
