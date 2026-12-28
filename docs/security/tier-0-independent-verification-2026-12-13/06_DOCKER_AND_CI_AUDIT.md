# VEYONIX — INDEPENDENT TIER 0 SECURITY VERIFICATION AUDIT

## 06. Docker, Worker Health, Redis & CI Pipeline Audit

**Scope:** `IRA-008` (Docker multi-stage build, Worker health probes, Redis `noeviction` & Compose) and `IRA-010` (`.github/workflows/ci.yml`, PostgreSQL 17, Redis 7, Windows CI).  
**Runtime Verification Boundary:** `docker` is not installed locally, no local PostgreSQL 17 / Redis 7 daemons are running, and remote GitHub Actions has not been executed. All Docker image build, container `dumb-init`, PG 17, Redis 7, and remote CI results remain **unverified at runtime**.

---

## 1. Static Inspection of `apps/backend/Dockerfile` (`IRA-008` — `FAILED`)

Inspected `apps/backend/Dockerfile:1-99`, `apps/backend/package.json:1-82`, `packages/shared-types/package.json:1-25`, `packages/shared-config/package.json:1-28`, and `apps/backend/prisma.config.ts:1-13`:

### Fatal Build-Breaking Defects Found (Missed Because Local Host Lacks Docker)

1. **FATAL BUILD DEFECT #1 — Stage 2 (`deps`) omits `packages/eslint-config/package.json` (`Dockerfile:16-23`):**
   - `apps/backend/package.json:72` declares `"@veyonix/eslint-config": "workspace:*"` in `devDependencies`.
   - `Dockerfile:17-21` copies only `package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`, `apps/backend/package.json`, `packages/shared-types/package.json`, `packages/shared-config/package.json`, and `packages/tsconfig/package.json`.
   - When `RUN pnpm install --frozen-lockfile --filter=@veyonix/backend...` runs in Stage 2, pnpm cannot resolve the workspace dependency `@veyonix/eslint-config` (and `pnpm-lock.yaml` importer parity can also fail when workspace manifests are missing).
   - Stage 4 (`prod-deps`, lines 51–57) similarly omits `packages/tsconfig/package.json` and `packages/eslint-config/package.json` while passing `--frozen-lockfile`.

2. **FATAL BUILD DEFECT #2 — Stage 5 (`production`) copies non-existent `/app/packages/shared-types/node_modules` (`Dockerfile:73`):**
   - `packages/shared-types/package.json:21-24` contains **zero** `dependencies` (only `devDependencies`: `@veyonix/tsconfig` and `typescript`).
   - Under Stage 4's `pnpm install --prod --frozen-lockfile --filter=@veyonix/backend...`, `/app/packages/shared-types/node_modules` is **never created**.
   - Stage 5 line 73 (`COPY --from=prod-deps --chown=veyonix:veyonix /app/packages/shared-types/node_modules ./packages/shared-types/node_modules`) will deterministically fail `docker build` with `stat /app/packages/shared-types/node_modules: file does not exist`.

### Other Dockerfile Checks

| Check                                  | Status                                     | Notes                                                                                                                                                                                                 |
| -------------------------------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build-time placeholder `DATABASE_URL`  | **PASS (Static)**                          | `ARG PRISMA_BUILD_DATABASE_URL="postgresql://build:build@127.0.0.1:5432/build"` passed only as inline `RUN` env in Stage 3 (`lines 36,39,46`); never persisted as `ENV` in Stage 5                    |
| No real secret baked into layers       | **PASS (Static)**                          | Confirmed zero secrets in Dockerfile                                                                                                                                                                  |
| `exec prisma generate` syntax          | **PASS (Static)**                          | Fixed at `Dockerfile:39`                                                                                                                                                                              |
| `.map` & `.d.ts` stripping             | **PASS (Static)**                          | `Dockerfile:47-48` deletes `*.map` and `*.d.ts` from `/app/apps/backend/dist`                                                                                                                         |
| Prisma 7 generated client present      | **PASS (Static)**                          | `apps/backend/dist/generated/prisma/client.js` copied in Stage 5 (`line 81`); `@prisma/client` & `@prisma/adapter-pg` are in `dependencies`                                                           |
| Non-root user                          | **PASS (Static)**                          | `adduser --system --uid 1001 --ingroup veyonix veyonix` + `USER veyonix` (`lines 64-65,87`)                                                                                                           |
| `dumb-init` & signal propagation       | **PASS (Static) / NOT VERIFIED (Runtime)** | `ENTRYPOINT ["dumb-init", "--"]` + `exec node dist/server.js` (`lines 96,99`); `worker` overrides `command: ['node', 'dist/worker.js']` (`docker-compose.yml:152`)                                    |
| `prisma.config.ts` in production image | **NOTE**                                   | Copied at `line 83`, but `prisma` CLI is a `devDependency` (`apps/backend/package.json:75`), so migrations cannot be executed from this runtime image (must run from CI or dedicated migration image) |

---

## 2. Worker Health & Lifecycle (`apps/backend/src/worker.ts` & `worker-runtime.ts`)

Inspected `apps/backend/src/worker.ts:21-193` and `apps/backend/src/workers/worker-runtime.ts:467-536`:

- **`GET /health/live` (`worker.ts:34-44`):** Returns `200 { status: 'alive', service: 'veyonix-worker' }` only when `!isShuttingDown() && getRuntime() !== null`, else `503`.
- **`GET /health/ready` (`worker.ts:46-76`):** Returns `503` immediately once `shuttingDown === true`; otherwise invokes `runtime.checkHealth()` (`worker-runtime.ts:469-498`), which executes real `prisma.$queryRaw` (`SELECT 1`), `redis.ping() === 'PONG'`, and verifies `workersRunning === totalWorkers` (all 8 BullMQ workers `w.isRunning()`).
- **Graceful shutdown (`worker.ts:118-179`):** Deduplicates `SIGTERM`/`SIGINT`, sets `shuttingDown = true`, closes the HTTP health server (`closeHttpServer`), closes all 8 workers (`Promise.allSettled`), closes queues (`closeAllQueues`), disconnects Prisma and Redis, and shuts down OTel with a `SHUTDOWN_TIMEOUT_MS` failsafe timer.
- **Note on stub workers (`worker-runtime.ts:415-465`):** 5 of the 8 running workers (`ANALYTICS`, `EMAIL`, `NOTIFICATIONS`, `REPORTS`, `WEBHOOKS`) are no-op logger stubs — `workersRunning === 8` confirms their BullMQ loops are attached, not that email/webhook delivery is implemented.
- **Verification Status (`G7`):** **`PARTIALLY_VERIFIED`** (source and E2E test assertions verified; live Node re-execution unavailable in sandbox and container-level `dumb-init` unverified).

---

## 3. Redis Configuration & Docker Compose Audit

Inspected `docker-compose.yml:32-55,110-185`, `infra/docker/redis/redis.conf:1-31`, `infra/docker/postgres/init.sql:15-25`, `apps/backend/src/config/redis.ts:1-37`, and `apps/backend/src/queues/index.ts:15-51`:

1. **`noeviction` Status:** Set in BOTH `docker-compose.yml:41` (`--maxmemory-policy noeviction`) AND `infra/docker/redis/redis.conf:17` (`maxmemory-policy noeviction`).
2. **DEFECT — `docker-compose.yml:36-47` ignores mounted `redis.conf`:**
   - Line 47 mounts `./infra/docker/redis/redis.conf:/usr/local/etc/redis/redis.conf:ro`.
   - Lines 36–42 invoke `redis-server --appendonly yes --appendfsync everysec --maxmemory 256mb --maxmemory-policy noeviction --requirepass ...` **without** passing `/usr/local/etc/redis/redis.conf` as the first argument.
   - Consequence: `rename-command FLUSHALL ""`, `rename-command FLUSHDB ""`, `rename-command DEBUG ""`, `protected-mode yes`, and AOF rewrite tuning in `redis.conf` are completely inactive in Compose!
3. **DEFECT — `infra/docker/postgres/init.sql:21` password drift:** Hardcodes `PASSWORD 'veyonix_runtime_dev_password'`, diverging from Compose's `${POSTGRES_RUNTIME_PASSWORD:-veyonix_runtime_dev_password}` (`docker-compose.yml:122,158`) whenever an operator supplies a non-default password.
4. **BullMQ & Redis Outage Behavior:**
   - `queues/index.ts:33` properly sets `maxRetriesPerRequest: null` (required by BullMQ blocking connections).
   - `config/redis.ts:15-36` uses bounded backoff (`calculateRedisRetryDelay`, never returning `null`, though linear without jitter).
   - Auth/revocation/rate-limit middleware fail closed (`503 SERVICE_UNAVAILABLE`) on Redis outage (`authenticate.middleware.ts:65`, `requireDeviceAuth.middleware.ts:54`, `plugins.ts:65` `skipOnError: false`, `gateway.ts:335`), while **long-lived open WebSocket sockets** catch and log Redis errors during `livenessTimer` (`gateway.ts:266-268`) without closing the socket.
   - `RedisSessionCache.ts:17-20` omits `env.REDIS_KEY_PREFIX` (inconsistent with `gateway.ts`, `plugins.ts`, and `AgentApiController.ts`).

---

## 4. CI Pipeline Analysis (`.github/workflows/ci.yml`) (`IRA-010`)

| Requirement                        | CI Location                                 | Independent Finding                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Non-mutating formatting check      | `ci.yml:48`, `apps/backend/package.json:21` | **PASS** — `pnpm --filter=@veyonix/backend format:check` invokes `prettier --check`                                                                                                                                                                                                                                                                                                                  |
| Pinned pnpm version                | `ci.yml:11,23-25`, `package.json:5`         | **PASS** — Pinned to `9.15.9`                                                                                                                                                                                                                                                                                                                                                                        |
| Valid Prisma CLI syntax            | `ci.yml:37,73,142-143,210,234`              | **PASS** — Uses `pnpm db:generate` and `pnpm --filter=@veyonix/backend exec prisma ...`                                                                                                                                                                                                                                                                                                              |
| PostgreSQL 17 & Redis 7 services   | `ci.yml:99-121`                             | **CONFIGURED / REMOTE NOT VERIFIED** — Uses `postgres:17-alpine` + `redis:7-alpine` with healthchecks                                                                                                                                                                                                                                                                                                |
| Runtime role provisioning in CI    | `ci.yml:147-185`                            | **PARTIAL GAP** — `ALTER ROLE veyonix_runtime WITH PASSWORD ...` runs via `psql`, and `DATABASE_RUNTIME_URL` is passed to both `test:integration` and `test:e2e`, **but `RLS_ENFORCE_RUNTIME_ROLE: 'true'` is explicitly set only on `test:e2e` (`line 178`), not `test:integration` (`lines 153-161`)** (relying on implicit `config/index.ts:188` fallback).                                       |
| Windows Rust matrix                | `ci.yml:239-265`                            | **CONFIGURED / REMOTE NOT VERIFIED** — Runs `[ubuntu-latest, windows-latest]` with `cargo fmt --all -- --check`, `cargo test --workspace`, and `cargo clippy --workspace --all-targets -- -D warnings`. Note: `dpapi.rs` has no Windows-native NTFS DACL inspection test (`GetNamedSecurityInfoW`) or cross-user DPAPI test, and `service.rs` has zero Windows unit/SCM tests.                       |
| Docker PR job & hygiene check      | `ci.yml:268-297`                            | **DEFECTIVE / WILL FAIL** — Runs on PRs & `main`, but: (1) `docker build` will fail due to `Dockerfile` Stage 2 & Stage 5 bugs (`NEW-003`); (2) `test ! -d /app/node_modules/vitest` (`line 294`) checks the wrong path for pnpm workspaces (`apps/backend/node_modules/vitest` / `/app/node_modules/.pnpm/vitest@*`); (3) no container startup / `dumb-init` SIGTERM / `/health/live` verification. |
| Branch triggers                    | `ci.yml:3-7`                                | Only triggers on `main` and `develop` (not `feat/hardening-and-roadmap`).                                                                                                                                                                                                                                                                                                                            |
| Failure masking / PR secret safety | `ci.yml` (all jobs)                         | **PASS** — Zero `continue-on-error: true`; `upload-artifact` `if: always()` (`line 89`) does not mask failures; only test dummy secrets used.                                                                                                                                                                                                                                                        |
| Remote CI Execution Status         | GitHub Actions                              | **`NOT VERIFIED`** — Local changes are uncommitted/unpushed; zero remote CI run exists.                                                                                                                                                                                                                                                                                                              |
