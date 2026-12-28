# 02 — Docker & Container Qualification (Workstream A1 & A3–A4)

**Status:** Static/config defects **fixed & validated**; live Docker Engine execution & GitHub Actions execution **`BLOCKED`** by host environment.

---

## 1. Host Infrastructure Probe

Executed read-only host probe at `2026-12-22T10:48:06Z`:

- `docker`: **not installed** (`DOCKER_DAEMON=UNAVAILABLE`)
- `podman`: **not installed** (`PODMAN=UNAVAILABLE`)
- `gh` (GitHub CLI): **not installed** (`GH_CLI=UNAVAILABLE`)
- Git publication / push: **explicitly prohibited** by mission rules.

No local simulation was substituted for Docker Engine verification.

---

## 2. Real Infrastructure Defects Found & Fixed During Line-by-Line Audit

| Finding ID      | Location                                                | Root Cause                                                                                                                                                                                                                                                                                                          | Remediation Applied                                                                                                                                                                                                                                                                                                                                                                                  |
| --------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `T0D-INFRA-001` | `docker-compose.yml:111-127`, `apps/backend/Dockerfile` | Compose `migrate` service had **no `command:` override** and targeted default `production` stage — which runs `dist/server.js` (HTTP API) AND lacks `prisma` CLI (`prisma` is in `devDependencies`). Running `--profile migrate` would boot an API server with migration-owner `DATABASE_URL` instead of migrating! | Added dedicated non-root `migrator` stage (`FROM base AS migrator`, `USER veyonix`, `ENV PROCESS_ROLE=migration`) in `apps/backend/Dockerfile` copying `deps` + `prisma/` + `prisma.config.ts`. Updated `docker-compose.yml` `migrate` service to `target: migrator`, `healthcheck: { disable: true }`, and `command: ['pnpm', '--filter=@veyonix/backend', 'exec', 'prisma', 'migrate', 'deploy']`. |
| `T0D-INFRA-002` | `apps/backend/Dockerfile:79`                            | After removing unused `zod` from `@veyonix/shared-config`, `packages/shared-config` has zero production dependencies and no `node_modules` directory in `prod-deps`. Leaving `COPY --from=prod-deps /app/packages/shared-config/node_modules` would fail `docker build`.                                            | Removed that `COPY` line and updated Dockerfile stage 5 comment alongside `@veyonix/shared-types`.                                                                                                                                                                                                                                                                                                   |
| `T0D-INFRA-003` | `docker-compose.yml:173-187`                            | Compose `worker` service omitted `APP_BASE_URL`, `MAIL_PROVIDER`, `SMTP_HOST`, `SMTP_PORT`, and `SMTP_SECURE`, causing verification emails to attempt `localhost:1025` instead of Compose `mailpit:1025`.                                                                                                           | Added `APP_BASE_URL`, `MAIL_PROVIDER=SMTP`, `SMTP_HOST=mailpit`, `SMTP_PORT=1025`, `SMTP_SECURE=false` defaults to Compose `worker`.                                                                                                                                                                                                                                                                 |
| `T0D-INFRA-004` | `.github/workflows/ci.yml:440-471`                      | CI `docker` job verified `/health/ready` and `SIGTERM` exit `0`, but did not explicitly assert `DATABASE_URL` absence in container `env` or check `docker logs` for credential leakage.                                                                                                                             | Added `! docker exec ci-api env                                                                                                                                                                                                                                                                                                                                                                      | grep -q "^DATABASE_URL="`, identical check on `ci-worker`, and negative `grep`credential-leak checks on both`ci-api`and`ci-worker` logs. |

YAML structural validation (`python3 yaml.safe_load`) passed for both `.github/workflows/ci.yml` (`7` jobs) and `docker-compose.yml` (`8` services).

---

## 3. Three-Role Credential Architecture Audit

| Service   | Dockerfile Target | `PROCESS_ROLE` | Database Env Var(s)                                 | Owner `DATABASE_URL` Present?                               |
| --------- | ----------------- | -------------- | --------------------------------------------------- | ----------------------------------------------------------- |
| `api`     | `production`      | `api`          | `DATABASE_RUNTIME_URL` (`veyonix_runtime`)          | **No** (startup fails closed if injected)                   |
| `worker`  | `production`      | `worker`       | `DATABASE_RUNTIME_URL` + `DATABASE_MAINTENANCE_URL` | **No** (startup fails closed if injected or if users match) |
| `migrate` | `migrator`        | `migration`    | `DATABASE_URL` (migration owner)                    | **Yes** (one-shot profile only)                             |

---

## 4. External Infrastructure Gate Matrix (Section 3 A4)

| Gate                     | Required Evidence                                                                  | Result        | Notes / Required Action                                                                                                                  |
| ------------------------ | ---------------------------------------------------------------------------------- | ------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| **Docker build**         | `docker build -f apps/backend/Dockerfile .` + `--target migrator`                  | **`BLOCKED`** | No Docker/Podman daemon on host; run on CI runner or Docker-enabled staging host.                                                        |
| **API boot**             | Healthy `veyonix-api` container (`/health/ready` HTTP `200`)                       | **`BLOCKED`** | Requires Docker Engine. Local compiled-server TCP test `CompiledServerLifecycle.e2e.test.ts` passed (`2/2`), NOT counted as Docker gate. |
| **Worker boot**          | Healthy `veyonix-worker` container (`/health/ready` HTTP `200`)                    | **`BLOCKED`** | Requires Docker Engine. Local `WorkerAndObservability.e2e.test.ts` passed (`4/4`), NOT counted as Docker gate.                           |
| **Credential isolation** | `docker exec` env inspection confirming zero `DATABASE_URL` in API/Worker          | **`BLOCKED`** | Verified statically in `docker-compose.yml` & `config/index.ts` unit tests; container check wired into CI `docker` job.                  |
| **SIGTERM**              | `docker kill --signal=TERM` exit code `0` under `dumb-init`                        | **`BLOCKED`** | Host TCP `SIGTERM` test passed; container PID-1 `dumb-init` test requires Docker Engine.                                                 |
| **PostgreSQL 17**        | Full 9-migration + RLS + integration + E2E verification on PG 17                   | **`BLOCKED`** | Only PostgreSQL `18.6` installed locally; PG `17` matrix job ready in `.github/workflows/ci.yml`.                                        |
| **Redis 7**              | Authenticated Redis 7 + `noeviction` + `rename-command` + BullMQ/Lua verification  | **`BLOCKED`** | Only Redis `8.0.6` installed locally; Redis `7` matrix job ready in `.github/workflows/ci.yml`.                                          |
| **PostgreSQL 18**        | Full 9-migration + upgrade + RLS + integration + E2E + load benchmark              | **`PASS`**    | Verified live on disposable PostgreSQL `18.6` (`23/23` integration, `72/72` E2E, `16,600`-event load benchmark, live restart recovery).  |
| **Redis 8**              | Authenticated Redis `8.0.6` with `infra/docker/redis/redis.conf` + `--requirepass` | **`PASS`**    | Verified `noeviction`, `FLUSHALL` blocked, BullMQ retries/idempotency, Lua monotonic policy cache, E2E rate-limit & Pub/Sub.             |
| **GitHub Actions**       | Actual workflow run across all 7 jobs                                              | **`BLOCKED`** | Push prohibited by mission safety rules; trigger after owner authorizes commit & push.                                                   |

---

## 5. Reproducible Verification Procedure (Docker-Enabled Host)

```bash
docker build --target migrator -f apps/backend/Dockerfile -t veyonix/backend:migrator .
docker build --target production -f apps/backend/Dockerfile -t veyonix/backend:prod .
docker compose --profile migrate run --rm migrate
docker compose --profile app up -d postgres redis mailpit api worker
docker exec veyonix-api env | grep -q "^DATABASE_URL=" && exit 1 || echo "OK: no owner URL in api"
docker exec veyonix-worker env | grep -q "^DATABASE_URL=" && exit 1 || echo "OK: no owner URL in worker"
docker kill --signal=TERM veyonix-api && test "$(docker wait veyonix-api)" = "0"
docker kill --signal=TERM veyonix-worker && test "$(docker wait veyonix-worker)" = "0"
```
