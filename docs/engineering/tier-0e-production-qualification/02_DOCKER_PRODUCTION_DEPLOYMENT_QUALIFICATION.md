# 02 — Docker Production Deployment Qualification

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** A — Live Docker Production Deployment Qualification  
**Overall Status:** **`BLOCKED`** (No container runtime installed on host)

---

## 1. Host Container Runtime Reconnaissance

Direct host inspection at mission start (`2026-12-22T11:14:37Z`) verified:

| Probe                | Command                       | Observed Result                                            |
| -------------------- | ----------------------------- | ---------------------------------------------------------- |
| Docker CLI / Engine  | `command -v docker`           | **MISSING** (not installed)                                |
| Podman CLI           | `command -v podman`           | **MISSING** (not installed)                                |
| Root / `sudo` access | `sudo -n true`                | **NO** (non-privileged user; cannot install Docker Engine) |
| Host specs           | `nproc`, `free -h`, `df -h /` | 16 CPU cores, 31 GiB RAM, 59 GiB free disk                 |

Because neither Docker nor Podman is installed on this host, **no container image build, container boot, Compose orchestration, or container-level `dumb-init` `SIGTERM` test was executed locally**. All Docker execution gates are explicitly classified as **`BLOCKED`** — never claimed as `PASS`.

---

## 2. Static Configuration & Dockerfile Verification (Completed Locally)

While live container execution is `BLOCKED`, every Docker, Compose, and runtime configuration file was audited line-by-line in Tier 0E:

| Artifact                                                                                                                                                                                                                      | Verified Configuration                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Status                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| [apps/backend/Dockerfile](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/Dockerfile)                                                                                                                                 | 5-stage build (`base` → `deps` → `builder` → `prod-deps` → `migrator` & `production`); Node `22-alpine`, `pnpm@9.15.9`, non-root user `veyonix` (UID/GID `1001`); `production` copies `prod-deps` only (zero devDependencies, zero `.map`/`.d.ts`), `ENTRYPOINT ["dumb-init", "--"]`, `exec node dist/server.js`; `migrator` stage copies `deps` + Prisma schema/migrations + `prisma.config.ts` with `USER veyonix` and `PROCESS_ROLE=migration`.                                                                                      | **STATICALLY VERIFIED**    |
| [docker-compose.yml](file:///home/vaed/Desktop/Veyonix/Veyonix-/docker-compose.yml)                                                                                                                                           | Strict least-privilege credential separation (`DEF-016`): `DATABASE_URL` (migration owner) injected **ONLY** into `migrate` (`target: migrator`, `profile: migrate`); `api` receives **ONLY** `DATABASE_RUNTIME_URL` (`veyonix_runtime`) + `PROCESS_ROLE=api`; `worker` receives **ONLY** `DATABASE_RUNTIME_URL` + `DATABASE_MAINTENANCE_URL` (`veyonix_maintenance`) + `PROCESS_ROLE=worker`; all passwords mandatory via `${VAR:?required}`; `redis` mounts `infra/docker/redis/redis.conf` + `--requirepass ${REDIS_PASSWORD:?...}`. | **STATICALLY VERIFIED**    |
| [infra/docker/postgres/init.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/infra/docker/postgres/init.sql) + [02-provision-roles.sh](file:///home/vaed/Desktop/Veyonix/Veyonix-/infra/docker/postgres/02-provision-roles.sh) | Creates `veyonix_app` (`NOLOGIN NOBYPASSRLS`), `veyonix_runtime` (`LOGIN INHERIT`, member of `veyonix_app`), and `veyonix_maintenance` (`LOGIN NOINHERIT`, revoked from `veyonix_app`). Passwords injected at init from `POSTGRES_RUNTIME_PASSWORD` and `POSTGRES_MAINTENANCE_PASSWORD` with fail-fast guard. Note: `init.sql` line 32 uses session-only `SET timezone = 'UTC'`, which is now rendered harmless by `T0E-BE-002` (`-c TimeZone=UTC` in `prisma.ts` + `ALTER FUNCTION ... SET timezone = 'UTC'` in Migration 10).         | **STATICALLY VERIFIED**    |
| [infra/docker/redis/redis.conf](file:///home/vaed/Desktop/Veyonix/Veyonix-/infra/docker/redis/redis.conf)                                                                                                                     | `protected-mode yes`, `appendonly yes`, `appendfsync everysec`, `maxmemory 256mb`, `maxmemory-policy noeviction`, `rename-command FLUSHALL ""`, `FLUSHDB ""`, `DEBUG ""`. Verified live against host Redis `8.0.6` in Drill 2.                                                                                                                                                                                                                                                                                                          | **CONFIG VERIFIED**        |
| [.github/workflows/ci.yml](file:///home/vaed/Desktop/Veyonix/Veyonix-/.github/workflows/ci.yml)                                                                                                                               | **Fixed in Tier 0E (`T0E-CI-001`):** `docker` job previously built only `target: production` and ran raw `psql` migration loops. Now builds **BOTH** `target: production` and `target: migrator`, checks `migrator` UID `1001` + Prisma files, runs `migrator` twice (fresh deploy + idempotent re-run), and validates `veyonix_verify_telemetry_partitions() === 0` before booting API and worker containers.                                                                                                                          | **FIXED & YAML-VALIDATED** |

### Production Non-Container Equivalence Executed Locally (Drill 2)

To validate runtime behavior without falsifying Docker execution, Drill 2 booted the **exact compiled ESM artifacts** (`apps/backend/dist/server.js` and `apps/backend/dist/worker.js`) in `NODE_ENV=production` with `PROCESS_ROLE=api` / `PROCESS_ROLE=worker`, **zero `DATABASE_URL`**, `RLS_ENFORCE_RUNTIME_ROLE=true`, `SWAGGER_ENABLED=false`, SCRAM-SHA-256 PostgreSQL `18.6`, and `infra/docker/redis/redis.conf` + `--requirepass` on Redis `8.0.6`:

- `/health/live`, `/health/ready`, `/health/startup`, worker `/health/ready`, and authenticated `/metrics` all returned `200`.
- `SIGTERM` exited both API and worker with code `0` and zero secret leakage in logs.

---

## 3. Blocked Docker Qualification Matrix & External Runbook

All items below remain **`BLOCKED`** until executed on a Docker Engine host or GitHub Actions `ubuntu-latest` runner:

| Gate                                                                | Status        | Verification Command (Run on Docker Host)                                                                                                                                                       |
| ------------------------------------------------------------------- | ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build `production` & `migrator` stages                              | **`BLOCKED`** | `docker build --target production -f apps/backend/Dockerfile -t veyonix/backend:prod . && docker build --target migrator -f apps/backend/Dockerfile -t veyonix/backend-migrator:prod .`         |
| Verify non-root UID `1001` & zero devDependencies / `.map` files    | **`BLOCKED`** | `docker run --rm --entrypoint sh veyonix/backend:prod -c 'test "$(id -u)" = "1001" && ! test -d /app/node_modules/.pnpm/vitest* && test -z "$(find /app/apps/backend/dist -name "*.map")"'`     |
| Boot PostgreSQL 17 + Redis 7 Compose stack                          | **`BLOCKED`** | `docker compose up -d postgres redis`                                                                                                                                                           |
| Execute `migrate` profile (deploy + idempotent rerun)               | **`BLOCKED`** | `docker compose --profile migrate run --rm migrate && docker compose --profile migrate run --rm migrate`                                                                                        |
| Boot `api` & `worker` (`--profile app`), verify ZERO `DATABASE_URL` | **`BLOCKED`** | `docker compose --profile app up -d api worker && docker exec veyonix-api printenv                                                                                                              | grep -qv '^DATABASE_URL=' && docker exec veyonix-worker printenv | grep -qv '^DATABASE_URL='` |
| Verify API & Worker probes + `/metrics` auth                        | **`BLOCKED`** | `curl -fsS http://127.0.0.1:3000/health/ready && curl -fsS http://127.0.0.1:3001/health/ready`                                                                                                  |
| Verify `dumb-init` `SIGTERM` exit `0` + zero secret leaks in logs   | **`BLOCKED`** | `docker stop -t 15 veyonix-api veyonix-worker && test "$(docker inspect -f '{{.State.ExitCode}}' veyonix-api)" = "0" && test "$(docker inspect -f '{{.State.ExitCode}}' veyonix-worker)" = "0"` |
| Verify `compose down` + `up` volume persistence                     | **`BLOCKED`** | `docker compose --profile app down && docker compose --profile app up -d postgres redis api worker`                                                                                             |

---

## 4. Residual Operational Note

- `docker-compose.yml` enables `mailpit` by default without a `dev` profile. For staging/production deployments, operators MUST use an overlay or production orchestrator manifest that excludes `mailpit` and wires real TLS-authenticated `SMTP_*` or `RESEND_API_KEY` credentials via a secrets manager.
