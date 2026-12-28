# 03 — Docker and Container Qualification (`DEF-001`)

**Mission ID:** `VEYONIX-T0B-RG-01`
**Defect:** `DEF-001` (P0 — **BLOCKED** by missing Docker runtime)
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

Docker (`docker`, `docker buildx`, Docker daemon) is **not installed** on this Linux host (`bash: docker: command not found`). No Docker image build, layer inspection, container hygiene test, or live `dumb-init` `SIGTERM` test was executed or simulated. **`DEF-001` remains BLOCKED (P0).**

Static security and architecture auditing of `apps/backend/Dockerfile` (all 5 stages), `docker-compose.yml`, `infra/docker/redis/redis.conf`, `infra/docker/postgres/init.sql`, and `infra/docker/postgres/02-provision-roles.sh` confirmed strong baseline hygiene (pinned `pnpm@9.15.9`, non-root UID `1001`, `.map`/`.d.ts` stripping, `dumb-init --` + `exec node dist/server.js`, fail-closed role password provisioning) alongside **concrete hardening defects**, most notably **`DEF-016` (P1)** — runtime `api` and `worker` containers still receive the privileged owner `DATABASE_URL`.

---

## Investigation Scope

- Docker runtime detection (`docker version`, `docker info`, `docker buildx version`).
- Line-by-line static audit of `apps/backend/Dockerfile` (lines 1–104), `docker-compose.yml` (lines 1–208), `infra/docker/redis/redis.conf` (lines 1–31), `infra/docker/postgres/init.sql` (lines 1–55), `infra/docker/postgres/02-provision-roles.sh` (lines 1–27).
- Signal handling audit across `server.ts` (`lines 69-107`) and `worker.ts` (`lines 140-179`).
- CI `docker` job audit in `.github/workflows/ci.yml:271-314`.

---

## Actual Findings

### 1. Verified Static Strengths

| Control                                                                   | Location                                        | Verification                                                                      |
| ------------------------------------------------------------------------- | ----------------------------------------------- | --------------------------------------------------------------------------------- |
| Multi-stage separation (`base → deps → builder → prod-deps → production`) | `apps/backend/Dockerfile:8-104`                 | Production stage copies only `prod-deps` `node_modules` and compiled `dist/`      |
| Pinned package manager (`pnpm@9.15.9`) + `--frozen-lockfile`              | `Dockerfile:13,25,62`                           | Verified via `task-3336` lockfile simulation (`Scope: 5 of 7 workspace projects`) |
| Non-root user (`veyonix`, UID/GID `1001`)                                 | `Dockerfile:69-70,92`                           | `chown=veyonix:veyonix` applied to copied artifacts                               |
| Source maps & `.d.ts` stripped from runtime `dist/`                       | `Dockerfile:49-50`                              | Both backend and shared workspace package maps removed                            |
| Signal forwarding (`dumb-init --` + `exec node dist/server.js`)           | `Dockerfile:101,104`                            | Shell `exec` replaces PID so `SIGTERM` reaches Node directly                      |
| Duplicate `SIGTERM`/`SIGINT` guard + force-exit timeout                   | `server.ts:69-107`, `worker.ts:140-179`         | Unref'd timer (`SHUTDOWN_TIMEOUT_MS`), exit `0` on clean drain                    |
| Zero hardcoded secrets in `redis.conf` and `02-provision-roles.sh`        | `redis.conf:5-6`, `02-provision-roles.sh:10-27` | Uses `:?` required env vars in Compose; `sh -n` passed in `task-3335`             |

### 2. Defects & Hardening Gaps Found

1. **`DEF-016` (P1 — Privileged DB Credentials in Runtime Containers):**
   - `apps/backend/src/config/index.ts:68` requires `DATABASE_URL` unconditionally.
   - `docker-compose.yml:122,158` therefore passes the migration-owner/superuser `DATABASE_URL` (`${POSTGRES_USER}:${POSTGRES_PASSWORD}`) into **both** `api` and `worker` runtime containers alongside `DATABASE_RUNTIME_URL`. If RCE occurs inside the API/worker process, an attacker can read `process.env.DATABASE_URL` and bypass PostgreSQL RLS completely.
2. **Floating Base Image & Tool Tags (Supply-Chain Risk):**
   - `Dockerfile:8,65` use `node:22-alpine` without `@sha256:...` digest pinning.
   - `docker-compose.yml:59,76,97` use `:latest` for `redisinsight`, `pgadmin4`, and `mailpit`.
3. **Default `pgadmin` Credentials:**
   - `docker-compose.yml:80-81` defaults `PGADMIN_DEFAULT_EMAIL=admin@veyonix.com` and `PGADMIN_DEFAULT_PASSWORD=admin` (mitigated slightly by `profiles: [tools]`, still unsafe if enabled on a shared host).
4. **Runtime Image Includes Unnecessary Prisma Schema/Config Files:**
   - `Dockerfile:87-88` copies `apps/backend/prisma` and `prisma.config.ts` into the production runtime image even though `prisma` CLI is a `devDependency` and absent from `prod-deps`. Unless a dedicated migration container overrides the entrypoint (and installs `prisma`), those files add unnecessary surface area.
5. **HEALTHCHECK Uses `/health/live` Instead of `/health/ready`:**
   - `Dockerfile:97-98` probes `/health/live`, which does not reflect PostgreSQL/Redis readiness loss (unlike `worker` in `docker-compose.yml:173` which probes `/health/ready`).
6. **Missing Container Hardening Directives in `docker-compose.yml`:**
   - `api` and `worker` lack `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `stop_grace_period: 15s`, and memory/CPU resource limits.
7. **Worker `command` Uses `node dist/worker.js` Directly (Bypasses Prisma ESM Check?):**
   - `docker-compose.yml:153` overrides `CMD` with `['node', 'dist/worker.js']`, preserving `ENTRYPOINT ["dumb-init", "--"]` (good), though it skips the startup `import('./dist/generated/prisma/client.js')` pre-check in `Dockerfile:104`.
8. **CI `docker` Job Does Not Test Live Container Startup or `SIGTERM`:**
   - `.github/workflows/ci.yml:293-300` runs `sh -c '...'` checks for UID `1001`, absence of `vitest`/`typescript`/`eslint`, absence of `*.map`/`*.d.ts`, and `import('./dist/generated/prisma/client.js')`, **but never boots `dist/server.js` or `dist/worker.js`, never hits `/health/ready`, and never sends `SIGTERM` to confirm exit code `0` under `dumb-init`.**
9. **Double Image Build in Compose:**
   - `api` (`docker-compose.yml:112-114`) and `worker` (`148-150`) specify duplicate `build:` sections without sharing an explicit `image:` tag.

### 3. Reproducible Docker Qualification Procedure (Run on Docker-Enabled Host / CI)

```bash
# 1. Build production image with Buildx
docker buildx build --load -f apps/backend/Dockerfile -t veyonix/backend:rg01 .

# 2. Inspect image layers, size & non-root user
docker image inspect veyonix/backend:rg01 --format '{{.Config.User}} {{.Size}} {{json .Config.Entrypoint}} {{json .Config.Cmd}}'
docker history veyonix/backend:rg01

# 3. Verify hygiene (non-root UID 1001, zero devDeps, zero .map/.d.ts/.env/keys, Prisma ESM)
docker run --rm --entrypoint sh veyonix/backend:rg01 -c '
  set -e
  test "$(id -u)" = "1001"
  test -z "$(find /app -path "*/vitest/package.json" -o -path "*/typescript/package.json" -o -path "*/eslint/package.json")"
  test -z "$(find /app/apps/backend/dist -name "*.map" -o -name "*.d.ts")"
  test -z "$(find /app -name ".env" -o -name "*.pem" -o -name "*.key")"
  node --input-type=module -e "import(\"./dist/generated/prisma/client.js\")"
  echo "HYGIENE_OK"
'

# 4. Boot with disposable PG 17 + Redis 7 network and test dumb-init SIGTERM exit 0
docker network create veyonix-sigterm-net
docker run -d --name rg01-pg --network veyonix-sigterm-net \
  -e POSTGRES_USER=veyonix -e POSTGRES_PASSWORD=ci_owner_pw -e POSTGRES_DB=veyonix_test \
  postgres:17-alpine
docker run -d --name rg01-redis --network veyonix-sigterm-net \
  -v "$(pwd)/infra/docker/redis/redis.conf:/usr/local/etc/redis/redis.conf:ro" \
  redis:7-alpine redis-server /usr/local/etc/redis/redis.conf --requirepass ci_redis_pw
# (Run prisma migrate deploy + ALTER ROLE passwords via disposable container)
docker run -d --name rg01-api --network veyonix-sigterm-net \
  -e NODE_ENV=production -e APP_PORT=3000 -e RLS_ENFORCE_RUNTIME_ROLE=true \
  -e DATABASE_URL="postgresql://veyonix_runtime:ci_rt_pw@rg01-pg:5432/veyonix_test" \
  -e DATABASE_RUNTIME_URL="postgresql://veyonix_runtime:ci_rt_pw@rg01-pg:5432/veyonix_test" \
  -e REDIS_URL="redis://rg01-redis:6379" -e REDIS_PASSWORD="ci_redis_pw" \
  -e JWT_ACCESS_SECRET="ci-access-secret-minimum-32-characters-long" \
  -e JWT_REFRESH_SECRET="ci-refresh-secret-minimum-32-characters-long" \
  -e JWT_AGENT_SECRET="ci-agent-secret-minimum-32-characters-long" \
  veyonix/backend:rg01
# Wait for healthy /health/live, then send SIGTERM and verify exit code 0 within 10s
docker kill --signal=TERM rg01-api
EXIT_CODE=$(docker wait rg01-api)
test "$EXIT_CODE" = "0"
docker logs rg01-api | grep -q "Server stopped gracefully"
docker rm -f rg01-api rg01-redis rg01-pg && docker network rm veyonix-sigterm-net
```

---

## Evidence References

- `steps/3476/output.txt` (`2026-12-21T09:00:54Z`): `docker: command not found`.
- `tasks/task-3336.log`: Dockerfile Stage 2 & Stage 4 `pnpm install [--prod] --frozen-lockfile --lockfile-only --filter=@veyonix/backend...` passed (`Scope: 5 of 7 workspace projects`).
- `tasks/task-3335`: `sh -n infra/docker/postgres/02-provision-roles.sh` passed.

---

## Relevant Files and Source Locations

- `apps/backend/Dockerfile:1-104`
- `docker-compose.yml:1-208`
- `infra/docker/redis/redis.conf:1-31`
- `infra/docker/postgres/init.sql:1-55`
- `infra/docker/postgres/02-provision-roles.sh:1-27`
- `apps/backend/src/config/index.ts:68-71`
- `apps/backend/src/server.ts:69-107`
- `apps/backend/src/worker.ts:140-179`
- `.github/workflows/ci.yml:271-314`

---

## Commands Executed

```bash
docker version 2>&1 || true      # bash: docker: command not found
docker info 2>&1 || true         # bash: docker: command not found
docker buildx version 2>&1 || true  # bash: docker: command not found
```

---

## Results

- Live Docker qualification: **BLOCKED** (`DEF-001` remains open).
- Static Dockerfile & Compose security audit: **Completed** (`DEF-016` P1 + hardening items identified).
- Note: `.dockerignore` files exist status should be checked alongside build-context verification in CI (`test -z "$(find /app -name '.env' ...)"`).

---

## Limitations

- Cannot execute `docker buildx`, inspect actual image layer sizes, run Trivy/Grype image scans, or verify kernel-level `dumb-init` PID 1 `SIGTERM` delivery without a Docker daemon.

---

## Recommendations

1. Fix `DEF-016`: make `DATABASE_URL` optional in `config/index.ts` when `DATABASE_RUNTIME_URL` is set, and remove owner `DATABASE_URL` from `api` and `worker` in `docker-compose.yml` (move migrations to a one-shot `migrate` job/init container).
2. Pin `node:22-alpine` by SHA-256 digest and remove `:latest` tags from `docker-compose.yml`.
3. Add `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `stop_grace_period: 15s`, and explicit `image: veyonix/backend:local` sharing.
4. Extend `.github/workflows/ci.yml` `docker` job with a live `SIGTERM` exit-`0` smoke test for both `server.js` and `worker.js`.
5. Remove hardcoded `admin` default password for `pgadmin` (`${PGADMIN_DEFAULT_PASSWORD:?...}`).

---

## Acceptance Criteria

- [ ] Real `docker buildx build -f apps/backend/Dockerfile .` succeeds in CI/Docker host (`DEF-001`).
- [ ] Container hygiene check passes (UID `1001`, zero devDeps, zero `.map`/`.d.ts`/`.env`/keys, Prisma ESM imports cleanly).
- [ ] Both `api` (`dist/server.js`) and `worker` (`dist/worker.js`) exit `0` cleanly on `SIGTERM` via `dumb-init`.
- [ ] `DEF-016` resolved: runtime containers carry zero superuser/owner DB credentials.
