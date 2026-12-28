# PHASE 2A — 48: CI & Docker Blocker Register

**Audit Date:** `2026-12-11`
**Host Docker Status:** `which docker` → `NOT_FOUND` (Docker runtime verification strictly **`BLOCKED`** locally; zero fabricated container runs).
**GitHub Actions Status:** Branch `phase-2a/fastify-5-migration` is local-only (not pushed per Section 2 boundaries) → CI execution strictly **`BLOCKED / PENDING`**.

---

## 1. Active Infrastructure Blockers Before `PHASE 2A VERIFIED`

|  Blocker ID  | Target Gate                                                   |  Severity  |         Current Status          | Concrete Unblock Action (After User Approves Commit/Push)                                                                                                                        |
| :----------: | :------------------------------------------------------------ | :--------: | :-----------------------------: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`BLK-01`** | **PostgreSQL 17 Compatibility** (`postgres:17-alpine`)        |  **HIGH**  |    **BLOCKED / PENDING CI**     | Push branch (or run Docker locally) to execute `.github/workflows/ci.yml` `integration-tests` job (`prisma migrate deploy` + `test:integration` + `test:e2e` + `T-22`).          |
| **`BLK-02`** | **Redis 7 Compatibility** (`redis:7-alpine`)                  |  **HIGH**  |    **BLOCKED / PENDING CI**     | Executed in same `integration-tests` CI job (validates `@fastify/rate-limit@10` Lua scripts, `RedisSessionCache`, and BullMQ `closeAllQueues()` on Redis 7).                     |
| **`BLK-03`** | **Docker Production Image Build** (`apps/backend/Dockerfile`) |  **HIGH**  | **BLOCKED (No Docker Locally)** | Run `docker build -f apps/backend/Dockerfile .` in CI or Docker host verifying multi-stage build, `tsc-alias`, and Stage 4 `/app/packages/shared-*` symlink resolution.          |
| **`BLK-04`** | **Container-Level `dumb-init` `SIGTERM` Verification**        |  **HIGH**  | **BLOCKED (No Docker Locally)** | Boot built image against PG 17 + Redis 7, verify `HEALTHCHECK` (`/health/live`), send `docker kill -s SIGTERM <cid>`, assert exit code `0` within 5s with clean disconnect logs. |
| **`BLK-05`** | **Production Reverse-Proxy Topology Confirmation**            | **MEDIUM** |       **DEPLOYMENT GATE**       | Confirm actual reverse-proxy IP/CIDR(s) and set `TRUST_PROXY` (or `false` if direct corporate LAN) before production deployment.                                                 |

---

## 2. Static Audit of `.github/workflows/ci.yml` (`VERIFIED` Against Section 9 Checklist)

| CI Checklist Item                                       | Observed State in `.github/workflows/ci.yml`                                                                                                                                                                                                       |  Status / Note  |
| :------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------: |
| Target versions `postgres:17-alpine` & `redis:7-alpine` | Lines `100` & `113`                                                                                                                                                                                                                                |    **PASS**     |
| Health checks                                           | Postgres: `pg_isready -U veyonix -d veyonix_test` (Line `108`); Redis: `redis-cli ping` (Line `117`)                                                                                                                                               |    **PASS**     |
| Credentials & database name                             | `veyonix` / `veyonix_test_password` / `veyonix_test` consistent across service env, migrations, integration, and E2E                                                                                                                               |    **PASS**     |
| Startup ordering                                        | Migrations (`prisma migrate deploy`) → `test:integration` → build `shared-types`, `shared-config`, `backend` → `test:e2e` (incl. `T-22`)                                                                                                           |    **PASS**     |
| Compiled build, CJS & `.js`/`.d.ts` alias checks        | `build` job Lines `208–213`: verifies `dist/server.js`, `0` aliases in `.js` & `.d.ts` (single & double quotes), CJS `require()` of `fastify`, all 8 plugins, `@veyonix/shared-config`, and `@veyonix/shared-types`                                |    **PASS**     |
| Test artifact retention                                 | `unit-tests` job uploads `apps/backend/coverage/` via `actions/upload-artifact@v4` (Lines `87–92`); `integration-tests` prints test output to GitHub Actions job logs (no separate artifact upload — minor non-blocking gap noted honestly)        | **PASS (NOTE)** |
| Docker job trigger                                      | `docker` job runs `docker/build-push-action@v5` (`push: false`) on `refs/heads/main` after `[build, integration-tests]` (Lines `220–240`); does NOT yet run a live container `SIGTERM` test step (recommended follow-up once Docker CI is enabled) |    **NOTE**     |

---

## 3. Static Audit of `apps/backend/Dockerfile` (`CODE VERIFIED` / `RUNTIME BLOCKED`)

- **Build Context & Workspace Deps:** Copies workspace manifests + lockfile, installs `--frozen-lockfile --filter=@veyonix/backend...`, builds `prisma generate`, `@veyonix/shared-types`, `@veyonix/shared-config`, and `@veyonix/backend` (`tsc && tsc-alias`).
- **Stage 4 Runtime Layout:** Preserves `/app/node_modules`, `/app/packages/shared-{types,config}/{package.json,dist}`, and `/app/apps/backend/{dist,prisma,package.json,node_modules}` with `WORKDIR /app/apps/backend` so pnpm workspace symlinks resolve cleanly.
- **Signal Handling & Healthcheck:** `USER veyonix`, `HEALTHCHECK` against `http://localhost:3000/health/live`, `ENTRYPOINT ["dumb-init", "--"]`, `CMD ["sh", "-c", "node -e \"require('@prisma/client')\" && exec node dist/server.js"]`.
- **Honest Non-Blocking Hygiene Note:** Because Stage 4 copies `/app/node_modules` from `builder` without `pnpm prune --prod`, dev-only packages (e.g., `eslint@8`) sit inert on disk inside the image (never imported or executed by `node dist/server.js`). Pruning devDependencies in a dedicated prod-deps stage is recommended as a post-Phase-2A image-hardening step.
