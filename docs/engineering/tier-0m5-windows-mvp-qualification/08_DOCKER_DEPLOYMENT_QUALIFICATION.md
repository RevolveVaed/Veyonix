# Tier 0M.5 — 08: Docker Production Deployment Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `E (Section 6)`  
**Date:** `2026-12-28`  
**Status:** **`NOT RUN`** _(Docker daemon & container runtimes unavailable locally; hosted `docker` CI job awaits push of `e8c90ca`)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Host OS:** `Linux Tonnegth 7.2.15+kali-amd64 x86_64`
- **Container Runtimes Checked:**
  - `which docker`: `NOT_FOUND`
  - `which podman`: `NOT_FOUND`
  - `which nerdctl`: `NOT_FOUND`
  - `systemctl is-active docker`: `inactive`
- **Inspected Deployment Definitions & SHA-256 Hashes:**
  - `apps/backend/Dockerfile`: `ebf5989ff33158f6b07c422c96aa2a4c189f1796d47ab2735973333826577278`
  - `docker-compose.yml`: `c5e76052e6bdd93ad5ad416a8c81a0621ae482358e402a7cf255e7ba4cc24156`
  - `docker-compose.tools.yml`: `212afb4e09529f9e4995cdaa97d2d3fd8e6e81b30a6aac5bf3e68fcd3fe722ac`
  - `infra/docker/redis/redis.conf`: `118220a55c07300079ea76b895898b76974417c2b36005738abdc8e62aa768e5`

---

## 2. Test Objective

Validate container builds and live runtime behavior across all 13 Workstream E controls:

1. Production backend image (`target: production`, non-root UID `1001`, zero `devDependencies`, zero `.map`/`.d.ts`/`.env`/`.pem`/`.key`).
2. Dedicated one-shot migrator image (`target: migrator`, UID `1001`, Prisma CLI isolated from `production`).
3. Database migration orchestration & idempotent rerun.
4. Runtime role (`veyonix_runtime`) and maintenance role (`veyonix_maintenance`) isolation (zero migration-owner `DATABASE_URL` in API or Worker containers).
5. Hardened Redis 7 (`noeviction`, auth, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled).
6. Readiness/liveness endpoints, `dumb-init` `SIGTERM` exit `0`, Compose migration-failure gating, and log secret redaction.

---

## 3. Source-Grounded Static Configuration Audit (Non-Substitutive)

Direct inspection of `apps/backend/Dockerfile`, `docker-compose.yml`, and `docker-compose.tools.yml` confirms:

- **Multi-stage isolation (`Dockerfile:1-121`):** `base` -> `deps` -> `builder` (strips `.map`/`.d.ts`) -> `prod-deps` (`pnpm install --prod --frozen-lockfile`) -> `migrator` (UID `1001`, `PROCESS_ROLE=migration`) & `production` (UID `1001`, `dumb-init`, Prisma 7 ESM startup check + `exec node dist/server.js`).
- **Role separation (`docker-compose.yml:75-185`):**
  - ONLY `migrate` receives `DATABASE_URL` (`L88`).
  - `api` receives ONLY `DATABASE_RUNTIME_URL` with `RLS_ENFORCE_RUNTIME_ROLE: true` (`L111-L112`).
  - `worker` receives ONLY `DATABASE_RUNTIME_URL` + `DATABASE_MAINTENANCE_URL` (`L149-L150`).
  - Both `api` and `worker` gate startup on `migrate: condition: service_completed_successfully` (`L129-L130`, `L179-L180`).
- **Developer tool credential safety (`docker-compose.tools.yml:34-37`):** `pgadmin` fails closed unless `PGADMIN_DEFAULT_EMAIL` and `PGADMIN_DEFAULT_PASSWORD` are supplied; `docker-compose.yml` never references pgAdmin credentials.
- **Confirmed Architectural Gap (`P1-1`):** No `apps/frontend/Dockerfile`, Nginx reverse-proxy/CSP configuration, or frontend Compose service exists yet.

---

## 4. Partial Host-Process Equivalence Executed Locally (Does NOT Substitute for Docker)

While Docker itself is **`NOT RUN`**, the following non-containerized runtime equivalents passed locally on `PostgreSQL 18.6` + `Redis 8.0.6`:

- Hardened `infra/docker/redis/redis.conf` verified live on Redis `8.0.6` (`maxmemory-policy=noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG SEGFAULT` rejected, password required).
- Compiled `apps/backend/dist/server.js` booted in `NODE_ENV=production`, `PROCESS_ROLE=api`, `RLS_ENFORCE_RUNTIME_ROLE=true` with `DATABASE_URL` explicitly unset (`DATABASE_RUNTIME_URL` ONLY), passed `/health/ready`, served all 10 live Chromium E2E scenarios, shut down cleanly on `SIGTERM` (`COMPILED_BACKEND_SIGTERM_EXIT=0`, `"Server stopped gracefully"`), and leaked zero secrets into logs (`COMPILED_BACKEND_LOG_REDACTION_OK=true`).

---

## 5. Exact Reproducible Docker Qualification Procedure

Run either via hosted GitHub Actions `docker` job (`.github/workflows/ci.yml:531-745`) after pushing `e8c90ca`, or on a disposable Linux host with Docker Engine + Compose v2:

```bash
docker build --target production -f apps/backend/Dockerfile -t veyonix/backend:test .
docker build --target migrator -f apps/backend/Dockerfile -t veyonix/backend-migrator:test .
# Then execute the exact image hygiene, non-root UID 1001, PG 17 + Redis 7 role isolation,
# dumb-init SIGTERM exit 0, and Compose migration-failure gating checks codified in
# .github/workflows/ci.yml lines 567-745.
```

---

## 6. Expected vs Actual Result & Limitations

- **Expected Result:** Both images build cleanly, non-root UID `1001`, zero devDeps/secrets in `production`, Compose blocks API/Worker when `migrate` fails, idempotent rerun succeeds, `dumb-init` SIGTERM exits `0` for both API and Worker.
- **Actual Result:** **`NOT RUN`** (Docker daemon unavailable locally; hosted `docker` job awaits push of `e8c90ca`).
- **Pass/Fail Status:** **`NOT RUN`**
- **Limitations:** Alpine `libc6-compat`/`argon2` native linking, pnpm symlink layout inside Stage 5, `dumb-init` PID 1 signal forwarding, and Compose orchestration remain completely unverified until an actual Docker daemon executes them.
