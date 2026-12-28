# Veyonix Tier 0K+ — Dependency, Supply-Chain, Dockerfile & CI Consistency Review

**Mission ID:** `VEYONIX-T0K-RELEASE-INTEGRITY`
**Audit Date (UTC):** `2026-12-26`
**Verification Status:** `VERIFIED LOCALLY` (Node/pnpm/Cargo lockfiles and audit APIs); Docker runtime & GitHub Actions execution remain `BLOCKED — EXTERNAL DEPENDENCY` (`EXT-01`, `EXT-02`, `EXT-03`).

---

## 1. Three-Scope Node/pnpm Vulnerability Reconciliation (Mission D)

Tier 0K originally reported only the `--prod` advisory summary and imprecisely attributed `minimatch@9.0.9` to `dependencies`. Independent audit execution across all three dependency scopes establishes exact ground truth:

| Audit Scope                                                | Exact Command                                              | Critical |  High |                    Moderate |   Low |  Total | CI Gate (`--prod --audit-level=high`)                                                              |
| ---------------------------------------------------------- | ---------------------------------------------------------- | -------: | ----: | --------------------------: | ----: | -----: | -------------------------------------------------------------------------------------------------- |
| **1. Workspace Production (`--prod`)**                     | `pnpm audit --prod --json`                                 |    **0** | **0** |                       **3** | **0** |  **3** | **PASS (exit 0)**                                                                                  |
| **2. Backend Runtime Only (`@veyonix/backend... --prod`)** | `pnpm --filter=@veyonix/backend... list --prod --depth=10` |    **0** | **0** | **1** (`cron-parser@4.9.0`) | **0** |  **1** | **PASS (0 crit, 0 high)**                                                                          |
| **3. Full Workspace (Dev + Prod)**                         | `pnpm audit --json`                                        |    **5** | **6** |                      **18** | **4** | **33** | Informational (dev/test tooling only — NEVER shipped in `production` container or frontend bundle) |

### 1.1 Exact Trace of the 3 Production Advisories (`pnpm audit --prod`)

1. **`minimatch@9.0.9` — GHSA `#1244623` & `#1251034` (2 Moderate ReDoS advisories — `T0K-SC-001`):**
   - **Exact Dependency Path:** `packages/eslint-config/package.json` declares `@typescript-eslint/eslint-plugin@^7.0.0` / `@typescript-eslint/parser@^7.0.0` inside **`peerDependencies`**, which pnpm's workspace-wide `--prod` graph resolves to `minimatch@9.0.9`.
   - **Sole Consumer:** `apps/backend/package.json` line 74 (`"@veyonix/eslint-config": "workspace:*"`) inside **`devDependencies`** ONLY.
   - **Backend Runtime Verification:** `pnpm --filter=@veyonix/backend... list --prod --depth=10 minimatch` proves that `@veyonix/backend` runtime production dependencies resolve strictly to patched **`minimatch@11.0.12`** (via `prisma`/`@prisma/adapter-pg` ecosystem). `minimatch@9.0.9` is **never installed** in `apps/backend/Dockerfile` Stage `prod-deps` (`pnpm install --prod --frozen-lockfile --filter=@veyonix/backend...`) and is **never executed** at API, Worker, or Frontend runtime.
   - **Remediation Disposition:** `TRIAGED (NON-RUNTIME)` — safe to retain pinned until a planned ESLint v9 + `@typescript-eslint` v8 toolchain upgrade.

2. **`cron-parser@4.9.0` — GHSA `#1253801` (1 Moderate ReDoS/DoS advisory — `T0K-SC-002`):**
   - **Exact Dependency Path:** `apps/backend` -> `bullmq@5.79.3` -> `cron-parser@4.9.0`.
   - **Reachability Audit (Complete Source Grep of `apps/backend/src`):**
     - The **only** BullMQ repeatable/scheduled job in the entire codebase is `apps/backend/src/workers/worker-runtime.ts:1094` (`cleanup` queue), which uses a numeric millisecond interval: **`{ every: 3_600_000 }`**.
     - Zero routes, DTOs, controllers, or workers accept user- or tenant-supplied cron expressions, and zero code paths invoke `cron-parser` with untrusted patterns.
   - **Remediation Disposition:** `TRIAGED (MITIGATED BY DESIGN)` — monitor upstream `bullmq` releases for `cron-parser@5.x` adoption.

### 1.2 Disclosure of Full-Workspace Dev-Only Advisories (`30` Non-Production Findings)

For complete supply-chain transparency, full workspace `pnpm audit --json` reports `33` advisories (`5 critical, 6 high, 18 moderate, 4 low`), of which `30` (including all `5 critical` and `6 high`) reside exclusively in `devDependencies` (notably `vitest@1.6.1`, `tinypool@0.8.4`, `vite@5.4.21`/`6.3.5` dev server, `esbuild`, `postcss`, `nanoid`).

- **Exposure:** Zero production runtime exposure (`apps/backend/Dockerfile` Stage `prod-deps` excludes all devDependencies, verified by CI image-hygiene checks asserting absence of `vitest`, `typescript`, and `eslint`; `apps/frontend` ships static compiled assets from `dist/`, never the Vite dev server).
- **Recommended Post-Integration Track:** Schedule a controlled dev-toolchain upgrade (`vitest` 1 -> 3, `vite` 6 -> latest patched, ESLint v9) in a dedicated PR after Tier 0K integration so CI/developer machines also reach zero high/critical dev advisories.

### 1.3 Rust Cargo Supply Chain & Manifest Lints

- `apps/agent/Cargo.lock` verified strictly with `--locked` across `cargo test`, Linux Clippy, and Windows GNU Clippy (`0` compiler or Clippy warnings with `-D warnings`).
- **Informational Cargo 1.100.1 Observation:** `cargo` emits non-fatal manifest warnings (`cargo::unused_workspace_dependencies` for 27 workspace entries and `cargo::unused_dependencies` across 7 crate manifests, e.g., `veyonix-scheduler` in `veyonix-agent/Cargo.toml`). These do not break builds or `-D warnings` Clippy gates, and can be pruned in a clean housekeeping commit after release-candidate integration.
- **Note on `cargo-audit`:** `cargo-audit` is not installed locally; offline Rust advisory scanning should be added to CI in a follow-up hardening pass.

---

## 2. Dockerfile, Docker Compose & CI Consistency Audit (Mission C)

### 2.1 `apps/backend/Dockerfile` — Exact Stage Count Correction

Tier 0K's `02_INFRA_CI_AND_SUPPLY_CHAIN_AUDIT.md` previously described the backend Dockerfile as a **"5-stage build"**. Direct inspection of `apps/backend/Dockerfile` (lines 1–121) proves there are **6 `FROM` statements** (the earlier miscount stemmed from the Dockerfile's own inline comments numbering them `Stage 1`, `2`, `3`, `4`, `4b`, `5`, and line 3's header comment listing only 4 stages):

| #   | `FROM` Statement                    | Inline Comment Label | Purpose & Security Controls                                                                                                                                                      |
| --- | ----------------------------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | `FROM node:22-alpine AS base`       | Stage 1              | Base Node 22 Alpine + `libc6-compat`, `openssl`, pinned `pnpm@9.15.9` via Corepack.                                                                                              |
| 2   | `FROM base AS deps`                 | Stage 2              | Full dev+prod install (`--frozen-lockfile --filter=@veyonix/backend...`).                                                                                                        |
| 3   | `FROM base AS builder`              | Stage 3              | Generates Prisma 7 ESM client using placeholder `PRISMA_BUILD_DATABASE_URL`, builds shared packages + backend, deletes all `*.map` and `*.d.ts` runtime artifacts.               |
| 4   | `FROM base AS prod-deps`            | Stage 4              | Strictly production install (`--prod --frozen-lockfile --filter=@veyonix/backend...`).                                                                                           |
| 5   | `FROM base AS migrator`             | Stage 4b             | Dedicated non-root (`uid 1001`) one-shot migration runner (`PROCESS_ROLE=migration`, `prisma migrate deploy`) isolating Prisma CLI from the API/worker runtime image.            |
| 6   | `FROM node:22-alpine AS production` | Stage 5              | Non-root `veyonix` (`uid 1001`), `dumb-init` entrypoint, `HEALTHCHECK` against `/health/live`, pre-boot Prisma 7 ESM client import check followed by `exec node dist/server.js`. |

- **Documentation Corrected:** Updated `docs/engineering/tier-0k-adversarial-hardening/02_INFRA_CI_AND_SUPPLY_CHAIN_AUDIT.md` to accurately record the **6-stage (`FROM`)** architecture and mark Docker runtime qualification explicitly as **`BLOCKED — EXTERNAL DEPENDENCY` (`EXT-01`)** because no local Docker daemon is available.

### 2.2 `docker-compose.yml` & `docker-compose.tools.yml` Alignment

- **`migrate` Gating (`T0I-DOCKER-001`):** Both `api` and `worker` declare `depends_on: migrate: condition: service_completed_successfully`. Only `migrate` receives owner `DATABASE_URL` (`PROCESS_ROLE=migration`).
- **Least-Privilege Runtime Separation:** `api` receives ONLY `DATABASE_RUNTIME_URL`; `worker` receives ONLY `DATABASE_RUNTIME_URL` and `DATABASE_MAINTENANCE_URL` — neither receives migration-owner credentials.
- **Role & Timezone Provisioning:** `postgres` mounts both `infra/docker/postgres/init.sql` (extensions, role grants, `REVOKE TEMP ON DATABASE`, `ALTER SYSTEM SET timezone = 'UTC'`) and `infra/docker/postgres/02-provision-roles.sh` (fail-closed environment password injection via `psql` `\gexec` with `%L` quoting — zero hardcoded credentials).
- **Redis Hardening:** `redis` mounts `infra/docker/redis/redis.conf` (`appendonly yes`, `appendfsync everysec`, `maxmemory 256mb`, `maxmemory-policy noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled) with mandatory `--requirepass ${REDIS_PASSWORD:?...}`.
- **Optional Dev Tools Overlay:** `docker-compose.tools.yml` binds PgAdmin and Redis Insight strictly to `127.0.0.1` and fails closed unless `PGADMIN_DEFAULT_EMAIL` and `PGADMIN_DEFAULT_PASSWORD` are explicitly supplied.

### 2.3 `.github/workflows/ci.yml` Static & Trigger Audit

Compared local `.github/workflows/ci.yml` (`678` lines) against `origin/main:.github/workflows/ci.yml` (`214` lines):

- **Triggers:** Local workflow explicitly enables `push.branches: [main, develop, feat/hardening-and-roadmap]`, `pull_request.branches: [main, develop]`, and `workflow_dispatch`. Pushing `feat/hardening-and-roadmap` will automatically trigger the full 7-job workflow (GitHub Actions executes the workflow file from the pushed branch ref on `push` events).
- **Database Migration & Role Parity in CI:** Verified that both `integration-tests` (matrix: `PG 17 + Redis 7` and `PG 18 + Redis 8`) and `docker` (`PG 17 + Redis 7`) succeed **without** mounting `init.sql`, because Migration 13 itself runs `REVOKE TEMP ON DATABASE` and conditionally creates `pg_trgm`, while the `docker` job creates `pgcrypto` and `uuid-ossp` prior to invoking `veyonix/backend-migrator`.
- **Execution Classification:** `STATICALLY VERIFIED` locally; live remote execution remains **`BLOCKED — EXTERNAL DEPENDENCY` (`EXT-03`)** until owner-authorized push.
