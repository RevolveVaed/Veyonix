# Tier 0B Remediation — Baseline and Scope

**Sprint:** Veyonix Tier 0B Autonomous P0 Security Remediation Sprint
**Date:** 2026-12-13
**Reference Audits:**

- `VEYONIX-IRA-001` (`docs/engineering/release-readiness/VEYONIX_INDEPENDENT_RELEASE_AUDIT.md`)
- Independent Tier 0 Verification (`docs/security/tier-0-independent-verification-2026-12-13/`)

---

## 1. Pre-Sprint Verified Git Baseline

All Git checks were executed read-only before modifying any file:

| Property                                       | Verified Value                                                                                                                                                                                              |
| ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository                                     | `/home/vaed/Desktop/Veyonix/Veyonix-`                                                                                                                                                                       |
| Current Branch                                 | `feat/hardening-and-roadmap`                                                                                                                                                                                |
| `HEAD`                                         | `b7adc887ecc87611b4efaf32596fd13c556bfd57`                                                                                                                                                                  |
| Protected `main`                               | `43d011b14243550f08dff9e78a3cd767947a2465`                                                                                                                                                                  |
| Phase 2A Freeze `phase-2a/fastify-5-migration` | `11627238d982dc357b678ce7c121c86aecbf35b9`                                                                                                                                                                  |
| Remote `origin/main`                           | `fa434793480eb170bbbea6a47cd06384fac55416`                                                                                                                                                                  |
| Staged Changes                                 | None (`0`)                                                                                                                                                                                                  |
| Stashes                                        | None (`0`)                                                                                                                                                                                                  |
| `LICENSE`                                      | Untouched                                                                                                                                                                                                   |
| `git diff --check`                             | Clean (exit 0)                                                                                                                                                                                              |
| Pre-sprint Tracked Diff                        | `126 files changed, 6434 insertions(+), 1904 deletions(-)`                                                                                                                                                  |
| Pre-sprint Untracked Paths                     | 3 Tier 0 migrations (`20261213000000`–`20261213020000`), `docs/engineering/release-readiness/`, `docs/security/tier-0-remediation-2026-12-12/`, `docs/security/tier-0-independent-verification-2026-12-13/` |

All pre-existing uncommitted work, prior audit documents, and protected branches were preserved without modification.

---

## 2. Local Verification Environment Inventory

| Component                   | Local Version / State                                                                        | Target Staging / CI Version                      |
| --------------------------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| OS                          | Linux `x86_64` (non-Windows host)                                                            | Linux containers + Windows endpoints             |
| Node.js                     | `22.24.0` (`/home/vaed/.local/bin/node`)                                                     | Node.js 22 LTS                                   |
| pnpm                        | `9.15.9` (`/home/vaed/.local/bin/pnpm`)                                                      | `9.15.9`                                         |
| Rust / Cargo                | `rustc 1.100.1` (`/home/vaed/.cargo/bin`)                                                    | Stable Rust (`ubuntu-latest` & `windows-latest`) |
| PostgreSQL (disposable)     | PostgreSQL `18.6` (`127.0.0.1:5439`, db `veyonix_test`, `/tmp/veyonix-test-services/pgdata`) | PostgreSQL 17 (`postgres:17-alpine`)             |
| Redis (disposable)          | Redis `8.0.6` (`127.0.0.1:6389` & `6390`, `/tmp/veyonix-test-services/redis`)                | Redis 7 (`redis:7-alpine`)                       |
| Docker Daemon / CLI         | **Not installed locally** (`which docker` empty)                                             | GitHub Actions `ubuntu-latest` Docker Buildx     |
| Windows SCM / DPAPI Runtime | **Not available locally** (Linux host)                                                       | GitHub Actions `windows-latest` + Windows VM     |

---

## 3. Scoped P0 Workstreams

| Workstream | Finding IDs          | Summary of Confirmed P0 Blockers                                                                                                                                                                                                                                                                                                                                                   |
| ---------- | -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **A**      | `IRA-001`            | Telemetry child-partition RLS bypass across all 6 partitions; default `PUBLIC` `EXECUTE` on `SECURITY DEFINER` functions; unused `veyonix_resolve_policy_scope`; unbounded global `veyonix_cleanup_expired_records` callable by `veyonix_runtime`.                                                                                                                                 |
| **B**      | `IRA-009`            | Registration issuing active `Session`, `RefreshToken`, `accessToken`, and Redis session prior to email verification; missing `!user.isEmailVerified` enforcement in `authenticate.middleware.ts` & `RefreshTokensUseCase`; non-transactional refresh rotation; `!boundMembership` leaving DB/Redis session active; missing `dbSession.organizationId === payload.orgId` check.     |
| **C**      | `IRA-008`            | `apps/backend/Dockerfile` Stage 2 missing `packages/eslint-config/package.json` & Stage 5 copying non-existent `/app/packages/shared-types/node_modules`; `docker-compose.yml` mounting `redis.conf` without loading it; hardcoded `veyonix_runtime_dev_password` in `infra/docker/postgres/init.sql` and `veyonix_redis_dev_password` in `redis.conf`; weak CI pnpm devDep check. |
| **D**      | `IRA-007`            | Multi-node WebSocket routing overwrite race in `RedisConnectionRegistry.refreshAgent`; unbounded inbound WS frame flood/concurrency/malformed frames; non-atomic & `CANCELLED`-overwriting command state transitions in `AgentApiController`, `gateway.ts`, and `worker-runtime.ts`.                                                                                               |
| **E**      | `IRA-006`, `IRA-003` | Windows Service reporting `ServiceState::Running` before initialization & failing to report `Stopped` on early init errors; detached `orchestrator_handle` zombie hang on error/revocation/panic; SDDL (`SY`+`BA`) vs Virtual Service Account contradiction; silent Windows DACL overwrite in `verify_restricted_file_permissions`; unzeroized stack `[u8; 32]` key in `main.rs`.  |
