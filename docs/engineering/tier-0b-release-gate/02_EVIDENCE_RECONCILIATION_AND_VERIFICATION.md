# 02 — Evidence Reconciliation and Verification

**Mission ID:** `VEYONIX-T0B-RG-01`
**Audit Date (UTC):** `2026-12-21`
**Reconciled Baseline:** `docs/engineering/tier-0b-verification-2026-12-21/` (10 reports, untouched)
**Historical Baseline:** `docs/security/tier-0b-remediation-2026-12-13/` (10 reports, untouched)

---

## Executive Summary

All 10 prior Tier 0B verification reports (`docs/engineering/tier-0b-verification-2026-12-21/01..10`) were cross-referenced against actual source files, SQL migrations, Cargo manifests, Dockerfiles, CI workflows, and preserved execution logs (`steps/3224`, `3242`, `3249`, `3254`, `3264`, `3334`, `3335`, `tasks/task-3336.log`).

- **Test execution claims reconcile 100%:** `146/146` backend tests (`55` unit + `21` integration + `70` E2E), `88/88` Rust unit tests (`1` pre-existing ignored doctest), `8/8` Prisma migrations, frontend `tsc --noEmit` + `vite build`, and Dockerfile Stage 2/4 lockfile resolution are all backed by real exit-`0` logs.
- **One major prior conclusion is overturned / qualified:** `09_DEFECT_REGISTER_AND_REMEDIATION_PLAN.md` concluded _"No open locally reproducible P0 security or data-integrity defects remain in Tier 0B scope."_ Independent code inspection during `VEYONIX-T0B-RG-01` uncovered **1 new P0 defect (`DEF-013`, guaranteed Windows compile failure in `monitor.rs` — fixed locally)** and **5 new P1 defects (`DEF-014`, `DEF-016`–`DEF-020`)** plus additional P2/P3 issues that were not flagged in the prior verification pass.
- **Deliverable filename reconciliation:** The mission prompt Sections 3–10 reference slightly different numbered filenames (e.g., `01_DOCKER_QUALIFICATION.md`..`08_CI_CD_RELEASE_QUALIFICATION.md`), while Section 14 provides the authoritative master list of 10 reports (`01_REPOSITORY_STATE_AND_GIT_STABILIZATION.md`..`10_CI_CD_RELEASE_QUALIFICATION_AND_MASTER_SIGNOFF.md`). This deliverable set uses **Section 14's exact filenames**.

---

## Investigation Scope

- Read and cross-check all 10 reports under `docs/engineering/tier-0b-verification-2026-12-21/`.
- Verify quantitative claims against `steps/3334`, `3335`, `3474`, `3476`, `3477` and `tasks/task-3336.log`.
- Audit source code behind every major security and reliability claim (`dpapi.rs`, `service.rs`, `monitor.rs`, `dispatcher.rs`, `gateway.ts`, `worker-runtime.ts`, `analytics.prisma.repository.ts`, `AdminPolicyController.ts`, `config/index.ts`, `bootstrap/prisma.ts`, migrations `20261213*`).
- Confirm historical verification failures (`FAIL-3224`, `FAIL-3242`, `FAIL-3249`) remain resolved.

---

## Actual Findings

### 1. Evidence-to-Claim Reconciliation Matrix

| Claim (from Tier 0B Verification Reports)                                                            | Source Evidence                                                                                     | Test / Runtime Evidence                                                       | Confidence      | Independent Audit Verdict                                                                                                                                                                                                   |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- | --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `146/146` backend tests pass (`55` unit + `21` int + `70` E2E) under `RLS_ENFORCE_RUNTIME_ROLE=true` | `apps/backend/tests/**`                                                                             | `steps/3334/output.txt` (exit `0`, `51s`, `2026-12-21T08:38:50Z`)             | **High**        | **VERIFIED** (PG 18.6 / Redis 8.0.6)                                                                                                                                                                                        |
| `8/8` Prisma migrations deploy cleanly on empty PostgreSQL DB                                        | `apps/backend/prisma/migrations/*/migration.sql`                                                    | `steps/3334` + fresh live run `steps/3477` (exit `0`, `2026-12-21T09:00:46Z`) | **High**        | **VERIFIED** (PG 18.6 only; PG 17 blocked)                                                                                                                                                                                  |
| `19` parent tenant tables have `ENABLE + FORCE RLS`                                                  | `20261212000000`, `20261213000000`, `20261213010000`                                                | Live catalog query `steps/3477` §2 (`19 rows`, all `t`/`t`)                   | **High**        | **VERIFIED** (PG 18.6)                                                                                                                                                                                                      |
| `6` telemetry child partitions have `FORCE RLS` + direct DML revoked                                 | `20261213030000/migration.sql:56-124`                                                               | Live catalog query `steps/3477` §3 (`6 rows`, `rt_*` all `f`)                 | **High**        | **VERIFIED** (note `DEF-004` managed-PG window proven live in §8)                                                                                                                                                           |
| `veyonix_cleanup_expired_records` restricted to `veyonix_maintenance` only                           | `20261213030000/migration.sql:289-390`                                                              | Live catalog query `steps/3477` §4 (`pub=f, app=f, rt=f, maint=t`)            | **High**        | **VERIFIED**                                                                                                                                                                                                                |
| `IRA-009` blocks unverified sessions & transactional refresh rotation                                | `RegisterUser.usecase.ts:149`, `RefreshTokens.usecase.ts:114-262`, `authenticate.middleware.ts:122` | `Auth.e2e.test.ts` (`12/12`), `RegisterUser.usecase.test.ts` (`5/5`)          | **High**        | **VERIFIED** (caveat: `EMAIL` worker is a stub, `DEF-018`)                                                                                                                                                                  |
| `IRA-007` multi-node Lua WS ownership, abuse limits & terminal-state guard                           | `redis-registry.adapter.ts:20-45`, `gateway.ts:456-678`                                             | `AgentV1Ed25519AndRealtime.e2e.test.ts` (`5/5`)                               | **Medium-High** | **VERIFIED** (caveat: `DEF-022` async register race)                                                                                                                                                                        |
| Redis `redis.conf` enforces `NOAUTH`, `noeviction`, `appendonly`, disables dangerous cmds            | `infra/docker/redis/redis.conf`                                                                     | `steps/3335/output.txt` (Redis `8.0.6`, exit `0`)                             | **High**        | **VERIFIED** (Redis 8.0.6 only; Redis 7 blocked)                                                                                                                                                                            |
| Rust workspace passes `fmt`, `clippy -D warnings`, `test --locked` (`88/88`, `1` ignored)            | `apps/agent/crates/**`                                                                              | Fresh live run `steps/3474` (exit `0`, `2026-12-21T09:00:29Z`)                | **High**        | **VERIFIED on Linux**                                                                                                                                                                                                       |
| Windows `#[cfg(windows)]` compiles & runs cleanly                                                    | `monitor.rs`, `service.rs`, `dpapi.rs`, `dispatcher.rs`, `hosts.rs`, `registry.rs`                  | No Windows toolchain/VM locally                                               | **Low**         | **UNVERIFIED / OVERTURNED**: `monitor.rs` had missing `info`/`warn` imports (`DEF-013`, now fixed locally); live VM remains **BLOCKED**                                                                                     |
| Docker build, non-root hygiene & `dumb-init` `SIGTERM`                                               | `apps/backend/Dockerfile`                                                                           | `docker: command not found` (`steps/3476`)                                    | **Low**         | **BLOCKED** (`DEF-001`); Stage 2/4 lockfile only (`task-3336`)                                                                                                                                                              |
| Frontend `typecheck` & Vite production build pass                                                    | `apps/frontend/**`                                                                                  | Fresh live run after `DEF-006` fix (exit `0`, `1.43s`)                        | **High**        | **VERIFIED** (zero automated frontend tests, `DEF-008`)                                                                                                                                                                     |
| "No open locally reproducible P0 security or data-integrity defects remain"                          | Prior report `09_DEFECT_REGISTER_AND_REMEDIATION_PLAN.md:78`                                        | Independent code audit (`VEYONIX-T0B-RG-01`)                                  | **Overturned**  | **QUALIFIED**: `DEF-013` (P0 compile defect, fixed), `DEF-016` (P1 superuser URL in runtime containers), `DEF-018` (P1 no-op email worker), `DEF-019` (P1 in-memory analytics array), `DEF-020` (P1 skipped policy targets) |

### 2. Historical Verification Failures Status

| Failure ID  | Original Error                                              | Current Status                                              | Verification Reference                          |
| ----------- | ----------------------------------------------------------- | ----------------------------------------------------------- | ----------------------------------------------- |
| `FAIL-3224` | `ERR_PNPM_NO_OFFLINE_TARBALL` (`@fastify/cookie@11.0.2`)    | **Resolved** (environment flag change to `--lockfile-only`) | `tasks/task-3336.log` (exit `0`)                |
| `FAIL-3242` | `P2039` / `42501` unscoped `device_commands` insert in test | **Resolved** (`withOrgContext(...)` added to fixture)       | `steps/3254`, `steps/3334` (`5/5` Agent V1 E2E) |
| `FAIL-3249` | `ReferenceError: WebSocketClient is not defined`            | **Resolved** (dynamic `import('ws')` added in test scope)   | `steps/3254`, `steps/3334` (`70/70` E2E)        |

### 3. Gaps Missed by Prior Verification Set

1. **`DEF-013` (P0):** `monitor.rs` Windows-only `info!`/`warn!` imports removed during Linux clippy cleanup (now fixed).
2. **`DEF-014` (P1):** Windows Session 0 Isolation defect in `dispatcher.rs:34-53` (`rundll32.exe user32.dll,LockWorkStation`).
3. **`DEF-015` (P2):** Windows SCM `StopPending` reported after drain instead of before (`service.rs:110-124`).
4. **`DEF-016` (P1):** Superuser `DATABASE_URL` injected into `api` and `worker` containers (`config/index.ts:68`, `docker-compose.yml:122,158`).
5. **`DEF-017` (P1):** Missing `pg.Pool` `error` listener & timeouts (`bootstrap/prisma.ts:161-166`).
6. **`DEF-018` (P1):** BullMQ workers 4–8 are log-only no-op stubs; plaintext verification token queued in Redis (`worker-runtime.ts:465-515`).
7. **`DEF-019` (P1):** `PrismaAnalyticsRepository` is an unbounded in-memory array (`analytics.prisma.repository.ts:8-79`).
8. **`DEF-020` (P1):** `AdminPolicyController.recompilePolicyTargets` skips `SITE`/`GROUP`/`TENANT`, runs N+1 inside tx, writes Redis cache pre-commit (`AdminPolicyController.ts:160-195`).
9. **`DEF-021` (P2):** `ingestTelemetryBatch` performs up to 2,000 sequential SQL round-trips per batch (`AgentApiController.ts:575-624`).
10. **`DEF-022` (P2):** Async Redis registration race & unbounded liveness sweep (`websocket/gateway.ts:238-284,437-454`).
11. **`DEF-023` (P2):** `.github/workflows/ci.yml` missing `permissions:`, `timeout-minutes:`, `concurrency:`, `--locked` Rust flags, and live container `SIGTERM` test.
12. **`DEF-024` (P3):** Production `.unwrap()`/`.expect()` calls in `policy/{compiler,store}.rs` & `websocket/connection.rs`.
13. **Dependency Audit Drift:** Prior Phase 2A report cited 29 prod advisories; fresh `pnpm audit --prod --audit-level=low` reports **32 vulnerabilities (`1 critical`, `21 high`, `10 moderate`)**.

---

## Evidence References

- Prior reports: `docs/engineering/tier-0b-verification-2026-12-21/01..10` (preserved unmodified).
- Fresh logs: `steps/3474/output.txt` (Rust), `steps/3476/output.txt` (backend static + `pnpm audit` + Docker check), `steps/3477/output.txt` (PG 18.6 catalog & dynamic partition check).
- Historical logs: `steps/3224`, `3242`, `3249`, `3254`, `3264`, `3334`, `3335`, `tasks/task-3336.log`.

---

## Relevant Files and Source Locations

- `docs/engineering/tier-0b-verification-2026-12-21/09_DEFECT_REGISTER_AND_REMEDIATION_PLAN.md:78`
- `docs/engineering/tier-0b-verification-2026-12-21/10_TIER_0B_RELEASE_READINESS_AND_SIGN_OFF.md:25-64`
- `apps/agent/crates/enforcement-app/src/monitor.rs:7,41-66`
- `apps/backend/src/workers/worker-runtime.ts:465-515`
- `apps/backend/src/modules/analytics/infrastructure/prisma/analytics.prisma.repository.ts:8-79`
- `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts:160-195`

---

## Commands Executed

```bash
python3 <summarize all 10 tier-0b-verification-2026-12-21 reports>
python3 <parse pnpm audit advisories & sum Rust tests>
pnpm --filter=@veyonix/backend typecheck && pnpm --filter=@veyonix/backend lint && pnpm --filter=@veyonix/backend format:check
pnpm audit --prod --audit-level=low
cargo fmt --all -- --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
```

---

## Results

- **Internal quantitative claims:** 100% consistent with preserved and fresh execution logs.
- **Prior "no open P0/P1 local defects" statement:** Qualified/overturned by `DEF-013` (fixed) and `DEF-014`–`DEF-024`.
- **Prior files modified:** `0` (both `docs/security/tier-0b-remediation-2026-12-13/` and `docs/engineering/tier-0b-verification-2026-12-21/` untouched).

---

## Limitations

- Code coverage percentages were not collected in `task-3334` or this mission.
- `146/146` backend test suite was not redundantly re-run because zero backend files were modified since `task-3334` (`2026-12-21T08:38:50Z`).
- External gates (`DEF-001`, `DEF-002`, `DEF-003`) remain unverifiable on this host.

---

## Recommendations

1. Supersede `09_DEFECT_REGISTER_AND_REMEDIATION_PLAN.md`'s Part B with the reconciled 24-item register (`DEF-001`–`DEF-024`) in Report `10_CI_CD_RELEASE_QUALIFICATION_AND_MASTER_SIGNOFF.md`.
2. Add code-coverage thresholds (`--coverage`) in CI to detect untested paths such as `worker-runtime.ts` stubs and `monitor.rs` Windows branches.

---

## Acceptance Criteria

- [x] All 10 prior Tier 0B verification reports reviewed and cross-referenced.
- [x] Evidence-to-claim matrix produced without inflating confidence levels.
- [x] Historical failures (`FAIL-3224`, `FAIL-3242`, `FAIL-3249`) verified resolved.
- [x] New discrepancies and gaps explicitly documented and assigned defect IDs.
- [x] Deliverable filename reconciliation (Sections 3–10 vs Section 14) documented.
