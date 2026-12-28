# 09 — Defect Register and Remediation Plan

**Document title:** Veyonix Tier 0B — Defect Register and Remediation Plan
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Complete failure analysis of historical verification failures (`task-3224`, `task-3242`, `task-3249`) plus prioritized register (P0/P1/P2/P3) of all open blockers, operational caveats, frontend defects, and technical debt with root causes, owners, dependencies, and closure criteria.

---

## Evidence References

- Historical failure logs: `steps/3224/output.txt`, `steps/3242/output.txt`, `steps/3249/output.txt`.
- Passing verification logs: `steps/3254/output.txt`, `steps/3264/output.txt`, `steps/3334/output.txt`, `steps/3335/output.txt`, `tasks/task-3336.log`.
- Source files inspected across backend, frontend, infra, CI, and Rust agent crates.

---

## Findings

### Part A — Failure Analysis of Historical Verification Runs (All Resolved & Re-Verified)

#### FAIL-3224 — pnpm Offline Tarball Cache Miss During Dockerfile Stage 2 Simulation

- **Severity:** P3 (local verification environment limitation; no product defect)
- **Exact command:** `cd /tmp/veyonix-dockerfile-sim/stage2 && pnpm install --frozen-lockfile --offline --filter=@veyonix/backend...`
- **Error message:** `ERR_PNPM_NO_OFFLINE_TARBALL A package is missing from the store but cannot download it in offline mode. The missing package may be downloaded from https://registry.npmjs.org/@fastify/cookie/-/cookie-11.0.2.tgz.`
- **Root cause:** Host local pnpm store lacked the cached tarball for `@fastify/cookie@11.0.2` when invoked with `--offline`. Note lockfile validation itself passed (`Scope: 5 of 7 workspace projects`, `Lockfile is up to date, resolution step is skipped`).
- **Affected subsystem:** Local Dockerfile dependency simulation (Workstream C / `IRA-008`).
- **Security implications:** None.
- **Reproducibility:** Deterministic under `--offline` without pre-warmed store.
- **Remediation implemented:** Switched local non-Docker lockfile check to `--frozen-lockfile --lockfile-only` (full network install runs in Docker Buildx CI).
- **Post-fix evidence:** `task-3336` exited `0` (`Scope: 5 of 7 workspace projects`, Stage 2 `415ms`, Stage 4 `379ms`).

#### FAIL-3242 — Unscoped `device_commands` Fixture Rejected by Live PostgreSQL RLS

- **Severity:** P2 (test-fixture defect — confirmed real P0 security control working)
- **Exact command:** `RLS_ENFORCE_RUNTIME_ROLE=true pnpm --filter=@veyonix/backend test:e2e` (`AgentV1Ed25519AndRealtime.e2e.test.ts:667`)
- **Error message:** `PrismaClientKnownRequestError` (`code: 'P2039'`, PG `SQLSTATE 42501`): `new row violates row-level security policy for table "device_commands"`
- **Root cause:** Newly written `IRA-007` E2E test called `prisma.deviceCommand.create(...)` directly without wrapping in `withOrgContext(...)` while connected as least-privilege `veyonix_runtime`.
- **Affected subsystem:** Backend E2E test fixture (`AgentV1Ed25519AndRealtime.e2e.test.ts`).
- **Security implications:** Positive signal — proved database-layer RLS fails closed against unscoped writes even within backend process code.
- **Reproducibility:** 100% deterministic under `veyonix_runtime`.
- **Remediation implemented:** Wrapped fixture creation and verification queries inside `withOrgContext(prisma, { tenantId: orgTenantId, organizationId: orgId }, ...)` after resolving `orgTenantId` via `resolveOrganizationTenantId(prisma, orgId)`.
- **Post-fix evidence:** `task-3254` & `task-3334` passed (`AgentV1Ed25519AndRealtime.e2e.test.ts` `5/5`).

#### FAIL-3249 — Out-of-Scope `WebSocketClient` Dynamic Import in `IRA-007` Test

- **Severity:** P3 (test scoping error)
- **Exact command:** `RLS_ENFORCE_RUNTIME_ROLE=true pnpm --filter=@veyonix/backend test:e2e` (`AgentV1Ed25519AndRealtime.e2e.test.ts:711`)
- **Error message:** `ReferenceError: WebSocketClient is not defined`
- **Root cause:** `const { default: WebSocketClient } = await import('ws');` was scoped inside the previous `it(...)` block (line `435`), not the new `IRA-007` test block.
- **Affected subsystem:** Backend E2E test (`AgentV1Ed25519AndRealtime.e2e.test.ts`).
- **Security implications:** None.
- **Reproducibility:** 100% deterministic.
- **Remediation implemented:** Added `const { default: WebSocketClient } = await import('ws');` at line `711` inside the `IRA-007` test case.
- **Post-fix evidence:** `task-3254` (`2026-12-13`) and `task-3334` (`2026-12-21`) both passed (`70/70` E2E tests, `exit 0`).

---

### Part B — Open Defect & Blocker Register

| ID          | Sev    | Defect / Blocker                                                                                              | Root Cause / Subsystem                                                         | Owner / Workstream                                   | Dependencies                            | Closure Criteria                                                                                                 | Status                      |
| ----------- | ------ | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | ---------------------------------------------------- | --------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | --------------------------- |
| **DEF-001** | **P0** | Docker image build, hygiene & `dumb-init` SIGTERM unverified                                                  | No Docker CLI/daemon installed locally (`apps/backend/Dockerfile`)             | DevSecOps / Workstream C (`IRA-008`)                 | Git commit + review branch push         | `.github/workflows/ci.yml` `docker` job green + container `SIGTERM` exit `0` smoke test                          | **Open (Blocked by infra)** |
| **DEF-002** | **P0** | Exact PostgreSQL `17` & Redis `7` runtime parity unverified                                                   | Local host has PG `18.6` & Redis `8.0.6`                                       | Backend / QA / Workstreams A–D                       | Git commit + review branch push         | `.github/workflows/ci.yml` `integration-tests` job green on `postgres:17-alpine` + `redis:7-alpine`              | **Open (Blocked by infra)** |
| **DEF-003** | **P0** | Windows `#[cfg(windows)]` compile & live SCM/DPAPI/NTFS unverified                                            | Linux `x86_64` host (`service.rs`, `dpapi.rs`)                                 | Endpoint Agent / Workstream E (`IRA-006`, `IRA-003`) | `windows-latest` CI + Windows VM        | `windows-latest` clippy/test green + live VM `NT AUTHORITY\SYSTEM` SCM, DPAPI isolation & DACL tamper tests pass | **Open (Blocked by infra)** |
| **DEF-004** | **P1** | Managed PostgreSQL may skip automatic partition DDL event trigger                                             | Non-superuser managed DB roles cannot run `CREATE EVENT TRIGGER`               | Database Ops / Workstream A (`IRA-001`)              | Future partition scheduler/runbook      | Automated partition job & operator runbook explicitly call `SELECT veyonix_harden_telemetry_partitions();`       | **Open**                    |
| **DEF-005** | **P2** | `Register.tsx` UX lacks email-verification prompt & `/verify-email` page                                      | Post-`IRA-009` contract change requires verification before login              | Frontend                                             | None                                    | Updated registration message + `/verify-email` route calling `POST /api/v1/auth/verify-email`                    | **Open**                    |
| **DEF-006** | **P2** | `apps/frontend/src/services/api.ts:37-49` stale `AuthResponse` type for `registerUser()`                      | Backend now returns `RegisterResultDto` (`accessToken: null`, `session: null`) | Frontend                                             | None                                    | Type `registerUser()` to match `RegisterResultDto`                                                               | **Open**                    |
| **DEF-007** | **P2** | 5 frontend admin pages (`Policies`, `Agents`, `AgentDetail`, `Reports`, `Settings`) use mock data / `alert()` | Incomplete UI-to-API wiring                                                    | Frontend                                             | Backend API coverage audit              | All admin pages read/mutate real backend APIs with proper error/empty/loading states                             | **Open**                    |
| **DEF-008** | **P2** | Zero automated frontend tests (unit/component/E2E)                                                            | No `test` or `lint` script in `apps/frontend/package.json`                     | Frontend / QA                                        | None                                    | Add Vitest/Playwright smoke suite & ESLint check in CI                                                           | **Open**                    |
| **DEF-009** | **P3** | Unauthenticated `/student` route shows mock data & `"Project Alpha"` branding                                 | Legacy prototype route in `App.tsx`                                            | Frontend                                             | Product decision                        | Gate behind `ProtectedRoute` or remove; update branding to Veyonix                                               | **Open**                    |
| **DEF-010** | **P3** | Frontend stores `accessToken` in `localStorage`                                                               | XSS exposure trade-off in `core/api/client.ts`                                 | Frontend / Security                                  | None                                    | Move `accessToken` to memory + hydrate via `HttpOnly` refresh cookie                                             | **Open**                    |
| **DEF-011** | **P3** | `@typescript-eslint` warning on TypeScript `5.9.3` (`<5.6.0` supported)                                       | DevDependency version skew                                                     | Backend Tooling                                      | Compatible ESLint 9 / TS-ESLint upgrade | Zero parser version warnings in `pnpm --filter=@veyonix/backend lint`                                            | **Open**                    |
| **DEF-012** | **P3** | Unused workspace dependency warnings in `apps/agent/Cargo.toml`                                               | Cargo workspace lint defaults                                                  | Endpoint Agent                                       | None                                    | Audit/trim unused `[workspace.dependencies]` entries (non-breaking)                                              | **Open**                    |

---

## Conclusion

All three historical verification failures (`FAIL-3224`, `FAIL-3242`, `FAIL-3249`) are completely resolved with fresh passing evidence. **Three P0 external verification blockers (`DEF-001`–`DEF-003`)** remain open solely because Docker, PostgreSQL 17, Redis 7, and Windows runtime are absent locally. No open locally reproducible P0 security or data-integrity defects remain in Tier 0B scope.

---

## Outstanding Actions

1. Close `DEF-001`, `DEF-002`, and `DEF-003` via GitHub Actions CI and Windows VM validation.
2. Address `DEF-004` in deployment runbooks and partition automation prior to production DB rollout.
3. Schedule `DEF-005`–`DEF-008` in the next frontend stabilization milestone and `DEF-009`–`DEF-012` as hardening/tech-debt follow-ups.
