# 02 — Cross-Workstream Test Evidence Report

**Document title:** Veyonix Tier 0B — Cross-Workstream Test Evidence Report
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Complete per-suite test inventory, execution metrics, historical task reconciliation (`task-3224`, `task-3242`, `task-3249`, `task-3254`, `task-3264`), fresh 2026-12-21 re-verification (`task-3334`, `task-3335`, `task-3336`), and formal Evidence & Reproducibility Index mapping every key conclusion to its exact command, exit code, task ID, commit, and verification status.

---

## Evidence References

- Historical preserved logs: `steps/3224/output.txt`, `steps/3242/output.txt`, `steps/3249/output.txt`, `steps/3254/output.txt` (`tasks/task-3254.log`), `steps/3264/output.txt`.
- Fresh 2026-12-21 logs: `steps/3334/output.txt`, `steps/3335/output.txt`, `tasks/task-3336.log`.
- Repository baseline commit: `b7adc887ecc87611b4efaf32596fd13c556bfd57` on branch `feat/hardening-and-roadmap` (with local uncommitted Tier 0 + Tier 0B working tree).
- Exact local binaries: Node.js `22.24.0`, pnpm `9.15.9`, PostgreSQL `18.6`, Redis `8.0.6`, `rustc 1.100.1`, `cargo 1.100.1`, Vite `6.3.5`.

---

## Findings

### 1. Historical Task Sequence Reconciliation (2026-12-13)

| Task ID     | Exit | Duration | Timestamp (UTC)        | Backend Tests                          | Outcome                                                                                                      |
| ----------- | ---: | -------: | ---------------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `task-3224` |  `1` |    `22s` | `2026-12-13T18:21:55Z` | Unit `55/55`                           | Static/build/unit passed; Stage 2 `--offline` failed on missing cached tarball `@fastify/cookie@11.0.2`.     |
| `task-3242` |  `1` |    `39s` | `2026-12-13T18:25:11Z` | Unit `55/55`, Int `21/21`, E2E `69/70` | Failed in `AgentV1Ed25519AndRealtime.e2e.test.ts:667` (`42501` RLS block — missing `withOrgContext`).        |
| `task-3249` |  `1` |    `38s` | `2026-12-13T18:26:26Z` | Unit `55/55`, Int `21/21`, E2E `69/70` | Failed in `AgentV1Ed25519AndRealtime.e2e.test.ts:711` (`ReferenceError: WebSocketClient is not defined`).    |
| `task-3254` |  `0` |    `45s` | `2026-12-13T18:27:36Z` | Unit `55/55`, Int `21/21`, E2E `70/70` | Full suite passed + frontend typecheck/build (`=== FULL_CROSS_WORKSTREAM_VERIFICATION_PASSED ===`).          |
| `task-3264` |  `0` |        — | `2026-12-13T18:28:06Z` | Rust `88/88` (`1` ignored)             | `cargo clippy --workspace --all-targets --locked -- -D warnings` & `cargo test --workspace --locked` passed. |

### 2. Fresh 2026-12-21 Backend Per-File Test Inventory (`task-3334` — Exit `0`, `51s`)

#### Unit Tests — `9/9` files, `55/55` passed (`0` failed, `0` skipped, `1.55s`)

| Test File                                                     | Passed |
| ------------------------------------------------------------- | -----: |
| `tests/unit/devices/AuthenticateDevice.usecase.test.ts`       |    `3` |
| `tests/unit/devices/EnrollDevice.usecase.test.ts`             |    `3` |
| `tests/unit/identity/LoginUser.usecase.test.ts`               |    `6` |
| `tests/unit/identity/RegisterUser.usecase.test.ts`            |    `5` |
| `tests/unit/organizations/CreateOrganization.usecase.test.ts` |    `6` |
| `tests/unit/organizations/InviteUser.usecase.test.ts`         |   `10` |
| `tests/unit/platform/Phase2APlatformHardening.test.ts`        |   `15` |
| `tests/unit/policies/GetDevicePolicyUseCase.test.ts`          |    `4` |
| `tests/unit/policies/PolicyCompilerService.test.ts`           |    `3` |

#### Integration Tests — `3/3` files, `21/21` passed (`0` failed, `0` skipped, `5.80s`, `RLS_ENFORCE_RUNTIME_ROLE=true`)

| Test File                                                    | Passed |
| ------------------------------------------------------------ | -----: |
| `tests/integration/identity/PrismaSessionRepository.test.ts` |    `5` |
| `tests/integration/identity/PrismaUserRepository.test.ts`    |    `6` |
| `tests/integration/security/PostgresRlsIsolation.test.ts`    |   `10` |

#### E2E Tests — `6/6` files, `70/70` passed (`0` failed, `0` skipped, `13.12s`, `RLS_ENFORCE_RUNTIME_ROLE=true`)

| Test File                                                | Passed | Duration |
| -------------------------------------------------------- | -----: | -------: |
| `tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`  |    `5` | `1135ms` |
| `tests/e2e/identity/Auth.e2e.test.ts`                    |   `12` |  `692ms` |
| `tests/e2e/platform/CompiledServerLifecycle.e2e.test.ts` |    `2` | `2001ms` |
| `tests/e2e/platform/Fastify5Compatibility.e2e.test.ts`   |   `26` |  `798ms` |
| `tests/e2e/platform/WorkerAndObservability.e2e.test.ts`  |    `4` | `1296ms` |
| `tests/e2e/security/Phase1Security.e2e.test.ts`          |   `21` | `2047ms` |

**Backend Total:** `18/18` files, **`146/146` passed, `0` failed, `0` skipped**. Note: Code coverage percentages were **not** collected in this run (no `--coverage` run requested/executed).

### 3. Fresh 2026-12-21 Rust Workspace Inventory (`task-3335` — Exit `0`)

| Crate                                   | Unit Passed |  Failed |           Ignored |
| --------------------------------------- | ----------: | ------: | ----------------: |
| `veyonix-agent`                         |         `7` |     `0` |               `0` |
| `veyonix-commands`                      |         `1` |     `0` |               `0` |
| `veyonix-config`                        |         `1` |     `0` |               `0` |
| `veyonix-core`                          |         `0` |     `0` |               `0` |
| `veyonix-crypto`                        |        `11` |     `0` |               `0` |
| `veyonix-enforcement` (doctest ignored) |         `0` |     `0` |     `1` (doctest) |
| `veyonix-enforcement-app`               |         `0` |     `0` |               `0` |
| `veyonix-enforcement-focus`             |        `23` |     `0` |               `0` |
| `veyonix-enforcement-usb`               |        `11` |     `0` |               `0` |
| `veyonix-enforcement-website`           |         `5` |     `0` |               `0` |
| `veyonix-heartbeat`                     |         `0` |     `0` |               `0` |
| `veyonix-logging`                       |         `0` |     `0` |               `0` |
| `veyonix-network`                       |         `0` |     `0` |               `0` |
| `veyonix-policy`                        |        `23` |     `0` |               `0` |
| `veyonix-scheduler`                     |         `0` |     `0` |               `0` |
| `veyonix-storage`                       |         `3` |     `0` |               `0` |
| `veyonix-telemetry`                     |         `1` |     `0` |               `0` |
| `veyonix-websocket`                     |         `2` |     `0` |               `0` |
| **Total**                               |    **`88`** | **`0`** | **`1` (doctest)** |

### 4. Evidence & Reproducibility Index

| Conclusion / Control                                                             | Task ID     | Command (abbreviated)                                               | Exit | Suite / Artifact | Source File(s)                     | Commit       | Timestamp (UTC)        | Status                                            |
| -------------------------------------------------------------------------------- | ----------- | ------------------------------------------------------------------- | ---: | ---------------- | ---------------------------------- | ------------ | ---------------------- | ------------------------------------------------- |
| All 8 Prisma migrations deploy cleanly from empty PG 18.6 DB                     | `task-3334` | `prisma validate && prisma migrate deploy && prisma migrate status` |  `0` | Prisma CLI       | `apps/backend/prisma/migrations/*` | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| Backend typecheck, lint, format, clean ESM build, zero `@...` aliases            | `task-3334` | `typecheck && lint && format:check && build && grep && import()`    |  `0` | Backend Build    | `apps/backend/src/**`, `dist/`     | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| Unit tests (incl. `IRA-008` credential guard & `IRA-009` register)               | `task-3334` | `pnpm --filter=@veyonix/backend test`                               |  `0` | Vitest (`55/55`) | `apps/backend/tests/unit/**`       | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| Live PG 18.6 RLS, 6 partitions, event trigger, 15 fn ACLs, `veyonix_maintenance` | `task-3334` | `RLS_ENFORCE_RUNTIME_ROLE=true ... test:integration`                |  `0` | Vitest (`21/21`) | `PostgresRlsIsolation.test.ts`     | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| Full E2E (`IRA-007`, `IRA-009`, Fastify 5, worker, TCP/SIGTERM)                  | `task-3334` | `RLS_ENFORCE_RUNTIME_ROLE=true ... test:e2e`                        |  `0` | Vitest (`70/70`) | `apps/backend/tests/e2e/**`        | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| `task-3254` historical pass confirmed                                            | `task-3254` | Full cross-workstream verification script                           |  `0` | `146/146` + FE   | `steps/3254/output.txt`            | `b7adc88`+WT | `2026-12-13T18:27:36Z` | **Verified**                                      |
| Frontend typecheck & production Vite bundle                                      | `task-3334` | `pnpm --filter=@veyonix/frontend typecheck && build`                |  `0` | Vite `6.3.5`     | `apps/frontend/src/**`             | `b7adc88`+WT | `2026-12-21T08:38:50Z` | **Verified**                                      |
| `redis.conf` enforces `NOAUTH`, `noeviction`, AOF, disables dangerous cmds       | `task-3335` | `redis-server redis.conf --requirepass ...`                         |  `0` | Redis `8.0.6`    | `infra/docker/redis/redis.conf`    | `b7adc88`+WT | `2026-12-21T08:38:12Z` | **Verified**                                      |
| Role init shell script syntax valid                                              | `task-3335` | `sh -n infra/docker/postgres/02-provision-roles.sh`                 |  `0` | POSIX `sh`       | `02-provision-roles.sh`            | `b7adc88`+WT | `2026-12-21T08:38:12Z` | **Verified**                                      |
| Rust fmt, strict clippy (`-D warnings`), workspace unit tests                    | `task-3335` | `cargo fmt --check && cargo clippy --locked && cargo test --locked` |  `0` | Cargo (`88/88`)  | `apps/agent/crates/**`             | `b7adc88`+WT | `2026-12-21T08:38:12Z` | **Verified**                                      |
| Dockerfile Stage 2/4 workspace lockfile consistency                              | `task-3336` | `pnpm install [--prod] --frozen-lockfile --lockfile-only`           |  `0` | pnpm `9.15.9`    | `apps/backend/Dockerfile`          | `b7adc88`+WT | `2026-12-21T08:38:27Z` | **Verified**                                      |
| Frontend automated unit/component/E2E tests                                      | —           | None configured in `apps/frontend/package.json`                     |    — | —                | `apps/frontend/package.json`       | `b7adc88`+WT | `2026-12-21`           | **Not executed**                                  |
| Backend code coverage report                                                     | —           | `--coverage` not executed in Tier 0B verification                   |    — | —                | —                                  | `b7adc88`+WT | `2026-12-21`           | **Not executed**                                  |
| Real `docker build` & `dumb-init` SIGTERM container test                         | —           | `docker` CLI/daemon not installed locally                           |    — | —                | `apps/backend/Dockerfile`          | `b7adc88`+WT | `2026-12-21`           | **Blocked by infrastructure**                     |
| PostgreSQL 17 & Redis 7 exact-version verification                               | —           | Local host runs PG `18.6` & Redis `8.0.6`                           |    — | —                | `.github/workflows/ci.yml`         | `b7adc88`+WT | `2026-12-21`           | **Blocked by infrastructure**                     |
| Windows `#[cfg(windows)]` compile & live SCM/DPAPI/NTFS test                     | —           | Linux `x86_64` host; no Windows target/VM                           |    — | —                | `service.rs`, `dpapi.rs`           | `b7adc88`+WT | `2026-12-21`           | **Blocked by infrastructure**                     |
| Historical `task-3224` offline install                                           | `task-3224` | `pnpm install --frozen-lockfile --offline`                          |  `1` | pnpm             | `steps/3224/output.txt`            | `b7adc88`+WT | `2026-12-13T18:21:55Z` | **Failed** (superseded by `task-3336`)            |
| Historical `task-3242` unscoped test fixture                                     | `task-3242` | `test:e2e`                                                          |  `1` | E2E (`69/70`)    | `AgentV1...test.ts:667`            | `b7adc88`+WT | `2026-12-13T18:25:11Z` | **Failed** (fixed & passed in `task-3254`/`3334`) |
| Historical `task-3249` missing `ws` import                                       | `task-3249` | `test:e2e`                                                          |  `1` | E2E (`69/70`)    | `AgentV1...test.ts:711`            | `b7adc88`+WT | `2026-12-13T18:26:26Z` | **Failed** (fixed & passed in `task-3254`/`3334`) |

---

## Conclusion

Every locally runnable test suite passed cleanly and reproducibly on 2026-12-21 (`234/234` unit/integration/E2E tests passed, `0` failed, `0` backend skipped, `1` pre-existing ignored Rust doctest). No test assertions were weakened or skipped. External CI/Windows targets remain clearly classified as **Blocked by infrastructure**.

---

## Outstanding Actions

1. Execute `.github/workflows/ci.yml` on GitHub Actions to close the three **Blocked by infrastructure** rows (`docker`, PG 17 / Redis 7, `windows-latest`).
2. Add frontend Vitest/Playwright smoke tests and optionally collect backend `--coverage` metrics in CI.
