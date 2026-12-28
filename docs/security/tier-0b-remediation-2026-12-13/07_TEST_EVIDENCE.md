# Tier 0B Remediation — Test Evidence

**Date:** 2026-12-13
**Total Automated Tests Executed & Passing:** **234 / 234** (`0 failed`, `0 skipped` across backend; `1` pre-existing ignored Rust doctest in `veyonix-enforcement`)

---

## 1. Test Execution Summary

| Suite                               | Command                                                                                                     | Environment                                                            | Result                                                                                                                                                   |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prisma Schema Validation            | `pnpm --filter=@veyonix/backend exec prisma validate`                                                       | Node 22.24.0 / Prisma 7.10.1                                           | **PASS** (exit 0)                                                                                                                                        |
| Prisma Migration Deployment         | `pnpm --filter=@veyonix/backend exec prisma migrate deploy && prisma migrate status`                        | Disposable PostgreSQL 18.6 (`127.0.0.1:5439/veyonix_test`)             | **PASS** (8/8 migrations applied, schema up to date)                                                                                                     |
| Backend Typecheck                   | `pnpm --filter=@veyonix/backend typecheck`                                                                  | TypeScript 5.9.3                                                       | **PASS** (0 errors)                                                                                                                                      |
| Backend Lint                        | `pnpm --filter=@veyonix/backend lint`                                                                       | ESLint                                                                 | **PASS** (0 errors)                                                                                                                                      |
| Backend Format Check                | `pnpm --filter=@veyonix/backend format:check`                                                               | Prettier (`--check`)                                                   | **PASS** (0 warnings)                                                                                                                                    |
| Backend Clean Production Build      | `pnpm --filter=@veyonix/backend build` + unresolved `@...` alias grep + Prisma ESM import                   | Node 22.24.0 ESM                                                       | **PASS** (`dist/server.js`, `dist/worker.js`, `PRISMA_ESM_IMPORT_OK`, 0 unresolved aliases)                                                              |
| Backend Unit Tests                  | `pnpm --filter=@veyonix/backend test`                                                                       | Vitest 1.6.1                                                           | **PASS — 9/9 files, 55/55 tests**                                                                                                                        |
| Backend Integration Tests           | `RLS_ENFORCE_RUNTIME_ROLE=true pnpm --filter=@veyonix/backend test:integration`                             | Live PG 18.6 (`veyonix_runtime` + `veyonix_maintenance`)               | **PASS — 3/3 files, 21/21 tests**                                                                                                                        |
| Backend E2E Tests                   | `RLS_ENFORCE_RUNTIME_ROLE=true pnpm --filter=@veyonix/backend test:e2e`                                     | Live PG 18.6 + Redis 8.0.6 (`veyonix_runtime` + `veyonix_maintenance`) | **PASS — 6/6 files, 70/70 tests**                                                                                                                        |
| Frontend Typecheck & Build          | `pnpm --filter=@veyonix/frontend typecheck && pnpm --filter=@veyonix/frontend build`                        | Vite 6.3.5 / TS 5.9.3                                                  | **PASS** (exit 0)                                                                                                                                        |
| Redis Production Config Live Check  | `/usr/bin/redis-server infra/docker/redis/redis.conf --port 6390 --requirepass ...`                         | Disposable Redis 8.0.6                                                 | **PASS** (`NOAUTH`, `noeviction`, `appendonly=yes`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled)                                                               |
| PostgreSQL Role Script Syntax       | `sh -n infra/docker/postgres/02-provision-roles.sh`                                                         | POSIX `sh`                                                             | **PASS** (exit 0)                                                                                                                                        |
| Dockerfile Workspace Lockfile Check | `pnpm install --frozen-lockfile --offline --filter=@veyonix/backend...` (Stage 2 manifest layout in `/tmp`) | pnpm 9.15.9                                                            | **PARTIAL** (`Scope: 5 of 7 workspace projects`, `Lockfile is up to date, resolution step is skipped`; tarball extraction requires online/Docker runner) |
| Rust Format Check                   | `cargo fmt --all -- --check`                                                                                | `rustc 1.100.1` (Linux)                                                | **PASS** (exit 0)                                                                                                                                        |
| Rust Strict Clippy                  | `cargo clippy --workspace --all-targets --locked -- -D warnings`                                            | `rustc 1.100.1` (Linux)                                                | **PASS** (exit 0)                                                                                                                                        |
| Rust Workspace Tests                | `cargo test --workspace --locked`                                                                           | `rustc 1.100.1` (Linux)                                                | **PASS — 88/88 unit tests** (0 failed, 1 pre-existing ignored doctest)                                                                                   |

---

## 2. Backend E2E & Integration Breakdown

### Integration Suite (`21/21` passed)

- `tests/integration/security/PostgresRlsIsolation.test.ts` (`10/10`) — includes new `IRA-001 Tier 0B` test covering all 6 child partitions, future partition DDL event trigger, 15 `veyonix_*` functions, `veyonix_resolve_policy_scope` deletion, `audit_logs` privilege revocation, and `veyonix_maintenance` vs `veyonix_runtime` bounded cleanup.
- `tests/integration/identity/PrismaSessionRepository.test.ts` (passed)
- `tests/integration/identity/PrismaUserRepository.test.ts` (passed)

### E2E Suite (`70/70` passed under live `veyonix_runtime` + `veyonix_maintenance`)

- `tests/e2e/security/Phase1Security.e2e.test.ts`: **21/21**
- `tests/e2e/platform/Fastify5Compatibility.e2e.test.ts`: **26/26**
- `tests/e2e/identity/Auth.e2e.test.ts`: **12/12** (+3 new `IRA-009` security tests)
- `tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`: **5/5** (+1 comprehensive `IRA-007` multi-node Lua ownership, `CANCELLED` REST/WS/worker guard, malformed-frame & frame-flood abuse test)
- `tests/e2e/platform/WorkerAndObservability.e2e.test.ts`: **4/4** (including live `CLEANUP` worker via `veyonix_maintenance`)
- `tests/e2e/platform/CompiledServerLifecycle.e2e.test.ts`: **2/2**

### Unit Suite (`55/55` passed)

- `tests/unit/platform/Phase2APlatformHardening.test.ts`: **15/15** (+1 `IRA-008` production/staging dev-credential rejection test)
- `tests/unit/identity/RegisterUser.usecase.test.ts`: **5/5** (hardened for zero-session unverified registration)
- `tests/unit/identity/LoginUser.usecase.test.ts`: **6/6**
- `tests/unit/organizations/InviteUser.usecase.test.ts`: **10/10**
- `tests/unit/organizations/CreateOrganization.usecase.test.ts`: **6/6**
- `tests/unit/policies/GetDevicePolicyUseCase.test.ts`: **4/4**
- `tests/unit/policies/PolicyCompilerService.test.ts`: **3/3**
- `tests/unit/devices/AuthenticateDevice.usecase.test.ts`: **3/3**
- `tests/unit/devices/EnrollDevice.usecase.test.ts`: **3/3**

---

## 3. Unverified External Targets (Honest Disclosure)

The following could **not** be executed on this local Linux host and remain gated on CI / staging:

1. `docker build -f apps/backend/Dockerfile .` and container boot / `dumb-init` SIGTERM behavior (Docker is not installed locally).
2. Exact PostgreSQL `17` (`postgres:17-alpine`) and Redis `7` (`redis:7-alpine`) verification (local tests ran on PostgreSQL `18.6` and Redis `8.0.6`).
3. Windows compilation (`cargo test --workspace` / `cargo clippy --workspace --all-targets -- -D warnings` on `windows-latest`) and live Windows SCM + DPAPI + NTFS DACL runtime testing on a Windows host under `NT AUTHORITY\SYSTEM`.
