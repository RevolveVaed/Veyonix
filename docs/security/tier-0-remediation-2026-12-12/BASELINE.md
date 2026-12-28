# VEYONIX — TIER 0 REMEDIATION BASELINE REPORT

**Reference Sprint:** Tier 0 Critical Remediation Sprint (`VEYONIX-IRA-001`)  
**Timestamp:** `2026-12-12T22:50:00+05:30`  
**Repository:** `/home/vaed/Desktop/Veyonix/Veyonix-`

---

## 1. Git State & Branch Ancestry

- **Current Branch:** `feat/hardening-and-roadmap`
- **Current `HEAD`:** `b7adc887ecc87611b4efaf32596fd13c556bfd57` (`b7adc88`)
- **Local `main`:** `43d011b14243550f08dff9e78a3cd767947a2465` (`43d011b`)
- **Phase 2A Freeze (`phase-2a/fastify-5-migration`):** `11627238d982dc357b678ce7c121c86aecbf35b9` (`1162723`)
- **`origin/main`:** `fa43479` (`Merge pull request #1 from Vaedshukla/fix/registration-api-integration-4781129911573385746`)
- **`origin/fix/registration-api-integration-4781129911573385746`:** `3676209`

### Divergence Checks (`git rev-list --left-right --count`)

- `origin/main...HEAD`: `0` behind, `12` ahead (`HEAD` contains all commits in `origin/main`; `origin/main` has zero commits absent from `HEAD`)
- `main...HEAD`: `0` behind, `10` ahead
- `phase-2a/fastify-5-migration...HEAD`: `0` behind, `8` ahead

### Working Tree, Untracked Files & Stashes

- `git status --short`: `?? docs/engineering/release-readiness/` (containing `VEYONIX_INDEPENDENT_RELEASE_AUDIT.md`, created by `VEYONIX-IRA-001`)
- Tracked modifications: `0`
- Staged changes: `0`
- Stashes (`git stash list`): None (`0`)

---

## 2. Exact Environment & Toolchain Versions

| Component                        | Version / State                                        | Availability / Limitation                                                   |
| :------------------------------- | :----------------------------------------------------- | :-------------------------------------------------------------------------- |
| **Node.js**                      | `v22.24.0` (`/home/vaed/.local/bin/node`)              | Available                                                                   |
| **pnpm**                         | `9.15.9` (`/home/vaed/.local/bin/pnpm`)                | Available                                                                   |
| **Cargo / rustc**                | `1.100.1` (`/home/vaed/.cargo/bin/`)                   | Available (`x86_64-unknown-linux-gnu` target only; no Windows cross-target) |
| **PostgreSQL (disposable test)** | `18.6 (Debian 18.6-3)` (`127.0.0.1:5439/veyonix_test`) | Disposable test cluster only (not PG 17)                                    |
| **Redis (disposable test)**      | `8.0.6` (`127.0.0.1:6389`)                             | Disposable test instance only (not Redis 7)                                 |
| **Docker**                       | Not installed (`which docker` empty)                   | Docker builds & containers cannot run locally                               |
| **Windows Host Runtime**         | Linux host (`x86_64-unknown-linux-gnu`)                | Live Windows DPAPI / SCM / ACL execution unavailable locally                |

---

## 3. Initial Baseline Verification State (`HEAD = b7adc88`)

Executed against disposable PostgreSQL 18.6 (`127.0.0.1:5439/veyonix_test`) and Redis 8.0.6 (`127.0.0.1:6389`):

- `pnpm --filter=@veyonix/backend typecheck` (`tsc --noEmit`): exit `0`
- `pnpm --filter=@veyonix/backend lint` (`eslint src --ext .ts`): exit `0`
- `pnpm --filter=@veyonix/backend test` (`vitest run`): **51 / 51 passed** across 9 files (0 failed, 0 skipped)
- `pnpm --filter=@veyonix/backend test:integration`: **18 / 18 passed** across 3 files (0 failed, 0 skipped)
- `pnpm --filter=@veyonix/backend test:e2e`: **64 / 64 passed** across 6 files (0 failed, 0 skipped)
- `pnpm --filter=@veyonix/frontend typecheck` (`tsc --noEmit`): exit `0`
- `cargo test --workspace` (`apps/agent`): **74 passed**, `0 failed`, `1 ignored` doc-test (`veyonix_enforcement`)

---

## 4. Baseline Discrepancies & Safety Confirmation

1. Audit report artifact `docs/engineering/release-readiness/VEYONIX_INDEPENDENT_RELEASE_AUDIT.md` exists as the sole untracked entry on disk and will be preserved untouched.
2. `docker` is absent and no Windows toolchain/host is present; therefore Docker build/runtime (`G6`, `G7`), PostgreSQL 17 / Redis 7 (`G10`), and Windows runtime (`G2`, `G12`) gates will be tracked explicitly as `IMPLEMENTED_NOT_VERIFIED` or `BLOCKED` where local execution is impossible.
3. No commits, pushes, merges, rebases, or destructive database operations will be executed; all DB tests strictly target `veyonix_test` protected by `assertSafeTestDatabaseUrl()`.
