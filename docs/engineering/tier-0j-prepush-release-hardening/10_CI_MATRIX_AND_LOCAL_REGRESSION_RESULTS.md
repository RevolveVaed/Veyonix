# 10 — CI Matrix & Local Regression Verification Results (Workstreams G & I)

**Mission ID:** `VEYONIX-T0J-PREPUSH-RELEASE-HARDENING`  
**Verified Working Tree Base:** `feat/hardening-and-roadmap` @ `e91e83d` + `14` uncommitted Tier 0J engineering files  
**Verification Timestamp (UTC):** `2026-12-25T07:12:17Z`

---

## 1. Authoritative Local Post-Hardening Test & Build Matrix

| Check / Test Suite                                        | Exact Command                                                                                   | Execution Ref | Exit Code |         Files |  Passed | Failed | Ignored | Status     |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ------------- | --------: | ------------: | ------: | -----: | ------: | ---------- |
| Frozen lockfile install                                   | `pnpm install --frozen-lockfile`                                                                | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Prisma schema syntax                                      | `pnpm --filter=@veyonix/backend exec prisma validate`                                           | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Workspace typecheck                                       | `pnpm -r typecheck`                                                                             | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Workspace lint                                            | `pnpm -r lint`                                                                                  | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Backend format check                                      | `pnpm --filter=@veyonix/backend format:check`                                                   | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Workspace production build                                | `pnpm -r build`                                                                                 | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Production dependency audit                               | `pnpm audit --prod --audit-level=high` (`0` crit/high, `3` moderate)                            | `task-4852`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| **Frontend Runtime Tests**                                | `pnpm --filter=@veyonix/frontend test:runtime`                                                  | `task-4852`   |       `0` |             1 |  **12** |      0 |       0 | **`PASS`** |
| **Backend Unit Tests**                                    | `pnpm --filter=@veyonix/backend test`                                                           | `task-4852`   |       `0` |            13 |  **85** |      0 |       0 | **`PASS`** |
| Disposable PG `18.6` + Redis `8.0.6` (`12/12` migrations) | `prisma migrate deploy` + `veyonix_verify_telemetry_partitions() = 0`                           | `task-4853`   |       `0` | 12 migrations |       — |      — |       — | **`PASS`** |
| **Backend Integration Tests**                             | `pnpm --filter=@veyonix/backend test:integration` (`RLS_ENFORCE_RUNTIME_ROLE=true`)             | `task-4853`   |       `0` |             3 |  **23** |      0 |       0 | **`PASS`** |
| **Backend E2E Tests**                                     | `pnpm --filter=@veyonix/backend test:e2e` (`RLS_ENFORCE_RUNTIME_ROLE=true`)                     | `task-4853`   |       `0` |             9 |  **78** |      0 |       0 | **`PASS`** |
| Rust formatting check                                     | `cargo fmt --all -- --check`                                                                    | `step-4856`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| **Rust Workspace Tests (`--locked`)**                     | `cargo test --workspace --locked` (`+9` new Tier 0J Ed25519/envelope/CLI tests)                 | `step-4856`   |       `0` |    37 targets | **118** |      0 |   **1** | **`PASS`** |
| Rust Linux strict Clippy                                  | `cargo clippy --workspace --all-targets --locked -- -D warnings`                                | `step-4856`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Rust Windows GNU strict Clippy                            | `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` | `step-4856`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Live `veyonix-release-signer` CLI smoke test              | `keygen-dev` → `sign` (`SIGNED_AND_SELF_VERIFIED`) → `verify` (`VERIFIED`)                      | `step-4856`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| Static CI YAML / `bash -n` / Compose / WiX / PS1 checks   | Python static validator across `.github/workflows/ci.yml`, Compose files, `.wxs`, `.ps1`        | `step-4856`   |       `0` |             — |       — |      — |       — | **`PASS`** |
| **AGGREGATE AUTOMATED TESTS**                             | **Tier 0J local verification**                                                                  | —             |   **`0`** |             — | **316** |  **0** |   **1** | **`PASS`** |

---

## 2. Explicit Scope Boundaries Preserved

- The `1` ignored Rust test remains `crates/enforcement/src/engine.rs - engine::EnforcementEngine (line 13)` (`rust,ignore` doc example), NOT counted as passed. Windows-only `#[cfg(windows)]` DPAPI tests are not compiled/executed on Linux (`EXT-04` remains `BLOCKED`).
- Live database tests ran on disposable **PostgreSQL `18.6`** and authenticated **Redis `8.0.6`** (torn down cleanly via `trap EXIT`). PostgreSQL `17` / Redis `7` (`EXT-02`), Docker Engine (`EXT-01`), GitHub Actions (`EXT-03`), and native Windows MSI compilation/execution (`EXT-04`/`EXT-05`) remain unexecuted externally.
- Backend `dist/server.js` (`56ead571...`), `dist/worker.js` (`559fe8ce...`), frontend `dist/index.html` (`52459b4d...`), `dist/assets/index-CO4TxkcS.js` (`9614e168...`), and `apps/agent/Cargo.lock` (`3eb99a5c...`) digests remained byte-identical across Tier 0J.
