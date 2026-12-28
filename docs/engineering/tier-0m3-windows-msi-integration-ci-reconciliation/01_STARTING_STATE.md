# Tier 0M.3 — Starting Repository & Environment State

**Mission ID:** `VEYONIX-T0M3` — Windows MSI Inspection & Integration CI Reconciliation
**Repository:** `/home/vaed/Desktop/Veyonix/Veyonix-`
**Captured (UTC):** `2026-12-27T06:48Z`

---

## 1. Git Baseline (Verified Read-Only Before Any Modification)

- **Branch:** `feat/hardening-and-roadmap` (`ahead 1` of `origin/feat/hardening-and-roadmap`)
- **Starting Local HEAD:** `d7a922308d168e5ca636c2724fdca46d21aba20b` (`fix(ci): build shared workspace dependencies before tests`)
- **Published `origin/feat/hardening-and-roadmap`:** `204a9d12a41f1579bc50891b7233c17e3183bdc8` (`fix(ci): use hardened redis.conf container in integration matrix`)
- **Protected Local Refs:**
  - `main`: `43d011b14243550f08dff9e78a3cd767947a2465`
  - `phase-2a/fastify-5-migration`: `11627238d982dc357b678ce7c121c86aecbf35b9`
  - `backup/feat-hardening-and-roadmap-pre-t0m1`: `6b51bd1fc23c6cf1ac6303a126eba9ee77c0fb41`
- **Index (`git diff --cached --stat`):** Empty (`0` staged files)
- **Working Tree (`git diff --check`):** Clean (zero whitespace/conflict issues)
- **Pre-existing Uncommitted Documentation:** `64` entries exclusively under `docs/engineering/`, including all `9` Tier 0M.2 deliverables in `docs/engineering/tier-0m2-ci-workspace-build-fix/` (`00_WORKLOG.md`, `01_CI_FAILURE_ROOT_CAUSE.md`, `02_WORKSPACE_DEPENDENCY_ANALYSIS.md`, `03_WORKFLOW_CORRECTION.md`, `04_CLEAN_CHECKOUT_REPRODUCTION.md`, `05_REGRESSION_VERIFICATION.md`, `06_FAILED_RUN_RECONCILIATION.md`, `checkpoint.json`, `99_FINAL_HANDOVER.md`). All nine Tier 0M.2 deliverables were preserved completely untouched.

---

## 2. Local Host Toolchain & Infrastructure Inventory

| Capability / Tool           | Local Host State                                                                        | Verification Impact                                                                                                           |
| --------------------------- | --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| OS / Architecture           | Linux x86_64                                                                            | Windows COM & WiX v4 MSI runtime cannot execute natively                                                                      |
| Node.js / pnpm              | Node.js `v22.24.0`, pnpm `9.15.9`                                                       | Full JS/TS unit, lint, typecheck, build, frontend runtime runnable                                                            |
| PowerShell                  | `pwsh` `7.6.6` (`/usr/bin/pwsh`)                                                        | Full PowerShell AST syntax validation & mock COM harness runnable                                                             |
| Rust Toolchain              | `cargo 1.100.1`, `rustc 1.100.1` (`$HOME/.cargo/bin`)                                   | Full Rust fmt, check, test, Linux clippy, Windows GNU clippy, signer CLI runnable                                             |
| PostgreSQL                  | PostgreSQL `18.6` (`/usr/lib/postgresql/18/bin`)                                        | Ephemeral PG `18.6` integration + E2E runnable; **PG `17` NOT installed**                                                     |
| Redis                       | Redis `8.0.6` (`/usr/bin/redis-server`)                                                 | Hardened Redis `8.0.6` (`redis.conf`) runnable; **Redis `7` NOT installed**                                                   |
| Docker / Daemon             | `NOT_INSTALLED` / `UNAVAILABLE`                                                         | Docker production/migrator image builds and PG 17/Redis 7 containers NOT runnable locally                                     |
| WiX Toolset / Windows COM   | `NOT_INSTALLED` (Linux host)                                                            | Native MSVC release MSI build & live `WindowsInstaller.Installer` COM NOT runnable locally                                    |
| GitHub Actions Raw Log Auth | Unauthenticated (`HTTP 403` REST API; `"Sign in to view logs"` web UI; `gh` CLI absent) | Public run/job/step metadata & annotations retrieved; raw stdout of Jobs `160987621768` & `160987622301` inaccessible locally |

---

## 3. Run #12 (`52065364936`) Baseline Summary

Run #12 ran against commit `204a9d12a41f1579bc50891b7233c17e3183bdc8` (prior to local Tier 0M.2 commit `d7a9223`):

- **Passed (3 jobs):** `Lint, Type Check & Format Check`, `Dependency Security Audit`, `Rust Agent (ubuntu-latest)`.
- **Failed (4 jobs):** `Unit Tests` (`160987621740`), `Integration & E2E (PG 17 + Redis 7)` (`160987622301`), `Integration & E2E (PG 18 + Redis 8)` (`160987621768`), `Rust Agent (windows-latest)` (`160987621735`).
- **Skipped (2 jobs):** `Build & Schema Validation` (`160987826940`), `Docker Production Image & Live SIGTERM Validation` (`160987929861`).
