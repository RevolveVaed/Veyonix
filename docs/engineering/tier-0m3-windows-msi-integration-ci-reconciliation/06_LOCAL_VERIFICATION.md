# Tier 0M.3 — Local Verification Evidence Matrix

**Executed (UTC):** `2026-12-27T06:51Z`–`06:55Z`
**Host Environment:** Linux x86_64, Node.js `v22.24.0`, pnpm `9.15.9`, PowerShell `7.6.6`, Rust `1.100.1`, PostgreSQL `18.6`, Redis `8.0.6`

---

## 1. CI Workflow & PowerShell Verification

| Check                                                                      | Scope / Environment                       | Exit Code | Result                                                                                                                                                                                                               |
| -------------------------------------------------------------------------- | ----------------------------------------- | --------: | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npx prettier --check .github/workflows/ci.yml`                            | Local main repo                           |         0 | **PASS**                                                                                                                                                                                                             |
| `git diff --check`                                                         | Local main repo                           |         0 | **PASS**                                                                                                                                                                                                             |
| Python YAML & 7-job structural invariant check                             | Local main repo                           |         0 | **PASS** (`7` jobs, Tier 0M.2 ordering intact, zero `IN (` in MSI SQL, backtick-quoted queries, `finally` + `FinalReleaseComObject` present)                                                                         |
| `pwsh` 7.6.6 AST syntax parse (all 3 `rust-agent` `pwsh` steps)            | Local `/usr/bin/pwsh`                     |         0 | **PASS** (`0` parse errors across WiX install, MSI build+inspect, signer roundtrip)                                                                                                                                  |
| `pwsh` 7.6.6 mock COM execution harness (verbatim functions from `ci.yml`) | Local `/usr/bin/pwsh` + in-memory C# mock |         0 | **PASS** (`opened=5, allClosed=true, jsonArray=true, failClosed=true`; proved legacy `IN (...)` throws `OpenView,Sql`, new queries pass, missing `UpgradeCode` caught, `View.Close()` called on `Execute` exception) |

---

## 2. TypeScript, Backend, Frontend, Database & Security Verification

| Check                                                                                                                                         | Environment                                                                                               | Exit Code | Actual Result                                                                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | --------: | ------------------------------------------------------------------------------------------------------------- |
| `pnpm db:generate`                                                                                                                            | Local repo                                                                                                |         0 | **PASS** (Prisma Client `7.10.1`)                                                                             |
| `pnpm --filter=@veyonix/shared-types build` & `shared-config build`                                                                           | Local repo                                                                                                |         0 | **PASS**                                                                                                      |
| `pnpm typecheck`                                                                                                                              | Local repo (6 packages)                                                                                   |         0 | **PASS**                                                                                                      |
| `pnpm lint`                                                                                                                                   | Local repo (6 packages)                                                                                   |         0 | **PASS**                                                                                                      |
| `pnpm --filter=@veyonix/backend format:check`                                                                                                 | Local repo                                                                                                |         0 | **PASS**                                                                                                      |
| `pnpm backend:build`                                                                                                                          | Local repo                                                                                                |         0 | **PASS**                                                                                                      |
| `pnpm --filter=@veyonix/frontend typecheck` & `build`                                                                                         | Local repo                                                                                                |         0 | **PASS**                                                                                                      |
| `pnpm --filter=@veyonix/frontend test:runtime`                                                                                                | Local repo                                                                                                |         0 | **PASS — `18 passed, 0 failed`**                                                                              |
| `pnpm --filter=@veyonix/backend exec prisma validate`                                                                                         | Local repo                                                                                                |         0 | **PASS** (`The schema at prisma/schema.prisma is valid`)                                                      |
| `pnpm audit --prod --audit-level=high`                                                                                                        | Local repo                                                                                                |         0 | **PASS** (`0` critical, `0` high, `3` moderate, `0` low)                                                      |
| `pnpm --filter=@veyonix/backend test` (unit)                                                                                                  | Local repo                                                                                                |         0 | **PASS — `93 passed, 0 failed` (`14/14` files)**                                                              |
| `prisma migrate deploy` (13 migrations) + roles + `DEF-004` + hardened `redis.conf` (`noeviction`, auth, `FLUSHALL`/`FLUSHDB`/`DEBUG` denied) | Disposable ephemeral PG `18.6` (`127.0.0.1:55433`) + Redis `8.0.6` (`127.0.0.1:16380`)                    |         0 | **PASS** (`EXPOSED=0`, `POLICY=noeviction`)                                                                   |
| `pnpm --filter=@veyonix/backend test:integration`                                                                                             | Disposable PG `18.6` + hardened Redis `8.0.6` + `RLS_ENFORCE_RUNTIME_ROLE=true`                           |         0 | **PASS — `23 passed, 0 failed` (`3/3` files)**                                                                |
| `pnpm --filter=@veyonix/backend test:e2e`                                                                                                     | Disposable PG `18.6` + hardened Redis `8.0.6` + live `dist/server.js` & `dist/worker.js` SIGTERM exit `0` |         0 | **PASS — `85 passed, 0 failed` (`10/10` files, `23.95s`)**                                                    |
| Integration & E2E on **PostgreSQL 17 + Redis 7**                                                                                              | Local host                                                                                                |         — | **`NOT RUN`** _(PG 17, Redis 7, and Docker unavailable locally; Steps 1–10 already passed on hosted Run #12)_ |

---

## 3. Rust & Packaging Verification

| Check                                                                             | Environment                                            | Exit Code | Actual Result                                                                    |
| --------------------------------------------------------------------------------- | ------------------------------------------------------ | --------: | -------------------------------------------------------------------------------- |
| `cargo fmt --all -- --check`                                                      | Local Linux (`rustc 1.100.1`)                          |         0 | **PASS**                                                                         |
| `cargo check --workspace --all-targets --locked`                                  | Local Linux                                            |         0 | **PASS**                                                                         |
| `cargo test --workspace --locked`                                                 | Local Linux                                            |         0 | **PASS — `130 passed, 0 failed, 1 ignored`**                                     |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`                  | Local Linux                                            |         0 | **PASS**                                                                         |
| `cargo clippy --workspace --target x86_64-pc-windows-gnu --locked -- -D warnings` | Local Linux cross-compile                              |         0 | **PASS** _(cross-compile lint only)_                                             |
| `veyonix-release-signer` CLI `keygen-dev` -> `sign` -> `verify`                   | Local Linux binary + ephemeral key + synthetic payload |         0 | **PASS** (`SIGNED_AND_SELF_VERIFIED` -> `VERIFIED`)                              |
| Windows MSVC release build (`x86_64-pc-windows-msvc`)                             | Local Linux                                            |         — | **`NOT RUN` locally** _(already PASSED on hosted `windows-latest` in Run #12)_   |
| WiX v4 MSI build (`build-and-sign-msi.ps1 -BuildUnsigned`)                        | Local Linux                                            |         — | **`NOT RUN` locally** _(already PASSED on hosted `windows-latest` in Run #12)_   |
| Live `WindowsInstaller.Installer` COM MSI inspection & metadata output            | Local Linux                                            |         — | **`NOT RUN` locally** _(Windows-only COM; requires hosted `windows-latest` run)_ |
| Windows `veyonix-release-signer.exe` against real built MSI                       | Local Linux                                            |         — | **`NOT RUN` locally** _(requires hosted `windows-latest` run)_                   |

---

## 4. Docker Verification

| Check                                                                                                                          | Environment | Status                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------ | ----------- | --------------------------------------------------------------------------------------------------------------------------- |
| Production & migrator Docker image builds, non-root container hygiene, container `dumb-init` SIGTERM, Compose migration gating | Local host  | **`NOT RUN`** — `docker` binary and Docker daemon are unavailable on this host; requires hosted GitHub Actions `docker` job |

---

## 5. Aggregate Freshly Executed Automated Test Count (Tier 0M.3)

- Backend Unit: `93 passed, 0 failed`
- Backend Integration (PG `18.6` + hardened Redis `8.0.6` + RLS): `23 passed, 0 failed`
- Backend E2E (PG `18.6` + hardened Redis `8.0.6` + compiled server/worker SIGTERM): `85 passed, 0 failed`
- Frontend Runtime: `18 passed, 0 failed`
- Rust Workspace: `130 passed, 0 failed, 1 ignored`
- **Total Freshly Executed Locally:** **`349 passed, 0 failed, 1 ignored`** (plus `pwsh` mock COM harness `PASS` and `veyonix-release-signer` CLI roundtrip `PASS`).
- _(Clean-checkout verification of the Tier 0M.2 shared-package build fix was previously verified in isolated worktree `/tmp/veyonix-t0m2-clean-checkout` at `204a9d1` — `93` unit, `23` integration, `85` E2E, `18` frontend runtime.)_
