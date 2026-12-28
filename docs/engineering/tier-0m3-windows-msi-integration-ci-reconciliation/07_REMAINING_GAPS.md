# Tier 0M.3 — Remaining Gaps & External Qualification Gates

**Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Items Not Verified Locally (Blocked by Local Host / Auth Boundaries)

| ID       | Gate / Evidence Gap                                                  | Why Not Verified Locally                                                                                                               | Required Closure Action                                                                                                                                                                                                                                     |
| -------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GAP-01` | **Live Windows COM MSI inspection (`WindowsInstaller.Installer`)**   | Linux host has no Windows Installer COM runtime or WiX v4 toolchain; verified only via `pwsh 7.6.6` AST parse + in-memory C# COM mock  | Execute `rust-agent (windows-latest)` on GitHub Actions after owner authorizes push; verify Steps 9–11 (`MSI build + inspect`, `veyonix-release-signer.exe` roundtrip against real MSI, `veyonix-agent-windows-x64-unsigned-msi` artifact upload) all pass  |
| `GAP-02` | **Live PostgreSQL 17 + Redis 7 integration & E2E execution**         | Host has only PostgreSQL `18.6` and Redis `8.0.6` and no Docker daemon; Steps 1–10 already passed on hosted PG 17 + Redis 7 in Run #12 | Execute `integration-tests (PG 17 + Redis 7)` on GitHub Actions after push and confirm Steps 11–13 (`23/23` integration + `85/85` E2E) pass                                                                                                                 |
| `GAP-03` | **Raw Run #12 stdout for Jobs `160987621768` & `160987622301`**      | Unauthenticated GitHub REST API returned `HTTP 403` and browser UI required `"Sign in to view logs"`                                   | Confirmed indirectly via identical 3–5s duration, identical log line `69` annotation, and deterministic `204a9d1` clean-checkout reproduction; full hosted re-run on `d7a9223`+ will definitively confirm zero secondary runtime issues on both matrix legs |
| `GAP-04` | **Hosted `Build & Schema Validation` job**                           | Skipped in Run #12 due to upstream `unit-tests` failure; simulated locally in clean checkout (`PASS`)                                  | Verify green execution on hosted GitHub Actions after push                                                                                                                                                                                                  |
| `GAP-05` | **Hosted `Docker Production Image & Live SIGTERM Validation` job**   | Skipped in Run #12; `docker` binary and daemon unavailable locally                                                                     | Verify green execution on hosted GitHub Actions (production + migrator image builds, non-root hygiene, live PG 17 + hardened Redis 7 + API/Worker role isolation + `dumb-init` SIGTERM exit `0` + Compose failure gating)                                   |
| `GAP-06` | **Production Code Signing & Windows Endpoint Runtime Qualification** | CI intentionally builds unsigned test artifacts (`-BuildUnsigned`, ephemeral Ed25519 key)                                              | Production Authenticode signing (`-RequireSigning`), offline Ed25519 production key signing, real Windows VM MSI install/service/upgrade/uninstall/DPAPI testing remain mandatory before production release                                                 |

---

## 2. Non-Blocking Advisories Observed (Tracked, Out of Scope for Tier 0M.3)

1. **GitHub Actions Node.js 20 deprecation warnings:** `actions/checkout@v4`, `actions/setup-node@v4`, `actions/upload-artifact@v4`, `pnpm/action-setup@v4` trigger non-blocking runner annotations noting forced execution on Node 24.
2. **Unit-test coverage artifact warning:** `unit-tests` invokes `pnpm --filter=@veyonix/backend test` (without `--coverage`), causing `actions/upload-artifact@v4` to emit a non-blocking warning that `apps/backend/coverage/` is empty.
3. **Production dependency audit:** `0` critical, `0` high, `3` moderate advisories (previously triaged).
4. **Shared-package `clean` script nuance:** `packages/shared-*/package.json` `"clean": "rm -rf dist"` does not remove `tsconfig.tsbuildinfo` (non-issue on clean CI runners, minor developer ergonomics note).
