# 02 — GitHub Actions Trigger Architecture & Workflow Coverage (Workstream A / G)

**Finding Addressed:** `T0I-CI-001` (P0) & `T0I-CI-002` (P1)  
**Modified File:** `.github/workflows/ci.yml` (SHA-256 `c81b4f2e9a01c1cda3a7814addf80248bb4a2d0aea908e804375f20a2b6e5623`)  
**Remote Execution Status:** **`BLOCKED` (`EXT-03` — awaits owner commit & push authorization)**

---

## 1. Official GitHub Actions Workflow Discovery Semantics Verified (Phase A3)

Verified against official GitHub Actions documentation (`docs.github.com`):

1. **Push events on a newly pushed feature branch:** When a workflow file on `feat/hardening-and-roadmap` includes `on: push: branches: [main, develop, feat/hardening-and-roadmap]`, pushing `feat/hardening-and-roadmap` immediately evaluates `.github/workflows/ci.yml` from that pushed branch and runs all jobs—even if `origin/main` has an older workflow file.
2. **Pull-request & Draft PR events:** `on: pull_request: branches: [main, develop]` defaults to activity types `[opened, synchronize, reopened]` and **triggers automatically for Draft Pull Requests** as well as ready-for-review PRs, evaluating the workflow from the PR's head/merge ref without mutating `main`.
3. **`workflow_dispatch` limitation:** Manual UI/API `workflow_dispatch` is ONLY available once the workflow defining `workflow_dispatch` exists on the repository's **default branch (`main`)**. Because `origin/main` (`fa43479`) currently lacks `workflow_dispatch`, relying on manual dispatch before merging would fail. Adding the explicit `feat/hardening-and-roadmap` push trigger eliminates this trap completely.

---

## 2. Hardened Trigger & Security Architecture (Phase A2 & A4)

```yaml
on:
  push:
    branches: [main, develop, feat/hardening-and-roadmap]
  pull_request:
    branches: [main, develop]
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
```

### Security Invariants Preserved

- **Least-Privilege Token:** Top-level `permissions: contents: read` ONLY; zero write permissions granted.
- **No `pull_request_target`:** Verified absent; zero fork-PR privilege escalation or untrusted secret exposure.
- **Zero Production Secrets:** No `${{ secrets.* }}` referenced; CI uses ephemeral local test credentials and asserts secret redaction in container logs.
- **Timeouts & Failure Propagation:** Every job defines `timeout-minutes` (`10`–`25`), and `docker` depends on `[build, integration-tests]`.

---

## 3. Complete Seven-Job / Nine-Run CI Matrix Coverage (Workstream G)

|   # | Job                 | Runner / Matrix                                         | Hardened Coverage in Tier 0J                                                                                                                                                                                                                                                                                                                                                                |
| --: | ------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | `lint`              | `ubuntu-latest`                                         | `pnpm install --frozen-lockfile`, `db:generate`, `pnpm typecheck`, `pnpm lint`, `pnpm --filter=@veyonix/backend format:check`                                                                                                                                                                                                                                                               |
|   2 | `security-audit`    | `ubuntu-latest`                                         | `pnpm audit --prod --audit-level=high`                                                                                                                                                                                                                                                                                                                                                      |
|   3 | `unit-tests`        | `ubuntu-latest`                                         | `pnpm --filter=@veyonix/backend test` (`85/85`) + coverage artifact                                                                                                                                                                                                                                                                                                                         |
|   4 | `integration-tests` | `ubuntu-latest` × `PG 17 + Redis 7` & `PG 18 + Redis 8` | Authenticated Redis (`noeviction`, disabled `FLUSHALL`/`FLUSHDB`/`DEBUG`), `prisma migrate deploy` (12 migrations), `veyonix_runtime` & `veyonix_maintenance`, `veyonix_verify_telemetry_partitions() = 0`, `test:integration` (`23/23`), `backend:build`, `test:e2e` (`78/78`)                                                                                                             |
|   5 | `build`             | `ubuntu-latest` (`needs: [lint, unit-tests]`)           | Shared builds, `backend:build`, `frontend typecheck`, `frontend build`, **NEW `pnpm --filter=@veyonix/frontend test:runtime` (`12/12`)**, zero-alias ESM check, `prisma validate`                                                                                                                                                                                                           |
|   6 | `rust-agent`        | `ubuntu-latest` & `windows-latest`                      | `cargo fmt --check`, `cargo check --locked`, `cargo test --workspace --locked` (`118+`), `cargo clippy --all-targets --locked -- -D warnings`, **NEW on `windows-latest`: pinned WiX v4.0.6 + `WixToolset.Util.wixext/4.0.6`, real unsigned `.msi` build, Windows Installer COM table inspection, `veyonix-release-signer` CLI roundtrip, 7-day temporary `UNSIGNED_TEST_ARTIFACT` upload** |
|   7 | `docker`            | `ubuntu-latest` (`needs: [build, integration-tests]`)   | `production` + `migrator` Docker builds, UID `1001` & zero-devDeps/maps/secrets hygiene, live PG 17 + Redis 7 `redis.conf`, API/Worker without `DATABASE_URL`, `SIGTERM` exit `0`, **NEW live `docker compose` migration-failure gating, pgAdmin tools fail-closed validation, and idempotent Compose startup verification**                                                                |

---

## 4. Static Validation Results

- Python `yaml.safe_load` schema check: **`PASS`** (`step-4856`).
- `bash -n` shell syntax check across every `ubuntu-latest` `run:` block in `.github/workflows/ci.yml`: **`PASS`** (`0` syntax errors).
- Actual GitHub Actions execution: **`BLOCKED` (`EXT-03`)** until owner commits Tier 0J and authorizes remote push.
