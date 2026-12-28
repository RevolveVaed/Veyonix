# 08 — CI/CD Security Hardening (`DEF-023`)

**Status:** **Fixed but not fully verified** _(YAML syntax validated locally; GitHub Actions runner execution & Docker image builds **Blocked by external infrastructure**)_

---

## 1. Root Cause

The prior `.github/workflows/ci.yml` lacked least-privilege `permissions:`, concurrency cancellation, manual `workflow_dispatch`, job `timeout-minutes:`, a dedicated dependency security audit job, dual-version database/Redis matrix coverage (PG 17+Redis 7 alongside PG 18+Redis 8) with Redis auth/`noeviction`, Rust `--locked` verification, telemetry partition catalog verification, and live Docker API/Worker startup + `dumb-init` `SIGTERM` graceful shutdown verification.

---

## 2. Changes Implemented (`.github/workflows/ci.yml`)

- **Workflow Security Controls:**
  - Top-level `permissions: { contents: read }` (least privilege).
  - `concurrency:` group (`${{ github.workflow }}-${{ github.ref }}`) with `cancel-in-progress: true`.
  - `workflow_dispatch:` trigger for manual verification runs.
  - Explicit `timeout-minutes:` on every job.
- **Jobs (`7` total):**
  1. `lint` — workspace lint, typecheck, format checks.
  2. `security-audit` — dependency security audit gate (`pnpm audit --prod`).
  3. `unit-tests` — backend unit tests.
  4. `integration-tests` — matrix across **PostgreSQL `17` + Redis `7`** and **PostgreSQL `18` + Redis `8`**, configured with Redis `--requirepass`, `maxmemory-policy noeviction`, and dangerous command renaming (`rename-command`). Deploys all migrations, runs `SELECT * FROM veyonix_verify_telemetry_partitions();`, and executes integration + E2E suites under `RLS_ENFORCE_RUNTIME_ROLE=true`.
  5. `build` — full workspace build (`@veyonix/shared-*`, `@veyonix/backend`, `@veyonix/frontend`).
  6. `rust-agent` — `cargo fmt --check`, `cargo clippy --locked`, and `cargo test --locked`.
  7. `docker` — builds production image, boots live `api` and `worker` containers **without** migration-owner `DATABASE_URL`, verifies health, and validates `dumb-init` `SIGTERM` exit code `0`.

---

## 3. Verification Evidence

- **Local YAML Structural Validation:** Python `yaml.safe_load` parsed `.github/workflows/ci.yml` cleanly:
  - `YAML_OK`
  - `jobs: ['lint', 'security-audit', 'unit-tests', 'integration-tests', 'build', 'rust-agent', 'docker']`
  - `permissions: {'contents': 'read'}`
  - `concurrency: {'group': '${{ github.workflow }}-${{ github.ref }}', 'cancel-in-progress': True}`
- **Local Equivalent Executions (PG `18.6` + Redis `8.0.6`):** Matching `infra/docker/redis/redis.conf` + `--requirepass`, `prisma migrate deploy`, `veyonix_verify_telemetry_partitions()`, `typecheck`, `lint`, `format:check`, `build`, `unit`, `integration`, `e2e`, and Rust `--locked` checks all **PASS**.
- **Blocked / Pending External Infrastructure:**
  - Actual GitHub Actions runner execution (branch is local/uncommitted, no push authorized).
  - Exact PostgreSQL `17` and Redis `7` execution.
  - Docker production image build and container-level `dumb-init` `SIGTERM` test.
