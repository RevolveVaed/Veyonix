# Veyonix Tier 0K+ — Dependency-Ordered Commit-Group Plan & Push Readiness Assessment

**Mission ID:** `VEYONIX-T0K-RELEASE-INTEGRITY`
**Branch:** `feat/hardening-and-roadmap`
**Current Committed HEAD (Immutable):** `e957df998b93efedf229e90a6da4c237a172162a`
**Git State:** **`0` staged, `0` commits created during this mission** (commit/push execution requires explicit repository owner authorization).

---

## 1. Commit-Group Summary (`156` Total Working-Tree Paths)

The `156` working-tree paths (`147` pre-mission baseline + `9` new Tier 0K+ release-integrity deliverables) separate cleanly into **6 core dependency-ordered commits** plus **1 explicit owner-decision group** for the 18 pre-existing Tier 0H/0I/0J documentation files:

| Order                  | Group                                      | Suggested Commit Message                                                                                                          |   Files | Status Breakdown            | Dependencies                                                                   |
| ---------------------- | ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- | ------: | --------------------------- | ------------------------------------------------------------------------------ |
| **1**                  | Database, Prisma & Build Config            | `feat(db): add Migration 13 RLS/pg_temp/index hardening, init.sql UTC/TEMP guard, and turbo passThroughEnv`                       |   **4** | `3 M`, `1 ??`               | Must land FIRST so schema, Prisma client, and CI builds match backend code     |
| **2**                  | Backend Control Plane, Worker, WS & Tests  | `fix(backend): apply Tier 0K adversarial security, RLS, Redis/BullMQ, and WebSocket hardening`                                    |  **60** | `56 M`, `1 D`, `3 ??`       | Depends on Commit 1 (`PasswordReset` fields & Migration 13 functions/policies) |
| **3**                  | Rust Windows Endpoint Agent                | `fix(agent): harden Windows SCM lifecycle, Ed25519 zeroization, WS replay, and enforcers`                                         |  **26** | `26 M`                      | Independent of Frontend; logically follows Backend C2/WS contract              |
| **4**                  | Frontend Security, VerifyEmail & Tests     | `fix(frontend): compile Tailwind v4, add VerifyEmail flow, harden auth refresh, and expand runtime tests`                         |  **21** | `20 M`, `1 ??`              | Depends on Backend auth/verify-email routes (Commit 2)                         |
| **5**                  | Tier 0K Evidence & 11 Operational Runbooks | `docs(engineering): add reconciled Tier 0K adversarial hardening reports and 11 operational runbooks`                             |  **18** | `18 ??`                     | Documents Commits 1–4                                                          |
| **6**                  | Tier 0K+ Release Integrity Audit           | `docs(engineering): add Tier 0K+ release integrity audit, runbook verification, and integration plan`                             |   **9** | `9 ??`                      | Documents verification of Commits 1–5                                          |
| **7 (Owner Decision)** | Pre-Existing Tier 0H / 0I / 0J Docs        | `docs(engineering): archive remaining Tier 0H, Tier 0I, and Tier 0J qualification records` _(optional — requires owner sign-off)_ |  **18** | `2 M`, `16 ??`              | Preserved untouched; owner decides whether to commit or leave excluded         |
| **Total**              |                                            |                                                                                                                                   | **156** | **`107 M`, `1 D`, `48 ??`** | **Zero unmapped files; zero accidental artifacts**                             |

---

## 2. Exact Per-Group File Lists & Pre-Commit Verification Commands

### Commit Group 1 — Database, Prisma & Build Config (`4` files)

- `M` `apps/backend/prisma/schema.prisma`
- `??` `apps/backend/prisma/migrations/20261225000000_tier0k_rls_pgtemp_indexes_hardening/migration.sql`
- `M` `infra/docker/postgres/init.sql`
- `M` `turbo.json`

**Pre-commit check:**

```bash
DATABASE_URL="postgresql://placeholder:placeholder@localhost:5432/placeholder" pnpm db:generate && \
DATABASE_URL="postgresql://placeholder:placeholder@localhost:5432/placeholder" pnpm --filter=@veyonix/backend exec prisma validate
```

### Commit Group 2 — Backend Control Plane, Worker, WebSocket & Tests (`60` files)

- `M` `apps/backend/src/app.ts`
- `M` `apps/backend/src/bootstrap/prisma.ts`
- `M` `apps/backend/src/config/logger.ts`
- `M` `apps/backend/src/config/queues.ts`
- `M` `apps/backend/src/modules/analytics/application/commands/LogTelemetry.command.ts`
- `M` `apps/backend/src/modules/analytics/application/commands/LogTelemetry.handler.ts`
- `M` `apps/backend/src/modules/analytics/presentation/controllers/analytics.controller.ts`
- `M` `apps/backend/src/modules/devices/infrastructure/repositories/PrismaDeviceRepository.ts`
- `M` `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts`
- `M` `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`
- `M` `apps/backend/src/modules/devices/presentation/routes.ts`
- `M` `apps/backend/src/modules/health/presentation/routes/index.ts`
- `M` `apps/backend/src/modules/identity/application/dtos/auth.dto.ts`
- `M` `apps/backend/src/modules/identity/application/services/HierarchicalAuthorizationService.ts`
- `M` `apps/backend/src/modules/identity/application/use-cases/LoginUser.usecase.ts`
- `M` `apps/backend/src/modules/identity/application/use-cases/RequestPasswordReset.usecase.ts`
- `M` `apps/backend/src/modules/identity/application/use-cases/ResetPassword.usecase.ts`
- `M` `apps/backend/src/modules/identity/infrastructure/services/RedisSessionCache.ts`
- `M` `apps/backend/src/modules/identity/infrastructure/services/VerificationTokenService.ts`
- `M` `apps/backend/src/modules/identity/presentation/controllers/UsersController.ts`
- `M` `apps/backend/src/modules/identity/presentation/middlewares/authenticate.middleware.ts`
- `M` `apps/backend/src/modules/identity/presentation/middlewares/requirePermission.middleware.ts`
- `M` `apps/backend/src/modules/identity/presentation/routes.ts`
- `M` `apps/backend/src/modules/organizations/application/dtos/organization.dto.ts`
- `M` `apps/backend/src/modules/organizations/application/use-cases/InviteUser.usecase.ts`
- `M` `apps/backend/src/modules/organizations/application/use-cases/ListOrganizationMembers.usecase.ts`
- `M` `apps/backend/src/modules/organizations/domain/entities/OrganizationMembership.entity.ts`
- `M` `apps/backend/src/modules/organizations/domain/repositories/IMembershipRepository.ts`
- `M` `apps/backend/src/modules/organizations/infrastructure/repositories/PrismaMembershipRepository.ts`
- `M` `apps/backend/src/modules/organizations/presentation/controllers/OrganizationsController.ts`
- `M` `apps/backend/src/modules/policies/infrastructure/prisma/PrismaPolicyRepository.ts`
- `M` `apps/backend/src/modules/policies/infrastructure/redis/RedisPolicyCache.ts`
- `M` `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`
- `M` `apps/backend/src/modules/policies/presentation/routes/index.ts`
- `M` `apps/backend/src/modules/privacy/application/PrivacyGovernanceService.ts`
- `M` `apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts`
- `M` `apps/backend/src/modules/privacy/presentation/controllers/PrivacyController.ts`
- `M` `apps/backend/src/modules/privacy/presentation/routes.ts`
- `M` `apps/backend/src/presentation/error-handler.ts`
- `M` `apps/backend/src/queues/index.ts`
- `M` `apps/backend/src/shared/events/bullmq-event-bus.ts`
- `M` `apps/backend/src/shared/events/event-bus.ts`
- `??` `apps/backend/src/shared/guards/identity-rate-limit.middleware.ts`
- `M` `apps/backend/src/shared/storage/local-storage.adapter.ts`
- `M` `apps/backend/src/websocket/gateway.ts`
- `M` `apps/backend/src/websocket/redis-registry.adapter.ts`
- `D` `apps/backend/src/websocket/workers/command-dispatcher.worker.ts`
- `M` `apps/backend/src/workers/worker-runtime.ts`
- `M` `apps/backend/tests/e2e/agent/AgentV1Ed25519AndRealtime.e2e.test.ts`
- `M` `apps/backend/tests/e2e/platform/Fastify5Compatibility.e2e.test.ts`
- `M` `apps/backend/tests/e2e/platform/WorkerAndObservability.e2e.test.ts`
- `M` `apps/backend/tests/e2e/security/Phase1Security.e2e.test.ts`
- `M` `apps/backend/tests/e2e/security/Tier0CRemediation.e2e.test.ts`
- `M` `apps/backend/tests/e2e/security/Tier0FProductization.e2e.test.ts`
- `M` `apps/backend/tests/e2e/security/Tier0GReleaseQualification.e2e.test.ts`
- `??` `apps/backend/tests/e2e/security/Tier0KAdversarialSecurity.e2e.test.ts`
- `M` `apps/backend/tests/e2e/setup.ts`
- `M` `apps/backend/tests/helpers/test-db-guard.ts`
- `M` `apps/backend/tests/unit/organizations/InviteUser.usecase.test.ts`
- `??` `apps/backend/tests/unit/security/Tier0KAdversarialHardening.test.ts`

**Pre-commit check:**

```bash
pnpm --filter=@veyonix/backend typecheck && pnpm --filter=@veyonix/backend lint && \
pnpm --filter=@veyonix/backend format:check && pnpm --filter=@veyonix/backend test
```

_(Plus disposable PG/Redis `test:integration` and `test:e2e` verified in Mission H.)_

### Commit Group 3 — Rust Windows Endpoint Agent (`26` files)

- `M` `apps/agent/crates/config/src/lib.rs`
- `M` `apps/agent/crates/core/src/lib.rs`
- `M` `apps/agent/crates/crypto/src/identity.rs`
- `M` `apps/agent/crates/enforcement-app/src/enforcer.rs`
- `M` `apps/agent/crates/enforcement-app/src/monitor.rs`
- `M` `apps/agent/crates/enforcement-focus/src/enforcer.rs`
- `M` `apps/agent/crates/enforcement-focus/src/rule.rs`
- `M` `apps/agent/crates/enforcement-focus/src/schedule.rs`
- `M` `apps/agent/crates/enforcement-website/src/enforcer.rs`
- `M` `apps/agent/crates/enforcement-website/src/hosts.rs`
- `M` `apps/agent/crates/logging/src/lib.rs`
- `M` `apps/agent/crates/network/src/client.rs`
- `M` `apps/agent/crates/network/src/lib.rs`
- `M` `apps/agent/crates/network/src/retry.rs`
- `M` `apps/agent/crates/policy/src/lib.rs`
- `M` `apps/agent/crates/policy/src/sync.rs`
- `M` `apps/agent/crates/storage/src/lib.rs`
- `M` `apps/agent/crates/telemetry/src/flusher.rs`
- `M` `apps/agent/crates/telemetry/src/queue.rs`
- `M` `apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs`
- `M` `apps/agent/crates/veyonix-agent/src/main.rs`
- `M` `apps/agent/crates/veyonix-agent/src/orchestrator.rs`
- `M` `apps/agent/crates/veyonix-agent/src/service.rs`
- `M` `apps/agent/crates/veyonix-agent/src/updater.rs`
- `M` `apps/agent/crates/websocket/src/connection.rs`
- `M` `apps/agent/crates/websocket/src/reconnect.rs`

**Pre-commit check:**

```bash
cd apps/agent && cargo fmt --all -- --check && cargo test --workspace --locked && \
cargo clippy --workspace --all-targets --locked -- -D warnings && \
cargo clippy --workspace --target x86_64-pc-windows-gnu --locked -- -D warnings
```

### Commit Group 4 — Frontend Hardening, VerifyEmail & Runtime Tests (`21` files)

- `M` `apps/frontend/index.html`
- `M` `apps/frontend/src/App.tsx`
- `M` `apps/frontend/src/components/Sidebar.tsx`
- `M` `apps/frontend/src/components/ui/chart.tsx`
- `M` `apps/frontend/src/core/api/client.ts`
- `M` `apps/frontend/src/core/auth/AuthContext.tsx`
- `M` `apps/frontend/src/main.tsx`
- `M` `apps/frontend/src/pages/AgentDetail.tsx`
- `M` `apps/frontend/src/pages/Agents.tsx`
- `M` `apps/frontend/src/pages/Dashboard.tsx`
- `M` `apps/frontend/src/pages/Devices.tsx`
- `M` `apps/frontend/src/pages/Login.tsx`
- `M` `apps/frontend/src/pages/Policies.tsx`
- `M` `apps/frontend/src/pages/Register.tsx`
- `M` `apps/frontend/src/pages/Reports.tsx`
- `M` `apps/frontend/src/pages/Settings.tsx`
- `M` `apps/frontend/src/pages/Student.tsx`
- `??` `apps/frontend/src/pages/VerifyEmail.tsx`
- `M` `apps/frontend/src/styles/globals.css`
- `M` `apps/frontend/tests/frontend-runtime.test.tsx`
- `M` `apps/frontend/vite.config.ts`

**Pre-commit check:**

```bash
pnpm --filter=@veyonix/frontend typecheck && pnpm --filter=@veyonix/frontend build && \
pnpm --filter=@veyonix/frontend test:runtime
```

### Commit Group 5 — Tier 0K Adversarial Hardening Evidence & 11 Runbooks (`18` files)

- `??` `docs/engineering/tier-0k-adversarial-hardening/00_WORKLOG.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/01_MASTER_FINDING_REGISTER.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/02_INFRA_CI_AND_SUPPLY_CHAIN_AUDIT.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/03_DATABASE_AND_REDIS_QUALIFICATION.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/04_PERFORMANCE_AND_RESILIENCE_BENCHMARKS.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/99_TIER0K_FINAL_HANDOVER_REPORT.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/checkpoint.json`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/01_POSTGRES_BACKUP_AND_RESTORE.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/02_DATABASE_MIGRATION_AND_ROLLBACK.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/03_SECURITY_INCIDENT_RESPONSE.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/04_UPDATE_SIGNING_AND_KEY_ROTATION.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/05_AGENT_UPDATE_FAILURE_AND_ROLLBACK.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/06_EMERGENCY_DEVICE_REVOCATION.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/07_TENANT_OFFBOARDING_AND_ERASURE.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/08_PRIVACY_EXPORT_ERASURE_LEGAL_HOLD.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/09_DATABASE_ROLE_SEPARATION_MAINTENANCE.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/10_REDIS_BULLMQ_OUTAGE_RECOVERY.md`
- `??` `docs/engineering/tier-0k-adversarial-hardening/runbooks/11_DISASTER_RECOVERY_AND_EXTERNAL_GATES.md`

### Commit Group 6 — Tier 0K+ Release Integrity Deliverables (`9` files)

- `??` `docs/engineering/tier-0k-release-integrity/00_WORKLOG.md`
- `??` `docs/engineering/tier-0k-release-integrity/01_EVIDENCE_RECONCILIATION.md`
- `??` `docs/engineering/tier-0k-release-integrity/02_RUNBOOK_AUDIT.md`
- `??` `docs/engineering/tier-0k-release-integrity/03_DEPENDENCY_AND_SUPPLY_CHAIN_REVIEW.md`
- `??` `docs/engineering/tier-0k-release-integrity/04_WORKING_TREE_REVIEW.md`
- `??` `docs/engineering/tier-0k-release-integrity/05_COMMIT_GROUP_PLAN.md`
- `??` `docs/engineering/tier-0k-release-integrity/06_VERIFICATION_RESULTS.md`
- `??` `docs/engineering/tier-0k-release-integrity/checkpoint.json`
- `??` `docs/engineering/tier-0k-release-integrity/99_FINAL_HANDOVER.md`

### Commit Group 7 (Owner Decision Required) — Pre-Existing Tier 0H / 0I / 0J Documentation (`18` files)

Preserved completely untouched during Tier 0K and Tier 0K+:

- `M` `docs/engineering/tier-0h-integration-and-gate-closure/checkpoint.json`
- `??` `docs/engineering/tier-0h-integration-and-gate-closure/14_LOCAL_COMMIT_EXECUTION_REPORT.md`
- `??` `docs/engineering/tier-0i-external-qualification/01_T0I_EXECUTIVE_EXTERNAL_QUALIFICATION.md`
- `??` `docs/engineering/tier-0i-external-qualification/02_REMOTE_GIT_AND_BRANCH_READINESS.md`
- `??` `docs/engineering/tier-0i-external-qualification/03_DOCKER_PRODUCTION_QUALIFICATION.md`
- `??` `docs/engineering/tier-0i-external-qualification/04_POSTGRES17_REDIS7_COMPATIBILITY.md`
- `??` `docs/engineering/tier-0i-external-qualification/05_GITHUB_ACTIONS_CI_QUALIFICATION.md`
- `??` `docs/engineering/tier-0i-external-qualification/06_WINDOWS_NATIVE_AGENT_AND_MSI_QUALIFICATION.md`
- `??` `docs/engineering/tier-0i-external-qualification/07_AUTHENTICODE_PRODUCTION_SIGNING.md`
- `??` `docs/engineering/tier-0i-external-qualification/08_EXTERNAL_EMAIL_DELIVERY.md`
- `??` `docs/engineering/tier-0i-external-qualification/09_FIVE_AND_FIFTEEN_MINUTE_TELEMETRY_SOAK.md`
- `??` `docs/engineering/tier-0i-external-qualification/10_OFF_HOST_WAL_PITR_QUALIFICATION.md`
- `??` `docs/engineering/tier-0i-external-qualification/11_INSTITUTIONAL_GOVERNANCE_HANDOFF.md`
- `??` `docs/engineering/tier-0i-external-qualification/12_RELEASE_CANDIDATE_ARTIFACT_INVENTORY.md`
- `??` `docs/engineering/tier-0i-external-qualification/13_FINAL_T0I_EXTERNAL_QUALIFICATION_SIGNOFF.md`
- `??` `docs/engineering/tier-0i-external-qualification/checkpoint.json`
- `M` `docs/engineering/tier-0j-prepush-release-hardening/checkpoint.json`
- `??` `docs/engineering/tier-0j-prepush-release-hardening/15_LOCAL_COMMIT_EXECUTION_REPORT.md`

---

## 3. Read-Only Remote Push & GitHub Actions CI Readiness Assessment

- **Remote:** `origin` -> `https://github.com/Vaedshukla/Veyonix-.git`
- **Branch Divergence:** `feat/hardening-and-roadmap` is currently `20` commits ahead of local `main` (`43d011b`) and `22` commits ahead of `origin/main` (`fa43479`); `feat/hardening-and-roadmap` does **not** exist on `origin` yet.
- **CI Workflow Trigger Readiness:** Local `.github/workflows/ci.yml` (`678` lines) includes `feat/hardening-and-roadmap` under `on.push.branches`, so once the owner authorizes local commits and pushes `feat/hardening-and-roadmap` to `origin` (creating a Draft PR if desired), GitHub Actions will immediately execute all 7 jobs:
  1. `lint` (Lint, Type Check & Format Check)
  2. `security-audit` (`pnpm audit --prod --audit-level=high`)
  3. `unit-tests` (`93` backend unit tests + coverage)
  4. `integration-tests` matrix: **PostgreSQL 17 + Redis 7** AND **PostgreSQL 18 + Redis 8** (closes **`EXT-02`**)
  5. `build` (backend + frontend + `18` frontend runtime tests + ESM bundle hygiene + Prisma validate)
  6. `rust-agent` matrix: **`ubuntu-latest`** AND **`windows-latest`** (native MSVC compile/test/Clippy + WiX v4.0.6 MSI build + COM table validation + `veyonix-release-signer` roundtrip — closes **`EXT-04`** and **`EXT-05`** partially)
  7. `docker` (`production` + `migrator` builds, image hygiene, `redis.conf` live verification, `dumb-init` SIGTERM `exit 0`, Compose failure-gating — closes **`EXT-01`** and **`EXT-03`**)
- **Zero-Secret Check:** `.github/workflows/ci.yml` requires **no** production secrets or signing keys (`permissions: contents: read`; all test credentials are ephemeral job-scoped placeholders; Windows MSI build runs with `-BuildUnsigned` and ephemeral dev Ed25519 key).
- **Recommended Owner Action Sequence (When Ready):**
  1. Review `04_WORKING_TREE_REVIEW.md` and `05_COMMIT_GROUP_PLAN.md`; decide whether Group 7 (18 historical Tier 0H/0I/0J files) is committed alongside Groups 1–6.
  2. Authorize local commits (Groups 1–6, optionally Group 7) on `feat/hardening-and-roadmap` — keeping `main` and `phase-2a/fastify-5-migration` untouched.
  3. Authorize pushing `feat/hardening-and-roadmap` to `origin` and opening a **Draft PR** (never merge to `main` until all 7 CI jobs pass and remaining staging/Windows/signing external gates are resolved).
