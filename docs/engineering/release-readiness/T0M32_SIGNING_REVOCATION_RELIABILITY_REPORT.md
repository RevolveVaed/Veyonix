# VEYONIX-T0M.32 — Signing Revocation Reliability, Multi-Replica Consistency & Observability Report

## 1. Mission Identity, Provenance & Release Posture

| Field                                   | Value                                                                                                                         |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| **Mission ID**                          | `VEYONIX-T0M.32`                                                                                                              |
| **Repository**                          | `RevolveVaed/Veyonix` (SHA-256 Git object format)                                                                             |
| **Verified Base Branch & SHA (`main`)** | `6d0c78658506e7142eea5d581d7dcdaf7249a3fcf7bd6db0c5f6e9fc02f50f5b` (PR #17 / T0M.31 merge commit)                             |
| **Baseline Post-Merge CI Evidence**     | `Veyonix CI` Run `53095800487` (**9/9 `completed/success`**) · `Supply-Chain` Run `53095800511` (**2/2 `completed/success`**) |
| **Working Branch**                      | `feat/t0m32-signing-revocation-observability`                                                                                 |
| **Companion Security Design Note**      | `docs/engineering/release-readiness/T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md`                                           |
| **Infrastructure Spend**                | **USD 0.00** (code, tests, and documentation only; zero cloud/HSM provisioning)                                               |
| **Release Classification**              | **`NOT FOR PRODUCTION DEPLOYMENT`**                                                                                           |
| **Preserved Release Gates**             | `RG-09 = PENDING` · `RG-11 = PENDING` · `RG-13 = PENDING` · `RG-18 = BLOCKED`                                                 |

> [!IMPORTANT]
> **Explicit Scope & Non-Claims:** T0M.32 hardens multi-replica signing-key revocation propagation, authoritative PostgreSQL reconciliation, fail-closed degradation, structured redacted audit logging, bounded-cardinality Prometheus metrics, and operational health visibility for Veyonix's backend signing runtime. It does **not** implement a vendor-specific PKCS#11/KMS HSM client, generate production keys, perform an offline trust-anchor ceremony, close `RG-09`/`RG-11`/`RG-13`/`RG-18`, or authorize production deployment. All external HSM provider doubles exercised in unit tests are explicitly labeled **`MOCKED`**.

---

## 2. Repository Inventory & Protected Boundary Integrity

### 2.1 Files Added (8 files)

| File                                                                                          | Purpose                                                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/backend/src/modules/policies/infrastructure/revocation/SigningRevocationEvent.ts`       | Strict `SigningRevocationEventV1` schema (`v: 1`, 2 KiB cap, zero secret fields, closed-role enum, 64-hex fingerprint).                                                                                                                                                                                                                                                                                     |
| `apps/backend/src/modules/policies/infrastructure/revocation/SigningAuditEmitter.ts`          | Fixed-schema redacted signing lifecycle audit emitter (`LogSigningAuditEmitter`, `NOOP_SIGNING_AUDIT`) over existing Pino logging pipeline.                                                                                                                                                                                                                                                                 |
| `apps/backend/src/modules/policies/infrastructure/revocation/SigningRevocationCoordinator.ts` | Org-scoped `(organizationId, role, keyId)` permanent in-memory revocation latch, PostgreSQL RLS authoritative store (`withOrgContextForOrg`), dedicated Redis Pub/Sub invalidation hint transport, bounded LRU caches, epoch invalidation on reconnect, coalesced DB queries, unresolved-failure readiness tracking, fail-closed `SIGNING_REVOCATION_STATE_UNVERIFIED`, and bounded shutdown drain.         |
| `apps/backend/src/modules/metrics/signing-metrics.ts`                                         | Closed-enum Prometheus signing metrics adapter (`prometheusSigningMetrics`, `NOOP_SIGNING_METRICS`) with `boundedErrorCode` whitelist (`other` fallback).                                                                                                                                                                                                                                                   |
| `apps/backend/tests/unit/security/T0M32SigningRevocationObservability.test.ts`                | Deterministic unit suite (5 comprehensive tests) covering multi-replica convergence, Org B isolation, terminal `REVOKED`, adversarial event hygiene, Redis/DB/provider fault injection, G2 mid-sign withhold barrier, rollback non-publication, bounded `/metrics` auth, `/health/ready` vs `/health/live`, and graceful shutdown during active work. Uses explicitly marked `MOCKED` HSM provider doubles. |
| `apps/backend/tests/e2e/security/SigningRevocationMultiReplica.e2e.test.ts`                   | Live multi-replica E2E test spinning up two independent Fastify `createApp()` replicas plus a restarted third replica against real PostgreSQL (`veyonix_runtime` RLS) and real Redis Pub/Sub (runs in hosted CI PostgreSQL 17+Redis 7 and PostgreSQL 18+Redis 8 jobs).                                                                                                                                      |
| `docs/engineering/release-readiness/T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md`           | Security design note detailing Phase 0 findings F1–F7, key-state semantics, G1/G2 consistency tiers, event contract, failure policy, tenant isolation, stop-and-propose `IdentityAuditAction` enum extension (§8), and owner-flagged API decisions (§9).                                                                                                                                                    |
| `docs/engineering/release-readiness/T0M32_SIGNING_REVOCATION_RELIABILITY_REPORT.md`           | This verification and readiness report.                                                                                                                                                                                                                                                                                                                                                                     |

### 2.2 Files Modified (11 files)

| File                                                                                     | Change Summary                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `apps/backend/src/config/index.ts`                                                       | Added `SIGNING_REVOCATION_MAX_STALENESS_MS` env var (integer `1000..300000`, default `15000`).                                                                                                                                                                                                                                                                                                                                          |
| `apps/backend/src/modules/metrics/metrics.registry.ts`                                   | Registered all 6 `veyonix_signing_*` Prometheus metrics + `setSigningStalenessProvider` callback into the existing `prom-client` registry.                                                                                                                                                                                                                                                                                              |
| `apps/backend/src/modules/policies/infrastructure/crypto/SigningProvider.ts`             | Added `SIGNING_REVOCATION_STATE_UNVERIFIED` typed error code.                                                                                                                                                                                                                                                                                                                                                                           |
| `apps/backend/src/presentation/error-handler.ts`                                         | Mapped `SIGNING_REVOCATION_STATE_UNVERIFIED` to sanitized static HTTP `503` response.                                                                                                                                                                                                                                                                                                                                                   |
| `apps/backend/src/modules/policies/infrastructure/crypto/PolicySigningService.ts`        | Wired pre-sign G2 `assertNotRevoked`, post-sign `isRevokedInMemory` withhold barrier, bounded-cardinality signing metrics, provider-up gauge updates, and redacted lifecycle audit records.                                                                                                                                                                                                                                             |
| `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleSigningService.ts`   | Wired pre-sign G2 `assertNotRevoked`, post-sign `isRevokedInMemory` withhold barrier, bounded-cardinality signing metrics, provider-up gauge updates, and redacted lifecycle audit records.                                                                                                                                                                                                                                             |
| `apps/backend/src/modules/policies/infrastructure/crypto/SigningProviderFactory.ts`      | Propagated `revocationCoordinator`, `metrics`, and `auditEmitter` into both signing services and emitted initialization/degradation lifecycle audit events + provider-up gauges.                                                                                                                                                                                                                                                        |
| `apps/backend/src/modules/policies/presentation/controllers/TrustLifecycleController.ts` | Eliminated F2 cross-tenant DoS (removed global `policySigningService.revokeKeyId(keyId)` call), published post-commit org-scoped revocations via `signingRevocationCoordinator.recordCommittedRevocationAndPublish`, enforced F5 terminal `REVOKED` invariant (`409 REVOKED_KEY_REUSE_PROHIBITED` in `publishBundle`, `409 TRUST_KEY_ALREADY_REVOKED` in `revokeKey`), and added post-commit revocation propagation to `publishBundle`. |
| `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`    | Fixed F6 G1 linearizability by acquiring `pg_advisory_xact_lock('trust-bundle:' + orgId)` inside `rollbackPolicy` Stage 3 Tx 2 before checking `policyTrustKey` revocation (preserving strictly acyclic lock DAG `policy-version -> device-policy -> trust-bundle`).                                                                                                                                                                    |
| `apps/backend/src/bootstrap/container.ts`                                                | Constructed, started, registered (`signingRevocationCoordinator`), and cleanly closed (`onClose`) `SigningRevocationCoordinator`, `LogSigningAuditEmitter`, `prometheusSigningMetrics`, and staleness gauge provider while keeping unconfigured Docker SIGTERM mode (`enabled: false`, `DISABLED`, non-mandatory) healthy.                                                                                                              |
| `apps/backend/src/modules/health/presentation/routes/index.ts`                           | Added redacted `signingRevocationSync` probe to `/health/startup`, `/health/ready`, and `/health/` while keeping `/health/live` dependency-free (`200`).                                                                                                                                                                                                                                                                                |

### 2.3 Protected Boundaries Verified Untouched

- `.github/workflows/*` — **0 changes**
- GitHub branch protection & required checks — **0 changes**
- `package.json`, `pnpm-lock.yaml`, workspace package manifests — **0 changes**
- `apps/backend/prisma/schema.prisma`, `apps/backend/prisma/migrations/*` — **0 changes**
- `apps/agent/**` (Rust crates) & `apps/frontend/**` — **0 changes**
- Original SHA-1 repository — **untouched**

---

## 3. Architecture: Before vs. After

### 3.1 Before T0M.32 (T0M.31 State)

```mermaid
flowchart LR
    Admin["Org A Admin (revokeKey)"] --> RepA["Replica A: TrustLifecycleController"]
    RepA -->|"Tx 2 commits REVOKED"| PG["PostgreSQL policy_trust_keys (RLS)"]
    RepA -->|"BUG F2: global revokeKeyId()"| GlobalA["Replica A Process-Global Signer (breaks Org B!)"]
    RepB["Replica B: PolicySigningService"] -.->|"No pub/sub, no staleness check"| AgentA["Org A Agent (still receives signed policies!)"]
```

### 3.2 After T0M.32 (Authoritative PG + Post-Commit Hint + Org-Scoped Latch)

```mermaid
flowchart TD
    Admin["Org A Admin (revokeKey / publishBundle)"] --> RepA["Replica A: TrustLifecycleController"]
    RepA -->|"Stage 3 Tx 2 under trust-bundle:<orgA> lock"| PG["PostgreSQL policy_trust_keys (Authoritative RLS)"]
    RepA -->|"Post-commit: latch (orgA, role, keyId)"| CoordA["Replica A: SigningRevocationCoordinator"]
    CoordA -->|"Best-effort SigningRevocationEventV1 hint"| Redis["Redis Pub/Sub Channel"]
    Redis -->|"Hint delivered"| CoordB["Replica B: SigningRevocationCoordinator"]
    CoordB -->|"1. Schema/size/dedupe -> 2. Authoritative RLS lookup"| PG
    PG -->|"Confirmed status=REVOKED + fingerprint match"| LatchB["Replica B Latch (orgA, role, keyId)"]
    SignA["Org A Policy Sign on Replica B"] -->|"Pre-sign G2 freshness check + post-sign withhold"| LatchB
    LatchB -->|"Refused 503 POLICY_SIGNING_UNAVAILABLE"| AgentA["Org A Agent"]
    SignB["Org B Policy Sign on Replica A/B"] -->|"Isolated scope (orgB, role, keyId)"| OkB["Signed Policy Delivered (200)"]
```

---

## 4. Consistency Guarantees, Key-State Semantics & Explicit Limitations

### 4.1 Consistency Tiers

Veyonix explicitly implements **two** clearly bounded consistency tiers and **does not claim instantaneous global revocation**:

| Tier                       | Covered Paths                                                                                                            | Guarantee                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **G1 — Linearizable**      | `AdminPolicyController.rollbackPolicy` Tx 2; `TrustLifecycleController` (`publishBundle`, `rotateKey`, `revokeKey`) Tx 2 | Both revoker and committer acquire `pg_advisory_xact_lock(hashtextextended('trust-bundle:' \|\| orgId, 0))` in PostgreSQL before performing their authoritative revocation check and state commit. A revocation committed first always wins; an in-flight signature produced before revocation is discarded (`409`/`503`). Lock ordering strictly obeys the acyclic DAG `policy-version -> device-policy -> trust-bundle`.                                                                                                                                                      |
| **G2 — Bounded Staleness** | `AgentPolicyController.getPolicy` / `fetchPolicy` (stateless agent delivery)                                             | Before signing for `orgId`, a replica must hold an authoritative PostgreSQL verification of `(orgId, role, keyId)` younger than `SIGNING_REVOCATION_MAX_STALENESS_MS` (default `15000 ms`). After signing completes, the service re-checks the in-memory latch and withholds the envelope (`503`) if revocation arrived mid-sign. **Worst-case window** under missed/delayed Pub/Sub: `MAX_STALENESS + signing latency`. Under normal Redis Pub/Sub operation, replicas converge in tens of milliseconds; endpoints also independently enforce the updated signed trust bundle. |

### 4.2 Key-State Semantics & Terminal `REVOKED` Invariant

- **`ACTIVE` / `NEXT`**: Trusted for signing (subject to active signer selection); never latched.
- **`RETIRED`**: Scheduled rotation state only; **never** latched as revoked and does not block active or unrelated keys.
- **`REVOKED`**: Terminal compromise/withdrawal state. Once committed in PostgreSQL:
  - `revokeKey` on an already-revoked key returns `409 TRUST_KEY_ALREADY_REVOKED` (preserving original `revokedAt` and `revocationReason`).
  - `publishBundle` cannot reactivate a `REVOKED` key (`409 REVOKED_KEY_REUSE_PROHIBITED`).
  - `publishBundle` transitions to `REVOKED` also fan out through `recordCommittedRevocationAndPublish`.
  - In-memory latches are monotonic for the replica lifetime; no event or later cache state can un-revoke a latched key.

### 4.3 Explicit Limitations & Owner-Flagged Decisions

1. **No instantaneous global revocation:** G2 stateless agent policy delivery is bounded-staleness (`SIGNING_REVOCATION_MAX_STALENESS_MS` + signing duration), not synchronous distributed consensus.
2. **Org-scoped revocation vs. platform-wide key compromise:** Because `policy_trust_keys` is organization-scoped under RLS and the signing provider is deployment-global (F1/F2), revoking a key inside Org A revokes signing for Org A only. Compromising the underlying platform key remains an operator-level provider rotation + `*_REVOKED_KEY_IDS` deployment action (no separate platform-wide admin revoke control plane exists).
3. **API-visible hardening changes:** Re-revoking an already-revoked key now returns `409 TRUST_KEY_ALREADY_REVOKED`, and attempting to reactivate a `REVOKED` key via `publishBundle` now returns `409 REVOKED_KEY_REUSE_PROHIBITED`.
4. **`GLOBAL`-scope trust bundles:** Not covered by the per-organization revocation registry (no live API path produces them).

---

## 5. Tenant-Isolation Analysis

- **Per-organization latch keys:** Every revocation latch and freshness entry is keyed by `(organizationId, role, keyId)`.
- **Zero cross-tenant DoS (F2 remediation):** `TrustLifecycleController.revokeKey` no longer mutates the process-global `policySigningService.revokeKeyId(keyId)`. An administrator with `policies.manage` in Org A cannot disable signing for Org B, even when both organizations reference the same platform `keyId`.
- **RLS-only authoritative verification:** `createPrismaRevocationStore` executes every single-row verification inside `withOrgContextForOrg(prisma, organizationId, ...)`. No cross-tenant query, privilege escalation, or startup full-table enumeration exists.
- **Unknown/inactive org rejection:** Events naming an unknown or inactive `organizationId` fail RLS lookup cleanly and increment `veyonix_signing_revocation_events_total{outcome="unknown_org"}` without modifying any tenant's latch state.

---

## 6. Auditability, Metrics & Health Observability

### 6.1 Persisted vs. Structured Lifecycle Audit & Stop-and-Propose Status

| Audit Surface                                                                                                                                                                                | Mechanism                                                                                                                                                                  | Status                                                                                                                                          |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| **Administrative trust key/bundle mutations** (`TRUST_KEY_REVOKED`, `TRUST_KEY_ROTATED`, `TRUST_BUNDLE_PUBLISHED`)                                                                           | Existing atomic in-transaction PostgreSQL `audit_logs` writes via `PrismaAuditLogPublisher`                                                                                | **ACTIVE & VERIFIED** (unchanged atomic guarantees; never falsely claims propagation success)                                                   |
| **Signing runtime lifecycle events** (provider init/degraded, revocation propagation outcome, reconciliation outcome, revocation rejection/failure classification)                           | `SigningAuditEmitter` (`LogSigningAuditEmitter`) emitting fixed-schema, redacted structured JSON records over existing Pino pipeline (`auditChannel: 'SIGNING_LIFECYCLE'`) | **ACTIVE & VERIFIED** (zero private keys, signatures, envelopes, credentials, or raw vendor errors)                                             |
| **Persisted `audit_logs` rows for signing lifecycle events** (`SIGNING_PROVIDER_INITIALIZED`, `SIGNING_PROVIDER_DEGRADED`, `SIGNING_REVOCATION_PROPAGATED`, `SIGNING_REVOCATION_RECONCILED`) | Additive PostgreSQL enum migration (`ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS ...`) proposed in `T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md` §8        | **`PENDING` OWNER MIGRATION APPROVAL** (`prisma/schema.prisma` and `prisma/migrations/*` deliberately left untouched per protected-file policy) |

### 6.2 Bounded-Cardinality Prometheus Metrics (Ops-Auth Protected `/metrics`)

Integrated into `apps/backend/src/modules/metrics/metrics.registry.ts` and exposed exclusively on the existing `createOpsAuthMiddleware`-protected `GET /metrics` route (`401` unauthenticated, `403` non-`SUPER_ADMIN` without `X-Metrics-Token`):

| Metric                                                    | Type      | Closed-Enum Labels                                                                                                                                                                                                             |
| --------------------------------------------------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `veyonix_signing_operations_total`                        | Counter   | `role`, `provider`, `outcome`, `error_code` (whitelisted closed set with `other` fallback)                                                                                                                                     |
| `veyonix_signing_duration_seconds`                        | Histogram | `role`, `provider`                                                                                                                                                                                                             |
| `veyonix_signing_provider_up`                             | Gauge     | `role`, `provider` (`1` = healthy or intentional offline-only, `0` = unavailable)                                                                                                                                              |
| `veyonix_signing_revocation_events_total`                 | Counter   | `outcome` (`published`, `publish_failed`, `applied`, `duplicate`, `already_revoked`, `not_revoked_in_db`, `fingerprint_mismatch`, `unknown_org`, `malformed`, `unsupported_version`, `oversized`, `db_error`, `handler_error`) |
| `veyonix_signing_reconciliation_total`                    | Counter   | `trigger` (`startup`, `reconnect`, `staleness`, `event`), `outcome` (`success`, `revoked_found`, `failure`)                                                                                                                    |
| `veyonix_signing_revocation_subscriber_transitions_total` | Counter   | `transition` (`initial_connect_attempt`, `initial_connect_failed`, `subscribed`, `reconnect_attempt`, `reconnect_failed`, `subscribe_failed`, `disconnected`, `subscription_restored`, `shutdown_cancelled`)                   |
| `veyonix_signing_revocation_sync_staleness_seconds`       | Gauge     | _(none)_                                                                                                                                                                                                                       |

Never placed in any metric label: `organizationId`, `deviceId`, `userId`, `correlationId`, `keyId`, `keyFingerprint`, signatures, or raw vendor error strings.

### 6.3 Health Probes

- `GET /health/live`: Remains strictly dependency-free (`200`).
- `GET /health/ready`, `GET /health/startup`, `GET /health/`: Include redacted `signingRevocationSync` status (`DISABLED` / `INITIALIZING` / `HEALTHY` / `DEGRADED`, `mandatory`, `subscriberReady`, `unresolvedFailureCount`, `stalenessSeconds`, `maxStalenessMs`).
- When signing is unconfigured (`enabled: false`), `signingRevocationSync` reports `unconfigured` (`mandatory: false`), keeping unconfigured containers (including Docker SIGTERM validation) ready (`200`).
- When signing is configured and Redis Pub/Sub is unavailable or an authoritative DB verification failed (`unresolvedFailureCount > 0`), `/health/ready` degrades to HTTP `503` while `/health/live` stays `200`.

---

## 7. Deterministic Failure-Injection & Multi-Replica Test Matrix

All external HSM provider doubles in unit tests are explicitly **`MOCKED`** (`MOCKED ExternalKmsEd25519Provider` test doubles; no real PKCS#11/KMS hardware was connected).

| Suite                                                  | Scenarios Verified                                                                                                                                                                                                                                                                                                                                                   | Environment                                       | Result                                     |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------ |
| `T0M32SigningRevocationObservability.test.ts` (Test 1) | Multi-replica convergence (`Replica A -> Replica B`) with `MOCKED` HSM provider doubles, Org B zero cross-tenant DoS, terminal `REVOKED` invariant (`409 TRUST_KEY_ALREADY_REVOKED`, `409 REVOKED_KEY_REUSE_PROHIBITED`), `RETIRED`/unrelated key non-interference, `publishBundle` revocation propagation                                                           | Local Unit (`vitest`)                             | **PASS**                                   |
| `T0M32SigningRevocationObservability.test.ts` (Test 2) | Duplicate `eventId` dedupe, malformed JSON, oversized (>2 KiB) payload, unsupported event version, forged event when DB shows `ACTIVE`, fingerprint mismatch, unknown org, out-of-order replay                                                                                                                                                                       | Local Unit (`vitest`)                             | **PASS**                                   |
| `T0M32SigningRevocationObservability.test.ts` (Test 3) | Redis down at startup (`DEGRADED`), publish failure (`LOCAL_ONLY_RECONCILIATION_PENDING`), missed-message disconnect/reconnect epoch invalidation, PostgreSQL outage after staleness expiry -> fail-closed `SIGNING_REVOCATION_STATE_UNVERIFIED` (`503`), provider local callback failure                                                                            | Local Unit (`vitest`)                             | **PASS**                                   |
| `T0M32SigningRevocationObservability.test.ts` (Test 4) | Mid-sign revocation G2 withhold barrier (`MOCKED` delayed HSM signer), concurrent double-revoke conflict (`409`), rolled-back DB transaction emits zero Redis messages                                                                                                                                                                                               | Local Unit (`vitest`)                             | **PASS**                                   |
| `T0M32SigningRevocationObservability.test.ts` (Test 5) | Protected `/metrics` (`401`/`403`/`200`), all 6 `veyonix_signing_*` families, zero high-cardinality/secret leakage, `/health/ready` (`503` degraded) vs `/health/live` (`200`), graceful shutdown during active event handling & active signing, repeated init/shutdown listener cleanup                                                                             | Local Unit (`vitest`)                             | **PASS**                                   |
| `SigningRevocationMultiReplica.e2e.test.ts` (Test 1)   | Two live Fastify `createApp()` replicas + restarted 3rd replica on real PostgreSQL RLS (`veyonix_runtime`) + real Redis Pub/Sub: readiness `ok`, Org A revocation on Replica A -> Replica B convergence, Org B unaffected on A/B/C, terminal `REVOKED` 409s, restarted Replica C lazy PG RLS reconciliation, protected `/metrics` `401` vs `200` with bounded labels | Hosted CI (`PG 17 + Redis 7` & `PG 18 + Redis 8`) | **Executed in Hosted CI (recorded on PR)** |

---

## 8. Local Verification Evidence

Executed on the clean isolated worktree for branch `feat/t0m32-signing-revocation-observability`:

| Check                            | Command                                                                                                                                                                                 | Exit Code | Result                                                                  |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- | ----------------------------------------------------------------------- |
| Workspace typecheck              | `pnpm typecheck`                                                                                                                                                                        | `0`       | **PASS** (0 errors across all workspaces)                               |
| Test file strict typecheck       | `tsc --project /tmp/t0m32-test-typecheck.json --noEmit` (including both new unit & E2E test files)                                                                                      | `0`       | **PASS** (0 errors in T0M.32 source & tests)                            |
| Workspace lint + new test ESLint | `pnpm lint` & `pnpm --filter @veyonix/backend exec eslint tests/unit/security/T0M32SigningRevocationObservability.test.ts tests/e2e/security/SigningRevocationMultiReplica.e2e.test.ts` | `0`       | **PASS** (0 errors, 0 warnings)                                         |
| Formatting check                 | `pnpm exec prettier --check <all modified & new files>`                                                                                                                                 | `0`       | **PASS**                                                                |
| Backend production build         | `pnpm --filter @veyonix/backend build`                                                                                                                                                  | `0`       | **PASS**                                                                |
| Backend unit test suite          | `pnpm --filter @veyonix/backend exec vitest run tests/unit`                                                                                                                             | `0`       | **PASS — 22/22 test files, 154/154 tests passed (0 failed, 0 skipped)** |
| Production dependency audit      | `pnpm audit --prod --audit-level=high`                                                                                                                                                  | `0`       | **PASS** (0 critical, 0 high)                                           |
| Git whitespace & secret scan     | `git diff --check` + private key/token/scratch-path regex scan                                                                                                                          | `0`       | **PASS (CLEAN)**                                                        |

_Local environment note:_ PostgreSQL is not installed on the local workstation, so full PostgreSQL + Redis integration and E2E suites (including `SigningRevocationMultiReplica.e2e.test.ts`) execute on GitHub Actions hosted CI across both `PostgreSQL 17 + Redis 7` and `PostgreSQL 18 + Redis 8` matrix jobs on the pull request.

---

## 9. Acceptance Criteria Verification (`T032-01` – `T032-16`)

| ID        | Requirement                                                                                                                                            | Status                                                   | Evidence                                                                                                                                                                                                            |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `T032-01` | Security design note documents authority, consistency tiers, failure semantics, tenant isolation, audit/metrics                                        | **PASS**                                                 | `T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md`                                                                                                                                                                    |
| `T032-02` | Multi-replica revocation propagates post-commit from Replica A to Replica B                                                                            | **PASS**                                                 | `SigningRevocationCoordinator.ts`, Unit Test 1, E2E Test 1                                                                                                                                                          |
| `T032-03` | PostgreSQL remains sole authority; Redis event is an invalidation hint verified under RLS before latching                                              | **PASS**                                                 | `SigningRevocationCoordinator.ts`, Unit Test 2 (forged/fingerprint-mismatch/unknown-org rejected)                                                                                                                   |
| `T032-04` | Tenant isolation preserved; Org A revocation never blocks Org B (F2 cross-tenant DoS closed)                                                           | **PASS**                                                 | `TrustLifecycleController.ts`, Unit Test 1, E2E Test 1                                                                                                                                                              |
| `T032-05` | Terminal `REVOKED` invariant enforced across `revokeKey` and `publishBundle` (F5); `RETIRED` never latches                                             | **PASS**                                                 | `TrustLifecycleController.ts`, Unit Test 1, E2E Test 1                                                                                                                                                              |
| `T032-06` | G1 linearizability for rollback Tx 2 (`trust-bundle:<org>` advisory lock, F6) + G2 bounded-staleness & mid-sign withhold barrier                       | **PASS**                                                 | `AdminPolicyController.ts`, `PolicySigningService.ts`, `TrustBundleSigningService.ts`, Unit Test 4                                                                                                                  |
| `T032-07` | Rolled-back DB transactions emit zero Pub/Sub messages; publish failures never undo commits                                                            | **PASS**                                                 | `TrustLifecycleController.ts`, Unit Tests 3 & 4                                                                                                                                                                     |
| `T032-08` | Startup reconciliation & disconnect/reconnect epoch invalidation recover missed messages                                                               | **PASS**                                                 | `SigningRevocationCoordinator.ts`, Unit Test 3, E2E Test 1 (Replica C)                                                                                                                                              |
| `T032-09` | Fail-closed behavior (`SIGNING_REVOCATION_STATE_UNVERIFIED` / `503`) when PostgreSQL is unavailable beyond staleness window                            | **PASS**                                                 | `SigningRevocationCoordinator.ts`, `error-handler.ts`, Unit Test 3                                                                                                                                                  |
| `T032-10` | Adversarial Pub/Sub inputs (duplicate, malformed, oversized, unsupported version, out-of-order, forged) handled safely without DoS or state corruption | **PASS**                                                 | `SigningRevocationEvent.ts`, `SigningRevocationCoordinator.ts`, Unit Test 2                                                                                                                                         |
| `T032-11` | Signing lifecycle auditability with zero secret leakage                                                                                                | **PASS (Structured Pino) / PENDING (DB Enum Migration)** | Atomic in-TX DB audit preserved; `SigningAuditEmitter.ts` emits redacted structured lifecycle events; persisted `IdentityAuditAction` enum extension documented under stop-and-propose (§8) awaiting owner approval |
| `T032-12` | Bounded-cardinality Prometheus metrics (all 6 `veyonix_signing_*` families) exposed only via ops-authenticated `/metrics`                              | **PASS**                                                 | `metrics.registry.ts`, `signing-metrics.ts`, Unit Test 5, E2E Test 1                                                                                                                                                |
| `T032-13` | Redacted `signingRevocationSync` health in `/health/ready`, `/health/startup`, `/health/`; `/health/live` stays dependency-free `200`                  | **PASS**                                                 | `health/presentation/routes/index.ts`, Unit Test 5, E2E Test 1                                                                                                                                                      |
| `T032-14` | Graceful shutdown drains active handlers, removes Redis listeners, and cleans up resources without leaks                                               | **PASS**                                                 | `SigningRevocationCoordinator.ts`, `container.ts`, Unit Test 5                                                                                                                                                      |
| `T032-15` | All 9 required `Veyonix CI` checks (including live PG 17/18 + Redis 7/8 & Docker SIGTERM) and applicable `Supply-Chain` checks pass on PR head         | **VERIFIED ON PR**                                       | Recorded on the reviewable PR against exact PR head SHA                                                                                                                                                             |
| `T032-16` | Protected files untouched, spend USD 0.00, release gates & `NOT FOR PRODUCTION DEPLOYMENT` preserved, PR left open for owner review                    | **PASS**                                                 | Section 2.3 & Section 10                                                                                                                                                                                            |

---

## 10. Remaining Risks, Next Owner Decisions & Preserved Release Gates

1. **Owner Migration Decision (Optional Follow-Up):** Approve or defer the additive `IdentityAuditAction` enum migration proposed in `T0M32_SIGNING_REVOCATION_CONSISTENCY_DESIGN.md` §8 if persisted `audit_logs` rows (in addition to redacted structured Pino lifecycle logs) are desired for signing runtime lifecycle events.
2. **Owner Review of API-Visible Terminal `REVOKED` Hardening:** Confirm acceptance of `409 TRUST_KEY_ALREADY_REVOKED` on repeat revoke and `409 REVOKED_KEY_REUSE_PROHIBITED` on `publishBundle` reactivation attempts.
3. **Preserved Release Blockers (Unchanged by T0M.32):**
   - `RG-09 = PENDING` (Windows 10 22H2 commercial ESU client qualification unavailable under USD 0.00 constraint)
   - `RG-11 = PENDING` (Real PKCS#11/KMS HSM custody implementation & qualification not yet performed)
   - `RG-13 = PENDING` (Production Authenticode & offline trust-anchor release ceremony not yet performed)
   - `RG-18 = BLOCKED` (Dependent on external production trust & qualification gates)
   - **Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 11. T0M.32.1 Addendum — Redis Subscriber Startup Recovery & Supervised Reconnection

- **Mission ID:** `VEYONIX-T0M32.1-REDIS-STARTUP-RECOVERY`
- **Base `main` SHA:** `37cec966ee2cf71921932cb233c6c617abd85df7e064c860091e9be1735f2f8f` (PR #18 merge commit)
- **Branch:** `fix/t0m32-redis-subscriber-startup-recovery`
- **Spend:** **USD 0.00** · **Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT` (all release gates `RG-09/11/13/18` unchanged)

### 11.1 Root Cause & Fix Summary

1. **Defect confirmed in `ioredis@5.11.1`:** When Redis was unavailable at startup, `sub.connect()` rejected before `sub.subscribe(channel)` and `hadConnectedOnce = true` ran. Subsequent `ioredis` reconnection fired `ready` with `hadConnectedOnce === false`, which only toggled the flag without subscribing or invoking `onReconnect()`, wedging the replica permanently in `DEGRADED` (`/health/ready = 503`). Additionally, terminal `end` status or post-connect `SUBSCRIBE` errors lacked client recreation, and `isSubscriberReady()` checked TCP `status === 'ready'` rather than active channel subscription state.
2. **Remediation (`SigningRevocationCoordinator.ts`, `container.ts`, `metrics.registry.ts`, `signing-metrics.ts`):**
   - Replaced the ad-hoc `readyListener` with a single-owner application-managed supervisor (`IDLE -> CONNECTING -> SUBSCRIBING -> SUBSCRIBED / RETRY_SCHEDULED -> CLOSED`) that recreates a fresh `ioredis` client per attempt with `retryStrategy: () => null`, `reconnectOnError: () => false`, `autoResubscribe: false`, and `enableOfflineQueue: false`.
   - Enforced bounded exponential backoff with 25% jitter (`250 ms` base, `15 000 ms` max), monotonic generation fencing, single-flight attempt execution, bounded attempt timeouts, credential-free error sanitization, and strict readiness (`state === 'SUBSCRIBED' && activeClient.status === 'ready'`).
   - Added closed-enum Prometheus counter `veyonix_signing_revocation_subscriber_transitions_total{transition}` and idempotent shutdown cancellation preserving the shared `publisher` client.

### 11.2 Real-Redis & Unit Verification Evidence

- **Unit tests (`T0M321RedisSubscriberSupervisor.test.ts` — 4 tests):** Backoff/jitter bounds, single retry owner enforcement, duplicate `ready`/`close`/`end`, `SUBSCRIBE` failure teardown & recovery, terminal `end` recovery, concurrent `subscribe()`, spurious `onReconnect()` guard, secret/URL redaction, and shutdown during active retry & hung connect.
- **Local real `redis-server` v8.0.6 + real `ioredis@5.11.1` live verification:** Verified bounded startup (`6 ms`, `DEGRADED`) with stopped `redis-server` → live launch of `redis-server` v8.0.6 → automatic recovery without restart (`PUBSUB NUMSUB = 1`, epoch bump, real revocation delivery) → live `SIGTERM` kill & restart of `redis-server` → degrade, automatic re-subscribe (`PUBSUB NUMSUB = 1`), and second revocation delivery.
- **Hosted CI real PostgreSQL RLS + real Redis 7 & Redis 8 E2E (`SigningRevocationRedisRecovery.e2e.test.ts`):** Verifies Tests 1, 2, 3, 4, and 6 across both `PostgreSQL 17 + Redis 7` and `PostgreSQL 18 + Redis 8` using live `ioredis@5.11.1`, real PostgreSQL `withOrgContextForOrg` RLS, real Redis `PUBSUB NUMSUB`, and live Fastify `/health/live` + `/health/ready` routes (results recorded on the PR against the exact PR head SHA).
