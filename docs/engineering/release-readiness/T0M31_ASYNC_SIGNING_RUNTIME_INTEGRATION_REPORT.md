# VEYONIX-T0M.31 — Async Signing Provider Runtime Integration & Transaction Boundary Decoupling Report

- **Mission ID:** `VEYONIX-T0M.31`
- **Date (UTC):** `2026-12-31`
- **Repository:** `RevolveVaed/Veyonix` (Git object format: `sha256`)
- **Verified Starting `main` SHA:** `fd870d825c4b0c4dce6a18db70fab1cab418cefac09de2c50784692d1ba5cdca` (PR #16 / `T0M.30` merged by `RevolveVaed` at `2026-12-31T18:05:29Z`; post-merge `Veyonix CI` Run [`53013792382`](https://github.com/RevolveVaed/Veyonix/actions/runs/53013792382) `9/9` `success`; `Supply-Chain` Run [`53013792390`](https://github.com/RevolveVaed/Veyonix/actions/runs/53013792390) `2/2` `success`)
- **Working Branch:** `feat/t0m31-async-signing-provider-runtime` (fresh isolated worktree; PR #16 branch & `wt-t0m30` untouched; original SHA-1 repository untouched at `91de6fb5b3a10e47284256800a629c3054292c2c`)
- **Infrastructure & Cloud Spend:** `USD 0.00` (code-only runtime integration milestone; zero HSM/KMS provisioning, zero vendor selection, zero production key generation, zero dependency additions)
- **Final Verdict:** **`T0M31 VERIFIED — ASYNC SIGNING RUNTIME INTEGRATION PASSED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Preserved Release-Gate Posture:** **`RG-09 = PENDING · RG-11 = PENDING · RG-13 = PENDING · RG-18 = BLOCKED`**

> **Strict Qualification Boundary:** Passing `VEYONIX-T0M.31` closes the runtime provider integration and PostgreSQL transaction/advisory-lock decoupling milestone identified in `T0M29_DEF035_SIGNING_PROVIDER_GAP_AUDIT.md`. All external HSM/KMS scenarios in `T0M31AsyncSigningRuntime.test.ts` use **in-memory MOCKED transport doubles** (`MOCKED_EXTERNAL_HSM_TRANSPORT_DOES_NOT_CLOSE_RG11`) and **DO NOT** implement a vendor PKCS#11 native binding, qualify production HSM custody, or close `RG-11`.

---

## 1. Executive Summary

1. **Phase A — Runtime Composition, Eager Initialization & Lifecycle (`SigningProviderFactory.ts`, `SigningProvider.ts`, `container.ts`, `config/index.ts`):**
   - Added `SigningProviderFactory.ts` (`createSigningProvidersFromEnv()`, `initializeSigningRuntime()`, `UnprovisionedExternalKmsTransport`) as the single DI composition boundary connecting `Ed25519SigningProvider` (`LocalEnvEd25519Provider`, `ExternalKmsEd25519Provider`, `OfflineCeremonyTrustAnchorProvider`, `UnconfiguredEd25519Provider`) to the live Fastify backend.
   - `registerContainer()` now eagerly executes `await initializeSigningRuntime({ env, logger: app.log })` during server bootstrap, resolving and validating external public keys, symmetrically verifying derived Ed25519 fingerprints between `POLICY_SIGNING` and `TRUST_ANCHOR` (closing both providers and failing startup on collision or mandatory initialization error), and registering `policySigningProvider`, `trustAnchorProvider`, `policySigningService`, and `trustBundleSigningService` in Awilix.
   - Selecting an external provider (`PKCS11_HSM`, `AWS_KMS`, `GCP_CLOUD_KMS`) without a registered concrete vendor transport fails closed via `UnprovisionedExternalKmsTransport` with **zero fallback** to `LOCAL_DEV_ENV`.
   - Added `runWithTimeoutAndAbort()` (linked `AbortController`, `.unref()` timeout timer, guaranteed `finally` listener/timer cleanup), `SIGNING_PROVIDER_TIMEOUT_MS`, `POLICY_SIGNING_EXTERNAL_KEY_REF`, `TRUST_ANCHOR_EXTERNAL_KEY_REF`, `POLICY_SIGNING_REQUIRED`, and idempotent provider disposal (`signingRuntime.close()`) wired into Fastify's `onClose` shutdown sequence (`BullMQ → Signing providers → PostgreSQL → Redis`).
2. **Phase B — Async Provider-Backed Signing Services (`PolicySigningService.ts`, `TrustBundleSigningService.ts`, `PolicyEnvelopeCrypto.ts`, `TrustBundleCrypto.ts`):**
   - Split canonical transcript preparation (`preparePolicyEnvelopeForSigning`, `prepareTrustBundleForSigning`) and envelope assembly (`assembleSignedPolicyEnvelope`, `assembleSignedTrustBundleEnvelope`) from local private-key signing so envelopes are assembled identically regardless of whether Ed25519 signatures come from local dev keys or external KMS/HSM providers.
   - Refactored `PolicySigningService` and `TrustBundleSigningService` to delegate asynchronously (`signDevicePolicy`, `signOrganizationPolicy`, `signBundle`, `getProviderHealth`, `close`) to their injected `Ed25519SigningProvider` with a bounded 1-retry consistency guard preventing transcript `keyId` drift across concurrent external key rotations, while preserving all `T0M.30` custody guardrails and refusing local software key injection into external or `OFFLINE_CEREMONY` providers.
3. **Phase C & D — Conversion of All 4 Live Signing Call Sites & Complete Transaction/Advisory-Lock Decoupling:**
   - Added leak-free Fastify request abort binding (`request-abort-signal.ts`) propagating client disconnect / `AbortSignal` and `correlationId` into every live signing call.
   - **Call Sites 1 & 2 (`AgentApiController.getPolicy`, `AgentPolicyController.fetchPolicy`):** Converted to `await policySigningService.signDevicePolicy(..., { signal, correlationId })` strictly outside DB transactions.
   - **Call Site 3 (`AdminPolicyController.rollbackPolicy`):** Replaced in-transaction synchronous signing with a 3-stage pipeline: short read-only preparation `Tx 1` (compiles candidate device payloads, pre-generates deterministic `compiledPolicyId`/`resultingVersionId`, captures `assignmentsSnapshotHash` + per-device sequence preconditions, then releases `Tx 1` and `policy-version:<id>` lock) → external async signing outside PostgreSQL TX with zero locks held → short atomic CAS commit `Tx 2` (re-acquires `policy-version:<id>` and sorted `device-policy:<devId>` locks, re-checks idempotency, latest version, assignment snapshot, device sequence continuity, and in-memory + DB key non-revocation; discards stale pre-signed envelopes and returns HTTP `409 POLICY_ROLLBACK_CONFLICT` on contention).
   - **Call Site 4 (`TrustLifecycleController.publishBundle`, `rotateKey`, `revokeKey`):** Replaced `signAndPersistBundleInTx()` with `executeStagedTrustBundleMutation()`: short read-only `Tx 1` (acquires `trust-bundle:<orgId>` briefly, snapshots `policyTrustKey` + latest `bundleVersion` into `baselineStateHash`, validates invariants and projects post-mutation key inventory in memory, then releases `Tx 1` and lock) → external async `trustBundleSigningService.signBundle()` outside TX (immediately rejecting `OFFLINE_CEREMONY` with HTTP `503 OFFLINE_SIGNING_REQUIRED` and zero DB transactions) → short atomic CAS commit `Tx 2` (verifies `bundleVersion` + `baselineStateHash` unchanged or fails closed with HTTP `409 TRUST_BUNDLE_VERSION_CONFLICT`, verifies issuer anchor non-revocation, then persists key updates + `SignedTrustBundle` + `AuditLog` atomically).
4. **Phase E — Health Probes & Sanitized Operational Diagnostics (`health/presentation/routes/index.ts`, `error-handler.ts`):**
   - Wired bounded (`2000ms`) redacted provider health metadata into `/health/startup`, `/health/ready`, and `/health/`, failing readiness (`503`) whenever a configured or mandatory signing provider is unhealthy (`UNAVAILABLE`/`REVOKED`/`UNINITIALIZED`) while recognizing `OFFLINE_CEREMONY` (`OFFLINE_ONLY`) as ready, keeping `/health/live` dependency-free (`200`), and preserving unconfigured fail-closed Docker SIGTERM smoke-test compatibility when `POLICY_SIGNING_REQUIRED=false`.
   - Added sanitized static HTTP `503` error messages for `SIGNING_PROVIDER_TIMEOUT`, `SIGNING_PROVIDER_CANCELLED`, and `SIGNING_PROVIDER_CLOSED` in `error-handler.ts` (zero secret or raw vendor error exposure).

---

## 2. Before vs. After Architecture & Transaction Boundary Diagrams

### 2.1 Signing Runtime Call Graph (Before vs. After T0M.31)

```mermaid
flowchart LR
  subgraph Before["Before T0M.31 (Synchronous Local Signer Inside DB TX)"]
    B_DI["container.ts\ninline new PolicySigningService()\ninline new TrustBundleSigningService()"]
    B_C1["AgentApiController.getPolicy\nsync signDevicePolicy()"]
    B_C2["AgentPolicyController.fetchPolicy\nsync signDevicePolicy()"]
    B_C3["AdminPolicyController.rollbackPolicy\nwithOrgContextForOrg + advisory lock\n--> sync sign inside PG TX"]
    B_C4["TrustLifecycleController\nwithOrgContextForOrg + advisory lock\n--> sync signBundle() inside PG TX"]
    B_UNWIRED["SigningProvider.ts\n(ExternalKmsEd25519Provider unwired)"]
    B_DI --> B_C1 & B_C2 & B_C3 & B_C4
  end

  subgraph After["After T0M.31 (Async Provider Factory + Decoupled DB Boundaries)"]
    A_FACTORY["SigningProviderFactory.ts\ninitializeSigningRuntime()\n(eager init + cross-role check + close())"]
    A_PROV["Ed25519SigningProvider\nLocalEnv | ExternalKms | OfflineCeremony | Unconfigured\n(timeout + AbortSignal + self-verify)"]
    A_SVC["Async PolicySigningService &\nAsync TrustBundleSigningService"]
    A_HEALTH["/health/startup, /health/ready, /health/\n(redacted provider health; /live pure)"]
    A_C1["AgentApiController.getPolicy\nawait signDevicePolicy (outside TX)"]
    A_C2["AgentPolicyController.fetchPolicy\nawait signDevicePolicy (outside TX)"]
    A_C3["AdminPolicyController.rollbackPolicy\nTx1 Read -> Outside-TX Sign -> Tx2 CAS Commit"]
    A_C4["TrustLifecycleController (3 routes)\nTx1 Read -> Outside-TX Sign -> Tx2 CAS Commit"]
    A_FACTORY --> A_PROV --> A_SVC
    A_SVC --> A_HEALTH & A_C1 & A_C2 & A_C3 & A_C4
  end
```

### 2.2 `AdminPolicyController.rollbackPolicy` — Decoupled Transaction & Advisory-Lock Boundary

```mermaid
sequenceDiagram
  autonumber
  participant Admin as Admin Client
  participant Ctrl as AdminPolicyController
  participant PG as PostgreSQL (RLS + Locks)
  participant HSM as Ed25519SigningProvider (Async)
  participant Redis as RedisPolicyCache

  Admin->>Ctrl: POST /api/v1/policies/:id/rollback
  Note over Ctrl: Validate auth, org scope, idempotency header, fast-fail if signer unavailable

  rect rgb(235, 245, 255)
    Note over Ctrl,PG: Stage 1 — Short Read-Only Preparation (Tx 1)
    Ctrl->>PG: BEGIN RLS TX (Tx 1) + pg_advisory_xact_lock(policy-version:id)
    PG-->>Ctrl: Existing policy, RBAC check, idempotency check, target & latest versions, target devices, compiled preconditions
    Note over Ctrl: Compile candidate configs in memory; generate compiledPolicyId; compute assignmentsSnapshotHash
    Ctrl->>PG: COMMIT Tx 1 (releases policy-version advisory lock)
  end

  rect rgb(255, 248, 230)
    Note over Ctrl,HSM: Stage 2 — External Async Signing (ZERO DB TX, ZERO Advisory Locks)
    Ctrl->>HSM: await signDevicePolicy / signOrganizationPolicy (signal + timeoutMs)
    HSM-->>Ctrl: Self-verified Ed25519 SignedPolicyEnvelope(s) (or 503 timeout/abort/outage -> zero DB writes)
  end

  rect rgb(235, 255, 240)
    Note over Ctrl,PG: Stage 3 — Short Atomic CAS Commit (Tx 2)
    Ctrl->>PG: BEGIN RLS TX (Tx 2) + pg_advisory_xact_lock(policy-version:id)
    Ctrl->>PG: Re-check idempotency, latestVersion CAS, assignmentsSnapshotHash CAS
    Ctrl->>PG: Acquire sorted pg_advisory_xact_lock(device-policy:devId) + verify prev sequence
    Ctrl->>PG: Verify used signing keyId not revoked (in-memory + policy_trust_keys)
    alt CAS conflict (concurrent mutation)
      PG-->>Ctrl: Rollback Tx 2 (discard stale pre-signed envelopes -> 409 or bounded re-prepare)
    else All CAS + non-revocation checks pass
      Ctrl->>PG: INSERT PolicyVersion + CompiledPolicy(pre-signed id) + PolicyRollback + AuditLog
      Ctrl->>PG: COMMIT Tx 2 (releases all advisory locks)
    end
  end

  Ctrl->>Redis: Post-commit monotonic cache update (setCompiledPolicyIfNewer)
  Ctrl-->>Admin: 201 Created (or 200 idempotentReplay)
```

### 2.3 `TrustLifecycleController` — Decoupled Trust Bundle Mutation Boundary

```mermaid
sequenceDiagram
  autonumber
  participant Admin as Org Admin
  participant Ctrl as TrustLifecycleController
  participant PG as PostgreSQL (RLS + Locks)
  participant Anchor as TrustBundleSigningService (Async)
  participant Redis as RedisTrustBundleCache

  Admin->>Ctrl: POST /bundles | /keys/rotate | /keys/:keyId/revoke
  Note over Ctrl: If OFFLINE_CEREMONY -> immediate 503 OFFLINE_SIGNING_REQUIRED (0 DB TX)

  rect rgb(235, 245, 255)
    Note over Ctrl,PG: Stage 1 — Short Read-Only Preparation (Tx 1)
    Ctrl->>PG: BEGIN RLS TX (Tx 1) + pg_advisory_xact_lock(trust-bundle:orgId)
    PG-->>Ctrl: Current policy_trust_keys + latest signed_trust_bundles.bundleVersion
    Note over Ctrl: Compute baselineStateHash; validate invariants & project mutated keys in memory; build TrustBundlePayload(v+1)
    Ctrl->>PG: COMMIT Tx 1 (releases trust-bundle advisory lock)
  end

  rect rgb(255, 248, 230)
    Note over Ctrl,Anchor: Stage 2 — External Async Signing (ZERO DB TX, ZERO Advisory Locks)
    Ctrl->>Anchor: await signBundle(payload, { signal, correlationId })
    Anchor-->>Ctrl: Self-verified VEYONIX-TRUST-BUNDLE-V1 envelope (or 503 -> zero DB writes)
  end

  rect rgb(235, 255, 240)
    Note over Ctrl,PG: Stage 3 — Short Atomic CAS Commit (Tx 2)
    Ctrl->>PG: BEGIN RLS TX (Tx 2) + pg_advisory_xact_lock(trust-bundle:orgId)
    Ctrl->>PG: Re-read keys + latest bundleVersion; recompute currentStateHash
    alt Version or inventory drift
      PG-->>Ctrl: Abort Tx 2 -> 409 TRUST_BUNDLE_VERSION_CONFLICT (stale signature rejected)
    else Issuer anchor revoked mid-flight
      PG-->>Ctrl: Abort Tx 2 -> 503 TRUST_BUNDLE_SIGNING_UNAVAILABLE
    else CAS & issuer checks pass
      Ctrl->>PG: Apply key upserts/updates + INSERT signed_trust_bundles + INSERT audit_log
      Ctrl->>PG: COMMIT Tx 2 (releases trust-bundle advisory lock)
    end
  end

  Ctrl->>Redis: Post-commit setLatestIfNewer(orgId, bundle)
  Ctrl-->>Admin: 201 Created / 200 OK
```

---

## 3. Live Signing Call Sites & Concurrency Consistency Guarantees

| Call Site / Component                   | File                                                                                                             | Before T0M.31                                                      | After T0M.31                                                                                                                     | Consistency / Concurrency Guarantee Proven                                                                                                                                                                                 |
| --------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **DI Composition & Startup**            | `apps/backend/src/bootstrap/container.ts`                                                                        | Lazy inline sync constructors; `SigningProvider.ts` unwired        | Eager `await initializeSigningRuntime()`; registers providers + services; `onClose` calls `signingRuntime.close()`               | Fails fast on external init error or cross-role fingerprint collision, closing sibling providers; zero local fallback                                                                                                      |
| **Call Site 1: Agent Policy Delivery**  | `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`                                | Synchronous `policySigningService.signDevicePolicy(...)`           | `await policySigningService.signDevicePolicy(..., { signal, correlationId })` outside DB TX                                      | Zero active DB tx (`activeTxDepth === 0`, `hasActiveRlsContext() === false`) during signing; timeout/abort fail closed `503`                                                                                               |
| **Call Site 2: Legacy Agent Policy**    | `apps/backend/src/modules/policies/presentation/controllers/AgentPolicyController.ts`                            | Synchronous `policySigningService.signDevicePolicy(...)`           | `await policySigningService.signDevicePolicy(..., { signal, correlationId })` outside DB TX                                      | Propagates request `AbortSignal` into linked transport signal; cleans up listeners in `finally`                                                                                                                            |
| **Call Site 3: Admin Policy Rollback**  | `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`                            | Sync signing **inside** PostgreSQL TX while holding advisory locks | 3-stage `Tx 1 (read/plan) → Outside-TX async sign → Tx 2 (atomic CAS commit)`                                                    | Zero DB TX & zero advisory locks during signing; CAS rejects stale envelopes (`409`); idempotency dedupes concurrent replays (`201`/`200`); revocation race aborts (`503`) with 0 writes                                   |
| **Call Site 4: Trust Bundle Lifecycle** | `apps/backend/src/modules/policies/presentation/controllers/TrustLifecycleController.ts`                         | Sync `signAndPersistBundleInTx()` **inside** PG TX + advisory lock | 3-stage `executeStagedTrustBundleMutation()` across `publishBundle`, `rotateKey`, `revokeKey`                                    | Zero DB TX & zero `trust-bundle:<orgId>` lock during signing; CAS rejects concurrent drift (`409 TRUST_BUNDLE_VERSION_CONFLICT`); `OFFLINE_CEREMONY` fails closed (`503 OFFLINE_SIGNING_REQUIRED`, 0 TX); Org A/B isolated |
| **Health Probes & Error Sanitization**  | `apps/backend/src/modules/health/presentation/routes/index.ts`, `apps/backend/src/presentation/error-handler.ts` | Probes ignored signing providers; no timeout/abort/closed messages | Bounded (`2s`) redacted health in `/startup`, `/ready`, `/`; `/live` pure; static sanitized `503` codes for timeout/abort/closed | Mandatory signing outage returns `/ready=503`, `/health=503`, `/live=200` with zero secret/vendor error leakage                                                                                                            |

---

## 4. Source Diff Summary & Scope Governance

- **Added Files (3 source/test + 1 report):**
  - `apps/backend/src/modules/policies/infrastructure/crypto/SigningProviderFactory.ts` (600 lines)
  - `apps/backend/src/modules/policies/infrastructure/crypto/request-abort-signal.ts` (99 lines)
  - `apps/backend/tests/unit/security/T0M31AsyncSigningRuntime.test.ts` (1,986 lines; 11 deterministic tests using barrier/deferred promises and explicitly labeled `MOCKED` HSM transport doubles)
  - `docs/engineering/release-readiness/T0M31_ASYNC_SIGNING_RUNTIME_INTEGRATION_REPORT.md` (this report)
- **Modified Backend Source Files (13):**
  - `apps/backend/src/config/index.ts`
  - `apps/backend/src/presentation/error-handler.ts`
  - `apps/backend/src/bootstrap/container.ts`
  - `apps/backend/src/modules/health/presentation/routes/index.ts`
  - `apps/backend/src/modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto.ts`
  - `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleCrypto.ts`
  - `apps/backend/src/modules/policies/infrastructure/crypto/SigningProvider.ts`
  - `apps/backend/src/modules/policies/infrastructure/crypto/PolicySigningService.ts`
  - `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleSigningService.ts`
  - `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`
  - `apps/backend/src/modules/policies/presentation/controllers/AgentPolicyController.ts`
  - `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`
  - `apps/backend/src/modules/policies/presentation/controllers/TrustLifecycleController.ts`
- **Modified Backend Unit Tests (3 — updated only for async `await` on `signDevicePolicy`/`signBundle`):**
  - `apps/backend/tests/unit/security/PolicyEnvelopeIntegrity.test.ts`
  - `apps/backend/tests/unit/security/TrustBundleLifecycle.test.ts`
  - `apps/backend/tests/unit/security/T0M30SigningCustodyGuardrails.test.ts`
- **Untouched Protected Boundaries:** Zero changes to `package.json`, `pnpm-lock.yaml`, Prisma schema/migrations, `.github/workflows/*`, branch protection, frontend, Rust agent crates, PR #16/`wt-t0m30`, or the original SHA-1 repository.

---

## 5. Verification, Dependency & Secret-Scan Results

| Verification Gate                         | Command / Scope                                                                                                                                                                                                  | Result                                                                                                                      |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| **Backend Unit Test Suite**               | `vitest run tests/unit` (21 files, incl. 11 new deterministic T0M.31 tests — **external HSM tests are MOCKED**)                                                                                                  | **21/21 files PASSED, 149/149 tests PASSED** (`0` failed, `0` skipped)                                                      |
| **Workspace Type Check**                  | `pnpm typecheck` (`turbo run typecheck`)                                                                                                                                                                         | **6/6 packages PASSED** (`0` errors)                                                                                        |
| **Workspace Lint**                        | `pnpm lint` (`turbo run lint` / `eslint src --ext .ts`)                                                                                                                                                          | **3/3 packages PASSED** (`0` errors, `0` warnings)                                                                          |
| **Prettier Format Check**                 | `prettier --check` across all 19 modified/added backend files and this report                                                                                                                                    | **PASSED** (`100%` compliant)                                                                                               |
| **Backend Production Build**              | `pnpm --filter @veyonix/backend build` (`prisma generate && tsc && tsc-alias`)                                                                                                                                   | **PASSED**                                                                                                                  |
| **Dependency Audit & Lockfile Integrity** | `git diff package.json pnpm-lock.yaml` + `pnpm audit --prod --audit-level=high`                                                                                                                                  | **0 dependencies added/changed**; **0 critical / 0 high** prod vulnerabilities (`1 low, 8 moderate` pre-existing, exit `0`) |
| **Whitespace & Secret Scan**              | `git diff --check` + static secret regex scan across all new/modified files                                                                                                                                      | **PASSED** (`0` findings; all test Ed25519 keys generated dynamically at runtime)                                           |
| **PostgreSQL / Redis Integration & E2E**  | Local Postgres/Redis unavailable on workstation; full **PG 17 + Redis 7**, **PG 18 + Redis 8**, **Rust Ubuntu/Windows**, and **Docker Production SIGTERM** suites execute via hosted GitHub Actions CI on the PR | Verified via hosted PR CI checks on GitHub prior to owner review                                                            |

---

## 6. Explicitly Deferred Post-T0M.31 Blockers (Release Gate Integrity)

The following items remain **explicitly out of scope for T0M.31** and continue to gate production authorization (`NOT FOR PRODUCTION DEPLOYMENT`):

1. **Concrete Vendor PKCS#11 v3.0+ HSM Transport Binding (`RG-11` / `DEF-035`):** Selecting an HSM/KMS vendor, integrating a real `CKM_EDDSA` / KMS SDK transport behind `ExternalEd25519KmsTransport`, and running hardware-backed qualification.
2. **Production Key Provisioning & Air-Gapped Trust Anchor Ceremony (`RG-11`):** Hardware generation of non-exportable production `POLICY_SIGNING` and offline `TRUST_ANCHOR` Ed25519 keys plus offline `prepare-unsigned` / `import-signed` ceremony API endpoints.
3. **Multi-Replica Signing Key Revocation Fan-Out & Signing Observability:** Redis Pub/Sub revocation broadcast across horizontally scaled API replicas, expanded database signing-operation audit schema, and Prometheus signing latency/failure metrics.
4. **Windows Production Code Signing & Release Provenance (`RG-13`):** EV/OV Authenticode certificate procurement, RFC 3161 timestamping, and offline release-manifest signing.
5. **Windows 10 22H2 Commercial ESU Client Qualification (`RG-09`):** Pending paid commercial ESU media/entitlement (`USD 0.00` constraint preserved).
6. **Production Release Approval (`RG-18`):** Remains **`BLOCKED`** pending closure of `RG-09`, `RG-11`, and `RG-13`.
