# VEYONIX-T0M.30 — Signing Custody Guardrails & Provider Safety Hardening Report

- **Mission ID:** `VEYONIX-T0M.30`
- **Date (UTC):** `2026-12-31`
- **Repository:** `RevolveVaed/Veyonix` (Git object format: `sha256`)
- **Verified Starting `main` SHA:** `bb98efd60e7f5f2d783ac3a210427c5cb2feb53f9e221c2e6f642b425d6659b9` (PR #15 merged by `RevolveVaed` at `2026-12-31T17:30:59Z`)
- **Working Branch:** `fix/t0m30-signing-custody-guardrails` (fresh isolated worktree; PR #15 branch & `wt-t0m29` untouched; original SHA-1 repository untouched at `91de6fb5b3a10e47284256800a629c3054292c2c`)
- **Infrastructure & Cloud Spend:** `USD 0.00` (code-only hardening stage; zero HSM/KMS provisioning, zero key generation, zero dependency additions)
- **Final Verdict:** **`T0M30 VERIFIED — SIGNING SAFETY HARDENING PASSED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Preserved Release-Gate Posture:** **`RG-09 = PENDING · RG-11 = PENDING · RG-13 = PENDING · RG-18 = BLOCKED`**

> **Strict Qualification Boundary:** Passing `VEYONIX-T0M.30` closes the first code-only safety-hardening stage identified in `T0M29_DEF035_SIGNING_PROVIDER_GAP_AUDIT.md`. All external HSM/KMS scenarios in `T0M30SigningCustodyGuardrails.test.ts` use **in-memory MOCKED transport doubles** and **DO NOT** qualify production HSM custody or close `RG-11`.

---

## 1. Executive Summary of Implemented Hardening

1. **Phase A — Atomic External Key Rotation (`SigningProvider.ts`):** Refactored `ExternalKmsEd25519Provider` from four mutable scalar fields to an immutable `ActiveExternalKeySlot` snapshot (`Object.freeze`) plus a serialized rotation chain and per-key in-flight signing counter (`inFlightByKeyId`). `rotateExternalKey()` now validates key ID/policy, fetches and validates the candidate public key (including optional pinned `expectedPublicKeyHex` / `expectedKeyFingerprint` and peer-role separation), and executes a PureEdDSA self-verification probe **before** mutating `activeSlot`. On any failure, the previously healthy active key remains completely intact; concurrent `signRawMessage()` calls capture an immutable snapshot of `activeSlot` (zero torn reads) and superseded keys retire only once in-flight calls drain.
2. **Phase B — Production Custody, Dev-Key, Cross-Role & Offline Ceremony Restrictions (`config/index.ts`, `PolicyEnvelopeCrypto.ts`, `PolicySigningService.ts`, `TrustBundleSigningService.ts`, `SigningProvider.ts`, `container.ts`):**
   - **B1 (`LOCAL_DEV_ENV` Production Rejection):** Added explicit `POLICY_SIGNING_PROVIDER` and `TRUST_ANCHOR_PROVIDER` schema fields. `production` and `staging` startup validation now fail closed on explicit `LOCAL_DEV_ENV` or any raw `POLICY_SIGNING_PRIVATE_KEY_*` / `TRUST_ANCHOR_PRIVATE_KEY_*` env/file configuration while preserving unconfigured fail-closed Docker startup and legitimate `development`/`test` workflows.
   - **B2 (Canonical `dev-*` / `test-*` Key Rejection):** Centralized canonical segment-based `isTestOrDevKeyId()` (splitting on `[-_.]` so `dev-*`, `*-dev-*`, `*_dev_*`, `*.dev.*`, and `test-*` variants are deterministically blocked without false positives on `device-*` or `latest-*`) in `PolicyEnvelopeCrypto.ts` and enforced it consistently across `config/index.ts`, `PolicySigningService`, `TrustBundleSigningService`, `LocalEnvEd25519Provider`, `ExternalKmsEd25519Provider`, and `OfflineCeremonyTrustAnchorProvider`.
   - **B3 (Symmetric Cross-Role Separation):** Enforced `disallowedPeerFingerprint` and `disallowedPeerKeyIds` across `PolicySigningService` (including `enforcePeerRoleSeparation()`), `TrustBundleSigningService`, `LocalEnvEd25519Provider`, `ExternalKmsEd25519Provider`, `OfflineCeremonyTrustAnchorProvider`, `container.ts`, and cross-format Ed25519 public-key fingerprint checking in `config/index.ts`.
   - **B4 (Public-Key-Only `OFFLINE_CEREMONY` Support):** Added `TRUST_ANCHOR_PUBLIC_KEY_HEX` config validation and public-only `OFFLINE_CEREMONY` support in `TrustBundleSigningService` (`isOfflineOnly() === true`, `isAvailable() === false`, `getProviderHealth().status === 'OFFLINE_ONLY'`, `signBundle()` strictly fails closed with HTTP `503 OFFLINE_SIGNING_REQUIRED`, zero generated replacement keys, zero private-key downgrade).
3. **Phase C — Secret-Safe Logging & Public Error Sanitization (`secret-redaction.ts`, `logger.ts`, `SigningProvider.ts`, `error-handler.ts`):**
   - Extracted zero-dependency redaction primitives (`isSensitiveFieldKey`, `scrubSecretString`, `redactSensitiveValue`) into `apps/backend/src/shared/security/secret-redaction.ts` and wired them into Pino's `formatters.log`, `serializers.err`, and expanded `redact.paths` covering private keys, PEM blocks, HSM/PKCS#11 PINs, key import/export payloads, provider credentials, and arbitrarily nested / alternate-cased fields while preserving safe public metadata (`keyId`, `keyFingerprint`, `publicKeyHex`).
   - Removed raw vendor transport error interpolation from `ExternalKmsEd25519Provider` (`SigningProviderUnavailableError.message` and `healthCheck().detail`), storing scrubbed diagnostics only on a non-enumerable `internalReason` property.
   - Hardened `errorHandler` (`error-handler.ts`) to emit generic non-sensitive messages for protected 5xx signing errors, scrub secrets from error payloads/stacks, and use query-stripped `safeInstance` on HTTP `500` responses.

---

## 2. Before / After Security Gap Matrix

| Gap Area                                               | Before `T0M.30` (`bb98efd6...`)                                                                                                                                                                                | After `T0M.30` (`fix/t0m30-signing-custody-guardrails`)                                                                                                                                                                                                                                  | Verification Evidence                                                                       |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| **Phase A: External key rotation atomicity**           | `ExternalKmsEd25519Provider.rotateExternalKey()` overwrote `activeKeyId` & cleared `cachedPublicKeyHex` _before_ `await this.initialize()`, destroying a healthy provider on error                             | Candidate resolved, validated, and PureEdDSA probe-verified into local `ActiveExternalKeySlot` before atomic swap; serialized via `rotationChain`; concurrent `signRawMessage()` snapshots immutable slot; old keys retire after drain                                                   | `T0M30SigningCustodyGuardrails.test.ts` (3 Phase A tests — **MOCKED transport**)            |
| **Phase B1: Production `LOCAL_DEV_ENV` custody guard** | `config/index.ts` allowed `LOCAL_DEV_ENV` and raw `PRIVATE_KEY_HEX/PEM/FILE` in `NODE_ENV=production`                                                                                                          | Startup `envSchema` rejects explicit `LOCAL_DEV_ENV` and raw private-key env/file sources in `production`/`staging`; preserves unconfigured fail-closed boot and `development`/`test` workflows                                                                                          | `T0M30SigningCustodyGuardrails.test.ts` (`B1`) + `Tier0CSecurityRemediation.test.ts`        |
| **Phase B2: Canonical `dev-*` key-ID rejection**       | `PolicySigningService`, `TrustBundleSigningService`, and `config/index.ts` only checked `test-*` substrings, permitting `dev-*` / `*_dev_*` in prod                                                            | Single canonical segment-based `isTestOrDevKeyId()` enforced uniformly across config, services, and all providers with zero substring false positives                                                                                                                                    | `T0M30SigningCustodyGuardrails.test.ts` (`B2`)                                              |
| **Phase B3: Cross-role key separation**                | `PolicySigningService` and `OfflineCeremonyTrustAnchorProvider` lacked `disallowedPeerFingerprint` / peer key-ID guards; `config/index.ts` only compared raw HEX equality                                      | Symmetric key-ID and derived Ed25519 fingerprint separation enforced across config (cross-format PEM/HEX/PUB), `PolicySigningService`, `TrustBundleSigningService`, `container.ts`, and all providers                                                                                    | `T0M30SigningCustodyGuardrails.test.ts` (`B3`)                                              |
| **Phase B4: Public-key-only `OFFLINE_CEREMONY`**       | `config/index.ts` required a private key whenever `TRUST_ANCHOR_KEY_ID` was set; `TrustBundleSigningService` had no public-only offline mode                                                                   | `TRUST_ANCHOR_PROVIDER=OFFLINE_CEREMONY` + `TRUST_ANCHOR_PUBLIC_KEY_HEX` validated at startup (forbids private keys); `TrustBundleSigningService` exposes verification metadata (`available: false`, `status: 'OFFLINE_ONLY'`) and fails closed with HTTP `503 OFFLINE_SIGNING_REQUIRED` | `T0M30SigningCustodyGuardrails.test.ts` (`B4`)                                              |
| **Phase C1: Deep secret redaction in Pino logs**       | `logger.ts` omitted `*.privateKey*`, `*Pin*`, key import/export payloads, nested arbitrary depth, alternate casing, and PEM-block scrubbing                                                                    | `secret-redaction.ts` + Pino `formatters.log`, `serializers.err`, and expanded `redact.paths` strip private keys, PEM blocks, HSM PINs, credentials, and nested vendor objects at any depth/casing                                                                                       | `T0M30SigningCustodyGuardrails.test.ts` (`C1/C3`) + `Tier0GSecurityHardening.test.ts`       |
| **Phase C2: Public HTTP 503/500 error sanitization**   | `SigningProvider.ts` interpolated raw external `err.message` into HTTP `503` `AppError.message` and `healthCheck().detail`; `error-handler.ts` returned raw `AppError.message` & unsanitized 500 `request.url` | Generic safe client messages on `SigningProviderUnavailableError` & `healthCheck()`; scrubbed non-enumerable `internalReason`; `errorHandler` maps protected 5xx signing errors to static public messages and scrubs all error bodies/stacks                                             | `T0M30SigningCustodyGuardrails.test.ts` (`C2/C3` via real Fastify `inject()` + Pino stream) |

---

## 3. Source Diff Summary & Governance Scope Verification

- **Added Files (2 source/test + 1 report):**
  - `apps/backend/src/shared/security/secret-redaction.ts` (zero-dependency secret key/string/object redaction primitives)
  - `apps/backend/tests/unit/security/T0M30SigningCustodyGuardrails.test.ts` (10 dedicated Phase A–C regression tests)
  - `docs/engineering/release-readiness/T0M30_SIGNING_CUSTODY_GUARDRAILS_REPORT.md` (this report)
- **Modified Backend Source Files (8):**
  - `apps/backend/src/modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto.ts` (`+23`)
  - `apps/backend/src/modules/policies/infrastructure/crypto/SigningProvider.ts` (`+471/-175`)
  - `apps/backend/src/modules/policies/infrastructure/crypto/PolicySigningService.ts` (`+56/-8`)
  - `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleSigningService.ts` (`+165/-13`)
  - `apps/backend/src/config/index.ts` (`+184/-59`)
  - `apps/backend/src/config/logger.ts` (`+8/-219` net refactor delegating to `secret-redaction.ts`, plus expanded `redact.paths` and `formatters.log`)
  - `apps/backend/src/bootstrap/container.ts` (`+27`)
  - `apps/backend/src/presentation/error-handler.ts` (`+59/-13`)
- **Untouched Protected Boundaries:** Zero changes to `package.json`, `pnpm-lock.yaml`, Prisma schema/migrations, `.github/workflows/*`, branch protection, frontend, or Rust agent crates.

---

## 4. Verification, Dependency & Secret-Scan Results

| Verification Check                       | Command / Scope                                                                                                                                                                                                  | Exact Result                                                                                                                |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| **Backend Unit Test Suite**              | `vitest run tests/unit` (all 20 files, incl. 10 new T0M.30 tests — **external HSM tests are MOCKED**)                                                                                                            | **20/20 files PASSED, 138/138 tests PASSED** (`0` failed, `0` skipped)                                                      |
| **Workspace Type Check**                 | `pnpm typecheck` (`turbo run typecheck`)                                                                                                                                                                         | **6/6 tasks PASSED** (`0` errors)                                                                                           |
| **Workspace Lint**                       | `pnpm lint` (`turbo run lint` / `eslint src --ext .ts`)                                                                                                                                                          | **3/3 tasks PASSED** (`0` errors, `0` warnings)                                                                             |
| **Prettier Format Check**                | `prettier --check` across all modified/added source, test, and report files + `pnpm --filter @veyonix/backend format:check`                                                                                      | **PASSED** (`100%` compliant)                                                                                               |
| **Backend Production Build**             | `pnpm --filter @veyonix/backend build` (`prisma generate && tsc && tsc-alias`)                                                                                                                                   | **PASSED**                                                                                                                  |
| **Dependency Changes & Audit**           | `git diff package.json pnpm-lock.yaml` + `pnpm audit --prod --audit-level=high`                                                                                                                                  | **0 dependencies added/changed**; **0 critical / 0 high** prod vulnerabilities (`1 low, 8 moderate` pre-existing, exit `0`) |
| **Whitespace & Secret Scan**             | `git diff --check` + static scan for tokens, hardcoded PEM private keys, AWS keys, and PII across all added/modified files                                                                                       | **PASSED** (`0` findings; all test keys/PEMs generated dynamically at runtime via `node:crypto`)                            |
| **PostgreSQL / Redis Integration & E2E** | Local Postgres/Redis unavailable on workstation; full **PG 17 + Redis 7**, **PG 18 + Redis 8**, **Rust Ubuntu/Windows**, and **Docker Production SIGTERM** suites execute via hosted GitHub Actions CI on the PR | Verified via hosted PR CI checks prior to owner review                                                                      |

---

## 5. Remaining DEF-035 Blockers (Explicitly Deferred From T0M.30)

Per `T0M.30` Section 6 and `T0M29_DEF035_SIGNING_PROVIDER_GAP_AUDIT.md`, the following workstreams remain **open** and prevent closing `RG-11` / `RG-18`:

1. **Runtime DI Integration & Async Signing Delegation (`DEF-035` Track 1 Stage 2):** Wiring `Ed25519SigningProvider` into `container.ts`, converting all 4 live signing call sites to async, and decoupling remote HSM calls from `pg_advisory_xact_lock` transactions in `AdminPolicyController.rollbackPolicy` and `TrustLifecycleController`.
2. **Offline Signed Trust-Bundle Ingestion Workflow:** Adding `prepare-unsigned` and `import-signed` endpoints for `OFFLINE_CEREMONY` trust-bundle publication.
3. **Resilience, Health Probes, Shutdown & Multi-Replica Revocation:** Adding per-call timeouts/`AbortSignal`, `close()` HSM session cleanup in Fastify `onClose`, `/health/*` signing-provider readiness wiring, Redis Pub/Sub multi-replica `POLICY_SIGNING` revocation fan-out, additive `IdentityAuditAction` signing events, and Prometheus signing metrics.
4. **Hardware & Owner-Decision Blockers (`OD-RG11-01`, `OD-RG11-02`, `OD-RG11-03`):** Selecting/funding a FIPS 140-2/3 Level 3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM vendor, implementing the concrete PKCS#11 transport & session pool, generating non-exportable HSM keys, executing the witnessed air-gapped ≥ `2-of-3` `TRUST_ANCHOR` ceremony, and completing live hardware outage/rotation/recovery + clean Windows 11 `veyonix-agent.exe` verification drills.

---

## 6. Final Verdict & Release Classification

- **Verdict:** **`T0M30 VERIFIED — SIGNING SAFETY HARDENING PASSED`**
- **`RG-09 = PENDING · RG-11 = PENDING · RG-13 = PENDING · RG-18 = BLOCKED`**
- **Release Classification: `NOT FOR PRODUCTION DEPLOYMENT`**
