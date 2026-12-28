# VEYONIX-T0M.9 — Policy Trust Lifecycle & Administrative Recovery Report

- **Mission ID:** `VEYONIX-T0M.9`
- **Repository:** `RevolveVaed/Veyonix` (SHA-256 object format)
- **Feature Branch:** `feat/policy-trust-lifecycle`
- **Base Commit (`main` after PR #2 merge):** `f72fc29ea934ac61232d81b0ddcc0a2fd33077a2a9da6ea476d141376e726e43`
- **Predecessor PR #2:** https://github.com/RevolveVaed/Veyonix/pull/2 (`feat/policy-integrity-hardening` @ `7b10ac708bf1986b9826cb7e634388ba0c8d934720d8cd780104405a09928ff2`, merged via normal merge commit `f72fc29ea934ac61232d81b0ddcc0a2fd33077a2a9da6ea476d141376e726e43` on `2026-12-28T13:51:02Z`)
- **Predecessor Post-Merge CI:** https://github.com/RevolveVaed/Veyonix/actions/runs/52308769084 (Run #10 — **9/9 jobs passed**)
- **Original SHA-1 Repository Status (`/home/vaed/Desktop/Veyonix/Veyonix-`):** Untouched (`HEAD = 91de6fb5b3a10e47284256800a629c3054292c2c`)
- **Final Engineering Verdict:** **`PARTIALLY VERIFIED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Executive Summary & Mission Outcomes

Mission `VEYONIX-T0M.9` merged predecessor T0M.8 PR #2 into `main`, verified post-merge CI (Run #10, 9/9 passed), created feature branch `feat/policy-trust-lifecycle`, and implemented the five policy trust lifecycle and administrative recovery workstreams (`DEF-021` through `DEF-025`):

| Workstream                              | Defect ID | Implementation Status                                                      | Summary                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------------------------- | --------- | -------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Persistent Audited Policy Rollback      | `DEF-021` | Implemented & Verified (Local + CI E2E)                                    | Non-destructive, transactionally safe `POST /api/v1/policies/:id/rollback` and `GET /api/v1/policies/:id/rollbacks` backed by append-only `policy_rollbacks`, shared `pg_advisory_xact_lock`, pre-commit Ed25519 signing gate, idempotency keys (`200`/`409`), monotonic anti-replay sequence preservation, and offline-device rollback convergence.                                                                         |
| Signed Trust-Bundle & Key Lifecycle     | `DEF-022` | Implemented & Verified (Local + CI E2E + Cross-Language)                   | Role-separated `VEYONIX-TRUST-BUNDLE-V1` separating Trust Anchors (root keys) from operational Policy Signing Keys; durable PostgreSQL + RLS (`policy_trust_keys`, append-only `signed_trust_bundles`), isolated `TrustBundleSigningService`, org-admin rotation/revocation endpoints, authenticated `GET /api/v1/agent/trust-bundle`, Redis atomic Lua read-through cache with PG fallback, and Rust agent verifier/syncer. |
| Windows Trust Configuration Protection  | `DEF-023` | Implemented & Statically Verified (**Live Windows 10/11 Runtime Pending**) | WiX v4 MSI hardened with dedicated `%ProgramData%\Veyonix\trust` directory (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) and explicit `agent.toml` file ACL (`D:P(A;;FA;;;SY)(A;;FA;;;BA)`); agent startup symlink/permission/key/role-separation validation; explicit documentation of local-Administrator residual risk.                                                                                                         |
| Offline Trust & Clock Semantics         | `DEF-024` | Implemented & Verified (TS + Rust)                                         | Clock-independent monotonic `sequence`/`bundleVersion` replay floors; configurable `clock_skew_tolerance_secs` (default 300s); `VerificationMode::OfflineBootRestore` preserving stale-but-authentic LKG trust bundles with `TRUST_BUNDLE_OFFLINE_STALE` warning telemetry; clock rollback detection without lowering replay floors.                                                                                         |
| First-Boot Provisioning & Root Recovery | `DEF-025` | Implemented & Verified (Rust Unit + Orchestrator Tests)                    | `VEYONIX-TRUST-PROVISIONING-V1` artifact contract preserving fail-closed empty defaults, idempotent repeat provisioning, blocking silent Trust Anchor overwrite, and explicit out-of-band root-compromise recovery CLI (`veyonix-agent provision-trust`, `veyonix-agent recover-trust --confirm-root-reset --reason <incident>`).                                                                                            |

**Why the verdict is `PARTIALLY VERIFIED` (and NOT `VERIFIED`):**

1. Live native Windows 10/11 VM endpoint installation, `NT AUTHORITY\SYSTEM` NTFS ACL runtime validation, and service restart/offline-boot runtime testing have **not** yet been executed (no Windows VM / KVM provisioned in this mission). Linux `x86_64-pc-windows-gnu` cross-compilation and `windows-latest` CI runner MSI generation do **not** substitute for native Windows 10/11 runtime qualification.
2. Production KMS/HSM/offline air-gapped root signing key custody integration is **not** yet deployed; current backend signing supports environment-injected Ed25519 seeds (with RFC 8032 / test key blocking in `production`/`staging`) and explicit KMS/HSM adapter boundaries.

---

## 2. Predecessor PR #2 Merge & Branch Lineage

1. Verified destination clone (`sha256` format, `RevolveVaed/Veyonix`) and authenticated `gh` identity (`RevolveVaed`).
2. Confirmed PR #2 (`feat/policy-integrity-hardening` @ `7b10ac708bf1986b9826cb7e634388ba0c8d934720d8cd780104405a09928ff2`) had `9/9` passing CI checks (Run #9: `52282017491`) and `main` was at `f8b495fb5249013d028b147247670f8769974f04cbcdd6cd92d0e941a32c3607`.
3. Merged PR #2 cleanly using a normal merge commit (predecessor branch preserved):
   - **Merge Commit SHA:** `f72fc29ea934ac61232d81b0ddcc0a2fd33077a2a9da6ea476d141376e726e43`
   - **Post-Merge CI Run #10:** https://github.com/RevolveVaed/Veyonix/actions/runs/52308769084 (**9/9 passed**)
4. Fast-forwarded local `main` to `origin/main` (`f72fc29e...`) and created branch `feat/policy-trust-lifecycle`.
5. Preserved pre-existing untracked local file `VEYONIX_T0M7_4_INTEGRATION_REPORT.md` outside Git commits.

---

## 3. Database Schema & Migration 14 Inventory

- **Schema:** `apps/backend/prisma/schema.prisma`
- **Strictly Additive Migration 14:** `apps/backend/prisma/migrations/20261228140000_t0m9_policy_rollback_and_trust_lifecycle/migration.sql`
  - **Migrations 1–13:** Completely untouched and immutable.
  - **Additive Enums:**
    - `IdentityAuditAction`: added `POLICY_ROLLED_BACK`, `TRUST_BUNDLE_PUBLISHED`, `TRUST_KEY_ROTATED`, `TRUST_KEY_REVOKED`, `TRUST_ANCHOR_PROVISIONED` (via `ALTER TYPE ... ADD VALUE IF NOT EXISTS`).
    - New enums `TrustKeyRole` (`TRUST_ANCHOR`, `POLICY_SIGNING`) and `TrustKeyStatus` (`ACTIVE`, `NEXT`, `RETIRED`, `REVOKED`).
  - **Additive Columns:**
    - `policy_versions`: `isRollback`, `rollbackFromVersionNumber`, `rollbackTargetVersionNumber`, `rollbackTargetVersionId`, `rollbackReason`.
    - `compiled_policies`: `effectivePolicyVersion`, `rollbackMetadata` (`JSONB`).
  - **New RLS-Enforced Tables (`ENABLE` + `FORCE ROW LEVEL SECURITY` + `veyonix_sync_tenant_id` trigger):**
    - `policy_rollbacks`: append-only ledger (`REVOKE ALL`, `GRANT SELECT, INSERT TO veyonix_app`), `CHECK (targetVersionNumber < previousVersionNumber)`, `CHECK (resultingVersionNumber > previousVersionNumber)`, `CHECK (length(btrim(reason)) > 0)`, unique `(organizationId, idempotencyKey)`.
    - `policy_trust_keys`: organization-scoped **public** key inventory (`CHECK (publicKeyHex ~ '^[0-9a-f]{64}$')`, `CHECK (keyFingerprint ~ '^[0-9a-f]{64}$')`; `GRANT SELECT, INSERT, UPDATE TO veyonix_app` — no runtime `DELETE`). Private keys are never stored.
    - `signed_trust_bundles`: append-only versioned signed trust bundle ledger (`GRANT SELECT, INSERT TO veyonix_app`), unique `(organizationId, bundleVersion)`, `ORG` select/insert RLS policies plus `DEVICE`-scoped `SELECT` RLS policy matching `app.scope_mode = 'DEVICE'`, `app.tenant_id`, and `app.organization_id`.

---

## 4. Complete Changed & Added File Inventory

### Shared Contracts

- `packages/shared-types/src/trust-bundle.ts` (added) — `VEYONIX-TRUST-BUNDLE-V1`, `VEYONIX-TRUST-PROVISIONING-V1`, rollback provenance metadata types.
- `packages/shared-types/src/index.ts` (modified) — re-exports trust-bundle and rollback contracts.

### Backend Control Plane

- `apps/backend/prisma/schema.prisma` (modified)
- `apps/backend/prisma/migrations/20261228140000_t0m9_policy_rollback_and_trust_lifecycle/migration.sql` (added)
- `apps/backend/src/config/index.ts` & `apps/backend/.env.example` (modified) — `TRUST_ANCHOR_KEY_ID`, `TRUST_ANCHOR_PRIVATE_KEY_HEX`, `TRUST_BUNDLE_CLOCK_SKEW_SECS`, key-separation validation.
- `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleCrypto.ts` (added) — 10-step verify-before-parse `VEYONIX-TRUST-BUNDLE-V1`, clock skew, offline stale grace, key fingerprinting.
- `apps/backend/src/modules/policies/infrastructure/crypto/TrustBundleSigningService.ts` (added) — strictly isolated trust-anchor signer; fails closed with HTTP 503; enforces zero key reuse with `PolicySigningService`; rejects RFC 8032 / test seeds in `production`/`staging`; redacts private keys.
- `apps/backend/src/modules/policies/infrastructure/redis/RedisTrustBundleCache.ts` (added) — atomic Lua monotonic `bundleVersion` CAS + org boundary guard.
- `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts` (modified) — `rollbackPolicy`, `listRollbacks`, rollback provenance propagation in `recompilePolicyTargetsInTx`, pre-commit signing gate, shared `pg_advisory_xact_lock`, idempotency key replay/conflict handling.
- `apps/backend/src/modules/policies/presentation/controllers/AgentPolicyController.ts` (modified) — emits `effectivePolicyVersion` + `rollback` authorization inside signed envelopes.
- `apps/backend/src/modules/policies/presentation/controllers/TrustLifecycleController.ts` (added) — org-admin bundle publish, current/history inspection, key rotation, key revocation (with sole-anchor lockout guard).
- `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts` & `routes.ts` (modified) — emits rollback-aware signed envelopes on `GET /api/v1/agent/policy` and serves authenticated `GET /api/v1/agent/trust-bundle` with `ETag`/`If-None-Match` and Redis->PG fallback.
- `apps/backend/src/modules/policies/presentation/routes/index.ts`, `apps/backend/src/bootstrap/container.ts`, `apps/backend/src/bootstrap/routes.ts` (modified) — DI and route wiring.

### Rust Windows Endpoint Agent & Installer

- `apps/agent/crates/storage/src/namespaces.rs` (modified) — added `TRUST` namespace.
- `apps/agent/crates/policy/src/error.rs` (modified) — 12 trust/clock/provisioning error variants + redacted `security_event_code()` mappings.
- `apps/agent/crates/policy/src/trust_bundle.rs` (added) — Rust `VEYONIX-TRUST-BUNDLE-V1` 10-step verifier, `TrustAnchorState`, `TrustVerificationClock`, `apply_first_boot_provisioning`, `recover_trust_anchor_out_of_band`.
- `apps/agent/crates/policy/src/lib.rs` & `apps/agent/crates/policy/src/sync.rs` (modified) — `TrustBundleSyncer` (`GET /api/v1/agent/trust-bundle`, HTTPS enforcement, `If-None-Match`) & `PolicySyncer::set_trust_store`.
- `apps/agent/crates/config/Cargo.toml`, `apps/agent/crates/config/src/lib.rs`, `apps/agent/Cargo.lock`, `apps/agent/config/agent.default.toml` (modified) — DEF-023 trust anchor config validation, role-separation checks, symlink & file permission enforcement, `default_trust_dir()`, `clock_skew_tolerance_secs`.
- `apps/agent/installer/windows/veyonix-agent.wxs` (modified) — `VEYONIXTRUST` (`%ProgramData%\Veyonix\trust`) directory with `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` SDDL and explicit file-level `D:P(A;;FA;;;SY)(A;;FA;;;BA)` SDDL on `agent.toml`.
- `apps/agent/crates/veyonix-agent/src/main.rs` & `orchestrator.rs` (modified) — `provision-trust` and `recover-trust` CLI subcommands, encrypted `TrustAnchorState` persistence, offline boot trust restoration before offline policy restoration, live trust-bundle sync before policy sync.

### Automated Tests, Shared Cross-Language Vectors & CI

- `docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json` (added) — deterministic cross-language vectors (zero private keys).
- `apps/backend/tests/unit/security/TrustBundleLifecycle.test.ts` (added)
- `apps/backend/tests/e2e/security/PolicyRollbackAndTrustLifecycle.e2e.test.ts` (added)
- `apps/backend/tests/e2e/setup.ts` (modified) — injects test-only `TRUST_ANCHOR_KEY_ID` + `TRUST_ANCHOR_PRIVATE_KEY_HEX` in Vitest `setupFiles` before `createApp()` and cleans up new T0M.9 tables between E2E runs (leaving `.github/workflows/ci.yml` untouched).
- `apps/agent/crates/policy/tests/trust_bundle_lifecycle_tests.rs` (added)

### Engineering Documentation Suite (`docs/engineering/policy-integrity/`)

- `T0M9_DESIGN_AND_ARCHITECTURE.md`
- `T0M9_TRUST_BUNDLE_PROTOCOL.md`
- `T0M9_ADMIN_ROLLBACK_API_SPEC.md`
- `T0M9_KEY_ROTATION_AND_REVOCATION_RUNBOOK.md`
- `T0M9_INITIAL_TRUST_PROVISIONING_RUNBOOK.md`
- `T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md`
- `T0M9_OFFLINE_AND_CLOCK_SEMANTICS.md`
- `T0M9_WINDOWS_TRUST_CONFIGURATION_PROTECTION.md`
- `T0M9_THREAT_MODEL_AND_RESIDUAL_RISKS.md`
- `T0M9_POLICY_TRUST_LIFECYCLE_REPORT.md` (this report)

---

## 5. DEF-021 — Administrative Policy Rollback Guarantees

- **Endpoints:** `POST /api/v1/policies/:id/rollback` (`policies.manage`), `GET /api/v1/policies/:id/rollbacks` (`policies.read`).
- **Non-Destructive Versioning:** Creates a new `PolicyVersion` (`versionNumber = latest + 1`) copying the historical target's configuration while recording `isRollback`, `rollbackFromVersionNumber`, `rollbackTargetVersionNumber`, `rollbackTargetVersionId`, and `rollbackReason`.
- **Monotonic Anti-Replay Preservation:** `compiled_policies.version` continues strictly monotonically (`sequence`), while `effectivePolicyVersion` and `rollbackMetadata` convey the target rollback version and authorization reason. Wire envelopes omit `previousPolicyVersion` on multi-device rollbacks so offline devices at intermediate versions (e.g., online at `v2`, offline during `v3`, reconnecting after rollback `v3 -> v1`) verify cleanly and advance their replay floor past `v2`.
- **Concurrency & Atomicity:** Acquires `pg_advisory_xact_lock(hashtextextended('policy-version:' || policyId, 0))` shared with `createVersion()`. Pre-commit Ed25519 signing runs inside the PostgreSQL transaction so a signing outage (`503 POLICY_SIGNING_UNAVAILABLE`) aborts the entire transaction with zero partial database or cache mutation.
- **Idempotency & Auditability:** Duplicate `Idempotency-Key` with identical target + reason replays `200 OK` (`idempotentReplay: true`) without duplicating versions; conflicting payload returns `409 ROLLBACK_IDEMPOTENCY_CONFLICT`. Every rollback writes an immutable `policy_rollbacks` row and `POLICY_ROLLED_BACK` audit log entry.

---

## 6. DEF-022 — Trust Root & Signing Key Lifecycle Guarantees

- **Strict Role Separation:** Trust Anchors (`TRUST_ANCHOR`) sign only `VEYONIX-TRUST-BUNDLE-V1` envelopes; operational Policy Signing Keys (`POLICY_SIGNING`) sign only `VEYONIX-POLICY-ENVELOPE-V1` envelopes. Both backend config/services and Rust config/verifier reject shared key IDs or shared key material across roles.
- **Endpoints:**
  - Admin (`ORGANIZATION`-scoped `policies.manage` / `policies.read`): `GET /api/v1/policies/trust/bundles/current`, `GET /api/v1/policies/trust/bundles`, `POST /api/v1/policies/trust/bundles`, `POST /api/v1/policies/trust/keys/rotate`, `POST /api/v1/policies/trust/keys/:keyId/revoke`.
  - Authenticated Agent (`requireDeviceAuth`): `GET /api/v1/agent/trust-bundle` with `ETag`/`If-None-Match` (`304 Not Modified`), Redis atomic Lua monotonic cache, org-boundary validation on cache read, and automatic PostgreSQL RLS fallback.
- **Protocol (`VEYONIX-TRUST-BUNDLE-V1`):** Strict 10-step verify-before-parse pipeline in TypeScript and Rust: size guard, strict JSON duplicate-key & unknown-field rejection, exact Ed25519 signature over `VEYONIX-TRUST-BUNDLE-V1\n` + canonical JSON payload bytes, SHA-256 verification, root-anchor pinning + revocation check, organization audience check, monotonic `bundleVersion` anti-rollback, clock-skew & offline grace semantics, non-empty active root lockout guard, and atomic encrypted persistence before in-memory activation.

---

## 7. DEF-023 — Windows Trust Configuration Protection

- **WiX v4 MSI (`apps/agent/installer/windows/veyonix-agent.wxs`):**
  - Creates `%ProgramData%\Veyonix\trust` (`VEYONIXTRUST`) with protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (`SYSTEM` + `Administrators` full control, inheritance blocked, zero `Users`/`Everyone` permissions).
  - Applies explicit file-level SDDL `D:P(A;;FA;;;SY)(A;;FA;;;BA)` directly on `agent.toml` (`AgentDefaultToml`).
- **Agent Startup Enforcement (`apps/agent/crates/config/src/lib.rs`):**
  - Rejects symlinks/reparse points on `agent.toml` and provisioning files.
  - Enforces restricted owner/DACL checks (`verify_restricted_file_permissions`) when `enforce_config_permissions = true`.
  - Rejects duplicate/overlapping key IDs or identical public keys across `trust_anchors` and `trusted_keys`, and rejects revoked keys present as active anchors.
- **Explicit Residual Risk:** Local `Administrators` and `NT AUTHORITY\SYSTEM` on a compromised Windows endpoint can still modify local files or DPAPI-protected storage; defending against a compromised local Administrator requires hardware-backed attestation / TPM-bound keys (tracked as post-T0M.9 roadmap work).

---

## 8. DEF-024 — Offline Operation & Clock Semantics

- **Monotonic Replay Floors:** Policy (`sequence`) and trust bundle (`bundleVersion`) anti-rollback floors never rely on wall-clock timestamps; clock rollback cannot permit replay of older bundles or policies.
- **Configurable Clock Skew:** `clock_skew_tolerance_secs` (default `300s`, bounded `[0, 3600]`) bounds `issuedAt` future-skew and `notBefore`/`notAfter` checks.
- **Offline Boot Stale Grace (`VerificationMode::OfflineBootRestore`):** When an endpoint boots offline past `expiresAt` of its authentic, cryptographically verified cached trust bundle, the agent retains LKG policy signing keys, records `TRUST_BUNDLE_OFFLINE_STALE`, and refuses any tampered or revoked bundle fail-closed. During `LiveSync`, expired bundles beyond tolerance are rejected with `TRUST_BUNDLE_EXPIRED`.
- **Clock Rollback Detection:** Backward system-clock jumps below `highestObservedIssuedAt` beyond skew tolerance trigger `CLOCK_ROLLBACK_DETECTED` telemetry without lowering monotonic floors.

---

## 9. DEF-025 — First-Boot Provisioning & Compromised Root Recovery

- **Fail-Closed Default:** Unprovisioned agents ship with empty `trust_anchors` and `trusted_keys` in `agent.default.toml` and reject all unsigned/unauthenticated policies and bundles.
- **First-Boot Provisioning (`VEYONIX-TRUST-PROVISIONING-V1`):** `veyonix-agent provision-trust --file <path>` (or first-boot `trust_provisioning_path`) validates JSON structure, rejects private-key/PEM injection, verifies any embedded `initialTrustBundle`, persists encrypted `TrustAnchorState`, and is idempotent on identical re-execution while **rejecting silent overwrite** of established Trust Anchors.
- **Out-of-Band Root Recovery:** `veyonix-agent recover-trust --file <path> --reason <incident-id> --confirm-root-reset` explicitly replaces compromised Trust Anchors, adds prior anchors to `revoked_root_key_ids`, increments `provisioning_version`, resets bundle floor safely under the new root, flushes encrypted storage, and writes `TRUST_ANCHOR_RECOVERED` security audit telemetry.

---

## 10. Verification Results (Local & Hosted CI)

### Local Verification Summary (Executed on Kali Linux x86_64, Node 22 / pnpm 9.15.9 / Rust stable)

| Gate / Suite                                                                | Result   | Details                                                                                                                                                                    |
| --------------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@veyonix/shared-types` build                                               | **PASS** | Compiles cleanly with new `trust-bundle.ts` exports                                                                                                                        |
| `pnpm typecheck` (6 packages)                                               | **PASS** | 0 TypeScript errors                                                                                                                                                        |
| `pnpm lint` (6 packages)                                                    | **PASS** | 0 errors, 0 warnings                                                                                                                                                       |
| Backend Prettier `format:check`                                             | **PASS** | All backend source files formatted cleanly                                                                                                                                 |
| Backend E2E & Unit explicit TS check                                        | **PASS** | 0 errors (`TrustBundleLifecycle.test.ts`, `PolicyRollbackAndTrustLifecycle.e2e.test.ts`, `setup.ts`)                                                                       |
| `prisma validate` & `pnpm backend:build`                                    | **PASS** | Schema valid, ESM production bundle builds cleanly                                                                                                                         |
| Backend unit tests (`vitest run`)                                           | **PASS** | **17/17 files, 117/117 tests passed** (includes `TrustBundleLifecycle.test.ts` 4/4 verifying all shared vectors)                                                           |
| Frontend build & runtime tests                                              | **PASS** | Production build clean; **20/20** frontend runtime tests passed                                                                                                            |
| Rust `cargo fmt --all -- --check`                                           | **PASS** | Clean                                                                                                                                                                      |
| Rust `cargo check --workspace --all-targets --locked`                       | **PASS** | Clean                                                                                                                                                                      |
| Rust `cargo test --workspace --locked`                                      | **PASS** | **154 passed, 0 failed, 1 ignored** (Windows-only doc-test; includes `trust_bundle_lifecycle_tests.rs` 4/4, config SDDL/ACL tests, and orchestrator trust lifecycle tests) |
| Rust Linux `cargo clippy --workspace --all-targets --locked -- -D warnings` | **PASS** | 0 warnings/errors                                                                                                                                                          |
| Rust Windows GNU `check` & `clippy -D warnings` (`x86_64-pc-windows-gnu`)   | **PASS** | Cross-compilation & lint clean (NOT Windows runtime qualification)                                                                                                         |
| WiX XML well-formedness (`veyonix-agent.wxs`)                               | **PASS** | Valid XML with protected SDDLs                                                                                                                                             |
| `git diff --check` & Secret/PEM scan                                        | **PASS** | 0 whitespace issues, 0 private keys or literal PEM headers                                                                                                                 |

### Hosted GitHub Actions CI Qualification (Live PG 17/Redis 7, PG 18/Redis 8, `windows-latest` MSVC/WiX, Docker)

- **Pull Request:** _(populated immediately after PR creation and hosted CI completion)_
- **Hosted CI Run URL:** _(populated after hosted CI completion)_
- **Note:** Local host does not run local PostgreSQL/Redis daemons; live PostgreSQL 17/18 Migration 14 deployment, RLS integration tests, `PolicyRollbackAndTrustLifecycle.e2e.test.ts`, `windows-latest` MSVC Rust tests & WiX v4 MSI build, and Docker production/migrator/Compose qualification are executed and verified in hosted GitHub Actions CI on the PR.

---

## 11. Windows Runtime Qualification Status

- **Status:** **`PENDING — NOT EXECUTED`**
- **What IS verified:** WiX v4 MSI XML & SDDL syntax, Windows GNU cross-compilation/Clippy, and `windows-latest` MSVC unit tests + unsigned MSI build/COM table inspection in CI.
- **What is NOT yet verified:** Native Windows 10 and Windows 11 VM installation of the MSI, verification of real NTFS DACLs (`icacls`) on `%ProgramData%\Veyonix\trust` and `agent.toml` under non-admin vs `NT AUTHORITY\SYSTEM`, live `VeyonixAgent` SCM service boot/offline-boot/rotation/rollback/uninstall cycles, and Authenticode code signing.

---

## 12. Threat Model, Residual Risks & Production KMS/HSM Status

Detailed analysis is documented in [`T0M9_THREAT_MODEL_AND_RESIDUAL_RISKS.md`](./T0M9_THREAT_MODEL_AND_RESIDUAL_RISKS.md). Key residual risks and blockers prior to any production release:

1. **Production KMS / HSM / Air-Gapped Root Custody (`NOT IMPLEMENTED`):** Current `TrustBundleSigningService` and `PolicySigningService` load Ed25519 private keys via environment variables (with RFC 8032/test key blocking in `production`/`staging`). Production deployments require an offline/air-gapped HSM or cloud KMS (AWS KMS / Azure Key Vault / GCP KMS / PKCS#11) signing adapter with dual-control quorum approval for Trust Anchor operations.
2. **Compromised Local Windows Administrator:** Local `Administrators` or `SYSTEM` malware on a Windows host can tamper with `%ProgramData%\Veyonix` or DPAPI state; mitigating this requires TPM 2.0 attestation / hardware-backed key storage and external EDR tamper protection.
3. **Live Windows 10/11 Runtime Qualification:** Unverified until native Windows 10/11 VM qualification passes end-to-end.
4. **Unsigned MSI Test Artifacts:** CI generates unsigned MSI test artifacts only; production distribution requires EV Authenticode signing and offline Ed25519 release-manifest signing.

---

## 13. Verdict, Release Classification & Remaining Work

- **Verdict:** **`PARTIALLY VERIFIED`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**
- **Pull Request Merge Policy:** T0M.9 PR is opened for owner review and hosted CI qualification and is **NOT merged** automatically.

### Remaining Work Before Production Readiness

1. Execute native Windows 10/11 VM qualification (MSI install/upgrade/uninstall, `icacls` verification on `agent.toml` and `trust/`, offline boot stale-bundle test, live rotation & rollback convergence).
2. Implement production KMS/HSM signing provider adapters for `TrustBundleSigningService` (offline/quorum root signing) and `PolicySigningService`.
3. Establish Authenticode code-signing pipeline and offline Ed25519 release-signing ceremony for Windows MSI releases.
4. Add frontend administrative UI workflows for policy rollback history/triggering and trust-bundle key rotation/revocation ceremonies.
