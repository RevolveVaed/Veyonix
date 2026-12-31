# VEYONIX-T0M.27 — RG-11 Readiness Assessment: Production Ed25519 Trust-Anchor & Key Custody

- **Mission ID:** `VEYONIX-T0M.27`
- **Target Release Gate:** `RG-11` (`DEF-027` / `DEF-035` — Live Production KMS/HSM & Offline Root Custody)
- **Date (UTC):** `2026-12-31`
- **Repository Baseline:** `RevolveVaed/Veyonix` at `ccc7c50df92cbb5234f278d70d683b97d96bba94c4035a12ce0df85760284776`
- **Design & Contract Status (`RG-10`):** **`PASS`** (provider contract, fail-closed tests, and ADR implemented)
- **Live Production Gate Status (`RG-11`):** **`PENDING` (`OPEN` — NOT QUALIFIED)**
- **Infrastructure Assumed:** `ZERO` (`USD 0.00` — no HSM, KMS, cloud subscription, or production keys provisioned; no simulated ceremony claimed)
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

> **Strict Separation Notice:** This document establishes auditable engineering and operational **readiness criteria** for `RG-11`. It does **not** close `RG-11`, generate production keys, or substitute a simulated ceremony for real hardware-backed custody.

---

## 1. Design Readiness vs. Production Qualification Boundary

| Capability                                                                                  | Current Codebase State (`ccc7c50d...`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Remaining Gap to Close `RG-11`                                                                                                                                                                                                                                                                                                                  |
| ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Provider Abstraction & Invariants (`RG-10 PASS`)**                                        | `apps/backend/src/modules/policies/infrastructure/crypto/SigningProvider.ts` defines `Ed25519SigningProvider`, `ExternalKmsEd25519Provider` (`AWS_KMS` / `GCP_CLOUD_KMS` / `PKCS11_HSM`), `OfflineCeremonyTrustAnchorProvider`, and `LocalEnvEd25519Provider`; verified in `SigningProviderCustody.test.ts` (zero local fallback on outage, HTTP `503 SIGNING_PROVIDER_UNAVAILABLE`, `422 KMS_PAYLOAD_LIMIT_EXCEEDED`, `64`-byte PureEdDSA self-verification, RFC 8032 & `test-`/`dev-` key rejection, peer-role fingerprint separation, accurate `UNINITIALIZED`/`HEALTHY`/`UNAVAILABLE`/`REVOKED`/`OFFLINE_ONLY` states) | **Not yet wired into live runtime callers** (`DEF-035`) and **no concrete vendor PKCS#11 v3.0+ SDK transport** is implemented or tested against real hardware                                                                                                                                                                                   |
| **Backend Live Signing Paths (`PolicySigningService.ts` / `TrustBundleSigningService.ts`)** | Live `signPolicyEnvelope()` / `signBundle()` currently execute synchronously via local `ActiveKeySlot` (`ActiveAnchorSlot`) inside PostgreSQL transaction scopes (`LOCAL_DEV_ENV`, `hardwareBacked: false`)                                                                                                                                                                                                                                                                                                                                                                                                                | **`DEF-035` Code Prerequisite:** Refactor live callers to invoke async `Ed25519SigningProvider.signRawMessage()` safely outside `pg_advisory_xact_lock` DB transaction holds; wire `OfflineCeremonyTrustAnchorProvider` + audited offline signed trust-bundle ingestion workflow so online API nodes never hold `TRUST_ANCHOR` private material |
| **Hardware Key Generation & Custody**                                                       | Architecture ADR (`T0M10_SIGNING_KEY_CUSTODY_ADR.md`) verifies vendor PureEdDSA support                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | **External Infrastructure Prerequisite:** Procure and commission real FIPS 140-2/3 Level 3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM for `POLICY_SIGNING` + air-gapped dual-control root HSM/ceremony hardware for `TRUST_ANCHOR`                                                                                                                         |
| **Rotation, Revocation & Compromise Recovery**                                              | Protocol, runbooks (`T0M9_KEY_ROTATION_AND_REVOCATION_RUNBOOK.md`, `T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md`), agent `recover-trust --confirm-root-reset`, and `DEF-030` offline revocation observability (`GET /api/v1/policies/trust/observability`) verified in automated suites & clean Windows 11 `Q12`–`Q21`                                                                                                                                                                                                                                                                                                      | **Operational Ceremony Prerequisite:** Execute real hardware-backed key rotation, revocation, and audited disaster-recovery drill against staging HSM with recorded custody logs                                                                                                                                                                |

---

## 2. Production Ed25519 Trust-Anchor Generation & Cryptographic Role Separation

Veyonix enforces **four strictly isolated Ed25519 key domains** using **RFC 8032 PureEdDSA (`Ed25519`)** — never silently downgraded to ECDSA (`P-256`), RSA, or wire-incompatible `Ed25519ph` (`HashEdDSA`):

| Key Role                                  | Signing Domain Tag           | Custody Model                                                                           | Online Control-Plane Private Key Access?                                                                           |
| ----------------------------------------- | ---------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| **`TRUST_ANCHOR` (Root)**                 | `VEYONIX-TRUST-BUNDLE-V1`    | Air-gapped offline FIPS 140-2/3 Level 3 HSM / dual-control ceremony station             | **PROHIBITED** (`OfflineCeremonyTrustAnchorProvider` rejects online sign with HTTP `503 OFFLINE_SIGNING_REQUIRED`) |
| **`POLICY_SIGNING` (Operational)**        | `VEYONIX-POLICY-ENVELOPE-V1` | Dedicated FIPS 140-2/3 Level 3 PKCS#11 v3.0+ (`CKM_EDDSA`) HSM                          | **API/HSM signing handle only** (non-exportable key; zero raw private key bytes in RAM, env, or DB)                |
| **`RELEASE_SIGNING` (Updates — `RG-13`)** | `VEYONIX-UPDATE-MANIFEST-V1` | Isolated offline release custodian (separate from `TRUST_ANCHOR` and Authenticode cert) | **PROHIBITED**                                                                                                     |
| **Endpoint Device Identity**              | Agent enrollment / WS auth   | Per-device Windows DPAPI + AES-GCM encrypted local store                                | **Never shared across devices or control plane**                                                                   |

**Mandatory generation & admission invariants:**

- Key identifiers MUST follow `validatePolicyKeyId()` and NEVER match `isTestOrDevKeyId()` (`test-*`, `*-test-*`, `dev-*`, `*-dev-*`).
- Public keys MUST NOT match any RFC 8032 Section 7.1 vector (`RFC8032_TEST_PUBLIC_KEYS`).
- `TRUST_ANCHOR` and `POLICY_SIGNING` fingerprints MUST be cryptographically distinct (`disallowedPeerFingerprint` check enforced).
- Zero private keys, seeds, PINs, PKCS#11 tokens, or HSM credentials may ever enter Git, CI logs, environment variable dumps, or backup files outside encrypted M-of-N custodian shares.

---

## 3. HSM / KMS-Backed Key Protection Requirements

Consistent with `T0M10_SIGNING_KEY_CUSTODY_ADR.md`, production hardware custody MUST satisfy:

1. **Primary Operational Standard (`POLICY_SIGNING`):** FIPS 140-2 Level 3 or FIPS 140-3 Level 3 HSM exposing PKCS#11 v3.0+ `CKM_EDDSA` (PureEdDSA) with non-extractable private key attributes (`CKA_EXTRACTABLE = FALSE`, `CKA_SENSITIVE = TRUE`) and **no 4 KiB payload ceiling** (enterprise policy envelopes routinely exceed 4 KiB). Verified candidate platforms: Thales Luna, Entrust nShield, Fortanix DSM, YubiHSM 2, or Azure Dedicated HSM.
2. **Explicit Cloud KMS Constraints (Honest Technical Boundaries):**
   - **AWS KMS (`ECC_NIST_EDWARDS25519` + `ED25519_SHA_512`, `MessageType: RAW`):** Enforces a **hard `4,096`-byte raw payload ceiling** (`AWS_KMS_ED25519_RAW_MAX_BYTES = 4096`). `ED25519_PH_SHA_512` is incompatible with `VEYONIX-POLICY-ENVELOPE-V1` and is prohibited without a future `VEYONIX-POLICY-ENVELOPE-V2` ADR.
   - **Azure Key Vault / Managed HSM:** Does **not** natively support Ed25519 HSM keys; storing seeds as Key Vault Secrets performs signing in application RAM and is **unsuitable** for `RG-11`.
   - **GCP Cloud KMS (`EC_SIGN_ED25519`):** `SOFTWARE` protection level only (not FIPS hardware-backed); unacceptable for hardware-backed `RG-11` closure unless an owner explicitly downgrades the custody requirement via formal risk acceptance ADR.
3. **Fail-Closed Runtime Contract:**
   - Outages or revoked keys MUST return HTTP `503 SIGNING_PROVIDER_UNAVAILABLE` with **zero automatic fallback** to `LocalEnvEd25519Provider`.
   - Every external HSM/KMS signature MUST pass local 64-byte PureEdDSA self-verification against the pinned public key before egress.
   - Mutual TLS / hardware PIN / IAM credentials for HSM transport MUST reside in runtime secret vaults with least-privilege signing-only scope (zero key-export or key-deletion permissions for control-plane service identities).

---

## 4. Air-Gapped Offline Trust-Anchor Ceremony & Dual-Control Custody

Closing `RG-11` requires executing and documenting a witnessed offline ceremony:

1. **Quorum & Separation of Duties:**
   - Minimum **2-of-3** (recommended 3-of-5) named human key custodians holding separate physical smartcards / M-of-N Shamir shares / HSM PED keys.
   - No single individual may hold a quorum of shares, act simultaneously as both root custodian and production CI/database administrator, or unilaterally authorize a trust-bundle signature.
2. **Air-Gapped Ceremony Environment:**
   - Dedicated, physically secured room with zero network interfaces (Ethernet physically absent, Wi-Fi/Bluetooth hardware disabled or absent).
   - Sterile, SHA-256-verified read-only live OS boot media and verified tooling hashes.
   - Dedicated offline FIPS HSM / YubiHSM initialized with M-of-N wrap/backup shares.
3. **Ceremony Procedure & Export Boundary:**
   - Generate production `TRUST_ANCHOR` Ed25519 keypair inside hardware boundary (`CKA_EXTRACTABLE = FALSE`).
   - Export **strictly** the 64-hex-character public key, computed SHA-256 fingerprint, key ID (e.g., `veyonix-trust-root-2027-01`), and initial signed `VEYONIX-TRUST-BUNDLE-V1` envelope authorizing the HSM-backed operational `POLICY_SIGNING` public key.
   - Transfer outputs via freshly formatted, audited write-once / read-only exchange media; verify SHA-256 hashes under witness before ingesting into `OfflineCeremonyTrustAnchorProvider` and `signed_trust_bundles`.
   - Store encrypted M-of-N backup shares in at least two geographically separated tamper-evident physical safes with logged access custody.

---

## 5. Rotation, Revocation, Recovery & Audit Evidence

| Lifecycle Event                       | Mandatory Control & Procedure                                                                                                                                                                                                                                                                        | Required Audit Evidence                                                                                                                                                 |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Routine `POLICY_SIGNING` Rotation** | Two-phase overlap per `T0M9_KEY_ROTATION_AND_REVOCATION_RUNBOOK.md` (`bundleVersion N+1` adds new HSM public key -> fleet convergence -> backend HSM key-ref cutover -> `bundleVersion N+2` retires old key)                                                                                         | Offline dual-custodian signed trust bundles (`N+1`, `N+2`), `TRUST_KEY_ROTATED` entries in append-only `audit_logs`, HSM audit log confirming non-exportable generation |
| **Routine `TRUST_ANCHOR` Rotation**   | Overlap bundle signed by `root-1` adding `root-2` -> fleet persistence verification -> cutover -> `root-2`-signed bundle retiring `root-1`; zero-active-anchor transitions rejected (`400 NO_ACTIVE_TRUST_ANCHOR`)                                                                                   | Witnessed ceremony transcripts for both overlap and retirement, fleet convergence snapshot from `GET /api/v1/policies/trust/observability`                              |
| **Emergency Operational Revocation**  | Immediate `POST /api/v1/policies/trust/keys/:keyId/revoke` + offline/HSM bundle publication with `revokedPolicyKeyIds` + `POLICY_SIGNING_REVOKED_KEY_IDS` deployment + `REFRESH_POLICY` C2 push; track offline lag via `DEF-030` (`revocationLagging`, `offlineAlertDevices`, `clockRollbackAlerts`) | `TRUST_KEY_REVOKED` (`CRITICAL`) audit log, HSM key disable/destroy receipt, fleet convergence telemetry                                                                |
| **Trust-Anchor Compromise Recovery**  | Honest boundary: in-band signed bundles CANNOT recover a compromised sole root. Execute out-of-band MDM/GPO/admin `veyonix-agent recover-trust --config ... --file recovery-trust.json --organization-id ... --reason ... --confirm-root-reset` per `T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md`     | Incident ticket, new root ceremony record, endpoint `TRUST_ANCHOR_RECOVERED` event logs, post-recovery policy sync confirmation                                         |

---

## 6. Verification of Signed Trust & Release Artifacts

Before `RG-11` may transition from `PENDING` to `PASS`, independent end-to-end verification MUST prove:

1. **Control-Plane Health Verification:** `GET` / internal health checks report `POLICY_SIGNING` as `providerKind: 'PKCS11_HSM'`, `hardwareBacked: true`, `status: 'HEALTHY'` and `TRUST_ANCHOR` as `providerKind: 'OFFLINE_CEREMONY'`, `hardwareBacked: true`, `status: 'OFFLINE_ONLY'`.
2. **Fail-Closed Outage Drill:** Disconnecting the staging HSM causes policy signing to fail closed with HTTP `503 SIGNING_PROVIDER_UNAVAILABLE` (zero fallback to local env/file keys) and recovers cleanly upon reconnection.
3. **Cross-Language Cryptographic Verification:** A real HSM-signed `VEYONIX-POLICY-ENVELOPE-V1` (including a > 4 KiB payload) and an air-gapped ceremony-signed `VEYONIX-TRUST-BUNDLE-V1` verify cleanly on a clean Windows 11 endpoint running `veyonix-agent.exe` (`DPAPI + AES-GCM` trust store) with `allow_test_keys = false`.
4. **Release-Artifact Chain Separation:** Confirm `veyonix-release-signer verify` (`VEYONIX-UPDATE-MANIFEST-V1`, `RG-13`) rejects `TRUST_ANCHOR` and `POLICY_SIGNING` keys and accepts only dedicated release-signing trust-store keys.

---

## 7. Required Owner Decisions, External Dependencies & Closure Evidence Checklist

### Owner Decisions Required

- **`OD-RG11-01`:** Choose and fund the operational FIPS 140-2/3 Level 3 PKCS#11 v3.0+ HSM vendor/topology (`POLICY_SIGNING`) and authorize `DEF-035` implementation (async signing delegation + PKCS#11 SDK transport).
- **`OD-RG11-02`:** Approve custodian roster (minimum 3 named individuals, `>= 2-of-3` quorum), physical vault locations, and offline root ceremony schedule (`TRUST_ANCHOR`).
- **`OD-RG11-03`:** Define production organization defaults for `DEF-030` offline staleness alerting (`maxTrustBundleStalenessHours`, `offlineAlertThresholdHours`, `enforceStaleBundleExpiry`).

### External Dependencies (Not Available at `USD 0.00`)

- Commercial/dedicated FIPS 140-2/3 Level 3 HSM supporting PKCS#11 v3.0+ `CKM_EDDSA` (staging + production HA pair).
- Offline air-gapped ceremony hardware, verified sterile boot media, smartcard/PED quorum tokens, and geographically separated physical safes.
- Designated, background-cleared human custodians and independent ceremony witness.

### Objective Evidence Required to Close `RG-11`

- [ ] `DEF-035` merged and CI-verified (async `Ed25519SigningProvider` wired into `PolicySigningService` / `TrustBundleSigningService` + concrete PKCS#11 v3.0+ transport + offline bundle import workflow).
- [ ] Witnessed, dual-custodian signed `TRUST_ANCHOR` root ceremony transcript (public key hex + SHA-256 fingerprint only; zero secrets).
- [ ] HSM vendor FIPS validation certificate reference + HSM audit log confirming non-extractable `POLICY_SIGNING` key generation.
- [ ] Verified staging HSM outage fail-closed drill log (HTTP `503`, zero fallback) and > 4 KiB PureEdDSA policy signing test log.
- [ ] End-to-end clean Windows endpoint verification log accepting ceremony-signed `VEYONIX-TRUST-BUNDLE-V1` and HSM-signed `VEYONIX-POLICY-ENVELOPE-V1` with `allow_test_keys = false`.
- [ ] Signed rotation and emergency revocation rehearsal audit records (`audit_logs` + `DEF-030` observability output).
