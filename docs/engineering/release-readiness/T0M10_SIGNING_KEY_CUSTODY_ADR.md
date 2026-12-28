# DEF-027 — Architecture Decision Record: Production Ed25519 Signing-Key Custody & KMS/HSM Integration

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-027`
- **Status:** Architecture & Provider Contract Implemented (`SigningProvider.ts`); **Live Production HSM/KMS Provisioning `PENDING`**
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Context & Protocol Constraints

Veyonix signs two cryptographically separated protocol families using **RFC 8032 PureEdDSA (`Ed25519`)**:

1. **Operational Policy Envelopes (`VEYONIX-POLICY-ENVELOPE-V1`):** Signed frequently on every policy compilation/delivery using `POLICY_SIGNING` keys; canonical payloads routinely exceed 4 KiB for enterprise domain/application allow/block lists.
2. **Signed Trust Bundles (`VEYONIX-TRUST-BUNDLE-V1`):** Signed infrequently during key rotation/revocation ceremonies using `TRUST_ANCHOR` root keys.

**Non-negotiable cryptographic invariants:**

- Do **NOT** silently swap Ed25519 for ECDSA (`P-256`) or RSA.
- Do **NOT** silently substitute `Ed25519ph` (HashEdDSA) — `Ed25519ph` signatures are mathematically incompatible with PureEdDSA (`ring::signature::ED25519` / Node `crypto.verify(null, ...)`). Any future pre-hashed envelope scheme requires an explicit `VEYONIX-POLICY-ENVELOPE-V2` protocol version.

---

## 2. Verified Provider Comparison (Checked Against Official Vendor Docs)

| Custody Option                                                                                                 | PureEdDSA (`Ed25519`) Support                                                | Hardware-Backed (HSM)                                                                                              | Payload Limit & Protocol Compatibility                                                                                                                  | Assessment for Veyonix                                                                                                                                                                                           |
| -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **PKCS#11 v3.0+ HSM** (Thales Luna, Entrust nShield, Fortanix DSM, YubiHSM 2, Azure Dedicated HSM)             | **YES** (`CKM_EDDSA` PureEdDSA)                                              | **YES** (FIPS 140-2/3 Level 3)                                                                                     | Arbitrary message sizes (no 4 KB ceiling); 100% wire-compatible with `V1` envelopes                                                                     | **RECOMMENDED PRIMARY** for operational `POLICY_SIGNING` keys                                                                                                                                                    |
| **AWS KMS (`ECC_NIST_EDWARDS25519`)**                                                                          | **YES** (`ED25519_SHA_512`, `MessageType: RAW`)                              | **YES** (AWS KMS HSM fleet)                                                                                        | **HARD 4,096-BYTE RAW LIMIT!** (`ED25519_PH_SHA_512` exceeds 4 KB via pre-hash but is **NOT** wire-compatible with PureEdDSA `V1`!)                     | **CONDITIONAL ONLY** — safe only when canonical signing transcript ≤ 4,096 bytes (`SigningProviderPayloadLimitError` enforced fail-closed); unsuitable for unbounded policy lists without a future `V2` envelope |
| **Azure Key Vault / Managed HSM**                                                                              | **NO** (supports RSA, NIST `P-256`/`P-384`/`P-521`, `secp256k1`, `oct` only) | N/A for Ed25519                                                                                                    | Storing Ed25519 seed as a Key Vault Secret performs signing in app RAM (not inside HSM boundary)                                                        | **UNSUITABLE** (use Azure Dedicated HSM via PKCS#11 `CKM_EDDSA` instead)                                                                                                                                         |
| **GCP Cloud KMS (`EC_SIGN_ED25519`)**                                                                          | **YES** (PureEdDSA via API/SDK)                                              | **NO** (`SOFTWARE` protection level only; HSM protection rejects `EC_SIGN_ED25519`; `libkmsp11` lacks `CKM_EDDSA`) | Direct REST/gRPC API handles large raw payloads (~1–4 MB API ceiling)                                                                                   | **ACCEPTABLE FOR STAGING / NON-HSM CLOUD** via direct SDK (not FIPS hardware-backed)                                                                                                                             |
| **Offline Air-Gapped Root Custody** (Offline HSM / YubiHSM / air-gapped signing station + dual-control quorum) | **YES** (PureEdDSA)                                                          | **YES**                                                                                                            | Air-gapped ceremony signs `VEYONIX-TRUST-BUNDLE-V1` offline; online control plane holds **public** root key only (`OfflineCeremonyTrustAnchorProvider`) | **MANDATORY PRODUCTION STANDARD** for `TRUST_ANCHOR` root keys                                                                                                                                                   |
| **Local Environment / Mounted File (`LOCAL_DEV_ENV`)**                                                         | **YES** (Node `crypto`)                                                      | **NO**                                                                                                             | Unbounded                                                                                                                                               | **DEVELOPMENT & CI TEST ONLY** (never hardware-backed; rejects RFC 8032 & test/dev key IDs in `production`/`staging`)                                                                                            |

---

## 3. Implemented Signing Provider Abstraction (`SigningProvider.ts`)

Implemented in `apps/backend/src/modules/policies/infrastructure/crypto/SigningProvider.ts` and integrated into `PolicySigningService` and `TrustBundleSigningService`:

- **`Ed25519SigningProvider` interface:** Exposes `kind`, `role`, `hardwareBacked`, `maxRawPayloadBytes`, `isAvailable()`, `getKeyId()`, `getPublicKeyHex()`, `getKeyFingerprint()`, `getRevokedKeyIds()`, `revokeKeyId()`, `healthCheck()`, and `signRawMessage(Buffer)`.
- **`ExternalKmsEd25519Provider` (`AWS_KMS` | `GCP_CLOUD_KMS` | `PKCS11_HSM`):**
  - Strictly fail-closed on outage (`503 SIGNING_PROVIDER_UNAVAILABLE`) — **zero fallback** to local/dev file signing.
  - Enforces `AWS_KMS_ED25519_RAW_MAX_BYTES = 4096` with `422 KMS_PAYLOAD_LIMIT_EXCEEDED` instead of silent downgrade.
  - Cryptographically self-verifies every 64-byte external signature against the pinned Ed25519 public key before returning.
  - Rejects RFC 8032 test keys, test/dev key IDs, and key reuse across `POLICY_SIGNING` vs `TRUST_ANCHOR` roles.
- **`OfflineCeremonyTrustAnchorProvider` (`OFFLINE_CEREMONY`):**
  - Stores public Trust Anchor metadata only; blocks all online signing attempts with `503 OFFLINE_SIGNING_REQUIRED`.
- **`LocalEnvEd25519Provider` (`LOCAL_DEV_ENV`):**
  - Redacts all secrets from `toJSON()` and `util.inspect`, rejects RFC 8032 / test keys when `allowTestKeys === false`.

### T0M11-REV-006 Audit Note: Health States & Active Async Runtime Delegation (`DEF-035`)

- **Health-State Accuracy (Fixed in `T0M.11`):** `SigningProviderStatus` explicitly distinguishes `'UNINITIALIZED'` (before `initialize()` has fetched/pinned the external public key) from `'REVOKED'`, `'UNAVAILABLE'`, `'HEALTHY'`, and `'OFFLINE_ONLY'`. Verified across all five lifecycle transitions (including outage recovery) in `SigningProviderCustody.test.ts`.
- **Active Runtime Delegation Boundary (`DEF-035` Prerequisite):** `PolicySigningService` and `TrustBundleSigningService` expose `getProviderHealth()` honestly (`providerKind: 'LOCAL_DEV_ENV'`, `hardwareBacked: false`), while their live `signPolicyEnvelope()` / `signBundle()` paths currently remain synchronous (`ActiveKeySlot`) inside PostgreSQL transaction boundaries. Refactoring those callers to invoke asynchronous `Ed25519SigningProvider.signRawMessage()` — ensuring external HSM/KMS network round-trips are safely bounded relative to `pg_advisory_xact_lock` transactions with zero local-key fallback — is tracked explicitly under **`DEF-035`** (Production HSM Qualification) when a live PKCS#11 v3.0+ HSM SDK is provisioned.

---

## 4. Production Root-Key Custody & Dual-Control Ceremony Procedure

1. **Air-Gapped Generation:** Generate root `TRUST_ANCHOR` Ed25519 keypairs inside an offline FIPS 140-3 Level 3 HSM (or dual-control offline YubiHSM / air-gapped Linux station) with M-of-N Shamir / smartcard quorum (minimum 2-of-3 custodians).
2. **Public Key Verification:** Export ONLY the 32-byte public key hex and SHA-256 fingerprint; record dual-custodian signed ceremony log.
3. **Trust Bundle Signing:** Prepare unsigned `TrustBundlePayload` JSON on the control plane, transfer via audited read-only media to the air-gapped ceremony station, verify diff under dual control, sign `VEYONIX-TRUST-BUNDLE-V1`, and import ONLY the signed envelope into `signed_trust_bundles`.
4. **Online Backend Configuration:** Run online control plane with `OfflineCeremonyTrustAnchorProvider` (no root private key present in online RAM or env) and `ExternalKmsEd25519Provider` (`PKCS11_HSM`) for operational `POLICY_SIGNING`.
5. **Backup & Compromise Recovery:** Store encrypted M-of-N backup shares in geographically separated physical safes; on compromise, follow `docs/engineering/policy-integrity/T0M9_ROOT_COMPROMISE_RECOVERY_PROCEDURE.md` and deploy out-of-band `veyonix-agent recover-trust --confirm-root-reset`.
6. **Immutable Audit Trail:** Every ceremony, rotation, revocation, and provider health failure is recorded in append-only PostgreSQL `audit_logs`.
