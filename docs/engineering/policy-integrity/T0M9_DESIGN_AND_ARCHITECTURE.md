# Veyonix T0M.9 — Policy Trust Lifecycle & Administrative Recovery Design

- **Mission:** `VEYONIX-T0M.9`
- **Branch:** `feat/policy-trust-lifecycle`
- **Predecessor Baseline:** T0M.8 merged into `main` at `f72fc29ea934ac61232d81b0ddcc0a2fd33077a2a9da6ea476d141376e726e43`
- **Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Architectural Objectives

T0M.8 established end-to-end Ed25519 signing and verification of endpoint policy envelopes (`VEYONIX-POLICY-ENVELOPE-V1`). T0M.9 closes the five remaining lifecycle, recovery, and operational trust gaps while preserving 100% compatibility with `VEYONIX-POLICY-ENVELOPE-V1`:

| Defense ID  | Capability                                                     | Primary Security Invariant                                                                                                                                                                                                                |
| ----------- | -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **DEF-021** | Persistent Administrative Policy Rollback                      | Rollback creates a new, audited, monotonically sequenced policy state (`sequence` never decrements) signed before PostgreSQL commit; cross-tenant and unauthorized callers are rejected fail-closed.                                      |
| **DEF-022** | Trust Root & Signing Key Lifecycle (`VEYONIX-TRUST-BUNDLE-V1`) | Strict separation between **Trust Anchors** (root keys) and **Policy Signing Keys**; versioned signed trust bundles are verified before parsing, persisted durably in PostgreSQL, and applied atomically on endpoints.                    |
| **DEF-023** | Windows Trust Configuration Protection                         | Hardened `%ProgramData%\Veyonix` + `%ProgramData%\Veyonix\trust` + `agent.toml` NTFS ACLs (`SY` + `BA` only, inheritance disabled), symlink & permission validation on startup, and explicit local-admin threat boundary documentation.   |
| **DEF-024** | Offline Trust & Clock Semantics                                | Anti-rollback floors (`sequence`, `bundleVersion`) are strictly monotonic durable integers independent of wall-clock time; stale-but-authentic cached trust/policy survives multi-week offline operation with explicit warning telemetry. |
| **DEF-025** | First-Boot Trust Provisioning                                  | Empty trust stores continue to fail closed; initial trust anchors must enter through a validated out-of-band provisioning artifact (`VEYONIX-TRUST-PROVISIONING-V1`) that cannot silently overwrite established trust.                    |

---

## 2. Strict Separation of Trust Domains

Veyonix enforces **four mutually isolated Ed25519 trust domains** with distinct signing-domain prefixes, key stores, and configuration paths:

| Trust Domain                     | Domain Prefix                 | Signer                                            | Verifier                         | Purpose                                                                |
| -------------------------------- | ----------------------------- | ------------------------------------------------- | -------------------------------- | ---------------------------------------------------------------------- |
| Device Authentication            | `veyonix-auth-v1:`            | Endpoint Agent (`DeviceIdentity`)                 | Control Plane                    | Ed25519 challenge-response authentication                              |
| Agent Release Updates            | `VEYONIX-UPDATE-MANIFEST-V1`  | Offline Release Signer (`veyonix-release-signer`) | Endpoint Updater                 | Signed MSI/binary update manifests                                     |
| **Policy Trust Bundles (T0M.9)** | **`VEYONIX-TRUST-BUNDLE-V1`** | **Trust Anchor (Root Key / KMS-HSM)**             | **Endpoint Agent Trust Manager** | **Authorizes/rotates/revokes policy signing keys and root continuity** |
| Policy Delivery (T0M.8)          | `VEYONIX-POLICY-ENVELOPE-V1`  | Operational Policy Signing Key                    | Endpoint Agent Policy Verifier   | Signs compiled endpoint policies & authorized rollbacks                |

**Non-delegable rule:** An ordinary policy signing key MUST NEVER be accepted as its own trust anchor or as a trust-bundle issuer. A trust bundle is accepted **only** when signed by a non-revoked Trust Anchor already established in the agent's trust store.

---

## 3. Trust Lifecycle State Transitions

### 3.1 Trust-Anchor Bootstrap (First Boot — DEF-025)

1. Fresh agent installations ship with empty `[policy.trusted_keys]` and empty `[policy.trust_anchors]` in `agent.default.toml`.
2. Without provisioned trust anchors (or explicitly configured legacy pinned keys), verification fails closed.
3. During MDM/GPO/MSI deployment or authenticated administrative onboarding, an operator supplies a `VEYONIX-TRUST-PROVISIONING-V1` artifact file stored under restricted permissions (`%ProgramData%\Veyonix\trust\bootstrap-trust.json` on Windows, `0600` on Unix) or passed via `veyonix-agent provision-trust --file <path>`.
4. The agent validates the artifact strictly (duplicate-key scan, schema validation, valid 32-byte Ed25519 public keys, optional pre-signed `initialTrustBundle` cryptographic verification) BEFORE persisting `TrustAnchorState` into AES-256-GCM encrypted, DPAPI-key-protected storage (`namespaces::TRUST`).
5. Once `TrustAnchorState` exists, repeated provisioning with different anchors is **rejected fail-closed** (`TrustAlreadyProvisioned`). Identical repeated provisioning (`provisioningId` + identical anchors) is idempotent.

### 3.2 Policy Signing Key Issuance & Rotation (DEF-022)

1. Generate a new operational Ed25519 policy signing keypair (`policy-k2`) in the signing service / KMS.
2. **Overlap Phase:** Register `policy-k2` as `ACTIVE` (or `NEXT`) alongside `policy-k1` (`ACTIVE`) and publish trust bundle `bundleVersion = N + 1` signed by active Trust Anchor `root-1`.
3. **Cutover Phase:** Switch backend `PolicySigningService` active signing key to `policy-k2`. Endpoints that have synced bundle `N + 1` accept envelopes signed by either `policy-k2` (new) or `policy-k1` (cached offline).
4. **Retirement Phase:** After the overlap window (covering expected offline fleet reconnection), mark `policy-k1` as `RETIRED` (or `REVOKED` immediately upon suspected compromise) and publish trust bundle `bundleVersion = N + 2`.

### 3.3 Trust-Root Rotation (Continuity)

1. **Overlap Bundle (`N + 1`):** Signed by current active Trust Anchor `root-1`; adds `root-2` to `rootAnchors` with `status: "ACTIVE"` (or `"NEXT"`). Endpoints persist both `root-1` and `root-2`.
2. **Transition Bundle (`N + 2`):** Signed by `root-2` (or `root-1`); transitions `root-1` to `RETIRED` or adds `root-1` to `revokedRootKeyIds`.
3. **Lockout Prevention:** Any bundle that would leave **zero** active, non-revoked trust anchors is rejected fail-closed.

### 3.4 Key Revocation

- **Operational signing key compromise:** Add `keyId` to `revokedPolicyKeyIds`, publish bundle `N + 1` via Trust Anchor, and call `PolicySigningService.revokeKeyId(keyId)` on backend instances. Revocation strictly overrides `trusted_keys` / `policySigningKeys`.
- **Trust Anchor compromise:** **Cannot** be safely recovered using signatures from the compromised anchor (an attacker with the compromised root key can sign competing bundles). Recovery **MUST** be executed out-of-band via MDM/GPO/re-image using `veyonix-agent recover-trust --file <new-provisioning.json> --reason "<incident-id>" --confirm-root-reset`.

---

## 4. Offline Endpoint Behavior & Clock Semantics (DEF-024)

1. **Monotonic Anti-Rollback Is Clock-Independent:**
   - `PolicyReplayState.last_accepted_sequence` and `TrustAnchorState.active_bundle_version` are durable unsigned 64-bit integers stored in encrypted local storage and flushed before applying state.
   - Moving the host clock backward can **never** cause acceptance of a lower `sequence` or lower `bundleVersion`.
2. **Wall-Clock Usage (Bounded & Explicit):**
   - `clock_skew_tolerance_secs` defaults to `300` seconds (5 minutes).
   - **Live network trust bundle sync:** checks `issuedAt <= now + skew` and (if `expiresAt` is set) `now - skew <= expiresAt`.
   - **Offline boot restore:** re-verifies cryptographic signatures, root continuity, revocations, and monotonic floors without rejecting an authentic cached trust bundle solely because `expiresAt` elapsed while offline. Emits a redacted `TRUST_BUNDLE_OFFLINE_STALE` warning event and preserves Last-Known-Good enforcement until reconnection fetches a fresh bundle.
   - **Clock rollback / invalid clock detection:** if `now < highest_observed_issued_at - skew` or system time is pre-2025, the agent logs a redacted `CLOCK_ROLLBACK_DETECTED` warning event, refuses to weaken monotonic floors, and continues enforcing LKG.
3. **Security Trade-Off (Explicitly Documented):**
   - Prioritizing multi-week offline availability via stale-but-authentic LKG means an offline endpoint will not learn of a signing-key revocation until it reconnects and fetches a newer trust bundle. Organizations requiring hard offline cutoffs can monitor `TRUST_BUNDLE_OFFLINE_STALE` alerts and configure periodic reconnection policies; Veyonix intentionally avoids arbitrary short hard-fail expirations that would silently disable endpoint security controls on laptops traveling offline.

---

## 5. Administrative Policy Rollback Architecture (DEF-021)

- **Endpoint:** `POST /api/v1/policies/:id/rollback` (history: `GET /api/v1/policies/:id/rollbacks`).
- **Non-Destructive Model:** Rollback never deletes historical `policy_versions` rows or decrements `compiled_policies.version` (the monotonic anti-replay `sequence`). Instead:
  1. Verifies caller authentication, `policies.manage` RBAC, hierarchical target scope (`assertCanMutatePolicy`), policy ownership in caller's org, non-empty `reason`, valid historical target version (`targetVersionNumber < latestVersionNumber`), and `policySigningService.isAvailable()`.
  2. Acquires `pg_advisory_xact_lock(hashtextextended('policy-version:' || policyId, 0))` — identical lock key to `createVersion` — preventing concurrent update/rollback races.
  3. Checks `idempotencyKey` (`(organizationId, idempotencyKey)` unique constraint); returns identical rollback result on retry or HTTP `409` if payload conflicts.
  4. Inserts a new `policy_versions` row (`versionNumber = latest + 1`, `isRollback = true`, copying target historical configuration and rollback provenance).
  5. Recompiles every affected device under sorted `pg_advisory_xact_lock('device-policy:' || deviceId)`:
     - `compiled.version = (previous?.version ?? 0) + 1` (strictly monotonic `sequence`).
     - `compiled.effectivePolicyVersion = targetPolicyVersion` (logical target version for `VEYONIX-POLICY-ENVELOPE-V1`).
     - `compiled.rollbackMetadata = { targetPolicyVersion, previousPolicyVersion, reason, rollbackId, targetVersionId, actorId, rolledBackAt }`.
  6. **Pre-Commit Cryptographic Signing Gate:** Signs the resulting `VEYONIX-POLICY-ENVELOPE-V1` envelope(s) inside the transaction before commit; any signing failure aborts the entire PostgreSQL transaction with zero partial state writes.
  7. Persists an immutable `policy_rollbacks` record and an immutable `audit_logs` record (`POLICY_ROLLED_BACK`).
  8. After PostgreSQL commit, updates/invalidates Redis cache (`SET_IF_NEWER_VERSION_LUA`) and dispatches async worker syncs if fleet size exceeds synchronous threshold.

---

## 6. Windows Trust Configuration Threat Boundary (DEF-023)

- `VeyonixAgent` executes as `NT AUTHORITY\SYSTEM` (`LocalSystem`).
- WiX MSI protects `%ProgramData%\Veyonix`, `%ProgramData%\Veyonix\trust`, `%ProgramData%\Veyonix\logs`, `%ProgramData%\Veyonix\updates`, and `%ProgramData%\Veyonix\agent.toml` with protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (inheritance disabled; `SYSTEM` and `BUILTIN\Administrators` only).
- At startup, `veyonix-config` refuses symlinked config/trust files, validates strict file ACLs/modes when `enforce_config_permissions = true`, and rejects malformed keys or overlapping root/signing key IDs.
- **Explicit Residual Risk:** A fully compromised local Administrator or `NT AUTHORITY\SYSTEM` attacker can take ownership of NTFS objects, modify files under `%ProgramData%\Veyonix`, or inspect service memory. NTFS ACLs and DPAPI protect against standard users (`BUILTIN\Users`) and casual tampering, **not** against a local administrator or kernel/SYSTEM compromise.
