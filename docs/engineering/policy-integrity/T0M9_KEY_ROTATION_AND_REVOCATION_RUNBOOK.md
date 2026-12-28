# Veyonix Key Rotation & Revocation Runbook (DEF-022)

- **Mission:** `VEYONIX-T0M.9`
- **Scope:** Operational Policy Signing Keys (`VEYONIX-POLICY-ENVELOPE-V1`) and Trust Anchor Root Keys (`VEYONIX-TRUST-BUNDLE-V1`).
- **Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT` (pending production KMS/HSM integration & live Windows runtime qualification).

---

## 1. Routine Operational Policy Signing Key Rotation (`k1` -> `k2`)

### Prerequisites

- Organization-scoped `policies.manage` administrator credentials.
- Active, non-revoked Trust Anchor signer configured on the control plane (or offline signing workflow).
- Newly generated Ed25519 operational keypair (`policy-signing-<period>-v2`) stored in KMS/HSM or restricted secret mount; extract **only** the 64-character lowercase hex public key for registration.

### Step-by-Step Procedure

1. **Overlap Publication (`bundleVersion = N + 1`):**
   Call `POST /api/v1/policies/trust/keys/rotate` with:
   ```json
   {
     "role": "POLICY_SIGNING",
     "newKeyId": "policy-signing-2027-q1",
     "newPublicKeyHex": "<64-char hex public key>",
     "newStatus": "ACTIVE",
     "retireKeyIds": [],
     "validityDays": 90,
     "reason": "Scheduled quarterly key rotation overlap"
   }
   ```
   Both `k1` and `k2` are now trusted by synced endpoints.
2. **Fleet Convergence Window:**
   Wait for online endpoints to sync `GET /api/v1/agent/trust-bundle` (`bundleVersion = N + 1`). Verify audit event `TRUST_KEY_ROTATED` in `audit_logs`.
3. **Backend Signer Cutover:**
   Update backend `POLICY_SIGNING_KEY_ID` + `POLICY_SIGNING_PRIVATE_KEY_FILE` (or KMS alias) to `k2` and perform rolling API restarts. Endpoints verify new `k2`-signed policy envelopes seamlessly while still authenticating cached `k1` envelopes during transition.
4. **Retirement (`bundleVersion = N + 2`):**
   After the offline overlap window elapses, call `POST /api/v1/policies/trust/keys/rotate` with `retireKeyIds: ["<k1-keyId>"]` to transition `k1` to `RETIRED`.

---

## 2. Routine Trust Anchor (Root) Rotation (`root-1` -> `root-2`)

1. **Overlap Bundle (`N + 1`, signed by `root-1`):**
   Call `POST /api/v1/policies/trust/keys/rotate` with `role: "TRUST_ANCHOR"`, `newKeyId: "trust-root-2027-v2"`, `newStatus: "ACTIVE"`, keeping `root-1` active.
2. **Fleet Convergence:** Wait for endpoints to persist `root-2` inside encrypted `TrustAnchorState`.
3. **Anchor Cutover:** Switch backend `TRUST_ANCHOR_KEY_ID` + private key to `root-2`.
4. **Retire/Revoke `root-1` (`N + 2`, signed by `root-2`):**
   Call `POST /api/v1/policies/trust/keys/<root-1-id>/revoke` (or retire). The control plane and agent both refuse any transition leaving zero active non-revoked trust anchors (`400 NO_ACTIVE_TRUST_ANCHOR`).

---

## 3. Emergency Operational Policy Signing Key Revocation

If operational key `k1` is suspected compromised:

1. Immediately rotate backend `PolicySigningService` to emergency standby key `k2` (ensure `k2` is registered in the trust bundle).
2. Call `POST /api/v1/policies/trust/keys/<k1-keyId>/revoke` with incident ticket reason.
   - Publishes `bundleVersion = N + 1` with `k1` in `revokedPolicyKeyIds` (`status: REVOKED`).
   - Immediately calls `PolicySigningService.revokeKeyId(k1)` on the serving node (fail-closed `503` if `k1` was still active).
   - Appends `TRUST_KEY_REVOKED` (`CRITICAL` severity) to `audit_logs`.
3. Add `k1` to `POLICY_SIGNING_REVOKED_KEY_IDS` across all backend nodes.
4. Trigger fleet policy refresh (`REFRESH_POLICY` C2 command / WebSocket `policy.invalidated`) so endpoints pull the updated trust bundle and freshly signed `k2` policy.
