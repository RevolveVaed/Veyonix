# Veyonix Trust-Root Compromise & Out-of-Band Recovery Procedure (DEF-022 / DEF-025)

- **Mission:** `VEYONIX-T0M.9`
- **Severity:** P0 / Critical Security Incident

---

## 1. Fundamental Cryptographic Limitation (Honest Boundary)

If an organization's **sole active Trust Anchor private key** (`root-compromised`) is compromised, **in-band signed trust bundles signed by that same compromised key CANNOT establish trustworthy recovery**, because an attacker possessing `root-compromised` can sign competing arbitrary bundles of higher `bundleVersion`.

Therefore, recovering from a Trust Anchor compromise **REQUIRES an out-of-band trusted administrative channel** (MDM such as Intune/SCCM, Active Directory GPO, verified physical/remote admin session, or re-imaged golden MSI package).

---

## 2. Out-of-Band Recovery Procedure

1. **Contain Control Plane:**
   - Immediately revoke/remove the compromised Trust Anchor key from KMS/HSM and backend nodes (`TRUST_ANCHOR_REVOKED_KEY_IDS`), causing trust bundle signing to fail closed (`503`).
   - Generate a brand-new Ed25519 Trust Anchor keypair (`trust-root-recovery-<date>`) and fresh operational Policy Signing keypair(s) in an uncompromised KMS/HSM.
2. **Republish Control-Plane Trust Bundle:**
   - Configure the backend with the new Trust Anchor and new Policy Signing key.
   - Publish a fresh signed `VEYONIX-TRUST-BUNDLE-V1` listing the compromised root ID(s) in `revokedRootKeyIds` and compromised operational key(s) in `revokedPolicyKeyIds`.
3. **Create Out-of-Band Replacement Provisioning Artifact:**
   - Generate `recovery-trust.json` (`VEYONIX-TRUST-PROVISIONING-V1`) with a new `provisioningId`, incremented `provisioningVersion`, the new `trustAnchors` public key, and the newly signed `initialTrustBundle`.
4. **Execute Explicit Endpoint Recovery (MDM / GPO / Elevated Local Admin):**
   ```powershell
   & "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" recover-trust `
     --config "C:\ProgramData\Veyonix\agent.toml" `
     --file "C:\ProgramData\Veyonix\trust\recovery-trust.json" `
     --organization-id "<organization-uuid>" `
     --reason "INC-YYYY-NNNN: Compromised trust-root-v1 out-of-band replacement" `
     --confirm-root-reset
   ```
5. **What `recover-trust` Guarantees:**
   - Fails closed if `--confirm-root-reset` is omitted or `--reason` is empty/blank.
   - Validates restrictive permissions and rejects symlinks on `recovery-trust.json`.
   - Validates the entire artifact and cryptographically verifies `initialTrustBundle` against the new anchor **before** mutating encrypted storage.
   - Automatically adds replaced prior root anchor IDs to `revoked_root_key_ids`, carries forward all prior `revoked_policy_key_ids`, advances `provisioning_version` monotonically, flushes encrypted storage to disk, and records a redacted `TRUST_ANCHOR_RECOVERED` security event.
6. **Restart `VeyonixAgent` Service & Re-verify:**
   - Restart `VeyonixAgent` so live loops load the recovered trust state and sync freshly re-signed policies.
   - Audit fleet convergence via heartbeat `lastPolicyHash` and control-plane `audit_logs`.
