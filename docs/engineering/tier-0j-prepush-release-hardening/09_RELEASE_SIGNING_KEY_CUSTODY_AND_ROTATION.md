# 09 — Release-Signing Key Custody, Rotation & Compromise Recovery (Workstream F7)

**Mission ID:** `VEYONIX-T0J-PREPUSH-RELEASE-HARDENING`  
**Scope:** Production Ed25519 Release-Signing Key Lifecycle (Separate from Endpoint `DeviceIdentity` and Separate from Windows EV/OV Authenticode Certificates)

---

## 1. Key Architecture & Custody Invariants

1. **Zero Private Keys in Source Control or CI:**
   - Production Ed25519 release-signing private keys are NEVER committed to Git, NEVER embedded in `veyonix-agent.exe`, NEVER stored in GitHub Actions build artifacts, and NEVER printed in stdout/stderr logs (`ReleaseSigningKey` implements redacted `Debug` and zeroizes key material on drop via `zeroize::Zeroizing`).
   - CI builds run exclusively with ephemeral throwaway dev/test keys for roundtrip verification (`keygen-dev`) and delete them in `finally` blocks.
2. **No Trust-on-First-Use (TOFU):**
   - Agents pin explicit `keyId -> 64-hex Ed25519 public key` mappings in `ReleaseTrustStore.trusted_keys` (and revocations in `revoked_key_ids`) protected under `%ProgramData%\Veyonix` (`SYSTEM` + `Administrators` ACL only).
   - Manifests never supply their own public keys (`deny_unknown_fields` rejects unknown envelope fields).
3. **Key Identifier Convention:**
   - Format: `veyonix-release-<YYYY>-<NN>` (ASCII alphanumeric + `-`, `_`, `.`; max 128 chars; authenticated directly in the length-prefixed signing message so key-ID substitution fails cryptographically).
4. **Offline / HSM Storage:**
   - Production Ed25519 private keys are generated on an air-gapped signing workstation or hardware security module (HSM / YubiHSM / FIPS 140-3 KMS), encrypted at rest with M-of-N quorum backup, and used exclusively by authorized release engineers via `veyonix-release-signer sign --key-file <protected-path> ...` (never via raw CLI key flags).

---

## 2. Planned Key Rotation Procedure (Zero-Downtime Two-Release Transition)

1. **Generate New Key (`K_new`):** Provision `veyonix-release-2027-01` offline/in HSM; publish only its 64-char hex public key and SHA-256 fingerprint.
2. **Stage 1 — Pre-Pin `K_new` While Signing With `K_old`:** Ship Agent Release `N+1` (signed by `K_old`) whose embedded/default `ReleaseTrustStore` contains **both** `K_old` and `K_new`.
3. **Transition Window:** Wait until fleet telemetry confirms `>= 99%` of active endpoints have upgraded to Release `>= N+1` (pinned with `K_new`).
4. **Stage 2 — Cut Over Signing to `K_new`:** Begin signing Release `N+2` manifests with `K_new` (`keyId = veyonix-release-2027-01`) with `minSupportedVersion = N+1` so older endpoints without `K_new` cannot accept an unverifiable jump.
5. **Stage 3 — Retire `K_old`:** In Release `N+3` (signed by `K_new`), move `K_old` into `revoked_key_ids` (or remove it from `trusted_keys`).

---

## 3. Emergency Compromise & Revocation Recovery Procedure

If a release-signing private key `K_comp` is suspected compromised:

1. **Immediate Containment:** Halt automated update rollouts on the control plane (`DeviceUpdateRollout` pause) and preserve forensic logs.
2. **Add `K_comp` to `revoked_key_ids`:** Push an emergency agent release signed by an uncompromised standby offline backup key `K_backup` (pre-pinned in `trusted_keys` from initial deployment) that adds `K_comp` to `revoked_key_ids` (which takes strict precedence over `trusted_keys` in `verify_signed_manifest_envelope_json`).
3. **If All Pinned Keys Are Compromised (Offline Recovery):** Distribute an Authenticode-signed MSI (`EXT-05`, independent commercial EV/OV trust chain!) via institutional MDM/Intune/GPO (`msiexec /i veyonix-agent-<version>-x64.msi /qn`) containing a clean `ReleaseTrustStore` with fresh Ed25519 keys. Never disable anti-downgrade during recovery—always increment SemVer (`major.minor.patch`).
