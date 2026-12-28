# 09 — Update & Rollback Qualification Preflight

## 1. Honest Implementation Maturity Split

Audited across `apps/agent/crates/veyonix-agent/src/updater.rs`, `apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs`, and `apps/agent/crates/veyonix-agent/src/orchestrator.rs:1029-1077`:

| Component | Implementation Status | Source Evidence |
|---|---|---|
| Ed25519 Signed Manifest Envelope (`VEYONIX-UPDATE-MANIFEST-V1`, length-prefixed domain separation) | **Implemented & Unit-Tested** | `updater.rs:544-773` (`SignedManifestEnvelope`, `UpdateManifestPayload`, canonical sorted JSON, RFC 8259 duplicate-key scanner) |
| Pinned Trust Store & Key Revocation (`trustedKeys`, `revokedKeyIds`, zero TOFU) | **Implemented & Unit-Tested** | `updater.rs:583-589` |
| Strict SemVer 2.0.0 Anti-Downgrade & `minSupportedVersion` Enforcement | **Implemented & Unit-Tested** | `updater.rs:98-234, 366-385` |
| Channel, OS/Arch, Expiration (`expiresAt`), HTTPS-Only URL & Publisher Thumbprint Validation | **Implemented & Unit-Tested** | `updater.rs:291-388, 655-731` |
| SHA-256 Artifact Verification, Symlink Rejection & Atomic Rollback Journal (`rollback-state.json`) | **Implemented & Unit-Tested** | `updater.rs:391-540` (`apply_staged_update_with_rollback`) |
| Offline Signing & Verification CLI (`veyonix-release-signer`) | **Implemented & CI-Tested (Ephemeral Dev Key ONLY)** | `bin/veyonix-release-signer.rs`; CI Run #3 Step #10 verified ephemeral roundtrip against `veyonix-agent-0.1.0-x64.msi` |
| **Live Unattended Windows MSI Download, Authenticode Verification & Service-Restart Execution via `UPDATE_AGENT`** | **`NOT IMPLEMENTED`** | `orchestrator.rs:1055-1068`: `UPDATE_AGENT` checks `/api/v1/agent/updates/check` and explicitly returns `FAILED / UNSUPPORTED_CAPABILITY` (`authenticodeMsiExecutionReady: false`) |
| **Production Authenticode Certificate & Offline Production Ed25519 Key Custody** | **`NOT PROVISIONED`** | `build-and-sign-msi.ps1` supports `-RequireSigning` fail-closed, but no production PFX/HSM cert or offline Ed25519 key exists yet |

## 2. Missing Components Required Before Live Windows `UPDATE_AGENT` Qualification
1. Provision production Authenticode code-signing certificate (EV/OV or HSM-backed) and offline Ed25519 release-signing keypair (never stored in Git or CI).
2. Wire `orchestrator.rs` `Command::UpdateAgent` to:
   - Fetch the signed `SignedManifestEnvelope` from `/api/v1/agent/updates/check`.
   - Verify signature, channel, OS/arch, SemVer anti-downgrade, expiration, and pinned publisher thumbprint via `verify_signed_manifest_envelope_json`.
   - Stream-download the `.msi` to `%ProgramData%\Veyonix\updates\` with size cap and verify exact SHA-256 (`verify_artifact_checksum`).
   - Verify live Windows Authenticode trust chain and signer thumbprint via WinTrust (`WinVerifyTrust` + cert thumbprint match).
   - Hand off unattended `msiexec /i <staged.msi> /qn /l*v ...` via a detached helper process (so stopping `VeyonixAgent` during MSI upgrade does not terminate the installer child) with post-upgrade health verification and rollback to the previous MSI on failure.

## 3. Live Windows 10 & Windows 11 Status
- **Cryptographic verifier / CLI negative tests (invalid signature, tampered artifact, downgrade, wrong OS/arch, expired manifest) with disposable lab key:** `BLOCKED` (awaiting Windows 10/11 VMs; all 9 negative invariants already verified on Linux & Windows MSVC unit tests).
- **End-to-end unattended `UPDATE_AGENT` Windows MSI self-update & rollback:** **`NOT IMPLEMENTED`** (`orchestrator.rs:1061`).
