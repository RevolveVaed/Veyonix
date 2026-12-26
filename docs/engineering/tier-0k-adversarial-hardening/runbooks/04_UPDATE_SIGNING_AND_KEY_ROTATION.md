# Runbook 04 — Agent Release Update Signing & Ed25519 Key Rotation

**System:** Veyonix Windows Endpoint Agent (`veyonix-release-signer`, `crate::updater`, WiX MSI)
**External Gate Dependency:** `EXT-04` (native Windows MSVC build), `EXT-05` (WiX MSI build), `EXT-06` (production Authenticode EV/OV certificate + offline HSM/signing workstation)

---

## 1. Two-Layer Cryptographic Trust Chain

Veyonix enforces **two independent cryptographic signatures** before a Windows endpoint applies an unattended update:

1. **Ed25519 Signed Update Manifest (`veyonix-release-signer`):**
   - Canonical JSON payload (`formatVersion`, `product`, `version`, `channel`, `os`, `arch`, `artifactUrl`, `artifactSha256`, `artifactSizeBytes`, `minSupportedVersion`, `publisherThumbprint`, `releasedAt`, `expiresAt`).
   - Verified by `crate::updater::verify_signed_manifest_envelope_json` against the agent's local `crate::updater::ReleaseTrustStore`:
     - Strict `keyId` lookup in `trustedKeys` (rejects unknown or `revokedKeyIds`).
     - Rejects expired manifests (`expiresAt <= now`) and invalid lifetime windows (`expiresAt <= releasedAt`, `T0K-RUST-015`).
     - Rejects non-HTTPS download URLs, channel/OS/arch mismatches, and version downgrades (`new <= current` or `current < minSupportedVersion`).
     - Re-hashes downloaded artifact from disk (written to restricted staging dir with random temp name + atomic rename, `T0K-RUST-012`) and requires exact `artifactSha256` & `artifactSizeBytes` match.
2. **Windows Authenticode Signature (PE/MSI):**
   - Signed via `apps/agent/installer/windows/build-and-sign-msi.ps1 -RequireSigning` using a hardware-backed EV/OV code-signing certificate (`SIGNING_CERT_THUMBPRINT` or `SIGNING_PFX_PATH` + `SIGNING_PFX_PASSWORD` env vars) with RFC 3161 SHA-256 timestamping (`-TimestampServer`).
   - `publisherThumbprint` in the signed manifest MUST match the agent's `allowedPublisherThumbprints`.

**CRITICAL:** CI only generates unsigned test MSIs (`-BuildUnsigned`) and ephemeral test keys (`keygen-dev`). Production signing keys MUST NEVER enter Git, CI logs, or developer laptops.

---

## 2. Production Release Signing Procedure (Offline Signing Host)

1. Build and Authenticode-sign the release MSI on the isolated Windows build/signing workstation (supplying `SIGNING_CERT_THUMBPRINT` from the LocalMachine store, or `SIGNING_PFX_PATH` + `SIGNING_PFX_PASSWORD` via secure session env):
   ```powershell
   $env:SIGNING_CERT_THUMBPRINT = "<CERT_SHA1_THUMBPRINT>"
   .\apps\agent\installer\windows\build-and-sign-msi.ps1 `
     -Version "<X.Y.Z>" `
     -Channel "stable" `
     -ArtifactBaseUrl "https://releases.veyonix.example/windows/x86_64" `
     -TimestampServer "https://timestamp.digicert.com" `
     -RequireSigning
   ```
2. Verify Authenticode signature & extract SHA-256 + thumbprint:
   ```powershell
   Get-AuthenticodeSignature "apps\agent\dist-windows\veyonix-agent-<X.Y.Z>-x64.msi"
   ```
3. Sign the update manifest using the offline Ed25519 release key (stored with strict `0600`/SYSTEM+Admin ACL):
   ```bash
   veyonix-release-signer sign \
     --manifest apps/agent/dist-windows/unsigned-manifest-<X.Y.Z>.json \
     --artifact apps/agent/dist-windows/veyonix-agent-<X.Y.Z>-x64.msi \
     --key-file /secure-offline-keys/release-key-2026q4.key \
     --key-id "veyonix-rel-2026q4" \
     --output apps/agent/dist-windows/signed-manifest-<X.Y.Z>.json
   ```
4. Independently verify the signed envelope before publishing:
   ```bash
   veyonix-release-signer verify \
     --envelope apps/agent/dist-windows/signed-manifest-<X.Y.Z>.json \
     --trusted-keys /secure-offline-keys/production-trust-store.json \
     --current-version "<PREV_VERSION>" \
     --expected-os windows \
     --expected-arch x86_64 \
     --expected-channel stable \
     --artifact apps/agent/dist-windows/veyonix-agent-<X.Y.Z>-x64.msi
   ```
5. Publish artifact to HTTPS CDN/object store and register release metadata via owner/migration-authorized release pipeline (recall `agent_releases` is read-only to `veyonix_runtime` per `T0K-DB-004`).

---

## 3. Planned Key Rotation & Emergency Key Revocation

### Planned Rotation (Zero Downtime — 2-Release Overlap)

1. **Release N:** Generate new Ed25519 keypair (`keyId = veyonix-rel-2027q1`) offline. Ship `ReleaseTrustStore` containing **both** `veyonix-rel-2026q4` and `veyonix-rel-2027q1`, signed with `veyonix-rel-2026q4`.
2. Wait until ≥99% of fleet reports version `>= N`.
3. **Release N+1:** Sign manifest with `veyonix-rel-2027q1`; move `veyonix-rel-2026q4` to `revokedKeyIds`.

### Emergency Key Compromise

1. Immediately halt all active `device_update_rollouts` (set rollout status to `PAUSED`/`CANCELLED`).
2. Add compromised `keyId` to `revokedKeyIds` in the emergency trust-store update distributed via a pre-staged offline backup root key (or Windows GPO/Intune MSI deployment).
3. Audit CDN access logs and `device_update_rollouts` for any endpoint that fetched an unauthorized manifest.
