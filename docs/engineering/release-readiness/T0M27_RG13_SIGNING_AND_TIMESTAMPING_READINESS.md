# VEYONIX-T0M.27 — RG-13 Readiness Assessment: Production Authenticode Signing, RFC 3161 Timestamping & Offline Release Manifest Signing

- **Mission ID:** `VEYONIX-T0M.27`
- **Target Release Gate:** `RG-13` (`DEF-028` — Production EV/OV Authenticode Code Signing & Offline Ed25519 Release Signing)
- **Date (UTC):** `2026-12-31`
- **Repository Baseline:** `RevolveVaed/Veyonix` at `ccc7c50df92cbb5234f278d70d683b97d96bba94c4035a12ce0df85760284776`
- **Tooling & Verification Design Status (`RG-12`):** **`PASS`** (3-tier signing separation, PE import gate, fail-closed verifier, and `veyonix-release-signer` CLI implemented and CI-tested)
- **Live Production Gate Status (`RG-13`):** **`PENDING` (`OPEN` — NOT QUALIFIED)**
- **Infrastructure Assumed:** `ZERO` (`USD 0.00` — no commercial code-signing certificate, no signing HSM/cloud service, no isolated signing enclave, no production release key)
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

> **Strict Separation Notice:** This document establishes auditable engineering and operational **readiness criteria** for `RG-13`. Tooling verification (`RG-12`) and CI ephemeral-key dry runs (`--allow-unsigned-test-thumbprint`) NEVER satisfy `RG-13`. All current CI MSI builds remain classified **`UNSIGNED_DEV_ARTIFACT`** (`NOT FOR PRODUCTION DEPLOYMENT`).

---

## 1. Design Readiness vs. Production Signing Qualification Boundary

| Component                                                              | Design & Tooling Verified Today (`RG-12 PASS`)                                                                                                                                                                                                                                                                                                                                                               | Remaining Gap to Close `RG-13`                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Static CRT & PE Import Pre-Sign Gate (`DEF-T0M24-001`)**             | `apps/agent/installer/windows/build-and-sign-msi.ps1` (Step 3b) runs `Test-PeRuntimeImports.ps1 -MsiPath` **before** Authenticode signing and manifest generation; verified `15` Windows inbox DLLs / `0` forbidden imports on merged `main` MSI `2bdaf7e2...`                                                                                                                                               | Already enforced automatically for `-RequireSigning` runs — no relaxation permitted                                                                                                                                                                                                                                                                                                                                        |
| **3-Tier Authenticode Signing Separation (`build-and-sign-msi.ps1`)**  | Enforces mutually exclusive `-BuildUnsigned` (`UNSIGNED_DEV_ARTIFACT`), `-SignWithTestCert` (`SELF_SIGNED_TEST_ARTIFACT`), and `-RequireSigning` (`PRODUCTION_AUTHENTICODE_SIGNED_MANIFEST_PENDING_OFFLINE_ED25519`), rejecting self-signed certs and missing RFC 3161 timestamps in `-RequireSigning` mode                                                                                                  | **External Prerequisite:** Commercial CA-trusted EV or FIPS 140-2/3 Level 2+ HSM-backed OV code-signing certificate provisioned in an isolated signing enclave (zero raw PFX in CI or Git)                                                                                                                                                                                                                                 |
| **Offline Ed25519 Release-Manifest Signer (`veyonix-release-signer`)** | `apps/agent/crates/veyonix-agent/src/bin/veyonix-release-signer.rs` rejects raw CLI private keys, rejects symlinks on key files, checks duplicate JSON keys, hashes the actual `.msi` bytes live, signs `VEYONIX-UPDATE-MANIFEST-V1`, and immediately self-verifies before writing output; roundtrip tested in CI with ephemeral dev keys                                                                    | **External Prerequisite:** Production Ed25519 release-signing keypair generated inside an isolated offline release-custody enclave (strictly distinct from `TRUST_ANCHOR`, `POLICY_SIGNING`, and Authenticode keys) and pinned in production `ReleaseTrustStore` (`trustedKeys` + `allowedPublisherThumbprints`)                                                                                                           |
| **Fail-Closed Release Verifier (`Verify-AuthenticodeAndRelease.ps1`)** | Enforces `signtool verify /pa /v` (fails closed with `VERIFICATION_FAILED_SIGNTOOL_MISSING` if `signtool.exe` is absent), online `X509Chain.Build()` revocation validation, `Status == Valid`, `Subject != Issuer`, RFC 3161 `TimeStamperCertificate` presence, thumbprint pin match, live `veyonix-release-signer verify` (without `--allow-unsigned-test-thumbprint`), and installed-binary SHA-256 parity | **Production Execution Prerequisite:** Execute against a real commercially Authenticode-signed `.exe` + `.msi` + production offline-signed `release-manifest-<version>.signed.json` and archive a `productionReady: true` verification report. _(Non-blocking hygiene note: line 334 currently emits `mission = "VEYONIX-T0M.11"`; tracked under `OD-HYG-01` for a future minor PR since `T0M.27` is documentation-only.)_ |

---

## 2. Production Authenticode Code-Signing Certificate Requirements

1. **CA/Browser Forum Hardware-Key Compliance:**
   - Per CA/Browser Forum Code Signing Baseline Requirements (effective June 1, 2023), all publicly trusted Windows Authenticode signing keys MUST be generated and stored inside a **FIPS 140-2 Level 2 / FIPS 140-3 / Common Criteria EAL 4+** validated hardware token, on-premises HSM, or audited cloud HSM signing service (e.g., DigiCert KeyLocker, Sectigo Code Signing with HSM, or Microsoft Trusted Signing).
   - Exportable `.pfx` files on developer workstations or shared GitHub Actions runners are **prohibited** for production releases.
2. **Certificate Profile & Validation Tier:**
   - Organization-Validated (**EV** strongly recommended for immediate Microsoft SmartScreen reputation and enterprise trust; hardware-backed **OV** acceptable only if SmartScreen reputation build-up is explicitly accepted by the owner).
   - SHA-256 signature algorithm (`RSA >= 3072-bit` or `ECDSA P-256/P-384`), Extended Key Usage strictly `Code Signing (1.3.6.1.5.5.7.3.3)`, valid CRL/OCSP distribution points reachable for online `X509Chain` revocation checks.
   - `Subject != Issuer` enforced fail-closed by both `build-and-sign-msi.ps1 -RequireSigning` and `Verify-AuthenticodeAndRelease.ps1`.
3. **Dual Signing Scope:**
   - **Both** `veyonix-agent.exe` (prior to WiX v4 MSI packaging) **and** `veyonix-agent-<version>-x64.msi` (post-WiX packaging, after PE import audit passes) MUST be Authenticode-signed and RFC 3161 timestamped.
   - Signing `veyonix-agent.exe` before WiX packaging ensures the installed binary at `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` carries a valid Authenticode signature verifiable post-install (`-InstalledBinaryPath` + `-ExecutablePath`).

---

## 3. RFC 3161 Trusted Timestamping Requirements

1. **Mandatory SHA-256 Timestamping:**
   - Every production `signtool.exe sign` invocation MUST pass `/fd SHA256 /tr <RFC3161_TSA_URL> /td SHA256` so signatures remain cryptographically verifiable even after the leaf code-signing certificate expires.
   - `build-and-sign-msi.ps1 -RequireSigning` defaults `-TimestampServer` to `https://timestamp.digicert.com` and fails closed if `$sig.TimeStamperCertificate` is `$null`.
2. **Redundancy & Operational Policy:**
   - Maintain a documented secondary RFC 3161 SHA-256 TSA fallback (e.g., `http://timestamp.sectigo.com`) used only via explicit operator invocation if the primary TSA experiences an outage — never omit `/tr` or ship an untimestamped release binary.
   - Record the timestamp signer subject (`timestampSignerSubject`) and verification timestamp (`verifiedAtUtc`) in the archived `Verify-AuthenticodeAndRelease.ps1` JSON audit record.

---

## 4. Offline Ed25519 Release-Manifest Signing (`VEYONIX-UPDATE-MANIFEST-V1`)

Authenticode proves Windows OS publisher trust; Ed25519 release-manifest signing proves Veyonix update-channel authenticity, anti-downgrade version monotonicity, OS/architecture/channel binding, and publisher thumbprint pinning:

1. **Strict Sequencing (Authenticode FIRST, Ed25519 Manifest SECOND):**
   - `build-and-sign-msi.ps1 -RequireSigning` signs `veyonix-agent.exe`, builds the `.msi`, runs the Step 3b PE import gate, signs + timestamps the `.msi`, computes the **final signed MSI's SHA-256**, and writes `unsigned-manifest-<version>.json` containing the exact signed MSI digest and real `publisherThumbprint`.
   - Transfer the signed `.msi` and `unsigned-manifest-<version>.json` to the isolated offline release-signing custodian station.
2. **Offline Custodian Signing Command:**
   ```bash
   veyonix-release-signer sign \
     --manifest unsigned-manifest-<version>.json \
     --artifact veyonix-agent-<version>-x64.msi \
     --key-file <PROTECTED_OFFLINE_ED25519_KEY_FILE> \
     --key-id <RELEASE_KEY_ID> \
     --output release-manifest-<version>.signed.json
   ```
   - `veyonix-release-signer` verifies `manifest.artifactSha256` against the live `.msi` bytes, rejects duplicate JSON keys and symlinked key paths, signs domain-separated `VEYONIX-UPDATE-MANIFEST-V1`, and immediately self-verifies before writing output.
   - _Hardening Note (`OD-RG13-02`):_ Currently `veyonix-release-signer` reads a protected non-symlink key file on the offline air-gapped station (`ReleaseSigningKey::from_key_file`). If owner policy requires HSM-resident Ed25519 keys for release manifests as well, PKCS#11 support in `veyonix-release-signer` should be added prior to `RG-13` closure.
3. **Strict Trust-Store Pinning:**
   - Production `release-trust-store.json` MUST pin the exact production Ed25519 `trustedKeys` (non-test key IDs, non-RFC 8032), `revokedKeyIds`, and `allowedPublisherThumbprints` matching the real CA-issued Authenticode certificate thumbprint — never `"unsigned-test-artifact-not-for-production"`.

---

## 5. Certificate & Private-Key Custody Separation

1. **Zero PR CI Access:** Pull-request CI workflows (`Veyonix CI`, `windows-runtime-qualification.yml`, `supply-chain-attestation.yml` Job A) MUST NEVER hold access to Authenticode signing credentials, HSM tokens, or Ed25519 release-signing keys.
2. **Dedicated Release Signing Enclave:** Production Authenticode signing executes ONLY in an isolated release-signing workstation/enclave or owner-gated protected deployment environment consuming an immutable, already-verified `main` commit SHA whose `Veyonix CI`, `Supply-Chain`, and `RG-09` gates have passed.
3. **Role & Credential Separation:**
   - Authenticode signing certificate access (HSM/KSP via `/sha1 <thumbprint> /sm` + MFA/approval gate) MUST be separated from offline Ed25519 release-manifest key custody (`veyonix-release-signer`), and BOTH MUST be strictly separated from `TRUST_ANCHOR` and `POLICY_SIGNING` keys (`RG-11`).
   - Revocation & renewal calendar: set automated monitoring alerts at `90`, `60`, and `30` days before Authenticode certificate expiration; maintain a documented CA revocation + thumbprint rollover procedure for `allowedPublisherThumbprints`.

---

## 6. Reproducible Signed-Artifact Verification & Audit Records

Every production release candidate MUST pass **all six** independent verification gates before publication:

1. **Source & Supply-Chain Provenance (`RG-15`):** Confirm immutable `main` commit SHA, `9/9` `Veyonix CI` pass, and verified GitHub Artifact Attestations (`gh attestation verify` against `.github/workflows/supply-chain-attestation.yml@refs/heads/main`) for `SHA256SUMS.json` and `veyonix-sbom.cdx.json`.
2. **PE Runtime Import Gate (`DEF-T0M24-001`):** Execute `Test-PeRuntimeImports.ps1 -MsiPath <signed-msi>` on the **final signed MSI** confirming `passed: true`, `forbiddenImports: []`, and `15` (or approved allowlisted) Windows inbox OS DLLs.
3. **Production Authenticode + Manifest Verification (`Verify-AuthenticodeAndRelease.ps1`):**
   ```powershell
   .\scripts\windows\release\Verify-AuthenticodeAndRelease.ps1 `
     -MsiPath .\veyonix-agent-<version>-x64.msi `
     -ExecutablePath .\veyonix-agent.exe `
     -InstalledBinaryPath "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" `
     -ManifestPath .\release-manifest-<version>.signed.json `
     -TrustedReleaseKeysPath .\release-trust-store.json `
     -ReleaseSignerPath .\veyonix-release-signer.exe `
     -ExpectedThumbprint "<PRODUCTION_CERT_SHA1_THUMBPRINT>" `
     -CurrentVersion "<PRIOR_STABLE_VERSION>" `
     -ExpectedChannel "stable" `
     -OutputReportPath .\authenticode-verification-report.json
   ```
   - MUST exit `0` with `overallPassed: true`, `productionReady: true`, `allowTestCertificate: false`, `signtoolVerified: true`, `timestampPresent: true`, `manifestDigestCheck.signatureVerified: true`, and `installedBinaryCheck.passed: true`.
4. **Clean Windows Client Verification:** Install the final signed `.msi` on clean Windows client VM(s) (`ProductType == 1`, zero VC++ Redistributable), verifying Windows Installer displays the verified publisher name (no "Unknown Publisher" warning) and `Q01`–`Q22` pass cleanly.
5. **Negative Tamper Rehearsal:** Confirm flipping 1 byte in a copy of the signed `.msi` causes both `signtool verify /pa /v` and `veyonix-release-signer verify` to fail closed (`exit != 0`).
6. **Immutable Release Audit Bundle:** Archive (with `SHA256SUMS.txt` digest manifest): `BUILD-METADATA.json`, `build-summary-<version>.json`, `pe-import-audit-<version>.json`, `release-manifest-<version>.signed.json`, `authenticode-verification-report.json`, `veyonix-sbom.cdx.json`, `veyonix-provenance.intoto.json`, and `gh attestation verify` output — containing **zero** private keys, PINs, or credentials.

---

## 7. Required Owner Decisions, External Dependencies & Closure Evidence Checklist

### Owner Decisions Required

- **`OD-RG13-01`:** Select and fund the commercial Windows Authenticode CA and hardware-backed signing service (e.g., DigiCert KeyLocker EV/OV, Sectigo HSM, or Microsoft Trusted Signing) and confirm organization legal entity identity verification.
- **`OD-RG13-02`:** Approve isolated release-signing enclave architecture and decide whether offline Ed25519 `veyonix-release-signer` key custody uses an air-gapped protected key file with M-of-N physical backup or requires PKCS#11 HSM support in `veyonix-release-signer`.
- **`OD-RG13-03`:** Designate release-signing approvers/custodians distinct from PR reviewers and `TRUST_ANCHOR` custodians.

### External Dependencies (Not Available at `USD 0.00`)

- Commercial EV or FIPS 140-2/3 Level 2+ HSM-backed OV Windows Code Signing certificate + organization vetting.
- Dedicated signing HSM/cloud signing subscription and isolated Windows signing enclave with Windows SDK `signtool.exe`.
- Outbound HTTPS access from the signing enclave strictly to the approved RFC 3161 TSA(s) and CA revocation endpoints.
- Offline air-gapped station for `veyonix-release-signer sign`.

### Objective Evidence Required to Close `RG-13`

- [ ] Commercial CA-issued Authenticode certificate public metadata (Subject, Issuer, Serial, SHA-1/SHA-256 thumbprint, EKU, hardware-custody attestation — zero private key).
- [ ] Production-signed `veyonix-agent.exe` and `veyonix-agent-<version>-x64.msi` with verified RFC 3161 SHA-256 timestamps.
- [ ] Passing `pe-import-audit-<version>.json` extracted from the final Authenticode-signed MSI.
- [ ] Production offline-signed `release-manifest-<version>.signed.json` verified via `veyonix-release-signer verify` **without** `--allow-unsigned-test-thumbprint`.
- [ ] Archived `Verify-AuthenticodeAndRelease.ps1` JSON report showing `overallPassed: true`, `productionReady: true`, `classification: "PRODUCTION_AUTHENTICODE_SIGNED"`, `signtoolVerified: true`, `timestampPresent: true`, `manifestDigestCheck.passed: true`, and `installedBinaryCheck.passed: true`.
- [ ] Clean Windows client install log confirming verified publisher identity and tamper-rejection negative check output.
