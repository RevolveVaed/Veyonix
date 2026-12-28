# DEF-028 — Windows Authenticode & Release Signing Architecture

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-028`
- **Production Code-Signing Gate Status:** **`PENDING`** _(external prerequisite: provisioned EV/OV Authenticode code-signing certificate in HSM/cloud signing service + offline Ed25519 release-manifest signing key)_
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Strict Three-Tier Artifact Classification

Veyonix build and verification tooling (`apps/agent/installer/windows/build-and-sign-msi.ps1` and `scripts/windows/release/Verify-AuthenticodeAndRelease.ps1`) enforces three mutually exclusive artifact tiers — self-signed and unsigned artifacts are **never** accepted as production-signed:

| Tier                           | Build Flag          | Classification String            | Production Eligible?                                                             | Verification Requirements                                                                                                                                                                                                                                |
| ------------------------------ | ------------------- | -------------------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Tier 1 — Unsigned Dev/CI**   | `-BuildUnsigned`    | `UNSIGNED_DEV_ARTIFACT`          | **NO**                                                                           | SHA-256 digest only; explicitly marked `NOT FOR PRODUCTION DEPLOYMENT`                                                                                                                                                                                   |
| **Tier 2 — Test Certificate**  | `-SignWithTestCert` | `SELF_SIGNED_TEST_ARTIFACT`      | **NO**                                                                           | Validates `signtool` invocation mechanics only; rejected by default in `Verify-AuthenticodeAndRelease.ps1` unless `-AllowTestCertificate` is passed                                                                                                      |
| **Tier 3 — Production Signed** | `-RequireSigning`   | `PRODUCTION_AUTHENTICODE_SIGNED` | **YES** _(after offline Ed25519 manifest signing & Windows 10/11 qualification)_ | CA-trusted X.509 chain (`signtool verify /pa /v`), `Status == Valid`, non-self-signed (`Subject != Issuer`), valid RFC 3161 SHA-256 timestamp (`TimeStamperCertificate` present), thumbprint pin match, SHA-256 match to Ed25519-signed release manifest |

---

## 2. End-to-End Signing & Verification Workflow

1. **Executable Signing:** `build-and-sign-msi.ps1 -RequireSigning` invokes Windows SDK `signtool.exe sign /fd SHA256 /tr <RFC3161_TSA> /td SHA256` against `veyonix-agent.exe` using a hardware-backed certificate (`/sha1 <thumbprint> /sm` for HSM/KSP/Azure Trusted Signing, or isolated ephemeral PFX only in secured signing enclaves).
2. **MSI Packaging & Signing:** WiX v4 packages the signed `veyonix-agent.exe` into `veyonix-agent-<version>-x64.msi` and Authenticode-signs + RFC 3161 timestamps the MSI itself.
3. **Decoupled Offline Ed25519 Manifest Signing:** `build-and-sign-msi.ps1` writes `unsigned-manifest-<version>.json`; an isolated offline release custodian signs it using `veyonix-release-signer sign` (strict separation of build vs release-signing duties).
4. **Independent Verification (`scripts/windows/release/Verify-AuthenticodeAndRelease.ps1`):**
   - Verifies both `veyonix-agent.exe` and `veyonix-agent-<version>-x64.msi` Authenticode signatures (`Get-AuthenticodeSignature` + `signtool verify /pa /v`).
   - Validates online X.509 certificate revocation & trust chain (`X509Chain.Build()`).
   - Verifies RFC 3161 trusted timestamp presence and signer subject.
   - Rejects self-signed certificates fail-closed unless `-AllowTestCertificate` is set (and even then sets `productionReady: false`).
   - Verifies MSI SHA-256 matches `artifactSha256` inside the signed Ed25519 release manifest and verifies installed `veyonix-agent.exe` matches the signed release binary digest.

---

## 3. External Prerequisites to Close `DEF-028`

1. Procure an organization-validated EV/OV Windows Code Signing certificate stored on a FIPS 140-2/3 Level 2+ HSM or cloud signing service (e.g., DigiCert KeyLocker, Sectigo, or Microsoft Trusted Signing).
2. Configure redundant RFC 3161 SHA-256 timestamp authorities (primary `https://timestamp.digicert.com`, fallback `http://timestamp.sectigo.com`).
3. Provision an isolated signing runner/enclave separate from pull-request CI runners so untrusted PR code can never access signing credentials.
4. Execute `build-and-sign-msi.ps1 -RequireSigning` + `veyonix-release-signer sign` + `Verify-AuthenticodeAndRelease.ps1` and archive the verified JSON report.
