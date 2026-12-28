# 04 — Windows WiX v4 MSI CI Qualification Report (Workstream C)

**Finding Addressed:** `T0I-CI-002` (Windows MSI Compilation Gap in CI)  
**Modified Files:** `apps/agent/installer/windows/build-and-sign-msi.ps1`, `.github/workflows/ci.yml`  
**Local Static Validation:** **`PASS`** | **Native Windows Execution:** **`BLOCKED` (`EXT-04` — awaits `windows-latest` CI & Windows 10/11 VM)**

---

## 1. Installer Asset Pre-Flight Audit (Phase C1)

Verified on disk at `HEAD = e91e83d` + Tier 0J working tree:

- `apps/agent/installer/windows/veyonix-agent.wxs`: valid WiX v4 XML (`122` lines, SHA-256 `1a5a90957cdf08473883748eb870332181e763a328cef3ac722e8e837a4b4718`), fixed `UpgradeCode="9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201"`, `AllowDowngrades="no"`, `ServiceInstall` for `VeyonixAgent` under `LocalSystem` with `Arguments="run --service --config &quot;[VEYONIXDATA]agent.toml&quot;"`, restricted `PermissionEx` SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`.
- `apps/agent/config/agent.default.toml`: exists (`689` bytes), referenced cleanly by `build-and-sign-msi.ps1`.
- `apps/agent/installer/windows/build-and-sign-msi.ps1`: updated (SHA-256 `b47a93e39542262fe412919a9178ed6c8a7da19ee1b789b4cced88ca93068b75`).

---

## 2. Explicit Separation Between Unsigned CI Builds & Production Signing (Phase C4)

`build-and-sign-msi.ps1` now enforces **fail-closed signing-mode selection**:

- **Mutually exclusive switches:** `-BuildUnsigned` (non-release CI test build ONLY) vs `-RequireSigning` (production Authenticode signing). Passing **both** or **neither** throws `INVALID_ARGS` immediately!
- **`-RequireSigning` fails closed:** Throws `BLOCKED` if neither `SIGNING_PFX_PATH` nor `SIGNING_CERT_THUMBPRINT` is configured in environment; signs both `veyonix-agent.exe` and `.msi` with SHA-256 + RFC-3161 TSA and asserts `Get-AuthenticodeSignature.Status -eq "Valid"`.
- **`-BuildUnsigned` explicitly marks artifacts non-production:** Emits `signingStatus = "UNSIGNED_TEST_ARTIFACT"`, `authenticodeSigned = $false`, `publisherThumbprint = "unsigned-test-artifact-not-for-production"`, and writes `unsigned-manifest-<Version>.json` + `build-summary-<Version>.json` (never fabricates Authenticode or Ed25519 signatures).

---

## 3. Pinned WiX v4.0.6 MSI Build & COM Inspection in `.github/workflows/ci.yml` (Phases C2, C3, C5)

Added four steps to `rust-agent` (`if: matrix.os == 'windows-latest'`):

1. **Pinned Toolchain Install:** `dotnet tool install --global wix --version 4.0.6` and `wix extension add --global WixToolset.Util.wixext/4.0.6` (zero floating `latest` version).
2. **Real MSI Compilation & Windows Installer COM Inspection:**
   - Executes `.\apps\agent\installer\windows\build-and-sign-msi.ps1 -Version "0.1.0" -BuildUnsigned`.
   - Computes live SHA-256 of `veyonix-agent-0.1.0-x64.msi`.
   - Opens the compiled `.msi` database via `WindowsInstaller.Installer` COM (`OpenDatabase`) and queries:
     - `Property` (`ProductName`, `ProductVersion`, `Manufacturer`, `UpgradeCode`)
     - `File` (asserting `veyonix-agent.exe` and `agent.toml` exist)
     - `ServiceInstall` (asserting `VeyonixAgent` and `run --service` arguments exist)
   - Writes `BUILD-METADATA.json` explicitly labeled `signingStatus: "UNSIGNED_TEST_ARTIFACT"` + `NOT FOR PRODUCTION DEPLOYMENT`.
3. **Ephemeral-Key `veyonix-release-signer` CLI Roundtrip:** Builds `veyonix-release-signer.exe`, generates a throwaway temp dev key, signs `unsigned-manifest-0.1.0.json` + the newly built `.msi`, verifies signature + SHA-256 end-to-end, and deletes the temp key directory in `finally`.
4. **Temporary Artifact Upload (`retention-days: 7`):** Uploads `veyonix-agent-windows-x64-unsigned-msi` (NOT published to GitHub Releases or any package registry).

**Honest Boundary:** Static validation on Linux does NOT claim Windows MSI build success or Windows VM install/SCM/Defender/Authenticode qualification (`EXT-04` and `EXT-05` remain `BLOCKED`).
