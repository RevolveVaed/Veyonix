# Veyonix Windows Runtime Qualification Harness (`Q01`–`Q22`)

Reusable elevated PowerShell qualification suite for Veyonix Endpoint Agent (**DEF-026 / T0M.11**).

## Standalone Clean-VM Guarantee (T0M11-REV-003)

- **ZERO Rust toolchain, Cargo, Git, or repository source checkout required** on the Windows 10/11 qualification VM.
- Copy the full `scripts/windows/qualification/` directory (including `VeyonixQualificationCommon.psm1`) and the target `.msi` artifact onto a clean Windows 10/11 VM.
- Packaged Windows release MSIs statically link the MSVC CRT (`+crt-static`) and are gated by `scripts/windows/release/Test-PeRuntimeImports.ps1` so clean Windows 10/11 clients never require Visual C++ Redistributable (`VCRUNTIME140.dll`).
- All checks (`Q01`–`Q22`) execute directly against the installed `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` binary and its DPAPI+AES-GCM storage.
- Ephemeral non-RFC8032 Ed25519 fixtures are generated in memory via `veyonix-agent.exe qualify-ephemeral-fixture --confirm-isolated-qualification`; **zero private keys are written to disk or reports**, and production `allow_test_keys = false` remains strictly enforced.

## Supported Target OS Matrix (December 2026 Lifecycle Verified)

| OS Target                                                 | Expected `ProductType` | Qualification Category                       | Support / ESU Requirement                                                                                                        |
| --------------------------------------------------------- | ---------------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| Windows 10 22H2 (`10.0.19045`, Ent / Edu / managed Pro)   | `1` (Client)           | `WINDOWS_10_CLIENT`                          | Active commercial ESU (Year 2: Oct 14, 2026–Oct 12, 2027) or AVD/Windows 365 ESU entitlement; installed KB alone is insufficient |
| Windows 11 26H2 (`10.0.26300`, Pro / Ent / Edu)           | `1` (Client)           | `WINDOWS_11_CLIENT`                          | Actively licensed; EOS Oct 10, 2028 (Home/Pro) / Oct 9, 2029 (Ent/Edu)                                                           |
| Windows 11 25H2 (`10.0.26200`, Pro / Ent / Edu)           | `1` (Client)           | `WINDOWS_11_CLIENT`                          | Actively licensed; EOS Oct 12, 2027 (Home/Pro) / Oct 10, 2028 (Ent/Edu)                                                          |
| Windows 11 24H2 (`10.0.26100`, **Ent / Edu / LTSC ONLY**) | `1` (Client)           | `WINDOWS_11_CLIENT`                          | **Home/Pro reached EOS Oct 13, 2026 (REJECTED fail-closed);** Ent/Edu supported until Oct 12, 2027; LTSC 2024 until Oct 9, 2029  |
| GitHub Hosted `windows-latest` (Windows Server)           | `2` or `3` (Server)    | `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION` | Satisfies `RG-08` only — NEVER closes `RG-09`                                                                                    |

## Cross-Platform RG-09 Evidence Verification

After running `Invoke-VeyonixWindowsQualification.ps1` (schema `1.3.0`) on clean Windows 10 22H2 ESU and Windows 11 client VMs using the exact same `main` MSI SHA-256, validate cross-platform RG-09 completeness fail-closed via:

```powershell
.\scripts\windows\qualification\Verify-ClientQualificationReports.ps1 `
  -Win10ReportPath .\windows10-client-qualification-report.json `
  -Win11ReportPaths @(".\windows11-26h2-client-qualification-report.json") `
  -ExpectedMsiSha256 "<EXACT_MAIN_MSI_SHA256>" `
  -Win10EsuEvidenceMode LicensedEsuAddon # or AvdOrWindows365Entitled on AVD/Windows 365
```

## Standard Clean-VM Execution (Elevated PowerShell)

```powershell
# Default safe command (blocks automatically if VeyonixAgent is already installed)
.\scripts\windows\qualification\Invoke-VeyonixWindowsQualification.ps1 `
  -MsiPath .\veyonix-agent-0.1.0-x64.msi `
  -MissionId "VEYONIX-WINDOWS-QUALIFICATION" `
  -OutputReportPath .\win11-26h2-qualification-report.json `
  -LogDir .\win11-26h2-logs

# Optional: test explicit downgrade rejection with a lower-version MSI
.\scripts\windows\qualification\Invoke-VeyonixWindowsQualification.ps1 `
  -MsiPath .\veyonix-agent-0.2.0-x64.msi `
  -DowngradeMsiPath .\veyonix-agent-0.1.0-x64.msi `
  -OutputReportPath .\win11-downgrade-qualification-report.json `
  -LogDir .\win11-downgrade-logs
```

> **WARNING — DESTRUCTIVE PRE-CLEAN OPT-IN (`-AllowPreClean`):**
> By default, if ANY pre-existing `VeyonixAgent` service, Uninstall registry entry, or binary is detected, the harness **STOPS SAFELY** without stopping services or uninstalling anything.
> Passing **`-AllowPreClean`** will **UNINSTALL an existing Veyonix Endpoint Agent installation** before running Q01–Q22. Use `-AllowPreClean` **ONLY** on disposable qualification virtual machines — **NEVER** on production or operator workstations.

## Authenticode & Ed25519 Release-Manifest Verification

```powershell
.\scripts\windows\release\Verify-AuthenticodeAndRelease.ps1 `
  -MsiPath .\veyonix-agent-0.1.0-x64.msi `
  -ExecutablePath .\veyonix-agent.exe `
  -InstalledBinaryPath "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" `
  -ManifestPath .\release-manifest-0.1.0.signed.json `
  -TrustedReleaseKeysPath .\release-trust-store.json `
  -ReleaseSignerPath .\veyonix-release-signer.exe `
  -OutputReportPath .\authenticode-verification-report.json
```

> **Note:** Production mode fails closed if `signtool.exe` is missing, if a self-signed certificate or missing RFC 3161 timestamp is detected, if `-InstalledBinaryPath` is passed without `-ExecutablePath`, or if `veyonix-release-signer verify` rejects the Ed25519 release-manifest signature.
