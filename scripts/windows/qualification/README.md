# Veyonix Windows Runtime Qualification Harness (`Q01`–`Q22`)

Reusable elevated PowerShell qualification suite for Veyonix Endpoint Agent (**DEF-026 / T0M.11**).

## Standalone Clean-VM Guarantee (T0M11-REV-003)

- **ZERO Rust toolchain, Cargo, Git, or repository source checkout required** on the Windows 10/11 qualification VM.
- Copy only `scripts/windows/qualification/` and the target `.msi` artifact onto a clean Windows 10/11 VM.
- All checks (`Q01`–`Q22`) execute directly against the installed `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` binary and its DPAPI+AES-GCM storage.
- Ephemeral non-RFC8032 Ed25519 fixtures are generated in memory via `veyonix-agent.exe qualify-ephemeral-fixture --confirm-isolated-qualification`; **zero private keys are written to disk or reports**, and production `allow_test_keys = false` remains strictly enforced.

## Supported Target OS Matrix

| OS Target                                       | Expected `ProductType` | Qualification Category                       |
| ----------------------------------------------- | ---------------------- | -------------------------------------------- |
| Windows 10 22H2 (Enterprise / Education ESU)    | `1` (Client)           | `WINDOWS_10_CLIENT`                          |
| Windows 11 24H2 / 25H2 / 26H2 (Pro / Ent / Edu) | `1` (Client)           | `WINDOWS_11_CLIENT`                          |
| GitHub Hosted `windows-latest` (Windows Server) | `2` or `3` (Server)    | `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION` |

## Standard Clean-VM Execution (Elevated PowerShell)

```powershell
# Default safe command (blocks automatically if VeyonixAgent is already installed)
.\scripts\windows\qualification\Invoke-VeyonixWindowsQualification.ps1 `
  -MsiPath .\veyonix-agent-0.1.0-x64.msi `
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
