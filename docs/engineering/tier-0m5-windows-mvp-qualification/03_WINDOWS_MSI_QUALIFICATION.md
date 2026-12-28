# Tier 0M.5 — 03: Real Windows MSI Installation Qualification

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `B (Sections 3.1 & 3.2)`  
**Date:** `2026-12-28`  
**Status:** **`BLOCKED`** _(No Windows 10/11 VM, hypervisor, or Windows SDK available on this Linux host)_  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

- **Host OS:** `Linux Tonnegth 7.2.15+kali-amd64 x86_64`
- **Windows VM Discovery:**
  - `/dev/kvm`: present (kernel device node only)
  - `virsh`, `qemu-system-x86_64`, `VBoxManage`, `vmrun`, `wine`, `wix`: **ALL `NOT_FOUND`**
  - `/var/lib/libvirt/images`, `~/VirtualBox VMs`, `~/vmware`: **NONE FOUND**
- **MSI Packaging Sources Inspected:**
  - `apps/agent/installer/windows/veyonix-agent.wxs` (SHA-256: `1a5a90957cdf08473883748eb870332181e763a328cef3ac722e8e837a4b4718`)
  - `apps/agent/installer/windows/build-and-sign-msi.ps1` (SHA-256: `b47a93e39542262fe412919a9178ed6c8a7da19ee1b789b4cced88ca93068b75`)
  - Target WiX version pinned in CI: `WiX Toolset v4.0.6` + `WixToolset.Util.wixext/4.0.6`

---

## 2. Test Objective

Install the generated `veyonix-agent-0.1.0-x64.msi` (`UNSIGNED_TEST_ARTIFACT` from hosted CI or appropriately test-signed build) on a clean disposable Windows 11 x64 VM and verify:

1. Installation exit code `0` and verbose MSI log cleanliness.
2. Installed binary/config paths (`%ProgramFiles%\Veyonix\Agent\veyonix-agent.exe`, `%ProgramData%\Veyonix\agent.toml`).
3. NTFS protected DACLs (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) on `%ProgramData%\Veyonix`, `logs`, and `updates`.
4. `VeyonixAgent` SCM registration (`Account=LocalSystem`, `Start=auto`, `Arguments=run --service --config "C:\ProgramData\Veyonix\agent.toml"`, failure recovery restart delay `15s`).
5. Absence of plaintext credentials/private keys and clean Application/System Event Viewer logs.

---

## 3. Source-Grounded Static Design Verification (Non-Substitutive)

Direct audit of `apps/agent/installer/windows/veyonix-agent.wxs` confirms:

- Fixed `UpgradeCode="9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201"`, `Scope="perMachine"`, `MajorUpgrade AllowDowngrades="no" AllowSameVersionUpgrades="no"` (`L16-L33`).
- `ServiceInstall Name="VeyonixAgent" Account="LocalSystem" Start="auto" Vital="yes"` with `util:ServiceConfig` setting `First/Second/ThirdFailureActionType="restart"`, `RestartServiceDelayInSeconds="15"` (`L58-L75`).
- `DefaultConfigFile` has `NeverOverwrite="yes"` so operator configuration survives upgrades (`L87-L93`).
- Three `<PermissionEx Sddl="D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" />` declarations lock down `VEYONIXDATA`, `VEYONIXLOGS`, and `VEYONIXUPDATES` (`L96-L115`).
- `build-and-sign-msi.ps1` fails closed unless exactly one of `-BuildUnsigned` or `-RequireSigning` is specified (`L45-L50`), and `-RequireSigning` enforces `signtool.exe` SHA-256 dual-timestamp signing + `Get-AuthenticodeSignature` status `Valid` (`L85-L108`).

_(Static XML/PowerShell inspection does NOT substitute for Windows runtime execution.)_

---

## 4. Exact Reproducible Windows 11 VM Qualification Procedure

Execute inside a clean, snapshot-backed **disposable Windows 11 x64 VM** (elevated PowerShell 7):

```powershell
# 0. Record environment & artifact provenance
$ErrorActionPreference = "Stop"
[System.Environment]::OSVersion.VersionString
Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber
$MsiPath = "C:\Temp\veyonix-agent-0.1.0-x64.msi"
$MsiSha256 = (Get-FileHash -Path $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "MSI_SHA256=$MsiSha256"
Get-AuthenticodeSignature -FilePath $MsiPath | Format-List Status, SignerCertificate

# 1. Silent MSI installation with full verbose log
$InstallLog = "C:\Temp\veyonix-msi-install.log"
$proc = Start-Process msiexec.exe -ArgumentList "/i `"$MsiPath`" /qn /l*v `"$InstallLog`"" -Wait -PassThru
Write-Host "MSI_INSTALL_EXIT_CODE=$($proc.ExitCode)"
if ($proc.ExitCode -ne 0) { throw "MSI install failed: exit $($proc.ExitCode)" }

# 2. Verify files, binary version, and NTFS protected DACLs
Test-Path "C:\Program Files\Veyonix\Agent\veyonix-agent.exe"
Test-Path "C:\ProgramData\Veyonix\agent.toml"
& "C:\Program Files\Veyonix\Agent\veyonix-agent.exe" --version
foreach ($dir in @("C:\ProgramData\Veyonix", "C:\ProgramData\Veyonix\logs", "C:\ProgramData\Veyonix\updates")) {
  $acl = Get-Acl -Path $dir
  Write-Host "$dir SDDL=$($acl.Sddl)"
  icacls $dir
}

# 3. Verify SCM registration, account, start mode, and failure recovery actions
sc.exe qc VeyonixAgent
sc.exe qfailure VeyonixAgent
Get-Service -Name VeyonixAgent | Format-List Name, Status, StartType

# 4. Verify zero plaintext private keys in ProgramData or Program Files
Get-ChildItem -Path "C:\ProgramData\Veyonix","C:\Program Files\Veyonix" -Recurse -File |
  Select-String -Pattern "BEGIN PRIVATE KEY|ed25519_private|deviceSecret" -ErrorAction SilentlyContinue

# 5. Inspect Event Viewer for installation / SCM errors (last 10 minutes)
Get-WinEvent -FilterHashtable @{ LogName = 'Application','System'; Level = 1,2; StartTime = (Get-Date).AddMinutes(-10) } `
  -ErrorAction SilentlyContinue | Format-Table TimeCreated, ProviderName, Id, Message -Wrap
```

---

## 5. Expected vs Actual Result

- **Expected Result:** `MSI_INSTALL_EXIT_CODE=0`, files installed, `SDDL` begins with `D:P` and grants Full Control strictly to `SY` and `BA`, `VeyonixAgent` runs as `LocalSystem` with `AUTO_START` and `15s` restart actions, zero unexpected Event Viewer errors, zero exposed plaintext keys.
- **Actual Result:** **NOT EXECUTED — `BLOCKED`** (no Windows 10/11 VM exists on this Linux host; downloading an OS ISO or installing a hypervisor is outside mission scope without owner provisioning).
- **Pass/Fail Status:** **`BLOCKED`**

---

## 6. Relevant Artifact Hashes & Limitations

- `veyonix-agent.wxs` SHA-256: `1a5a90957cdf08473883748eb870332181e763a328cef3ac722e8e837a4b4718`
- `build-and-sign-msi.ps1` SHA-256: `b47a93e39542262fe412919a9178ed6c8a7da19ee1b789b4cced88ca93068b75`
- **Limitations:** No real Windows Installer (`msiexec.exe`) execution, no live Windows Defender/SmartScreen interaction check, and no production Authenticode certificate validation has occurred. Unsigned test MSIs from CI must NEVER be represented as production-signed.
