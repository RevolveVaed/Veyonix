# Veyonix Windows 10/11 Runtime Qualification Harness (`DEF-026`)

> **Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`
> **OS Distinction:** Hosted `windows-latest` GitHub Actions runners execute on **Windows Server**. A green Windows Server qualification run does **NOT** satisfy the mandatory native **Windows 10 / Windows 11 client** qualification gate.

## Supported Windows Client Targets (Verified December 2026)

| OS Target                                          | Release / Build | Microsoft Servicing Status (as of Dec 2026)                      | Qualification Role              |
| -------------------------------------------------- | --------------- | ---------------------------------------------------------------- | ------------------------------- |
| **Windows 11 26H2** (Pro / Enterprise / Education) | `10.0.26300`    | Current GA (supported through Oct 2028 / Oct 2029)               | Primary client target           |
| **Windows 11 25H2** (Pro / Enterprise / Education) | `10.0.26200`    | Supported (through Oct 2027 / Oct 2028)                          | Secondary client target         |
| **Windows 11 24H2** (Enterprise / Education)       | `10.0.26100`    | Enterprise/Education supported through Oct 2027                  | Institutional LTS target        |
| **Windows 10 22H2** (Enterprise / Education ESU)   | `10.0.19045`    | Mainstream EOS Oct 14, 2025; ESU supported through Oct 2027/2028 | Legacy ESU compatibility target |

## Prerequisites on Clean VM

1. Clean Windows 10 22H2 (ESU) or Windows 11 24H2/25H2/26H2 VM with snapshot taken prior to test.
2. Elevated Administrator PowerShell 5.1+ or PowerShell 7+.
3. Verified MSI artifact downloaded from CI or release build (`veyonix-agent-0.1.0-x64.msi`) with SHA-256 verified against `BUILD-METADATA.json` / `SHA256SUMS.json`.
4. Never copy production private keys onto the qualification VM.

## Execution

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\windows\qualification\Invoke-VeyonixWindowsQualification.ps1 `
  -MsiPath "C:\Temp\veyonix-agent-0.1.0-x64.msi" `
  -OutputReportPath "C:\Temp\win11-26h2-qualification-report.json" `
  -LogDir "C:\Temp\win11-26h2-logs"
```

## Verification Checklist Covered Automatically (`Q01`–`Q22`)

- **Q01–Q04:** Clean MSI install, upgrade/same-version downgrade guard, repair (`/fa`), and clean uninstall (`/x`).
- **Q05–Q09:** Install directory permissions, `%ProgramData%\Veyonix\trust` DACL, `agent.toml` DACL, `icacls` + SDDL validation (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`), and symlink/reparse-point rejection.
- **Q10–Q11:** Service identity (`LocalSystem`) and Windows SCM start/stop/restart lifecycle.
- **Q12–Q21:** Valid trust startup, missing trust fail-closed startup, first-boot provisioning + silent-overwrite block, trust-bundle rotation, key revocation, signed policy delivery, explicit rollback, offline LKG boot, reconnection sync, and invalid trust-bundle rejection.
- **Q22:** Clean uninstall & leftover binary/service inspection.
