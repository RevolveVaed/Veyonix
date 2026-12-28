# 10 — MSI Upgrade, Repair & Uninstall Qualification Preflight

## 1. Source-Verified WiX v4 Installer Lifecycle (`apps/agent/installer/windows/veyonix-agent.wxs`)

### 1.1 Fresh Installation
- Installs `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` (`64-bit`).
- Creates hardened `C:\ProgramData\Veyonix\`, `logs\`, and `updates\` with `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`.
- Writes `C:\ProgramData\Veyonix\agent.toml` (`NeverOverwrite="yes"`, `Permanent="no"`).
- Registers and starts `VeyonixAgent` (`LocalSystem`, `Auto`, 15s restart recovery).

### 1.2 Major Upgrade Behavior
- Fixed `UpgradeCode="9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201"`.
- `<MajorUpgrade AllowDowngrades="no" AllowSameVersionUpgrades="no" Schedule="afterInstallInitialize" DowngradeErrorMessage="A newer or equal version of Veyonix Endpoint Agent is already installed. Downgrades are prohibited." />`.
- **Expected Upgrade Semantics to Validate on Win10/Win11:**
  - Installing `0.2.0` over `0.1.0`: stops `VeyonixAgent`, removes `0.1.0` binary, preserves existing `C:\ProgramData\Veyonix\agent.toml` (`NeverOverwrite="yes"`) and existing `C:\ProgramData\Veyonix\data\` (DPAPI key + `veyonix_db` Ed25519 identity + cached policy!), installs `0.2.0`, restarts `VeyonixAgent` with zero duplicate services.
  - Installing `0.1.0` over `0.1.0` or `0.1.0` over `0.2.0`: rejected by Windows Installer (`AllowSameVersionUpgrades="no"`, `AllowDowngrades="no"`).
  - **Caveat to verify live (`Schedule="afterInstallInitialize"`):** Because `RemoveExistingProducts` runs early (`afterInstallInitialize`) and `DefaultConfigFile` has `Permanent="no"`, Windows Installer's uninstall of the old product during MajorUpgrade **may delete `agent.toml` before the new product installs the default `agent.toml`**!
    - **PREFLIGHT RISK (`T0M7-PREFLIGHT-007`, P2 — Moderate):** In Windows Installer, `NeverOverwrite="yes"` protects an existing file from being overwritten by a new component, **but** when `Schedule="afterInstallInitialize"` removes the old product FIRST and the component has `Permanent="no"`, the old product uninstall removes `agent.toml` (unless modified? Actually Windows Installer does NOT remove a modified non-versioned file if its ModifyDate != CreateDate, OR if scheduled `afterInstallExecute` the file is preserved!). This exact edge case MUST be verified empirically during live Windows 10/11 MajorUpgrade (`0.1.0 -> 0.2.0`) testing; if `agent.toml` gets reset on upgrade, switch `MajorUpgrade Schedule="afterInstallExecute"` or mark `DefaultConfigFile` with a custom preservation property.

### 1.3 Repair Behavior (`msiexec /fa` or `/fm`)
- Restores missing/modified `veyonix-agent.exe` and `VeyonixAgent` SCM configuration without overwriting modified `agent.toml` (`NeverOverwrite="yes"`) or touching `%ProgramData%\Veyonix\data\`.

### 1.4 Uninstall Behavior (`msiexec /x`)
- `<ServiceControl Stop="both" Remove="uninstall" Wait="yes" />` stops and deletes the `VeyonixAgent` Windows service (no orphaned privileged service).
- Removes `C:\Program Files\Veyonix\Agent\veyonix-agent.exe`.
- Removes unmodified `C:\ProgramData\Veyonix\agent.toml` (`Permanent="no"`).
- `<RemoveFolder On="uninstall" />` removes `VEYONIXDATA`, `VEYONIXLOGS`, and `VEYONIXUPDATES` **only if empty**. Runtime-created `C:\ProgramData\Veyonix\data\storage.key.dpapi`, `veyonix_db\`, and `logs\*.log` remain on disk with their protected `SY`+`BA`-only DACL unless explicitly purged by an administrator during offboarding.
- **Note on Enforcement Cleanup:** Normal service stop/uninstall does NOT call `engine.rollback_all()` (by design for service restarts, `main.rs:168-169`). Therefore, uninstalling an enrolled agent that had active `VEYONIX-MANAGED` hosts entries or `USBSTOR\Start = 4` leaves those OS policy states intact unless rolled back via an unassign/empty policy push prior to uninstall (documented in backlog `T0M7-PREFLIGHT-008`).

## 2. Live Windows 10 & Windows 11 Matrix (`BLOCKED`)

| Test ID | Scenario | Windows 10 | Windows 11 |
|---|---|---|---|
| `WIN-UPG-001` | MajorUpgrade (`0.1.0 -> 0.2.0` lab build): preserves identity & `agent.toml`, zero duplicate services | `BLOCKED` | `BLOCKED` |
| `WIN-UPG-002` | Downgrade (`0.1.0` over `0.2.0`) & same-version reinstall rejected cleanly | `BLOCKED` | `BLOCKED` |
| `WIN-REP-001` | MSI repair (`msiexec /f`) restores missing binary & service config | `BLOCKED` | `BLOCKED` |
| `WIN-UNINST-001` | MSI uninstall (`msiexec /x`) stops/removes service & binary; documents exact data retention; clean reinstall succeeds | `BLOCKED` | `BLOCKED` |
