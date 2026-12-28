# DEF-026 — Windows Runtime Qualification Architecture & Runbook

- **Mission ID:** `VEYONIX-T0M.10`
- **Defect ID:** `DEF-026`
- **Current Client Runtime Gate Status:** **`PENDING`** _(external prerequisite: clean native Windows 10 22H2 ESU & Windows 11 24H2/25H2/26H2 client VMs)_
- **Release Classification:** **`NOT FOR PRODUCTION DEPLOYMENT`**

---

## 1. Strict Qualification Evidence Boundaries

The following distinctions are enforced programmatically by `scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1`:

| Activity                                                       | What It Proves                                                                     | Does It Satisfy Windows 10/11 Client Gate?                                    |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| Linux `x86_64-pc-windows-gnu` cross-check/clippy               | Rust code compiles cleanly against Windows GNU ABI                                 | **NO**                                                                        |
| `windows-latest` MSI build + COM table check                   | WiX v4 produces valid MSI tables & ServiceInstall rows                             | **NO**                                                                        |
| Hosted `windows-latest` MSI install/uninstall run              | Installer, DACLs, SCM & agent CLI work on **Windows Server** (`ProductType != 1`)  | **NO** _(explicitly classified `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION`)_ |
| Clean Windows 10 22H2 (ESU) & Windows 11 24H2/25H2/26H2 VM run | Full runtime qualification on real supported client OS builds (`ProductType == 1`) | **YES** _(currently **PENDING**)_                                             |

---

## 2. Verified Supported Windows Client Targets (December 2026)

| OS Target                                          | Version / Build | Microsoft Lifecycle Status                             | Target Role                     |
| -------------------------------------------------- | --------------- | ------------------------------------------------------ | ------------------------------- |
| **Windows 11 26H2** (Pro / Enterprise / Education) | `10.0.26300`    | Current GA (EOS Oct 2028 Home/Pro; Oct 2029 Ent/Edu)   | Primary client target           |
| **Windows 11 25H2** (Pro / Enterprise / Education) | `10.0.26200`    | Supported (EOS Oct 2027 Home/Pro; Oct 2028 Ent/Edu)    | Secondary client target         |
| **Windows 11 24H2** (Enterprise / Education)       | `10.0.26100`    | Ent/Edu supported until Oct 12, 2027                   | Institutional LTS target        |
| **Windows 10 22H2** (Enterprise / Education ESU)   | `10.0.19045`    | Mainstream EOS Oct 14, 2025; ESU through Oct 2027/2028 | Legacy ESU compatibility target |

---

## 3. Reusable Qualification Harness (`scripts/windows/qualification/`)

| Script                                   | Purpose                                                                                                                                                                                                                                                                                                       | Coverage       |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------- |
| `Invoke-VeyonixWindowsQualification.ps1` | Master elevated orchestrator enforcing `-AllowPreClean` opt-in safety (stops safely if pre-existing Veyonix install detected), validating MSI `UpgradeCode`, checking exact Q02 WiX downgrade log evidence (rejecting generic `1603`), and emitting zero-secret JSON report with strict OS classification     | `Q01`–`Q22`    |
| `Test-NtfsDacls.ps1`                     | Validates non-user-writable `%ProgramFiles%\Veyonix\Agent`, protected `SYSTEM`+`Administrators` DACLs on `%ProgramData%\Veyonix`, `%ProgramData%\Veyonix\trust`, and `agent.toml` via `icacls.exe` + `.NET Get-Acl` SDDL, plus fail-closed live installed-binary file symlink & ancestor NTFS junction checks | `Q05`–`Q09`    |
| `Test-TrustAndPolicyLifecycle.ps1`       | Exercises the **installed** `veyonix-agent.exe` binary directly (ZERO Rust/Cargo/Git repo required on clean Windows 10/11 VMs) using ephemeral non-RFC8032 Ed25519 fixtures (`qualify-ephemeral-fixture`) across Q12–Q21 with production `allow_test_keys = false`                                            | `Q12`–`Q21`    |
| `README.md`                              | Standalone clean-VM operator runbook with prominent `-AllowPreClean` warning                                                                                                                                                                                                                                  | Operator guide |

### Complete 22-Check Matrix (`Q01`–`Q22`)

- **Q01:** Clean MSI installation (`msiexec /i /qn`) + binary verification.
- **Q02:** MSI upgrade (`-UpgradeMsiPath`), explicit lower-version downgrade rejection (`-DowngradeMsiPath`), or same-version stability check verifying exact WiX `DowngradeErrorMessage` / `WIX_DOWNGRADE_DETECTED` log evidence and unchanged installed `DisplayVersion` + service health (generic `1603` without exact downgrade evidence is rejected — `T0M11-REV-005`).
- **Q03:** MSI repair (`msiexec /fa /qn`).
- **Q04:** Clean MSI uninstall (`msiexec /x /qn`).
- **Q05:** Installation directory (`%ProgramFiles%\Veyonix\Agent`) denies Write/Modify/FullControl to `Users`, `Everyone`, `Authenticated Users`, `Guests`, `Anonymous`.
- **Q06:** `%ProgramData%\Veyonix\trust` protected DACL (`SYSTEM` + `Administrators` only).
- **Q07:** `%ProgramData%\Veyonix\agent.toml` protected DACL (`SYSTEM` + `Administrators` only).
- **Q08:** `%ProgramData%\Veyonix` root protected DACL verified via both `icacls.exe` and `Get-Acl`.
- **Q09:** Both file symlink (`mklink`) and ancestor NTFS directory junction (`mklink /J`) config paths rejected fail-closed by the installed `veyonix-agent.exe`; missing or invalid binary fails closed (`T0M11-REV-003`).
- **Q10:** `VeyonixAgent` Windows Service identity verified as `LocalSystem` (`NT AUTHORITY\SYSTEM`).
- **Q11:** Windows SCM Start -> Running -> Stop -> Stopped lifecycle verified cleanly.
- **Q12–Q21:** Startup with valid trust material, startup with missing trust material, first-boot provisioning + silent-overwrite rejection, trust-bundle rotation, revocation processing, signed policy delivery, explicit rollback, offline LKG startup, reconnection sync, and invalid bundle rejection.
- **Q22:** Post-uninstall inspection verifying `veyonix-agent.exe` binary and `VeyonixAgent` SCM service are completely removed.

---

## 4. Hosted Windows Server CI Template (`infra/ci-templates/windows-runtime-qualification.yml`)

A ready-to-activate GitHub Actions workflow template is provided at `infra/ci-templates/windows-runtime-qualification.yml`. It builds the unsigned MSI on `windows-latest`, runs `Invoke-VeyonixWindowsQualification.ps1`, and uploads the zero-secret JSON report and `msiexec` logs.

- **Activation Prerequisite:** The current `gh` OAuth session has scopes `gist, read:org, repo` (without `workflow`). Once the repository owner refreshes with `gh auth refresh -s workflow` or unlocks SSH, copy `infra/ci-templates/windows-runtime-qualification.yml` to `.github/workflows/windows-runtime-qualification.yml`.
- **Host Environment Constraint:** No Windows 10/11 VMs exist on the Kali Linux workstation, and existing internal partitions and USB drives were strictly preserved untouched per mission boundaries.
