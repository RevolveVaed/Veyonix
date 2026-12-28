# 02 — CI MSI Artifact Verification & Preflight Structural Inventory

## 1. CI Run #3 Artifact Provenance (Verified via Public GitHub REST API)

- **Workflow Run:** `Veyonix CI` Run `#3` — https://github.com/RevolveVaed/Veyonix/actions/runs/52228589002
- **Triggered Commit SHA (SHA-256):** `72248bda2ac8138cec052effd74bf5fe0b2fbf50f73c2fdda4c472cb8fb28941`
- **Job:** `Rust Agent (windows-latest)` (`161510908927`, `completed / success`, `8m 47s`)
- **Artifact API Metadata** (saved in [ci-run3-artifact-18023876891.json](./evidence/ci-run3-artifact-18023876891.json)):

| Field | Verified Value |
|---|---|
| Artifact Name | `veyonix-agent-windows-x64-unsigned-msi` |
| Artifact ID | `18023876891` |
| Archive Size | `3,053,021` bytes (`2.91 MiB`) |
| Archive Digest (ZIP) | `sha256:356964ab4f6956909cbb19591521cc28e4b66510b963e03896e2de558c082bdd` |
| Created / Expires (UTC) | `2026-12-28T05:12:05Z` / `2027-01-04T05:12:05Z` (`expired: false`) |
| Signing Classification | **`UNSIGNED_TEST_ARTIFACT` — NOT FOR PRODUCTION DEPLOYMENT** |

### Archive Download Status: `BLOCKED (AUTH_REQUIRED)`
- GitHub Actions `archive_download_url` (`https://api.github.com/repos/RevolveVaed/Veyonix/actions/artifacts/18023876891/zip`) requires an authenticated GitHub session or personal access token.
- `gh` CLI is not installed on this host, and the built-in browser session on `https://github.com` is signed out (`Sign in` / `Sign up` shown; artifact listed as plain text without download link).
- **Important distinction preserved:** The archive digest (`356964ab...82bdd`) is the GitHub Actions ZIP archive digest — NOT the extracted `veyonix-agent-0.1.0-x64.msi` file digest. Extracted MSI SHA-256, `BUILD-METADATA.json`, `unsigned-manifest-0.1.0.json`, and `build-summary-0.1.0.json` must be verified directly once downloaded on an authenticated operator workstation / VM via:
  ```bash
  gh run download 52228589002 -R RevolveVaed/Veyonix -n veyonix-agent-windows-x64-unsigned-msi
  ```

### CI-Side Windows MSI COM Inspection Already Passed in Run #3 (`161510908927`)
In `.github/workflows/ci.yml` (`lines 395–485`), Step #9 on `windows-latest` opened the built MSI via `WindowsInstaller.Installer` COM (`OpenDatabase(..., 0)`) and verified:
- `Property` table: `ProductName`, `ProductVersion = 0.1.0`, `Manufacturer`, `UpgradeCode` all non-empty.
- `File` table: contains `veyonix-agent.exe` and `agent.toml`.
- `ServiceInstall` table: contains `VeyonixAgent` with `run --service` arguments.
- Step #10 (`Verify ephemeral-key Ed25519 release-signer CLI roundtrip against built MSI`) signed `unsigned-manifest-0.1.0.json` against the exact built `.msi` with an ephemeral non-production key and verified it cleanly.

---

## 2. Preflight Installer Specification Inventory (Source-Verified)

Derived directly from `apps/agent/installer/windows/veyonix-agent.wxs`, `apps/agent/installer/windows/build-and-sign-msi.ps1`, `apps/agent/config/agent.default.toml`, and `apps/agent/crates/config/src/lib.rs`:

| # | Attribute | Source-Verified Specification |
|---|---|---|
| 1 | **Product Name & Version** | `Veyonix Endpoint Agent` / `0.1.0` (`Manufacturer="Veyonix Engineering"`) |
| 2 | **ProductCode & UpgradeCode** | `UpgradeCode = 9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201` (fixed); `ProductCode` auto-generated per WiX v4 build (unique per build) |
| 3 | **Install Scope & Platform** | `Scope="perMachine"`, `Bitness="always64"`, `InstallerVersion="500"`, `EmbedCab="yes"` (`CompressionLevel="high"`) |
| 4 | **Installation Directory** | `C:\Program Files\Veyonix\Agent\` (`ProgramFiles64Folder\Veyonix\Agent`) |
| 5 | **Installed Executables** | `C:\Program Files\Veyonix\Agent\veyonix-agent.exe` (x86_64-pc-windows-msvc release binary) |
| 6 | **Configuration & Data Paths** | Config: `C:\ProgramData\Veyonix\agent.toml` (`CommonAppDataFolder\Veyonix\agent.toml`); Runtime data: `C:\ProgramData\Veyonix\data\` (`storage.key.dpapi`, `veyonix_db\`); Logs: `C:\ProgramData\Veyonix\logs\`; Updates: `C:\ProgramData\Veyonix\updates\` |
| 7 | **Windows Service Name** | `VeyonixAgent` (`DisplayName="Veyonix Endpoint Agent"`) |
| 8 | **Service Executable & Arguments** | `"C:\Program Files\Veyonix\Agent\veyonix-agent.exe" run --service --config "C:\ProgramData\Veyonix\agent.toml"` |
| 9 | **Start Type, Identity & Recovery** | `Type="ownProcess"`, `Start="auto"`, `Account="LocalSystem"` (`NT AUTHORITY\SYSTEM`), `ErrorControl="normal"`, `Vital="yes"`; `util:ServiceConfig`: restart on 1st/2nd/3rd failure after `15s`, reset period `1 day` |
| 10 | **Required Privileges & ACLs** | Elevation required (`Scope="perMachine"`). `PermissionEx Sddl="D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"` applied to `VEYONIXDATA`, `VEYONIXLOGS`, and `VEYONIXUPDATES` (inheritance disabled; Full Control strictly `LOCAL SYSTEM` + `BUILTIN\Administrators`) |
| 11 | **Upgrade & Uninstall Behavior** | `<MajorUpgrade AllowDowngrades="no" AllowSameVersionUpgrades="no" Schedule="afterInstallInitialize" />`; `DefaultConfigFile` has `NeverOverwrite="yes" Permanent="no"` (preserves config on upgrade, deletes `agent.toml` on uninstall); `<ServiceControl Start="install" Stop="both" Remove="uninstall" Wait="yes" />`; `<RemoveFolder On="uninstall" />` deletes empty folders only (retains non-empty `data\` / `logs\`) |

## 3. Post-Remediation CI Artifact Note

Tier 0M.7 remediated three confirmed preflight defects (`T0M7-PREFLIGHT-001`, `T0M7-PREFLIGHT-002`, `T0M7-PREFLIGHT-005`) in `apps/agent/`. Once CI Run #4 completes on the new commit, operators should prefer the Run #4 MSI artifact (which includes the clean unconfigured-service standby fix preventing the 15-second SCM crash loop on fresh MSI install) when executing Windows 10/11 qualification.
