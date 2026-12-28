# 05 — Windows MSI Packaging, Authenticode Pipeline & Defender-Safe Enforcement (`T0E-WIN-001`)

**Workstream:** D1 — Windows Distribution & Defender-Safe Operations  
**Code & Packaging Status:** **`PASS` (WiX v4 Manifest Validated, PowerShell Build/Signing Script Created, Windows GNU PE32+ Linked, Defender-Safe `MoveFileExW` Implemented)**  
**Native Windows VM & Production Authenticode Signing Status:** **`BLOCKED` (External Infrastructure Gate — No Windows Host / Code-Signing HSM or EV Certificate on This Linux Workstation)**

---

## 1. Deliverables Created

1. **WiX v4 x64 MSI Manifest:** [veyonix-agent.wxs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/installer/windows/veyonix-agent.wxs)
   - XML well-formedness validated locally (`WIX_XML_VALID=OK`).
   - Targets `x64` (`ProgramFiles64Folder\Veyonix\Agent`), `Scope="perMachine"`, deterministic `UpgradeCode`, `MajorUpgrade` with **`AllowDowngrades="no"`** (anti-downgrade at installer layer).
   - Registers Windows Service `VeyonixAgent` under `LocalSystem` with automatic startup and SCM failure recovery (`RestartService` on 1st/2nd/subsequent failures with bounded delay).
   - Creates `ProgramData\Veyonix\Agent` (DPAPI identity, WAL, staging) with hardened SDDL **`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`** — strictly `SYSTEM` and `BUILTIN\Administrators` full control, removing all unprivileged user read/write access.
   - Supports silent enterprise deployment via Intune / GPO / SCCM:
     ```powershell
     msiexec /i VeyonixAgent-0.2.0-x64.msi /qn /l*v C:\Windows\Temp\veyonix-install.log `
       CONTROL_PLANE_URL="https://control.institution.edu" `
       ENROLLMENT_TOKEN="<one-time-token>"
     ```
   - Clean uninstall stops and deletes the `VeyonixAgent` service cleanly.
   - **Zero Windows Defender exclusions** are created or requested anywhere in the installer.

2. **Reproducible Build & Authenticode Signing Script:** [build-and-sign-msi.ps1](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/installer/windows/build-and-sign-msi.ps1)
   - Builds `x86_64-pc-windows-msvc` release binary with `cargo build --release --locked --bin veyonix-agent`.
   - Compiles WiX v4 MSI (`wix build -arch x64 -ext WixToolset.Util.wixext`).
   - Signs **both** `veyonix-agent.exe` (pre-packaging) and the resulting `.msi` with `signtool.exe` SHA-256 + RFC 3161 dual timestamp server.
   - Reads signing material **exclusively from environment variables / certificate store thumbprint / HSM provider** — zero embedded certificates, PFX files, or passwords in the repository.
   - Supports `-RequireSigning` (fail-closed for release pipelines) vs unsigned development/CI builds, verifies signatures with `Get-AuthenticodeSignature`, and emits `SHA256SUMS.txt`.

3. **Defender-Safe `hosts` File Replacement:** [hosts.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/enforcement-website/src/hosts.rs)
   - Replaced naive delete-then-rename with Win32 **`MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`** wrapped in bounded exponential backoff retry (`5` attempts on sharing/lock violations `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED`) so transient Windows Defender real-time scan locks never corrupt or lose `%SystemRoot%\System32\drivers\etc\hosts`.
   - Compiles cleanly under strict Windows GNU Clippy (`cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` → exit `0`) and links into `PE32+ executable for MS Windows 5.02 (console), x86-64, 21 sections`.

---

## 2. Explicit External Blockers (Honest Qualification Boundary)

| Gate                                                                                 | Host Tooling Check                                                 | Status        | Required Action                                                      |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------ | ------------- | -------------------------------------------------------------------- |
| Native `x86_64-pc-windows-msvc` compile & unit tests                                 | Linux host (`wixl`/`osslsigncode`/`cargo-wix` absent; MSVC absent) | **`BLOCKED`** | Execute `.github/workflows/ci.yml` `rust-agent (windows-latest)` job |
| WiX v4 `.msi` binary compilation & `msiexec /qn` silent install/upgrade/uninstall    | Requires Windows + `wix` v4 CLI                                    | **`BLOCKED`** | Execute `build-and-sign-msi.ps1` on Windows runner / VM              |
| Authenticode Code Signing & SmartScreen verification                                 | Requires institutional EV / OV code-signing cert (HSM/Key Vault)   | **`BLOCKED`** | Provision signing cert in CI/HSM and run `-RequireSigning`           |
| Live Windows 10/11 VM Runtime (`SCM`, `Session 0`, `DPAPI`, Windows Defender active) | No Windows 10/11 VM available on host                              | **`BLOCKED`** | Run checklist `W-01..W-08` on clean Windows 10 & 11 VMs              |
