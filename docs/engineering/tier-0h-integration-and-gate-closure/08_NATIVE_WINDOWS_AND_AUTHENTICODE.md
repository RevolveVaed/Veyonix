# 08 — Native Windows Distribution & Authenticode Qualification (`EXT-04` & `EXT-05`)

**Workstream:** F — Native Windows Distribution  
**Gate IDs:** `EXT-04` (Native Windows 10/11 VM, MSVC, WiX v4 MSI, SCM, DPAPI, Defender) & `EXT-05` (Production Authenticode EV/OV Signing)  
**Status:** **`BLOCKED`** (Linux workstation lacks Windows 10/11 VM, MSVC toolchain, WiX v4 CLI, `signtool.exe`, and institutional EV/OV code-signing certificate)

---

## 1. Honest Qualification Boundary

- **Verified Locally (Linux Host):**
  - `cargo test --workspace --locked` → `109 passed, 0 failed, 1 ignored` (the 1 ignored test is the live Windows DPAPI integration test).
  - `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` → `0` warnings.
  - PE32+ GNU cross-compile (`veyonix-agent.exe`, unsigned debug build) → linked cleanly (`bc5b38bb...`).
  - WiX v4 XML well-formedness (`veyonix-agent.wxs`, with `T0G-WIN-001` `run --service` fix) → `WIX_XML_VALID=OK`.
  - Signing script (`build-and-sign-msi.ps1`, with `T0G-WIN-002` `config\agent.default.toml` & HTTPS TSA fix) → statically reviewed.
- **NOT Verified Locally (`BLOCKED`):**
  - Native `x86_64-pc-windows-msvc` compilation and test execution (including determining whether the 1 Windows-only DPAPI test executes and passes on Windows — **never assume `110/110` until actually observed on Windows!**).
  - Live `wix build` producing `veyonix-agent-0.1.0-x64.msi`.
  - Live Windows 10/11 x64 VM runtime with Windows Defender active (`W-01..W-08`).
  - Production EV/OV Authenticode signing, RFC 3161 timestamp chain verification, and SmartScreen evaluation.

---

## 2. Exact Native Windows VM Checklist (`W-01` through `W-08` — Run with Defender Enabled!)

1. **W-01 (Native MSVC Build & Tests):** `cd apps\agent; cargo test --workspace --locked; cargo clippy --workspace --all-targets --locked -- -D warnings` — record exact passed/failed/ignored count including the Windows DPAPI test.
2. **W-02 (MSI Build & Signing):** Run `pwsh apps\agent\installer\windows\build-and-sign-msi.ps1 -Version 0.1.0 -RequireSigning` (for `EXT-05` with HSM/Key Vault cert; unsigned dev run WITHOUT `-RequireSigning` only for non-production VM validation — never label test cert as production!).
3. **W-03 (Silent Install & ACL Audit):**
   - `msiexec /i veyonix-agent-0.1.0-x64.msi /qn /l*v C:\Windows\Temp\veyonix-install.log`
   - Verify `sc qc VeyonixAgent` shows `BINARY_PATH_NAME` containing `run --service --config "C:\ProgramData\Veyonix\agent.toml"`, `SERVICE_START_NAME = LocalSystem`, and failure recovery actions.
   - Verify `icacls C:\ProgramData\Veyonix` grants `SYSTEM` & `BUILTIN\Administrators` ONLY (unprivileged standard user write attempt MUST fail `ACCESS DENIED`).
4. **W-04 (DPAPI & Ed25519 Enrollment):** Enroll against disposable staging control plane; verify encrypted `veyonix_db` and DPAPI-protected identity survive service restart (`sc stop VeyonixAgent && sc start VeyonixAgent`).
5. **W-05 (Live Defender-Active Enforcement):** With Windows Defender real-time protection **ON**, assign website-blocking policy & trigger `ENABLE_FOCUS_MODE` / `DISABLE_FOCUS_MODE`; verify `hosts.rs` `MoveFileExW` replacement succeeds without Defender corruption or exclusions.
6. **W-06 (C2 Execution):** Verify `GET_AGENT_STATUS`, `COLLECT_DIAGNOSTICS`, `LOCK_DEVICE` (Session 0 `WTSDisconnectSession`), and `RESTART_AGENT` (reports `SUCCEEDED` then SCM cleanly relaunches service).
7. **W-07 (Signed Updater & Rollback):** Test valid Ed25519+SHA-256 upgrade, downgrade rejection, and forced post-swap health-check failure proving byte-for-byte rollback to known-good binary.
8. **W-08 (Upgrade & Clean Uninstall):** Verify `MajorUpgrade` blocks downgrades (`AllowDowngrades="no"`) and `msiexec /x` stops & deletes `VeyonixAgent` cleanly.
