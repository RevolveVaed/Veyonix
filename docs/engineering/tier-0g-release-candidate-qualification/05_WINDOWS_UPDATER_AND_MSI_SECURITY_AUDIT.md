# 05 — Windows Updater, MSI & Authenticode Distribution Security Audit

**Workstream:** D — Secure Windows Updater & Distribution Audit  
**Code & Cryptographic Audit Status:** **`PASS` (3 Critical/High Defects Discovered, Remediated & Unit-Tested)**  
**Native Windows 10/11 VM & Production Authenticode Signing Status:** **`BLOCKED` (External Infrastructure Gate — No Windows Host, MSVC, WiX v4 CLI, or EV/OV Certificate Available)**

---

## 1. Critical Defects Discovered & Remediated

### `T0G-SEC-009` (P0) — Rust Auto-Updater Path Traversal, Fail-Open Publisher Pinning, SemVer & Canonicalization Injection

Auditing [updater.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/veyonix-agent/src/updater.rs) uncovered **four real security vulnerabilities**:

1. **Path Traversal via Pre-Release Suffix:** `SemVer::parse` silently truncated everything after `-` (`split('-').next()`), allowing `manifest.version = "0.2.0-../../../../tmp/pwned"` to pass version validation and then write outside `staging_dir` via `staging_dir.join(format!("veyonix-agent-{}.staged", manifest.version))`!
2. **Symlink Substitution Risk:** `apply_staged_update_with_rollback` did not inspect `symlink_metadata()` on `staging_dir`, `staged_path`, `backup_path`, `journal_path`, or `active_binary_path`.
3. **Fail-Open Publisher Allowlist & Non-Hex Thumbprints:** Passing `&[]` for `allowed_publisher_thumbprints` accepted ANY `>=40`-char string (including `"unsigned-local-build-do-not-deploy-to-production"`!).
4. **Canonical Payload Delimiter Injection:** `canonical_payload()` joined fields with `\n` without rejecting `\n`, `\r`, or `\0` inside field values (`build_id = "build-1\nchannel=stable"`).

- **Remediation:**
  - Implemented strict SemVer 2.0.0 parsing (forbids leading zeros, `/`, `\`, `..`, whitespace, control chars; enforces true SemVer precedence `1.0.0-alpha < 1.0.0-beta < 1.0.0` + `safe_filename_tag()`).
  - Added `validate_canonical_fields()` rejecting `\n`/`\r`/`\0`/control chars across all 12 manifest fields before signing/verifying.
  - Enforced fail-closed `!allowed_publisher_thumbprints.is_empty()`, `!trusted_keys.is_empty()`, and strict 40- or 64-char ASCII hex publisher thumbprint validation.
  - Added `reject_if_symlink()` checks on `staging_dir`, `active_binary_path`, `staged_path`, `backup_path`, and `journal_path` returning `UpdateError::UnsafePath`.
- **New Adversarial Rust Tests Added & Passing (`13` updater tests total under `cargo test --workspace --locked`):**
  - `rejects_empty_publisher_allowlist_and_non_hex_thumbprint_fail_closed`
  - `rejects_newline_canonicalization_injection_in_manifest_fields`
  - `enforces_semver_prerelease_precedence_and_rejects_path_traversal_version`
  - `rejects_symlink_in_active_or_staging_paths`

### `T0G-WIN-001` (P0) — Broken Windows Service Startup Arguments in `veyonix-agent.wxs`

- **Root Cause:** [veyonix-agent.wxs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/installer/windows/veyonix-agent.wxs) line 67 configured `<ServiceInstall Arguments="--service --config &quot;[VEYONIXDATA]agent.toml&quot;" />`, omitting the mandatory `run` subcommand required by `clap` in [main.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/veyonix-agent/src/main.rs). The installed Windows Service would have failed to start immediately under SCM!
- **Remediation:** Fixed to `Arguments="run --service --config &quot;[VEYONIXDATA]agent.toml&quot;"`; re-validated XML (`WIX_XML_VALID=OK`).

### `T0G-WIN-002` (P1) — Broken Default Config Path in `build-and-sign-msi.ps1`

- **Root Cause:** [build-and-sign-msi.ps1](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/installer/windows/build-and-sign-msi.ps1) line 50 referenced `crates\config\agent.default.toml` (nonexistent!), while the real file lives at `apps/agent/config/agent.default.toml`. Also defaulted TSA URL to `http://timestamp.digicert.com`.
- **Remediation:** Fixed path to `config\agent.default.toml`, added explicit `if (-not (Test-Path $ConfigPath))` fail-fast check, and switched default RFC 3161 TSA to `https://timestamp.digicert.com`.

---

## 2. MSI ACL, Defender & External Qualification Classification

- **NTFS ACLs (`veyonix-agent.wxs`):** `ProgramFiles64Folder\Veyonix\Agent` inherits standard admin-only write ACLs; `%ProgramData%\Veyonix`, `\logs`, `\updates` enforce SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` (SYSTEM + Administrators ONLY).
- **Defender-Safe `hosts.rs`:** Uses `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` with 5-attempt bounded backoff on `ERROR_SHARING_VIOLATION` / `ERROR_ACCESS_DENIED`; **zero Defender exclusions**.
- **Cross-Compilation Evidence:** `cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu --locked -- -D warnings` = **PASS (`0` warnings)**; PE32+ executable built (`bc5b38bb...`).
- **Explicit External Gates (NOT Passed Locally):**
  - Native `x86_64-pc-windows-msvc` build + WiX v4 `.msi` compile + Windows 10/11 VM lifecycle (`W-01..W-08`): **`BLOCKED`**.
  - Production Authenticode EV/OV certificate signing & SmartScreen validation: **`BLOCKED`**.
