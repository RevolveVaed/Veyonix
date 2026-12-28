# Veyonix Windows Trust Configuration Protection Notes (DEF-023)

- **Mission:** `VEYONIX-T0M.9`
- **Windows Runtime Qualification Status:** **PENDING** (Linux cross-compilation & static WiX/SDDL checks pass; live Windows 10/11 runtime validation has NOT yet been executed).

---

## 1. Windows Service Identity & File Ownership Model

- **Service Name:** `VeyonixAgent`
- **Service Principal:** `NT AUTHORITY\SYSTEM` (`LocalSystem`), configured in `apps/agent/installer/windows/veyonix-agent.wxs`.
- **Binary Location:** `%ProgramFiles%\Veyonix\Agent\veyonix-agent.exe`
- **Configuration & Trust Directories:**
  - `%ProgramData%\Veyonix\` (`VEYONIXDATA`) — protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
  - `%ProgramData%\Veyonix\agent.toml` (`AgentDefaultToml`) — explicit file SDDL `D:P(A;;FA;;;SY)(A;;FA;;;BA)`, `NeverOverwrite="yes"`
  - `%ProgramData%\Veyonix\trust\` (`VEYONIXTRUST`) — protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
  - `%ProgramData%\Veyonix\logs\` (`VEYONIXLOGS`) — protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
  - `%ProgramData%\Veyonix\updates\` (`VEYONIXUPDATES`) — protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
- **Encrypted Local State:** `%ProgramData%\Veyonix\data\storage.key.dpapi` wraps the 32-byte AES-256-GCM database master key using Windows DPAPI scoped to `NT AUTHORITY\SYSTEM` (`CRYPTPROTECT_UI_FORBIDDEN`, without `CRYPTPROTECT_LOCAL_MACHINE`), protecting `veyonix_db` (which stores `TrustAnchorState`, `latest_policy_envelope`, and `policy_replay_state`).

---

## 2. Startup Defense-in-Depth Validation (`veyonix-config`)

Before accepting any external configuration or trust provisioning file:

1. **Symlink Rejection:** Uses `symlink_metadata` to fail closed if `agent.toml` or `trust_provisioning_path` is a symbolic link/reparse point.
2. **Fail-Closed Permission Inspection (`enforce_config_permissions = true`):**
   - On Windows: inspects existing DACL via `GetNamedSecurityInfoW` + `validate_windows_dacl_sddl`, rejecting missing `P` (protected/no-inheritance) flag, null DACLs, or any Allow ACE granting access to trustees other than `SY` (`S-1-5-18`) or `BA` (`S-1-5-32-544`).
   - On Unix: rejects any file with group/other permission bits (`mode & 0o077 != 0`).
3. **Trust Key Hygiene:** Rejects malformed key IDs, non-64-hex Ed25519 keys, and any overlap between `trust_anchors` and `trusted_keys`.

---

## 3. Explicit Threat Boundary & Residual Risk

- **Defended Against:** Standard unprivileged local users (`BUILTIN\Users`, `Authenticated Users`, `Everyone`) reading, modifying, replacing, or symlink-redirecting `agent.toml`, `bootstrap-trust.json`, or `storage.key.dpapi`.
- **NOT Defended Against (Explicit Residual Risk):**
  - A **fully compromised local Administrator (`BUILTIN\Administrators`) or `NT AUTHORITY\SYSTEM` / kernel attacker** can take ownership of NTFS objects, modify files under `%ProgramData%\Veyonix`, debug the service process, or execute `recover-trust` locally.
  - NTFS ACLs and software DPAPI **cannot** provide hardware root-of-trust tamper resistance against a compromised local Administrator. Stronger host integrity requires external Windows security controls (TPM-backed keys / Measured Boot, Code Integrity / WDAC, Protected Process Light (PPL) with Microsoft ELAM/anti-malware signing, and EDR tamper alerting).
