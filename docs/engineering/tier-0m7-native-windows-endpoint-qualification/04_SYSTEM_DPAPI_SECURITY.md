# 04 — SYSTEM Identity & Windows DPAPI Security Preflight

## 1. Source-Verified DPAPI & Encrypted Storage Architecture

Audited directly from `apps/agent/crates/crypto/src/dpapi.rs`, `apps/agent/crates/veyonix-agent/src/main.rs:293-317`, and `apps/agent/crates/storage/src/lib.rs`:

| Security Property | Verified Implementation |
|---|---|
| **Master Key Storage Path** | `C:\ProgramData\Veyonix\data\storage.key.dpapi` (32-byte CSPRNG AES-256-GCM master key) |
| **DPAPI API & Flags** | Native Win32 `CryptProtectData` / `CryptUnprotectData` (`crypt32.dll`) with `dw_flags = CRYPTPROTECT_UI_FORBIDDEN (0x1)` **ONLY** |
| **DPAPI Protection Scope** | **Current Security Principal (`NT AUTHORITY\SYSTEM` / `LocalSystem`)** — `CRYPTPROTECT_LOCAL_MACHINE (0x4)` is **deliberately omitted** (`dpapi.rs:384-386`). Standard local users and even local Administrator accounts running as their own SID **cannot** call `CryptUnprotectData` to decrypt the SYSTEM-scoped blob. |
| **Application Entropy** | Bound with `VEYONIX_DPAPI_ENTROPY_V2 = b"veyonix-endpoint-agent::storage-master-key::v2"` (`dpapi.rs:42`) |
| **Envelope Format** | Versioned magic header `VDP2` + raw DPAPI ciphertext (`dpapi.rs:38, 60-84`) |
| **Memory Scrubbing** | Master key and unprotected plaintext wrapped in `Zeroizing<...>`; Win32 DPAPI output buffer explicitly zeroed with `ptr::write_bytes(data_out.pb_data, 0, cb_data)` before `LocalFree` (`dpapi.rs:506-507`) |
| **Atomic File Write & ACLs** | Temporary file created with `CREATE_NEW`, exclusive share mode `0`, `FILE_FLAG_WRITE_THROUGH`, and `SecurityAttributes` using `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, flushed via `FlushFileBuffers`, atomically swapped via `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`, then hardened via `SetNamedSecurityInfoW` (`dpapi.rs:797-891`) |
| **Fail-Closed Read DACL Check** | Every read calls `GetNamedSecurityInfoW` -> `ConvertSecurityDescriptorToStringSecurityDescriptorW` -> `validate_windows_dacl_sddl` (`dpapi.rs:167-240, 672-726`), rejecting any DACL missing `P` (protected) or allowing any trustee other than `SY` (`S-1-5-18`) or `BA` (`S-1-5-32-544`) without mutating the file |
| **Corruption Handling** | `main.rs:297-308`: Corrupt, truncated, or wrong-length `storage.key.dpapi` fails closed with error and **never** silently overwrites or regenerates the key |
| **Database Layer** | `StorageEngine` (`sled` at `C:\ProgramData\Veyonix\data\veyonix_db`) encrypts every key/value payload individually with AES-256-GCM (random 12-byte OS CSPRNG nonce + 16-byte tag), storing Ed25519 PKCS#8 identity (`credentials_ed25519`), JWT (`token`), cached policies, processed command IDs, and telemetry WAL |

## 2. Recovery & Re-Enrollment Procedure (When Protected State Is Lost or Corrupted)

Because `storage.key.dpapi` fails closed on corruption or ACL tampering:
1. Stop `VeyonixAgent` (`Stop-Service VeyonixAgent`).
2. Revoke the old device record in the Veyonix control plane (if previously enrolled).
3. Delete or quarantine `C:\ProgramData\Veyonix\data\storage.key.dpapi` and `C:\ProgramData\Veyonix\data\veyonix_db\`.
4. Issue a fresh single-use enrollment token in the target organization, update `C:\ProgramData\Veyonix\agent.toml`, and run `Start-Service VeyonixAgent`.

## 3. Live Windows 10 & Windows 11 Verification Matrix (`BLOCKED`)

| Test ID | Verification Goal | Windows 10 | Windows 11 | Notes |
|---|---|---|---|---|
| `WIN-DPAPI-001` | `storage.key.dpapi` created with `VDP2` header & protected `SY`+`BA` DACL | `BLOCKED` | `BLOCKED` | Requires clean Windows VMs |
| `WIN-DPAPI-002` | `VeyonixAgent` (`LocalSystem`) decrypts state across stop/start & VM reboot | `BLOCKED` | `BLOCKED` | Requires clean Windows VMs |
| `WIN-DPAPI-003` | Standard user (`qualuser`) denied NTFS read AND fails offline `CryptUnprotectData` | `BLOCKED` | `BLOCKED` | Requires clean Windows VMs |
| `WIN-DPAPI-004` | Local Administrator (`qualadmin`, non-SYSTEM SID) fails `CryptUnprotectData` on copied blob | `BLOCKED` | `BLOCKED` | Proves `LocalSystem` principal binding (no `LOCAL_MACHINE`) |
| `WIN-DPAPI-005` | Tampered DACL (adding `BUILTIN\Users` Read) causes fail-closed startup rejection | `BLOCKED` | `BLOCKED` | Validates live `GetNamedSecurityInfoW` path |
| `WIN-DPAPI-006` | Corrupted `storage.key.dpapi` fails closed without regenerating/overwriting file | `BLOCKED` | `BLOCKED` | Validates fail-closed recovery invariant |
