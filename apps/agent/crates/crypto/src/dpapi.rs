//! Platform secret wrapping and restrictive ACL enforcement for local agent key material.
//!
//! ## Threat Model & Platform Guarantees (IRA-003)
//!
//! - **Windows (`#[cfg(windows)]`)**:
//!   - Uses native Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) scoped
//!     strictly to the **current service security principal** (`CRYPTPROTECT_UI_FORBIDDEN`,
//!     explicitly **WITHOUT** `CRYPTPROTECT_LOCAL_MACHINE`), bound with application-specific
//!     entropy (`VEYONIX_DPAPI_ENTROPY_V2`) and versioned envelope magic (`VDP2`).
//!   - **Supported Windows Service Identity:** `NT AUTHORITY\SYSTEM` (`LocalSystem`).
//!     Running under `NT AUTHORITY\SYSTEM` binds DPAPI encryption strictly to the
//!     SYSTEM security principal so standard local users (`BUILTIN\Users`) **cannot**
//!     decrypt the blob even if they acquire an offline copy from backups or shadow
//!     copies. Virtual Service Accounts (`NT SERVICE\VeyonixAgent`) are **not**
//!     supported by the `SY`+`BA`-only SDDL policy.
//!   - Defense-in-depth NTFS ACL hardening: both the agent data directory and secret key
//!     files are created atomically with a protected DACL
//!     (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`) disabling ACE inheritance and granting
//!     Full Control exclusively to `LOCAL SYSTEM` (`SY`) and `BUILTIN\Administrators` (`BA`),
//!     followed by atomic write-through replacement (`MoveFileExW`). On read, existing
//!     file DACLs are inspected fail-closed via `GetNamedSecurityInfoW` rather than
//!     silently overwritten, so ACL tampering is detected and rejected immediately.
//! - **Unix (`#[cfg(unix)]`, development / Linux CI)**:
//!   - Enforces directory mode `0o700`, creates temporary key files atomically with
//!     `O_CREAT | O_EXCL` at mode `0o600`, flushes with `sync_all()`, atomically renames
//!     into place, and verifies permissions on read (`mode & 0o077 == 0`).
//!   - Uses a versioned non-Windows envelope (`VYX1`) and fails closed on empty, truncated,
//!     or corrupted key files.

use std::path::Path;

use zeroize::Zeroizing;

use crate::CryptoError;

/// Versioned envelope magic for Windows service-principal-scoped DPAPI (v2).
#[cfg(any(windows, test))]
pub const WINDOWS_DPAPI_ENVELOPE_MAGIC_V2: &[u8; 4] = b"VDP2";

/// Application-specific entropy bound into Windows DPAPI protection (v2).
#[cfg(any(windows, test))]
pub const VEYONIX_DPAPI_ENTROPY_V2: &[u8] = b"veyonix-endpoint-agent::storage-master-key::v2";

/// Protected SDDL granting Full Control strictly to LOCAL SYSTEM (`SY`) and
/// BUILTIN\Administrators (`BA`) with ACE inheritance disabled (`D:P`).
pub const WINDOWS_RESTRICTED_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Versioned envelope magic for non-Windows development/CI environments.
#[cfg(not(windows))]
const NON_WINDOWS_ENVELOPE_MAGIC: &[u8; 4] = b"VYX1";

/// Wrap plaintext secret bytes for at-rest storage.
#[cfg(windows)]
pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if plaintext.is_empty() {
        return Err(CryptoError::Encryption(
            "refusing to protect empty secret".to_string(),
        ));
    }
    let dpapi_blob = windows_dpapi::protect(plaintext, VEYONIX_DPAPI_ENTROPY_V2)?;
    let mut out = Vec::with_capacity(WINDOWS_DPAPI_ENVELOPE_MAGIC_V2.len() + dpapi_blob.len());
    out.extend_from_slice(WINDOWS_DPAPI_ENVELOPE_MAGIC_V2);
    out.extend_from_slice(&dpapi_blob);
    Ok(out)
}

/// Unwrap secret bytes protected by [`protect_secret`].
#[cfg(windows)]
pub fn unprotect_secret(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() <= WINDOWS_DPAPI_ENVELOPE_MAGIC_V2.len()
        || &blob[..WINDOWS_DPAPI_ENVELOPE_MAGIC_V2.len()] != WINDOWS_DPAPI_ENVELOPE_MAGIC_V2
    {
        return Err(CryptoError::Decryption(
            "invalid or unsupported DPAPI secret envelope header (expected VDP2)".to_string(),
        ));
    }
    let payload = &blob[WINDOWS_DPAPI_ENVELOPE_MAGIC_V2.len()..];
    let plaintext = windows_dpapi::unprotect(payload, VEYONIX_DPAPI_ENTROPY_V2)?;
    if plaintext.is_empty() {
        return Err(CryptoError::Decryption(
            "unprotected secret is empty".to_string(),
        ));
    }
    Ok(plaintext)
}

/// Non-Windows envelope wrapper used on Linux/macOS test hosts.
#[cfg(not(windows))]
pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if plaintext.is_empty() {
        return Err(CryptoError::Encryption(
            "refusing to protect empty secret".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(NON_WINDOWS_ENVELOPE_MAGIC.len() + plaintext.len());
    out.extend_from_slice(NON_WINDOWS_ENVELOPE_MAGIC);
    out.extend_from_slice(plaintext);
    Ok(out)
}

/// Non-Windows envelope unwrapper.
#[cfg(not(windows))]
pub fn unprotect_secret(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() <= NON_WINDOWS_ENVELOPE_MAGIC.len()
        || &blob[..NON_WINDOWS_ENVELOPE_MAGIC.len()] != NON_WINDOWS_ENVELOPE_MAGIC
    {
        return Err(CryptoError::Decryption(
            "invalid secret envelope header".to_string(),
        ));
    }
    Ok(Zeroizing::new(
        blob[NON_WINDOWS_ENVELOPE_MAGIC.len()..].to_vec(),
    ))
}

/// Ensure a directory exists with restrictive owner/service-only permissions.
///
/// - On Windows: creates the directory with protected SDDL `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`
///   and reapplies the protected DACL via `SetNamedSecurityInfoW` if it already existed.
/// - On Unix: creates the directory (and missing parents) and enforces mode `0o700`.
pub fn ensure_restricted_directory(dir: &Path) -> Result<(), CryptoError> {
    #[cfg(windows)]
    {
        windows_acl::ensure_restricted_directory(dir)
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        if !dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|e| {
                CryptoError::Encryption(format!(
                    "failed to create restricted directory {}: {e}",
                    dir.display()
                ))
            })?;
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            CryptoError::Encryption(format!(
                "failed to enforce 0700 permissions on {}: {e}",
                dir.display()
            ))
        })?;
        Ok(())
    }

    #[cfg(not(any(windows, unix)))]
    {
        std::fs::create_dir_all(dir).map_err(|e| {
            CryptoError::Encryption(format!("failed to create directory {}: {e}", dir.display()))
        })
    }
}

/// Strictly validate a Windows DACL SDDL string (returned by
/// `ConvertSecurityDescriptorToStringSecurityDescriptorW(..., DACL_SECURITY_INFORMATION)`).
///
/// Fails closed unless:
/// 1. The DACL starts with `D:` and includes the `P` (protected / inheritance disabled) flag.
/// 2. At least one explicit ACE is present (rejects null/empty DACLs).
/// 3. Every Allow (`A`) ACE grants access ONLY to `SY` (`S-1-5-18`, `LOCAL SYSTEM`) or
///    `BA` (`S-1-5-32-544`, `BUILTIN\Administrators`). Any broader trustee (`BU`, `AU`,
///    `WD`, `IU`, custom user SID, etc.) is rejected immediately without mutating the file.
pub fn validate_windows_dacl_sddl(sddl: &str) -> Result<(), CryptoError> {
    let dacl_part = sddl.strip_prefix("D:").ok_or_else(|| {
        CryptoError::Decryption(format!(
            "insecure Windows DACL: missing 'D:' descriptor prefix in '{sddl}'"
        ))
    })?;

    let first_ace_idx = dacl_part.find('(').ok_or_else(|| {
        CryptoError::Decryption(format!(
            "insecure Windows DACL: empty or null DACL in '{sddl}'"
        ))
    })?;

    let flags = &dacl_part[..first_ace_idx];
    if !flags.contains('P') {
        return Err(CryptoError::Decryption(format!(
            "insecure Windows DACL: ACE inheritance is not disabled (missing 'P' flag in '{sddl}')"
        )));
    }

    let aces_str = &dacl_part[first_ace_idx..];
    let mut allow_count = 0usize;
    let mut remainder = aces_str;

    while !remainder.is_empty() {
        let rest = remainder.strip_prefix('(').ok_or_else(|| {
            CryptoError::Decryption(format!("malformed Windows DACL SDDL: '{sddl}'"))
        })?;
        let close_idx = rest.find(')').ok_or_else(|| {
            CryptoError::Decryption(format!("unterminated ACE in Windows DACL SDDL: '{sddl}'"))
        })?;
        let ace_body = &rest[..close_idx];
        remainder = &rest[close_idx + 1..];

        let fields: Vec<&str> = ace_body.split(';').collect();
        if fields.len() != 6 {
            return Err(CryptoError::Decryption(format!(
                "unexpected ACE format in Windows DACL SDDL: '({ace_body})'"
            )));
        }

        let ace_type = fields[0];
        let account_sid = fields[5];

        match ace_type {
            "A" => {
                allow_count += 1;
                let allowed_trustee =
                    matches!(account_sid, "SY" | "S-1-5-18" | "BA" | "S-1-5-32-544");
                if !allowed_trustee {
                    return Err(CryptoError::Decryption(format!(
                        "insecure Windows DACL: unauthorized trustee '{account_sid}' granted access in '{sddl}'"
                    )));
                }
            }
            "D" => {
                // Explicit Deny ACEs do not expand read/write privileges.
            }
            other => {
                return Err(CryptoError::Decryption(format!(
                    "insecure Windows DACL: unsupported ACE type '{other}' in '{sddl}'"
                )));
            }
        }
    }

    if allow_count == 0 {
        return Err(CryptoError::Decryption(format!(
            "insecure Windows DACL: no authorized SYSTEM/Administrators allow ACEs in '{sddl}'"
        )));
    }

    Ok(())
}

/// Verify that an existing protected secret file does not expose overly permissive ACLs/modes.
///
/// Fails closed on BOTH Unix (mode check) and Windows (live DACL inspection via
/// `GetNamedSecurityInfoW` + `validate_windows_dacl_sddl`) without silently overwriting
/// tampered permissions.
pub fn verify_restricted_file_permissions(path: &Path) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let meta = std::fs::metadata(path).map_err(|e| {
            CryptoError::Decryption(format!(
                "failed to stat secret file {}: {e}",
                path.display()
            ))
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CryptoError::Decryption(format!(
                "refusing to read secret file {} with insecure permissions {:04o} (expected 0600)",
                path.display(),
                mode
            )));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        windows_acl::verify_restricted_dacl(path)
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Atomically write protected bytes to `path` with strict service/owner-only permissions.
///
/// Uses a temporary file in the same directory created with restrictive permissions from
/// birth (eliminating TOCTOU exposure), flushes to disk, and atomically replaces `path`.
pub fn write_protected_file(path: &Path, plaintext: &[u8]) -> Result<(), CryptoError> {
    let parent = path.parent().ok_or_else(|| {
        CryptoError::Encryption(format!(
            "protected secret path {} has no parent directory",
            path.display()
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        ensure_restricted_directory(parent)?;
    }

    let protected = protect_secret(plaintext)?;

    #[cfg(windows)]
    {
        windows_acl::write_file_atomic_restricted(path, &protected)
    }

    #[cfg(unix)]
    {
        use rand::RngCore;
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut suffix = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut suffix);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let tmp_path = parent.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));

        let write_result = (|| -> Result<(), CryptoError> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| {
                    CryptoError::Encryption(format!("failed to create temp secret file: {e}"))
                })?;

            file.write_all(&protected).map_err(|e| {
                CryptoError::Encryption(format!("failed to write protected secret: {e}"))
            })?;
            file.sync_all().map_err(|e| {
                CryptoError::Encryption(format!("failed to flush protected secret: {e}"))
            })?;

            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| CryptoError::Encryption(format!("failed to set 0600 permissions: {e}")),
            )?;

            std::fs::rename(&tmp_path, path).map_err(|e| {
                CryptoError::Encryption(format!("failed to atomically replace secret file: {e}"))
            })?;

            // Best-effort parent directory fsync so directory entry survives power loss.
            if let Ok(dir_handle) = std::fs::File::open(parent) {
                let _ = dir_handle.sync_all();
            }

            Ok(())
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result
    }

    #[cfg(not(any(windows, unix)))]
    {
        std::fs::write(path, &protected)
            .map_err(|e| CryptoError::Encryption(format!("failed to write protected secret: {e}")))
    }
}

/// Read, verify restrictive permissions, and unwrap protected bytes from `path`.
pub fn read_protected_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    verify_restricted_file_permissions(path)?;
    let raw = std::fs::read(path)
        .map_err(|e| CryptoError::Decryption(format!("failed to read protected secret: {e}")))?;
    if raw.is_empty() {
        return Err(CryptoError::Decryption(
            "protected secret file is empty".to_string(),
        ));
    }
    unprotect_secret(&raw)
}

#[cfg(windows)]
mod windows_dpapi {
    use std::ffi::c_void;
    use std::ptr;
    use zeroize::Zeroizing;

    use crate::CryptoError;

    // Strictly user/service-principal scope — CRYPTPROTECT_LOCAL_MACHINE (0x4) is
    // deliberately omitted so standard local users cannot unprotect service secrets.
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    pub fn protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let data_in = DataBlob {
            cb_data: u32::try_from(plaintext.len())
                .map_err(|_| CryptoError::Encryption("secret too large for DPAPI".to_string()))?,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len())
                .map_err(|_| CryptoError::Encryption("entropy too large for DPAPI".to_string()))?,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 || data_out.pb_data.is_null() {
            let err_code = unsafe { GetLastError() };
            return Err(CryptoError::Encryption(format!(
                "Windows DPAPI CryptProtectData failed (Win32 error {err_code})"
            )));
        }

        let result = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let vec = slice.to_vec();
            LocalFree(data_out.pb_data as *mut c_void);
            vec
        };
        Ok(result)
    }

    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let data_in = DataBlob {
            cb_data: u32::try_from(blob.len()).map_err(|_| {
                CryptoError::Decryption("ciphertext too large for DPAPI".to_string())
            })?,
            pb_data: blob.as_ptr() as *mut u8,
        };
        let entropy_blob = DataBlob {
            cb_data: u32::try_from(entropy.len())
                .map_err(|_| CryptoError::Decryption("entropy too large for DPAPI".to_string()))?,
            pb_data: entropy.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 || data_out.pb_data.is_null() {
            let err_code = unsafe { GetLastError() };
            return Err(CryptoError::Decryption(format!(
                "Windows DPAPI CryptUnprotectData failed (Win32 error {err_code})"
            )));
        }

        let result = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let vec = Zeroizing::new(slice.to_vec());
            ptr::write_bytes(data_out.pb_data, 0, data_out.cb_data as usize);
            LocalFree(data_out.pb_data as *mut c_void);
            vec
        };
        Ok(result)
    }
}

#[cfg(windows)]
mod windows_acl {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use rand::RngCore;

    use super::WINDOWS_RESTRICTED_SDDL;
    use crate::CryptoError;

    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_ALREADY_EXISTS: u32 = 183;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;

        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *mut c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;

        fn GetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut c_void,
            ppsid_group: *mut *mut c_void,
            pp_dacl: *mut *mut c_void,
            pp_sacl: *mut *mut c_void,
            pp_security_descriptor: *mut *mut c_void,
        ) -> u32;

        fn GetSecurityDescriptorDacl(
            p_security_descriptor: *mut c_void,
            lpb_dacl_present: *mut i32,
            p_dacl: *mut *mut c_void,
            lpb_dacl_defaulted: *mut i32,
        ) -> i32;

        fn SetNamedSecurityInfoW(
            p_object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            p_dacl: *mut c_void,
            p_sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *const SecurityAttributes,
        ) -> i32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const SecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn WriteFile(
            h_file: *mut c_void,
            lp_buffer: *const u8,
            n_number_of_bytes_to_write: u32,
            lp_number_of_bytes_written: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn FlushFileBuffers(h_file: *mut c_void) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    struct OwnedSecurityDescriptor(*mut c_void);
    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct OwnedHandle(*mut c_void);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            let invalid = -1isize as *mut c_void;
            if !self.0.is_null() && self.0 != invalid {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn build_restricted_sd() -> Result<OwnedSecurityDescriptor, CryptoError> {
        let sddl_wide = to_wide(OsStr::new(WINDOWS_RESTRICTED_SDDL));
        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            let err = unsafe { GetLastError() };
            return Err(CryptoError::Encryption(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed (Win32 error {err})"
            )));
        }
        Ok(OwnedSecurityDescriptor(sd))
    }

    pub fn verify_restricted_dacl(path: &Path) -> Result<(), CryptoError> {
        let path_wide = to_wide(path.as_os_str());
        let mut sd: *mut c_void = ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(CryptoError::Decryption(format!(
                "GetNamedSecurityInfoW failed on {} (Win32 error {status})",
                path.display()
            )));
        }
        let _owned_sd = OwnedSecurityDescriptor(sd);

        let mut sddl_ptr: *mut u16 = ptr::null_mut();
        let mut sddl_len: u32 = 0;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            )
        };
        if ok == 0 || sddl_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(CryptoError::Decryption(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW failed on {} (Win32 error {err})",
                path.display()
            )));
        }

        let sddl = unsafe {
            let slice = std::slice::from_raw_parts(sddl_ptr, sddl_len as usize);
            let trimmed = match slice.iter().position(|&c| c == 0) {
                Some(pos) => &slice[..pos],
                None => slice,
            };
            let decoded = String::from_utf16_lossy(trimmed);
            LocalFree(sddl_ptr as *mut c_void);
            decoded
        };

        super::validate_windows_dacl_sddl(&sddl)
    }

    pub fn apply_restricted_dacl(path: &Path) -> Result<(), CryptoError> {
        let sd = build_restricted_sd()?;
        let mut dacl_present: i32 = 0;
        let mut dacl: *mut c_void = ptr::null_mut();
        let mut dacl_defaulted: i32 = 0;

        let ok = unsafe {
            GetSecurityDescriptorDacl(sd.0, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            let err = unsafe { GetLastError() };
            return Err(CryptoError::Encryption(format!(
                "GetSecurityDescriptorDacl failed (Win32 error {err})"
            )));
        }

        let path_wide = to_wide(path.as_os_str());
        let status = unsafe {
            SetNamedSecurityInfoW(
                path_wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(CryptoError::Encryption(format!(
                "SetNamedSecurityInfoW failed on {} (Win32 error {status})",
                path.display()
            )));
        }
        Ok(())
    }

    pub fn ensure_restricted_directory(dir: &Path) -> Result<(), CryptoError> {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    CryptoError::Encryption(format!(
                        "failed to create parent directory {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        let sd = build_restricted_sd()?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let dir_wide = to_wide(dir.as_os_str());
        let ok = unsafe { CreateDirectoryW(dir_wide.as_ptr(), &sa) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_ALREADY_EXISTS {
                return Err(CryptoError::Encryption(format!(
                    "CreateDirectoryW failed on {} (Win32 error {err})",
                    dir.display()
                )));
            }
        }
        apply_restricted_dacl(dir)
    }

    pub fn write_file_atomic_restricted(path: &Path, data: &[u8]) -> Result<(), CryptoError> {
        let parent = path.parent().ok_or_else(|| {
            CryptoError::Encryption(format!("secret path {} has no parent", path.display()))
        })?;
        let mut suffix = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut suffix);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let tmp_path = parent.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));

        let sd = build_restricted_sd()?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let tmp_wide = to_wide(tmp_path.as_os_str());
        let invalid = -1isize as *mut c_void;

        let write_result = (|| -> Result<(), CryptoError> {
            let raw_handle = unsafe {
                CreateFileW(
                    tmp_wide.as_ptr(),
                    GENERIC_WRITE,
                    0, // exclusive access — no sharing during write
                    &sa,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                    ptr::null_mut(),
                )
            };
            if raw_handle.is_null() || raw_handle == invalid {
                let err = unsafe { GetLastError() };
                return Err(CryptoError::Encryption(format!(
                    "CreateFileW failed for temp secret file (Win32 error {err})"
                )));
            }
            let handle = OwnedHandle(raw_handle);

            let total_len = u32::try_from(data.len())
                .map_err(|_| CryptoError::Encryption("protected secret exceeds u32".to_string()))?;
            let mut written: u32 = 0;
            let write_ok = unsafe {
                WriteFile(
                    handle.0,
                    data.as_ptr(),
                    total_len,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if write_ok == 0 || written != total_len {
                let err = unsafe { GetLastError() };
                return Err(CryptoError::Encryption(format!(
                    "WriteFile failed for temp secret file (Win32 error {err})"
                )));
            }

            let flush_ok = unsafe { FlushFileBuffers(handle.0) };
            if flush_ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(CryptoError::Encryption(format!(
                    "FlushFileBuffers failed for temp secret file (Win32 error {err})"
                )));
            }

            // Close handle explicitly before MoveFileExW
            drop(handle);

            let dst_wide = to_wide(path.as_os_str());
            let move_ok = unsafe {
                MoveFileExW(
                    tmp_wide.as_ptr(),
                    dst_wide.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if move_ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(CryptoError::Encryption(format!(
                    "MoveFileExW failed replacing {} (Win32 error {err})",
                    path.display()
                )));
            }

            apply_restricted_dacl(path)
        })();

        if write_result.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let mut suffix = [0u8; 6];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut suffix);
        std::env::temp_dir().join(format!("veyonix_ira003_{label}_{}", hex::encode(suffix)))
    }

    #[test]
    fn protect_and_unprotect_roundtrip() {
        let secret = [0xABu8; 32];
        let wrapped = protect_secret(&secret).unwrap();
        assert_ne!(wrapped.as_slice(), &secret);
        let restored = unprotect_secret(&wrapped).unwrap();
        assert_eq!(restored.as_slice(), &secret);
    }

    #[test]
    fn rejects_empty_secret_and_corrupted_envelopes() {
        assert!(protect_secret(&[]).is_err());
        assert!(unprotect_secret(&[]).is_err());
        assert!(unprotect_secret(b"VYX1").is_err());
        assert!(unprotect_secret(b"BAD!12345678").is_err());
        assert!(unprotect_secret(WINDOWS_DPAPI_ENVELOPE_MAGIC_V2).is_err());
    }

    #[test]
    fn file_protection_roundtrip_and_atomic_overwrite() {
        let dir = unique_temp_dir("roundtrip");
        let path = dir.join("storage.key.dpapi");
        let secret1 = [0x42u8; 32];
        let secret2 = [0x99u8; 32];

        write_protected_file(&path, &secret1).unwrap();
        let restored1 = read_protected_file(&path).unwrap();
        assert_eq!(restored1.as_slice(), &secret1);

        // Atomic overwrite replaces cleanly without leaving temp files
        write_protected_file(&path, &secret2).unwrap();
        let restored2 = read_protected_file(&path).unwrap();
        assert_eq!(restored2.as_slice(), &secret2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_to_read_secret_file_with_insecure_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir("insecure_perms");
        let path = dir.join("storage.key.dpapi");
        write_protected_file(&path, &[0x11u8; 32]).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_protected_file(&path).unwrap_err();
        assert!(err.to_string().contains("insecure permissions"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_sddl_policy_disables_inheritance_and_restricts_to_system_and_admins() {
        assert!(WINDOWS_RESTRICTED_SDDL.starts_with("D:P"));
        assert!(WINDOWS_RESTRICTED_SDDL.contains("(A;OICI;FA;;;SY)"));
        assert!(WINDOWS_RESTRICTED_SDDL.contains("(A;OICI;FA;;;BA)"));
        assert!(!WINDOWS_RESTRICTED_SDDL.contains(";;;BU"));
        assert!(!WINDOWS_RESTRICTED_SDDL.contains(";;;AU"));
        assert!(!WINDOWS_RESTRICTED_SDDL.contains(";;;WD"));
        assert!(validate_windows_dacl_sddl(WINDOWS_RESTRICTED_SDDL).is_ok());
    }

    #[test]
    fn validate_windows_dacl_sddl_fails_closed_on_inheritance_or_broad_trustees() {
        // Valid strict SDDL forms (short SIDs and full SIDs)
        assert!(validate_windows_dacl_sddl("D:P(A;;FA;;;SY)(A;;FA;;;BA)").is_ok());
        assert!(validate_windows_dacl_sddl(
            "D:PAI(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"
        )
        .is_ok());

        // Missing protected ('P') flag -> allows inherited ACEs -> MUST fail closed
        assert!(validate_windows_dacl_sddl("D:(A;;FA;;;SY)(A;;FA;;;BA)").is_err());
        assert!(validate_windows_dacl_sddl("D:AI(A;ID;FA;;;SY)").is_err());

        // Unauthorized trustees (Users, Authenticated Users, Everyone, Interactive, arbitrary user SID) -> MUST fail closed
        for bad in [
            "D:P(A;;FA;;;SY)(A;;FR;;;BU)",
            "D:P(A;;FA;;;SY)(A;;FR;;;AU)",
            "D:P(A;;FA;;;SY)(A;;FR;;;WD)",
            "D:P(A;;FA;;;SY)(A;;FR;;;IU)",
            "D:P(A;;FA;;;SY)(A;;FR;;;S-1-5-21-123456-7890-1001)",
            "D:P",
            "",
        ] {
            assert!(
                validate_windows_dacl_sddl(bad).is_err(),
                "expected SDDL '{bad}' to be rejected"
            );
        }
    }
}
