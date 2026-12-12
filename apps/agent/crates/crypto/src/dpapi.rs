//! Platform secret wrapping for local agent key material.
//!
//! - On Windows (`#[cfg(windows)]`), uses native Windows DPAPI
//!   (`CryptProtectData` / `CryptUnprotectData` with
//!   `CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`) so the local
//!   storage master key and Ed25519 identity key are machine-bound by the OS.
//! - On non-Windows platforms (development / Linux CI), stores a versioned
//!   envelope (`VYX1`) and writes key files with strict `0o600` permissions.

use std::path::Path;

use zeroize::Zeroizing;

use crate::CryptoError;

const NON_WINDOWS_ENVELOPE_MAGIC: &[u8; 4] = b"VYX1";

/// Wrap plaintext secret bytes for at-rest storage.
#[cfg(windows)]
pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    windows_dpapi::protect(plaintext)
}

/// Unwrap secret bytes protected by [`protect_secret`].
#[cfg(windows)]
pub fn unprotect_secret(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    windows_dpapi::unprotect(blob)
}

/// Non-Windows envelope wrapper used on Linux/macOS test hosts.
#[cfg(not(windows))]
pub fn protect_secret(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(NON_WINDOWS_ENVELOPE_MAGIC.len() + plaintext.len());
    out.extend_from_slice(NON_WINDOWS_ENVELOPE_MAGIC);
    out.extend_from_slice(plaintext);
    Ok(out)
}

/// Non-Windows envelope unwrapper.
#[cfg(not(windows))]
pub fn unprotect_secret(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if blob.len() < NON_WINDOWS_ENVELOPE_MAGIC.len()
        || &blob[..NON_WINDOWS_ENVELOPE_MAGIC.len()] != NON_WINDOWS_ENVELOPE_MAGIC
    {
        return Err(CryptoError::Decryption(
            "invalid secret envelope header".to_string(),
        ));
    }
    Ok(Zeroizing::new(blob[NON_WINDOWS_ENVELOPE_MAGIC.len()..].to_vec()))
}

/// Write protected bytes to `path` with restricted owner-only permissions on Unix.
pub fn write_protected_file(path: &Path, plaintext: &[u8]) -> Result<(), CryptoError> {
    let protected = protect_secret(plaintext)?;
    std::fs::write(path, &protected)
        .map_err(|e| CryptoError::Encryption(format!("failed to write protected secret: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(path, perms)
            .map_err(|e| CryptoError::Encryption(format!("failed to set 0600 permissions: {e}")))?;
    }

    Ok(())
}

/// Read and unwrap protected secret bytes from `path`.
pub fn read_protected_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let blob = std::fs::read(path)
        .map_err(|e| CryptoError::Decryption(format!("failed to read protected secret: {e}")))?;
    unprotect_secret(&blob)
}

#[cfg(windows)]
mod windows_dpapi {
    use std::ffi::c_void;
    use std::ptr;
    use zeroize::Zeroizing;

    use crate::CryptoError;

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;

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
    }

    pub fn protect(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let data_in = DataBlob {
            cb_data: u32::try_from(plaintext.len())
                .map_err(|_| CryptoError::Encryption("secret too large for DPAPI".to_string()))?,
            pb_data: plaintext.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &data_in,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 || data_out.pb_data.is_null() {
            return Err(CryptoError::Encryption(
                "Windows DPAPI CryptProtectData failed".to_string(),
            ));
        }

        let result = unsafe {
            let slice = std::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let vec = slice.to_vec();
            LocalFree(data_out.pb_data as *mut c_void);
            vec
        };
        Ok(result)
    }

    pub fn unprotect(blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let data_in = DataBlob {
            cb_data: u32::try_from(blob.len())
                .map_err(|_| CryptoError::Decryption("ciphertext too large for DPAPI".to_string()))?,
            pb_data: blob.as_ptr() as *mut u8,
        };
        let mut data_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };

        if ok == 0 || data_out.pb_data.is_null() {
            return Err(CryptoError::Decryption(
                "Windows DPAPI CryptUnprotectData failed".to_string(),
            ));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_and_unprotect_roundtrip() {
        let secret = [0xABu8; 32];
        let wrapped = protect_secret(&secret).unwrap();
        assert_ne!(wrapped.as_slice(), &secret);
        let restored = unprotect_secret(&wrapped).unwrap();
        assert_eq!(restored.as_slice(), &secret);
    }

    #[test]
    fn file_protection_roundtrip() {
        let path = std::env::temp_dir().join("veyonix_dpapi_test.key");
        let secret = [0x42u8; 32];
        write_protected_file(&path, &secret).unwrap();
        let restored = read_protected_file(&path).unwrap();
        assert_eq!(restored.as_slice(), &secret);
        let _ = std::fs::remove_file(&path);
    }
}
