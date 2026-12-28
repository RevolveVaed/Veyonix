//! `veyonix-crypto` — cryptographic primitives for the Veyonix agent.
//!
//! Provides:
//! - Ed25519 device identity key generation, signing & verification
//! - Windows DPAPI (and restricted Unix envelope) secret protection
//! - HKDF-SHA256 key derivation
//! - AES-256-GCM authenticated encryption / decryption

pub mod aead;
pub mod challenge;
pub mod dpapi;
pub mod identity;
pub mod storage_key;

pub use aead::{decrypt, encrypt};
pub use challenge::sign_hmac;
pub use dpapi::{
    ensure_restricted_directory, protect_secret, read_protected_file, unprotect_secret,
    validate_windows_dacl_sddl, verify_restricted_file_permissions, write_protected_file,
    WINDOWS_RESTRICTED_SDDL,
};
pub use identity::{generate, sha256_hex, verify_ed25519_hex, DeviceIdentity, ReleaseSigningKey};
pub use storage_key::derive_key;

use thiserror::Error;

/// Unified error type for all crypto operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGeneration(String),

    #[error("Ed25519 signing failed: {0}")]
    SigningError(String),

    #[error("HMAC signing failed: {0}")]
    HmacError(String),

    #[error("key derivation failed: {0}")]
    KeyDerivation(String),

    #[error("encryption failed: {0}")]
    Encryption(String),

    #[error("decryption failed: {0}")]
    Decryption(String),

    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },

    #[error("ciphertext too short to contain nonce")]
    CiphertextTooShort,

    #[error("serialisation error: {0}")]
    Serialisation(String),
}
