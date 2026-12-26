//! Ed25519 device identity keypair generation and challenge signing via `ring`.

use std::path::Path;

use ring::{
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Canonical Ed25519 authentication signing prefix matching the Veyonix control plane.
pub const AUTH_CHALLENGE_PREFIX: &str = "veyonix-auth-v1";

/// An Ed25519 device identity storing the PKCS#8 private key bytes (zeroized on drop)
/// and the raw 32-byte public key encoded as 64 lowercase hex characters.
#[derive(Serialize, Deserialize)]
pub struct DeviceIdentity {
    /// PKCS#8 v2 encoded Ed25519 keypair bytes, zeroized automatically on drop.
    #[serde(with = "zeroizing_bytes_serde")]
    pub pkcs8_bytes: Zeroizing<Vec<u8>>,

    /// Raw 32-byte Ed25519 public key encoded as lowercase hex (64 chars).
    pub public_key_hex: String,

    /// SHA-256 hex fingerprint of the raw 32-byte public key.
    pub key_fingerprint: String,
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("public_key_hex", &self.public_key_hex)
            .field("key_fingerprint", &self.key_fingerprint)
            .field("pkcs8_bytes", &"[REDACTED]")
            .finish()
    }
}

impl DeviceIdentity {
    /// Generate a fresh Ed25519 device identity using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;

        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;

        let pub_bytes = key_pair.public_key().as_ref();
        let public_key_hex = hex::encode(pub_bytes);
        let key_fingerprint = hex::encode(Sha256::digest(pub_bytes));

        Ok(Self {
            pkcs8_bytes: Zeroizing::new(pkcs8.as_ref().to_vec()),
            public_key_hex,
            key_fingerprint,
        })
    }

    /// Sign arbitrary bytes using this device's Ed25519 private key and return a
    /// 64-byte signature encoded as 128 lowercase hex characters.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<String, CryptoError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(self.pkcs8_bytes.as_slice())
            .map_err(|e| CryptoError::SigningError(e.to_string()))?;
        let sig = key_pair.sign(message);
        Ok(hex::encode(sig.as_ref()))
    }

    /// Sign the canonical v1 challenge message:
    /// `"veyonix-auth-v1:{device_id}:{challenge_id}:{nonce}"`.
    pub fn sign_auth_challenge(
        &self,
        device_id: &str,
        challenge_id: &str,
        nonce: &str,
    ) -> Result<String, CryptoError> {
        let canonical = format!("{AUTH_CHALLENGE_PREFIX}:{device_id}:{challenge_id}:{nonce}");
        self.sign_bytes(canonical.as_bytes())
    }

    /// Verify an Ed25519 hex signature against a 32-byte hex public key.
    pub fn verify_signature(
        public_key_hex: &str,
        message: &[u8],
        signature_hex: &str,
    ) -> Result<bool, CryptoError> {
        verify_ed25519_hex(public_key_hex, message, signature_hex)
    }
}

/// Strict Ed25519 signature verification over raw message bytes.
/// Enforces exact 32-byte (64 hex char) public key and exact 64-byte (128 hex char) signature.
pub fn verify_ed25519_hex(
    public_key_hex: &str,
    message: &[u8],
    signature_hex: &str,
) -> Result<bool, CryptoError> {
    let pub_trimmed = public_key_hex.trim();
    let sig_trimmed = signature_hex.trim();
    if pub_trimmed.len() != 64 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: pub_trimmed.len() / 2,
        });
    }
    if sig_trimmed.len() != 128 {
        return Err(CryptoError::Serialisation(format!(
            "invalid Ed25519 signature hex length: expected 128, got {}",
            sig_trimmed.len()
        )));
    }
    let pub_bytes = hex::decode(pub_trimmed)
        .map_err(|e| CryptoError::Serialisation(format!("invalid public key hex: {e}")))?;
    let sig_bytes = hex::decode(sig_trimmed)
        .map_err(|e| CryptoError::Serialisation(format!("invalid signature hex: {e}")))?;
    if pub_bytes.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: pub_bytes.len(),
        });
    }
    if sig_bytes.len() != 64 {
        return Err(CryptoError::Serialisation(format!(
            "invalid Ed25519 signature byte length: expected 64, got {}",
            sig_bytes.len()
        )));
    }

    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, pub_bytes);
    Ok(verifier.verify(message, &sig_bytes).is_ok())
}

enum ReleaseKeyMaterial {
    Pkcs8(Zeroizing<Vec<u8>>),
    Seed(Zeroizing<[u8; 32]>),
}

/// Dedicated Ed25519 release-signing keypair strictly separated from endpoint `DeviceIdentity`.
///
/// - Private key material is zeroized on drop and redacted in `Debug`.
/// - Production keys must live in offline/HSM custody and never in source control.
pub struct ReleaseSigningKey {
    material: ReleaseKeyMaterial,
    public_key_hex: String,
    key_fingerprint: String,
}

impl std::fmt::Debug for ReleaseSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseSigningKey")
            .field("public_key_hex", &self.public_key_hex)
            .field("key_fingerprint", &self.key_fingerprint)
            .field("material", &"[REDACTED]")
            .finish()
    }
}

impl ReleaseSigningKey {
    /// Construct a release signing key from a raw 32-byte Ed25519 seed (RFC 8032).
    pub fn from_seed_bytes(seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let kp = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        let pub_bytes = kp.public_key().as_ref();
        Ok(Self {
            material: ReleaseKeyMaterial::Seed(Zeroizing::new(*seed)),
            public_key_hex: hex::encode(pub_bytes),
            key_fingerprint: hex::encode(Sha256::digest(pub_bytes)),
        })
    }

    /// Construct a release signing key from PKCS#8 DER bytes.
    pub fn from_pkcs8_bytes(pkcs8: &[u8]) -> Result<Self, CryptoError> {
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        let pub_bytes = kp.public_key().as_ref();
        Ok(Self {
            material: ReleaseKeyMaterial::Pkcs8(Zeroizing::new(pkcs8.to_vec())),
            public_key_hex: hex::encode(pub_bytes),
            key_fingerprint: hex::encode(Sha256::digest(pub_bytes)),
        })
    }

    /// Generate an ephemeral in-memory non-production keypair for tests or local dev signing.
    pub fn generate_ephemeral_test_key() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|e| CryptoError::KeyGeneration(e.to_string()))?;
        Self::from_pkcs8_bytes(pkcs8.as_ref())
    }

    /// Load a release signing key from a protected local key file.
    /// Rejects symbolic links and accepts:
    /// - 32-byte raw seed
    /// - 64-char hex-encoded 32-byte seed (optional trailing whitespace)
    /// - Raw PKCS#8 DER bytes
    /// - Hex-encoded PKCS#8 DER bytes
    pub fn from_key_file(path: &Path) -> Result<Self, CryptoError> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| CryptoError::Serialisation(format!("inspect key file: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(CryptoError::Serialisation(
                "refusing to read signing key from symbolic link".to_string(),
            ));
        }
        let raw = Zeroizing::new(
            std::fs::read(path)
                .map_err(|e| CryptoError::Serialisation(format!("read key file: {e}")))?,
        );
        if raw.len() == 32 {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&raw);
            return Self::from_seed_bytes(&seed);
        }
        if let Ok(kp) = Self::from_pkcs8_bytes(&raw) {
            return Ok(kp);
        }
        let text = Zeroizing::new(
            String::from_utf8(raw.to_vec())
                .map_err(|_| {
                    CryptoError::Serialisation("unrecognized key file format".to_string())
                })?
                .trim()
                .to_string(),
        );
        let decoded = Zeroizing::new(
            hex::decode(text.as_str())
                .map_err(|e| CryptoError::Serialisation(format!("invalid hex key file: {e}")))?,
        );
        if decoded.len() == 32 {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&decoded);
            return Self::from_seed_bytes(&seed);
        }
        Self::from_pkcs8_bytes(&decoded)
    }

    /// Export PKCS#8 bytes (hex-encoded, zeroized) for persisting a newly generated dev/test key file.
    pub fn pkcs8_hex_for_file(&self) -> Result<Zeroizing<String>, CryptoError> {
        match &self.material {
            ReleaseKeyMaterial::Pkcs8(bytes) => Ok(Zeroizing::new(hex::encode(bytes.as_slice()))),
            ReleaseKeyMaterial::Seed(seed) => Ok(Zeroizing::new(hex::encode(seed.as_slice()))),
        }
    }

    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    pub fn key_fingerprint(&self) -> &str {
        &self.key_fingerprint
    }

    /// Sign arbitrary message bytes using Ed25519 and return 128 lowercase hex characters.
    pub fn sign_bytes(&self, message: &[u8]) -> Result<String, CryptoError> {
        let kp = match &self.material {
            ReleaseKeyMaterial::Pkcs8(bytes) => {
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(bytes.as_slice())
                    .map_err(|e| CryptoError::SigningError(e.to_string()))?
            }
            ReleaseKeyMaterial::Seed(seed) => Ed25519KeyPair::from_seed_unchecked(seed.as_slice())
                .map_err(|e| CryptoError::SigningError(e.to_string()))?,
        };
        let sig = kp.sign(message);
        Ok(hex::encode(sig.as_ref()))
    }
}

/// Convenience free function matching historical module API.
pub fn generate() -> Result<DeviceIdentity, CryptoError> {
    DeviceIdentity::generate()
}

/// Computes lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

mod zeroizing_bytes_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Zeroizing<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = Zeroizing::new(hex::encode(val.as_slice()));
        encoded.as_str().serialize(s)
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex_str = Zeroizing::new(String::deserialize(d)?);
        let bytes = hex::decode(hex_str.as_str()).map_err(serde::de::Error::custom)?;
        Ok(Zeroizing::new(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_generate_sign_and_verify_roundtrip() {
        let identity = DeviceIdentity::generate().expect("ed25519 keygen must succeed");
        assert_eq!(identity.public_key_hex.len(), 64);
        assert_eq!(identity.key_fingerprint.len(), 64);

        let device_id = "0195f2c0-0000-7000-8000-000000000001";
        let challenge_id = "0195f2c0-0000-7000-8000-000000000002";
        let nonce = "deadbeef0123456789";

        let sig = identity
            .sign_auth_challenge(device_id, challenge_id, nonce)
            .expect("signing must succeed");
        assert_eq!(sig.len(), 128);

        let canonical = format!("{AUTH_CHALLENGE_PREFIX}:{device_id}:{challenge_id}:{nonce}");
        assert!(DeviceIdentity::verify_signature(
            &identity.public_key_hex,
            canonical.as_bytes(),
            &sig
        )
        .unwrap());
        assert!(
            !DeviceIdentity::verify_signature(&identity.public_key_hex, b"tampered", &sig).unwrap()
        );
    }

    #[test]
    fn ed25519_json_roundtrip_preserves_signing_capability() {
        let id = DeviceIdentity::generate().unwrap();
        let json = serde_json::to_string(&id).unwrap();
        let restored: DeviceIdentity = serde_json::from_str(&json).unwrap();
        assert_eq!(id.public_key_hex, restored.public_key_hex);
        assert_eq!(id.key_fingerprint, restored.key_fingerprint);

        let sig = restored.sign_bytes(b"hello-veyonix").unwrap();
        assert!(
            DeviceIdentity::verify_signature(&restored.public_key_hex, b"hello-veyonix", &sig)
                .unwrap()
        );
    }

    #[test]
    fn rfc8032_section_7_1_ed25519_test_vectors() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let seed1_bytes =
            hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let seed1: [u8; 32] = seed1_bytes.try_into().unwrap();
        let key1 = ReleaseSigningKey::from_seed_bytes(&seed1).unwrap();
        assert_eq!(
            key1.public_key_hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        let sig1 = key1.sign_bytes(b"").unwrap();
        assert_eq!(
            sig1,
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(verify_ed25519_hex(key1.public_key_hex(), b"", &sig1).unwrap());

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let seed2_bytes =
            hex::decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap();
        let seed2: [u8; 32] = seed2_bytes.try_into().unwrap();
        let key2 = ReleaseSigningKey::from_seed_bytes(&seed2).unwrap();
        assert_eq!(
            key2.public_key_hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let sig2 = key2.sign_bytes(&[0x72]).unwrap();
        assert_eq!(
            sig2,
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        assert!(verify_ed25519_hex(key2.public_key_hex(), &[0x72], &sig2).unwrap());
        assert!(!verify_ed25519_hex(key2.public_key_hex(), &[0x73], &sig2).unwrap());

        // Debug redaction check
        let dbg = format!("{key1:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("9d61b19d"));
    }
}
