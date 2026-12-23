//! Ed25519 device identity keypair generation and challenge signing via `ring`.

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
        let pub_bytes = hex::decode(public_key_hex)
            .map_err(|e| CryptoError::Serialisation(format!("invalid public key hex: {e}")))?;
        let sig_bytes = hex::decode(signature_hex)
            .map_err(|e| CryptoError::Serialisation(format!("invalid signature hex: {e}")))?;

        let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, pub_bytes);
        Ok(verifier.verify(message, &sig_bytes).is_ok())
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
        hex::encode(val.as_slice()).serialize(s)
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let hex_str = String::deserialize(d)?;
        let bytes = hex::decode(&hex_str).map_err(serde::de::Error::custom)?;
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
}
