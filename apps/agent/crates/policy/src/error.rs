use thiserror::Error;

/// Errors produced by the policy crate.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Policy trust configuration is missing, empty, or contains malformed public keys.
    #[error("policy trust store unavailable: {0}")]
    TrustStoreUnavailable(String),

    /// Envelope formatVersion is not supported by this verifier.
    #[error("unsupported policy envelope format version: {0}")]
    UnsupportedEnvelopeVersion(u32),

    /// Envelope signingDomain does not match `VEYONIX-POLICY-ENVELOPE-V1`.
    #[error("invalid policy signing domain: {0}")]
    InvalidSigningDomain(String),

    /// Envelope signing key ID is not pinned in the trusted policy key store.
    #[error("untrusted policy signing key: {0}")]
    UntrustedSigningKey(String),

    /// Envelope signing key ID has been explicitly revoked.
    #[error("revoked policy signing key: {0}")]
    RevokedSigningKey(String),

    /// Signature encoding or length is malformed.
    #[error("malformed policy signature: {0}")]
    MalformedSignature(String),

    /// Cryptographic Ed25519 signature verification failed.
    #[error("invalid policy Ed25519 signature")]
    InvalidSignature,

    /// Raw JSON contained duplicate object keys.
    #[error("duplicate JSON field rejected: {0}")]
    DuplicateJsonField(String),

    /// Envelope structure is malformed or missing required fields.
    #[error("invalid policy envelope: {0}")]
    InvalidEnvelope(String),

    /// Configuration SHA-256 digest does not match signed `policyHash`.
    #[error("policy payload hash mismatch: expected {expected}, actual {actual}")]
    PayloadHashMismatch { expected: String, actual: String },

    /// Envelope organizationId, scope, or deviceId does not match this endpoint.
    #[error("policy audience mismatch: {0}")]
    AudienceMismatch(String),

    /// Envelope sequence is stale or conflicts with previously accepted state.
    #[error("policy replay detected: {0}")]
    ReplayDetected(String),

    /// Policy version decremented without valid signed rollback authorization.
    #[error("unauthorized policy rollback: {0}")]
    UnauthorizedRollback(String),

    /// No trust anchor keys provisioned to verify signed trust bundles (DEF-022/025).
    #[error("trust anchor unavailable: {0}")]
    TrustAnchorUnavailable(String),

    /// Trust bundle formatVersion is unsupported.
    #[error("unsupported trust bundle format version: {0}")]
    UnsupportedBundleVersion(u32),

    /// Trust bundle issuerKeyId is not a pinned trust anchor.
    #[error("untrusted trust bundle issuer anchor: {0}")]
    UntrustedTrustAnchor(String),

    /// Trust bundle issuerKeyId has been revoked.
    #[error("revoked trust bundle issuer anchor: {0}")]
    RevokedTrustAnchor(String),

    /// Trust anchor and operational policy signing keys must remain strictly disjoint.
    #[error("trust key role separation violation: {0}")]
    KeyRoleSeparationViolation(String),

    /// A trust bundle would leave zero active non-revoked trust anchors.
    #[error("trust bundle leaves zero active trust anchors: {0}")]
    NoActiveTrustAnchor(String),

    /// Incoming or cached trust bundle has a lower bundleVersion than persisted floor.
    #[error("trust bundle rollback detected: {0}")]
    BundleRollbackDetected(String),

    /// Conflicting trust bundle content observed at an already-accepted bundleVersion.
    #[error("trust bundle equivocation detected: {0}")]
    BundleEquivocation(String),

    /// Live trust bundle is expired beyond allowed clock-skew tolerance.
    #[error("trust bundle expired: {0}")]
    BundleExpired(String),

    /// Live trust bundle issuedAt is in the future beyond clock-skew tolerance.
    #[error("trust bundle not yet valid: {0}")]
    BundleNotYetValid(String),

    /// First-boot trust provisioning artifact is invalid, malformed, or unsafe.
    #[error("invalid trust provisioning artifact: {0}")]
    InvalidProvisioningArtifact(String),

    /// Trust anchors are already established; silent replacement is prohibited.
    #[error("trust already provisioned: {0}")]
    TrustAlreadyProvisioned(String),

    /// The incoming payload does not conform to the expected policy schema.
    #[error("invalid schema: {0}")]
    InvalidSchema(String),

    /// A policy compilation step failed.
    #[error("compilation failed: {0}")]
    CompilationFailed(String),

    /// A network or API synchronisation failure.
    #[error("sync failed: {0}")]
    SyncFailed(String),

    /// There is no previous version to roll back to.
    #[error("rollback failed: {0}")]
    RollbackFailed(String),

    /// A JSON serialisation / deserialisation error.
    #[error("serialization failed: {0}")]
    SerializationFailed(#[from] serde_json::Error),
}

impl PolicyError {
    /// Returns a redacted, stable machine-readable security event code
    /// safe for logs and telemetry (contains zero secrets or signatures).
    pub fn security_event_code(&self) -> &'static str {
        match self {
            Self::TrustStoreUnavailable(_) => "POLICY_TRUST_STORE_UNAVAILABLE",
            Self::UnsupportedEnvelopeVersion(_) => "POLICY_UNSUPPORTED_ENVELOPE_VERSION",
            Self::InvalidSigningDomain(_) => "POLICY_INVALID_SIGNING_DOMAIN",
            Self::UntrustedSigningKey(_) => "POLICY_UNTRUSTED_SIGNING_KEY",
            Self::RevokedSigningKey(_) => "POLICY_REVOKED_SIGNING_KEY",
            Self::MalformedSignature(_) => "POLICY_MALFORMED_SIGNATURE",
            Self::InvalidSignature => "POLICY_INVALID_SIGNATURE",
            Self::DuplicateJsonField(_) => "POLICY_DUPLICATE_JSON_FIELD",
            Self::InvalidEnvelope(_) => "POLICY_INVALID_ENVELOPE",
            Self::PayloadHashMismatch { .. } => "POLICY_PAYLOAD_HASH_MISMATCH",
            Self::AudienceMismatch(_) => "POLICY_AUDIENCE_MISMATCH",
            Self::ReplayDetected(_) => "POLICY_REPLAY_DETECTED",
            Self::UnauthorizedRollback(_) => "POLICY_UNAUTHORIZED_ROLLBACK",
            Self::TrustAnchorUnavailable(_) => "TRUST_ANCHOR_UNAVAILABLE",
            Self::UnsupportedBundleVersion(_) => "TRUST_BUNDLE_UNSUPPORTED_VERSION",
            Self::UntrustedTrustAnchor(_) => "TRUST_BUNDLE_UNTRUSTED_ANCHOR",
            Self::RevokedTrustAnchor(_) => "TRUST_BUNDLE_REVOKED_ANCHOR",
            Self::KeyRoleSeparationViolation(_) => "TRUST_KEY_ROLE_SEPARATION_VIOLATION",
            Self::NoActiveTrustAnchor(_) => "TRUST_NO_ACTIVE_ANCHOR",
            Self::BundleRollbackDetected(_) => "TRUST_BUNDLE_ROLLBACK_DETECTED",
            Self::BundleEquivocation(_) => "TRUST_BUNDLE_EQUIVOCATION",
            Self::BundleExpired(_) => "TRUST_BUNDLE_EXPIRED",
            Self::BundleNotYetValid(_) => "TRUST_BUNDLE_NOT_YET_VALID",
            Self::InvalidProvisioningArtifact(_) => "TRUST_PROVISIONING_INVALID",
            Self::TrustAlreadyProvisioned(_) => "TRUST_ALREADY_PROVISIONED",
            Self::InvalidSchema(_) => "POLICY_INVALID_SCHEMA",
            Self::CompilationFailed(_) => "POLICY_COMPILATION_FAILED",
            Self::SyncFailed(_) => "POLICY_SYNC_FAILED",
            Self::RollbackFailed(_) => "POLICY_ROLLBACK_FAILED",
            Self::SerializationFailed(_) => "POLICY_SERIALIZATION_FAILED",
        }
    }

    /// Returns true if this failure represents a cryptographic, trust, audience,
    /// replay, rollback, or envelope integrity violation (vs transient transport error).
    pub fn is_integrity_violation(&self) -> bool {
        !matches!(self, Self::SyncFailed(_) | Self::RollbackFailed(_))
    }
}
