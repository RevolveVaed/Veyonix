//! # veyonix-policy
//!
//! Policy management crate for the Veyonix native desktop agent.
//! Handles cryptographic signed policy envelope verification (`VEYONIX-POLICY-ENVELOPE-V1`),
//! policy synchronisation, replay/rollback protection, validation, compilation, and storage.

pub mod compiler;
pub mod envelope;
pub mod error;
pub mod models;
pub mod store;
pub mod sync;
pub mod trust_bundle;
pub mod validator;

pub use compiler::compile;
pub use envelope::{
    build_policy_signing_message, canonical_json_string, compute_policy_configuration_hash,
    reject_duplicate_json_keys, validate_key_id, verify_signed_policy_envelope,
    verify_signed_policy_envelope_json, PolicyAudience, PolicyEnvelopePayload, PolicyReplayState,
    PolicyRollbackAuthorization, PolicyScope, PolicySecurityEvent, PolicyTrustStore,
    SignedPolicyEnvelope, VerificationMode, VerifiedPolicyEnvelope, POLICY_ENVELOPE_DOMAIN_V1,
    POLICY_ENVELOPE_DOMAIN_V1_STR, POLICY_ENVELOPE_FORMAT_V1,
};
pub use error::PolicyError;
pub use models::{EffectivePolicy, StoredVersion};
pub use store::PolicyStore;
pub use sync::{PolicyFetchResult, PolicySyncOutcome, PolicySyncer};
pub use trust_bundle::{
    apply_first_boot_provisioning, build_trust_bundle_signing_message,
    recover_trust_anchor_out_of_band, verify_signed_trust_bundle_json, ProvisioningOutcome,
    SignedTrustBundleEnvelope, TrustAnchorState, TrustBundleAudience, TrustBundleFetchResult,
    TrustBundlePayload, TrustBundleScope, TrustBundleSyncer, TrustFreshnessState, TrustKeyEntry,
    TrustKeyLifecycleStatus, TrustPostureSummary, TrustProvisioningArtifact,
    TrustVerificationClock, TrustVerificationOptions, VerifiedTrustBundle,
    DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, RFC8032_TEST_PUBLIC_KEYS, TRUST_BUNDLE_DOMAIN_V1,
    TRUST_BUNDLE_DOMAIN_V1_STR, TRUST_BUNDLE_FORMAT_V1, TRUST_PROVISIONING_ARTIFACT_V1,
};
pub use validator::validate;
