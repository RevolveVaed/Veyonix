//! Signed Trust Bundle Verification, Trust-Root Continuity, Offline Clock Semantics,
//! and First-Boot Trust Provisioning (`VEYONIX-TRUST-BUNDLE-V1` / `VEYONIX-TRUST-PROVISIONING-V1`).
//!
//! Mission: `VEYONIX-T0M.9` (DEF-022, DEF-024, DEF-025).
//!
//! Security invariants:
//! 1. **Trust Anchor vs Policy Signing Key Separation**: Only provisioned Trust Anchors
//!    may issue signed trust bundles; ordinary policy signing keys are NEVER trusted as
//!    bundle issuers, and key IDs / public key material must remain strictly disjoint.
//! 2. **Verify-Before-Parse**: Outer JSON is scanned for duplicate keys and checked for
//!    supported `formatVersion`, `signingDomain`, and non-revoked Trust Anchor `issuerKeyId`.
//!    The Ed25519 signature over raw UTF-8 `envelope.payload` bytes is verified BEFORE
//!    parsing `TrustBundlePayload`.
//! 3. **Clock-Independent Anti-Rollback (DEF-024)**: `bundleVersion` monotonicity is
//!    enforced strictly from durable local state regardless of wall-clock skew or rollback.
//!    Offline boot restore preserves stale-but-authentic Last-Known-Good trust state with
//!    explicit warning telemetry instead of breaking multi-week offline protection.
//! 4. **Safe First-Boot Provisioning (DEF-025)**: Empty trust stores fail closed; initial
//!    trust anchors enter only through validated provisioning artifacts and cannot be
//!    silently replaced once established.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use veyonix_crypto::{sha256_hex, verify_ed25519_hex};

use crate::envelope::{
    reject_duplicate_json_keys, validate_key_id, PolicyTrustStore, VerificationMode,
};
use crate::error::PolicyError;

/// Explicit domain separator for signed trust bundles (23 ASCII bytes).
pub const TRUST_BUNDLE_DOMAIN_V1: &[u8] = b"VEYONIX-TRUST-BUNDLE-V1";
pub const TRUST_BUNDLE_DOMAIN_V1_STR: &str = "VEYONIX-TRUST-BUNDLE-V1";
pub const TRUST_BUNDLE_FORMAT_V1: u32 = 1;
pub const TRUST_PROVISIONING_ARTIFACT_V1: &str = "VEYONIX-TRUST-PROVISIONING-V1";
pub const DEFAULT_CLOCK_SKEW_TOLERANCE_SECS: u64 = 300;
/// Well-known RFC 8032 Section 7.1 public keys blocked in production unless explicitly allowed (T0M10-AUD-001).
pub const RFC8032_TEST_PUBLIC_KEYS: &[&str] = &[
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
];

fn is_test_or_dev_key_id(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    lower.starts_with("test-")
        || lower.contains("-test-")
        || lower.ends_with("-test")
        || lower.starts_with("dev-")
        || lower.contains("-dev-")
        || lower.ends_with("-dev")
}

fn is_rfc8032_test_public_key(pub_hex: &str) -> bool {
    let lower = pub_hex.trim().to_ascii_lowercase();
    RFC8032_TEST_PUBLIC_KEYS.contains(&lower.as_str())
}
const TRUST_HTTP_TIMEOUT_SECS: u64 = 30;
const TRUST_HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
const MAX_TRUST_BODY_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustBundleScope {
    Organization,
    Global,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustKeyLifecycleStatus {
    Active,
    Next,
    Retired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustKeyEntry {
    pub key_id: String,
    pub public_key_hex: String,
    pub status: TrustKeyLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustBundlePayload {
    pub bundle_id: String,
    pub bundle_version: u64,
    pub scope: TrustBundleScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    pub issued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub root_anchors: Vec<TrustKeyEntry>,
    pub revoked_root_key_ids: Vec<String>,
    pub policy_signing_keys: Vec<TrustKeyEntry>,
    pub revoked_policy_key_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedTrustBundleEnvelope {
    pub format_version: u32,
    pub signing_domain: String,
    pub issuer_key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustProvisioningArtifact {
    pub format_version: u32,
    pub artifact_type: String,
    pub provisioning_id: String,
    pub provisioning_version: u64,
    pub organization_id: String,
    pub trust_anchors: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_trust_bundle: Option<SignedTrustBundleEnvelope>,
    pub created_at: String,
}

/// Durable local trust state persisted inside AES-256-GCM / DPAPI-protected storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustAnchorState {
    pub provisioning_id: Option<String>,
    pub provisioning_version: u64,
    pub provisioned_at: Option<String>,
    pub organization_id: Option<String>,
    pub trust_anchors: HashMap<String, String>,
    #[serde(default)]
    pub revoked_root_key_ids: HashSet<String>,
    pub active_bundle_version: u64,
    pub active_bundle_id: Option<String>,
    pub active_bundle_sha256: Option<String>,
    pub active_bundle_raw_json: Option<String>,
    pub active_bundle_expires_at: Option<String>,
    #[serde(default)]
    pub policy_signing_keys: HashMap<String, TrustKeyEntry>,
    #[serde(default)]
    pub revoked_policy_key_ids: HashSet<String>,
    pub highest_observed_issued_at: Option<String>,
    #[serde(default)]
    pub last_synced_at: Option<String>,
}

/// Explicit revocation & freshness posture classification (DEF-030).
/// Distinguishes authentic-but-stale LKG trust state from invalid, revoked, unavailable,
/// or explicitly expired-by-org-policy state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustFreshnessState {
    Fresh,
    AuthenticStale,
    ExpiredByPolicy,
    Invalid,
    Revoked,
    Unavailable,
    Unprovisioned,
}

impl TrustFreshnessState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fresh => "FRESH",
            Self::AuthenticStale => "AUTHENTIC_STALE",
            Self::ExpiredByPolicy => "EXPIRED_BY_POLICY",
            Self::Invalid => "INVALID",
            Self::Revoked => "REVOKED",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unprovisioned => "UNPROVISIONED",
        }
    }
}

/// Redacted trust-bundle freshness & offline revocation summary (DEF-030).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustPostureSummary {
    pub bundle_version: u64,
    pub last_synced_at: Option<String>,
    pub active_bundle_expires_at: Option<String>,
    pub freshness_state: TrustFreshnessState,
    pub stale_for_secs: u64,
    pub clock_rollback_suspected: bool,
    pub revoked_key_count: u32,
}

impl TrustAnchorState {
    pub fn from_anchors(
        trust_anchors: HashMap<String, String>,
        revoked_root_key_ids: HashSet<String>,
    ) -> Self {
        Self {
            trust_anchors,
            revoked_root_key_ids,
            ..Self::default()
        }
    }

    /// Derives the operational `PolicyTrustStore` used to verify `VEYONIX-POLICY-ENVELOPE-V1`.
    /// Revoked key IDs strictly override active keys.
    pub fn derive_policy_trust_store(
        &self,
        static_trusted_keys: &HashMap<String, String>,
        static_revoked_key_ids: &[String],
    ) -> PolicyTrustStore {
        let mut trusted_keys = HashMap::new();
        let mut revoked_key_ids: HashSet<String> = self.revoked_policy_key_ids.clone();

        for r in static_revoked_key_ids {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                revoked_key_ids.insert(trimmed.to_string());
            }
        }

        // Static config keys are honored only if not revoked AND not overridden by a newer
        // trust bundle revocation.
        for (kid, pub_hex) in static_trusted_keys {
            if !revoked_key_ids.contains(kid) {
                trusted_keys.insert(kid.clone(), pub_hex.trim().to_ascii_lowercase());
            }
        }

        // Dynamic bundle policy signing keys (takes precedence when a trust bundle is active)
        for (kid, entry) in &self.policy_signing_keys {
            if entry.status == TrustKeyLifecycleStatus::Revoked {
                revoked_key_ids.insert(kid.clone());
                trusted_keys.remove(kid);
                continue;
            }
            if !revoked_key_ids.contains(kid)
                && matches!(
                    entry.status,
                    TrustKeyLifecycleStatus::Active | TrustKeyLifecycleStatus::Next
                )
            {
                trusted_keys.insert(kid.clone(), entry.public_key_hex.to_ascii_lowercase());
            } else {
                // RETIRED keys are removed from active verification set
                trusted_keys.remove(kid);
            }
        }

        PolicyTrustStore::new(trusted_keys, revoked_key_ids)
    }

    pub fn has_trust_anchors(&self) -> bool {
        self.trust_anchors
            .keys()
            .any(|k| !self.revoked_root_key_ids.contains(k))
    }

    /// Evaluates the current trust-bundle freshness state without mutating state (DEF-030).
    pub fn evaluate_freshness(
        &self,
        now_opt: Option<DateTime<Utc>>,
        skew_secs: u64,
        max_staleness_secs: Option<u64>,
        enforce_expiry: bool,
    ) -> TrustPostureSummary {
        let revoked_key_count =
            (self.revoked_policy_key_ids.len() + self.revoked_root_key_ids.len()) as u32;
        if !self.has_trust_anchors() {
            return TrustPostureSummary {
                bundle_version: self.active_bundle_version,
                last_synced_at: self.last_synced_at.clone(),
                active_bundle_expires_at: self.active_bundle_expires_at.clone(),
                freshness_state: TrustFreshnessState::Unprovisioned,
                stale_for_secs: 0,
                clock_rollback_suspected: false,
                revoked_key_count,
            };
        }
        if self.active_bundle_version == 0 || self.active_bundle_raw_json.is_none() {
            return TrustPostureSummary {
                bundle_version: self.active_bundle_version,
                last_synced_at: self.last_synced_at.clone(),
                active_bundle_expires_at: self.active_bundle_expires_at.clone(),
                freshness_state: TrustFreshnessState::Unavailable,
                stale_for_secs: 0,
                clock_rollback_suspected: false,
                revoked_key_count,
            };
        }

        let skew = chrono::Duration::seconds(skew_secs as i64);
        let mut clock_rollback_suspected = false;
        let mut stale_for_secs = 0u64;
        let mut freshness_state = TrustFreshnessState::Fresh;

        match now_opt {
            None => {
                clock_rollback_suspected = true;
                freshness_state = TrustFreshnessState::AuthenticStale;
            }
            Some(now) => {
                if now < min_plausible_utc() {
                    clock_rollback_suspected = true;
                } else if let Some(ref high_raw) = self.highest_observed_issued_at {
                    if let Ok(high_dt) = DateTime::parse_from_rfc3339(high_raw) {
                        if now + skew < high_dt.with_timezone(&Utc) {
                            clock_rollback_suspected = true;
                        }
                    }
                }
                if let Some(ref exp_raw) = self.active_bundle_expires_at {
                    if let Ok(exp_dt) = DateTime::parse_from_rfc3339(exp_raw) {
                        let exp_utc = exp_dt.with_timezone(&Utc);
                        if now - skew > exp_utc {
                            stale_for_secs = (now - exp_utc).num_seconds().max(0) as u64;
                            if enforce_expiry
                                && max_staleness_secs.is_some_and(|limit| stale_for_secs > limit)
                            {
                                freshness_state = TrustFreshnessState::ExpiredByPolicy;
                            } else {
                                freshness_state = TrustFreshnessState::AuthenticStale;
                            }
                        }
                    }
                }
            }
        }

        TrustPostureSummary {
            bundle_version: self.active_bundle_version,
            last_synced_at: self.last_synced_at.clone(),
            active_bundle_expires_at: self.active_bundle_expires_at.clone(),
            freshness_state,
            stale_for_secs,
            clock_rollback_suspected,
            revoked_key_count,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TrustBundleAudience<'a> {
    pub expected_organization_id: &'a str,
}

/// Injectable wall-clock abstraction for deterministic clock skew, rollback, and
/// missing-clock testing (DEF-024).
#[derive(Debug, Clone, Copy)]
pub enum TrustVerificationClock {
    SystemUtc,
    Fixed(DateTime<Utc>),
    Unavailable,
}

impl TrustVerificationClock {
    pub fn now(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::SystemUtc => Some(Utc::now()),
            Self::Fixed(dt) => Some(*dt),
            Self::Unavailable => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TrustVerificationOptions {
    pub clock: TrustVerificationClock,
    pub clock_skew_tolerance_secs: u64,
    /// When false (default), rejects RFC 8032 / dev/test keys fail-closed (T0M10-AUD-001).
    pub allow_test_keys: bool,
    /// Optional org-configured maximum staleness window in seconds after `expiresAt` (DEF-030).
    pub max_offline_staleness_secs: Option<u64>,
    /// When true AND `max_offline_staleness_secs` is exceeded, offline boot rejects stale bundles.
    pub enforce_configured_expiry: bool,
}

impl Default for TrustVerificationOptions {
    fn default() -> Self {
        Self {
            clock: TrustVerificationClock::SystemUtc,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            allow_test_keys: false,
            max_offline_staleness_secs: None,
            enforce_configured_expiry: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedTrustBundle {
    pub issuer_key_id: String,
    pub envelope: SignedTrustBundleEnvelope,
    pub payload: TrustBundlePayload,
    pub payload_sha256: String,
    pub is_idempotent_redelivery: bool,
    pub stale_offline_grace: bool,
    pub clock_rollback_suspected: bool,
    pub next_trust_state: TrustAnchorState,
    pub derived_policy_trust_store: PolicyTrustStore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvisioningOutcome {
    Provisioned {
        provisioning_id: String,
        provisioning_version: u64,
        anchor_count: usize,
        applied_initial_bundle_version: Option<u64>,
    },
    AlreadyProvisionedIdentical {
        provisioning_id: String,
        provisioning_version: u64,
    },
}

fn validate_pub_key_hex(pub_hex: &str, label: &str) -> Result<String, PolicyError> {
    let trimmed = pub_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PolicyError::InvalidSchema(format!(
            "{label} must be 64 hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn min_plausible_utc() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0)
        .single()
        .expect("valid static 2025 UTC epoch")
}

/// Constructs the exact domain-separated, length-prefixed Ed25519 signing message:
///
/// ```text
/// "VEYONIX-TRUST-BUNDLE-V1" (23 ASCII bytes)
/// || format_version (u32 big-endian)
/// || len(issuer_key_id) (u32 big-endian) || issuer_key_id UTF-8 bytes
/// || len(payload)       (u32 big-endian) || payload UTF-8 bytes
/// ```
pub fn build_trust_bundle_signing_message(
    format_version: u32,
    issuer_key_id: &str,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, PolicyError> {
    validate_key_id(issuer_key_id)?;
    let key_len = u32::try_from(issuer_key_id.len())
        .map_err(|_| PolicyError::InvalidEnvelope("issuerKeyId exceeds u32 length".to_string()))?;
    let payload_len = u32::try_from(payload_bytes.len())
        .map_err(|_| PolicyError::InvalidEnvelope("payload exceeds u32 length".to_string()))?;

    let mut msg = Vec::with_capacity(
        TRUST_BUNDLE_DOMAIN_V1.len() + 4 + 4 + issuer_key_id.len() + 4 + payload_bytes.len(),
    );
    msg.extend_from_slice(TRUST_BUNDLE_DOMAIN_V1);
    msg.extend_from_slice(&format_version.to_be_bytes());
    msg.extend_from_slice(&key_len.to_be_bytes());
    msg.extend_from_slice(issuer_key_id.as_bytes());
    msg.extend_from_slice(&payload_len.to_be_bytes());
    msg.extend_from_slice(payload_bytes);
    Ok(msg)
}

fn validate_key_entry(entry: &TrustKeyEntry, label: &str) -> Result<(), PolicyError> {
    validate_key_id(&entry.key_id)?;
    let _ = validate_pub_key_hex(&entry.public_key_hex, &format!("{label}.publicKeyHex"))?;

    let not_before_dt = match entry.not_before.as_deref() {
        Some(raw) => Some(DateTime::parse_from_rfc3339(raw).map_err(|e| {
            PolicyError::InvalidSchema(format!("invalid {label}.notBefore RFC 3339 timestamp: {e}"))
        })?),
        None => None,
    };
    let not_after_dt = match entry.not_after.as_deref() {
        Some(raw) => Some(DateTime::parse_from_rfc3339(raw).map_err(|e| {
            PolicyError::InvalidSchema(format!("invalid {label}.notAfter RFC 3339 timestamp: {e}"))
        })?),
        None => None,
    };
    if let (Some(nb), Some(na)) = (not_before_dt, not_after_dt) {
        if na <= nb {
            return Err(PolicyError::InvalidSchema(format!(
                "{label}.notAfter must be strictly later than notBefore"
            )));
        }
    }
    if let Some(raw) = entry.revoked_at.as_deref() {
        DateTime::parse_from_rfc3339(raw).map_err(|e| {
            PolicyError::InvalidSchema(format!("invalid {label}.revokedAt RFC 3339 timestamp: {e}"))
        })?;
    }
    if let Some(ref reason) = entry.revocation_reason {
        if reason.len() > 500 {
            return Err(PolicyError::InvalidSchema(format!(
                "{label}.revocationReason exceeds 500 characters"
            )));
        }
    }
    Ok(())
}

fn validate_bundle_payload(payload: &TrustBundlePayload) -> Result<(), PolicyError> {
    if payload.bundle_id.trim().is_empty() || payload.bundle_id.len() > 128 {
        return Err(PolicyError::InvalidSchema(
            "bundleId must be a non-empty string (<= 128 chars)".to_string(),
        ));
    }
    if payload.bundle_version < 1 {
        return Err(PolicyError::InvalidSchema(
            "bundleVersion must be >= 1".to_string(),
        ));
    }

    match payload.scope {
        TrustBundleScope::Organization => {
            let org = payload
                .organization_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("");
            if org.is_empty() || org.len() > 128 {
                return Err(PolicyError::AudienceMismatch(
                    "ORGANIZATION-scoped trust bundle requires non-empty organizationId"
                        .to_string(),
                ));
            }
        }
        TrustBundleScope::Global => {
            if payload.organization_id.is_some() {
                return Err(PolicyError::AudienceMismatch(
                    "GLOBAL-scoped trust bundle must not specify organizationId".to_string(),
                ));
            }
        }
    }

    let issued_dt = DateTime::parse_from_rfc3339(&payload.issued_at).map_err(|e| {
        PolicyError::InvalidSchema(format!("invalid trust bundle issuedAt RFC 3339: {e}"))
    })?;
    if let Some(ref exp_raw) = payload.expires_at {
        let exp_dt = DateTime::parse_from_rfc3339(exp_raw).map_err(|e| {
            PolicyError::InvalidSchema(format!("invalid trust bundle expiresAt RFC 3339: {e}"))
        })?;
        if exp_dt <= issued_dt {
            return Err(PolicyError::InvalidSchema(
                "trust bundle expiresAt must be strictly later than issuedAt".to_string(),
            ));
        }
    }

    if payload.root_anchors.is_empty() {
        return Err(PolicyError::NoActiveTrustAnchor(
            "trust bundle must declare at least one root anchor".to_string(),
        ));
    }

    let mut root_ids = HashSet::new();
    let mut root_pubs = HashSet::new();
    for entry in &payload.root_anchors {
        validate_key_entry(entry, "rootAnchors")?;
        if !root_ids.insert(entry.key_id.clone()) {
            return Err(PolicyError::InvalidSchema(format!(
                "duplicate root anchor keyId '{}'",
                entry.key_id
            )));
        }
        root_pubs.insert(entry.public_key_hex.to_ascii_lowercase());
    }

    let mut revoked_roots = HashSet::new();
    for rid in &payload.revoked_root_key_ids {
        validate_key_id(rid)?;
        revoked_roots.insert(rid.clone());
    }

    let mut policy_ids = HashSet::new();
    for entry in &payload.policy_signing_keys {
        validate_key_entry(entry, "policySigningKeys")?;
        if !policy_ids.insert(entry.key_id.clone()) {
            return Err(PolicyError::InvalidSchema(format!(
                "duplicate policy signing keyId '{}'",
                entry.key_id
            )));
        }
        if root_ids.contains(&entry.key_id)
            || root_pubs.contains(&entry.public_key_hex.to_ascii_lowercase())
        {
            return Err(PolicyError::KeyRoleSeparationViolation(format!(
                "key '{}' violates strict separation between trust anchors and policy signing keys",
                entry.key_id
            )));
        }
    }

    for pid in &payload.revoked_policy_key_ids {
        validate_key_id(pid)?;
    }

    let active_roots = payload
        .root_anchors
        .iter()
        .filter(|r| {
            r.status == TrustKeyLifecycleStatus::Active && !revoked_roots.contains(&r.key_id)
        })
        .count();
    if active_roots == 0 {
        return Err(PolicyError::NoActiveTrustAnchor(
            "trust bundle would leave zero active non-revoked trust anchors".to_string(),
        ));
    }

    Ok(())
}

/// Full 10-step verify-before-parse verification of a signed `VEYONIX-TRUST-BUNDLE-V1` JSON envelope.
pub fn verify_signed_trust_bundle_json(
    raw_envelope_json: &str,
    current_state: &TrustAnchorState,
    audience: &TrustBundleAudience<'_>,
    mode: VerificationMode,
    options: TrustVerificationOptions,
) -> Result<VerifiedTrustBundle, PolicyError> {
    // Step 1: Strict duplicate-key scan & outer envelope decode
    reject_duplicate_json_keys(raw_envelope_json)?;
    let envelope: SignedTrustBundleEnvelope = serde_json::from_str(raw_envelope_json)
        .map_err(|e| PolicyError::InvalidEnvelope(format!("malformed trust bundle JSON: {e}")))?;

    // Step 2: Version & explicit signing domain
    if envelope.format_version != TRUST_BUNDLE_FORMAT_V1 {
        return Err(PolicyError::UnsupportedBundleVersion(
            envelope.format_version,
        ));
    }
    if envelope.signing_domain != TRUST_BUNDLE_DOMAIN_V1_STR {
        return Err(PolicyError::InvalidSigningDomain(
            envelope.signing_domain.clone(),
        ));
    }
    if envelope.payload.is_empty() {
        return Err(PolicyError::InvalidEnvelope(
            "trust bundle payload must not be empty".to_string(),
        ));
    }
    validate_key_id(&envelope.issuer_key_id)?;

    // Step 3: Resolve issuer strictly against established Trust Anchors
    if current_state.trust_anchors.is_empty() {
        return Err(PolicyError::TrustAnchorUnavailable(
            "no provisioned trust anchors available".to_string(),
        ));
    }
    if current_state
        .revoked_root_key_ids
        .contains(&envelope.issuer_key_id)
    {
        return Err(PolicyError::RevokedTrustAnchor(
            envelope.issuer_key_id.clone(),
        ));
    }
    let anchor_pub_hex = current_state
        .trust_anchors
        .get(&envelope.issuer_key_id)
        .ok_or_else(|| PolicyError::UntrustedTrustAnchor(envelope.issuer_key_id.clone()))?;
    let normalized_anchor_pub = validate_pub_key_hex(anchor_pub_hex, "trust_anchor")?;
    if !options.allow_test_keys
        && (is_test_or_dev_key_id(&envelope.issuer_key_id)
            || is_rfc8032_test_public_key(&normalized_anchor_pub))
    {
        return Err(PolicyError::InvalidEnvelope(format!(
            "refusing to verify trust bundle signed by development or RFC 8032 test anchor '{}'",
            envelope.issuer_key_id
        )));
    }

    // Step 4: Verify Ed25519 signature over raw UTF-8 payload bytes BEFORE parsing payload
    let sig_trimmed = envelope.signature.trim();
    if sig_trimmed.len() != 128 || !sig_trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PolicyError::MalformedSignature(format!(
            "expected 128 hex characters, got length {}",
            sig_trimmed.len()
        )));
    }
    let signing_message = build_trust_bundle_signing_message(
        envelope.format_version,
        &envelope.issuer_key_id,
        envelope.payload.as_bytes(),
    )?;
    let sig_ok = verify_ed25519_hex(&normalized_anchor_pub, &signing_message, sig_trimmed)
        .map_err(|e| PolicyError::MalformedSignature(e.to_string()))?;
    if !sig_ok {
        return Err(PolicyError::InvalidSignature);
    }

    // Step 5 & 6: Parse inner payload ONLY after signature verified
    reject_duplicate_json_keys(&envelope.payload)?;
    let payload: TrustBundlePayload = serde_json::from_str(&envelope.payload)
        .map_err(|e| PolicyError::InvalidSchema(format!("malformed trust bundle payload: {e}")))?;
    validate_bundle_payload(&payload)?;
    if !options.allow_test_keys {
        for r in &payload.root_anchors {
            if is_test_or_dev_key_id(&r.key_id) || is_rfc8032_test_public_key(&r.public_key_hex) {
                return Err(PolicyError::InvalidEnvelope(format!(
                    "refusing trust bundle containing development or RFC 8032 test root anchor '{}'",
                    r.key_id
                )));
            }
        }
        for pk in &payload.policy_signing_keys {
            if is_test_or_dev_key_id(&pk.key_id) || is_rfc8032_test_public_key(&pk.public_key_hex) {
                return Err(PolicyError::InvalidEnvelope(format!(
                    "refusing trust bundle containing development or RFC 8032 test policy key '{}'",
                    pk.key_id
                )));
            }
        }
    }
    let payload_sha256 = sha256_hex(envelope.payload.as_bytes());

    // Step 7: Audience verification
    if payload.scope == TrustBundleScope::Organization
        && payload.organization_id.as_deref() != Some(audience.expected_organization_id)
    {
        return Err(PolicyError::AudienceMismatch(format!(
            "trust bundle organizationId '{:?}' does not match enrolled organization",
            payload.organization_id
        )));
    }

    // Step 8: Clock-independent monotonic anti-rollback
    let mut is_idempotent_redelivery = false;
    match mode {
        VerificationMode::OfflineBootRestore => {
            if current_state.active_bundle_version > 0 {
                if payload.bundle_version < current_state.active_bundle_version {
                    return Err(PolicyError::BundleRollbackDetected(format!(
                        "cached trust bundle version {} < persisted floor {}",
                        payload.bundle_version, current_state.active_bundle_version
                    )));
                }
                if payload.bundle_version != current_state.active_bundle_version
                    || current_state
                        .active_bundle_id
                        .as_deref()
                        .is_some_and(|id| id != payload.bundle_id)
                    || current_state
                        .active_bundle_sha256
                        .as_deref()
                        .is_some_and(|h| !h.eq_ignore_ascii_case(&payload_sha256))
                {
                    return Err(PolicyError::BundleEquivocation(
                        "cached trust bundle does not match persisted monotonic state".to_string(),
                    ));
                }
            }
        }
        VerificationMode::LiveSync => {
            if current_state.active_bundle_version > 0 {
                if payload.bundle_version < current_state.active_bundle_version {
                    return Err(PolicyError::BundleRollbackDetected(format!(
                        "stale trust bundle version {} rejected (last accepted: {})",
                        payload.bundle_version, current_state.active_bundle_version
                    )));
                }
                if payload.bundle_version == current_state.active_bundle_version {
                    if current_state.active_bundle_id.as_deref() == Some(&payload.bundle_id)
                        && current_state
                            .active_bundle_sha256
                            .as_deref()
                            .is_some_and(|h| h.eq_ignore_ascii_case(&payload_sha256))
                    {
                        is_idempotent_redelivery = true;
                    } else {
                        return Err(PolicyError::BundleEquivocation(format!(
                            "conflicting trust bundle content at bundleVersion {}",
                            payload.bundle_version
                        )));
                    }
                }
            }
        }
    }

    // Step 9: Explicit offline & clock semantics (DEF-024)
    let skew = chrono::Duration::seconds(options.clock_skew_tolerance_secs as i64);
    let now_opt = options.clock.now();
    let issued_dt = DateTime::parse_from_rfc3339(&payload.issued_at)
        .expect("validated above")
        .with_timezone(&Utc);
    let expires_dt = payload.expires_at.as_deref().map(|raw| {
        DateTime::parse_from_rfc3339(raw)
            .expect("validated above")
            .with_timezone(&Utc)
    });

    let mut clock_rollback_suspected = false;
    let mut stale_offline_grace = false;

    match now_opt {
        None => {
            clock_rollback_suspected = true;
        }
        Some(now) => {
            if now < min_plausible_utc() {
                clock_rollback_suspected = true;
            } else if let Some(ref high_raw) = current_state.highest_observed_issued_at {
                if let Ok(high_dt) = DateTime::parse_from_rfc3339(high_raw) {
                    if now + skew < high_dt.with_timezone(&Utc) {
                        clock_rollback_suspected = true;
                    }
                }
            }
        }
    }

    match mode {
        VerificationMode::LiveSync => {
            if let Some(now) = now_opt {
                if !clock_rollback_suspected && issued_dt > now + skew {
                    return Err(PolicyError::BundleNotYetValid(format!(
                        "trust bundle issuedAt '{}' is ahead of system clock beyond tolerance",
                        payload.issued_at
                    )));
                }
                if let Some(exp) = expires_dt {
                    if now - skew > exp {
                        return Err(PolicyError::BundleExpired(format!(
                            "live trust bundle expired at '{}'",
                            payload.expires_at.as_deref().unwrap_or("")
                        )));
                    }
                }
            }
        }
        VerificationMode::OfflineBootRestore => {
            if let (Some(now), Some(exp)) = (now_opt, expires_dt) {
                if now - skew > exp {
                    stale_offline_grace = true;
                    if options.enforce_configured_expiry {
                        if let Some(limit_secs) = options.max_offline_staleness_secs {
                            let stale_secs = (now - exp).num_seconds().max(0) as u64;
                            if stale_secs > limit_secs {
                                return Err(PolicyError::BundleExpired(format!(
                                    "cached trust bundle exceeded configured organization staleness limit ({stale_secs}s > {limit_secs}s)"
                                )));
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 10: Atomic next TrustAnchorState calculation
    let mut next_revoked_roots = current_state.revoked_root_key_ids.clone();
    for rid in &payload.revoked_root_key_ids {
        next_revoked_roots.insert(rid.clone());
    }

    let mut next_anchors = HashMap::new();
    for r in &payload.root_anchors {
        if r.status == TrustKeyLifecycleStatus::Revoked {
            next_revoked_roots.insert(r.key_id.clone());
            continue;
        }
        if !next_revoked_roots.contains(&r.key_id)
            && matches!(
                r.status,
                TrustKeyLifecycleStatus::Active | TrustKeyLifecycleStatus::Next
            )
        {
            next_anchors.insert(r.key_id.clone(), r.public_key_hex.to_ascii_lowercase());
        }
    }
    if next_anchors.is_empty() {
        return Err(PolicyError::NoActiveTrustAnchor(
            "resulting trust state would contain zero active non-revoked trust anchors".to_string(),
        ));
    }

    let mut next_revoked_policy = current_state.revoked_policy_key_ids.clone();
    for pid in &payload.revoked_policy_key_ids {
        next_revoked_policy.insert(pid.clone());
    }
    let mut next_policy_keys = HashMap::new();
    for pk in &payload.policy_signing_keys {
        let mut normalized = pk.clone();
        normalized.public_key_hex = pk.public_key_hex.to_ascii_lowercase();
        if normalized.status == TrustKeyLifecycleStatus::Revoked {
            next_revoked_policy.insert(normalized.key_id.clone());
        }
        next_policy_keys.insert(normalized.key_id.clone(), normalized);
    }

    let next_high_water = match current_state.highest_observed_issued_at.as_deref() {
        Some(prev_raw) => match DateTime::parse_from_rfc3339(prev_raw) {
            Ok(prev_dt) if prev_dt.with_timezone(&Utc) >= issued_dt => Some(prev_raw.to_string()),
            _ => Some(payload.issued_at.clone()),
        },
        None => Some(payload.issued_at.clone()),
    };

    let next_trust_state = TrustAnchorState {
        provisioning_id: current_state.provisioning_id.clone(),
        provisioning_version: current_state.provisioning_version,
        provisioned_at: current_state.provisioned_at.clone(),
        organization_id: payload
            .organization_id
            .clone()
            .or_else(|| current_state.organization_id.clone()),
        trust_anchors: next_anchors,
        revoked_root_key_ids: next_revoked_roots,
        active_bundle_version: payload.bundle_version,
        active_bundle_id: Some(payload.bundle_id.clone()),
        active_bundle_sha256: Some(payload_sha256.clone()),
        active_bundle_raw_json: Some(raw_envelope_json.to_string()),
        active_bundle_expires_at: payload.expires_at.clone(),
        policy_signing_keys: next_policy_keys,
        revoked_policy_key_ids: next_revoked_policy,
        highest_observed_issued_at: next_high_water,
        last_synced_at: match mode {
            VerificationMode::LiveSync => Some(now_opt.unwrap_or_else(Utc::now).to_rfc3339()),
            VerificationMode::OfflineBootRestore => current_state.last_synced_at.clone(),
        },
    };

    let derived_policy_trust_store =
        next_trust_state.derive_policy_trust_store(&HashMap::new(), &[]);

    Ok(VerifiedTrustBundle {
        issuer_key_id: envelope.issuer_key_id.clone(),
        envelope,
        payload,
        payload_sha256,
        is_idempotent_redelivery,
        stale_offline_grace,
        clock_rollback_suspected,
        next_trust_state,
        derived_policy_trust_store,
    })
}

fn parse_and_validate_provisioning_artifact(
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    allow_test_keys: bool,
) -> Result<TrustProvisioningArtifact, PolicyError> {
    if raw_artifact_json.contains("PRIVATE KEY") {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "provisioning artifact must NEVER contain private key material".to_string(),
        ));
    }

    reject_duplicate_json_keys(raw_artifact_json)?;
    let mut artifact: TrustProvisioningArtifact =
        serde_json::from_str(raw_artifact_json).map_err(|e| {
            PolicyError::InvalidProvisioningArtifact(format!(
                "malformed provisioning artifact JSON: {e}"
            ))
        })?;

    if artifact.format_version != 1 {
        return Err(PolicyError::InvalidProvisioningArtifact(format!(
            "unsupported provisioning formatVersion {}",
            artifact.format_version
        )));
    }
    if artifact.artifact_type != TRUST_PROVISIONING_ARTIFACT_V1 {
        return Err(PolicyError::InvalidProvisioningArtifact(format!(
            "invalid artifactType '{}'",
            artifact.artifact_type
        )));
    }
    if artifact.provisioning_id.trim().is_empty() || artifact.provisioning_id.len() > 128 {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "provisioningId must be a non-empty string (<= 128 chars)".to_string(),
        ));
    }
    if artifact.provisioning_version < 1 {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "provisioningVersion must be >= 1".to_string(),
        ));
    }
    if artifact.organization_id.trim().is_empty() || artifact.organization_id.len() > 128 {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "organizationId must be a non-empty string".to_string(),
        ));
    }
    if let Some(expected_org) = expected_organization_id {
        if artifact.organization_id != expected_org {
            return Err(PolicyError::AudienceMismatch(format!(
                "provisioning artifact organizationId '{}' does not match enrolled organization",
                artifact.organization_id
            )));
        }
    }
    DateTime::parse_from_rfc3339(&artifact.created_at).map_err(|e| {
        PolicyError::InvalidProvisioningArtifact(format!("invalid createdAt RFC 3339: {e}"))
    })?;

    if artifact.trust_anchors.is_empty() {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "provisioning artifact must supply at least one trust anchor public key".to_string(),
        ));
    }

    let mut normalized_anchors = HashMap::new();
    for (kid, pub_hex) in &artifact.trust_anchors {
        validate_key_id(kid)?;
        let norm_pub = validate_pub_key_hex(pub_hex, &format!("trustAnchors.{kid}"))?;
        if !allow_test_keys && (is_test_or_dev_key_id(kid) || is_rfc8032_test_public_key(&norm_pub))
        {
            return Err(PolicyError::InvalidProvisioningArtifact(format!(
                "refusing to provision development or RFC 8032 test trust anchor '{kid}' in production mode"
            )));
        }
        normalized_anchors.insert(kid.clone(), norm_pub);
    }
    artifact.trust_anchors = normalized_anchors;
    Ok(artifact)
}

/// First-boot trust anchor provisioning (DEF-025).
///
/// Security invariants:
/// - Rejects malformed artifacts, empty anchor maps, and embedded private keys.
/// - Cryptographically verifies any embedded `initialTrustBundle` BEFORE returning new state.
/// - Idempotent if the exact same `provisioningId` and identical anchors are supplied again.
/// - Fails CLOSED (`TrustAlreadyProvisioned`) if trust anchors are already established and
///   different anchors or a different provisioning artifact are presented (prevents silent
///   trust-anchor hijacking).
pub fn apply_first_boot_provisioning(
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    existing_state: Option<&TrustAnchorState>,
    options: TrustVerificationOptions,
) -> Result<(TrustAnchorState, ProvisioningOutcome), PolicyError> {
    let artifact = parse_and_validate_provisioning_artifact(
        raw_artifact_json,
        expected_organization_id,
        options.allow_test_keys,
    )?;

    if let Some(existing) = existing_state {
        if existing.has_trust_anchors() {
            if existing.provisioning_id.as_deref() == Some(artifact.provisioning_id.as_str())
                && existing.trust_anchors == artifact.trust_anchors
                && existing.organization_id.as_deref() == Some(artifact.organization_id.as_str())
            {
                return Ok((
                    existing.clone(),
                    ProvisioningOutcome::AlreadyProvisionedIdentical {
                        provisioning_id: artifact.provisioning_id,
                        provisioning_version: existing.provisioning_version,
                    },
                ));
            }
            return Err(PolicyError::TrustAlreadyProvisioned(
                "trust anchors are already established; use explicit out-of-band recovery to replace anchors"
                    .to_string(),
            ));
        }
    }

    let mut base_state = TrustAnchorState {
        provisioning_id: Some(artifact.provisioning_id.clone()),
        provisioning_version: artifact.provisioning_version,
        provisioned_at: Some(options.clock.now().unwrap_or_else(Utc::now).to_rfc3339()),
        organization_id: Some(artifact.organization_id.clone()),
        trust_anchors: artifact.trust_anchors.clone(),
        ..TrustAnchorState::default()
    };

    let mut applied_bundle_version = None;
    if let Some(ref initial_bundle) = artifact.initial_trust_bundle {
        let raw_bundle = serde_json::to_string(initial_bundle)?;
        let verified = verify_signed_trust_bundle_json(
            &raw_bundle,
            &base_state,
            &TrustBundleAudience {
                expected_organization_id: &artifact.organization_id,
            },
            VerificationMode::LiveSync,
            options,
        )?;
        applied_bundle_version = Some(verified.payload.bundle_version);
        base_state = verified.next_trust_state;
    }

    let anchor_count = base_state.trust_anchors.len();
    Ok((
        base_state,
        ProvisioningOutcome::Provisioned {
            provisioning_id: artifact.provisioning_id,
            provisioning_version: artifact.provisioning_version,
            anchor_count,
            applied_initial_bundle_version: applied_bundle_version,
        },
    ))
}

/// Explicit out-of-band recovery for compromised or retired Trust Anchors (DEF-022 / DEF-025).
///
/// Requires explicit operator confirmation (`confirm_root_reset == true`) and a non-empty
/// incident reason. Validates the replacement provisioning artifact (and optional initial
/// trust bundle) completely BEFORE returning the replacement state, and strictly advances
/// `provisioning_version`.
pub fn recover_trust_anchor_out_of_band(
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    existing_state: Option<&TrustAnchorState>,
    reason: &str,
    confirm_root_reset: bool,
    options: TrustVerificationOptions,
) -> Result<(TrustAnchorState, ProvisioningOutcome), PolicyError> {
    if !confirm_root_reset {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "out-of-band trust anchor recovery requires explicit confirm_root_reset=true"
                .to_string(),
        ));
    }
    if reason.trim().len() < 3 {
        return Err(PolicyError::InvalidProvisioningArtifact(
            "out-of-band trust anchor recovery requires a non-empty incident reason".to_string(),
        ));
    }

    let artifact = parse_and_validate_provisioning_artifact(
        raw_artifact_json,
        expected_organization_id,
        options.allow_test_keys,
    )?;

    let prev_prov_version = existing_state.map(|s| s.provisioning_version).unwrap_or(0);
    let next_prov_version = artifact
        .provisioning_version
        .max(prev_prov_version.saturating_add(1));

    // Preserve previous revoked policy key IDs so compromised operational keys never resurrect,
    // while resetting root anchors to the newly provisioned out-of-band anchor set.
    let carried_revoked_policy = existing_state
        .map(|s| s.revoked_policy_key_ids.clone())
        .unwrap_or_default();
    let mut carried_revoked_roots = existing_state
        .map(|s| s.revoked_root_key_ids.clone())
        .unwrap_or_default();
    if let Some(prev) = existing_state {
        for old_root in prev.trust_anchors.keys() {
            if !artifact.trust_anchors.contains_key(old_root) {
                carried_revoked_roots.insert(old_root.clone());
            }
        }
    }
    // Ensure replacement anchors themselves are not listed in carried_revoked_roots
    for new_root in artifact.trust_anchors.keys() {
        carried_revoked_roots.remove(new_root);
    }

    let mut recovered_state = TrustAnchorState {
        provisioning_id: Some(artifact.provisioning_id.clone()),
        provisioning_version: next_prov_version,
        provisioned_at: Some(options.clock.now().unwrap_or_else(Utc::now).to_rfc3339()),
        organization_id: Some(artifact.organization_id.clone()),
        trust_anchors: artifact.trust_anchors.clone(),
        revoked_root_key_ids: carried_revoked_roots,
        active_bundle_version: 0,
        active_bundle_id: None,
        active_bundle_sha256: None,
        active_bundle_raw_json: None,
        active_bundle_expires_at: None,
        policy_signing_keys: HashMap::new(),
        revoked_policy_key_ids: carried_revoked_policy,
        highest_observed_issued_at: existing_state
            .and_then(|s| s.highest_observed_issued_at.clone()),
        last_synced_at: None,
    };

    let mut applied_bundle_version = None;
    if let Some(ref initial_bundle) = artifact.initial_trust_bundle {
        let raw_bundle = serde_json::to_string(initial_bundle)?;
        let verified = verify_signed_trust_bundle_json(
            &raw_bundle,
            &recovered_state,
            &TrustBundleAudience {
                expected_organization_id: &artifact.organization_id,
            },
            VerificationMode::LiveSync,
            options,
        )?;
        applied_bundle_version = Some(verified.payload.bundle_version);
        recovered_state = verified.next_trust_state;
    }

    let anchor_count = recovered_state.trust_anchors.len();
    Ok((
        recovered_state,
        ProvisioningOutcome::Provisioned {
            provisioning_id: artifact.provisioning_id,
            provisioning_version: next_prov_version,
            anchor_count,
            applied_initial_bundle_version: applied_bundle_version,
        },
    ))
}

#[derive(Debug)]
pub enum TrustBundleFetchResult {
    UpToDate,
    NotPublished,
    Fetched { raw_envelope_json: String },
    Error(PolicyError),
}

/// Authenticated HTTP fetcher for `GET /api/v1/agent/trust-bundle` (DEF-022).
pub struct TrustBundleSyncer {
    organization_id: String,
    api_base_url: String,
    token: Arc<RwLock<Option<String>>>,
    client: reqwest::Client,
    last_etag: Option<String>,
}

impl TrustBundleSyncer {
    pub fn new_with_tls(
        organization_id: impl Into<String>,
        api_base_url: impl Into<String>,
        token: Arc<RwLock<Option<String>>>,
        tls_verify: bool,
    ) -> Self {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .danger_accept_invalid_certs(!tls_verify)
            .timeout(Duration::from_secs(TRUST_HTTP_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(TRUST_HTTP_CONNECT_TIMEOUT_SECS))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            organization_id: organization_id.into(),
            api_base_url: api_base_url.into().trim_end_matches('/').to_string(),
            token,
            client,
            last_etag: None,
        }
    }

    pub fn set_last_etag(&mut self, version: u64, payload_sha256: &str) {
        self.last_etag = Some(format!("v{version}:{payload_sha256}"));
    }

    pub async fn fetch_latest(&self) -> Result<TrustBundleFetchResult, PolicyError> {
        let url = format!("{}/api/v1/agent/trust-bundle", self.api_base_url);
        let bearer = { self.token.read().await.clone() };
        let bearer_value = match bearer {
            Some(t) if !t.is_empty() => t,
            _ => {
                return Ok(TrustBundleFetchResult::Error(PolicyError::SyncFailed(
                    "no bearer token available for trust bundle sync".to_string(),
                )));
            }
        };

        let mut req = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {bearer_value}"));
        if let Some(ref etag) = self.last_etag {
            req = req.header("If-None-Match", format!("\"{etag}\""));
        }

        let response = req.send().await.map_err(|e| {
            PolicyError::SyncFailed(format!("trust bundle HTTP request failed: {e}"))
        })?;

        match response.status().as_u16() {
            304 => {
                debug!("trust bundle is up-to-date (304 Not Modified)");
                Ok(TrustBundleFetchResult::UpToDate)
            }
            404 => {
                debug!(
                    org_id = %self.organization_id,
                    "no dynamic trust bundle published for organization (404)"
                );
                Ok(TrustBundleFetchResult::NotPublished)
            }
            200 => {
                if let Some(len) = response.content_length() {
                    if len as usize > MAX_TRUST_BODY_BYTES {
                        return Ok(TrustBundleFetchResult::Error(PolicyError::SyncFailed(
                            format!("trust bundle response exceeds size cap ({len} bytes)"),
                        )));
                    }
                }
                let bytes = response.bytes().await.map_err(|e| {
                    PolicyError::SyncFailed(format!("failed to read trust bundle body: {e}"))
                })?;
                if bytes.len() > MAX_TRUST_BODY_BYTES {
                    return Ok(TrustBundleFetchResult::Error(PolicyError::SyncFailed(
                        format!(
                            "trust bundle response exceeds size cap ({} bytes)",
                            bytes.len()
                        ),
                    )));
                }
                let raw_text = std::str::from_utf8(&bytes).map_err(|e| {
                    PolicyError::InvalidEnvelope(format!("trust bundle body not valid UTF-8: {e}"))
                })?;
                reject_duplicate_json_keys(raw_text)?;
                let body_val: serde_json::Value = serde_json::from_str(raw_text).map_err(|e| {
                    PolicyError::InvalidEnvelope(format!("malformed trust bundle response: {e}"))
                })?;
                let env_val = body_val
                    .get("data")
                    .and_then(|d| d.get("envelope"))
                    .ok_or_else(|| {
                        PolicyError::InvalidEnvelope(
                            "missing required signed trust bundle ('data.envelope')".to_string(),
                        )
                    })?;
                let envelope: SignedTrustBundleEnvelope = serde_json::from_value(env_val.clone())
                    .map_err(|e| {
                    PolicyError::InvalidEnvelope(format!(
                        "invalid trust bundle envelope shape: {e}"
                    ))
                })?;
                let raw_envelope_json = serde_json::to_string(&envelope)?;
                info!(
                    issuer_key_id = %envelope.issuer_key_id,
                    "fetched signed trust bundle candidate from control plane"
                );
                Ok(TrustBundleFetchResult::Fetched { raw_envelope_json })
            }
            status => {
                warn!(status, "unexpected HTTP status from trust-bundle endpoint");
                Ok(TrustBundleFetchResult::Error(PolicyError::SyncFailed(
                    format!("unexpected trust bundle HTTP status {status}"),
                )))
            }
        }
    }
}
