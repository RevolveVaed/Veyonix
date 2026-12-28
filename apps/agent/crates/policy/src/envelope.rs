//! Signed Policy Envelope Verification, Trust Store & Replay/Rollback Protection
//! (`VEYONIX-POLICY-ENVELOPE-V1`, Mission `VEYONIX-T0M.8`).
//!
//! Security invariants:
//! 1. **Separate Trust Domain**: Policy-signing public keys are pinned independently of
//!    agent release-signing keys (`VEYONIX-UPDATE-MANIFEST-V1`) and device identity keys
//!    (`veyonix-auth-v1`).
//! 2. **Verify-Before-Parse**: Outer JSON is scanned for duplicate keys and checked for
//!    supported `formatVersion`, `signingDomain`, and non-revoked pinned `keyId`; the
//!    Ed25519 signature over the exact raw UTF-8 bytes of `envelope.payload` is verified
//!    BEFORE `envelope.payload` is parsed into `PolicyEnvelopePayload`.
//! 3. **Fail-Closed Everywhere**: Empty trust stores, unknown/revoked keys, malformed
//!    signatures, cross-organization/cross-device audiences, stale sequences, and
//!    unauthorized rollbacks are unconditionally rejected without mutating active state.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use veyonix_crypto::{sha256_hex, verify_ed25519_hex};

use crate::error::PolicyError;

/// Explicit domain separator for signed policy delivery envelopes (26 ASCII bytes).
pub const POLICY_ENVELOPE_DOMAIN_V1: &[u8] = b"VEYONIX-POLICY-ENVELOPE-V1";
pub const POLICY_ENVELOPE_DOMAIN_V1_STR: &str = "VEYONIX-POLICY-ENVELOPE-V1";
pub const POLICY_ENVELOPE_FORMAT_V1: u32 = 1;

/// Audience scope of a signed policy envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyScope {
    Device,
    Organization,
}

/// Explicit signed administrative rollback authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRollbackAuthorization {
    pub target_policy_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy_version: Option<u64>,
    pub reason: String,
}

/// Authenticated policy payload serialized inside `SignedPolicyEnvelope.payload`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyEnvelopePayload {
    pub envelope_id: String,
    pub policy_id: String,
    pub policy_version: u64,
    pub sequence: u64,
    pub organization_id: String,
    pub scope: PolicyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub policy_hash: String,
    pub configuration: Value,
    pub compiled_at: String,
    pub issued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback: Option<PolicyRollbackAuthorization>,
}

/// Versioned Ed25519 signed policy envelope (`VEYONIX-POLICY-ENVELOPE-V1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedPolicyEnvelope {
    pub format_version: u32,
    pub signing_domain: String,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

/// Dedicated policy-signing public key trust store (strictly separate from release/device keys).
///
/// Revoked key IDs take strict precedence over `trusted_keys`.
/// An empty `trusted_keys` map fails CLOSED.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTrustStore {
    pub trusted_keys: HashMap<String, String>,
    #[serde(default)]
    pub revoked_key_ids: HashSet<String>,
}

impl PolicyTrustStore {
    pub fn new(trusted_keys: HashMap<String, String>, revoked_key_ids: HashSet<String>) -> Self {
        Self {
            trusted_keys,
            revoked_key_ids,
        }
    }

    pub fn from_config(trusted_keys: &HashMap<String, String>, revoked_key_ids: &[String]) -> Self {
        Self {
            trusted_keys: trusted_keys.clone(),
            revoked_key_ids: revoked_key_ids
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    /// Explicitly adds a new pinned policy-signing public key for key rotation.
    pub fn pin_key(
        &mut self,
        key_id: impl Into<String>,
        public_key_hex: impl Into<String>,
    ) -> Result<(), PolicyError> {
        let kid = key_id.into();
        let pub_hex = public_key_hex.into();
        validate_key_id(&kid)?;
        validate_public_key_hex(&pub_hex)?;
        self.trusted_keys
            .insert(kid, pub_hex.trim().to_ascii_lowercase());
        Ok(())
    }

    /// Explicitly revokes a key ID. Revocation takes immediate precedence even if the key
    /// still appears in `trusted_keys`.
    pub fn revoke_key(&mut self, key_id: impl Into<String>) {
        let kid = key_id.into().trim().to_string();
        if !kid.is_empty() {
            self.revoked_key_ids.insert(kid);
        }
    }

    /// Resolves a pinned, non-revoked 64-char hex Ed25519 public key for `key_id`.
    pub fn resolve_key(&self, key_id: &str) -> Result<&str, PolicyError> {
        validate_key_id(key_id)?;
        if self.trusted_keys.is_empty() {
            return Err(PolicyError::TrustStoreUnavailable(
                "no pinned policy-signing public keys configured".to_string(),
            ));
        }
        if self.revoked_key_ids.contains(key_id) {
            return Err(PolicyError::RevokedSigningKey(key_id.to_string()));
        }
        let pub_hex = self
            .trusted_keys
            .get(key_id)
            .ok_or_else(|| PolicyError::UntrustedSigningKey(key_id.to_string()))?;
        validate_public_key_hex(pub_hex)?;
        Ok(pub_hex.as_str())
    }
}

/// Expected endpoint identity audience bound into every verified policy envelope.
#[derive(Debug, Clone, Copy)]
pub struct PolicyAudience<'a> {
    pub expected_organization_id: &'a str,
    pub expected_device_id: &'a str,
}

/// Persisted monotonic replay/rollback floor for this endpoint's policy stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyReplayState {
    pub last_accepted_sequence: u64,
    pub last_accepted_policy_version: u64,
    pub last_envelope_id: String,
    pub last_policy_hash: String,
}

/// Controls replay validation semantics for live sync vs offline reboot restoration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationMode {
    LiveSync,
    OfflineBootRestore,
}

/// Verified policy envelope returned ONLY after all 9 cryptographic, schema, audience,
/// replay, and rollback checks pass.
#[derive(Debug, Clone)]
pub struct VerifiedPolicyEnvelope {
    pub key_id: String,
    pub envelope: SignedPolicyEnvelope,
    pub payload: PolicyEnvelopePayload,
    pub is_authorized_rollback: bool,
    pub is_idempotent_redelivery: bool,
}

impl VerifiedPolicyEnvelope {
    /// Produces the updated `PolicyReplayState` to persist after successful policy application.
    pub fn next_replay_state(&self) -> PolicyReplayState {
        PolicyReplayState {
            last_accepted_sequence: self.payload.sequence,
            last_accepted_policy_version: self.payload.policy_version,
            last_envelope_id: self.payload.envelope_id.clone(),
            last_policy_hash: self.payload.policy_hash.to_ascii_lowercase(),
        }
    }
}

/// Redacted security event emitted when policy verification fails.
/// Guaranteed to exclude signatures, private keys, and bearer credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicySecurityEvent {
    pub event_code: String,
    pub phase: String,
    pub detail: String,
    pub preserved_policy_hash: Option<String>,
    pub occurred_at: String,
}

impl PolicySecurityEvent {
    pub fn from_error(phase: &str, err: &PolicyError, preserved_policy_hash: Option<&str>) -> Self {
        Self {
            event_code: err.security_event_code().to_string(),
            phase: phase.to_string(),
            detail: err.to_string(),
            preserved_policy_hash: preserved_policy_hash.map(|s| s.to_string()),
            occurred_at: Utc::now().to_rfc3339(),
        }
    }
}

pub fn validate_key_id(key_id: &str) -> Result<(), PolicyError> {
    if key_id.is_empty()
        || key_id.len() > 128
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PolicyError::InvalidEnvelope(format!(
            "invalid policy signing keyId (len={})",
            key_id.len()
        )));
    }
    Ok(())
}

fn validate_public_key_hex(pub_hex: &str) -> Result<(), PolicyError> {
    let trimmed = pub_hex.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PolicyError::TrustStoreUnavailable(
            "pinned policy public key must be 64 hex characters".to_string(),
        ));
    }
    Ok(())
}

/// Locale-independent deterministic canonical JSON serializer matching TypeScript
/// `canonicalJsonStringify` byte-for-byte.
pub fn canonical_json_string(value: &Value) -> Result<String, PolicyError> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(PolicyError::InvalidSchema(
                        "non-finite number prohibited in canonical policy JSON".to_string(),
                    ));
                }
                if f == 0.0 && n.to_string().starts_with('-') {
                    return Ok("0".to_string());
                }
            }
            Ok(n.to_string())
        }
        Value::String(s) => serde_json::to_string(s).map_err(PolicyError::SerializationFailed),
        Value::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for item in arr {
                items.push(canonical_json_string(item)?);
            }
            Ok(format!("[{}]", items.join(",")))
        }
        Value::Object(map) => {
            let mut sorted: Vec<(&String, &Value)> = map.iter().collect();
            sorted.sort_by_key(|(a, _)| *a);
            let mut pairs = Vec::with_capacity(sorted.len());
            for (k, v) in sorted {
                let k_str = serde_json::to_string(k)?;
                let v_str = canonical_json_string(v)?;
                pairs.push(format!("{k_str}:{v_str}"));
            }
            Ok(format!("{{{}}}", pairs.join(",")))
        }
    }
}

/// Computes lowercase 64-char SHA-256 hex digest over canonical JSON of `configuration`.
pub fn compute_policy_configuration_hash(configuration: &Value) -> Result<String, PolicyError> {
    if !configuration.is_object() {
        return Err(PolicyError::InvalidSchema(
            "policy configuration must be a JSON object".to_string(),
        ));
    }
    let canonical = canonical_json_string(configuration)?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Constructs the exact domain-separated, length-prefixed Ed25519 signing message:
///
/// ```text
/// "VEYONIX-POLICY-ENVELOPE-V1" (26 ASCII bytes)
/// || format_version (u32 big-endian)
/// || len(key_id)    (u32 big-endian) || key_id UTF-8 bytes
/// || len(payload)   (u32 big-endian) || payload UTF-8 bytes
/// ```
pub fn build_policy_signing_message(
    format_version: u32,
    key_id: &str,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, PolicyError> {
    validate_key_id(key_id)?;
    let key_len = u32::try_from(key_id.len())
        .map_err(|_| PolicyError::InvalidEnvelope("keyId exceeds u32 length".to_string()))?;
    let payload_len = u32::try_from(payload_bytes.len())
        .map_err(|_| PolicyError::InvalidEnvelope("payload exceeds u32 length".to_string()))?;

    let mut msg = Vec::with_capacity(
        POLICY_ENVELOPE_DOMAIN_V1.len() + 4 + 4 + key_id.len() + 4 + payload_bytes.len(),
    );
    msg.extend_from_slice(POLICY_ENVELOPE_DOMAIN_V1);
    msg.extend_from_slice(&format_version.to_be_bytes());
    msg.extend_from_slice(&key_len.to_be_bytes());
    msg.extend_from_slice(key_id.as_bytes());
    msg.extend_from_slice(&payload_len.to_be_bytes());
    msg.extend_from_slice(payload_bytes);
    Ok(msg)
}

/// Strict RFC 8259 scanner rejecting duplicate JSON object keys at any nesting depth
/// (including Unicode-escaped duplicate keys).
pub fn reject_duplicate_json_keys(input: &str) -> Result<(), PolicyError> {
    struct Scanner<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }

    impl<'a> Scanner<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.bytes.len()
                && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }

        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn parse_string(&mut self) -> Result<String, PolicyError> {
            if self.peek() != Some(b'"') {
                return Err(PolicyError::InvalidEnvelope(
                    "expected JSON string".to_string(),
                ));
            }
            let start = self.pos;
            self.pos += 1;
            while self.pos < self.bytes.len() {
                match self.bytes[self.pos] {
                    b'\\' => {
                        self.pos += 2;
                        if self.pos > self.bytes.len() {
                            return Err(PolicyError::InvalidEnvelope(
                                "unterminated JSON string escape".to_string(),
                            ));
                        }
                    }
                    b'"' => {
                        self.pos += 1;
                        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|e| PolicyError::InvalidEnvelope(e.to_string()))?;
                        return serde_json::from_str::<String>(slice)
                            .map_err(|e| PolicyError::InvalidEnvelope(e.to_string()));
                    }
                    _ => self.pos += 1,
                }
            }
            Err(PolicyError::InvalidEnvelope(
                "unterminated JSON string".to_string(),
            ))
        }

        fn scan_value(&mut self) -> Result<(), PolicyError> {
            self.skip_ws();
            match self.peek() {
                Some(b'{') => self.scan_object(),
                Some(b'[') => self.scan_array(),
                Some(b'"') => {
                    let _ = self.parse_string()?;
                    Ok(())
                }
                Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                    self.pos += 4;
                    Ok(())
                }
                Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                    self.pos += 5;
                    Ok(())
                }
                Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                    self.pos += 4;
                    Ok(())
                }
                Some(b'-' | b'0'..=b'9') => {
                    while let Some(b) = self.peek() {
                        if b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') {
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                    Ok(())
                }
                _ => Err(PolicyError::InvalidEnvelope(
                    "unexpected JSON token".to_string(),
                )),
            }
        }

        fn scan_object(&mut self) -> Result<(), PolicyError> {
            self.depth += 1;
            if self.depth > 64 {
                return Err(PolicyError::InvalidEnvelope(
                    "JSON nesting depth exceeded".to_string(),
                ));
            }
            self.pos += 1; // '{'
            self.skip_ws();
            let mut seen = HashSet::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(());
            }
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                if !seen.insert(key.clone()) {
                    return Err(PolicyError::DuplicateJsonField(key));
                }
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(PolicyError::InvalidEnvelope(
                        "expected ':' after JSON object key".to_string(),
                    ));
                }
                self.pos += 1;
                self.scan_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(PolicyError::InvalidEnvelope(
                            "expected ',' or '}' in JSON object".to_string(),
                        ))
                    }
                }
            }
        }

        fn scan_array(&mut self) -> Result<(), PolicyError> {
            self.depth += 1;
            if self.depth > 64 {
                return Err(PolicyError::InvalidEnvelope(
                    "JSON nesting depth exceeded".to_string(),
                ));
            }
            self.pos += 1; // '['
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(());
            }
            loop {
                self.scan_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(PolicyError::InvalidEnvelope(
                            "expected ',' or ']' in JSON array".to_string(),
                        ))
                    }
                }
            }
        }
    }

    let mut scanner = Scanner {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    scanner.scan_value()?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(PolicyError::InvalidEnvelope(
            "trailing non-whitespace content in JSON".to_string(),
        ));
    }
    Ok(())
}

/// Full 9-step fail-closed verification of a raw signed policy envelope JSON string.
///
/// Order of checks (verify-before-parse):
/// 1. Reject duplicate JSON keys and deserialize `SignedPolicyEnvelope` (`deny_unknown_fields`).
/// 2. Supported `formatVersion == 1`.
/// 3. Signing domain `VEYONIX-POLICY-ENVELOPE-V1`.
/// 4. Trusted non-revoked signing `keyId` in `PolicyTrustStore` (revocation takes precedence).
/// 5. Exact signature format and Ed25519 verification over raw UTF-8 `payload` bytes.
/// 6. Duplicate-key rejection + strict schema parsing of inner `PolicyEnvelopePayload`.
/// 7. Payload configuration integrity (`sha256(canonical_json(configuration)) == policyHash`).
/// 8. Organization & device audience binding (`organizationId`, `scope`, `deviceId`).
/// 9. Replay protection & authorized rollback verification (`sequence`, `policyVersion`, `rollback`).
pub fn verify_signed_policy_envelope_json(
    raw_envelope_json: &str,
    trust_store: &PolicyTrustStore,
    audience: &PolicyAudience<'_>,
    replay_state: Option<&PolicyReplayState>,
    mode: VerificationMode,
) -> Result<VerifiedPolicyEnvelope, PolicyError> {
    reject_duplicate_json_keys(raw_envelope_json)?;
    let envelope: SignedPolicyEnvelope = serde_json::from_str(raw_envelope_json)
        .map_err(|e| PolicyError::InvalidEnvelope(format!("malformed envelope JSON: {e}")))?;

    verify_signed_policy_envelope(&envelope, trust_store, audience, replay_state, mode)
}

/// Verifies an already-parsed `SignedPolicyEnvelope` struct with the full 9-step pipeline.
pub fn verify_signed_policy_envelope(
    envelope: &SignedPolicyEnvelope,
    trust_store: &PolicyTrustStore,
    audience: &PolicyAudience<'_>,
    replay_state: Option<&PolicyReplayState>,
    mode: VerificationMode,
) -> Result<VerifiedPolicyEnvelope, PolicyError> {
    // 1. Format version
    if envelope.format_version != POLICY_ENVELOPE_FORMAT_V1 {
        return Err(PolicyError::UnsupportedEnvelopeVersion(
            envelope.format_version,
        ));
    }

    // 2. Explicit signing domain
    if envelope.signing_domain != POLICY_ENVELOPE_DOMAIN_V1_STR {
        return Err(PolicyError::InvalidSigningDomain(
            envelope.signing_domain.clone(),
        ));
    }

    if envelope.payload.is_empty() {
        return Err(PolicyError::InvalidEnvelope(
            "envelope payload must not be empty".to_string(),
        ));
    }

    // 3. Trusted & non-revoked key resolution (fail-closed)
    let pub_key_hex = trust_store.resolve_key(&envelope.key_id)?;

    // 4. Signature format check (exact 128 hex chars = 64-byte Ed25519 signature)
    let sig_trimmed = envelope.signature.trim();
    if sig_trimmed.len() != 128 || !sig_trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PolicyError::MalformedSignature(format!(
            "expected 128 hex characters, got length {}",
            sig_trimmed.len()
        )));
    }

    // 5. Verify Ed25519 signature over exact raw UTF-8 payload bytes BEFORE parsing payload
    let signing_message = build_policy_signing_message(
        envelope.format_version,
        &envelope.key_id,
        envelope.payload.as_bytes(),
    )?;
    let sig_ok = verify_ed25519_hex(pub_key_hex, &signing_message, sig_trimmed)
        .map_err(|e| PolicyError::MalformedSignature(e.to_string()))?;
    if !sig_ok {
        return Err(PolicyError::InvalidSignature);
    }

    // 6. Parse inner payload ONLY after signature verification succeeded
    reject_duplicate_json_keys(&envelope.payload)?;
    let payload: PolicyEnvelopePayload = serde_json::from_str(&envelope.payload)
        .map_err(|e| PolicyError::InvalidSchema(format!("malformed policy payload: {e}")))?;

    validate_payload_schema(&payload)?;

    // 7. Payload configuration integrity (SHA-256 of canonical configuration == policyHash)
    let computed_hash = compute_policy_configuration_hash(&payload.configuration)?;
    if !computed_hash.eq_ignore_ascii_case(payload.policy_hash.trim()) {
        return Err(PolicyError::PayloadHashMismatch {
            expected: payload.policy_hash.to_ascii_lowercase(),
            actual: computed_hash,
        });
    }

    // 8. Organization & device audience binding
    if payload.organization_id != audience.expected_organization_id {
        return Err(PolicyError::AudienceMismatch(format!(
            "organizationId '{}' does not match expected endpoint organization",
            payload.organization_id
        )));
    }
    match payload.scope {
        PolicyScope::Device => {
            if payload.device_id.as_deref() != Some(audience.expected_device_id) {
                return Err(PolicyError::AudienceMismatch(
                    "DEVICE-scoped policy deviceId does not match this endpoint".to_string(),
                ));
            }
        }
        PolicyScope::Organization => {
            if payload.device_id.is_some() {
                return Err(PolicyError::AudienceMismatch(
                    "ORGANIZATION-scoped policy must not include deviceId".to_string(),
                ));
            }
        }
    }

    // 9. Replay & authorized rollback rules
    let (is_authorized_rollback, is_idempotent_redelivery) =
        verify_replay_and_rollback(&payload, replay_state, mode)?;

    Ok(VerifiedPolicyEnvelope {
        key_id: envelope.key_id.clone(),
        envelope: envelope.clone(),
        payload,
        is_authorized_rollback,
        is_idempotent_redelivery,
    })
}

fn validate_payload_schema(payload: &PolicyEnvelopePayload) -> Result<(), PolicyError> {
    if payload.envelope_id.trim().is_empty() || payload.envelope_id.len() > 128 {
        return Err(PolicyError::InvalidSchema(
            "envelopeId must be a non-empty string (<= 128 chars)".to_string(),
        ));
    }
    if payload.policy_id.trim().is_empty() || payload.policy_id.len() > 128 {
        return Err(PolicyError::InvalidSchema(
            "policyId must be a non-empty string (<= 128 chars)".to_string(),
        ));
    }
    if payload.organization_id.trim().is_empty() || payload.organization_id.len() > 128 {
        return Err(PolicyError::InvalidSchema(
            "organizationId must be a non-empty string (<= 128 chars)".to_string(),
        ));
    }
    if payload.policy_hash.len() != 64
        || !payload.policy_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PolicyError::InvalidSchema(
            "policyHash must be 64 hexadecimal characters".to_string(),
        ));
    }
    if !payload.configuration.is_object() {
        return Err(PolicyError::InvalidSchema(
            "configuration must be a JSON object".to_string(),
        ));
    }
    DateTime::parse_from_rfc3339(&payload.compiled_at).map_err(|e| {
        PolicyError::InvalidSchema(format!("invalid RFC 3339 compiledAt timestamp: {e}"))
    })?;
    DateTime::parse_from_rfc3339(&payload.issued_at).map_err(|e| {
        PolicyError::InvalidSchema(format!("invalid RFC 3339 issuedAt timestamp: {e}"))
    })?;

    if let Some(ref rb) = payload.rollback {
        if rb.reason.trim().is_empty() {
            return Err(PolicyError::UnauthorizedRollback(
                "rollback.reason must be non-empty".to_string(),
            ));
        }
        if rb.target_policy_version != payload.policy_version {
            return Err(PolicyError::UnauthorizedRollback(format!(
                "rollback.targetPolicyVersion ({}) does not match policyVersion ({})",
                rb.target_policy_version, payload.policy_version
            )));
        }
    }
    Ok(())
}

fn verify_replay_and_rollback(
    payload: &PolicyEnvelopePayload,
    replay_state: Option<&PolicyReplayState>,
    mode: VerificationMode,
) -> Result<(bool, bool), PolicyError> {
    match mode {
        VerificationMode::OfflineBootRestore => {
            if let Some(state) = replay_state {
                if payload.sequence < state.last_accepted_sequence {
                    return Err(PolicyError::ReplayDetected(format!(
                        "cached boot policy sequence {} is older than persisted floor {}",
                        payload.sequence, state.last_accepted_sequence
                    )));
                }
                if payload.sequence != state.last_accepted_sequence
                    || payload.envelope_id != state.last_envelope_id
                    || !payload
                        .policy_hash
                        .eq_ignore_ascii_case(&state.last_policy_hash)
                {
                    return Err(PolicyError::ReplayDetected(
                        "cached boot policy envelope does not match persisted replay state"
                            .to_string(),
                    ));
                }
            }
            Ok((payload.rollback.is_some(), false))
        }
        VerificationMode::LiveSync => {
            let Some(state) = replay_state else {
                return Ok((payload.rollback.is_some(), false));
            };

            if payload.sequence < state.last_accepted_sequence {
                return Err(PolicyError::ReplayDetected(format!(
                    "stale policy sequence {} rejected (last accepted: {})",
                    payload.sequence, state.last_accepted_sequence
                )));
            }

            if payload.sequence == state.last_accepted_sequence {
                if payload.envelope_id == state.last_envelope_id
                    && payload
                        .policy_hash
                        .eq_ignore_ascii_case(&state.last_policy_hash)
                {
                    return Ok((false, true));
                }
                return Err(PolicyError::ReplayDetected(format!(
                    "conflicting policy envelope at already-accepted sequence {}",
                    payload.sequence
                )));
            }

            // Strictly newer sequence (payload.sequence > state.last_accepted_sequence)
            if payload.policy_version < state.last_accepted_policy_version {
                let Some(ref rb) = payload.rollback else {
                    return Err(PolicyError::UnauthorizedRollback(format!(
                        "policy version decrement ({} -> {}) without signed rollback authorization",
                        state.last_accepted_policy_version, payload.policy_version
                    )));
                };
                if let Some(prev) = rb.previous_policy_version {
                    if prev != state.last_accepted_policy_version {
                        return Err(PolicyError::UnauthorizedRollback(format!(
                            "rollback previousPolicyVersion ({prev}) does not match active version ({})",
                            state.last_accepted_policy_version
                        )));
                    }
                }
                return Ok((true, false));
            }

            Ok((false, false))
        }
    }
}
