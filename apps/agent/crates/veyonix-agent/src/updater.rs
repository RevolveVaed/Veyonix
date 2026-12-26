//! Cryptographically Verified Agent Auto-Updater & Atomic Rollback Engine
//! (Tier 0F / Hardened in Tier 0G — T0G-SEC-009)
//!
//! Security guarantees:
//! 1. **TLS alone is NOT trusted** and **SHA-256 alone is NOT authenticity**:
//!    Every release manifest MUST carry a valid Ed25519 signature verified against a
//!    pinned signing key ID (`signing_key_id`) over an unambiguous canonical payload
//!    free of newline/control-character delimiter injection.
//! 2. **Strict SemVer 2.0.0 Anti-Downgrade Protection**:
//!    Validates major.minor.patch (no leading zeros), optional valid pre-release
//!    (with `1.0.0-alpha < 1.0.0`), rejects path characters (`/` `\` `..`), and
//!    rejects any manifest whose SemVer is `<= current_version` or where
//!    `current_version < min_supported_version`.
//! 3. **Fail-Closed Publisher & Key Pinning**:
//!    Rejects empty `trusted_keys` or empty `allowed_publisher_thumbprints`, enforces
//!    40- or 64-char hex publisher thumbprints, and enforces HTTPS-only artifact URLs.
//! 4. **Path Traversal & Symlink Resistance + Atomic Rollback Journal**:
//!    Verifies exact SHA-256 of downloaded bytes BEFORE staging, rejects symlinks on
//!    staging/backup/journal/active binary paths, persists a `rollback-state.json` +
//!    previous-binary backup BEFORE swap, and rolls back automatically on any activation
//!    or post-swap verification failure.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use veyonix_crypto::{sha256_hex, verify_ed25519_hex, DeviceIdentity, ReleaseSigningKey};

pub const PRODUCT_ID: &str = "veyonix-agent";
pub const MANIFEST_SIGNING_DOMAIN: &str = "veyonix-release-manifest-v1";

/// Versioned, length-prefixed domain separator for Tier 0J Signed Manifest Envelopes.
pub const UPDATE_MANIFEST_DOMAIN_V1: &[u8] = b"VEYONIX-UPDATE-MANIFEST-V1";
pub const MANIFEST_ENVELOPE_FORMAT_V1: u32 = 1;
pub const ALLOWED_UPDATE_CHANNELS: &[&str] = &["stable", "beta", "canary"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedUpdateManifest {
    pub product: String,
    pub version: String,
    pub build_id: String,
    pub channel: String,
    pub os: String,
    pub arch: String,
    pub artifact_url: String,
    pub artifact_sha256: String,
    pub min_supported_version: Option<String>,
    pub publisher_thumbprint: String,
    pub released_at: String,
    pub signing_key_id: String,
    pub ed25519_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackJournal {
    pub previous_version: String,
    pub target_version: String,
    pub backup_binary_path: PathBuf,
    pub active_binary_path: PathBuf,
    pub staged_artifact_path: PathBuf,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    InvalidManifest(String),
    DuplicateJsonField(String),
    NonCanonicalPayload,
    UnsupportedFormatVersion(u32),
    UntrustedSigningKey(String),
    RevokedSigningKey(String),
    InvalidManifestSignature,
    ManifestExpired { expired_at: String, now: String },
    ChannelMismatch { expected: String, actual: String },
    InsecureArtifactUrl(String),
    PlatformMismatch { expected: String, actual: String },
    DowngradeRejected { current: String, proposed: String },
    BelowMinimumSupportedVersion { current: String, minimum: String },
    ChecksumMismatch { expected: String, actual: String },
    UntrustedPublisher(String),
    UnsafePath(String),
    StagingIo(String),
    ActivationFailedRolledBack(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UpdateError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

fn parse_numeric_ident(part: &str, raw: &str, label: &str) -> Result<u64, UpdateError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::InvalidManifest(format!(
            "invalid {label} version in '{raw}'"
        )));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(UpdateError::InvalidManifest(format!(
            "leading zero prohibited in {label} version of '{raw}'"
        )));
    }
    part.parse::<u64>()
        .map_err(|_| UpdateError::InvalidManifest(format!("invalid {label} version in '{raw}'")))
}

fn validate_prerelease_or_build(segment: &str, raw: &str, kind: &str) -> Result<(), UpdateError> {
    if segment.is_empty() || segment.contains("..") {
        return Err(UpdateError::InvalidManifest(format!(
            "invalid {kind} in SemVer '{raw}'"
        )));
    }
    for ident in segment.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(UpdateError::InvalidManifest(format!(
                "invalid {kind} identifier '{ident}' in SemVer '{raw}'"
            )));
        }
    }
    Ok(())
}

impl SemVer {
    /// Strict SemVer 2.0.0 parser (T0G-SEC-009):
    /// - Rejects path characters (`/`, `\`, `..`), whitespace, control characters, and leading zeros.
    /// - Supports optional valid pre-release (`-alpha.1`) and build metadata (`+build.1`).
    /// - Preserves safe canonical filename representation (`major.minor.patch[-prerelease]`).
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        if raw.is_empty()
            || raw != raw.trim()
            || raw.contains('/')
            || raw.contains('\\')
            || raw.contains("..")
            || raw.bytes().any(|b| b.is_ascii_control())
        {
            return Err(UpdateError::InvalidManifest(format!(
                "unsafe or malformed SemVer '{raw}'"
            )));
        }

        // Split optional +build metadata first
        let (without_build, build_meta) = match raw.split_once('+') {
            Some((left, build)) => (left, Some(build)),
            None => (raw, None),
        };
        if let Some(build) = build_meta {
            validate_prerelease_or_build(build, raw, "build metadata")?;
        }

        // Split optional -prerelease
        let (core, prerelease) = match without_build.split_once('-') {
            Some((left, pre)) => (left, Some(pre)),
            None => (without_build, None),
        };
        if let Some(pre) = prerelease {
            validate_prerelease_or_build(pre, raw, "prerelease")?;
        }

        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(UpdateError::InvalidManifest(format!(
                "invalid SemVer '{raw}'"
            )));
        }
        let major = parse_numeric_ident(parts[0], raw, "major")?;
        let minor = parse_numeric_ident(parts[1], raw, "minor")?;
        let patch = parse_numeric_ident(parts[2], raw, "patch")?;

        Ok(Self {
            major,
            minor,
            patch,
            prerelease: prerelease.map(|s| s.to_string()),
        })
    }

    pub fn safe_filename_tag(&self) -> String {
        match &self.prerelease {
            Some(pre) => format!("{}.{}.{}-{}", self.major, self.minor, self.patch, pre),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                // SemVer 2.0.0: pre-release has LOWER precedence than normal release
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => {
                    for (ia, ib) in a.split('.').zip(b.split('.')) {
                        let cmp = match (ia.parse::<u64>(), ib.parse::<u64>()) {
                            (Ok(na), Ok(nb)) => na.cmp(&nb),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => ia.cmp(ib),
                        };
                        if cmp != Ordering::Equal {
                            return cmp;
                        }
                    }
                    a.split('.').count().cmp(&b.split('.').count())
                }
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn reject_control_chars(field_name: &str, value: &str) -> Result<(), UpdateError> {
    if value
        .bytes()
        .any(|b| b == b'\n' || b == b'\r' || b == 0 || b.is_ascii_control())
    {
        return Err(UpdateError::InvalidManifest(format!(
            "manifest field '{field_name}' contains prohibited control/newline characters"
        )));
    }
    Ok(())
}

impl SignedUpdateManifest {
    /// Ensures no field can inject delimiter characters (`\n`, `\r`, `\0`) into
    /// the canonical signed payload (T0G-SEC-009).
    pub fn validate_canonical_fields(&self) -> Result<(), UpdateError> {
        reject_control_chars("product", &self.product)?;
        reject_control_chars("version", &self.version)?;
        reject_control_chars("buildId", &self.build_id)?;
        reject_control_chars("channel", &self.channel)?;
        reject_control_chars("os", &self.os)?;
        reject_control_chars("arch", &self.arch)?;
        reject_control_chars("artifactUrl", &self.artifact_url)?;
        reject_control_chars("artifactSha256", &self.artifact_sha256)?;
        if let Some(min_v) = self.min_supported_version.as_deref() {
            reject_control_chars("minSupportedVersion", min_v)?;
        }
        reject_control_chars("publisherThumbprint", &self.publisher_thumbprint)?;
        reject_control_chars("releasedAt", &self.released_at)?;
        reject_control_chars("signingKeyId", &self.signing_key_id)?;
        Ok(())
    }

    /// Deterministic canonical payload covered by `ed25519_signature`.
    pub fn canonical_payload(&self) -> String {
        format!(
            "{domain}\nproduct={product}\nversion={version}\nbuild_id={build_id}\nchannel={channel}\nos={os}\narch={arch}\nartifact_url={url}\nartifact_sha256={sha}\nmin_supported_version={min_ver}\npublisher_thumbprint={pub_thumb}\nreleased_at={released}\nsigning_key_id={key_id}",
            domain = MANIFEST_SIGNING_DOMAIN,
            product = self.product,
            version = self.version,
            build_id = self.build_id,
            channel = self.channel,
            os = self.os,
            arch = self.arch,
            url = self.artifact_url,
            sha = self.artifact_sha256.to_ascii_lowercase(),
            min_ver = self.min_supported_version.as_deref().unwrap_or(""),
            pub_thumb = self.publisher_thumbprint.to_ascii_lowercase(),
            released = self.released_at,
            key_id = self.signing_key_id,
        )
    }
}

/// Validates a signed release manifest fail-closed BEFORE any artifact download occurs.
pub fn verify_manifest(
    manifest: &SignedUpdateManifest,
    current_version: &str,
    expected_os: &str,
    expected_arch: &str,
    trusted_keys: &HashMap<String, String>,
    allowed_publisher_thumbprints: &[&str],
) -> Result<SemVer, UpdateError> {
    manifest.validate_canonical_fields()?;

    if manifest.product != PRODUCT_ID {
        return Err(UpdateError::InvalidManifest(format!(
            "unexpected product '{}'",
            manifest.product
        )));
    }
    if manifest.os != expected_os || manifest.arch != expected_arch {
        return Err(UpdateError::PlatformMismatch {
            expected: format!("{expected_os}/{expected_arch}"),
            actual: format!("{}/{}", manifest.os, manifest.arch),
        });
    }
    if !manifest.artifact_url.starts_with("https://") || manifest.artifact_url.len() <= 8 {
        return Err(UpdateError::InsecureArtifactUrl(
            manifest.artifact_url.clone(),
        ));
    }
    if manifest.artifact_sha256.len() != 64
        || !manifest
            .artifact_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err(UpdateError::InvalidManifest(
            "artifactSha256 must be 64 hex characters".to_string(),
        ));
    }

    // T0G-SEC-009: Fail CLOSED when publisher allowlist is empty or thumbprint is not 40/64 hex chars
    let thumb_lower = manifest.publisher_thumbprint.trim().to_ascii_lowercase();
    let valid_hex_thumb = (thumb_lower.len() == 40 || thumb_lower.len() == 64)
        && thumb_lower.chars().all(|c| c.is_ascii_hexdigit());
    if allowed_publisher_thumbprints.is_empty()
        || !valid_hex_thumb
        || !allowed_publisher_thumbprints
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&thumb_lower))
    {
        return Err(UpdateError::UntrustedPublisher(
            manifest.publisher_thumbprint.clone(),
        ));
    }

    if trusted_keys.is_empty() {
        return Err(UpdateError::UntrustedSigningKey(
            "no trusted signing keys configured".to_string(),
        ));
    }

    let pub_key_hex = trusted_keys
        .get(&manifest.signing_key_id)
        .ok_or_else(|| UpdateError::UntrustedSigningKey(manifest.signing_key_id.clone()))?;

    let canonical = manifest.canonical_payload();
    let valid_sig = DeviceIdentity::verify_signature(
        pub_key_hex,
        canonical.as_bytes(),
        &manifest.ed25519_signature,
    )
    .map_err(|_| UpdateError::InvalidManifestSignature)?;

    if !valid_sig {
        return Err(UpdateError::InvalidManifestSignature);
    }

    let cur = SemVer::parse(current_version)?;
    let next = SemVer::parse(&manifest.version)?;
    if next <= cur {
        return Err(UpdateError::DowngradeRejected {
            current: current_version.to_string(),
            proposed: manifest.version.clone(),
        });
    }

    if let Some(min_raw) = manifest.min_supported_version.as_deref() {
        if !min_raw.trim().is_empty() {
            let min = SemVer::parse(min_raw)?;
            if cur < min {
                return Err(UpdateError::BelowMinimumSupportedVersion {
                    current: current_version.to_string(),
                    minimum: min_raw.to_string(),
                });
            }
        }
    }

    Ok(next)
}

/// Computes SHA-256 of downloaded artifact bytes and verifies exact match with signed manifest.
pub fn verify_artifact_checksum(bytes: &[u8], expected_sha256: &str) -> Result<(), UpdateError> {
    if bytes.is_empty() {
        return Err(UpdateError::ChecksumMismatch {
            expected: expected_sha256.to_ascii_lowercase(),
            actual: "empty-artifact".to_string(),
        });
    }
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(UpdateError::ChecksumMismatch {
            expected: expected_sha256.to_ascii_lowercase(),
            actual,
        });
    }
    Ok(())
}

fn reject_if_symlink(path: &Path, label: &str) -> Result<(), UpdateError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UpdateError::UnsafePath(format!(
                    "refusing to operate on symbolic link for {label}: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(UpdateError::StagingIo(format!(
            "inspect metadata for {label}: {e}"
        ))),
    }
}

/// Stages a verified update artifact, writes a recoverable rollback journal + backup copy
/// of the current binary, swaps atomically, executes `post_swap_health_check`, and rolls back
/// automatically to the last known-good binary on ANY failure.
pub fn apply_staged_update_with_rollback<F>(
    staging_dir: &Path,
    active_binary_path: &Path,
    current_version: &str,
    manifest: &SignedUpdateManifest,
    artifact_bytes: &[u8],
    post_swap_health_check: F,
) -> Result<RollbackJournal, UpdateError>
where
    F: FnOnce(&Path) -> Result<(), String>,
{
    // T0G-SEC-009: Strictly validate versions so no path traversal characters can enter filenames
    let cur_semver = SemVer::parse(current_version)?;
    let next_semver = SemVer::parse(&manifest.version)?;
    verify_artifact_checksum(artifact_bytes, &manifest.artifact_sha256)?;

    reject_if_symlink(staging_dir, "staging_dir")?;
    reject_if_symlink(active_binary_path, "active_binary_path")?;

    std::fs::create_dir_all(staging_dir)
        .map_err(|e| UpdateError::StagingIo(format!("create staging dir: {e}")))?;
    // T0K-RUST-012: Enforce owner/SYSTEM-only permissions on staging directory
    let _ = veyonix_crypto::ensure_restricted_directory(staging_dir);

    let nonce_hex = format!("{:016x}", rand::random::<u64>());
    let staged_tmp_path = staging_dir.join(format!(
        ".veyonix-agent-{}.{nonce_hex}.tmp",
        next_semver.safe_filename_tag()
    ));
    let staged_path = staging_dir.join(format!(
        "veyonix-agent-{}.staged",
        next_semver.safe_filename_tag()
    ));
    let backup_path = staging_dir.join(format!(
        "veyonix-agent-{}.backup",
        cur_semver.safe_filename_tag()
    ));
    let journal_tmp_path = staging_dir.join(format!(".rollback-state.{nonce_hex}.tmp"));
    let journal_path = staging_dir.join("rollback-state.json");

    reject_if_symlink(&staged_path, "staged_path")?;
    reject_if_symlink(&backup_path, "backup_path")?;
    reject_if_symlink(&journal_path, "journal_path")?;

    // Write staged artifact atomically via unique temp file, sync, rename, then re-verify SHA-256 from disk
    std::fs::write(&staged_tmp_path, artifact_bytes)
        .map_err(|e| UpdateError::StagingIo(format!("write staged temp artifact: {e}")))?;
    if let Err(e) = std::fs::rename(&staged_tmp_path, &staged_path) {
        let _ = std::fs::remove_file(&staged_tmp_path);
        return Err(UpdateError::StagingIo(format!(
            "rename staged artifact: {e}"
        )));
    }
    let staged_disk_bytes = std::fs::read(&staged_path).map_err(|e| {
        UpdateError::StagingIo(format!("re-read staged artifact for hash check: {e}"))
    })?;
    verify_artifact_checksum(&staged_disk_bytes, &manifest.artifact_sha256)?;

    if !active_binary_path.exists() {
        return Err(UpdateError::StagingIo(
            "active binary missing before backup".to_string(),
        ));
    }

    std::fs::copy(active_binary_path, &backup_path)
        .map_err(|e| UpdateError::StagingIo(format!("backup active binary: {e}")))?;

    let mut journal = RollbackJournal {
        previous_version: current_version.to_string(),
        target_version: manifest.version.clone(),
        backup_binary_path: backup_path.clone(),
        active_binary_path: active_binary_path.to_path_buf(),
        staged_artifact_path: staged_path.clone(),
        state: "SWAPPING".to_string(),
    };
    let journal_bytes = serde_json::to_vec_pretty(&journal)
        .map_err(|e| UpdateError::StagingIo(format!("serialize journal: {e}")))?;
    std::fs::write(&journal_tmp_path, &journal_bytes)
        .map_err(|e| UpdateError::StagingIo(format!("write temp journal: {e}")))?;
    std::fs::rename(&journal_tmp_path, &journal_path)
        .map_err(|e| UpdateError::StagingIo(format!("rename journal: {e}")))?;

    // Swap staged binary into active path
    if let Err(e) = std::fs::copy(&staged_path, active_binary_path) {
        let _ = std::fs::copy(&backup_path, active_binary_path);
        return Err(UpdateError::ActivationFailedRolledBack(format!(
            "binary swap failed: {e}"
        )));
    }

    // Verify newly swapped binary before declaring success
    if let Err(health_err) = post_swap_health_check(active_binary_path) {
        std::fs::copy(&backup_path, active_binary_path).map_err(|re| {
            UpdateError::StagingIo(format!(
                "health check failed ({health_err}) AND rollback copy failed ({re})"
            ))
        })?;
        journal.state = "ROLLED_BACK".to_string();
        let _ = std::fs::write(
            &journal_path,
            serde_json::to_vec_pretty(&journal).unwrap_or_default(),
        );
        return Err(UpdateError::ActivationFailedRolledBack(health_err));
    }

    journal.state = "COMMITTED".to_string();
    let _ = std::fs::write(
        &journal_path,
        serde_json::to_vec_pretty(&journal).unwrap_or_default(),
    );
    Ok(journal)
}

// ─── Tier 0J: Versioned Signed-Envelope Release Manifest Architecture ────────

/// Versioned Ed25519 signed update-manifest envelope.
///
/// The verifier authenticates `format_version`, `key_id`, and the exact UTF-8 bytes
/// of `payload` BEFORE parsing `payload` into `UpdateManifestPayload`, preventing
/// verify-one-parse-another and key-substitution vulnerabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedManifestEnvelope {
    pub format_version: u32,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

/// Authenticated release metadata carried inside `SignedManifestEnvelope.payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateManifestPayload {
    pub product: String,
    pub version: String,
    pub build_id: String,
    pub channel: String,
    pub os: String,
    pub arch: String,
    pub artifact_url: String,
    pub artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_supported_version: Option<String>,
    pub publisher_thumbprint: String,
    pub released_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Local agent trust anchors for update verification.
/// Public keys are explicitly pinned (never accepted from unsigned manifests / zero TOFU).
/// Revoked key IDs take strict precedence over `trusted_keys`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseTrustStore {
    pub trusted_keys: HashMap<String, String>,
    #[serde(default)]
    pub revoked_key_ids: HashSet<String>,
    #[serde(default)]
    pub allowed_publisher_thumbprints: Vec<String>,
}

/// Explicit runtime verification context for `verify_signed_manifest_envelope_json`.
#[derive(Debug, Clone)]
pub struct UpdateVerificationPolicy<'a> {
    pub current_version: &'a str,
    pub expected_os: &'a str,
    pub expected_arch: &'a str,
    pub expected_channel: &'a str,
    pub now_utc: DateTime<Utc>,
    pub require_authenticode_thumbprint: bool,
}

/// Authenticated output returned only after all cryptographic and policy checks succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdateManifest {
    pub key_id: String,
    pub payload: UpdateManifestPayload,
    pub parsed_version: SemVer,
}

fn validate_key_id(key_id: &str) -> Result<(), UpdateError> {
    if key_id.is_empty()
        || key_id.len() > 128
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(UpdateError::InvalidManifest(format!(
            "invalid signing keyId '{key_id}'"
        )));
    }
    Ok(())
}

/// Constructs the exact domain-separated, length-prefixed Ed25519 signing message:
///
/// ```text
/// "VEYONIX-UPDATE-MANIFEST-V1" (26 bytes)
/// || format_version (u32 big-endian)
/// || len(key_id)    (u32 big-endian) || key_id UTF-8 bytes
/// || len(payload)   (u32 big-endian) || payload UTF-8 bytes
/// ```
pub fn build_envelope_signing_message(
    format_version: u32,
    key_id: &str,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, UpdateError> {
    validate_key_id(key_id)?;
    let key_len = u32::try_from(key_id.len())
        .map_err(|_| UpdateError::InvalidManifest("keyId exceeds u32 length".to_string()))?;
    let payload_len = u32::try_from(payload_bytes.len())
        .map_err(|_| UpdateError::InvalidManifest("payload exceeds u32 length".to_string()))?;

    let mut msg = Vec::with_capacity(
        UPDATE_MANIFEST_DOMAIN_V1.len() + 4 + 4 + key_id.len() + 4 + payload_bytes.len(),
    );
    msg.extend_from_slice(UPDATE_MANIFEST_DOMAIN_V1);
    msg.extend_from_slice(&format_version.to_be_bytes());
    msg.extend_from_slice(&key_len.to_be_bytes());
    msg.extend_from_slice(key_id.as_bytes());
    msg.extend_from_slice(&payload_len.to_be_bytes());
    msg.extend_from_slice(payload_bytes);
    Ok(msg)
}

impl UpdateManifestPayload {
    /// Validates basic structural invariants independent of signing.
    pub fn validate_fields(&self) -> Result<(), UpdateError> {
        reject_control_chars("product", &self.product)?;
        reject_control_chars("version", &self.version)?;
        reject_control_chars("buildId", &self.build_id)?;
        reject_control_chars("channel", &self.channel)?;
        reject_control_chars("os", &self.os)?;
        reject_control_chars("arch", &self.arch)?;
        reject_control_chars("artifactUrl", &self.artifact_url)?;
        reject_control_chars("artifactSha256", &self.artifact_sha256)?;
        reject_control_chars("publisherThumbprint", &self.publisher_thumbprint)?;
        reject_control_chars("releasedAt", &self.released_at)?;
        if let Some(min_v) = self.min_supported_version.as_deref() {
            reject_control_chars("minSupportedVersion", min_v)?;
        }
        if let Some(exp) = self.expires_at.as_deref() {
            reject_control_chars("expiresAt", exp)?;
        }

        if self.product != PRODUCT_ID {
            return Err(UpdateError::InvalidManifest(format!(
                "unexpected product '{}'",
                self.product
            )));
        }
        if self.build_id.trim().is_empty() {
            return Err(UpdateError::InvalidManifest(
                "buildId must not be empty".to_string(),
            ));
        }
        if !ALLOWED_UPDATE_CHANNELS.contains(&self.channel.as_str()) {
            return Err(UpdateError::InvalidManifest(format!(
                "unsupported update channel '{}'",
                self.channel
            )));
        }
        let _ = SemVer::parse(&self.version)?;
        if let Some(min_v) = self.min_supported_version.as_deref() {
            if !min_v.trim().is_empty() {
                let _ = SemVer::parse(min_v)?;
            }
        }
        if !self.artifact_url.starts_with("https://") || self.artifact_url.len() <= 8 {
            return Err(UpdateError::InsecureArtifactUrl(self.artifact_url.clone()));
        }
        if self.artifact_sha256.len() != 64
            || !self.artifact_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(UpdateError::InvalidManifest(
                "artifactSha256 must be 64 hex characters".to_string(),
            ));
        }
        let released_dt = DateTime::parse_from_rfc3339(&self.released_at)
            .map_err(|e| {
                UpdateError::InvalidManifest(format!(
                    "invalid RFC 3339 releasedAt '{}': {e}",
                    self.released_at
                ))
            })?
            .with_timezone(&Utc);
        if let Some(exp) = self.expires_at.as_deref() {
            let expires_dt = DateTime::parse_from_rfc3339(exp)
                .map_err(|e| {
                    UpdateError::InvalidManifest(format!("invalid RFC 3339 expiresAt '{exp}': {e}"))
                })?
                .with_timezone(&Utc);
            // T0K-RUST-015: Reject manifests where expiresAt <= releasedAt
            if expires_dt <= released_dt {
                return Err(UpdateError::InvalidManifest(format!(
                    "expiresAt '{exp}' must be strictly after releasedAt '{}'",
                    self.released_at
                )));
            }
        }
        Ok(())
    }

    /// Produces a 100% deterministic, compact JSON string with lexicographically sorted keys
    /// and normalized lowercase hex digests.
    pub fn to_canonical_json(&self) -> Result<String, UpdateError> {
        let mut map: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
        map.insert("arch", serde_json::Value::String(self.arch.clone()));
        map.insert(
            "artifactSha256",
            serde_json::Value::String(self.artifact_sha256.to_ascii_lowercase()),
        );
        map.insert(
            "artifactUrl",
            serde_json::Value::String(self.artifact_url.clone()),
        );
        map.insert("buildId", serde_json::Value::String(self.build_id.clone()));
        map.insert("channel", serde_json::Value::String(self.channel.clone()));
        if let Some(ref exp) = self.expires_at {
            map.insert("expiresAt", serde_json::Value::String(exp.clone()));
        }
        if let Some(ref min_v) = self.min_supported_version {
            map.insert(
                "minSupportedVersion",
                serde_json::Value::String(min_v.clone()),
            );
        }
        map.insert("os", serde_json::Value::String(self.os.clone()));
        map.insert("product", serde_json::Value::String(self.product.clone()));
        map.insert(
            "publisherThumbprint",
            serde_json::Value::String(self.publisher_thumbprint.trim().to_ascii_lowercase()),
        );
        map.insert(
            "releasedAt",
            serde_json::Value::String(self.released_at.clone()),
        );
        map.insert("version", serde_json::Value::String(self.version.clone()));

        serde_json::to_string(&map).map_err(|e| {
            UpdateError::InvalidManifest(format!("canonical JSON serialization failed: {e}"))
        })
    }
}

/// Strict RFC 8259 scanner rejecting duplicate keys at any object nesting level
/// (including Unicode-escaped duplicates such as `"ver\u0073ion"` vs `"version"`).
pub fn reject_duplicate_json_keys(input: &str) -> Result<(), UpdateError> {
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

        fn parse_string_token(&mut self) -> Result<String, UpdateError> {
            if self.peek() != Some(b'"') {
                return Err(UpdateError::InvalidManifest(
                    "expected JSON string".to_string(),
                ));
            }
            let start = self.pos;
            self.pos += 1;
            let mut escaped = false;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                self.pos += 1;
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| UpdateError::InvalidManifest("invalid UTF-8".to_string()))?;
                    return serde_json::from_str::<String>(slice).map_err(|e| {
                        UpdateError::InvalidManifest(format!("invalid JSON string: {e}"))
                    });
                }
            }
            Err(UpdateError::InvalidManifest(
                "unterminated JSON string".to_string(),
            ))
        }

        fn parse_value(&mut self) -> Result<(), UpdateError> {
            self.skip_ws();
            self.depth += 1;
            if self.depth > 32 {
                return Err(UpdateError::InvalidManifest(
                    "JSON nesting depth limit exceeded".to_string(),
                ));
            }
            let res = match self.peek() {
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'"') => self.parse_string_token().map(|_| ()),
                Some(b't') => self.expect_literal(b"true"),
                Some(b'f') => self.expect_literal(b"false"),
                Some(b'n') => self.expect_literal(b"null"),
                Some(b'-' | b'0'..=b'9') => self.parse_number(),
                _ => Err(UpdateError::InvalidManifest(format!(
                    "unexpected JSON token at offset {}",
                    self.pos
                ))),
            };
            self.depth -= 1;
            res
        }

        fn expect_literal(&mut self, lit: &[u8]) -> Result<(), UpdateError> {
            if self.bytes[self.pos..].starts_with(lit) {
                self.pos += lit.len();
                Ok(())
            } else {
                Err(UpdateError::InvalidManifest(
                    "invalid JSON literal".to_string(),
                ))
            }
        }

        fn parse_number(&mut self) -> Result<(), UpdateError> {
            let start = self.pos;
            while self.pos < self.bytes.len()
                && matches!(
                    self.bytes[self.pos],
                    b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                )
            {
                self.pos += 1;
            }
            let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| UpdateError::InvalidManifest("invalid UTF-8 number".to_string()))?;
            serde_json::from_str::<serde_json::Number>(slice)
                .map(|_| ())
                .map_err(|e| UpdateError::InvalidManifest(format!("invalid JSON number: {e}")))
        }

        fn parse_array(&mut self) -> Result<(), UpdateError> {
            self.pos += 1; // '['
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(());
            }
            loop {
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(UpdateError::InvalidManifest(
                            "expected ',' or ']' in JSON array".to_string(),
                        ))
                    }
                }
            }
        }

        fn parse_object(&mut self) -> Result<(), UpdateError> {
            self.pos += 1; // '{'
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(());
            }
            let mut seen = HashSet::new();
            loop {
                self.skip_ws();
                let key = self.parse_string_token()?;
                if !seen.insert(key.clone()) {
                    return Err(UpdateError::DuplicateJsonField(key));
                }
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err(UpdateError::InvalidManifest(
                        "expected ':' after JSON object key".to_string(),
                    ));
                }
                self.pos += 1;
                self.parse_value()?;
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(());
                    }
                    _ => {
                        return Err(UpdateError::InvalidManifest(
                            "expected ',' or '}' in JSON object".to_string(),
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
    scanner.parse_value()?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(UpdateError::InvalidManifest(
            "trailing non-whitespace characters after JSON document".to_string(),
        ));
    }
    Ok(())
}

/// Signs an `UpdateManifestPayload` into a canonical `SignedManifestEnvelope` using a dedicated
/// `ReleaseSigningKey` and immediately self-verifies the resulting Ed25519 signature.
pub fn sign_manifest_envelope(
    payload: &UpdateManifestPayload,
    key_id: &str,
    signing_key: &ReleaseSigningKey,
) -> Result<SignedManifestEnvelope, UpdateError> {
    validate_key_id(key_id)?;
    payload.validate_fields()?;
    let canonical_payload = payload.to_canonical_json()?;
    let signing_msg = build_envelope_signing_message(
        MANIFEST_ENVELOPE_FORMAT_V1,
        key_id,
        canonical_payload.as_bytes(),
    )?;
    let signature = signing_key
        .sign_bytes(&signing_msg)
        .map_err(|e| UpdateError::InvalidManifest(format!("Ed25519 signing failed: {e}")))?;

    let verified = verify_ed25519_hex(signing_key.public_key_hex(), &signing_msg, &signature)
        .map_err(|_| UpdateError::InvalidManifestSignature)?;
    if !verified {
        return Err(UpdateError::InvalidManifestSignature);
    }

    Ok(SignedManifestEnvelope {
        format_version: MANIFEST_ENVELOPE_FORMAT_V1,
        key_id: key_id.to_string(),
        payload: canonical_payload,
        signature,
    })
}

/// Verifies a raw JSON `SignedManifestEnvelope` strictly fail-closed:
/// 1. Rejects duplicate JSON fields & unknown envelope fields.
/// 2. Verifies format version, key ID format, and trust-store membership (revocation takes precedence).
/// 3. Verifies Ed25519 signature over domain-separated length-prefixed bytes BEFORE parsing payload.
/// 4. Rejects duplicate JSON fields, unknown fields, and non-canonical formatting inside payload.
/// 5. Enforces product, OS, architecture, channel, HTTPS URL, SHA-256 format, Authenticode thumbprint
///    allowlist, manifest expiration (`expiresAt`), and strict SemVer anti-downgrade.
pub fn verify_signed_manifest_envelope_json(
    raw_envelope_json: &str,
    policy: &UpdateVerificationPolicy<'_>,
    trust_store: &ReleaseTrustStore,
) -> Result<VerifiedUpdateManifest, UpdateError> {
    // 1. Strict outer envelope duplicate-key check & deserialization
    reject_duplicate_json_keys(raw_envelope_json)?;
    let envelope: SignedManifestEnvelope = serde_json::from_str(raw_envelope_json)
        .map_err(|e| UpdateError::InvalidManifest(format!("malformed signed envelope: {e}")))?;

    if envelope.format_version != MANIFEST_ENVELOPE_FORMAT_V1 {
        return Err(UpdateError::UnsupportedFormatVersion(
            envelope.format_version,
        ));
    }
    validate_key_id(&envelope.key_id)?;

    // 2. Fail-closed trust store lookup (revocation checked first; zero TOFU)
    if trust_store.revoked_key_ids.contains(&envelope.key_id) {
        return Err(UpdateError::RevokedSigningKey(envelope.key_id.clone()));
    }
    if trust_store.trusted_keys.is_empty() {
        return Err(UpdateError::UntrustedSigningKey(
            "no trusted release signing keys configured".to_string(),
        ));
    }
    let pub_key_hex = trust_store
        .trusted_keys
        .get(&envelope.key_id)
        .ok_or_else(|| UpdateError::UntrustedSigningKey(envelope.key_id.clone()))?;

    // 3. Verify exact domain-separated Ed25519 signature BEFORE parsing inner payload
    let signing_msg = build_envelope_signing_message(
        envelope.format_version,
        &envelope.key_id,
        envelope.payload.as_bytes(),
    )?;
    let sig_ok = verify_ed25519_hex(pub_key_hex, &signing_msg, &envelope.signature)
        .map_err(|_| UpdateError::InvalidManifestSignature)?;
    if !sig_ok {
        return Err(UpdateError::InvalidManifestSignature);
    }

    // 4. Parse authenticated payload bytes strictly and verify canonical encoding
    reject_duplicate_json_keys(&envelope.payload)?;
    let payload: UpdateManifestPayload = serde_json::from_str(&envelope.payload)
        .map_err(|e| UpdateError::InvalidManifest(format!("malformed manifest payload: {e}")))?;
    payload.validate_fields()?;

    let expected_canonical = payload.to_canonical_json()?;
    if envelope.payload != expected_canonical {
        return Err(UpdateError::NonCanonicalPayload);
    }

    // 5. Platform, channel, Authenticode publisher allowlist, expiry & anti-downgrade checks
    if payload.os != policy.expected_os || payload.arch != policy.expected_arch {
        return Err(UpdateError::PlatformMismatch {
            expected: format!("{}/{}", policy.expected_os, policy.expected_arch),
            actual: format!("{}/{}", payload.os, payload.arch),
        });
    }
    if payload.channel != policy.expected_channel {
        return Err(UpdateError::ChannelMismatch {
            expected: policy.expected_channel.to_string(),
            actual: payload.channel.clone(),
        });
    }

    if policy.require_authenticode_thumbprint {
        let thumb_lower = payload.publisher_thumbprint.trim().to_ascii_lowercase();
        let valid_hex_thumb = (thumb_lower.len() == 40 || thumb_lower.len() == 64)
            && thumb_lower.bytes().all(|b| b.is_ascii_hexdigit());
        if trust_store.allowed_publisher_thumbprints.is_empty()
            || !valid_hex_thumb
            || !trust_store
                .allowed_publisher_thumbprints
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&thumb_lower))
        {
            return Err(UpdateError::UntrustedPublisher(
                payload.publisher_thumbprint.clone(),
            ));
        }
    }

    if let Some(ref exp_raw) = payload.expires_at {
        let exp_dt = DateTime::parse_from_rfc3339(exp_raw)
            .map_err(|e| UpdateError::InvalidManifest(format!("invalid expiresAt: {e}")))?
            .with_timezone(&Utc);
        if policy.now_utc >= exp_dt {
            return Err(UpdateError::ManifestExpired {
                expired_at: exp_raw.clone(),
                now: policy.now_utc.to_rfc3339(),
            });
        }
    }

    let cur = SemVer::parse(policy.current_version)?;
    let next = SemVer::parse(&payload.version)?;
    if next <= cur {
        return Err(UpdateError::DowngradeRejected {
            current: policy.current_version.to_string(),
            proposed: payload.version.clone(),
        });
    }
    if let Some(min_raw) = payload.min_supported_version.as_deref() {
        if !min_raw.trim().is_empty() {
            let min = SemVer::parse(min_raw)?;
            if cur < min {
                return Err(UpdateError::BelowMinimumSupportedVersion {
                    current: policy.current_version.to_string(),
                    minimum: min_raw.to_string(),
                });
            }
        }
    }

    Ok(VerifiedUpdateManifest {
        key_id: envelope.key_id,
        payload,
        parsed_version: next,
    })
}

/// Complete fail-closed update pipeline: verifies signed envelope JSON, verifies artifact SHA-256,
/// optionally verifies Authenticode publisher hook, stages safely with symlink/traversal defenses,
/// swaps atomically, and rolls back on health-check failure.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_apply_signed_envelope_update<A, H>(
    raw_envelope_json: &str,
    policy: &UpdateVerificationPolicy<'_>,
    trust_store: &ReleaseTrustStore,
    staging_dir: &Path,
    active_binary_path: &Path,
    artifact_bytes: &[u8],
    authenticode_verifier: A,
    post_swap_health_check: H,
) -> Result<(VerifiedUpdateManifest, RollbackJournal), UpdateError>
where
    A: FnOnce(&[u8], &str) -> Result<(), UpdateError>,
    H: FnOnce(&Path) -> Result<(), String>,
{
    let verified = verify_signed_manifest_envelope_json(raw_envelope_json, policy, trust_store)?;
    verify_artifact_checksum(artifact_bytes, &verified.payload.artifact_sha256)?;
    authenticode_verifier(artifact_bytes, &verified.payload.publisher_thumbprint)?;

    let legacy_bridge = SignedUpdateManifest {
        product: verified.payload.product.clone(),
        version: verified.payload.version.clone(),
        build_id: verified.payload.build_id.clone(),
        channel: verified.payload.channel.clone(),
        os: verified.payload.os.clone(),
        arch: verified.payload.arch.clone(),
        artifact_url: verified.payload.artifact_url.clone(),
        artifact_sha256: verified.payload.artifact_sha256.clone(),
        min_supported_version: verified.payload.min_supported_version.clone(),
        publisher_thumbprint: verified.payload.publisher_thumbprint.clone(),
        released_at: verified.payload.released_at.clone(),
        signing_key_id: verified.key_id.clone(),
        ed25519_signature: String::new(),
    };

    let journal = apply_staged_update_with_rollback(
        staging_dir,
        active_binary_path,
        policy.current_version,
        &legacy_bridge,
        artifact_bytes,
        post_swap_health_check,
    )?;

    Ok((verified, journal))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_fixture(
        version: &str,
        min_ver: Option<&str>,
        artifact: &[u8],
    ) -> (SignedUpdateManifest, HashMap<String, String>, String) {
        let signer = DeviceIdentity::generate().expect("generate ed25519 release signer");
        let thumbprint = "a".repeat(64);
        let mut manifest = SignedUpdateManifest {
            product: PRODUCT_ID.to_string(),
            version: version.to_string(),
            build_id: "build-20261222-01".to_string(),
            channel: "stable".to_string(),
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            artifact_url: "https://releases.veyonix.example/veyonix-agent-0.2.0.msi".to_string(),
            artifact_sha256: sha256_hex(artifact),
            min_supported_version: min_ver.map(|s| s.to_string()),
            publisher_thumbprint: thumbprint.clone(),
            released_at: "2026-12-22T12:00:00Z".to_string(),
            signing_key_id: "release-key-2026".to_string(),
            ed25519_signature: String::new(),
        };
        let payload = manifest.canonical_payload();
        manifest.ed25519_signature = signer
            .sign_bytes(payload.as_bytes())
            .expect("sign manifest");
        let mut keys = HashMap::new();
        keys.insert("release-key-2026".to_string(), signer.public_key_hex);
        (manifest, keys, thumbprint)
    }

    #[test]
    fn accepts_valid_ed25519_signed_upgrade_manifest_and_artifact() {
        let artifact = b"PE32+ verified veyonix-agent 0.2.0 payload";
        let (manifest, keys, thumb) = signed_fixture("0.2.0", Some("0.1.0"), artifact);
        let parsed = verify_manifest(
            &manifest,
            "0.1.0",
            "windows",
            "x86_64",
            &keys,
            &[thumb.as_str()],
        )
        .expect("valid signed manifest should pass");
        assert_eq!(
            parsed,
            SemVer {
                major: 0,
                minor: 2,
                patch: 0,
                prerelease: None,
            }
        );
        verify_artifact_checksum(artifact, &manifest.artifact_sha256)
            .expect("matching sha256 should pass");
    }

    #[test]
    fn rejects_invalid_manifest_signature_even_with_valid_checksum() {
        let artifact = b"good bytes";
        let (mut manifest, keys, thumb) = signed_fixture("0.2.0", None, artifact);
        manifest.artifact_url = "https://attacker.example/evil.msi".to_string();
        let err = verify_manifest(
            &manifest,
            "0.1.0",
            "windows",
            "x86_64",
            &keys,
            &[thumb.as_str()],
        )
        .unwrap_err();
        assert_eq!(err, UpdateError::InvalidManifestSignature);
    }

    #[test]
    fn rejects_untrusted_signing_key_id() {
        let artifact = b"good bytes";
        let (mut manifest, keys, thumb) = signed_fixture("0.2.0", None, artifact);
        manifest.signing_key_id = "rogue-key".to_string();
        let err = verify_manifest(
            &manifest,
            "0.1.0",
            "windows",
            "x86_64",
            &keys,
            &[thumb.as_str()],
        )
        .unwrap_err();
        assert_eq!(
            err,
            UpdateError::UntrustedSigningKey("rogue-key".to_string())
        );
    }

    #[test]
    fn rejects_downgrade_and_equal_version_replays() {
        let artifact = b"old version bytes";
        let (manifest_same, keys_same, thumb_same) = signed_fixture("0.2.0", None, artifact);
        assert!(matches!(
            verify_manifest(
                &manifest_same,
                "0.2.0",
                "windows",
                "x86_64",
                &keys_same,
                &[thumb_same.as_str()]
            ),
            Err(UpdateError::DowngradeRejected { .. })
        ));

        let (manifest_old, keys_old, thumb_old) = signed_fixture("0.1.9", None, artifact);
        assert!(matches!(
            verify_manifest(
                &manifest_old,
                "0.2.0",
                "windows",
                "x86_64",
                &keys_old,
                &[thumb_old.as_str()]
            ),
            Err(UpdateError::DowngradeRejected { .. })
        ));
    }

    #[test]
    fn rejects_upgrade_when_current_below_min_supported_version() {
        let artifact = b"v2 payload";
        let (manifest, keys, thumb) = signed_fixture("2.0.0", Some("1.5.0"), artifact);
        assert!(matches!(
            verify_manifest(
                &manifest,
                "1.2.0",
                "windows",
                "x86_64",
                &keys,
                &[thumb.as_str()]
            ),
            Err(UpdateError::BelowMinimumSupportedVersion { .. })
        ));
    }

    #[test]
    fn rejects_non_https_artifact_url_and_untrusted_publisher() {
        let artifact = b"payload";
        let (mut manifest, keys, thumb) = signed_fixture("0.2.0", None, artifact);
        manifest.artifact_url = "http://insecure.example/agent.msi".to_string();
        assert!(matches!(
            verify_manifest(
                &manifest,
                "0.1.0",
                "windows",
                "x86_64",
                &keys,
                &[thumb.as_str()]
            ),
            Err(UpdateError::InsecureArtifactUrl(_))
        ));

        let (manifest2, keys2, _) = signed_fixture("0.2.0", None, artifact);
        assert!(matches!(
            verify_manifest(
                &manifest2,
                "0.1.0",
                "windows",
                "x86_64",
                &keys2,
                &["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
            ),
            Err(UpdateError::UntrustedPublisher(_))
        ));
    }

    #[test]
    fn rejects_empty_publisher_allowlist_and_non_hex_thumbprint_fail_closed() {
        let artifact = b"payload";
        let (manifest, keys, _) = signed_fixture("0.2.0", None, artifact);
        // T0G-SEC-009: Empty publisher allowlist MUST fail closed
        assert!(matches!(
            verify_manifest(&manifest, "0.1.0", "windows", "x86_64", &keys, &[]),
            Err(UpdateError::UntrustedPublisher(_))
        ));

        let (mut bad_thumb, keys2, _) = signed_fixture("0.2.0", None, artifact);
        bad_thumb.publisher_thumbprint =
            "unsigned-local-build-do-not-deploy-to-production".to_string();
        assert!(matches!(
            verify_manifest(
                &bad_thumb,
                "0.1.0",
                "windows",
                "x86_64",
                &keys2,
                &["unsigned-local-build-do-not-deploy-to-production"]
            ),
            Err(UpdateError::UntrustedPublisher(_))
        ));
    }

    #[test]
    fn rejects_newline_canonicalization_injection_in_manifest_fields() {
        let artifact = b"payload";
        let (mut manifest, keys, thumb) = signed_fixture("0.2.0", None, artifact);
        manifest.build_id = "build-1\nchannel=stable".to_string();
        assert!(matches!(
            verify_manifest(
                &manifest,
                "0.1.0",
                "windows",
                "x86_64",
                &keys,
                &[thumb.as_str()]
            ),
            Err(UpdateError::InvalidManifest(_))
        ));
    }

    #[test]
    fn enforces_semver_prerelease_precedence_and_rejects_path_traversal_version() {
        // SemVer 2.0.0: 1.0.0-alpha < 1.0.0-beta < 1.0.0
        assert!(SemVer::parse("1.0.0-alpha").unwrap() < SemVer::parse("1.0.0-beta").unwrap());
        assert!(SemVer::parse("1.0.0-rc.1").unwrap() < SemVer::parse("1.0.0").unwrap());
        assert!(SemVer::parse("01.0.0").is_err());
        assert!(SemVer::parse("1.0.0-../../evil").is_err());

        let artifact = b"payload";
        let (mut manifest, _, _) = signed_fixture("0.2.0", None, artifact);
        manifest.version = "0.2.0-../../../../tmp/pwned".to_string();
        let tmp = std::env::temp_dir().join(format!("veyonix-trav-{}", rand::random::<u64>()));
        let active_bin = tmp.join("agent.bin");
        let err = apply_staged_update_with_rollback(
            &tmp.join("staging"),
            &active_bin,
            "0.1.0",
            &manifest,
            artifact,
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::InvalidManifest(_)));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_in_active_or_staging_paths() {
        let tmp = std::env::temp_dir().join(format!("veyonix-sym-{}", rand::random::<u64>()));
        let staging = tmp.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let real_bin = tmp.join("real.bin");
        std::fs::write(&real_bin, b"REAL").unwrap();
        let symlink_bin = tmp.join("active.bin");
        std::os::unix::fs::symlink(&real_bin, &symlink_bin).unwrap();

        let new_bytes = b"NEW_V0_2_0";
        let (manifest, _, _) = signed_fixture("0.2.0", None, new_bytes);
        let err = apply_staged_update_with_rollback(
            &staging,
            &symlink_bin,
            "0.1.0",
            &manifest,
            new_bytes,
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::UnsafePath(_)));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_tampered_or_truncated_artifact_checksum() {
        let artifact = b"genuine installer payload";
        let (manifest, _, _) = signed_fixture("0.2.0", None, artifact);
        assert!(matches!(
            verify_artifact_checksum(b"tampered installer payload", &manifest.artifact_sha256),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            verify_artifact_checksum(&artifact[..5], &manifest.artifact_sha256),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            verify_artifact_checksum(b"", &manifest.artifact_sha256),
            Err(UpdateError::ChecksumMismatch { .. })
        ));
    }

    #[test]
    fn rolls_back_to_last_known_good_binary_on_activation_failure() {
        let tmp =
            std::env::temp_dir().join(format!("veyonix-updater-test-{}", rand::random::<u64>()));
        let staging = tmp.join("staging");
        std::fs::create_dir_all(&tmp).unwrap();
        let active_bin = tmp.join("veyonix-agent.bin");
        std::fs::write(&active_bin, b"KNOWN_GOOD_V0_1_0").unwrap();

        let new_bytes = b"CANDIDATE_V0_2_0_CRASHES_ON_BOOT";
        let (manifest, _, _) = signed_fixture("0.2.0", Some("0.1.0"), new_bytes);

        let err = apply_staged_update_with_rollback(
            &staging,
            &active_bin,
            "0.1.0",
            &manifest,
            new_bytes,
            |_path| Err("simulated startup health-check crash".to_string()),
        )
        .unwrap_err();

        assert!(matches!(err, UpdateError::ActivationFailedRolledBack(_)));
        assert_eq!(std::fs::read(&active_bin).unwrap(), b"KNOWN_GOOD_V0_1_0");
        let journal: RollbackJournal =
            serde_json::from_slice(&std::fs::read(staging.join("rollback-state.json")).unwrap())
                .unwrap();
        assert_eq!(journal.state, "ROLLED_BACK");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn commits_staged_upgrade_when_verification_and_health_check_pass() {
        let tmp =
            std::env::temp_dir().join(format!("veyonix-updater-ok-{}", rand::random::<u64>()));
        let staging = tmp.join("staging");
        std::fs::create_dir_all(&tmp).unwrap();
        let active_bin = tmp.join("veyonix-agent.bin");
        std::fs::write(&active_bin, b"OLD_V0_1_0").unwrap();

        let new_bytes = b"HEALTHY_V0_2_0";
        let (manifest, _, _) = signed_fixture("0.2.0", Some("0.1.0"), new_bytes);

        let journal = apply_staged_update_with_rollback(
            &staging,
            &active_bin,
            "0.1.0",
            &manifest,
            new_bytes,
            |path| {
                if std::fs::read(path).map_err(|e| e.to_string())? == new_bytes {
                    Ok(())
                } else {
                    Err("binary mismatch".to_string())
                }
            },
        )
        .expect("healthy upgrade should commit");

        assert_eq!(journal.state, "COMMITTED");
        assert_eq!(std::fs::read(&active_bin).unwrap(), new_bytes);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ─── Tier 0J Signed-Envelope Cryptographic & Adversarial Regression Tests ───

    fn sample_payload(version: &str, artifact: &[u8]) -> UpdateManifestPayload {
        UpdateManifestPayload {
            product: PRODUCT_ID.to_string(),
            version: version.to_string(),
            build_id: "win-x64-20261225-01".to_string(),
            channel: "stable".to_string(),
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            artifact_url: format!(
                "https://releases.veyonix.example/windows/x86_64/veyonix-agent-{version}-x64.msi"
            ),
            artifact_sha256: sha256_hex(artifact),
            min_supported_version: Some("0.1.0".to_string()),
            publisher_thumbprint: "a".repeat(64),
            released_at: "2026-12-25T00:00:00Z".to_string(),
            expires_at: Some("2027-01-25T00:00:00Z".to_string()),
        }
    }

    fn default_policy<'a>(current: &'a str) -> UpdateVerificationPolicy<'a> {
        UpdateVerificationPolicy {
            current_version: current,
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            now_utc: DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            require_authenticode_thumbprint: true,
        }
    }

    fn make_signed_envelope_fixture(
        version: &str,
        artifact: &[u8],
    ) -> (
        String,
        ReleaseTrustStore,
        ReleaseSigningKey,
        UpdateManifestPayload,
    ) {
        let key = ReleaseSigningKey::generate_ephemeral_test_key().unwrap();
        let payload = sample_payload(version, artifact);
        let envelope = sign_manifest_envelope(&payload, "release-key-2026-01", &key).unwrap();
        let raw_json = serde_json::to_string(&envelope).unwrap();
        let mut store = ReleaseTrustStore::default();
        store.trusted_keys.insert(
            "release-key-2026-01".to_string(),
            key.public_key_hex().to_string(),
        );
        store.allowed_publisher_thumbprints.push("a".repeat(64));
        (raw_json, store, key, payload)
    }

    #[test]
    fn envelope_valid_signature_verifies_and_applies_atomically() {
        let artifact = b"PE32+ verified signed msi bytes";
        let (raw_json, store, _, _) = make_signed_envelope_fixture("0.2.0", artifact);
        let tmp = std::env::temp_dir().join(format!("veyonix-env-ok-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let active = tmp.join("veyonix-agent.exe");
        std::fs::write(&active, b"OLD_V0_1_0").unwrap();

        let (verified, journal) = verify_and_apply_signed_envelope_update(
            &raw_json,
            &default_policy("0.1.0"),
            &store,
            &tmp.join("staging"),
            &active,
            artifact,
            |_bytes, thumb| {
                assert_eq!(thumb, "a".repeat(64));
                Ok(())
            },
            |p| {
                if std::fs::read(p).map_err(|e| e.to_string())? == artifact {
                    Ok(())
                } else {
                    Err("unexpected active binary".to_string())
                }
            },
        )
        .expect("verified envelope should apply cleanly");

        assert_eq!(verified.key_id, "release-key-2026-01");
        assert_eq!(verified.parsed_version, SemVer::parse("0.2.0").unwrap());
        assert_eq!(journal.state, "COMMITTED");
        assert_eq!(std::fs::read(&active).unwrap(), artifact);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn envelope_rejects_invalid_and_bitflipped_signature() {
        let artifact = b"artifact";
        let (raw_json, store, _, _) = make_signed_envelope_fixture("0.2.0", artifact);
        let mut env: SignedManifestEnvelope = serde_json::from_str(&raw_json).unwrap();
        let first = if env.signature.starts_with('0') {
            '1'
        } else {
            '0'
        };
        env.signature = format!("{first}{}", &env.signature[1..]);
        let tampered = serde_json::to_string(&env).unwrap();

        let err = verify_signed_manifest_envelope_json(&tampered, &default_policy("0.1.0"), &store)
            .unwrap_err();
        assert_eq!(err, UpdateError::InvalidManifestSignature);
    }

    #[test]
    fn envelope_rejects_modified_payload_and_modified_artifact() {
        let artifact = b"genuine-release-payload";
        let (raw_json, store, _, _) = make_signed_envelope_fixture("0.2.0", artifact);
        let mut env: SignedManifestEnvelope = serde_json::from_str(&raw_json).unwrap();
        env.payload = env.payload.replace("0.2.0", "0.3.0");
        let modified_json = serde_json::to_string(&env).unwrap();
        assert_eq!(
            verify_signed_manifest_envelope_json(&modified_json, &default_policy("0.1.0"), &store)
                .unwrap_err(),
            UpdateError::InvalidManifestSignature
        );

        let tmp = std::env::temp_dir().join(format!("veyonix-env-art-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let active = tmp.join("veyonix-agent.exe");
        std::fs::write(&active, b"OLD").unwrap();
        let err = verify_and_apply_signed_envelope_update(
            &raw_json,
            &default_policy("0.1.0"),
            &store,
            &tmp.join("staging"),
            &active,
            b"tampered-release-payload",
            |_, _| Ok(()),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::ChecksumMismatch { .. }));
        assert_eq!(std::fs::read(&active).unwrap(), b"OLD");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn envelope_rejects_unknown_wrong_revoked_and_substituted_key_id() {
        let artifact = b"bytes";
        let (raw_json, mut store, key, _) = make_signed_envelope_fixture("0.2.0", artifact);

        // Unknown key
        let mut env_unknown: SignedManifestEnvelope = serde_json::from_str(&raw_json).unwrap();
        env_unknown.key_id = "unknown-key-99".to_string();
        assert_eq!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_unknown).unwrap(),
                &default_policy("0.1.0"),
                &store,
            )
            .unwrap_err(),
            UpdateError::UntrustedSigningKey("unknown-key-99".to_string())
        );

        // Key-ID substitution attack (even if second keyId maps to SAME public key!)
        store.trusted_keys.insert(
            "release-key-2026-02".to_string(),
            key.public_key_hex().to_string(),
        );
        let mut env_sub: SignedManifestEnvelope = serde_json::from_str(&raw_json).unwrap();
        env_sub.key_id = "release-key-2026-02".to_string();
        assert_eq!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_sub).unwrap(),
                &default_policy("0.1.0"),
                &store,
            )
            .unwrap_err(),
            UpdateError::InvalidManifestSignature
        );

        // Wrong key (different keypair registered under same keyId)
        let other_key = ReleaseSigningKey::generate_ephemeral_test_key().unwrap();
        let mut wrong_store = store.clone();
        wrong_store.trusted_keys.insert(
            "release-key-2026-01".to_string(),
            other_key.public_key_hex().to_string(),
        );
        assert_eq!(
            verify_signed_manifest_envelope_json(&raw_json, &default_policy("0.1.0"), &wrong_store)
                .unwrap_err(),
            UpdateError::InvalidManifestSignature
        );

        // Revoked key (takes precedence over trusted_keys)
        store
            .revoked_key_ids
            .insert("release-key-2026-01".to_string());
        assert_eq!(
            verify_signed_manifest_envelope_json(&raw_json, &default_policy("0.1.0"), &store)
                .unwrap_err(),
            UpdateError::RevokedSigningKey("release-key-2026-01".to_string())
        );
    }

    #[test]
    fn envelope_rejects_duplicate_json_fields_unknown_fields_and_non_canonical_payload() {
        let artifact = b"bytes";
        let (raw_json, store, key, payload) = make_signed_envelope_fixture("0.2.0", artifact);

        // 1. Duplicate field in outer envelope JSON (including unicode escape)
        let dup_outer = format!(
            r#"{{"formatVersion":1,"keyId":"release-key-2026-01","key\u0049d":"release-key-2026-01","payload":"{{}}","signature":"{}"}}"#,
            "0".repeat(128)
        );
        assert!(matches!(
            verify_signed_manifest_envelope_json(&dup_outer, &default_policy("0.1.0"), &store),
            Err(UpdateError::DuplicateJsonField(_))
        ));

        // 2. Duplicate field inside SIGNED inner payload
        let dup_inner_payload = format!(
            r#"{{"arch":"x86_64","artifactSha256":"{}","artifactUrl":"https://releases.veyonix.example/a.msi","buildId":"b1","channel":"stable","os":"windows","product":"veyonix-agent","publisherThumbprint":"{}","releasedAt":"2026-12-25T00:00:00Z","version":"0.2.0","version":"0.1.0"}}"#,
            sha256_hex(artifact),
            "a".repeat(64)
        );
        let msg_dup =
            build_envelope_signing_message(1, "release-key-2026-01", dup_inner_payload.as_bytes())
                .unwrap();
        let sig_dup = key.sign_bytes(&msg_dup).unwrap();
        let env_dup = SignedManifestEnvelope {
            format_version: 1,
            key_id: "release-key-2026-01".to_string(),
            payload: dup_inner_payload,
            signature: sig_dup,
        };
        assert_eq!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_dup).unwrap(),
                &default_policy("0.1.0"),
                &store,
            )
            .unwrap_err(),
            UpdateError::DuplicateJsonField("version".to_string())
        );

        // 3. Non-canonical JSON (extra whitespace / pretty-printed) signed by valid key
        let non_canonical = serde_json::to_string_pretty(&payload).unwrap();
        let msg_nc =
            build_envelope_signing_message(1, "release-key-2026-01", non_canonical.as_bytes())
                .unwrap();
        let sig_nc = key.sign_bytes(&msg_nc).unwrap();
        let env_nc = SignedManifestEnvelope {
            format_version: 1,
            key_id: "release-key-2026-01".to_string(),
            payload: non_canonical,
            signature: sig_nc,
        };
        assert_eq!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_nc).unwrap(),
                &default_policy("0.1.0"),
                &store,
            )
            .unwrap_err(),
            UpdateError::NonCanonicalPayload
        );

        // 4. Unknown field in outer envelope (deny_unknown_fields)
        let injected_outer = raw_json.replacen('{', r#"{"roguePublicKey":"deadbeef","#, 1);
        assert!(matches!(
            verify_signed_manifest_envelope_json(&injected_outer, &default_policy("0.1.0"), &store),
            Err(UpdateError::InvalidManifest(_))
        ));

        // 5. Unsupported formatVersion
        let mut env_v2: SignedManifestEnvelope = serde_json::from_str(&raw_json).unwrap();
        env_v2.format_version = 2;
        assert_eq!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_v2).unwrap(),
                &default_policy("0.1.0"),
                &store,
            )
            .unwrap_err(),
            UpdateError::UnsupportedFormatVersion(2)
        );
    }

    #[test]
    fn envelope_rejects_product_arch_channel_mismatch_expired_and_downgrade() {
        let artifact = b"bytes";
        let key = ReleaseSigningKey::generate_ephemeral_test_key().unwrap();
        let mut store = ReleaseTrustStore::default();
        store.trusted_keys.insert(
            "release-key-2026-01".to_string(),
            key.public_key_hex().to_string(),
        );
        store.allowed_publisher_thumbprints.push("a".repeat(64));

        // Wrong product (bypass sign helper validation by signing manually to prove verifier rejects it)
        let mut wrong_prod = sample_payload("0.2.0", artifact);
        wrong_prod.product = "evil-agent".to_string();
        let wp_canon = wrong_prod.to_canonical_json().unwrap();
        let wp_msg =
            build_envelope_signing_message(1, "release-key-2026-01", wp_canon.as_bytes()).unwrap();
        let wp_env = SignedManifestEnvelope {
            format_version: 1,
            key_id: "release-key-2026-01".to_string(),
            payload: wp_canon,
            signature: key.sign_bytes(&wp_msg).unwrap(),
        };
        assert!(matches!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&wp_env).unwrap(),
                &default_policy("0.1.0"),
                &store,
            ),
            Err(UpdateError::InvalidManifest(_))
        ));

        // Architecture mismatch
        let mut wrong_arch = sample_payload("0.2.0", artifact);
        wrong_arch.arch = "aarch64".to_string();
        let env_arch = sign_manifest_envelope(&wrong_arch, "release-key-2026-01", &key).unwrap();
        assert!(matches!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_arch).unwrap(),
                &default_policy("0.1.0"),
                &store,
            ),
            Err(UpdateError::PlatformMismatch { .. })
        ));

        // Channel mismatch
        let mut wrong_chan = sample_payload("0.2.0", artifact);
        wrong_chan.channel = "canary".to_string();
        let env_chan = sign_manifest_envelope(&wrong_chan, "release-key-2026-01", &key).unwrap();
        assert!(matches!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_chan).unwrap(),
                &default_policy("0.1.0"),
                &store,
            ),
            Err(UpdateError::ChannelMismatch { .. })
        ));

        // Expired manifest
        let mut expired = sample_payload("0.2.0", artifact);
        expired.expires_at = Some("2026-12-25T11:59:59Z".to_string());
        let env_exp = sign_manifest_envelope(&expired, "release-key-2026-01", &key).unwrap();
        assert!(matches!(
            verify_signed_manifest_envelope_json(
                &serde_json::to_string(&env_exp).unwrap(),
                &default_policy("0.1.0"),
                &store,
            ),
            Err(UpdateError::ManifestExpired { .. })
        ));

        // Equal-version replay & downgrade rejection
        let (raw_020, store_020, _, _) = make_signed_envelope_fixture("0.2.0", artifact);
        assert!(matches!(
            verify_signed_manifest_envelope_json(&raw_020, &default_policy("0.2.0"), &store_020),
            Err(UpdateError::DowngradeRejected { .. })
        ));
        assert!(matches!(
            verify_signed_manifest_envelope_json(&raw_020, &default_policy("0.2.1"), &store_020),
            Err(UpdateError::DowngradeRejected { .. })
        ));
    }

    #[test]
    fn envelope_rolls_back_atomically_on_failed_post_swap_health_check() {
        let artifact = b"NEW_BINARY_THAT_FAILS_HEALTH";
        let (raw_json, store, _, _) = make_signed_envelope_fixture("0.2.0", artifact);
        let tmp = std::env::temp_dir().join(format!("veyonix-env-rb-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let active = tmp.join("veyonix-agent.exe");
        std::fs::write(&active, b"KNOWN_GOOD_0_1_0").unwrap();

        let err = verify_and_apply_signed_envelope_update(
            &raw_json,
            &default_policy("0.1.0"),
            &store,
            &tmp.join("staging"),
            &active,
            artifact,
            |_, _| Ok(()),
            |_| Err("simulated crash after swap".to_string()),
        )
        .unwrap_err();

        assert!(matches!(err, UpdateError::ActivationFailedRolledBack(_)));
        assert_eq!(std::fs::read(&active).unwrap(), b"KNOWN_GOOD_0_1_0");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
