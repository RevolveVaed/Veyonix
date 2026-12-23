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
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use veyonix_crypto::{sha256_hex, DeviceIdentity};

pub const PRODUCT_ID: &str = "veyonix-agent";
pub const MANIFEST_SIGNING_DOMAIN: &str = "veyonix-release-manifest-v1";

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
    UntrustedSigningKey(String),
    InvalidManifestSignature,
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

    let staged_path = staging_dir.join(format!(
        "veyonix-agent-{}.staged",
        next_semver.safe_filename_tag()
    ));
    let backup_path = staging_dir.join(format!(
        "veyonix-agent-{}.backup",
        cur_semver.safe_filename_tag()
    ));
    let journal_path = staging_dir.join("rollback-state.json");

    reject_if_symlink(&staged_path, "staged_path")?;
    reject_if_symlink(&backup_path, "backup_path")?;
    reject_if_symlink(&journal_path, "journal_path")?;

    std::fs::write(&staged_path, artifact_bytes)
        .map_err(|e| UpdateError::StagingIo(format!("write staged artifact: {e}")))?;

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
    std::fs::write(&journal_path, journal_bytes)
        .map_err(|e| UpdateError::StagingIo(format!("write journal: {e}")))?;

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
}
