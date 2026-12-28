//! `veyonix-config` — layered configuration loading for the Veyonix agent.
//!
//! Resolution order (later entries override earlier ones):
//!
//! 1. Compiled-in defaults (`agent.default.toml` read at runtime from the
//!    config directory next to the binary, or the path supplied by the caller).
//! 2. User-supplied config file (TOML).
//! 3. Environment variables with the `VEYONIX_` prefix.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use config::{Config, ConfigError as RawConfigError, Environment};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::debug;
use validator::Validate;

// ─── Error ────────────────────────────────────────────────────────────────────

/// Errors produced by [`load`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to build configuration: {0}")]
    Build(#[from] RawConfigError),

    #[error("configuration validation failed: {0}")]
    Validation(#[from] validator::ValidationErrors),

    #[error("default config file not found at {0}")]
    DefaultFileNotFound(PathBuf),

    #[error("trust configuration validation failed: {0}")]
    InvalidTrustConfig(String),

    #[error("insecure configuration file or permissions: {0}")]
    InsecureConfigFile(String),
}

// ─── Sub-structs ──────────────────────────────────────────────────────────────

/// Connection details for the Veyonix control-plane server.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Base HTTP/HTTPS URL for REST API endpoints.
    #[validate(url)]
    pub base_url: String,
    /// WebSocket URL used for real-time event streaming.
    #[validate(url)]
    pub ws_url: String,
    /// Whether to verify the server's TLS certificate.
    pub tls_verify: bool,
}

/// Logging subsystem configuration (mirrors [`veyonix_logging::LogConfig`]).
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// `tracing` filter directive (e.g. `"veyonix=debug,info"`).
    #[validate(length(min = 1))]
    pub level: String,
    /// Directory where log files are stored.
    #[validate(length(min = 1))]
    pub log_dir: String,
    /// Maximum log-file size before rotation (MiB).
    #[validate(range(min = 1))]
    pub max_file_size_mb: u64,
    /// Emit JSON-structured log lines.
    pub json_output: bool,
}

/// Device enrollment settings.
#[derive(Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentConfig {
    /// Pre-provisioned enrollment token (may be injected at build time or via
    /// env var `VEYONIX_ENROLLMENT__TOKEN`).
    pub token: Option<String>,
    /// Number of enrollment retry attempts before giving up.
    #[validate(range(min = 1, max = 100))]
    pub max_retries: u32,
}

impl std::fmt::Debug for EnrollmentConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentConfig")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

/// Heartbeat / keep-alive settings.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatConfig {
    /// Interval between heartbeat messages (seconds).
    #[validate(range(min = 5, max = 3600))]
    pub interval_secs: u64,
}

fn default_true() -> bool {
    true
}

fn default_clock_skew_tolerance_secs() -> u64 {
    300
}

/// Policy synchronisation, cryptographic verification, and trust-root lifecycle settings
/// (VEYONIX-T0M.8 / VEYONIX-T0M.9).
///
/// Trust Anchors (`trust_anchors`) authorize signed trust bundles (`VEYONIX-TRUST-BUNDLE-V1`).
/// Policy-signing verification keys (`trusted_keys`) verify policy envelopes (`VEYONIX-POLICY-ENVELOPE-V1`).
/// Both maps default to empty, failing CLOSED until trust material is provisioned.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// How often the agent pulls a fresh policy snapshot (seconds).
    #[validate(range(min = 10))]
    pub sync_interval_secs: u64,
    /// Maximum number of policy versions kept in the on-disk cache.
    #[validate(range(min = 1, max = 100))]
    pub max_versions_cached: u32,
    /// Pinned Ed25519 policy-signing public keys (`key_id -> 64-char hex`).
    #[serde(default)]
    pub trusted_keys: HashMap<String, String>,
    /// Explicitly revoked policy-signing key IDs (takes strict precedence over `trusted_keys`).
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    /// Provisioned Ed25519 Trust Anchor root public keys (`root_key_id -> 64-char hex`, DEF-022).
    #[serde(default)]
    pub trust_anchors: HashMap<String, String>,
    /// Explicitly revoked Trust Anchor root key IDs.
    #[serde(default)]
    pub revoked_root_key_ids: Vec<String>,
    /// Optional path to a `VEYONIX-TRUST-PROVISIONING-V1` first-boot provisioning artifact (DEF-025).
    #[serde(default)]
    pub trust_provisioning_path: Option<String>,
    /// Enforce restrictive ACL/mode checks and symlink rejection on loaded config & trust files (DEF-023).
    #[serde(default = "default_true")]
    pub enforce_config_permissions: bool,
    /// Wall-clock skew tolerance in seconds for live trust bundle validity checks (DEF-024).
    #[serde(default = "default_clock_skew_tolerance_secs")]
    #[validate(range(min = 0, max = 3600))]
    pub clock_skew_tolerance_secs: u64,
    /// Optional advisory threshold (days) for stale offline trust warnings (never disables LKG).
    #[serde(default)]
    pub offline_grace_max_days: Option<u32>,
    /// Explicitly allow RFC 8032 / dev/test key IDs (MUST remain false in production — T0M10-AUD-001).
    #[serde(default)]
    pub allow_test_keys: bool,
}

/// Telemetry / metrics collection settings.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Interval between telemetry batch flushes to the server (seconds).
    #[validate(range(min = 5))]
    pub flush_interval_secs: u64,
    /// Maximum in-memory telemetry events before back-pressure is applied.
    #[validate(range(min = 100, max = 100_000))]
    pub max_queue_size: u32,
    /// How frequently metrics are sampled from the host (seconds).
    #[validate(range(min = 1))]
    pub collect_interval_secs: u64,
}

/// Local on-disk storage settings.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Root directory for all persistent agent data.
    #[validate(length(min = 1))]
    pub data_dir: String,
}

// ─── Root config ─────────────────────────────────────────────────────────────

/// Top-level configuration for the Veyonix agent.
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct AgentConfig {
    #[validate(nested)]
    pub server: ServerConfig,
    #[validate(nested)]
    pub logging: LogConfig,
    #[validate(nested)]
    pub enrollment: EnrollmentConfig,
    #[validate(nested)]
    pub heartbeat: HeartbeatConfig,
    #[validate(nested)]
    pub policy: PolicyConfig,
    #[validate(nested)]
    pub telemetry: TelemetryConfig,
    #[validate(nested)]
    pub storage: StorageConfig,
}

// ─── Loader ───────────────────────────────────────────────────────────────────

/// Load and validate the agent configuration.
///
/// Resolution order:
/// 1. `agent.default.toml` in the same directory as the executable.
/// 2. The file at `config_path` (if supplied), overriding defaults.
/// 3. Environment variables prefixed `VEYONIX_`, using `__` as the hierarchy
///    separator (e.g. `VEYONIX_LOGGING__LEVEL=debug`).
///
/// # Errors
///
/// Returns [`ConfigError`] when the config cannot be parsed or validation fails.
/// Return OS-appropriate default data directory when `storage.data_dir` is empty.
pub fn default_data_dir() -> String {
    #[cfg(windows)]
    {
        let root = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        format!("{root}\\Veyonix\\data")
    }
    #[cfg(not(windows))]
    {
        std::env::var("VEYONIX_DATA_DIR").unwrap_or_else(|_| "/var/lib/veyonix".to_string())
    }
}

/// Return OS-appropriate default log directory when `logging.log_dir` is empty.
pub fn default_log_dir() -> String {
    #[cfg(windows)]
    {
        let root = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        format!("{root}\\Veyonix\\logs")
    }
    #[cfg(not(windows))]
    {
        std::env::var("VEYONIX_LOG_DIR").unwrap_or_else(|_| "/var/log/veyonix".to_string())
    }
}

/// Return OS-appropriate default trust provisioning directory (`%ProgramData%\Veyonix\trust` on Windows).
pub fn default_trust_dir() -> String {
    #[cfg(windows)]
    {
        let root = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        format!("{root}\\Veyonix\\trust")
    }
    #[cfg(not(windows))]
    {
        std::env::var("VEYONIX_TRUST_DIR").unwrap_or_else(|_| "/var/lib/veyonix/trust".to_string())
    }
}

fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_hex_64(hex: &str) -> bool {
    let trimmed = hex.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Well-known RFC 8032 Section 7.1 test vector Ed25519 public keys (NEVER valid in production).
pub const RFC8032_TEST_PUBLIC_KEYS: &[&str] = &[
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", // RFC 8032 vector 1
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", // RFC 8032 vector 2
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", // RFC 8032 vector 3
];

pub fn is_test_or_dev_key_id(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    lower.starts_with("test-")
        || lower.contains("-test-")
        || lower.ends_with("-test")
        || lower.starts_with("dev-")
        || lower.contains("-dev-")
        || lower.ends_with("-dev")
}

pub fn is_rfc8032_test_public_key(pub_hex: &str) -> bool {
    let lower = pub_hex.trim().to_ascii_lowercase();
    RFC8032_TEST_PUBLIC_KEYS.contains(&lower.as_str())
}

/// Validates cryptographic key entries, strict Trust Anchor vs Policy Signing Key separation (DEF-023),
/// and fail-closed rejection of RFC 8032 / dev/test keys in production mode (T0M10-AUD-001).
pub fn validate_trust_config(policy: &PolicyConfig) -> Result<(), ConfigError> {
    let mut anchor_pubs = HashSet::new();
    for (kid, pub_hex) in &policy.trust_anchors {
        if !is_valid_key_id(kid) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "invalid trust_anchors keyId '{kid}'"
            )));
        }
        if !is_valid_hex_64(pub_hex) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "trust_anchors['{kid}'] must be 64 hexadecimal characters"
            )));
        }
        if !policy.allow_test_keys
            && (is_test_or_dev_key_id(kid) || is_rfc8032_test_public_key(pub_hex))
        {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "refusing to accept development or RFC 8032 test key '{kid}' as a production trust anchor"
            )));
        }
        anchor_pubs.insert(pub_hex.trim().to_ascii_lowercase());
    }

    for (kid, pub_hex) in &policy.trusted_keys {
        if !is_valid_key_id(kid) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "invalid trusted_keys keyId '{kid}'"
            )));
        }
        if !is_valid_hex_64(pub_hex) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "trusted_keys['{kid}'] must be 64 hexadecimal characters"
            )));
        }
        if !policy.allow_test_keys
            && (is_test_or_dev_key_id(kid) || is_rfc8032_test_public_key(pub_hex))
        {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "refusing to accept development or RFC 8032 test key '{kid}' as a production policy signing key"
            )));
        }
        if policy.trust_anchors.contains_key(kid)
            || anchor_pubs.contains(&pub_hex.trim().to_ascii_lowercase())
        {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "key '{kid}' cannot be shared between trust_anchors and policy trusted_keys"
            )));
        }
    }

    for r in &policy.revoked_key_ids {
        let trimmed = r.trim();
        if !trimmed.is_empty() && !is_valid_key_id(trimmed) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "invalid revoked_key_ids entry '{trimmed}'"
            )));
        }
    }
    for r in &policy.revoked_root_key_ids {
        let trimmed = r.trim();
        if !trimmed.is_empty() && !is_valid_key_id(trimmed) {
            return Err(ConfigError::InvalidTrustConfig(format!(
                "invalid revoked_root_key_ids entry '{trimmed}'"
            )));
        }
    }
    Ok(())
}

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn describe_metadata_error(kind_label: &str, p: &Path, err: &std::io::Error) -> ConfigError {
    match err.kind() {
        std::io::ErrorKind::NotFound => ConfigError::InsecureConfigFile(format!(
            "{kind_label} path component does not exist: {}",
            p.display()
        )),
        std::io::ErrorKind::PermissionDenied => ConfigError::InsecureConfigFile(format!(
            "permission denied inspecting {kind_label} path component: {}",
            p.display()
        )),
        _ => ConfigError::InsecureConfigFile(format!(
            "cannot inspect {kind_label} path component {}: {err}",
            p.display()
        )),
    }
}

/// Validates the target file AND every relevant ancestor component without following
/// symbolic links or Windows NTFS reparse points (junctions, mount points, symlinks).
///
/// Security invariants (DEF-023 / T0M10-AUD-002 / T0M11-REV-001):
/// - NEVER calls `std::fs::canonicalize()` before checking ancestry (canonicalization would
///   silently traverse a malicious symlink/junction first).
/// - Explicitly rejects missing ancestors, permission-denied metadata errors, and `..`
///   traversal components fail-closed.
/// - Inspects `FILE_ATTRIBUTE_REPARSE_POINT` (`0x0400`) on Windows and `is_symlink()` on
///   Unix for every ancestor directory and for the target file itself.
pub fn validate_path_ancestry_no_reparse(path: &Path) -> Result<std::fs::Metadata, ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::InsecureConfigFile(
            "configuration or trust path cannot be empty".into(),
        ));
    }

    // Reject explicit parent-directory traversal (`..`) so path walks cannot escape checked ancestry
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(ConfigError::InsecureConfigFile(format!(
                "refusing configuration or trust path containing '..' traversal: {}",
                path.display()
            )));
        }
    }

    // Anchor relative paths against current_dir without canonicalizing symlinks
    let full_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            ConfigError::InsecureConfigFile(format!(
                "cannot resolve current working directory for {}: {e}",
                path.display()
            ))
        })?;
        cwd.join(path)
    };

    // Collect normalized non-CurDir components so we know which component is the final target
    let components: Vec<std::path::Component<'_>> = full_path
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();

    let mut current = PathBuf::new();
    let last_normal_idx = components
        .iter()
        .rposition(|c| matches!(c, std::path::Component::Normal(_)))
        .ok_or_else(|| {
            ConfigError::InsecureConfigFile(format!(
                "configuration or trust path has no file component: {}",
                path.display()
            ))
        })?;

    for (idx, comp) in components.iter().enumerate() {
        match comp {
            std::path::Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            std::path::Component::RootDir => {
                current.push(comp.as_os_str());
            }
            std::path::Component::Normal(seg) => {
                current.push(seg);
                let is_target = idx == last_normal_idx;
                let meta = std::fs::symlink_metadata(&current).map_err(|e| {
                    describe_metadata_error(
                        if is_target { "target" } else { "ancestor" },
                        &current,
                        &e,
                    )
                })?;

                if is_reparse_or_symlink(&meta) {
                    return Err(ConfigError::InsecureConfigFile(format!(
                        "refusing to load configuration or trust file through symbolic link or reparse point ({}): {}",
                        if is_target { "target" } else { "ancestor" },
                        current.display()
                    )));
                }

                if is_target {
                    if !meta.is_file() {
                        return Err(ConfigError::InsecureConfigFile(format!(
                            "configuration or trust path is not a regular file: {}",
                            current.display()
                        )));
                    }
                    return Ok(meta);
                } else if !meta.is_dir() {
                    return Err(ConfigError::InsecureConfigFile(format!(
                        "ancestor path component is not a directory: {}",
                        current.display()
                    )));
                }
            }
            std::path::Component::CurDir | std::path::Component::ParentDir => {}
        }
    }

    Err(ConfigError::InsecureConfigFile(format!(
        "failed to resolve target file component for {}",
        path.display()
    )))
}

/// Validates that every existing component of a directory path (including the path itself if it
/// already exists) contains NO symbolic links or Windows NTFS reparse points/junctions, rejects
/// `..` parent traversal, anchors relative paths against `current_dir()`, and returns the
/// normalized absolute path without following symlinks (`T0M12-AUD-003`).
pub fn validate_existing_dir_ancestry_no_reparse(path: &Path) -> Result<PathBuf, ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::InsecureConfigFile(
            "directory path cannot be empty".into(),
        ));
    }

    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(ConfigError::InsecureConfigFile(format!(
                "refusing directory path containing '..' traversal: {}",
                path.display()
            )));
        }
    }

    let full_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|e| {
            ConfigError::InsecureConfigFile(format!(
                "cannot resolve current working directory for {}: {e}",
                path.display()
            ))
        })?;
        cwd.join(path)
    };

    let components: Vec<std::path::Component<'_>> = full_path
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();

    let mut normalized = PathBuf::new();
    let mut missing_reached = false;

    for comp in &components {
        match comp {
            std::path::Component::Prefix(prefix) => {
                normalized.push(prefix.as_os_str());
            }
            std::path::Component::RootDir => {
                normalized.push(comp.as_os_str());
            }
            std::path::Component::Normal(seg) => {
                normalized.push(seg);
                if missing_reached {
                    continue;
                }
                match std::fs::symlink_metadata(&normalized) {
                    Ok(meta) => {
                        if is_reparse_or_symlink(&meta) {
                            return Err(ConfigError::InsecureConfigFile(format!(
                                "refusing directory path traversing symbolic link or reparse point: {}",
                                normalized.display()
                            )));
                        }
                        if !meta.is_dir() {
                            return Err(ConfigError::InsecureConfigFile(format!(
                                "existing path component is not a directory: {}",
                                normalized.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        missing_reached = true;
                    }
                    Err(e) => {
                        return Err(describe_metadata_error(
                            "directory ancestor",
                            &normalized,
                            &e,
                        ));
                    }
                }
            }
            std::path::Component::CurDir | std::path::Component::ParentDir => {}
        }
    }

    Ok(normalized)
}

/// Validates path ancestry/reparse safety, opens the file directly, verifies handle metadata
/// matches the pre-open `symlink_metadata` (mitigating TOCTOU path-swap races), and reads UTF-8.
fn read_validated_config_file(path: &Path) -> Result<String, ConfigError> {
    let pre_meta = validate_path_ancestry_no_reparse(path)?;
    let mut file =
        std::fs::File::open(path).map_err(|e| describe_metadata_error("target", path, &e))?;
    let opened_meta = file.metadata().map_err(|e| {
        ConfigError::InsecureConfigFile(format!(
            "cannot inspect opened file descriptor for {}: {e}",
            path.display()
        ))
    })?;

    if !opened_meta.is_file() || is_reparse_or_symlink(&opened_meta) {
        return Err(ConfigError::InsecureConfigFile(format!(
            "opened configuration path is not a safe regular file: {}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.dev() != opened_meta.dev() || pre_meta.ino() != opened_meta.ino() {
            return Err(ConfigError::InsecureConfigFile(format!(
                "TOCTOU path replacement detected while opening {}",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if pre_meta.file_attributes() != opened_meta.file_attributes()
            || pre_meta.creation_time() != opened_meta.creation_time()
        {
            return Err(ConfigError::InsecureConfigFile(format!(
                "TOCTOU path replacement detected while opening {}",
                path.display()
            )));
        }
    }

    // Re-validate ancestry after opening to narrow path-swap race windows
    let _ = validate_path_ancestry_no_reparse(path)?;

    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content).map_err(|e| {
        ConfigError::InsecureConfigFile(format!(
            "failed to read validated config file {}: {e}",
            path.display()
        ))
    })?;
    Ok(content)
}

/// Validates that a configuration or trust-provisioning file and its complete ancestor chain
/// contain NO symbolic links or Windows NTFS reparse points/junctions and conform to restrictive
/// host permissions (SYSTEM+Administrators DACL on Windows; mode 0600 on Unix)
/// (DEF-023 / T0M10-AUD-002 / T0M11-REV-001).
pub fn validate_restricted_trust_file(path: &Path) -> Result<(), ConfigError> {
    let _ = validate_path_ancestry_no_reparse(path)?;
    veyonix_crypto::verify_restricted_file_permissions(path).map_err(|e| {
        ConfigError::InsecureConfigFile(format!("insecure permissions on {}: {e}", path.display()))
    })?;
    Ok(())
}

/// Validates full path ancestry (no symlinks / Windows reparse points), enforces restrictive
/// host permissions when `enforce_permissions` is true, and reads the file strictly through the
/// TOCTOU-checked file descriptor (`T0M12-AUD-002`).
pub fn read_validated_trust_file(
    path: &Path,
    enforce_permissions: bool,
) -> Result<String, ConfigError> {
    if enforce_permissions {
        validate_restricted_trust_file(path)?;
    }
    let content = read_validated_config_file(path)?;
    if enforce_permissions {
        veyonix_crypto::verify_restricted_file_permissions(path).map_err(|e| {
            ConfigError::InsecureConfigFile(format!(
                "insecure permissions on {}: {e}",
                path.display()
            ))
        })?;
    }
    Ok(content)
}

/// Loads an optional on-disk default config (`agent.default.toml`) strictly through
/// `read_validated_config_file` when present, failing closed on symlink/reparse ancestors or
/// non-`NotFound` metadata errors (`T0M12-AUD-001`).
fn load_optional_default_toml(path: &Path) -> Result<Option<String>, ConfigError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => read_validated_config_file(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    match std::fs::symlink_metadata(parent) {
                        Ok(parent_meta) if is_reparse_or_symlink(&parent_meta) => {
                            return Err(ConfigError::InsecureConfigFile(format!(
                                "refusing default configuration directory that is a symbolic link or reparse point: {}",
                                parent.display()
                            )));
                        }
                        Ok(_) => {}
                        Err(pe) if pe.kind() == std::io::ErrorKind::NotFound => {}
                        Err(pe) => {
                            return Err(describe_metadata_error(
                                "default config directory",
                                parent,
                                &pe,
                            ));
                        }
                    }
                }
            }
            Ok(None)
        }
        Err(e) => Err(describe_metadata_error("default config", path, &e)),
    }
}

const EMBEDDED_DEFAULT_TOML: &str = include_str!("../../../config/agent.default.toml");

pub fn load(config_path: Option<&Path>) -> Result<AgentConfig, ConfigError> {
    // T0M11-REV-001: Validate full path ancestry (no symlinks / Windows reparse points) and
    // read via TOCTOU-checked handle BEFORE parsing external TOML, regardless of config flags.
    let validated_user_toml = if let Some(path) = config_path {
        Some(read_validated_config_file(path)?)
    } else {
        None
    };

    // Resolve the default-config path relative to the running binary.
    // T0K-RUST-002 (P0): Never probe build-machine CARGO_MANIFEST_DIR in production binaries;
    // compiled-in EMBEDDED_DEFAULT_TOML guarantees standalone boot without leaking build paths.
    let default_path = {
        #[allow(unused_mut)]
        let mut p = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("."))
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("config")
            .join("agent.default.toml");

        #[cfg(test)]
        if !p.exists() {
            p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("config")
                .join("agent.default.toml");
        }
        p
    };

    // T0M12-AUD-001: Validate on-disk default config through the exact same ancestry/reparse +
    // TOCTOU-checked reader instead of letting `config::File::from` follow symlinks/junctions.
    let validated_default_toml = load_optional_default_toml(&default_path)?;

    debug!(path = %default_path.display(), "loading default configuration");

    let mut builder = Config::builder()
        // 0. Compiled-in fallback defaults so standalone binaries always boot cleanly
        .add_source(config::File::from_str(
            EMBEDDED_DEFAULT_TOML,
            config::FileFormat::Toml,
        ));

    // 1. On-disk default config (already ancestry-validated & TOCTOU-checked above)
    if let Some(raw_default_toml) = validated_default_toml.as_deref() {
        builder = builder.add_source(config::File::from_str(
            raw_default_toml,
            config::FileFormat::Toml,
        ));
    }

    // 2. Optional user-supplied config file (already ancestry-validated & TOCTOU-checked above)
    if let Some(raw_user_toml) = validated_user_toml.as_deref() {
        if let Some(path) = config_path {
            debug!(path = %path.display(), "layering validated user configuration file");
        }
        builder = builder.add_source(config::File::from_str(
            raw_user_toml,
            config::FileFormat::Toml,
        ));
    }

    // 3. Environment variables always applied last (highest precedence)
    builder = builder.add_source(
        Environment::with_prefix("VEYONIX")
            .separator("__")
            .try_parsing(true),
    );

    let raw = builder.build()?;
    let mut cfg: AgentConfig = raw.try_deserialize()?;
    if cfg.storage.data_dir.trim().is_empty() {
        cfg.storage.data_dir = default_data_dir();
    }
    if cfg.logging.log_dir.trim().is_empty() {
        cfg.logging.log_dir = default_log_dir();
    }
    cfg.validate()?;
    validate_trust_config(&cfg.policy)?;

    // DEF-023: Enforce restrictive ACL/mode on external config file when enabled
    if cfg.policy.enforce_config_permissions {
        if let Some(path) = config_path {
            validate_restricted_trust_file(path)?;
        }
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_defaults_with_os_paths() {
        let cfg = load(None).expect("embedded default config must load and validate");
        assert!(!cfg.storage.data_dir.is_empty());
        assert!(!cfg.logging.log_dir.is_empty());
        assert!(cfg.server.base_url.starts_with("http"));
        assert!(cfg.server.ws_url.starts_with("ws"));
    }

    #[test]
    fn enrollment_config_debug_redacts_token() {
        let ec = EnrollmentConfig {
            token: Some("super-secret-enrollment-token-12345".to_string()),
            max_retries: 3,
        };
        let dbg = format!("{ec:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-enrollment-token"));
    }

    #[test]
    fn rejects_malformed_trust_keys_and_anchor_policy_key_overlap() {
        let mut cfg = load(None).expect("default config should load");
        assert!(cfg.policy.trusted_keys.is_empty());
        assert!(cfg.policy.trust_anchors.is_empty());
        assert!(cfg.policy.enforce_config_permissions);
        assert_eq!(cfg.policy.clock_skew_tolerance_secs, 300);

        // Malformed public key hex rejected
        cfg.policy
            .trust_anchors
            .insert("root-1".to_string(), "not-hex".to_string());
        assert!(matches!(
            validate_trust_config(&cfg.policy),
            Err(ConfigError::InvalidTrustConfig(_))
        ));

        // Same key ID or same public key hex shared across trust_anchors and trusted_keys rejected
        let valid_pub = "a".repeat(64);
        cfg.policy.trust_anchors.clear();
        cfg.policy
            .trust_anchors
            .insert("root-1".to_string(), valid_pub.clone());
        cfg.policy
            .trusted_keys
            .insert("policy-1".to_string(), valid_pub);
        assert!(matches!(
            validate_trust_config(&cfg.policy),
            Err(ConfigError::InvalidTrustConfig(_))
        ));

        // Disjoint valid anchors and policy keys accepted
        cfg.policy
            .trusted_keys
            .insert("policy-1".to_string(), "b".repeat(64));
        assert!(validate_trust_config(&cfg.policy).is_ok());
    }

    #[test]
    fn rejects_rfc8032_and_dev_test_keys_unless_explicitly_allowed() {
        let mut cfg = load(None).expect("default config should load");
        assert!(!cfg.policy.allow_test_keys);

        // RFC 8032 vector 3 public key MUST be rejected in production mode even with an innocent keyId
        cfg.policy.trust_anchors.insert(
            "prod-root-v1".to_string(),
            RFC8032_TEST_PUBLIC_KEYS[2].to_string(),
        );
        assert!(matches!(
            validate_trust_config(&cfg.policy),
            Err(ConfigError::InvalidTrustConfig(_))
        ));

        // Test/dev keyId MUST be rejected in production mode even with non-RFC8032 key material
        cfg.policy.trust_anchors.clear();
        cfg.policy
            .trust_anchors
            .insert("trust-root-test-v1".to_string(), "c".repeat(64));
        assert!(matches!(
            validate_trust_config(&cfg.policy),
            Err(ConfigError::InvalidTrustConfig(_))
        ));

        // Explicit opt-in allow_test_keys = true permits test fixtures in isolated test harnesses
        cfg.policy.allow_test_keys = true;
        assert!(validate_trust_config(&cfg.policy).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_permissive_or_symlinked_config_files_and_accepts_mode_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("veyonix_cfg_acl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cfg_file = dir.join("agent.toml");
        std::fs::write(&cfg_file, "[policy]\nenforce_config_permissions = true\n").unwrap();

        // Permissive 0644 file MUST fail closed when enforce_config_permissions = true
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load(Some(&cfg_file)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // Symlink MUST fail closed immediately
        let link_path = dir.join("agent-link.toml");
        symlink(&cfg_file, &link_path).unwrap();
        assert!(matches!(
            load(Some(&link_path)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // Restricted 0600 file MUST succeed
        std::fs::set_permissions(&cfg_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(Some(&cfg_file)).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_ordinary_path_and_rejects_missing_ancestors_and_parent_traversal() {
        let root =
            std::env::temp_dir().join(format!("veyonix_rev001_basic_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let nested = root.join("lvl1").join("lvl2");
        std::fs::create_dir_all(&nested).unwrap();

        let cfg_file = nested.join("agent.toml");
        std::fs::write(&cfg_file, "[policy]\nenforce_config_permissions = false\n").unwrap();

        // Ordinary valid path passes ancestry validation
        assert!(validate_path_ancestry_no_reparse(&cfg_file).is_ok());
        assert!(load(Some(&cfg_file)).is_ok());

        // Missing ancestor directory fails closed explicitly
        let missing_anc = root.join("nonexistent-dir").join("sub").join("agent.toml");
        let err_missing = validate_path_ancestry_no_reparse(&missing_anc).unwrap_err();
        assert!(matches!(err_missing, ConfigError::InsecureConfigFile(_)));
        assert!(err_missing.to_string().contains("does not exist"));

        // Explicit `..` traversal component fails closed
        let traversal = nested.join("..").join("lvl2").join("agent.toml");
        let err_trav = validate_path_ancestry_no_reparse(&traversal).unwrap_err();
        assert!(matches!(err_trav, ConfigError::InsecureConfigFile(_)));
        assert!(err_trav.to_string().contains(".."));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_parent_and_grandparent_symlinks_and_permission_denied_ancestors() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root =
            std::env::temp_dir().join(format!("veyonix_rev001_unix_anc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real_grandparent = root.join("real_gp");
        let real_parent = real_grandparent.join("real_p");
        std::fs::create_dir_all(&real_parent).unwrap();

        let real_file = real_parent.join("agent.toml");
        std::fs::write(&real_file, "[policy]\nenforce_config_permissions = true\n").unwrap();
        std::fs::set_permissions(&real_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Target symlink rejected
        let target_link = real_parent.join("link-agent.toml");
        symlink(&real_file, &target_link).unwrap();
        assert!(matches!(
            validate_path_ancestry_no_reparse(&target_link),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(matches!(
            load(Some(&target_link)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // 2. Immediate parent directory symlink rejected
        let parent_link = root.join("parent_link");
        symlink(&real_parent, &parent_link).unwrap();
        let via_parent_link = parent_link.join("agent.toml");
        assert!(matches!(
            validate_path_ancestry_no_reparse(&via_parent_link),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(matches!(
            load(Some(&via_parent_link)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // 3. Grandparent directory symlink rejected (even when enforce_config_permissions = false)
        let gp_link = root.join("gp_link");
        symlink(&real_grandparent, &gp_link).unwrap();
        let via_gp_link = gp_link.join("real_p").join("agent.toml");
        assert!(matches!(
            validate_path_ancestry_no_reparse(&via_gp_link),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(matches!(
            load(Some(&via_gp_link)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // 4. Permission-denied ancestor directory fails closed explicitly (when non-root)
        let locked_dir = root.join("locked_anc");
        let locked_child = locked_dir.join("child");
        std::fs::create_dir_all(&locked_child).unwrap();
        let locked_file = locked_child.join("agent.toml");
        std::fs::write(
            &locked_file,
            "[policy]\nenforce_config_permissions = false\n",
        )
        .unwrap();
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let is_root = std::fs::read_dir(&locked_dir).is_ok();
        if !is_root {
            let err = validate_path_ancestry_no_reparse(&locked_file).unwrap_err();
            assert!(matches!(err, ConfigError::InsecureConfigFile(_)));
            assert!(err.to_string().contains("permission denied"));
        }
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // 5. Path replacement between valid file and symlink is caught on subsequent load
        let swap_path = real_parent.join("swap.toml");
        std::fs::write(&swap_path, "[policy]\nenforce_config_permissions = false\n").unwrap();
        assert!(load(Some(&swap_path)).is_ok());
        std::fs::remove_file(&swap_path).unwrap();
        symlink(&real_file, &swap_path).unwrap();
        assert!(matches!(
            load(Some(&swap_path)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_ntfs_junction_parent_grandparent_and_reparse_target() {
        let root =
            std::env::temp_dir().join(format!("veyonix_rev001_win_reparse_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let real_gp = root.join("real_gp");
        let real_parent = real_gp.join("real_p");
        std::fs::create_dir_all(&real_parent).unwrap();

        let real_file = real_parent.join("agent.toml");
        std::fs::write(&real_file, "[policy]\nenforce_config_permissions = false\n").unwrap();

        // Ordinary valid Windows path passes
        assert!(validate_path_ancestry_no_reparse(&real_file).is_ok());
        assert!(load(Some(&real_file)).is_ok());

        // 1. Immediate parent NTFS directory junction (`mklink /J`) MUST fail closed
        let parent_junc = root.join("parent_junction");
        let status_p = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                parent_junc.to_str().unwrap(),
                real_parent.to_str().unwrap(),
            ])
            .status()
            .expect("cmd mklink /J should execute");
        assert!(status_p.success(), "mklink /J parent junction failed");
        let via_parent_junc = parent_junc.join("agent.toml");
        assert!(matches!(
            validate_path_ancestry_no_reparse(&via_parent_junc),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(matches!(
            load(Some(&via_parent_junc)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // 2. Grandparent NTFS directory junction (`mklink /J`) MUST fail closed
        let gp_junc = root.join("gp_junction");
        let status_gp = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                gp_junc.to_str().unwrap(),
                real_gp.to_str().unwrap(),
            ])
            .status()
            .expect("cmd mklink /J grandparent should execute");
        assert!(status_gp.success(), "mklink /J grandparent junction failed");
        let via_gp_junc = gp_junc.join("real_p").join("agent.toml");
        assert!(matches!(
            validate_path_ancestry_no_reparse(&via_gp_junc),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(matches!(
            load(Some(&via_gp_junc)),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // 3. Target file symlink / reparse point (when runner holds SeCreateSymbolicLinkPrivilege)
        let file_link = real_parent.join("symlink-agent.toml");
        let status_f = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                file_link.to_str().unwrap(),
                real_file.to_str().unwrap(),
            ])
            .status();
        if let Ok(st) = status_f {
            if st.success() {
                assert!(matches!(
                    validate_path_ancestry_no_reparse(&file_link),
                    Err(ConfigError::InsecureConfigFile(_))
                ));
                assert!(matches!(
                    load(Some(&file_link)),
                    Err(ConfigError::InsecureConfigFile(_))
                ));
            }
        }

        // Remove junctions safely before deleting root
        let _ = std::fs::remove_dir(&parent_junc);
        let _ = std::fs::remove_dir(&gp_junc);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wix_installer_protects_config_and_trust_directory_with_valid_strict_sddl() {
        let wxs_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../installer/windows/veyonix-agent.wxs");
        let wxs = std::fs::read_to_string(&wxs_path).expect("veyonix-agent.wxs must exist");

        assert!(wxs.contains("AllowDowngrades=\"no\""));
        assert!(wxs.contains("NeverOverwrite=\"yes\""));
        assert!(wxs.contains("Id=\"VEYONIXTRUST\""));
        assert!(wxs.contains("Id=\"RestrictedTrustDirectory\""));
        assert!(wxs.contains("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(wxs.contains("D:P(A;;FA;;;SY)(A;;FA;;;BA)"));

        // Validate both Windows SDDL strings through the actual fail-closed SDDL validator
        veyonix_crypto::validate_windows_dacl_sddl("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
            .expect("directory SDDL must pass strict SY+BA validation");
        veyonix_crypto::validate_windows_dacl_sddl("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
            .expect("file SDDL must pass strict SY+BA validation");
    }

    #[cfg(unix)]
    #[test]
    fn default_toml_and_trust_file_readers_reject_symlinks_and_permissive_modes() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "veyonix_t0m12_default_trust_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let real_cfg_dir = root.join("real_cfg");
        std::fs::create_dir_all(&real_cfg_dir).unwrap();

        // Missing optional default config returns Ok(None)
        let missing = root.join("no_such_dir").join("agent.default.toml");
        assert!(matches!(load_optional_default_toml(&missing), Ok(None)));

        // Valid ordinary default config loads cleanly
        let real_default = real_cfg_dir.join("agent.default.toml");
        std::fs::write(&real_default, "[policy]\nallow_test_keys = false\n").unwrap();
        std::fs::set_permissions(&real_default, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_optional_default_toml(&real_default)
            .expect("ordinary default config should load")
            .is_some());

        // Symlinked default config target MUST fail closed (T0M12-AUD-001)
        let sym_default = real_cfg_dir.join("sym.default.toml");
        symlink(&real_default, &sym_default).unwrap();
        assert!(matches!(
            load_optional_default_toml(&sym_default),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // Symlinked `config/` parent directory MUST fail closed (T0M12-AUD-001)
        let sym_dir = root.join("sym_cfg_dir");
        symlink(&real_cfg_dir, &sym_dir).unwrap();
        assert!(matches!(
            load_optional_default_toml(&sym_dir.join("agent.default.toml")),
            Err(ConfigError::InsecureConfigFile(_))
        ));

        // read_validated_trust_file enforces mode 0600 and rejects symlinks via FD check (T0M12-AUD-002)
        assert!(read_validated_trust_file(&real_default, true).is_ok());
        assert!(matches!(
            read_validated_trust_file(&sym_default, false),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        std::fs::set_permissions(&real_default, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_validated_trust_file(&real_default, true),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(read_validated_trust_file(&real_default, false).is_ok());

        // validate_existing_dir_ancestry_no_reparse rejects symlinked directory prefixes (T0M12-AUD-003)
        assert!(matches!(
            validate_existing_dir_ancestry_no_reparse(&sym_dir.join("nested")),
            Err(ConfigError::InsecureConfigFile(_))
        ));
        assert!(validate_existing_dir_ancestry_no_reparse(&root.join("fresh_new_dir")).is_ok());

        let _ = std::fs::remove_dir_all(&root);
    }
}
