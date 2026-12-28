//! `veyonix-release-signer` — Dedicated Offline Ed25519 Release-Manifest Signing & Verification CLI
//!
//! Security Invariants (Tier 0J — Workstream F):
//! - NEVER accepts raw private key material via command-line arguments.
//! - Rejects symbolic links on private key files and NEVER prints private key bytes.
//! - Computes live SHA-256 directly from the release artifact file.
//! - Produces deterministic, domain-separated (`VEYONIX-UPDATE-MANIFEST-V1`) signed envelopes
//!   and immediately self-verifies the generated signature before writing output.
//! - Strictly separates Ed25519 manifest signing from Windows Authenticode signing.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use serde::Serialize;

use veyonix_agent::updater::{
    reject_duplicate_json_keys, sign_manifest_envelope, verify_artifact_checksum,
    verify_signed_manifest_envelope_json, ReleaseTrustStore, UpdateManifestPayload,
    UpdateVerificationPolicy,
};
use veyonix_crypto::{sha256_hex, ReleaseSigningKey};

#[derive(Debug, Parser)]
#[command(
    name = "veyonix-release-signer",
    version = env!("CARGO_PKG_VERSION"),
    about = "Offline Ed25519 release-manifest signing and verification utility for Veyonix Agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Sign an unsigned release manifest JSON and artifact into a canonical SignedManifestEnvelope.
    Sign {
        /// Path to unsigned UpdateManifestPayload JSON file.
        #[arg(long)]
        manifest: PathBuf,
        /// Path to the actual release artifact file (e.g., signed .msi) whose SHA-256 is verified/hashed.
        #[arg(long)]
        artifact: PathBuf,
        /// Path to a protected Ed25519 release-signing key file (NEVER pass raw private keys on CLI).
        #[arg(long)]
        key_file: PathBuf,
        /// Explicit signing key identifier (e.g., veyonix-release-2026-01).
        #[arg(long)]
        key_id: String,
        /// Output path for the resulting SignedManifestEnvelope JSON.
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify a SignedManifestEnvelope JSON against a trust-store JSON and optional artifact file.
    Verify {
        /// Path to SignedManifestEnvelope JSON file.
        #[arg(long)]
        envelope: PathBuf,
        /// Path to ReleaseTrustStore JSON file containing pinned trustedKeys, revokedKeyIds, and allowedPublisherThumbprints.
        #[arg(long)]
        trusted_keys: PathBuf,
        /// Current installed agent version for anti-downgrade verification.
        #[arg(long)]
        current_version: String,
        /// Expected target OS (default: windows).
        #[arg(long, default_value = "windows")]
        expected_os: String,
        /// Expected target architecture (default: x86_64).
        #[arg(long, default_value = "x86_64")]
        expected_arch: String,
        /// Expected release channel (default: stable).
        #[arg(long, default_value = "stable")]
        expected_channel: String,
        /// Optional release artifact file path to verify SHA-256 against authenticated manifest.
        #[arg(long)]
        artifact: Option<PathBuf>,
        /// Allow skipping Authenticode thumbprint allowlist check for non-production CI dry-runs ONLY.
        #[arg(long, default_value_t = false)]
        allow_unsigned_test_thumbprint: bool,
    },
    /// Generate a NON-PRODUCTION ephemeral dev/test Ed25519 keypair file (never use in production).
    KeygenDev {
        /// Output path for private key file (fails if already exists).
        #[arg(long)]
        output_key: PathBuf,
        /// Output path for public key hex file (fails if already exists).
        #[arg(long)]
        output_pub: PathBuf,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SignAuditSummary {
    status: &'static str,
    format_version: u32,
    key_id: String,
    public_key_hex: String,
    public_key_fingerprint: String,
    product: String,
    version: String,
    channel: String,
    os: String,
    arch: String,
    artifact_sha256: String,
    output_path: String,
}

fn sign_release_files(
    manifest_path: &Path,
    artifact_path: &Path,
    key_file_path: &Path,
    key_id: &str,
    output_path: &Path,
) -> Result<SignAuditSummary> {
    let raw_manifest = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("read unsigned manifest {}", manifest_path.display()))?;
    reject_duplicate_json_keys(&raw_manifest).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut payload: UpdateManifestPayload = serde_json::from_str(&raw_manifest)
        .with_context(|| format!("parse unsigned manifest {}", manifest_path.display()))?;

    let artifact_bytes = std::fs::read(artifact_path)
        .with_context(|| format!("read release artifact {}", artifact_path.display()))?;
    if artifact_bytes.is_empty() {
        bail!("release artifact {} is empty", artifact_path.display());
    }
    let computed_sha = sha256_hex(&artifact_bytes);
    if !payload.artifact_sha256.trim().is_empty()
        && !payload.artifact_sha256.eq_ignore_ascii_case(&computed_sha)
    {
        bail!(
            "manifest artifactSha256 ({}) does not match actual artifact digest ({})",
            payload.artifact_sha256,
            computed_sha
        );
    }
    payload.artifact_sha256 = computed_sha.clone();

    let signing_key = ReleaseSigningKey::from_key_file(key_file_path)
        .map_err(|e| anyhow::anyhow!("load signing key: {e}"))?;

    let envelope = sign_manifest_envelope(&payload, key_id, &signing_key)
        .map_err(|e| anyhow::anyhow!("sign manifest envelope: {e}"))?;
    let envelope_json = serde_json::to_string_pretty(&envelope)?;

    // Self-verify round-trip through the exact agent verification path before writing
    let mut self_trust = ReleaseTrustStore::default();
    self_trust
        .trusted_keys
        .insert(key_id.to_string(), signing_key.public_key_hex().to_string());
    if !payload.publisher_thumbprint.trim().is_empty() {
        self_trust
            .allowed_publisher_thumbprints
            .push(payload.publisher_thumbprint.trim().to_ascii_lowercase());
    }
    let self_current = payload
        .min_supported_version
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("0.0.0");
    let self_policy = UpdateVerificationPolicy {
        current_version: self_current,
        expected_os: &payload.os,
        expected_arch: &payload.arch,
        expected_channel: &payload.channel,
        now_utc: Utc::now(),
        require_authenticode_thumbprint: false,
    };
    verify_signed_manifest_envelope_json(&envelope_json, &self_policy, &self_trust)
        .map_err(|e| anyhow::anyhow!("post-sign self-verification failed: {e}"))?;

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(output_path, format!("{envelope_json}\n"))
        .with_context(|| format!("write signed envelope {}", output_path.display()))?;

    Ok(SignAuditSummary {
        status: "SIGNED_AND_SELF_VERIFIED",
        format_version: envelope.format_version,
        key_id: envelope.key_id,
        public_key_hex: signing_key.public_key_hex().to_string(),
        public_key_fingerprint: signing_key.key_fingerprint().to_string(),
        product: payload.product,
        version: payload.version,
        channel: payload.channel,
        os: payload.os,
        arch: payload.arch,
        artifact_sha256: computed_sha,
        output_path: output_path.display().to_string(),
    })
}

struct VerifyFilesRequest<'a> {
    envelope_path: &'a Path,
    trusted_keys_path: &'a Path,
    current_version: &'a str,
    expected_os: &'a str,
    expected_arch: &'a str,
    expected_channel: &'a str,
    artifact_path: Option<&'a Path>,
    allow_unsigned_test_thumbprint: bool,
}

fn verify_release_files(req: &VerifyFilesRequest<'_>) -> Result<()> {
    let raw_envelope = std::fs::read_to_string(req.envelope_path)
        .with_context(|| format!("read signed envelope {}", req.envelope_path.display()))?;
    let raw_store = std::fs::read_to_string(req.trusted_keys_path)
        .with_context(|| format!("read trust store {}", req.trusted_keys_path.display()))?;
    let trust_store: ReleaseTrustStore = serde_json::from_str(&raw_store)
        .with_context(|| format!("parse trust store {}", req.trusted_keys_path.display()))?;

    let policy = UpdateVerificationPolicy {
        current_version: req.current_version,
        expected_os: req.expected_os,
        expected_arch: req.expected_arch,
        expected_channel: req.expected_channel,
        now_utc: Utc::now(),
        require_authenticode_thumbprint: !req.allow_unsigned_test_thumbprint,
    };

    let verified = verify_signed_manifest_envelope_json(&raw_envelope, &policy, &trust_store)
        .map_err(|e| anyhow::anyhow!("manifest verification failed: {e}"))?;

    if let Some(art_path) = req.artifact_path {
        let bytes = std::fs::read(art_path)
            .with_context(|| format!("read artifact {}", art_path.display()))?;
        verify_artifact_checksum(&bytes, &verified.payload.artifact_sha256)
            .map_err(|e| anyhow::anyhow!("artifact checksum verification failed: {e}"))?;
    }

    let mut summary = HashMap::new();
    summary.insert("status", "VERIFIED".to_string());
    summary.insert("keyId", verified.key_id);
    summary.insert("version", verified.payload.version);
    summary.insert("channel", verified.payload.channel);
    summary.insert("artifactSha256", verified.payload.artifact_sha256);
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn keygen_dev_files(output_key: &Path, output_pub: &Path) -> Result<()> {
    if output_key.exists() {
        bail!(
            "refusing to overwrite existing key file {}",
            output_key.display()
        );
    }
    if output_pub.exists() {
        bail!(
            "refusing to overwrite existing public key file {}",
            output_pub.display()
        );
    }
    let key = ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate dev key: {e}"))?;
    let key_hex = key
        .pkcs8_hex_for_file()
        .map_err(|e| anyhow::anyhow!("serialize dev key: {e}"))?;

    // T0K-RUST-012: Create private key file atomically with O_CREAT | O_EXCL & mode 0o600
    // from birth so key material is never briefly world-readable (zero TOCTOU window).
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut key_file = opts
            .open(output_key)
            .with_context(|| format!("create protected key file {}", output_key.display()))?;
        key_file.write_all(format!("{}\n", key_hex.as_str()).as_bytes())?;
        key_file.sync_all()?;
    }
    std::fs::write(output_pub, format!("{}\n", key.public_key_hex()))?;

    eprintln!(
        "WARNING: Generated NON-PRODUCTION dev/test Ed25519 keypair. Never use in production."
    );
    println!("publicKeyHex={}", key.public_key_hex());
    println!("keyFingerprint={}", key.key_fingerprint());
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Sign {
            manifest,
            artifact,
            key_file,
            key_id,
            output,
        } => {
            let summary = sign_release_files(&manifest, &artifact, &key_file, &key_id, &output)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        Commands::Verify {
            envelope,
            trusted_keys,
            current_version,
            expected_os,
            expected_arch,
            expected_channel,
            artifact,
            allow_unsigned_test_thumbprint,
        } => verify_release_files(&VerifyFilesRequest {
            envelope_path: &envelope,
            trusted_keys_path: &trusted_keys,
            current_version: &current_version,
            expected_os: &expected_os,
            expected_arch: &expected_arch,
            expected_channel: &expected_channel,
            artifact_path: artifact.as_deref(),
            allow_unsigned_test_thumbprint,
        }),
        Commands::KeygenDev {
            output_key,
            output_pub,
        } => keygen_dev_files(&output_key, &output_pub),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_end_to_end_sign_and_verify_roundtrip_and_tamper_rejection() {
        let tmp =
            std::env::temp_dir().join(format!("veyonix-signer-cli-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&tmp).unwrap();

        let key_path = tmp.join("dev-release.key");
        let pub_path = tmp.join("dev-release.pub");
        keygen_dev_files(&key_path, &pub_path).unwrap();
        let pub_hex = std::fs::read_to_string(&pub_path)
            .unwrap()
            .trim()
            .to_string();

        let artifact_path = tmp.join("veyonix-agent-0.2.0-x64.msi");
        let artifact_bytes = b"SYNTHETIC_MSI_TEST_PAYLOAD_FOR_SIGNER_CLI";
        std::fs::write(&artifact_path, artifact_bytes).unwrap();

        let unsigned_manifest = UpdateManifestPayload {
            product: "veyonix-agent".to_string(),
            version: "0.2.0".to_string(),
            build_id: "win-x64-test-01".to_string(),
            channel: "stable".to_string(),
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            artifact_url:
                "https://releases.veyonix.example/windows/x86_64/veyonix-agent-0.2.0-x64.msi"
                    .to_string(),
            artifact_sha256: String::new(),
            min_supported_version: Some("0.1.0".to_string()),
            publisher_thumbprint: "b".repeat(64),
            released_at: "2026-12-25T00:00:00Z".to_string(),
            expires_at: Some("2099-01-01T00:00:00Z".to_string()),
        };
        let unsigned_path = tmp.join("unsigned-manifest.json");
        std::fs::write(
            &unsigned_path,
            serde_json::to_string_pretty(&unsigned_manifest).unwrap(),
        )
        .unwrap();

        let signed_path = tmp.join("signed-envelope.json");
        let summary = sign_release_files(
            &unsigned_path,
            &artifact_path,
            &key_path,
            "dev-test-key-01",
            &signed_path,
        )
        .expect("CLI sign flow should succeed");
        assert_eq!(summary.status, "SIGNED_AND_SELF_VERIFIED");
        assert_eq!(summary.public_key_hex, pub_hex);
        assert_eq!(summary.artifact_sha256, sha256_hex(artifact_bytes));

        let mut store = ReleaseTrustStore::default();
        store
            .trusted_keys
            .insert("dev-test-key-01".to_string(), pub_hex);
        store.allowed_publisher_thumbprints.push("b".repeat(64));
        let store_path = tmp.join("trust-store.json");
        std::fs::write(&store_path, serde_json::to_string_pretty(&store).unwrap()).unwrap();

        verify_release_files(&VerifyFilesRequest {
            envelope_path: &signed_path,
            trusted_keys_path: &store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&artifact_path),
            allow_unsigned_test_thumbprint: false,
        })
        .expect("CLI verify flow should succeed");

        // Tamper artifact -> verify MUST fail
        let bad_artifact = tmp.join("tampered.msi");
        std::fs::write(&bad_artifact, b"TAMPERED_BYTES").unwrap();
        assert!(verify_release_files(&VerifyFilesRequest {
            envelope_path: &signed_path,
            trusted_keys_path: &store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&bad_artifact),
            allow_unsigned_test_thumbprint: false,
        })
        .is_err());

        // Mismatched pre-filled artifactSha256 in unsigned manifest -> sign MUST fail closed
        let mut mismatch_manifest = unsigned_manifest.clone();
        mismatch_manifest.artifact_sha256 = "0".repeat(64);
        let mismatch_path = tmp.join("mismatch-manifest.json");
        std::fs::write(
            &mismatch_path,
            serde_json::to_string_pretty(&mismatch_manifest).unwrap(),
        )
        .unwrap();
        assert!(sign_release_files(
            &mismatch_path,
            &artifact_path,
            &key_path,
            "dev-test-key-01",
            &tmp.join("never-written.json"),
        )
        .is_err());

        #[cfg(unix)]
        {
            let sym_key = tmp.join("symlink.key");
            std::os::unix::fs::symlink(&key_path, &sym_key).unwrap();
            assert!(sign_release_files(
                &unsigned_path,
                &artifact_path,
                &sym_key,
                "dev-test-key-01",
                &tmp.join("never-written-sym.json"),
            )
            .is_err());
        }

        // T0M11-REV-004: Reject modified signed manifest, unsigned JSON, unknown key, and revoked key
        let signed_raw = std::fs::read_to_string(&signed_path).unwrap();
        let tampered_manifest_path = tmp.join("tampered-envelope.json");
        std::fs::write(
            &tampered_manifest_path,
            signed_raw.replace("win-x64-test-01", "win-x64-tampered"),
        )
        .unwrap();
        assert!(verify_release_files(&VerifyFilesRequest {
            envelope_path: &tampered_manifest_path,
            trusted_keys_path: &store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&artifact_path),
            allow_unsigned_test_thumbprint: false,
        })
        .is_err());

        // Unsigned plain JSON manifest MUST fail verification even when digest matches
        assert!(verify_release_files(&VerifyFilesRequest {
            envelope_path: &unsigned_path,
            trusted_keys_path: &store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&artifact_path),
            allow_unsigned_test_thumbprint: false,
        })
        .is_err());

        // Unknown signing key in trust store MUST fail closed
        let mut unknown_store = ReleaseTrustStore::default();
        unknown_store
            .allowed_publisher_thumbprints
            .push("b".repeat(64));
        let unknown_store_path = tmp.join("unknown-trust-store.json");
        std::fs::write(
            &unknown_store_path,
            serde_json::to_string_pretty(&unknown_store).unwrap(),
        )
        .unwrap();
        assert!(verify_release_files(&VerifyFilesRequest {
            envelope_path: &signed_path,
            trusted_keys_path: &unknown_store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&artifact_path),
            allow_unsigned_test_thumbprint: false,
        })
        .is_err());

        // Revoked release signing key MUST fail closed even when key remains in trusted_keys
        let mut revoked_store = store.clone();
        revoked_store
            .revoked_key_ids
            .insert("dev-test-key-01".to_string());
        let revoked_store_path = tmp.join("revoked-trust-store.json");
        std::fs::write(
            &revoked_store_path,
            serde_json::to_string_pretty(&revoked_store).unwrap(),
        )
        .unwrap();
        assert!(verify_release_files(&VerifyFilesRequest {
            envelope_path: &signed_path,
            trusted_keys_path: &revoked_store_path,
            current_version: "0.1.0",
            expected_os: "windows",
            expected_arch: "x86_64",
            expected_channel: "stable",
            artifact_path: Some(&artifact_path),
            allow_unsigned_test_thumbprint: false,
        })
        .is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
