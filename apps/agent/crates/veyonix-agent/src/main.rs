//! Veyonix Agent — process entry-point.
//!
//! ```text
//! USAGE:
//!     veyonix-agent <SUBCOMMAND>
//!
//! SUBCOMMANDS:
//!     run        Start the agent daemon
//!     install    Install the agent as a system service
//!     uninstall  Remove the agent system service
//! ```

use std::path::PathBuf;

pub mod orchestrator;
pub mod service;
pub use veyonix_agent::updater;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info};
use zeroize::Zeroizing;

use veyonix_config as config;
use veyonix_core::AgentContext;
use veyonix_enforcement::EnforcementEngine;
use veyonix_enforcement_app::AppBlockEnforcer;
use veyonix_enforcement_focus::FocusModeEnforcer;
use veyonix_enforcement_usb::UsbBlockEnforcer;
use veyonix_enforcement_website::WebsiteFilterEnforcer;
use veyonix_logging as logging;

// ─── Version ─────────────────────────────────────────────────────────────────

/// Compile-time version string sourced from `Cargo.toml`.
const VERSION: &str = env!("CARGO_PKG_VERSION");

// ─── CLI definition ───────────────────────────────────────────────────────────

/// Veyonix native desktop agent.
#[derive(Debug, Parser)]
#[command(
    name = "veyonix-agent",
    version = VERSION,
    about = "Veyonix native desktop agent",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the agent daemon (foreground).
    Run(RunArgs),
    /// Print zero-secret trust, config, and cached policy diagnostics (T0M11-REV-003).
    Diagnostics(DiagnosticsArgs),
    /// Provision initial Trust Anchor material on first boot (DEF-025).
    ProvisionTrust(ProvisionTrustArgs),
    /// Out-of-band compromised Trust Anchor recovery requiring explicit confirmation (DEF-022/025).
    RecoverTrust(RecoverTrustArgs),
    /// Verify (and optionally persist) a signed `VEYONIX-TRUST-BUNDLE-V1` envelope via production verifiers.
    VerifyTrustBundle(VerifyTrustBundleArgs),
    /// Verify (and optionally persist) a signed `VEYONIX-POLICY-ENVELOPE-V1` envelope via production verifiers.
    VerifyPolicy(VerifyPolicyArgs),
    /// Generate isolated ephemeral public/signed lifecycle test fixtures with ZERO private keys persisted.
    QualifyEphemeralFixture(QualifyEphemeralFixtureArgs),
    /// Install the agent as an OS service (not yet implemented).
    Install,
    /// Remove the agent OS service registration (not yet implemented).
    Uninstall,
}

/// Arguments for the read-only `diagnostics` subcommand.
#[derive(Debug, clap::Args)]
pub struct DiagnosticsArgs {
    /// Optional path to agent configuration file.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,
}

/// Verification mode for `verify-trust-bundle` and `verify-policy`.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum CliVerificationMode {
    Live,
    Offline,
}

/// Arguments for the `verify-trust-bundle` subcommand.
#[derive(Debug, clap::Args)]
pub struct VerifyTrustBundleArgs {
    /// Path to signed `VEYONIX-TRUST-BUNDLE-V1` JSON envelope file.
    #[arg(short, long, value_name = "FILE")]
    pub file: PathBuf,

    /// Expected organization UUID for audience verification.
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: String,

    /// Optional path to agent configuration file.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Verification mode (`live` or `offline`).
    #[arg(long, value_enum, default_value_t = CliVerificationMode::Live)]
    pub mode: CliVerificationMode,

    /// Persist the verified trust bundle into DPAPI/AES-GCM storage on success.
    #[arg(long, default_value_t = false)]
    pub apply: bool,
}

/// Arguments for the `verify-policy` subcommand.
#[derive(Debug, clap::Args)]
pub struct VerifyPolicyArgs {
    /// Path to signed `VEYONIX-POLICY-ENVELOPE-V1` JSON envelope file.
    #[arg(short, long, value_name = "FILE")]
    pub file: PathBuf,

    /// Expected organization UUID for audience verification.
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: String,

    /// Expected device UUID for audience verification.
    #[arg(long, value_name = "DEVICE_ID")]
    pub device_id: String,

    /// Optional path to agent configuration file.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Verification mode (`live` or `offline`).
    #[arg(long, value_enum, default_value_t = CliVerificationMode::Live)]
    pub mode: CliVerificationMode,

    /// Persist the verified policy envelope and replay state into DPAPI/AES-GCM storage on success.
    #[arg(long, default_value_t = false)]
    pub apply: bool,
}

/// Arguments for the strictly isolated `qualify-ephemeral-fixture` generator (T0M11-REV-003).
#[derive(Debug, clap::Args)]
pub struct QualifyEphemeralFixtureArgs {
    /// Isolated temporary output directory (refuses ProgramData/ProgramFiles/system directories).
    #[arg(long, value_name = "DIR")]
    pub output_dir: PathBuf,

    /// Organization UUID bound into generated fixtures.
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: String,

    /// Device UUID bound into generated fixtures.
    #[arg(long, value_name = "DEVICE_ID")]
    pub device_id: String,

    /// Mandatory explicit opt-in acknowledging ephemeral non-production fixture generation.
    #[arg(long, default_value_t = false)]
    pub confirm_isolated_qualification: bool,
}

/// Arguments for the `provision-trust` subcommand (DEF-025).
#[derive(Debug, clap::Args)]
pub struct ProvisionTrustArgs {
    /// Path to the `VEYONIX-TRUST-PROVISIONING-V1` JSON artifact file.
    #[arg(short, long, value_name = "FILE")]
    pub file: PathBuf,

    /// Optional path to agent configuration file.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Optional expected organization UUID to enforce audience match.
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: Option<String>,
}

/// Arguments for the `recover-trust` out-of-band root recovery subcommand (DEF-022/025).
#[derive(Debug, clap::Args)]
pub struct RecoverTrustArgs {
    /// Path to the replacement `VEYONIX-TRUST-PROVISIONING-V1` JSON artifact file.
    #[arg(short, long, value_name = "FILE")]
    pub file: PathBuf,

    /// Mandatory incident/ticket reason recorded in local security event log.
    #[arg(long, value_name = "REASON")]
    pub reason: String,

    /// Explicit operator confirmation to replace established Trust Anchors out-of-band.
    #[arg(long)]
    pub confirm_root_reset: bool,

    /// Optional path to agent configuration file.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Optional expected organization UUID to enforce audience match.
    #[arg(long, value_name = "ORG_ID")]
    pub organization_id: Option<String>,
}

/// Arguments for the `run` subcommand.
#[derive(Debug, clap::Args)]
pub struct RunArgs {
    /// Path to the agent configuration file.
    ///
    /// If omitted, defaults are loaded from the built-in `agent.default.toml`
    /// and `VEYONIX_*` environment variables.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Run as a Windows Service.
    #[arg(long)]
    pub service: bool,
}

// ─── Entry-point ─────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run(args) => cmd_run(args),
        Commands::Diagnostics(args) => cmd_diagnostics(args),
        Commands::ProvisionTrust(args) => cmd_provision_trust(args),
        Commands::RecoverTrust(args) => cmd_recover_trust(args),
        Commands::VerifyTrustBundle(args) => cmd_verify_trust_bundle(args),
        Commands::VerifyPolicy(args) => cmd_verify_policy(args),
        Commands::QualifyEphemeralFixture(args) => cmd_qualify_ephemeral_fixture(args),
        Commands::Install => cmd_install(),
        Commands::Uninstall => cmd_uninstall(),
    }
}

// ─── Subcommand handlers ─────────────────────────────────────────────────────

/// `run` subcommand — full agent lifecycle.
///
/// When `--service` is passed, hands off directly to Windows SCM without creating
/// a redundant outer Tokio runtime. Foreground mode creates a single multi-thread
/// Tokio runtime.
fn cmd_run(args: RunArgs) -> Result<()> {
    if args.service {
        return service::run_as_service(args);
    }

    // 1. Load configuration.
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;

    // 2. Initialise logging.
    let log_config = logging::LogConfig {
        level: cfg.logging.level.clone(),
        log_dir: cfg.logging.log_dir.clone().into(),
        max_file_size_mb: cfg.logging.max_file_size_mb,
        json_output: cfg.logging.json_output,
    };
    let _log_guard = logging::init(&log_config).context("failed to initialise logging")?;

    // 3. Startup banner.
    info!(version = VERSION, "Veyonix Agent v{VERSION} starting...");
    info!(
        server_url = %cfg.server.base_url,
        log_level   = %cfg.logging.level,
        json_output = cfg.logging.json_output,
        "configuration loaded successfully"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to construct Tokio runtime")?;

    rt.block_on(async move {
        let runtime = InitializedAgentRuntime::initialize(cfg)?;
        runtime.run(None, None).await
    })
}

/// Fully initialized agent runtime ready to enter active service execution.
///
/// Separating `initialize()` from `run()` guarantees that Windows SCM does NOT
/// report `ServiceState::Running` until enforcement modules, DPAPI/ACL storage
/// initialization, encrypted database opening, and orchestrator construction have
/// all succeeded (IRA-006).
pub(crate) struct InitializedAgentRuntime {
    ctx: AgentContext,
    orchestrator: orchestrator::AgentOrchestrator,
}

impl InitializedAgentRuntime {
    pub(crate) fn initialize(cfg: config::AgentConfig) -> Result<Self> {
        // 4. Build and register all enforcement modules.
        let mut engine = EnforcementEngine::new();
        engine.register(std::sync::Arc::new(WebsiteFilterEnforcer::new()));
        engine.register(std::sync::Arc::new(AppBlockEnforcer::new()));
        engine.register(std::sync::Arc::new(UsbBlockEnforcer::new()));
        engine.register(std::sync::Arc::new(FocusModeEnforcer::new()));
        let engine = std::sync::Arc::new(engine);
        info!("enforcement engine ready: website_filter | app_block | usb_block | focus_mode");

        // 5. Initialize Storage Engine with restricted directory & DPAPI/ACL-protected zeroizing key
        let data_dir = std::path::Path::new(&cfg.storage.data_dir);
        veyonix_crypto::ensure_restricted_directory(data_dir)
            .context("failed to create/harden restricted storage data_dir")?;
        let enc_key = get_or_create_storage_key(data_dir)?;
        let storage = std::sync::Arc::new(
            veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
                .context("failed to open storage engine")?,
        );
        info!(data_dir = %data_dir.display(), "encrypted storage engine loaded");

        // 6. Build shared agent context & orchestrator.
        // NOTE: Normal service shutdown MUST NOT call `engine.rollback_all()` — active
        // enforcement remains intact across restarts and only rolls back on explicit unenroll/uninstall.
        let ctx = AgentContext::new(cfg.clone());
        let orchestrator = orchestrator::AgentOrchestrator::new(cfg, storage, engine)?;

        Ok(Self { ctx, orchestrator })
    }

    pub(crate) async fn run(
        self,
        external_shutdown: Option<tokio::sync::mpsc::Receiver<()>>,
        on_stop_pending: Option<Box<dyn FnOnce() + Send>>,
    ) -> Result<()> {
        let orchestrator = self.orchestrator;
        supervise_agent_runtime(
            self.ctx,
            move |shutdown_rx| orchestrator.run(shutdown_rx),
            external_shutdown,
            on_stop_pending,
        )
        .await
    }
}

/// Supervises the agent context and orchestrator task concurrently so that if
/// the orchestrator exits with an error, device revocation, or panic, the process
/// / Windows service terminates cleanly instead of hanging in a zombie Running state.
pub(crate) async fn supervise_agent_runtime<F, Fut>(
    ctx: AgentContext,
    orchestrator_fn: F,
    mut external_shutdown: Option<tokio::sync::mpsc::Receiver<()>>,
    on_stop_pending: Option<Box<dyn FnOnce() + Send>>,
) -> Result<()>
where
    F: FnOnce(tokio::sync::broadcast::Receiver<()>) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let shutdown_rx_orchestrator = ctx.shutdown_receiver();
    let mut orchestrator_handle = tokio::spawn(orchestrator_fn(shutdown_rx_orchestrator));

    enum LoopOutcome {
        ShutdownRequested,
        OrchestratorExited(std::result::Result<Result<()>, tokio::task::JoinError>),
    }

    let outcome = if let Some(ref mut ext_rx) = external_shutdown {
        tokio::select! {
            _ = ext_rx.recv() => {
                info!("External service stop requested — notifying StopPending before draining");
                if let Some(cb) = on_stop_pending {
                    cb();
                }
                ctx.shutdown();
                LoopOutcome::ShutdownRequested
            }
            res = ctx.run_service_loop() => {
                res.context("agent run-loop exited with an error")?;
                if let Some(cb) = on_stop_pending {
                    cb();
                }
                LoopOutcome::ShutdownRequested
            }
            orch_res = &mut orchestrator_handle => {
                ctx.shutdown();
                LoopOutcome::OrchestratorExited(orch_res)
            }
        }
    } else {
        tokio::select! {
            res = ctx.run() => {
                res.context("agent run-loop exited with an error")?;
                if let Some(cb) = on_stop_pending {
                    cb();
                }
                LoopOutcome::ShutdownRequested
            }
            orch_res = &mut orchestrator_handle => {
                ctx.shutdown();
                LoopOutcome::OrchestratorExited(orch_res)
            }
        }
    };

    match outcome {
        LoopOutcome::ShutdownRequested => {
            match tokio::time::timeout(std::time::Duration::from_secs(10), orchestrator_handle)
                .await
            {
                Ok(Ok(Ok(()))) => {
                    info!("veyonix-agent exiting cleanly");
                    Ok(())
                }
                Ok(Ok(Err(e))) => {
                    error!(error = %e, "agent orchestrator exited with error during shutdown");
                    Err(e)
                }
                Ok(Err(join_err)) => {
                    error!(error = %join_err, "agent orchestrator panicked during shutdown");
                    anyhow::bail!("agent orchestrator panicked during shutdown: {join_err}")
                }
                Err(_) => {
                    error!("timed out waiting for agent orchestrator shutdown");
                    Ok(())
                }
            }
        }
        LoopOutcome::OrchestratorExited(Ok(Ok(()))) => {
            error!("agent orchestrator exited unexpectedly without a shutdown signal");
            anyhow::bail!("agent orchestrator exited unexpectedly without a shutdown signal")
        }
        LoopOutcome::OrchestratorExited(Ok(Err(e))) => {
            error!(error = %e, "agent orchestrator terminated with fatal error");
            Err(e.context("agent orchestrator terminated with fatal error"))
        }
        LoopOutcome::OrchestratorExited(Err(join_err)) => {
            error!(error = %join_err, "agent orchestrator task panicked");
            anyhow::bail!("agent orchestrator task panicked: {join_err}")
        }
    }
}

/// Helper to get or generate the service-scoped DPAPI (Windows) / mode-0600 (Unix)
/// database encryption key wrapped in [`Zeroizing`] so stack/heap key material is
/// scrubbed automatically on drop. Fails closed if an existing key file is corrupted
/// or has insecure permissions — never silently overwrites or regenerates an existing key.
pub(crate) fn get_or_create_storage_key(data_dir: &std::path::Path) -> Result<Zeroizing<[u8; 32]>> {
    veyonix_crypto::ensure_restricted_directory(data_dir)
        .context("failed to enforce restricted permissions on storage data_dir")?;
    let key_path = data_dir.join("storage.key.dpapi");
    if key_path.exists() {
        let key_bytes = veyonix_crypto::read_protected_file(&key_path)
            .context("failed to read protected storage encryption key (refusing to regenerate)")?;
        if key_bytes.len() != 32 {
            anyhow::bail!(
                "invalid storage key length: expected 32 bytes, got {}",
                key_bytes.len()
            );
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&key_bytes);
        Ok(key)
    } else {
        use rand::RngCore;
        let mut key = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(key.as_mut());
        veyonix_crypto::write_protected_file(&key_path, key.as_ref())
            .context("failed to write protected storage encryption key")?;
        Ok(key)
    }
}

/// `diagnostics` subcommand — zero-secret read-only inspection of config, trust state, and policy state.
fn cmd_diagnostics(args: DiagnosticsArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let key_path = data_dir.join("storage.key.dpapi");
    let db_path = data_dir.join("veyonix_db");

    let storage = if key_path.exists() && db_path.exists() {
        let enc_key = get_or_create_storage_key(data_dir)?;
        Some(
            veyonix_storage::StorageEngine::open_zeroizing(&db_path, enc_key)
                .context("failed to open encrypted storage engine")?,
        )
    } else {
        None
    };

    let report = orchestrator::inspect_diagnostics(VERSION, &cfg, storage.as_ref())?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

/// `provision-trust` subcommand — first-boot trust anchor provisioning (DEF-025).
fn cmd_provision_trust(args: ProvisionTrustArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    let raw_artifact =
        config::read_validated_trust_file(&args.file, cfg.policy.enforce_config_permissions)
            .with_context(|| {
                format!(
            "trust provisioning artifact failed ancestry/permission/read security checks: {}",
            args.file.display()
        )
            })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let outcome = orchestrator::provision_trust_into_storage_with_options(
        &storage,
        &raw_artifact,
        args.organization_id.as_deref(),
        veyonix_policy::TrustVerificationOptions {
            clock: veyonix_policy::TrustVerificationClock::SystemUtc,
            clock_skew_tolerance_secs: cfg.policy.clock_skew_tolerance_secs,
            allow_test_keys: cfg.policy.allow_test_keys,
            ..veyonix_policy::TrustVerificationOptions::default()
        },
    )?;
    println!("Trust provisioning completed: {outcome:?}");
    Ok(())
}

/// `recover-trust` subcommand — explicit out-of-band root anchor recovery (DEF-022/DEF-025).
fn cmd_recover_trust(args: RecoverTrustArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    let raw_artifact =
        config::read_validated_trust_file(&args.file, cfg.policy.enforce_config_permissions)
            .with_context(|| {
                format!(
            "recovery provisioning artifact failed ancestry/permission/read security checks: {}",
            args.file.display()
        )
            })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let outcome = orchestrator::recover_trust_into_storage_with_options(
        &storage,
        &raw_artifact,
        args.organization_id.as_deref(),
        &args.reason,
        args.confirm_root_reset,
        veyonix_policy::TrustVerificationOptions {
            clock: veyonix_policy::TrustVerificationClock::SystemUtc,
            clock_skew_tolerance_secs: cfg.policy.clock_skew_tolerance_secs,
            allow_test_keys: cfg.policy.allow_test_keys,
            ..veyonix_policy::TrustVerificationOptions::default()
        },
    )?;
    println!("Out-of-band trust anchor recovery completed: {outcome:?}");
    Ok(())
}

fn map_verification_mode(mode: CliVerificationMode) -> veyonix_policy::VerificationMode {
    match mode {
        CliVerificationMode::Live => veyonix_policy::VerificationMode::LiveSync,
        CliVerificationMode::Offline => veyonix_policy::VerificationMode::OfflineBootRestore,
    }
}

/// `verify-trust-bundle` subcommand — executes the exact production trust-bundle verifier.
fn cmd_verify_trust_bundle(args: VerifyTrustBundleArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    let raw_bundle =
        config::read_validated_trust_file(&args.file, cfg.policy.enforce_config_permissions)
            .with_context(|| {
                format!(
                    "trust bundle artifact failed ancestry/permission/read security checks: {}",
                    args.file.display()
                )
            })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let summary = orchestrator::verify_and_optionally_apply_trust_bundle(
        &cfg,
        &storage,
        &raw_bundle,
        &args.organization_id,
        map_verification_mode(args.mode),
        args.apply,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

/// `verify-policy` subcommand — executes the exact production policy-envelope verifier.
fn cmd_verify_policy(args: VerifyPolicyArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    let raw_policy =
        config::read_validated_trust_file(&args.file, cfg.policy.enforce_config_permissions)
            .with_context(|| {
                format!(
                    "policy envelope artifact failed ancestry/permission/read security checks: {}",
                    args.file.display()
                )
            })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let summary = orchestrator::verify_and_optionally_apply_policy(
        &cfg,
        &storage,
        &raw_policy,
        &args.organization_id,
        &args.device_id,
        map_verification_mode(args.mode),
        args.apply,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

/// Guard ensuring `qualify-ephemeral-fixture` NEVER writes into production install/data paths,
/// rejecting `..` traversal, `.` obfuscation, relative escapes from forbidden directories, and
/// symbolic links / Windows NTFS reparse points along any existing path prefix (`T0M12-AUD-003`).
fn assert_isolated_qualification_dir(dir: &std::path::Path) -> Result<()> {
    // Reject explicit `..` segments across both POSIX and Windows separators
    let raw_slash = dir
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in raw_slash.split('/') {
        if seg == ".." {
            anyhow::bail!(
                "refusing qualification directory containing '..' traversal: {}",
                dir.display()
            );
        }
        if !seg.is_empty() && seg != "." {
            clean_segments.push(seg);
        }
    }
    let collapsed_raw = format!("/{}", clean_segments.join("/"));

    let normalized_path = config::validate_existing_dir_ancestry_no_reparse(dir)
        .with_context(|| format!("unsafe qualification directory: {}", dir.display()))?;
    let normalized_abs = normalized_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");

    for candidate in [&collapsed_raw, &normalized_abs] {
        for forbidden in [
            "/programdata/veyonix",
            "/program files/veyonix",
            "/program files (x86)/veyonix",
            "/etc/veyonix",
            "/var/lib/veyonix",
        ] {
            if candidate.ends_with(forbidden) || candidate.contains(&format!("{forbidden}/")) {
                anyhow::bail!(
                    "refusing to write qualification fixtures inside production/system path: {}",
                    dir.display()
                );
            }
        }
    }
    if normalized_path.join("veyonix_db").exists()
        || normalized_path.join("storage.key.dpapi").exists()
    {
        anyhow::bail!(
            "refusing to write qualification fixtures into an existing agent storage directory: {}",
            dir.display()
        );
    }
    Ok(())
}

fn sign_ephemeral_bundle(
    root_key: &veyonix_crypto::ReleaseSigningKey,
    issuer_key_id: &str,
    payload: &veyonix_policy::TrustBundlePayload,
) -> Result<veyonix_policy::SignedTrustBundleEnvelope> {
    let payload_val = serde_json::to_value(payload)?;
    let payload_str = veyonix_policy::canonical_json_string(&payload_val)
        .map_err(|e| anyhow::anyhow!("canonicalize bundle payload: {e}"))?;
    let msg = veyonix_policy::build_trust_bundle_signing_message(
        veyonix_policy::TRUST_BUNDLE_FORMAT_V1,
        issuer_key_id,
        payload_str.as_bytes(),
    )
    .map_err(|e| anyhow::anyhow!("build trust bundle signing message: {e}"))?;
    let signature = root_key
        .sign_bytes(&msg)
        .map_err(|e| anyhow::anyhow!("sign ephemeral trust bundle: {e}"))?;
    Ok(veyonix_policy::SignedTrustBundleEnvelope {
        format_version: veyonix_policy::TRUST_BUNDLE_FORMAT_V1,
        signing_domain: veyonix_policy::TRUST_BUNDLE_DOMAIN_V1_STR.to_string(),
        issuer_key_id: issuer_key_id.to_string(),
        payload: payload_str,
        signature,
    })
}

fn sign_ephemeral_policy(
    policy_key: &veyonix_crypto::ReleaseSigningKey,
    key_id: &str,
    payload: &veyonix_policy::PolicyEnvelopePayload,
) -> Result<veyonix_policy::SignedPolicyEnvelope> {
    let payload_val = serde_json::to_value(payload)?;
    let payload_str = veyonix_policy::canonical_json_string(&payload_val)
        .map_err(|e| anyhow::anyhow!("canonicalize policy payload: {e}"))?;
    let msg = veyonix_policy::build_policy_signing_message(
        veyonix_policy::POLICY_ENVELOPE_FORMAT_V1,
        key_id,
        payload_str.as_bytes(),
    )
    .map_err(|e| anyhow::anyhow!("build policy signing message: {e}"))?;
    let signature = policy_key
        .sign_bytes(&msg)
        .map_err(|e| anyhow::anyhow!("sign ephemeral policy envelope: {e}"))?;
    Ok(veyonix_policy::SignedPolicyEnvelope {
        format_version: veyonix_policy::POLICY_ENVELOPE_FORMAT_V1,
        signing_domain: veyonix_policy::POLICY_ENVELOPE_DOMAIN_V1_STR.to_string(),
        key_id: key_id.to_string(),
        payload: payload_str,
        signature,
    })
}

/// `qualify-ephemeral-fixture` — Generates genuinely valid random non-RFC8032 Ed25519
/// qualification fixtures in an isolated temporary directory without ever persisting or
/// printing private keys (T0M11-REV-003).
fn cmd_qualify_ephemeral_fixture(args: QualifyEphemeralFixtureArgs) -> Result<()> {
    if !args.confirm_isolated_qualification {
        anyhow::bail!(
            "REFUSED: --confirm-isolated-qualification is required to generate isolated ephemeral qualification fixtures"
        );
    }
    assert_isolated_qualification_dir(&args.output_dir)?;
    std::fs::create_dir_all(&args.output_dir).with_context(|| {
        format!(
            "create isolated qualification directory {}",
            args.output_dir.display()
        )
    })?;

    // Fresh random non-RFC8032 Ed25519 keypairs (Zeroizing; dropped on return, NEVER persisted)
    let root_k1 = veyonix_crypto::ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate ephemeral root_k1: {e}"))?;
    let root_rogue = veyonix_crypto::ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate ephemeral root_rogue: {e}"))?;
    let pol_k1 = veyonix_crypto::ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate ephemeral pol_k1: {e}"))?;
    let pol_k2 = veyonix_crypto::ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate ephemeral pol_k2: {e}"))?;
    let pol_k3 = veyonix_crypto::ReleaseSigningKey::generate_ephemeral_test_key()
        .map_err(|e| anyhow::anyhow!("generate ephemeral pol_k3: {e}"))?;

    // Verify none of the generated keys are RFC 8032 vectors
    for k in [&root_k1, &root_rogue, &pol_k1, &pol_k2, &pol_k3] {
        if veyonix_policy::RFC8032_TEST_PUBLIC_KEYS.contains(&k.public_key_hex()) {
            anyhow::bail!("unexpected RFC 8032 key collision in ephemeral RNG");
        }
    }

    let now = chrono::Utc::now();
    let issued_at = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let expires_at =
        (now + chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let org_id = args.organization_id.trim().to_string();
    let dev_id = args.device_id.trim().to_string();
    let wrong_org_id = "99999999-9999-4999-8999-999999999999".to_string();

    let root_entry = veyonix_policy::TrustKeyEntry {
        key_id: "qual-root-v1".to_string(),
        public_key_hex: root_k1.public_key_hex().to_string(),
        status: veyonix_policy::TrustKeyLifecycleStatus::Active,
        not_before: None,
        not_after: None,
        revoked_at: None,
        revocation_reason: None,
    };
    let pol1_active = veyonix_policy::TrustKeyEntry {
        key_id: "qual-policy-v1".to_string(),
        public_key_hex: pol_k1.public_key_hex().to_string(),
        status: veyonix_policy::TrustKeyLifecycleStatus::Active,
        not_before: None,
        not_after: None,
        revoked_at: None,
        revocation_reason: None,
    };
    let pol1_revoked = veyonix_policy::TrustKeyEntry {
        status: veyonix_policy::TrustKeyLifecycleStatus::Revoked,
        revoked_at: Some(issued_at.clone()),
        revocation_reason: Some("Qualification key revocation drill".to_string()),
        ..pol1_active.clone()
    };
    let pol2_active = veyonix_policy::TrustKeyEntry {
        key_id: "qual-policy-v2".to_string(),
        public_key_hex: pol_k2.public_key_hex().to_string(),
        status: veyonix_policy::TrustKeyLifecycleStatus::Active,
        not_before: None,
        not_after: None,
        revoked_at: None,
        revocation_reason: None,
    };
    let pol3_active = veyonix_policy::TrustKeyEntry {
        key_id: "qual-policy-v3".to_string(),
        public_key_hex: pol_k3.public_key_hex().to_string(),
        status: veyonix_policy::TrustKeyLifecycleStatus::Active,
        not_before: None,
        not_after: None,
        revoked_at: None,
        revocation_reason: None,
    };

    // Provisioning fixtures (Q13 RFC 8032 block + Q14 valid + Q14 rogue overwrite)
    let mut anchors_v1 = std::collections::HashMap::new();
    anchors_v1.insert(
        "qual-root-v1".to_string(),
        root_k1.public_key_hex().to_string(),
    );
    let prov_v1 = veyonix_policy::TrustProvisioningArtifact {
        format_version: 1,
        artifact_type: veyonix_policy::TRUST_PROVISIONING_ARTIFACT_V1.to_string(),
        provisioning_id: "qual-prov-v1".to_string(),
        provisioning_version: 1,
        organization_id: org_id.clone(),
        trust_anchors: anchors_v1,
        initial_trust_bundle: None,
        created_at: issued_at.clone(),
    };

    let mut anchors_rogue = std::collections::HashMap::new();
    anchors_rogue.insert(
        "qual-root-rogue".to_string(),
        root_rogue.public_key_hex().to_string(),
    );
    let prov_rogue = veyonix_policy::TrustProvisioningArtifact {
        format_version: 1,
        artifact_type: veyonix_policy::TRUST_PROVISIONING_ARTIFACT_V1.to_string(),
        provisioning_id: "qual-prov-rogue".to_string(),
        provisioning_version: 2,
        organization_id: org_id.clone(),
        trust_anchors: anchors_rogue,
        initial_trust_bundle: None,
        created_at: issued_at.clone(),
    };

    let mut anchors_rfc8032 = std::collections::HashMap::new();
    anchors_rfc8032.insert(
        "qual-root-rfc8032".to_string(),
        veyonix_policy::RFC8032_TEST_PUBLIC_KEYS[2].to_string(),
    );
    let prov_rfc8032 = veyonix_policy::TrustProvisioningArtifact {
        format_version: 1,
        artifact_type: veyonix_policy::TRUST_PROVISIONING_ARTIFACT_V1.to_string(),
        provisioning_id: "qual-prov-rfc8032-blocked".to_string(),
        provisioning_version: 1,
        organization_id: org_id.clone(),
        trust_anchors: anchors_rfc8032,
        initial_trust_bundle: None,
        created_at: issued_at.clone(),
    };

    // Signed Trust Bundles v1 -> v2 (rotate) -> v3 (revoke pol1) -> v4 (multi-rotation reconnect)
    let b1 = sign_ephemeral_bundle(
        &root_k1,
        "qual-root-v1",
        &veyonix_policy::TrustBundlePayload {
            bundle_id: "qual-bundle-v1".to_string(),
            bundle_version: 1,
            scope: veyonix_policy::TrustBundleScope::Organization,
            organization_id: Some(org_id.clone()),
            issued_at: issued_at.clone(),
            expires_at: Some(expires_at.clone()),
            root_anchors: vec![root_entry.clone()],
            revoked_root_key_ids: vec![],
            policy_signing_keys: vec![pol1_active.clone()],
            revoked_policy_key_ids: vec![],
        },
    )?;
    let b2 = sign_ephemeral_bundle(
        &root_k1,
        "qual-root-v1",
        &veyonix_policy::TrustBundlePayload {
            bundle_id: "qual-bundle-v2".to_string(),
            bundle_version: 2,
            scope: veyonix_policy::TrustBundleScope::Organization,
            organization_id: Some(org_id.clone()),
            issued_at: issued_at.clone(),
            expires_at: Some(expires_at.clone()),
            root_anchors: vec![root_entry.clone()],
            revoked_root_key_ids: vec![],
            policy_signing_keys: vec![pol1_active.clone(), pol2_active.clone()],
            revoked_policy_key_ids: vec![],
        },
    )?;
    let b3 = sign_ephemeral_bundle(
        &root_k1,
        "qual-root-v1",
        &veyonix_policy::TrustBundlePayload {
            bundle_id: "qual-bundle-v3".to_string(),
            bundle_version: 3,
            scope: veyonix_policy::TrustBundleScope::Organization,
            organization_id: Some(org_id.clone()),
            issued_at: issued_at.clone(),
            expires_at: Some(expires_at.clone()),
            root_anchors: vec![root_entry.clone()],
            revoked_root_key_ids: vec![],
            policy_signing_keys: vec![pol1_revoked.clone(), pol2_active.clone()],
            revoked_policy_key_ids: vec!["qual-policy-v1".to_string()],
        },
    )?;
    let b4 = sign_ephemeral_bundle(
        &root_k1,
        "qual-root-v1",
        &veyonix_policy::TrustBundlePayload {
            bundle_id: "qual-bundle-v4".to_string(),
            bundle_version: 4,
            scope: veyonix_policy::TrustBundleScope::Organization,
            organization_id: Some(org_id.clone()),
            issued_at: issued_at.clone(),
            expires_at: Some(expires_at.clone()),
            root_anchors: vec![root_entry.clone()],
            revoked_root_key_ids: vec![],
            policy_signing_keys: vec![pol1_revoked, pol2_active, pol3_active],
            revoked_policy_key_ids: vec!["qual-policy-v1".to_string()],
        },
    )?;

    // Invalid bundles (Q21): tampered signature + wrong org audience
    let mut b_tampered = b4.clone();
    b_tampered.signature = format!(
        "{}{}",
        if b_tampered.signature.starts_with('0') {
            "f"
        } else {
            "0"
        },
        &b_tampered.signature[1..]
    );
    let b_wrong_org = sign_ephemeral_bundle(
        &root_k1,
        "qual-root-v1",
        &veyonix_policy::TrustBundlePayload {
            bundle_id: "qual-bundle-wrong-org".to_string(),
            bundle_version: 5,
            scope: veyonix_policy::TrustBundleScope::Organization,
            organization_id: Some(wrong_org_id),
            issued_at: issued_at.clone(),
            expires_at: Some(expires_at),
            root_anchors: vec![root_entry],
            revoked_root_key_ids: vec![],
            policy_signing_keys: vec![pol1_active],
            revoked_policy_key_ids: vec![],
        },
    )?;

    // Signed Policy Envelopes (Q16 revoked key, Q17 live delivery, Q18 rollback vs downgrade, Q20 reconnect)
    let cfg_v1 =
        serde_json::json!({ "website_filter": { "blocked_domains": ["qual-v1.example"] } });
    let cfg_v2 =
        serde_json::json!({ "website_filter": { "blocked_domains": ["qual-v2.example"] } });
    let cfg_v3 =
        serde_json::json!({ "website_filter": { "blocked_domains": ["qual-v3.example"] } });
    let hash_v1 = veyonix_policy::compute_policy_configuration_hash(&cfg_v1)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hash_v2 = veyonix_policy::compute_policy_configuration_hash(&cfg_v2)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let hash_v3 = veyonix_policy::compute_policy_configuration_hash(&cfg_v3)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let p1 = sign_ephemeral_policy(
        &pol_k1,
        "qual-policy-v1",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-1".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 1,
            sequence: 1,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v1.clone(),
            configuration: cfg_v1.clone(),
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: None,
        },
    )?;
    let p2_revoked = sign_ephemeral_policy(
        &pol_k1,
        "qual-policy-v1",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-2-revoked".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 2,
            sequence: 2,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v2.clone(),
            configuration: cfg_v2.clone(),
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: None,
        },
    )?;
    let p2_rotated = sign_ephemeral_policy(
        &pol_k2,
        "qual-policy-v2",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-2-rotated".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 2,
            sequence: 2,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v2,
            configuration: cfg_v2,
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: None,
        },
    )?;
    let p3_unauth_downgrade = sign_ephemeral_policy(
        &pol_k2,
        "qual-policy-v2",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-3-unauth-downgrade".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 1,
            sequence: 3,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v1.clone(),
            configuration: cfg_v1.clone(),
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: None,
        },
    )?;
    let p3_auth_rollback = sign_ephemeral_policy(
        &pol_k2,
        "qual-policy-v2",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-3-auth-rollback".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 1,
            sequence: 3,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v1,
            configuration: cfg_v1,
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: Some(veyonix_policy::PolicyRollbackAuthorization {
                target_policy_version: 1,
                previous_policy_version: Some(2),
                reason: "Qualification authorized administrative rollback drill".to_string(),
            }),
        },
    )?;
    let p4_reconnected = sign_ephemeral_policy(
        &pol_k3,
        "qual-policy-v3",
        &veyonix_policy::PolicyEnvelopePayload {
            envelope_id: "qual-env-4-reconnected".to_string(),
            policy_id: "qual-pol-1".to_string(),
            policy_version: 3,
            sequence: 4,
            organization_id: org_id.clone(),
            scope: veyonix_policy::PolicyScope::Device,
            device_id: Some(dev_id.clone()),
            policy_hash: hash_v3,
            configuration: cfg_v3,
            compiled_at: issued_at.clone(),
            issued_at: issued_at.clone(),
            rollback: None,
        },
    )?;

    fn write_fixture_json<T: serde::Serialize>(
        dir: &std::path::Path,
        name: &str,
        val: &T,
    ) -> Result<()> {
        let p = dir.join(name);
        std::fs::write(&p, format!("{}\n", serde_json::to_string_pretty(val)?))
            .with_context(|| format!("write fixture {}", p.display()))
    }

    write_fixture_json(&args.output_dir, "provisioning-v1.json", &prov_v1)?;
    write_fixture_json(&args.output_dir, "provisioning-rogue.json", &prov_rogue)?;
    write_fixture_json(
        &args.output_dir,
        "provisioning-rfc8032-blocked.json",
        &prov_rfc8032,
    )?;
    write_fixture_json(&args.output_dir, "bundle-v1.json", &b1)?;
    write_fixture_json(&args.output_dir, "bundle-v2-rotate.json", &b2)?;
    write_fixture_json(&args.output_dir, "bundle-v3-revoke.json", &b3)?;
    write_fixture_json(&args.output_dir, "bundle-v4-reconnect.json", &b4)?;
    write_fixture_json(
        &args.output_dir,
        "bundle-invalid-tampered.json",
        &b_tampered,
    )?;
    write_fixture_json(
        &args.output_dir,
        "bundle-invalid-wrong-org.json",
        &b_wrong_org,
    )?;
    write_fixture_json(&args.output_dir, "policy-seq1-v1.json", &p1)?;
    write_fixture_json(
        &args.output_dir,
        "policy-seq2-v2-revoked-key.json",
        &p2_revoked,
    )?;
    write_fixture_json(
        &args.output_dir,
        "policy-seq2-v2-rotated-key.json",
        &p2_rotated,
    )?;
    write_fixture_json(
        &args.output_dir,
        "policy-seq3-unauthorized-downgrade.json",
        &p3_unauth_downgrade,
    )?;
    write_fixture_json(
        &args.output_dir,
        "policy-seq3-authorized-rollback.json",
        &p3_auth_rollback,
    )?;
    write_fixture_json(
        &args.output_dir,
        "policy-seq4-v3-reconnected.json",
        &p4_reconnected,
    )?;

    let metadata = serde_json::json!({
        "fixtureMode": "EPHEMERAL_ISOLATED_QUALIFICATION_ZERO_PRIVATE_KEYS",
        "organizationId": org_id,
        "deviceId": dev_id,
        "generatedAt": issued_at,
        "publicKeys": {
            "qual-root-v1": {
                "role": "TRUST_ANCHOR",
                "publicKeyHex": root_k1.public_key_hex(),
                "fingerprint": root_k1.key_fingerprint(),
            },
            "qual-policy-v1": {
                "role": "POLICY_SIGNING",
                "publicKeyHex": pol_k1.public_key_hex(),
                "fingerprint": pol_k1.key_fingerprint(),
            },
            "qual-policy-v2": {
                "role": "POLICY_SIGNING",
                "publicKeyHex": pol_k2.public_key_hex(),
                "fingerprint": pol_k2.key_fingerprint(),
            },
            "qual-policy-v3": {
                "role": "POLICY_SIGNING",
                "publicKeyHex": pol_k3.public_key_hex(),
                "fingerprint": pol_k3.key_fingerprint(),
            },
        }
    });
    write_fixture_json(&args.output_dir, "fixture-metadata.json", &metadata)?;
    println!("{}", serde_json::to_string_pretty(&metadata)?);
    Ok(())
}

/// `install` subcommand — service installation requires MSI/WiX or Windows SCM installer.
fn cmd_install() -> Result<()> {
    anyhow::bail!(
        "Direct CLI 'install' is not implemented; deploy VeyonixAgent via Windows Service Control Manager (sc.exe create) or the signed MSI installer"
    )
}

/// `uninstall` subcommand — service removal requires MSI/WiX or Windows SCM uninstaller.
fn cmd_uninstall() -> Result<()> {
    anyhow::bail!(
        "Direct CLI 'uninstall' is not implemented; remove VeyonixAgent via Windows Service Control Manager (sc.exe delete) or the signed MSI uninstaller"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_key_persists_and_fails_closed_on_corruption() {
        let dir =
            std::env::temp_dir().join(format!("veyonix_agent_key_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let key1 = get_or_create_storage_key(&dir).expect("should create key");
        let key2 = get_or_create_storage_key(&dir).expect("should reload key");
        assert_eq!(*key1, *key2);

        // Corrupt the key file — must fail closed and NOT regenerate
        let key_path = dir.join("storage.key.dpapi");
        std::fs::write(&key_path, b"CORRUPTED_BYTES").unwrap();
        assert!(get_or_create_storage_key(&dir).is_err());
        assert_eq!(std::fs::read(&key_path).unwrap(), b"CORRUPTED_BYTES");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_and_uninstall_return_nonzero_error() {
        assert!(cmd_install().is_err());
        assert!(cmd_uninstall().is_err());
    }

    #[tokio::test]
    async fn supervisor_exits_with_error_when_orchestrator_fails_or_is_revoked() {
        let cfg = config::load(None).expect("default config should load");
        let ctx = AgentContext::new(cfg);
        let (_tx, rx) = tokio::sync::mpsc::channel(1);

        let res = supervise_agent_runtime(
            ctx,
            |_shutdown| async { anyhow::bail!("device identity revoked: ADMIN_REVOKED") },
            Some(rx),
            None,
        )
        .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("fatal error"));
    }

    #[tokio::test]
    async fn supervisor_exits_with_error_when_orchestrator_panics() {
        let cfg = config::load(None).expect("default config should load");
        let ctx = AgentContext::new(cfg);
        let (_tx, rx) = tokio::sync::mpsc::channel(1);

        let res = supervise_agent_runtime(
            ctx,
            |_shutdown| async {
                panic!("simulated orchestrator crash");
            },
            Some(rx),
            None,
        )
        .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("panicked"));
    }

    #[tokio::test]
    async fn supervisor_stops_cleanly_on_external_shutdown_signal() {
        let cfg = config::load(None).expect("default config should load");
        let ctx = AgentContext::new(cfg);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let events_cb = events.clone();
        let events_orch = events.clone();

        let handle = tokio::spawn(async move {
            supervise_agent_runtime(
                ctx,
                |mut shutdown| async move {
                    let _ = shutdown.recv().await;
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    events_orch.lock().unwrap().push("orchestrator_drained");
                    Ok(())
                },
                Some(rx),
                Some(Box::new(move || {
                    events_cb.lock().unwrap().push("stop_pending");
                })),
            )
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        tx.send(()).await.unwrap();
        let res = handle.await.unwrap();
        assert!(res.is_ok());
        // DEF-015: StopPending MUST fire strictly BEFORE orchestrator finishes draining
        assert_eq!(
            *events.lock().unwrap(),
            vec!["stop_pending", "orchestrator_drained"]
        );
    }

    #[test]
    fn cli_qualification_commands_enforce_guards_and_full_q12_q21_lifecycle() {
        let root = std::env::temp_dir().join(format!(
            "veyonix_rev003_cli_lifecycle_{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let fixtures = root.join("fixtures");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        let org_id = "11111111-1111-4111-8111-111111111111".to_string();
        let dev_id = "22222222-2222-4222-8222-222222222222".to_string();

        // Guard 1: qualify-ephemeral-fixture MUST refuse without explicit confirmation
        assert!(cmd_qualify_ephemeral_fixture(QualifyEphemeralFixtureArgs {
            output_dir: fixtures.clone(),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            confirm_isolated_qualification: false,
        })
        .is_err());

        // Guard 2: MUST refuse production/system directories, `.` obfuscation, `..` traversal, and symlinks (T0M12-AUD-003)
        for blocked in [
            PathBuf::from("/etc/veyonix/qual"),
            PathBuf::from("/etc/./veyonix/qual"),
            PathBuf::from(r"C:\ProgramData\Veyonix\qual"),
            PathBuf::from(r"C:\ProgramData\.\Veyonix\qual"),
            root.join("sub").join("..").join("fixtures"),
        ] {
            assert!(
                cmd_qualify_ephemeral_fixture(QualifyEphemeralFixtureArgs {
                    output_dir: blocked.clone(),
                    organization_id: org_id.clone(),
                    device_id: dev_id.clone(),
                    confirm_isolated_qualification: true,
                })
                .is_err(),
                "expected isolation guard to reject {}",
                blocked.display()
            );
        }

        #[cfg(unix)]
        {
            let sym_target = root.join("sym_target_dir");
            let sym_out = root.join("sym_out_dir");
            std::fs::create_dir_all(&sym_target).unwrap();
            std::os::unix::fs::symlink(&sym_target, &sym_out).unwrap();
            assert!(cmd_qualify_ephemeral_fixture(QualifyEphemeralFixtureArgs {
                output_dir: sym_out.join("nested"),
                organization_id: org_id.clone(),
                device_id: dev_id.clone(),
                confirm_isolated_qualification: true,
            })
            .is_err());
        }

        // Generate valid isolated non-RFC8032 fixtures
        cmd_qualify_ephemeral_fixture(QualifyEphemeralFixtureArgs {
            output_dir: fixtures.clone(),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            confirm_isolated_qualification: true,
        })
        .expect("isolated fixture generation must succeed");

        // Guard 3: ZERO private key fields written to disk
        let meta_raw = std::fs::read_to_string(fixtures.join("fixture-metadata.json")).unwrap();
        assert!(!meta_raw.contains("privateKey"));
        assert!(!meta_raw.contains("PRIVATE KEY"));
        assert!(!meta_raw.contains("pkcs8"));

        // Production-default config (`allow_test_keys = false`)
        let cfg_path = root.join("agent.toml");
        let toml_body = format!(
            "[storage]\ndata_dir = \"{}\"\n[logging]\nlog_dir = \"{}\"\n[policy]\nenforce_config_permissions = false\nallow_test_keys = false\n",
            data_dir.display().to_string().replace('\\', "\\\\"),
            root.display().to_string().replace('\\', "\\\\"),
        );
        std::fs::write(&cfg_path, toml_body).unwrap();

        // Q13: Missing trust diagnostics succeeds read-only; RFC 8032 provisioning REJECTED by prod default
        cmd_diagnostics(DiagnosticsArgs {
            config: Some(cfg_path.clone()),
        })
        .expect("diagnostics on unprovisioned agent must succeed");
        assert!(cmd_provision_trust(ProvisionTrustArgs {
            file: fixtures.join("provisioning-rfc8032-blocked.json"),
            config: Some(cfg_path.clone()),
            organization_id: Some(org_id.clone()),
        })
        .is_err());

        // Q14: Valid ephemeral first-boot provisioning succeeds; silent overwrite fails closed
        cmd_provision_trust(ProvisionTrustArgs {
            file: fixtures.join("provisioning-v1.json"),
            config: Some(cfg_path.clone()),
            organization_id: Some(org_id.clone()),
        })
        .expect("first-boot provisioning must succeed");
        assert!(cmd_provision_trust(ProvisionTrustArgs {
            file: fixtures.join("provisioning-rogue.json"),
            config: Some(cfg_path.clone()),
            organization_id: Some(org_id.clone()),
        })
        .is_err());

        // Q15: Trust-bundle v1 -> v2 rotation via production verifier
        cmd_verify_trust_bundle(VerifyTrustBundleArgs {
            file: fixtures.join("bundle-v1.json"),
            organization_id: org_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("bundle v1 apply must succeed");
        cmd_verify_trust_bundle(VerifyTrustBundleArgs {
            file: fixtures.join("bundle-v2-rotate.json"),
            organization_id: org_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("bundle v2 rotation must succeed");

        // Q17 (part 1): Apply policy seq 1 signed by qual-policy-v1
        cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq1-v1.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("policy seq 1 must verify and apply");

        // Q16: Apply bundle v3 revoking qual-policy-v1 -> envelope signed by revoked key REJECTED
        cmd_verify_trust_bundle(VerifyTrustBundleArgs {
            file: fixtures.join("bundle-v3-revoke.json"),
            organization_id: org_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("bundle v3 revocation must succeed");
        assert!(cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq2-v2-revoked-key.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .is_err());

        // Q17 (part 2): Rotated key qual-policy-v2 envelope ACCEPTED
        cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq2-v2-rotated-key.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("policy seq 2 with rotated key must succeed");

        // Q18: Unauthorized downgrade REJECTED; authorized rollback ACCEPTED
        assert!(cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq3-unauthorized-downgrade.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .is_err());
        cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq3-authorized-rollback.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("authorized rollback seq 3 must succeed");

        // Q19: Offline LKG re-verification succeeds without modifying state
        cmd_verify_trust_bundle(VerifyTrustBundleArgs {
            file: fixtures.join("bundle-v3-revoke.json"),
            organization_id: org_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Offline,
            apply: false,
        })
        .expect("offline trust bundle restore must succeed");
        cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq3-authorized-rollback.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Offline,
            apply: false,
        })
        .expect("offline policy LKG restore must succeed");

        // Q20: Multi-rotation reconnection sync to v4 + policy seq 4 signed by qual-policy-v3
        cmd_verify_trust_bundle(VerifyTrustBundleArgs {
            file: fixtures.join("bundle-v4-reconnect.json"),
            organization_id: org_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("bundle v4 reconnection sync must succeed");
        cmd_verify_policy(VerifyPolicyArgs {
            file: fixtures.join("policy-seq4-v3-reconnected.json"),
            organization_id: org_id.clone(),
            device_id: dev_id.clone(),
            config: Some(cfg_path.clone()),
            mode: CliVerificationMode::Live,
            apply: true,
        })
        .expect("policy seq 4 with new key must succeed");

        // Q21: Tampered signature, wrong org, and bundle rollback ALL REJECTED while preserving LKG v4
        for bad in [
            "bundle-invalid-tampered.json",
            "bundle-invalid-wrong-org.json",
            "bundle-v2-rotate.json",
        ] {
            assert!(
                cmd_verify_trust_bundle(VerifyTrustBundleArgs {
                    file: fixtures.join(bad),
                    organization_id: org_id.clone(),
                    config: Some(cfg_path.clone()),
                    mode: CliVerificationMode::Live,
                    apply: true,
                })
                .is_err(),
                "invalid bundle {bad} MUST be rejected"
            );
        }

        // Verify persisted LKG remains intact at bundleVersion=4, sequence=4
        let cfg = config::load(Some(&cfg_path)).unwrap();
        let enc_key = get_or_create_storage_key(&data_dir).unwrap();
        let storage =
            veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
                .unwrap();
        let diag = orchestrator::inspect_diagnostics(VERSION, &cfg, Some(&storage)).unwrap();
        assert!(diag.trust_provisioned);
        assert_eq!(diag.active_bundle_version, 4);
        assert_eq!(diag.cached_policy_sequence, Some(4));
        assert_eq!(diag.cached_policy_version, Some(3));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn windows_powershell_scripts_parse_cleanly_and_verifiers_fail_closed() {
        // When invoked from PowerShell 7 (`pwsh.exe` in CI), inherited `PSModulePath` prevents
        // Windows PowerShell 5.1 (`powershell.exe`) from autoloading built-in utility modules.
        fn ps51_cmd() -> std::process::Command {
            let mut cmd = std::process::Command::new("powershell.exe");
            cmd.env_remove("PSModulePath");
            cmd
        }

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../..");
        let scripts = [
            repo_root.join("apps/agent/installer/windows/build-and-sign-msi.ps1"),
            repo_root.join("scripts/windows/release/Verify-AuthenticodeAndRelease.ps1"),
            repo_root.join("scripts/windows/release/Test-PeRuntimeImports.ps1"),
            repo_root.join("scripts/windows/release/Test-PeRuntimeImports.Tests.ps1"),
            repo_root.join("scripts/windows/qualification/VeyonixQualificationCommon.psm1"),
            repo_root.join("scripts/windows/qualification/Invoke-VeyonixWindowsQualification.ps1"),
            repo_root.join("scripts/windows/qualification/Test-NtfsDacls.ps1"),
            repo_root.join("scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1"),
            repo_root.join("scripts/windows/qualification/Test-QualificationHarness.ps1"),
            repo_root.join("scripts/windows/qualification/Verify-ClientQualificationReports.ps1"),
            repo_root.join("scripts/windows/qualification/Test-VerifierCli.ps1"),
        ];

        // 1. Validate all 5 PowerShell scripts with genuine Windows PowerShell 5.1 AST parser
        for script in &scripts {
            assert!(script.exists(), "missing script: {}", script.display());
            let ps_cmd = format!(
                "$tokens = $null; $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$tokens, [ref]$errs); if ($errs.Count -gt 0) {{ $errs | ForEach-Object {{ Write-Error $_.ToString() }}; exit 1 }}",
                script.display().to_string().replace('\'', "''")
            );
            let out = ps51_cmd()
                .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
                .output()
                .expect("powershell.exe must execute on Windows");
            assert!(
                out.status.success(),
                "PowerShell AST parse failed for {}: stdout={} stderr={}",
                script.display(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        // 2. Live Windows PowerShell 5.1 fail-closed execution of Verify-AuthenticodeAndRelease.ps1
        let tmp =
            std::env::temp_dir().join(format!("veyonix_t0m12_ps_verify_{}", rand::random::<u64>()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let fake_msi = tmp.join("unsigned-test.msi");
        let fake_manifest = tmp.join("unsigned-manifest.json");
        let fake_signed_manifest = tmp.join("bad-signed-manifest.json");
        let fake_keys = tmp.join("trusted-keys.json");
        std::fs::write(&fake_msi, b"SYNTHETIC_UNSIGNED_MSI_BYTES").unwrap();
        std::fs::write(&fake_manifest, r#"{"product":"veyonix-agent"}"#).unwrap();
        std::fs::write(
            &fake_signed_manifest,
            r#"{"formatVersion":1,"signingDomain":"VEYONIX-UPDATE-MANIFEST-V1","keyId":"k1","payload":"{}","signature":"00"}"#,
        )
        .unwrap();
        std::fs::write(&fake_keys, r#"{"trustedKeys":{},"revokedKeyIds":[]}"#).unwrap();

        let verify_script =
            repo_root.join("scripts/windows/release/Verify-AuthenticodeAndRelease.ps1");
        let out = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                verify_script.to_str().unwrap(),
                "-MsiPath",
                fake_msi.to_str().unwrap(),
                "-InstalledBinaryPath",
                fake_msi.to_str().unwrap(),
                "-ManifestPath",
                fake_manifest.to_str().unwrap(),
            ])
            .output()
            .expect("Verify-AuthenticodeAndRelease.ps1 must execute");

        assert!(
            !out.status.success(),
            "Verify-AuthenticodeAndRelease.ps1 MUST exit non-zero on unsigned MSI / missing args"
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let parsed: serde_json::Value = serde_json::from_str(&stdout_str).unwrap_or_else(|e| {
            panic!(
                "Verify-AuthenticodeAndRelease.ps1 must emit valid JSON: {e}\nstdout={stdout_str}\nstderr={}",
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_eq!(parsed["overallPassed"], serde_json::json!(false));
        assert_eq!(parsed["productionReady"], serde_json::json!(false));
        assert_eq!(
            parsed["artifacts"][0]["classification"],
            serde_json::json!("UNSIGNED_DEV_ARTIFACT")
        );
        assert_eq!(
            parsed["installedBinaryCheck"]["status"],
            serde_json::json!("FAIL")
        );
        assert_eq!(
            parsed["manifestDigestCheck"]["status"],
            serde_json::json!("FAIL")
        );

        // 2b. Prove Invoke-NativeCommand handles stderr-emitting non-zero native exe cleanly in PS 5.1
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let whoami_exe = PathBuf::from(&sys_root).join("System32").join("whoami.exe");
        let out_native_err = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                verify_script.to_str().unwrap(),
                "-MsiPath",
                fake_msi.to_str().unwrap(),
                "-ManifestPath",
                fake_signed_manifest.to_str().unwrap(),
                "-TrustedReleaseKeysPath",
                fake_keys.to_str().unwrap(),
                "-ReleaseSignerPath",
                whoami_exe.to_str().unwrap(),
            ])
            .output()
            .expect("Verify-AuthenticodeAndRelease.ps1 native stderr test must execute");
        assert!(!out_native_err.status.success());
        let parsed_err: serde_json::Value =
            serde_json::from_str(&String::from_utf8_lossy(&out_native_err.stdout)).unwrap_or_else(
                |e| {
                    panic!(
                        "Verify-AuthenticodeAndRelease.ps1 must emit valid JSON even when native verifier writes to stderr: {e}\nstdout={}\nstderr={}",
                        String::from_utf8_lossy(&out_native_err.stdout),
                        String::from_utf8_lossy(&out_native_err.stderr)
                    )
                },
            );
        assert_eq!(
            parsed_err["manifestDigestCheck"]["status"],
            serde_json::json!("FAIL")
        );
        assert!(parsed_err["manifestDigestCheck"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("veyonix-release-signer verify rejected manifest"));

        // 3. Live Windows PowerShell 5.1 fail-closed execution of Test-NtfsDacls.ps1 Q09 missing binary
        let dacl_script = repo_root.join("scripts/windows/qualification/Test-NtfsDacls.ps1");
        let missing_bin = tmp.join("nonexistent-agent.exe");
        let dacl_out = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                dacl_script.to_str().unwrap(),
                "-InstallDir",
                tmp.to_str().unwrap(),
                "-ProgramDataDir",
                tmp.to_str().unwrap(),
                "-AgentBinary",
                missing_bin.to_str().unwrap(),
                "-TestReparsePointRejection",
            ])
            .output()
            .expect("Test-NtfsDacls.ps1 must execute");
        assert!(
            !dacl_out.status.success(),
            "Test-NtfsDacls.ps1 MUST exit non-zero when Q09 binary is missing"
        );
        let dacl_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8_lossy(&dacl_out.stdout)).unwrap_or_else(|e| {
                panic!(
                    "Test-NtfsDacls.ps1 must emit valid JSON: {e}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&dacl_out.stdout),
                    String::from_utf8_lossy(&dacl_out.stderr)
                )
            });
        let q09 = dacl_json
            .as_array()
            .expect("dacl output must be JSON array")
            .iter()
            .find(|item| item["checkId"] == "Q09")
            .expect("Q09 check must be present");
        assert_eq!(q09["passed"], serde_json::json!(false));
        assert_eq!(q09["status"], serde_json::json!("FAIL"));

        // 4. Live Windows PowerShell 5.1 fail-closed execution of Test-TrustAndPolicyLifecycle.ps1 missing binary
        let life_script =
            repo_root.join("scripts/windows/qualification/Test-TrustAndPolicyLifecycle.ps1");
        let life_out = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                life_script.to_str().unwrap(),
                "-AgentBinary",
                missing_bin.to_str().unwrap(),
            ])
            .output()
            .expect("Test-TrustAndPolicyLifecycle.ps1 must execute");
        assert!(!life_out.status.success());
        let life_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8_lossy(&life_out.stdout)).unwrap_or_else(|e| {
                panic!(
                "Test-TrustAndPolicyLifecycle.ps1 must emit valid JSON: {e}\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&life_out.stdout),
                String::from_utf8_lossy(&life_out.stderr)
            )
            });
        assert_eq!(life_json.as_array().map(|a| a.len()), Some(10));

        // 5. T0M.19: Execute full ACL identity, fail-closed, Q05-Q09 isolation & Q04/Q22 cleanup
        // regression suite on BOTH genuine Windows PowerShell 5.1 (`powershell.exe`) and
        // PowerShell 7 (`pwsh.exe`, when present on runner) against real Windows APIs & %ProgramFiles%
        let harness_test_script =
            repo_root.join("scripts/windows/qualification/Test-QualificationHarness.ps1");
        let ps51_harness = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                harness_test_script.to_str().unwrap(),
            ])
            .output()
            .expect("Test-QualificationHarness.ps1 must execute under Windows PowerShell 5.1");
        let ps51_stdout = String::from_utf8_lossy(&ps51_harness.stdout);
        let ps51_stderr = String::from_utf8_lossy(&ps51_harness.stderr);
        assert!(
            ps51_harness.status.success(),
            "Test-QualificationHarness.ps1 failed under PS 5.1: stdout={ps51_stdout}\nstderr={ps51_stderr}"
        );
        let ps51_json: serde_json::Value = serde_json::from_str(&ps51_stdout).unwrap_or_else(|e| {
            panic!("PS 5.1 harness test must emit valid JSON: {e}\nstdout={ps51_stdout}\nstderr={ps51_stderr}")
        });
        assert_eq!(ps51_json["ok"], serde_json::json!(true));
        assert_eq!(ps51_json["hostIsWin"], serde_json::json!(true));
        assert_eq!(ps51_json["failed"], serde_json::json!(0));
        assert!(
            ps51_json["passed"].as_u64().unwrap_or(0) >= 15,
            "Expected at least 15 Windows PS 5.1 regression tests, got {ps51_json}"
        );

        if let Ok(pwsh_harness) = std::process::Command::new("pwsh.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                harness_test_script.to_str().unwrap(),
            ])
            .output()
        {
            let pwsh_stdout = String::from_utf8_lossy(&pwsh_harness.stdout);
            let pwsh_stderr = String::from_utf8_lossy(&pwsh_harness.stderr);
            assert!(
                pwsh_harness.status.success(),
                "Test-QualificationHarness.ps1 failed under pwsh 7: stdout={pwsh_stdout}\nstderr={pwsh_stderr}"
            );
            let pwsh_json: serde_json::Value =
                serde_json::from_str(&pwsh_stdout).unwrap_or_else(|e| {
                    panic!("pwsh 7 harness test must emit valid JSON: {e}\nstdout={pwsh_stdout}\nstderr={pwsh_stderr}")
                });
            assert_eq!(pwsh_json["ok"], serde_json::json!(true));
            assert_eq!(pwsh_json["failed"], serde_json::json!(0));
        }

        // 6. T0M.19: Verify Test-NtfsDacls.ps1 passes Q05 on real %ProgramFiles% (AppContainer ACEs)
        // while independently emitting Q06-Q09 failures without aborting
        let program_files =
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let pf_out = ps51_cmd()
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                dacl_script.to_str().unwrap(),
                "-InstallDir",
                &program_files,
                "-ProgramDataDir",
                tmp.to_str().unwrap(),
                "-AgentBinary",
                missing_bin.to_str().unwrap(),
                "-TestReparsePointRejection",
            ])
            .output()
            .expect("Test-NtfsDacls.ps1 against ProgramFiles must execute");
        assert!(!pf_out.status.success());
        let pf_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8_lossy(&pf_out.stdout)).unwrap_or_else(|e| {
                panic!(
                    "Test-NtfsDacls.ps1 against ProgramFiles must emit valid JSON: {e}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&pf_out.stdout),
                    String::from_utf8_lossy(&pf_out.stderr)
                )
            });
        let pf_arr = pf_json.as_array().expect("must be JSON array");
        assert_eq!(pf_arr.len(), 5, "all 5 Q05-Q09 checks must be present");
        let q05_pf = pf_arr
            .iter()
            .find(|item| item["checkId"] == "Q05")
            .expect("Q05 must be present");
        assert_eq!(
            q05_pf["passed"],
            serde_json::json!(true),
            "Q05 must pass on real %ProgramFiles%: {q05_pf}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
