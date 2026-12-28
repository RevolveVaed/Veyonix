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
    /// Provision initial Trust Anchor material on first boot (DEF-025).
    ProvisionTrust(ProvisionTrustArgs),
    /// Out-of-band compromised Trust Anchor recovery requiring explicit confirmation (DEF-022/025).
    RecoverTrust(RecoverTrustArgs),
    /// Install the agent as an OS service (not yet implemented).
    Install,
    /// Remove the agent OS service registration (not yet implemented).
    Uninstall,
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
        Commands::ProvisionTrust(args) => cmd_provision_trust(args),
        Commands::RecoverTrust(args) => cmd_recover_trust(args),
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

/// `provision-trust` subcommand — first-boot trust anchor provisioning (DEF-025).
fn cmd_provision_trust(args: ProvisionTrustArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    if cfg.policy.enforce_config_permissions {
        config::validate_restricted_trust_file(&args.file)
            .context("trust provisioning artifact failed permission/symlink security checks")?;
    }
    let raw_artifact = std::fs::read_to_string(&args.file).with_context(|| {
        format!(
            "failed to read trust provisioning artifact {}",
            args.file.display()
        )
    })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let outcome = orchestrator::provision_trust_into_storage(
        &storage,
        &raw_artifact,
        args.organization_id.as_deref(),
        cfg.policy.clock_skew_tolerance_secs,
    )?;
    println!("Trust provisioning completed: {outcome:?}");
    Ok(())
}

/// `recover-trust` subcommand — explicit out-of-band root anchor recovery (DEF-022/DEF-025).
fn cmd_recover_trust(args: RecoverTrustArgs) -> Result<()> {
    let cfg = config::load(args.config.as_deref()).context("failed to load agent configuration")?;
    if cfg.policy.enforce_config_permissions {
        config::validate_restricted_trust_file(&args.file)
            .context("recovery provisioning artifact failed permission/symlink security checks")?;
    }
    let raw_artifact = std::fs::read_to_string(&args.file).with_context(|| {
        format!(
            "failed to read recovery provisioning artifact {}",
            args.file.display()
        )
    })?;

    let data_dir = std::path::Path::new(&cfg.storage.data_dir);
    let enc_key = get_or_create_storage_key(data_dir)?;
    let storage =
        veyonix_storage::StorageEngine::open_zeroizing(&data_dir.join("veyonix_db"), enc_key)
            .context("failed to open encrypted storage engine")?;

    let outcome = orchestrator::recover_trust_into_storage(
        &storage,
        &raw_artifact,
        args.organization_id.as_deref(),
        &args.reason,
        args.confirm_root_reset,
        cfg.policy.clock_skew_tolerance_secs,
    )?;
    println!("Out-of-band trust anchor recovery completed: {outcome:?}");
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
}
