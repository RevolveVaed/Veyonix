#[cfg(windows)]
use anyhow::Result;

#[cfg(windows)]
static SERVICE_CONFIG_PATH: std::sync::OnceLock<Option<std::path::PathBuf>> =
    std::sync::OnceLock::new();

#[cfg(windows)]
pub fn run_as_service(args: crate::RunArgs) -> Result<()> {
    use std::ffi::OsString;
    use std::time::Duration;
    use tracing::{error, info};
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    const SERVICE_NAME: &str = "VeyonixAgent";
    let _ = SERVICE_CONFIG_PATH.set(args.config);

    define_windows_service!(ffi_service_main, my_service_main);

    pub fn my_service_main(arguments: Vec<OsString>) {
        if let Err(e) = run_service(arguments) {
            error!("VeyonixAgent Windows Service failed: {:?}", e);
        }
    }

    pub fn run_service(_arguments: Vec<OsString>) -> Result<()> {
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::channel(1);

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.try_send(());
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

        let set_status = |state, accepts, exit_code, checkpoint, wait_hint| {
            status_handle
                .set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: state,
                    controls_accepted: accepts,
                    exit_code,
                    checkpoint,
                    wait_hint,
                    process_id: None,
                })
                .map_err(|e| anyhow::anyhow!("Failed to set service status: {:?}", e))
        };

        set_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            1,
            Duration::from_secs(15),
        )?;

        // T0K-RUST-001 (P0): Wrap ALL initialization and runtime execution inside
        // catch_unwind + rt.enter() so that:
        // 1. Subsystems calling tokio::spawn during initialize() always have an active
        //    Tokio runtime handle (preventing a StartPending panic on Windows SCM).
        // 2. Any panic or error unconditionally transitions Windows SCM to
        //    ServiceState::Stopped with a non-zero ServiceExitCode.
        let unwind_result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
                let cfg_path = SERVICE_CONFIG_PATH.get().and_then(|p| p.as_deref());
                let cfg = veyonix_config::load(cfg_path)?;

                let log_config = veyonix_logging::LogConfig {
                    level: cfg.logging.level.clone(),
                    log_dir: cfg.logging.log_dir.clone().into(),
                    max_file_size_mb: cfg.logging.max_file_size_mb,
                    json_output: cfg.logging.json_output,
                };
                let _log_guard = veyonix_logging::init(&log_config)?;

                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?;

                // Enter the Tokio runtime context BEFORE initializing enforcers that spawn
                // background tasks (AppBlockEnforcer, FocusModeEnforcer).
                let runtime = {
                    let _rt_guard = rt.enter();
                    crate::InitializedAgentRuntime::initialize(cfg)?
                };

                // Honor an early Stop/Shutdown control event received during initialization
                if shutdown_rx.try_recv().is_ok() {
                    info!(
                        "Windows SCM stop received before entering Running state — exiting cleanly"
                    );
                    return Ok(());
                }

                set_status(
                    ServiceState::Running,
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    ServiceExitCode::Win32(0),
                    0,
                    Duration::default(),
                )?;

                let exec_res = rt.block_on(async {
                    info!("Starting full VeyonixAgent runtime inside Windows Service");
                    // DEF-015: Report StopPending to Windows SCM IMMEDIATELY upon receiving
                    // Stop/Shutdown control signal — BEFORE draining orchestrator tasks.
                    let stop_pending_handle = status_handle;
                    runtime
                        .run(
                            Some(shutdown_rx),
                            Some(Box::new(move || {
                                let _ = stop_pending_handle.set_service_status(ServiceStatus {
                                    service_type: ServiceType::OWN_PROCESS,
                                    current_state: ServiceState::StopPending,
                                    controls_accepted: ServiceControlAccept::empty(),
                                    exit_code: ServiceExitCode::Win32(0),
                                    checkpoint: 1,
                                    wait_hint: Duration::from_secs(15),
                                    process_id: None,
                                });
                            })),
                        )
                        .await
                });

                exec_res
            }));

        let run_result: Result<()> = match unwind_result {
            Ok(res) => res,
            Err(panic_payload) => {
                let msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic payload".to_string()
                };
                Err(anyhow::anyhow!(
                    "VeyonixAgent Windows Service panicked: {msg}"
                ))
            }
        };

        let exit_code = match &run_result {
            Ok(()) => ServiceExitCode::Win32(0),
            Err(e) if format!("{e:#}").contains("RESTART_AGENT_REQUESTED") => {
                info!(error = %format!("{e:#}"), "VeyonixAgent exiting with ServiceSpecific(2) to trigger SCM restart recovery");
                ServiceExitCode::ServiceSpecific(2)
            }
            Err(e) => {
                error!(error = ?e, "VeyonixAgent service terminated with error");
                ServiceExitCode::ServiceSpecific(1)
            }
        };

        let _ = set_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
            0,
            Duration::default(),
        );

        run_result
    }

    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn run_as_service(_args: crate::RunArgs) -> anyhow::Result<()> {
    anyhow::bail!("Windows Services are only supported on Windows.");
}
