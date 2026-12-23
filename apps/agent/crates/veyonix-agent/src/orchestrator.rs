use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Local, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, Mutex, RwLock};
use tracing::{error, info, warn};

use veyonix_commands::{
    dispatch, dispatch_future_with_timeout, reported_capabilities, Command, CommandResult,
    DispatchedCommand,
};
use veyonix_config::AgentConfig;
use veyonix_crypto::DeviceIdentity;
use veyonix_enforcement::{EnforcementEngine, PolicyRule};
use veyonix_heartbeat::sender::{HeartbeatError, HeartbeatSender};
use veyonix_network::{ApiClient, NetworkError};
use veyonix_policy::{PolicyStore, PolicySyncOutcome, PolicySyncer};
use veyonix_storage::{namespaces, StorageEngine};
use veyonix_telemetry::{SystemCollector, TelemetryFlusher, TelemetryQueue};
use veyonix_websocket::{
    run_with_reconnect_duplex, MsgType, ReconnectPolicy, WireMessage, WsExitReason,
};

const MAX_TRACKED_COMMAND_IDS: usize = 512;
const DEFAULT_TOKEN_REFRESH_SECS: u64 = 2700;
const MIN_TOKEN_REFRESH_SECS: u64 = 30;

#[derive(Serialize, Deserialize)]
struct DeviceCredentials {
    device_id: String,
    organization_id: String,
    identity: DeviceIdentity,
}

#[derive(Default)]
struct ProcessedCommands {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl ProcessedCommands {
    fn mark_if_new(&mut self, command_id: &str) -> bool {
        if self.set.contains(command_id) {
            return false;
        }
        if self.order.len() >= MAX_TRACKED_COMMAND_IDS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        self.set.insert(command_id.to_string());
        self.order.push_back(command_id.to_string());
        true
    }
}

/// Orchestrates the full lifecycle of the Veyonix endpoint agent using Ed25519
/// identity, proactive/reactive JWT rotation, config-driven policy sync & telemetry
/// loops, bidirectional `/ws/v1/agent` C2, and REST command polling fallback.
pub struct AgentOrchestrator {
    config: AgentConfig,
    storage: Arc<StorageEngine>,
    engine: Arc<EnforcementEngine>,
    api_client: Arc<ApiClient>,
    policy_store: Arc<RwLock<PolicyStore>>,
}

impl AgentOrchestrator {
    pub fn new(
        config: AgentConfig,
        storage: Arc<StorageEngine>,
        engine: Arc<EnforcementEngine>,
    ) -> Result<Self> {
        let api_client = Arc::new(ApiClient::new_with_tls(
            &config.server.base_url,
            config.server.tls_verify,
        )?);
        let policy_store = Arc::new(RwLock::new(PolicyStore::new()));

        Ok(Self {
            config,
            storage,
            engine,
            api_client,
            policy_store,
        })
    }

    pub async fn run(self, mut shutdown_rx: broadcast::Receiver<()>) -> Result<()> {
        // 1. Ed25519 Enrollment & Challenge-Response Authentication
        let (creds, initial_refresh_secs) = self.ensure_enrollment_and_auth().await?;
        let creds = Arc::new(creds);
        info!(
            device_id = %creds.device_id,
            org_id = %creds.organization_id,
            key_fingerprint = %creds.identity.key_fingerprint,
            refresh_in_secs = initial_refresh_secs,
            "Agent authenticated via Ed25519 challenge-response"
        );

        let token_lock = self.api_client.token_handle();
        let policy_syncer = Arc::new(Mutex::new(PolicySyncer::new(
            &creds.device_id,
            &self.config.server.base_url,
            token_lock.clone(),
        )));
        let telemetry_queue = Arc::new(TelemetryQueue::new(self.storage.clone()));
        let telemetry_flusher = Arc::new(TelemetryFlusher::new(
            telemetry_queue.clone(),
            self.api_client.clone(),
        ));
        let heartbeat_sender =
            HeartbeatSender::new(self.api_client.clone(), creds.device_id.clone());
        let processed_commands = Arc::new(Mutex::new(ProcessedCommands::default()));

        // 2. Initial Policy Sync and Application
        info!("Performing initial policy synchronization...");
        sync_and_apply_policy(
            &creds.device_id,
            &self.policy_store,
            &self.engine,
            &policy_syncer,
        )
        .await;

        // 3. Bidirectional WebSocket Client with Dynamic JWT Refresh & Revocation Termination
        let (ws_in_tx, mut ws_in_rx) = mpsc::channel::<WireMessage>(100);
        let (ws_out_tx, ws_out_rx) = mpsc::channel::<WireMessage>(100);
        let (ws_shutdown_tx, ws_shutdown_rx) = broadcast::channel::<()>(2);
        let (revoked_tx, mut revoked_rx) = mpsc::channel::<String>(1);
        let (restart_tx, mut restart_rx) = mpsc::channel::<String>(1);

        {
            let ws_api_url = self.config.server.ws_url.clone();
            let token_store_ws = token_lock.clone();
            let api_client_ws = self.api_client.clone();
            let storage_ws = self.storage.clone();
            let creds_ws = creds.clone();
            let revoked_tx_ws = revoked_tx.clone();

            tokio::spawn(async move {
                info!(ws_url = %ws_api_url, "Starting bidirectional WebSocket task...");
                let exit_reason = run_with_reconnect_duplex(
                    ws_api_url,
                    token_store_ws,
                    ws_in_tx,
                    ws_out_rx,
                    ws_shutdown_rx,
                    ReconnectPolicy::default(),
                    move || {
                        let api = api_client_ws.clone();
                        let storage = storage_ws.clone();
                        let creds = creds_ws.clone();
                        async move {
                            authenticate_device(&api, &storage, &creds)
                                .await
                                .map(|(tok, _)| tok)
                                .map_err(|e| e.to_string())
                        }
                    },
                )
                .await;

                if let WsExitReason::Revoked(reason) = exit_reason {
                    let _ = revoked_tx_ws.send(reason).await;
                }
            });
        }

        // 4. WebSocket Inbound Event & C2 Command Pump
        {
            let creds_pump = creds.clone();
            let policy_store_pump = self.policy_store.clone();
            let engine_pump = self.engine.clone();
            let syncer_pump = policy_syncer.clone();
            let flusher_pump = telemetry_flusher.clone();
            let api_pump = self.api_client.clone();
            let ws_out_pump = ws_out_tx.clone();
            let processed_pump = processed_commands.clone();
            let revoked_tx_pump = revoked_tx.clone();
            let restart_tx_pump = restart_tx.clone();

            tokio::spawn(async move {
                while let Some(msg) = ws_in_rx.recv().await {
                    info!(msg_id = %msg.id, msg_type = ?msg.msg_type, "Received WebSocket frame");

                    match msg.msg_type {
                        MsgType::PolicyInvalidated => {
                            sync_and_apply_policy(
                                &creds_pump.device_id,
                                &policy_store_pump,
                                &engine_pump,
                                &syncer_pump,
                            )
                            .await;
                        }
                        MsgType::CommandDispatch => {
                            match serde_json::from_value::<DispatchedCommand>(msg.payload) {
                                Ok(dispatched) => {
                                    execute_dispatched_command(
                                        dispatched,
                                        &creds_pump.device_id,
                                        &api_pump,
                                        Some(&ws_out_pump),
                                        &policy_store_pump,
                                        &engine_pump,
                                        &syncer_pump,
                                        &flusher_pump,
                                        &processed_pump,
                                        Some(&restart_tx_pump),
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    warn!(error = %e, "Malformed command.dispatch payload ignored");
                                }
                            }
                        }
                        MsgType::SessionRevoke => {
                            let reason = msg
                                .payload
                                .get("reason")
                                .and_then(|v| v.as_str())
                                .unwrap_or("DEVICE_REVOKED")
                                .to_string();
                            error!(reason = %reason, "Received session.revoke frame from control plane");
                            let _ = revoked_tx_pump.send(reason).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }

        // 5. Config-Driven Background Loops (heartbeat, policy sync, telemetry, REST C2 fallback, JWT refresh)
        let mut heartbeat_ticker =
            tokio::time::interval(Duration::from_secs(self.config.heartbeat.interval_secs));
        let mut policy_sync_ticker =
            tokio::time::interval(Duration::from_secs(self.config.policy.sync_interval_secs));
        let mut collect_ticker = tokio::time::interval(Duration::from_secs(
            self.config.telemetry.collect_interval_secs,
        ));
        let mut flush_ticker = tokio::time::interval(Duration::from_secs(
            self.config.telemetry.flush_interval_secs,
        ));
        let mut token_refresh_sleep = Box::pin(tokio::time::sleep(Duration::from_secs(
            initial_refresh_secs,
        )));

        // Consume immediate first tick on policy_sync_ticker since initial sync just ran
        policy_sync_ticker.tick().await;

        info!(
            heartbeat_secs = self.config.heartbeat.interval_secs,
            policy_sync_secs = self.config.policy.sync_interval_secs,
            collect_secs = self.config.telemetry.collect_interval_secs,
            flush_secs = self.config.telemetry.flush_interval_secs,
            token_refresh_secs = initial_refresh_secs,
            "Starting config-driven background loops"
        );

        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    info!("Orchestrator shutting down cleanly...");
                    let _ = ws_shutdown_tx.send(());
                    break;
                }
                Some(reason) = revoked_rx.recv() => {
                    error!(reason = %reason, "Device identity revoked — stopping agent orchestrator loops");
                    let _ = ws_shutdown_tx.send(());
                    anyhow::bail!("device identity revoked: {reason}");
                }
                Some(reason) = restart_rx.recv() => {
                    info!(reason = %reason, "Graceful agent restart requested via C2 — draining loops");
                    let _ = ws_shutdown_tx.send(());
                    let _ = telemetry_flusher.flush().await;
                    break;
                }
                _ = &mut token_refresh_sleep => {
                    match authenticate_device(&self.api_client, &self.storage, &creds).await {
                        Ok((_, next_refresh_secs)) => {
                            info!(next_refresh_secs, "Proactively refreshed Ed25519 device JWT");
                            token_refresh_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + Duration::from_secs(next_refresh_secs));
                        }
                        Err(e) => {
                            warn!(error = %e, "Proactive JWT refresh failed; retrying in 30s");
                            token_refresh_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + Duration::from_secs(MIN_TOKEN_REFRESH_SECS));
                        }
                    }
                }
                _ = heartbeat_ticker.tick() => {
                    let local_hash = {
                        let guard = self.policy_store.read().await;
                        guard.current_hash().map(|h| h.to_string())
                    };
                    match heartbeat_sender.send_ping("ONLINE", local_hash.as_deref()).await {
                        Ok(hb) => {
                            if let Some(ref server_hash) = hb.latest_policy_hash {
                                if local_hash.as_deref() != Some(server_hash.as_str()) {
                                    info!(
                                        server_hash = %server_hash,
                                        "Heartbeat detected newer policy hash — syncing"
                                    );
                                    sync_and_apply_policy(
                                        &creds.device_id,
                                        &self.policy_store,
                                        &self.engine,
                                        &policy_syncer,
                                    )
                                    .await;
                                }
                            }
                            if hb.has_pending_commands {
                                poll_and_execute_pending_commands(
                                    &creds.device_id,
                                    &self.api_client,
                                    Some(&ws_out_tx),
                                    &self.policy_store,
                                    &self.engine,
                                    &policy_syncer,
                                    &telemetry_flusher,
                                    &processed_commands,
                                    Some(&restart_tx),
                                )
                                .await;
                            }
                        }
                        Err(HeartbeatError::Network(NetworkError::Http { status: 401, .. })) => {
                            warn!("Heartbeat received HTTP 401 — re-authenticating with Ed25519");
                            if let Ok((_, next_secs)) =
                                authenticate_device(&self.api_client, &self.storage, &creds).await
                            {
                                token_refresh_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + Duration::from_secs(next_secs));
                            }
                        }
                        Err(HeartbeatError::Network(NetworkError::Http { status: 403, .. })) => {
                            error!("Heartbeat received HTTP 403 (device inactive/revoked) — stopping");
                            let _ = ws_shutdown_tx.send(());
                            anyhow::bail!("heartbeat rejected with HTTP 403 (device inactive or revoked)");
                        }
                        Err(e) => {
                            warn!(error = %e, "Heartbeat ping failed");
                        }
                    }
                }
                _ = policy_sync_ticker.tick() => {
                    sync_and_apply_policy(
                        &creds.device_id,
                        &self.policy_store,
                        &self.engine,
                        &policy_syncer,
                    )
                    .await;
                }
                _ = collect_ticker.tick() => {
                    let cpu_event = SystemCollector::collect_cpu();
                    let mem_event = SystemCollector::collect_memory();
                    if let Err(e) = telemetry_queue.push(&cpu_event) {
                        error!(error = %e, "Failed to queue CPU telemetry");
                    }
                    if let Err(e) = telemetry_queue.push(&mem_event) {
                        error!(error = %e, "Failed to queue memory telemetry");
                    }
                }
                _ = flush_ticker.tick() => {
                    if let Err(e) = telemetry_flusher.flush().await {
                        warn!(error = %e, "Telemetry flush deferred — WAL preserved");
                    }
                }
            }
        }

        Ok(())
    }

    async fn ensure_enrollment_and_auth(&self) -> Result<(DeviceCredentials, u64)> {
        if let Some(creds) = self
            .storage
            .get_json::<DeviceCredentials>(namespaces::IDENTITY, "credentials_ed25519")?
        {
            let (_token, refresh_secs) =
                authenticate_device(&self.api_client, &self.storage, &creds).await?;
            Ok((creds, refresh_secs))
        } else {
            info!("Device Ed25519 identity not found. Generating keypair and enrolling...");
            let enroll_token = self
                .config
                .enrollment
                .token
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("Enrollment token missing from configuration"))?;

            let identity =
                DeviceIdentity::generate().context("failed to generate Ed25519 identity")?;

            let hostname = sysinfo::System::host_name()
                .or_else(|| std::env::var("COMPUTERNAME").ok())
                .or_else(|| std::env::var("HOSTNAME").ok())
                .unwrap_or_else(|| "unknown-host".to_string());
            let os = std::env::consts::OS.to_string();
            let arch = std::env::consts::ARCH.to_string();
            let agent_version = env!("CARGO_PKG_VERSION");

            let response = self
                .api_client
                .enroll(
                    enroll_token,
                    &hostname,
                    &os,
                    &arch,
                    agent_version,
                    &identity.public_key_hex,
                )
                .await
                .context("Ed25519 enrollment request failed")?;

            let creds = DeviceCredentials {
                device_id: response.device_id,
                organization_id: response.organization_id,
                identity,
            };

            self.storage
                .set_json(namespaces::IDENTITY, "credentials_ed25519", &creds)?;
            self.storage
                .flush()
                .context("failed to flush enrolled Ed25519 credentials to disk")?;
            info!(
                device_id = %creds.device_id,
                key_fingerprint = %creds.identity.key_fingerprint,
                "Device enrolled with Ed25519 identity"
            );

            let (_token, refresh_secs) =
                authenticate_device(&self.api_client, &self.storage, &creds).await?;
            Ok((creds, refresh_secs))
        }
    }
}

/// Zero-trust Ed25519 challenge-response authentication with proactive refresh calculation.
async fn authenticate_device(
    api_client: &ApiClient,
    storage: &StorageEngine,
    creds: &DeviceCredentials,
) -> Result<(String, u64)> {
    info!(device_id = %creds.device_id, "Requesting Ed25519 auth challenge...");
    let challenge = api_client
        .auth_challenge(&creds.device_id)
        .await
        .context("auth challenge request failed")?;

    let signature = creds
        .identity
        .sign_auth_challenge(&creds.device_id, &challenge.challenge_id, &challenge.nonce)
        .context("failed to sign Ed25519 auth challenge")?;

    let response = api_client
        .auth_verify(&creds.device_id, &challenge.challenge_id, &signature)
        .await
        .context("Ed25519 auth verification failed")?;

    api_client
        .set_token_async(response.access_token.clone())
        .await;
    storage.set(
        namespaces::IDENTITY,
        "token",
        response.access_token.as_bytes(),
    )?;

    let refresh_secs = compute_refresh_delay_secs(&response.expires_at);
    Ok((response.access_token, refresh_secs))
}

fn compute_refresh_delay_secs(expires_at_iso: &str) -> u64 {
    if let Ok(expiry) = DateTime::parse_from_rfc3339(expires_at_iso) {
        let ttl = expiry.with_timezone(&Utc).signed_duration_since(Utc::now());
        if ttl.num_seconds() > 0 {
            let proactive = ((ttl.num_seconds() as f64) * 0.8) as u64;
            return proactive.clamp(MIN_TOKEN_REFRESH_SECS, 86_400);
        }
    }
    DEFAULT_TOKEN_REFRESH_SECS
}

async fn sync_and_apply_policy(
    device_id: &str,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
    syncer: &Mutex<PolicySyncer>,
) {
    let mut syncer_guard = syncer.lock().await;
    let mut store_guard = policy_store.write().await;
    match syncer_guard.check_and_sync(&mut store_guard).await {
        Ok(PolicySyncOutcome::Updated { new_hash }) => {
            info!(hash = %new_hash, "New compiled policy synchronized");
            if let Some(policy) = store_guard.current() {
                let rules = map_policy_to_rules(policy);
                engine.apply_policy(&rules, device_id, policy.version).await;
            }
        }
        Ok(PolicySyncOutcome::UpToDate) => {
            info!("Policy is up-to-date");
        }
        Ok(PolicySyncOutcome::Error(e)) => {
            warn!(error = ?e, "Policy sync reported error — retaining cached enforcement");
        }
        Err(e) => {
            warn!(error = %e, "Policy sync failed — retaining cached enforcement");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_and_execute_pending_commands(
    device_id: &str,
    api_client: &ApiClient,
    ws_out_tx: Option<&mpsc::Sender<WireMessage>>,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
    syncer: &Mutex<PolicySyncer>,
    flusher: &TelemetryFlusher,
    processed: &Mutex<ProcessedCommands>,
    restart_tx: Option<&mpsc::Sender<String>>,
) {
    match api_client.get_pending_commands(20).await {
        Ok(resp) => {
            for item in resp.commands {
                let dispatched = DispatchedCommand {
                    command_id: item.command_id,
                    command_type: item.command_type,
                    payload: item.payload,
                    expires_at: item.expires_at,
                };
                execute_dispatched_command(
                    dispatched,
                    device_id,
                    api_client,
                    ws_out_tx,
                    policy_store,
                    engine,
                    syncer,
                    flusher,
                    processed,
                    restart_tx,
                )
                .await;
            }
        }
        Err(e) => {
            warn!(error = %e, "REST pending command poll failed");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_dispatched_command(
    dispatched: DispatchedCommand,
    device_id: &str,
    api_client: &ApiClient,
    ws_out_tx: Option<&mpsc::Sender<WireMessage>>,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
    syncer: &Mutex<PolicySyncer>,
    flusher: &TelemetryFlusher,
    processed: &Mutex<ProcessedCommands>,
    restart_tx: Option<&mpsc::Sender<String>>,
) {
    {
        let mut guard = processed.lock().await;
        if !guard.mark_if_new(&dispatched.command_id) {
            info!(command_id = %dispatched.command_id, "Skipping duplicate command dispatch");
            return;
        }
    }

    // 1. Send ACK (WS primary + REST fallback)
    let mut acked_over_ws = false;
    if let Some(tx) = ws_out_tx {
        if tx
            .try_send(WireMessage::command_ack(&dispatched.command_id))
            .is_ok()
        {
            acked_over_ws = true;
        }
    }
    if !acked_over_ws {
        let _ = api_client.ack_command(&dispatched.command_id).await;
    }

    // 2. Parse & execute command with explicit timeout & honest capability reporting
    let mut trigger_restart_after_report = false;
    let (status, result_payload, error_code, error_message) = match Command::from_backend_dispatch(
        &dispatched.command_type,
        &dispatched.payload,
    ) {
        Ok(Command::RefreshPolicy) => {
            sync_and_apply_policy(device_id, policy_store, engine, syncer).await;
            let hash = policy_store
                .read()
                .await
                .current_hash()
                .map(|s| s.to_string());
            (
                "SUCCEEDED",
                Some(serde_json::json!({ "policyHash": hash })),
                None,
                None,
            )
        }
        Ok(Command::SyncTelemetry) => match flusher.flush().await {
            Ok(flushed_count) => (
                "SUCCEEDED",
                Some(serde_json::json!({ "flushed": true, "flushedCount": flushed_count })),
                None,
                None,
            ),
            Err(e) => (
                "FAILED",
                None,
                Some("TELEMETRY_FLUSH_FAILED".to_string()),
                Some(e.to_string()),
            ),
        },
        Ok(Command::GetAgentStatus) => {
            let hash = policy_store
                .read()
                .await
                .current_hash()
                .map(|s| s.to_string());
            (
                "SUCCEEDED",
                Some(serde_json::json!({
                    "agentVersion": env!("CARGO_PKG_VERSION"),
                    "policyHash": hash,
                    "uptimeSecs": sysinfo::System::uptime(),
                    "capabilities": reported_capabilities(),
                })),
                None,
                None,
            )
        }
        Ok(Command::CollectDiagnostics) => {
            let hash = policy_store
                .read()
                .await
                .current_hash()
                .map(|s| s.to_string());
            let diag = collect_redacted_diagnostics(hash, ws_out_tx.is_some());
            ("SUCCEEDED", Some(diag), None, None)
        }
        Ok(Command::EnableFocusMode { duration_secs }) => {
            let bounded_secs = duration_secs.unwrap_or(1800);
            if !(60..=28_800).contains(&bounded_secs) {
                (
                    "FAILED",
                    None,
                    Some("INVALID_COMMAND_PARAMETERS".to_string()),
                    Some("durationSecs must be between 60 and 28800 seconds".to_string()),
                )
            } else {
                // T0G-C2-001: Construct a genuine FocusModeRule matching `enforcement-focus` schema,
                // merge with existing baseline policy rules, and inspect real enforcement outcomes.
                let focus_rule = build_c2_focus_mode_rule(
                    &dispatched.command_id,
                    bounded_secs,
                    &dispatched.payload,
                );
                let mut combined_rules = {
                    let guard = policy_store.read().await;
                    guard.current().map(map_policy_to_rules).unwrap_or_default()
                };
                combined_rules.push(focus_rule);
                let outcomes = engine.apply_policy(&combined_rules, device_id, 1).await;
                match outcomes.get("focus_mode") {
                    Some(Ok(res)) if res.rules_applied >= 1 => (
                        "SUCCEEDED",
                        Some(serde_json::json!({
                            "focusModeEnabled": true,
                            "durationSecs": bounded_secs,
                            "rulesApplied": res.rules_applied,
                            "summary": res.summary,
                        })),
                        None,
                        None,
                    ),
                    Some(Ok(res)) => (
                        "FAILED",
                        Some(serde_json::json!({ "rulesApplied": res.rules_applied })),
                        Some("FOCUS_MODE_ENFORCEMENT_FAILED".to_string()),
                        Some("FocusModeEnforcer applied 0 rules".to_string()),
                    ),
                    Some(Err(err)) => (
                        "FAILED",
                        None,
                        Some("FOCUS_MODE_ENFORCEMENT_FAILED".to_string()),
                        Some(err.to_string()),
                    ),
                    None => (
                        "FAILED",
                        None,
                        Some("FOCUS_MODE_ENFORCER_UNAVAILABLE".to_string()),
                        Some("focus_mode enforcement module is not registered".to_string()),
                    ),
                }
            }
        }
        Ok(Command::DisableFocusMode) => {
            // Re-apply baseline synced policy (or empty rules if none) to lift C2 focus override immediately
            let base_rules = {
                let guard = policy_store.read().await;
                guard.current().map(map_policy_to_rules).unwrap_or_default()
            };
            let outcomes = engine.apply_policy(&base_rules, device_id, 1).await;
            match outcomes.get("focus_mode") {
                Some(Ok(res)) => (
                    "SUCCEEDED",
                    Some(serde_json::json!({
                        "focusModeEnabled": false,
                        "summary": res.summary,
                    })),
                    None,
                    None,
                ),
                Some(Err(err)) => (
                    "FAILED",
                    None,
                    Some("FOCUS_MODE_ROLLBACK_FAILED".to_string()),
                    Some(err.to_string()),
                ),
                None => (
                    "FAILED",
                    None,
                    Some("FOCUS_MODE_ENFORCER_UNAVAILABLE".to_string()),
                    Some("focus_mode enforcement module is not registered".to_string()),
                ),
            }
        }
        Ok(Command::RestartAgent) => {
            if restart_tx.is_some() {
                trigger_restart_after_report = true;
                (
                    "SUCCEEDED",
                    Some(serde_json::json!({
                        "restartInitiated": true,
                        "note": "Graceful drain scheduled; Windows SCM/supervisor will relaunch service",
                    })),
                    None,
                    None,
                )
            } else {
                (
                    "FAILED",
                    None,
                    Some("UNSUPPORTED_CAPABILITY".to_string()),
                    Some("Supervisor restart channel unavailable in current mode".to_string()),
                )
            }
        }
        Ok(Command::UpdateAgent) => {
            // Tier 0F: Ed25519 manifest + SHA-256 + rollback engine exists in `crate::updater`,
            // while live Windows MSI/Authenticode execution remains platform-gated until signed MSI release.
            let channel = dispatched
                .payload
                .get("channel")
                .and_then(|v| v.as_str())
                .unwrap_or("stable");
            match api_client
                .check_updates(
                    channel,
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    env!("CARGO_PKG_VERSION"),
                )
                .await
            {
                Ok(upd) => (
                    "FAILED",
                    Some(serde_json::json!({
                        "updateAvailable": upd.update_available,
                        "releaseVersion": upd.release.map(|r| r.version),
                        "manifestVerifierImplemented": true,
                        "authenticodeMsiExecutionReady": false,
                    })),
                    Some("UNSUPPORTED_CAPABILITY".to_string()),
                    Some(
                        "Update check and cryptographic manifest verifier are available, but unattended Windows MSI Authenticode installation requires a production-signed release"
                            .to_string(),
                    ),
                ),
                Err(e) => (
                    "FAILED",
                    None,
                    Some("UPDATE_CHECK_FAILED".to_string()),
                    Some(e.to_string()),
                ),
            }
        }
        Ok(other_cmd) => {
            match dispatch_future_with_timeout(dispatch(other_cmd), Duration::from_secs(30)).await {
                CommandResult::Success { message } => (
                    "SUCCEEDED",
                    Some(serde_json::json!({ "message": message })),
                    None,
                    None,
                ),
                CommandResult::Failure { code, message } => {
                    ("FAILED", None, Some(code), Some(message))
                }
            }
        }
        Err(parse_err) => (
            "FAILED",
            None,
            Some("UNSUPPORTED_COMMAND".to_string()),
            Some(parse_err),
        ),
    };

    // 3. Report durable completion result (REST authoritative + WS notification)
    if let Err(rest_err) = api_client
        .report_command_result(
            &dispatched.command_id,
            status,
            result_payload.clone(),
            error_code.as_deref(),
            error_message.as_deref(),
        )
        .await
    {
        warn!(
            command_id = %dispatched.command_id,
            error = %rest_err,
            "REST command result report failed; attempting WebSocket delivery"
        );
        if let Some(tx) = ws_out_tx {
            let _ = tx.try_send(WireMessage::command_result(
                &dispatched.command_id,
                status,
                result_payload,
                error_code.as_deref(),
                error_message.as_deref(),
            ));
        }
    }

    // Trigger graceful restart ONLY AFTER command result has been reported
    if trigger_restart_after_report {
        if let Some(tx) = restart_tx {
            let _ = tx.try_send(format!("RESTART_AGENT:{}", dispatched.command_id));
        }
    }
}

/// Collects non-sensitive runtime diagnostics (never includes keys, tokens, or credentials).
fn collect_redacted_diagnostics(
    policy_hash: Option<String>,
    ws_connected: bool,
) -> serde_json::Value {
    let cpu = SystemCollector::collect_cpu();
    let mem = SystemCollector::collect_memory();
    serde_json::json!({
        "agentVersion": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "uptimeSecs": sysinfo::System::uptime(),
        "policyHash": policy_hash,
        "wsConnected": ws_connected,
        "cpu": cpu.payload,
        "memory": mem.payload,
        "secretsIncluded": false,
    })
}

/// Builds a schema-valid `FocusModeRule` (`start_time`, `end_time`, `allow_weekends`,
/// `blocked_domains`, `blocked_executables`) covering `[now, now + bounded_secs]` (T0G-C2-001).
fn build_c2_focus_mode_rule(
    command_id: &str,
    bounded_secs: u64,
    payload: &serde_json::Value,
) -> PolicyRule {
    let now = Local::now();
    let end = now + chrono::Duration::seconds(bounded_secs as i64);
    let blocked_domains = payload
        .get("blockedDomains")
        .or_else(|| payload.get("blocked_domains"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let blocked_executables = payload
        .get("blockedExecutables")
        .or_else(|| payload.get("blockedApps"))
        .or_else(|| payload.get("blocked_executables"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));

    PolicyRule {
        id: format!("c2-focus-{command_id}"),
        module: "focus_mode".to_string(),
        payload: serde_json::json!({
            "start_time": now.format("%H:%M").to_string(),
            "end_time": end.format("%H:%M").to_string(),
            "allow_weekends": true,
            "blocked_domains": blocked_domains,
            "blocked_executables": blocked_executables,
        }),
        enabled: true,
    }
}

fn map_policy_to_rules(policy: &veyonix_policy::EffectivePolicy) -> Vec<PolicyRule> {
    let mut rules = Vec::new();
    if let Some(obj) = policy.configuration.as_object() {
        for (module_name, payload) in obj {
            rules.push(PolicyRule {
                id: format!("{module_name}-rule"),
                module: module_name.clone(),
                payload: payload.clone(),
                enabled: true,
            });
        }
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_proactive_jwt_refresh_at_eighty_percent_ttl() {
        let future = (Utc::now() + chrono::Duration::seconds(1000)).to_rfc3339();
        let delay = compute_refresh_delay_secs(&future);
        assert!((790..=805).contains(&delay), "unexpected delay: {delay}");
    }

    #[test]
    fn deduplicates_processed_command_ids() {
        let mut tracker = ProcessedCommands::default();
        assert!(tracker.mark_if_new("cmd-1"));
        assert!(!tracker.mark_if_new("cmd-1"));
        assert!(tracker.mark_if_new("cmd-2"));
    }

    #[test]
    fn collects_redacted_diagnostics_with_zero_secrets() {
        let diag = collect_redacted_diagnostics(Some("abc123".to_string()), true);
        assert_eq!(diag["secretsIncluded"], serde_json::json!(false));
        assert_eq!(diag["wsConnected"], serde_json::json!(true));
        assert_eq!(diag["policyHash"], serde_json::json!("abc123"));
        let serialized = diag.to_string().to_ascii_lowercase();
        assert!(!serialized.contains("pkcs8"));
        assert!(!serialized.contains("bearer"));
    }

    #[tokio::test]
    async fn c2_focus_mode_rule_applies_genuinely_and_rolls_back_immediately() {
        let mut engine = EnforcementEngine::new();
        engine.register(Arc::new(veyonix_enforcement_focus::FocusModeEnforcer::new()));
        let payload = serde_json::json!({
            "durationSecs": 900,
            "blockedDomains": [],
            "blockedApps": []
        });
        let rule = build_c2_focus_mode_rule("cmd-focus-1", 900, &payload);
        let enable_outcomes = engine.apply_policy(&[rule], "dev-1", 1).await;
        let enable_res = enable_outcomes
            .get("focus_mode")
            .expect("focus_mode registered")
            .as_ref()
            .expect("focus_mode apply must succeed");
        assert_eq!(enable_res.rules_applied, 1);
        assert!(
            enable_res
                .summary
                .as_deref()
                .unwrap_or_default()
                .contains("active"),
            "unexpected summary: {:?}",
            enable_res.summary
        );

        // Lifting focus mode (empty rule set) MUST immediately transition to inactive
        let disable_outcomes = engine.apply_policy(&[], "dev-1", 2).await;
        let disable_res = disable_outcomes
            .get("focus_mode")
            .expect("focus_mode registered")
            .as_ref()
            .expect("focus_mode disable must succeed");
        assert_eq!(disable_res.rules_applied, 0);
        assert!(
            disable_res
                .summary
                .as_deref()
                .unwrap_or_default()
                .contains("inactive"),
            "unexpected disable summary: {:?}",
            disable_res.summary
        );
    }
}
