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
use veyonix_network::{
    models::HeartbeatTrustPosture, validate_path_segment_id, ApiClient, NetworkError,
};
use veyonix_policy::{
    apply_first_boot_provisioning, recover_trust_anchor_out_of_band,
    verify_signed_policy_envelope_json, verify_signed_trust_bundle_json, PolicyAudience,
    PolicyError, PolicyFetchResult, PolicyReplayState, PolicySecurityEvent, PolicyStore,
    PolicySyncOutcome, PolicySyncer, PolicyTrustStore, ProvisioningOutcome, TrustAnchorState,
    TrustBundleAudience, TrustBundleFetchResult, TrustBundleSyncer, TrustVerificationClock,
    TrustVerificationOptions, VerificationMode,
};
use veyonix_storage::{namespaces, StorageEngine};
use veyonix_telemetry::{SystemCollector, TelemetryFlusher, TelemetryQueue};
use veyonix_websocket::{
    run_with_reconnect_duplex, MsgType, ReconnectPolicy, WireMessage, WsExitReason,
};

const MAX_TRACKED_COMMAND_IDS: usize = 512;
const DEFAULT_TOKEN_REFRESH_SECS: u64 = 2700;
const MIN_TOKEN_REFRESH_SECS: u64 = 30;
const RESTART_AGENT_ERROR_MARKER: &str = "RESTART_AGENT_REQUESTED";
const PROCESSED_COMMANDS_STORAGE_KEY: &str = "processed_commands";
const LEGACY_UNSIGNED_POLICY_STORAGE_KEY: &str = "latest_policy";
const CACHED_POLICY_ENVELOPE_KEY: &str = "latest_policy_envelope";
const POLICY_REPLAY_STATE_KEY: &str = "policy_replay_state";
const TRUST_ANCHOR_STATE_KEY: &str = "trust_anchor_state_v1";
const POLICY_SECURITY_EVENTS_KEY: &str = "policy_security_events";
const MAX_POLICY_SECURITY_EVENTS: usize = 64;
const ALLOWED_UPDATE_CHANNELS: &[&str] = &["stable", "beta", "canary"];
const INITIAL_BOOT_RETRY_SECS: u64 = 2;
const MAX_BOOT_RETRY_SECS: u64 = 60;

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
    fn load(storage: &StorageEngine) -> Self {
        let order = storage
            .get_json::<VecDeque<String>>(namespaces::META, PROCESSED_COMMANDS_STORAGE_KEY)
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut tracker = Self::default();
        for id in order {
            tracker.mark_if_new(&id);
        }
        tracker
    }

    fn persist(&self, storage: &StorageEngine) {
        if let Err(e) = storage.set_json(
            namespaces::META,
            PROCESSED_COMMANDS_STORAGE_KEY,
            &self.order,
        ) {
            warn!(error = %e, "Failed to persist processed command IDs to storage");
        }
    }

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

fn is_command_expired(expires_at: Option<&str>) -> bool {
    let Some(raw) = expires_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(exp) => Utc::now() >= exp.with_timezone(&Utc),
        Err(e) => {
            warn!(expires_at = %raw, error = %e, "Malformed command expires_at timestamp — treating as expired");
            true
        }
    }
}

fn is_permanent_auth_or_enroll_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(NetworkError::Http { status, .. }) = cause.downcast_ref::<NetworkError>() {
            if matches!(status, 400 | 401 | 403 | 404 | 409 | 422) {
                return true;
            }
        }
    }
    false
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
        // 0. Authenticated Offline Trust & Policy Boot Resilience (T0K-RUST-013 / T0M.8 / T0M.9):
        // Restore or bootstrap persistent TrustAnchorState (DEF-022/024/025), re-verify any
        // cached signed trust bundle in OfflineBootRestore mode, derive the PolicyTrustStore,
        // and authenticate/apply any cached signed policy envelope BEFORE attempting network auth.
        let existing_creds = self
            .storage
            .get_json::<DeviceCredentials>(namespaces::IDENTITY, "credentials_ed25519")
            .ok()
            .flatten();
        let initial_trust_state = load_or_bootstrap_trust_state(
            &self.config,
            &self.storage,
            existing_creds.as_ref().map(|c| c.organization_id.as_str()),
            TrustVerificationClock::SystemUtc,
        );
        let policy_trust_store = initial_trust_state.derive_policy_trust_store(
            &self.config.policy.trusted_keys,
            &self.config.policy.revoked_key_ids,
        );
        let cached_boot_state = if let Some(ref creds) = existing_creds {
            load_cached_policy_at_boot(
                &creds.organization_id,
                &creds.device_id,
                &policy_trust_store,
                &self.storage,
                &self.policy_store,
                &self.engine,
            )
            .await
        } else {
            None
        };

        // 1. Ed25519 Enrollment & Challenge-Response Authentication (with transient boot backoff)
        let Some((creds, initial_refresh_secs)) =
            self.ensure_enrollment_and_auth(&mut shutdown_rx).await?
        else {
            info!("Shutdown received before initial enrollment/auth completed — exiting cleanly");
            return Ok(());
        };
        let creds = Arc::new(creds);
        info!(
            device_id = %creds.device_id,
            org_id = %creds.organization_id,
            key_fingerprint = %creds.identity.key_fingerprint,
            refresh_in_secs = initial_refresh_secs,
            "Agent authenticated via Ed25519 challenge-response"
        );

        let token_lock = self.api_client.token_handle();
        let mut trust_syncer_inner = TrustBundleSyncer::new_with_tls(
            &creds.organization_id,
            &self.config.server.base_url,
            token_lock.clone(),
            self.config.server.tls_verify,
        );
        if initial_trust_state.active_bundle_version > 0 {
            if let Some(ref sha) = initial_trust_state.active_bundle_sha256 {
                trust_syncer_inner.set_last_etag(initial_trust_state.active_bundle_version, sha);
            }
        }
        let trust_syncer = Arc::new(Mutex::new(trust_syncer_inner));
        let trust_state = Arc::new(Mutex::new(initial_trust_state));

        let mut syncer_inner = PolicySyncer::new_with_tls(
            &creds.device_id,
            &creds.organization_id,
            &self.config.server.base_url,
            token_lock.clone(),
            self.config.server.tls_verify,
            policy_trust_store,
        );
        if let Some((hash, replay_state)) = cached_boot_state {
            syncer_inner.set_current_hash(hash);
            syncer_inner.set_replay_state(replay_state);
        }
        let policy_syncer = Arc::new(Mutex::new(syncer_inner));
        let telemetry_queue = Arc::new(TelemetryQueue::new_bounded(
            self.storage.clone(),
            self.config.telemetry.max_queue_size as usize,
        ));
        let telemetry_flusher = Arc::new(TelemetryFlusher::new(
            telemetry_queue.clone(),
            self.api_client.clone(),
        ));
        let heartbeat_sender =
            HeartbeatSender::new(self.api_client.clone(), creds.device_id.clone());
        let processed_commands = Arc::new(Mutex::new(ProcessedCommands::load(&self.storage)));

        // 2. Initial Trust Bundle Sync (DEF-022) followed by Initial Policy Sync
        info!("Performing initial trust-bundle and policy synchronization...");
        let _ = sync_trust_bundle_and_refresh_store(
            &creds.organization_id,
            &self.config,
            &self.storage,
            &trust_state,
            &trust_syncer,
            &policy_syncer,
            TrustVerificationClock::SystemUtc,
        )
        .await;
        let _ = sync_and_apply_policy(
            &creds.device_id,
            &self.storage,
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
            let config_pump = self.config.clone();
            let storage_pump = self.storage.clone();
            let policy_store_pump = self.policy_store.clone();
            let engine_pump = self.engine.clone();
            let trust_state_pump = trust_state.clone();
            let trust_syncer_pump = trust_syncer.clone();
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
                            let _ = sync_trust_bundle_and_refresh_store(
                                &creds_pump.organization_id,
                                &config_pump,
                                &storage_pump,
                                &trust_state_pump,
                                &trust_syncer_pump,
                                &syncer_pump,
                                TrustVerificationClock::SystemUtc,
                            )
                            .await;
                            let _ = sync_and_apply_policy(
                                &creds_pump.device_id,
                                &storage_pump,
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
                                        &storage_pump,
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
                    let _ = self.storage.flush();
                    anyhow::bail!("{RESTART_AGENT_ERROR_MARKER}: {reason}");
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
                    let trust_posture = {
                        let ts_guard = trust_state.lock().await;
                        let posture = ts_guard.evaluate_freshness(
                            Some(Utc::now()),
                            self.config.policy.clock_skew_tolerance_secs,
                            self.config
                                .policy
                                .offline_grace_max_days
                                .map(|d| u64::from(d) * 86_400),
                            false,
                        );
                        let policy_seq = self
                            .storage
                            .get_json::<PolicyReplayState>(
                                namespaces::POLICIES,
                                POLICY_REPLAY_STATE_KEY,
                            )
                            .ok()
                            .flatten()
                            .map(|r| r.last_accepted_sequence);
                        HeartbeatTrustPosture {
                            bundle_version: (posture.bundle_version > 0)
                                .then_some(posture.bundle_version),
                            last_trust_sync_at: posture.last_synced_at,
                            trust_bundle_status: posture.freshness_state.as_str().to_string(),
                            policy_sequence: policy_seq,
                            offline_duration_secs: (posture.stale_for_secs > 0)
                                .then_some(posture.stale_for_secs),
                            clock_rollback_detected: posture.clock_rollback_suspected,
                            reconnected_after_offline: posture.stale_for_secs > 0,
                            revoked_key_count: posture.revoked_key_count,
                        }
                    };
                    match heartbeat_sender
                        .send_ping_with_trust_posture(
                            "ONLINE",
                            local_hash.as_deref(),
                            Some(trust_posture),
                        )
                        .await
                    {
                        Ok(hb) => {
                            if let Some(ref server_hash) = hb.latest_policy_hash {
                                if local_hash.as_deref() != Some(server_hash.as_str()) {
                                    info!(
                                        server_hash = %server_hash,
                                        "Heartbeat detected newer policy hash — syncing"
                                    );
                                    let _ = sync_and_apply_policy(
                                        &creds.device_id,
                                        &self.storage,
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
                                    &self.storage,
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
                    let _ = sync_trust_bundle_and_refresh_store(
                        &creds.organization_id,
                        &self.config,
                        &self.storage,
                        &trust_state,
                        &trust_syncer,
                        &policy_syncer,
                        TrustVerificationClock::SystemUtc,
                    )
                    .await;
                    let _ = sync_and_apply_policy(
                        &creds.device_id,
                        &self.storage,
                        &self.policy_store,
                        &self.engine,
                        &policy_syncer,
                    )
                    .await;
                }
                _ = collect_ticker.tick() => {
                    // T0K-RUST-019: Offload blocking sysinfo telemetry collection off async executor
                    match tokio::task::spawn_blocking(|| {
                        (
                            SystemCollector::collect_cpu(),
                            SystemCollector::collect_memory(),
                        )
                    })
                    .await
                    {
                        Ok((cpu_event, mem_event)) => {
                            if let Err(e) = telemetry_queue.push(&cpu_event) {
                                error!(error = %e, "Failed to queue CPU telemetry");
                            }
                            if let Err(e) = telemetry_queue.push(&mem_event) {
                                error!(error = %e, "Failed to queue memory telemetry");
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "Blocking system telemetry collector task failed");
                        }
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

    async fn ensure_enrollment_and_auth(
        &self,
        shutdown_rx: &mut broadcast::Receiver<()>,
    ) -> Result<Option<(DeviceCredentials, u64)>> {
        let mut backoff_secs = INITIAL_BOOT_RETRY_SECS;

        loop {
            let attempt: Result<Option<(DeviceCredentials, u64)>> = async {
                if let Some(creds) = self
                    .storage
                    .get_json::<DeviceCredentials>(namespaces::IDENTITY, "credentials_ed25519")?
                {
                    let (_token, refresh_secs) =
                        authenticate_device(&self.api_client, &self.storage, &creds).await?;
                    Ok(Some((creds, refresh_secs)))
                } else {
                    let Some(enroll_token) = self
                        .config
                        .enrollment
                        .token
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        // T0M7-PREFLIGHT-001: Fresh MSI installs ship with empty enrollment.token
                        // and ServiceControl Start="install". Stand by cleanly (fail-closed, zero
                        // network requests) instead of triggering a 15-second Windows SCM crash-restart
                        // loop until an administrator populates agent.toml and restarts VeyonixAgent.
                        warn!(
                            "Device is not enrolled and enrollment.token is empty — entering standby until configured and restarted"
                        );
                        let _ = shutdown_rx.recv().await;
                        return Ok(None);
                    };

                    info!("Device Ed25519 identity not found. Generating keypair and enrolling...");

                    let identity = DeviceIdentity::generate()
                        .context("failed to generate Ed25519 identity")?;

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
                    Ok(Some((creds, refresh_secs)))
                }
            }
            .await;

            match attempt {
                Ok(maybe_pair) => return Ok(maybe_pair),
                Err(err) => {
                    if is_permanent_auth_or_enroll_error(&err) {
                        return Err(err);
                    }
                    warn!(
                        error = %err,
                        retry_in_secs = backoff_secs,
                        "Transient enrollment/authentication error during boot — retrying while preserving cached policy enforcement"
                    );
                    tokio::select! {
                        _ = shutdown_rx.recv() => {
                            return Ok(None);
                        }
                        _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {
                            backoff_secs = (backoff_secs * 2).min(MAX_BOOT_RETRY_SECS);
                        }
                    }
                }
            }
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

#[derive(Debug, Clone)]
struct PolicySyncResultSummary {
    updated: bool,
    policy_hash: Option<String>,
    policy_version: Option<u64>,
    sequence: Option<u64>,
    authorized_rollback: bool,
}

/// Records a redacted policy security event into structured logs and a bounded
/// encrypted local audit ring buffer (never contains signatures, keys, or tokens).
fn record_policy_security_event(storage: &StorageEngine, event: &PolicySecurityEvent) {
    warn!(
        event_code = %event.event_code,
        phase = %event.phase,
        preserved_policy_hash = ?event.preserved_policy_hash,
        detail = %event.detail,
        "Recorded redacted policy security event"
    );

    let mut events = storage
        .get_json::<VecDeque<PolicySecurityEvent>>(namespaces::META, POLICY_SECURITY_EVENTS_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    if events.len() >= MAX_POLICY_SECURITY_EVENTS {
        events.pop_front();
    }
    events.push_back(event.clone());
    if let Err(e) = storage.set_json(namespaces::META, POLICY_SECURITY_EVENTS_KEY, &events) {
        warn!(error = %e, "Failed to persist policy security event");
    }
}

fn record_custom_security_event(
    storage: &StorageEngine,
    event_code: &str,
    phase: &str,
    detail: impl Into<String>,
) {
    let ev = PolicySecurityEvent {
        event_code: event_code.to_string(),
        phase: phase.to_string(),
        detail: detail.into(),
        preserved_policy_hash: None,
        occurred_at: Utc::now().to_rfc3339(),
    };
    record_policy_security_event(storage, &ev);
}

/// First-boot trust anchor provisioning into encrypted storage (DEF-025).
pub fn provision_trust_into_storage(
    storage: &StorageEngine,
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    clock_skew_tolerance_secs: u64,
) -> Result<ProvisioningOutcome> {
    provision_trust_into_storage_with_options(
        storage,
        raw_artifact_json,
        expected_organization_id,
        TrustVerificationOptions {
            clock: TrustVerificationClock::SystemUtc,
            clock_skew_tolerance_secs,
            ..TrustVerificationOptions::default()
        },
    )
}

pub fn provision_trust_into_storage_with_options(
    storage: &StorageEngine,
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    options: TrustVerificationOptions,
) -> Result<ProvisioningOutcome> {
    let existing = storage
        .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
        .context("failed to read existing trust anchor state")?;
    let (next_state, outcome) = apply_first_boot_provisioning(
        raw_artifact_json,
        expected_organization_id,
        existing.as_ref(),
        options,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    if matches!(outcome, ProvisioningOutcome::Provisioned { .. }) {
        storage
            .set_json(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY, &next_state)
            .context("failed to persist provisioned trust anchor state")?;
        storage
            .flush()
            .context("failed to flush provisioned trust anchor state")?;
        record_custom_security_event(
            storage,
            "TRUST_ANCHOR_PROVISIONED",
            "first_boot_provisioning",
            format!(
                "Provisioned trust anchors (version={})",
                next_state.provisioning_version
            ),
        );
    }
    Ok(outcome)
}

/// Explicit out-of-band recovery replacing established Trust Anchors after root compromise (DEF-022/025).
pub fn recover_trust_into_storage(
    storage: &StorageEngine,
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    reason: &str,
    confirm_root_reset: bool,
    clock_skew_tolerance_secs: u64,
) -> Result<ProvisioningOutcome> {
    recover_trust_into_storage_with_options(
        storage,
        raw_artifact_json,
        expected_organization_id,
        reason,
        confirm_root_reset,
        TrustVerificationOptions {
            clock: TrustVerificationClock::SystemUtc,
            clock_skew_tolerance_secs,
            ..TrustVerificationOptions::default()
        },
    )
}

pub fn recover_trust_into_storage_with_options(
    storage: &StorageEngine,
    raw_artifact_json: &str,
    expected_organization_id: Option<&str>,
    reason: &str,
    confirm_root_reset: bool,
    options: TrustVerificationOptions,
) -> Result<ProvisioningOutcome> {
    let existing = storage
        .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
        .context("failed to read existing trust anchor state")?;
    let (next_state, outcome) = recover_trust_anchor_out_of_band(
        raw_artifact_json,
        expected_organization_id,
        existing.as_ref(),
        reason,
        confirm_root_reset,
        options,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    storage
        .set_json(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY, &next_state)
        .context("failed to persist recovered trust anchor state")?;
    storage
        .flush()
        .context("failed to flush recovered trust anchor state")?;
    record_custom_security_event(
        storage,
        "TRUST_ANCHOR_RECOVERED",
        "out_of_band_recovery",
        format!(
            "Out-of-band trust anchor recovery completed (version={}, reason={})",
            next_state.provisioning_version,
            reason.trim()
        ),
    );
    Ok(outcome)
}

/// Redacted, zero-secret agent trust & policy diagnostics report (T0M11-REV-003).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentDiagnosticsReport {
    pub version: String,
    pub config_loaded: bool,
    pub enforce_config_permissions: bool,
    pub allow_test_keys: bool,
    pub storage_initialized: bool,
    pub trust_provisioned: bool,
    pub organization_id: Option<String>,
    pub provisioning_version: u64,
    pub trust_anchor_count: usize,
    pub trust_anchor_key_ids: Vec<String>,
    pub active_bundle_version: u64,
    pub policy_signing_key_ids: Vec<String>,
    pub revoked_policy_key_ids: Vec<String>,
    pub cached_policy_sequence: Option<u64>,
    pub cached_policy_version: Option<u64>,
    pub cached_policy_hash: Option<String>,
}

/// Inspects persisted trust and policy state read-only without exposing any key material or secrets.
pub fn inspect_diagnostics(
    version: &str,
    config: &AgentConfig,
    storage: Option<&StorageEngine>,
) -> Result<AgentDiagnosticsReport> {
    let (trust_state, replay_state) = if let Some(store) = storage {
        let trust = store
            .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
            .context("failed to read persisted trust anchor state")?
            .unwrap_or_default();
        let replay = store
            .get_json::<PolicyReplayState>(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY)
            .context("failed to read persisted policy replay state")?;
        (trust, replay)
    } else {
        (TrustAnchorState::default(), None)
    };

    let mut anchor_ids: Vec<String> = trust_state.trust_anchors.keys().cloned().collect();
    anchor_ids.sort();
    let mut policy_key_ids: Vec<String> = trust_state.policy_signing_keys.keys().cloned().collect();
    policy_key_ids.sort();
    let mut revoked_policy_ids: Vec<String> =
        trust_state.revoked_policy_key_ids.iter().cloned().collect();
    revoked_policy_ids.sort();

    Ok(AgentDiagnosticsReport {
        version: version.to_string(),
        config_loaded: true,
        enforce_config_permissions: config.policy.enforce_config_permissions,
        allow_test_keys: config.policy.allow_test_keys,
        storage_initialized: storage.is_some(),
        trust_provisioned: trust_state.has_trust_anchors(),
        organization_id: trust_state.organization_id.clone(),
        provisioning_version: trust_state.provisioning_version,
        trust_anchor_count: anchor_ids.len(),
        trust_anchor_key_ids: anchor_ids,
        active_bundle_version: trust_state.active_bundle_version,
        policy_signing_key_ids: policy_key_ids,
        revoked_policy_key_ids: revoked_policy_ids,
        cached_policy_sequence: replay_state.as_ref().map(|r| r.last_accepted_sequence),
        cached_policy_version: replay_state
            .as_ref()
            .map(|r| r.last_accepted_policy_version),
        cached_policy_hash: replay_state.map(|r| r.last_policy_hash),
    })
}

/// Verifies a signed `VEYONIX-TRUST-BUNDLE-V1` envelope through the exact production
/// `verify_signed_trust_bundle_json` verifier against persisted encrypted `TrustAnchorState`.
/// Never weakens signature, domain, audience, monotonic version, or test-key enforcement.
pub fn verify_and_optionally_apply_trust_bundle(
    config: &AgentConfig,
    storage: &StorageEngine,
    raw_bundle_json: &str,
    expected_organization_id: &str,
    mode: VerificationMode,
    apply: bool,
) -> Result<serde_json::Value> {
    let existing = storage
        .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
        .context("failed to read persisted trust anchor state")?
        .unwrap_or_default();

    let options = TrustVerificationOptions {
        clock: TrustVerificationClock::SystemUtc,
        clock_skew_tolerance_secs: config.policy.clock_skew_tolerance_secs,
        allow_test_keys: config.policy.allow_test_keys,
        max_offline_staleness_secs: config
            .policy
            .offline_grace_max_days
            .map(|d| u64::from(d) * 86_400),
        enforce_configured_expiry: false,
    };

    let audience = TrustBundleAudience {
        expected_organization_id,
    };
    let verified =
        verify_signed_trust_bundle_json(raw_bundle_json, &existing, &audience, mode, options)
            .map_err(|e| anyhow::anyhow!("trust bundle verification failed: {e}"))?;

    if apply {
        storage
            .set_json(
                namespaces::TRUST,
                TRUST_ANCHOR_STATE_KEY,
                &verified.next_trust_state,
            )
            .context("failed to persist verified trust anchor state")?;
        storage
            .flush()
            .context("failed to flush verified trust anchor state")?;
    }

    Ok(serde_json::json!({
        "verified": true,
        "applied": apply,
        "mode": format!("{mode:?}"),
        "bundleVersion": verified.payload.bundle_version,
        "issuerKeyId": verified.issuer_key_id,
        "payloadSha256": verified.payload_sha256,
        "staleOfflineGrace": verified.stale_offline_grace,
        "clockRollbackSuspected": verified.clock_rollback_suspected,
        "policyKeyCount": verified.payload.policy_signing_keys.len(),
        "revokedPolicyKeyIds": verified.payload.revoked_policy_key_ids,
    }))
}

/// Verifies a signed `VEYONIX-POLICY-ENVELOPE-V1` envelope through the exact production
/// `verify_signed_policy_envelope_json` verifier using ONLY persisted authenticated trust anchors
/// and replay state. Never accepts unsigned policies or unauthenticated signing keys.
pub fn verify_and_optionally_apply_policy(
    config: &AgentConfig,
    storage: &StorageEngine,
    raw_policy_json: &str,
    expected_organization_id: &str,
    expected_device_id: &str,
    mode: VerificationMode,
    apply: bool,
) -> Result<serde_json::Value> {
    let trust_state = storage
        .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
        .context("failed to read persisted trust anchor state")?
        .unwrap_or_default();

    let policy_trust_store = trust_state
        .derive_policy_trust_store(&config.policy.trusted_keys, &config.policy.revoked_key_ids);

    let replay_state = storage
        .get_json::<PolicyReplayState>(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY)
        .context("failed to read persisted policy replay state")?;

    let audience = PolicyAudience {
        expected_organization_id,
        expected_device_id,
    };

    let verified = verify_signed_policy_envelope_json(
        raw_policy_json,
        &policy_trust_store,
        &audience,
        replay_state.as_ref(),
        mode,
    )
    .map_err(|e| anyhow::anyhow!("policy envelope verification failed: {e}"))?;

    if apply {
        let next_replay = PolicyReplayState {
            last_accepted_sequence: verified.payload.sequence,
            last_accepted_policy_version: verified.payload.policy_version,
            last_envelope_id: verified.payload.envelope_id.clone(),
            last_policy_hash: verified.payload.policy_hash.clone(),
        };
        storage
            .set_json(
                namespaces::POLICIES,
                CACHED_POLICY_ENVELOPE_KEY,
                &verified.envelope,
            )
            .context("failed to persist verified policy envelope")?;
        storage
            .set_json(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY, &next_replay)
            .context("failed to persist verified policy replay state")?;
        storage
            .flush()
            .context("failed to flush verified policy state")?;
    }

    Ok(serde_json::json!({
        "verified": true,
        "applied": apply,
        "mode": format!("{mode:?}"),
        "keyId": verified.key_id,
        "policyId": verified.payload.policy_id,
        "policyVersion": verified.payload.policy_version,
        "sequence": verified.payload.sequence,
        "policyHash": verified.payload.policy_hash,
        "isAuthorizedRollback": verified.is_authorized_rollback,
        "isIdempotentRedelivery": verified.is_idempotent_redelivery,
    }))
}

/// Restores persistent `TrustAnchorState` at boot, bootstraps first-boot provisioning
/// artifact or config anchors ONLY when no trust state exists yet, and re-verifies any
/// cached signed trust bundle in `OfflineBootRestore` mode (DEF-022/DEF-024/DEF-025).
fn load_or_bootstrap_trust_state(
    config: &AgentConfig,
    storage: &StorageEngine,
    enrolled_org_id: Option<&str>,
    clock: TrustVerificationClock,
) -> TrustAnchorState {
    let options = TrustVerificationOptions {
        clock,
        clock_skew_tolerance_secs: config.policy.clock_skew_tolerance_secs,
        allow_test_keys: config.policy.allow_test_keys,
        max_offline_staleness_secs: config
            .policy
            .offline_grace_max_days
            .map(|d| u64::from(d) * 86_400),
        enforce_configured_expiry: false,
    };

    let mut state =
        match storage.get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY) {
            Ok(Some(existing)) => existing,
            Ok(None) => TrustAnchorState::default(),
            Err(e) => {
                let err = PolicyError::TrustAnchorUnavailable(format!(
                    "corrupted persisted trust anchor state rejected fail-closed: {e}"
                ));
                let ev = PolicySecurityEvent::from_error("offline_trust_restore", &err, None);
                record_policy_security_event(storage, &ev);
                return TrustAnchorState::default();
            }
        };

    // Bootstrap first-boot provisioning artifact ONLY when no trust anchors exist yet (DEF-025)
    if !state.has_trust_anchors() {
        if let Some(ref prov_path_str) = config.policy.trust_provisioning_path {
            let trimmed = prov_path_str.trim();
            if !trimmed.is_empty() {
                let prov_path = std::path::Path::new(trimmed);
                let perm_ok = if config.policy.enforce_config_permissions {
                    veyonix_config::validate_restricted_trust_file(prov_path)
                } else {
                    veyonix_config::validate_path_ancestry_no_reparse(prov_path).map(|_| ())
                };
                match perm_ok.and_then(|_| {
                    std::fs::read_to_string(prov_path).map_err(|e| {
                        veyonix_config::ConfigError::InsecureConfigFile(format!(
                            "failed to read provisioning file {}: {e}",
                            prov_path.display()
                        ))
                    })
                }) {
                    Ok(raw) => match apply_first_boot_provisioning(
                        &raw,
                        enrolled_org_id,
                        Some(&state),
                        options,
                    ) {
                        Ok((provisioned, _)) => {
                            if let Err(e) = storage.set_json(
                                namespaces::TRUST,
                                TRUST_ANCHOR_STATE_KEY,
                                &provisioned,
                            ) {
                                warn!(error = %e, "Failed to persist bootstrapped trust state");
                            } else {
                                let _ = storage.flush();
                                state = provisioned;
                            }
                        }
                        Err(err) => {
                            let ev = PolicySecurityEvent::from_error(
                                "first_boot_provisioning",
                                &err,
                                None,
                            );
                            record_policy_security_event(storage, &ev);
                        }
                    },
                    Err(err) => {
                        record_custom_security_event(
                            storage,
                            "TRUST_PROVISIONING_INSECURE_FILE",
                            "first_boot_provisioning",
                            err.to_string(),
                        );
                    }
                }
            }
        } else if !config.policy.trust_anchors.is_empty() {
            let revoked_roots: HashSet<String> = config
                .policy
                .revoked_root_key_ids
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            state =
                TrustAnchorState::from_anchors(config.policy.trust_anchors.clone(), revoked_roots);
            state.provisioning_version = 1;
            state.organization_id = enrolled_org_id.map(|s| s.to_string());
            let _ = storage.set_json(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY, &state);
            let _ = storage.flush();
        }
    }

    // Re-verify any persisted signed trust bundle at offline boot (DEF-024)
    if let (Some(raw_bundle), Some(org_id)) = (
        state.active_bundle_raw_json.clone(),
        enrolled_org_id.or(state.organization_id.as_deref()),
    ) {
        match verify_signed_trust_bundle_json(
            &raw_bundle,
            &state,
            &TrustBundleAudience {
                expected_organization_id: org_id,
            },
            VerificationMode::OfflineBootRestore,
            options,
        ) {
            Ok(verified) => {
                if verified.stale_offline_grace {
                    record_custom_security_event(
                        storage,
                        "TRUST_BUNDLE_OFFLINE_STALE",
                        "offline_trust_restore",
                        format!(
                            "Cached trust bundle v{} is past expiresAt; preserving authentic LKG trust state while offline",
                            verified.payload.bundle_version
                        ),
                    );
                }
                if verified.clock_rollback_suspected {
                    record_custom_security_event(
                        storage,
                        "CLOCK_ROLLBACK_DETECTED",
                        "offline_trust_restore",
                        "Host system clock appears rolled back or invalid; preserving monotonic trust floor",
                    );
                }
                return verified.next_trust_state;
            }
            Err(err) => {
                let ev = PolicySecurityEvent::from_error("offline_trust_restore", &err, None);
                record_policy_security_event(storage, &ev);
                // Fail closed on tampered cached trust bundle — drop untrusted bundle policy keys
                // while retaining only the verified Trust Anchors so network recovery can fetch a valid bundle.
                state.policy_signing_keys.clear();
                state.active_bundle_raw_json = None;
                return state;
            }
        }
    }

    state
}

/// Fetches the latest signed `VEYONIX-TRUST-BUNDLE-V1`, verifies it against persisted Trust
/// Anchors, persists updated monotonic trust state atomically, and updates `PolicySyncer`'s
/// operational `PolicyTrustStore`. Failed verification NEVER mutates LKG trust state.
async fn sync_trust_bundle_and_refresh_store(
    organization_id: &str,
    config: &AgentConfig,
    storage: &StorageEngine,
    trust_state: &Mutex<TrustAnchorState>,
    trust_syncer: &Mutex<TrustBundleSyncer>,
    policy_syncer: &Mutex<PolicySyncer>,
    clock: TrustVerificationClock,
) -> Result<bool, PolicyError> {
    {
        let state_guard = trust_state.lock().await;
        if !state_guard.has_trust_anchors() {
            return Ok(false);
        }
    }

    let fetch_res = {
        let syncer_guard = trust_syncer.lock().await;
        syncer_guard.fetch_latest().await
    };

    let raw_bundle_json = match fetch_res {
        Ok(TrustBundleFetchResult::UpToDate | TrustBundleFetchResult::NotPublished) => {
            return Ok(false);
        }
        Ok(TrustBundleFetchResult::Error(err)) | Err(err) => {
            let ev = PolicySecurityEvent::from_error("trust_bundle_fetch", &err, None);
            record_policy_security_event(storage, &ev);
            return Err(err);
        }
        Ok(TrustBundleFetchResult::Fetched { raw_envelope_json }) => raw_envelope_json,
    };

    let options = TrustVerificationOptions {
        clock,
        clock_skew_tolerance_secs: config.policy.clock_skew_tolerance_secs,
        allow_test_keys: config.policy.allow_test_keys,
        max_offline_staleness_secs: config
            .policy
            .offline_grace_max_days
            .map(|d| u64::from(d) * 86_400),
        enforce_configured_expiry: false,
    };

    let verified = {
        let state_guard = trust_state.lock().await;
        match verify_signed_trust_bundle_json(
            &raw_bundle_json,
            &state_guard,
            &TrustBundleAudience {
                expected_organization_id: organization_id,
            },
            VerificationMode::LiveSync,
            options,
        ) {
            Ok(v) => v,
            Err(err) => {
                let ev = PolicySecurityEvent::from_error("trust_bundle_verify", &err, None);
                record_policy_security_event(storage, &ev);
                return Err(err);
            }
        }
    };

    if verified.clock_rollback_suspected {
        record_custom_security_event(
            storage,
            "CLOCK_ROLLBACK_DETECTED",
            "trust_bundle_sync",
            "Host system clock appears rolled back or invalid during trust bundle sync; monotonic floor preserved",
        );
    }

    if verified.is_idempotent_redelivery {
        return Ok(false);
    }

    // Persist atomically to encrypted storage and flush BEFORE activating in memory
    if let Err(e) = storage.set_json(
        namespaces::TRUST,
        TRUST_ANCHOR_STATE_KEY,
        &verified.next_trust_state,
    ) {
        let err = PolicyError::SyncFailed(format!("failed to persist verified trust state: {e}"));
        let ev = PolicySecurityEvent::from_error("trust_bundle_persist", &err, None);
        record_policy_security_event(storage, &ev);
        return Err(err);
    }
    let _ = storage.flush();

    let derived = verified
        .next_trust_state
        .derive_policy_trust_store(&config.policy.trusted_keys, &config.policy.revoked_key_ids);

    {
        let mut state_guard = trust_state.lock().await;
        *state_guard = verified.next_trust_state;
    }
    {
        let mut tsync_guard = trust_syncer.lock().await;
        tsync_guard.set_last_etag(verified.payload.bundle_version, &verified.payload_sha256);
    }
    {
        let mut psync_guard = policy_syncer.lock().await;
        psync_guard.set_trust_store(derived);
    }

    info!(
        bundle_version = verified.payload.bundle_version,
        issuer_key_id = %verified.issuer_key_id,
        "Verified and atomically applied signed trust bundle"
    );
    Ok(true)
}

/// Cryptographically authenticates and restores the last-known-good signed policy envelope
/// from disk before network connectivity is available (T0K-RUST-013 / VEYONIX-T0M.8).
///
/// Rejects tampered envelopes, revoked keys, audience mismatches, downgraded cached envelopes,
/// and legacy unsigned cache blobs fail-closed without mutating `PolicyStore` or `EnforcementEngine`.
async fn load_cached_policy_at_boot(
    organization_id: &str,
    device_id: &str,
    trust_store: &PolicyTrustStore,
    storage: &StorageEngine,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
) -> Option<(String, PolicyReplayState)> {
    let raw_envelope =
        match storage.get_json::<String>(namespaces::POLICIES, CACHED_POLICY_ENVELOPE_KEY) {
            Ok(Some(v)) => v,
            Ok(None) => {
                // Detect and fail-closed on legacy pre-T0M.8 unauthenticated cached policy
                if matches!(
                    storage.get_json::<serde_json::Value>(
                        namespaces::POLICIES,
                        LEGACY_UNSIGNED_POLICY_STORAGE_KEY
                    ),
                    Ok(Some(_))
                ) {
                    let err = PolicyError::InvalidEnvelope(
                        "legacy unsigned cached policy rejected at offline boot".to_string(),
                    );
                    let ev = PolicySecurityEvent::from_error("offline_boot_restore", &err, None);
                    record_policy_security_event(storage, &ev);
                }
                return None;
            }
            Err(e) => {
                let err = PolicyError::InvalidEnvelope(format!(
                    "failed to read cached signed policy envelope: {e}"
                ));
                let ev = PolicySecurityEvent::from_error("offline_boot_restore", &err, None);
                record_policy_security_event(storage, &ev);
                return None;
            }
        };

    let persisted_replay_state = storage
        .get_json::<PolicyReplayState>(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY)
        .ok()
        .flatten();

    let audience = PolicyAudience {
        expected_organization_id: organization_id,
        expected_device_id: device_id,
    };

    let verified = match verify_signed_policy_envelope_json(
        &raw_envelope,
        trust_store,
        &audience,
        persisted_replay_state.as_ref(),
        VerificationMode::OfflineBootRestore,
    ) {
        Ok(v) => v,
        Err(err) => {
            let ev = PolicySecurityEvent::from_error("offline_boot_restore", &err, None);
            record_policy_security_event(storage, &ev);
            return None;
        }
    };

    let loaded = {
        let mut store_guard = policy_store.write().await;
        match store_guard.load_verified_envelope(&verified, raw_envelope) {
            Ok((policy, hash)) => {
                let rules = map_policy_to_rules(&policy);
                let version = policy.version;
                let replay_state = verified.next_replay_state();
                Some((rules, version, hash, replay_state))
            }
            Err(err) => {
                let ev = PolicySecurityEvent::from_error("offline_boot_restore", &err, None);
                record_policy_security_event(storage, &ev);
                None
            }
        }
    };

    if let Some((rules, version, hash, replay_state)) = loaded {
        info!(
            hash = %hash,
            version,
            sequence = replay_state.last_accepted_sequence,
            "Applying cryptographically verified cached boot policy before network sync"
        );
        engine.apply_policy(&rules, device_id, version).await;
        return Some((hash, replay_state));
    }
    None
}

async fn sync_and_apply_policy(
    device_id: &str,
    storage: &StorageEngine,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
    syncer: &Mutex<PolicySyncer>,
) -> Result<PolicySyncResultSummary, PolicyError> {
    // T0K-RUST-005: Perform network HTTP fetch WITHOUT holding `policy_store.write()` so
    // heartbeats and concurrent status readers never stall on slow networks.
    let fetch_result = {
        let syncer_guard = syncer.lock().await;
        syncer_guard.fetch_latest().await
    };

    let raw_envelope_json = match fetch_result {
        Ok(PolicyFetchResult::UpToDate) => {
            info!("Policy is up-to-date");
            let guard = policy_store.read().await;
            return Ok(PolicySyncResultSummary {
                updated: false,
                policy_hash: guard.current_hash().map(|s| s.to_string()),
                policy_version: guard.current().map(|p| p.version),
                sequence: guard.replay_state().map(|r| r.last_accepted_sequence),
                authorized_rollback: false,
            });
        }
        Ok(PolicyFetchResult::Error(err)) | Err(err) => {
            let preserved_hash = policy_store
                .read()
                .await
                .current_hash()
                .map(|s| s.to_string());
            let ev =
                PolicySecurityEvent::from_error("live_sync_fetch", &err, preserved_hash.as_deref());
            record_policy_security_event(storage, &ev);
            return Err(err);
        }
        Ok(PolicyFetchResult::Fetched { raw_envelope_json }) => raw_envelope_json,
    };

    let applied_plan = {
        let mut syncer_guard = syncer.lock().await;
        let mut store_guard = policy_store.write().await;
        match syncer_guard.apply_fetched(raw_envelope_json, &mut store_guard) {
            Ok(PolicySyncOutcome::Updated {
                new_hash,
                policy_version,
                sequence,
                raw_envelope_json,
                replay_state,
                is_authorized_rollback,
                ..
            }) => {
                info!(
                    hash = %new_hash,
                    policy_version,
                    sequence,
                    authorized_rollback = is_authorized_rollback,
                    "New signed policy verified and synchronized"
                );
                let rules = store_guard
                    .current()
                    .map(map_policy_to_rules)
                    .unwrap_or_default();
                Ok(Some((
                    rules,
                    policy_version,
                    sequence,
                    new_hash,
                    raw_envelope_json,
                    replay_state,
                    is_authorized_rollback,
                )))
            }
            Ok(PolicySyncOutcome::UpToDate) => {
                info!("Policy is up-to-date (idempotent envelope)");
                Ok(None)
            }
            Ok(PolicySyncOutcome::Error(err)) | Err(err) => {
                let preserved_hash = store_guard.current_hash().map(|s| s.to_string());
                let ev = PolicySecurityEvent::from_error(
                    "live_sync_verify",
                    &err,
                    preserved_hash.as_deref(),
                );
                record_policy_security_event(storage, &ev);
                Err(err)
            }
        }
    };

    match applied_plan {
        Err(err) => Err(err),
        Ok(None) => {
            let guard = policy_store.read().await;
            Ok(PolicySyncResultSummary {
                updated: false,
                policy_hash: guard.current_hash().map(|s| s.to_string()),
                policy_version: guard.current().map(|p| p.version),
                sequence: guard.replay_state().map(|r| r.last_accepted_sequence),
                authorized_rollback: false,
            })
        }
        Ok(Some((
            rules,
            policy_version,
            sequence,
            new_hash,
            raw_envelope_json,
            replay_state,
            authorized_rollback,
        ))) => {
            // Persist ONLY verified signed envelope + monotonic replay state atomically before applying
            if let Err(e) = storage.set_json(
                namespaces::POLICIES,
                CACHED_POLICY_ENVELOPE_KEY,
                &raw_envelope_json,
            ) {
                warn!(error = %e, "Failed to persist verified signed policy envelope to boot cache");
            }
            if let Err(e) =
                storage.set_json(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY, &replay_state)
            {
                warn!(error = %e, "Failed to persist policy replay state to boot cache");
            }
            let _ = storage.flush();
            engine.apply_policy(&rules, device_id, policy_version).await;

            Ok(PolicySyncResultSummary {
                updated: true,
                policy_hash: Some(new_hash),
                policy_version: Some(policy_version),
                sequence: Some(sequence),
                authorized_rollback,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn poll_and_execute_pending_commands(
    device_id: &str,
    storage: &StorageEngine,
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
                    storage,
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
    storage: &StorageEngine,
    api_client: &ApiClient,
    ws_out_tx: Option<&mpsc::Sender<WireMessage>>,
    policy_store: &RwLock<PolicyStore>,
    engine: &EnforcementEngine,
    syncer: &Mutex<PolicySyncer>,
    flusher: &TelemetryFlusher,
    processed: &Mutex<ProcessedCommands>,
    restart_tx: Option<&mpsc::Sender<String>>,
) {
    // T0K-RUST-007: Reject invalid/traversal command IDs before URL interpolation
    if let Err(e) = validate_path_segment_id(&dispatched.command_id) {
        warn!(command_id = %dispatched.command_id, error = %e, "Ignoring command with invalid identifier");
        return;
    }

    {
        let mut guard = processed.lock().await;
        if !guard.mark_if_new(&dispatched.command_id) {
            info!(command_id = %dispatched.command_id, "Skipping duplicate command dispatch");
            return;
        }
        // T0K-RUST-008: Persist processed command ID immediately so restart/crash cannot replay
        guard.persist(storage);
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

    // 2. Enforce command expiration deadline before execution (T0K-RUST-008)
    let mut trigger_restart_after_report = false;
    let (status, result_payload, error_code, error_message) = if is_command_expired(
        dispatched.expires_at.as_deref(),
    ) {
        warn!(
            command_id = %dispatched.command_id,
            expires_at = ?dispatched.expires_at,
            "Rejecting expired command prior to execution"
        );
        (
            "FAILED",
            None,
            Some("COMMAND_EXPIRED".to_string()),
            Some("Command expired prior to agent execution".to_string()),
        )
    } else {
        match Command::from_backend_dispatch(&dispatched.command_type, &dispatched.payload) {
            Ok(Command::RefreshPolicy) => {
                match sync_and_apply_policy(device_id, storage, policy_store, engine, syncer).await
                {
                    Ok(summary) => (
                        "SUCCEEDED",
                        Some(serde_json::json!({
                            "policyHash": summary.policy_hash,
                            "updated": summary.updated,
                            "policyVersion": summary.policy_version,
                            "sequence": summary.sequence,
                            "authorizedRollback": summary.authorized_rollback,
                        })),
                        None,
                        None,
                    ),
                    Err(err) => {
                        let preserved_hash = policy_store
                            .read()
                            .await
                            .current_hash()
                            .map(|s| s.to_string());
                        (
                            "FAILED",
                            Some(serde_json::json!({
                                "policyHash": preserved_hash,
                                "securityEventCode": err.security_event_code(),
                                "preservedLastKnownGood": preserved_hash.is_some(),
                            })),
                            Some(err.security_event_code().to_string()),
                            Some(err.to_string()),
                        )
                    }
                }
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
                let ws_connected = ws_out_tx.is_some();
                let diag = tokio::task::spawn_blocking(move || {
                    collect_redacted_diagnostics(hash, ws_connected)
                })
                .await
                .unwrap_or_else(|_| {
                    serde_json::json!({
                        "error": "diagnostics_worker_failed",
                        "secretsIncluded": false
                    })
                });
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
                    let _ = storage.flush();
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
                // Tier 0F/0K: Validate channel against strict allowlist before API call (T0K-RUST-007)
                let channel = dispatched
                    .payload
                    .get("channel")
                    .and_then(|v| v.as_str())
                    .unwrap_or("stable");
                if !ALLOWED_UPDATE_CHANNELS.contains(&channel) {
                    (
                        "FAILED",
                        None,
                        Some("INVALID_COMMAND_PARAMETERS".to_string()),
                        Some(format!(
                            "Unsupported update channel '{channel}' (expected stable, beta, or canary)"
                        )),
                    )
                } else {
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
            }
            Ok(other_cmd) => {
                match dispatch_future_with_timeout(dispatch(other_cmd), Duration::from_secs(30))
                    .await
                {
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
        }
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
            "expires_at": end.with_timezone(&Utc).to_rfc3339(),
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

    #[test]
    fn command_expiration_enforces_past_and_malformed_deadlines() {
        let past = (Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
        let future = (Utc::now() + chrono::Duration::seconds(300)).to_rfc3339();
        assert!(is_command_expired(Some(&past)));
        assert!(!is_command_expired(Some(&future)));
        assert!(!is_command_expired(None));
        assert!(is_command_expired(Some("not-a-timestamp")));
    }

    struct TestTempDir(std::path::PathBuf);
    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "veyonix-orch-test-{tag}-{}-{}",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or(0)
            );
            let p = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&p).expect("create test temp dir");
            Self(p)
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn processed_commands_persist_across_restart() {
        let dir = TestTempDir::new("processed");
        let storage = StorageEngine::open(&dir.0, [0x42u8; 32]).expect("open storage");

        let mut tracker = ProcessedCommands::load(&storage);
        assert!(tracker.mark_if_new("cmd-restart-1"));
        tracker.persist(&storage);
        storage.flush().expect("flush");

        // Reload as if process restarted
        let mut reloaded = ProcessedCommands::load(&storage);
        assert!(
            !reloaded.mark_if_new("cmd-restart-1"),
            "already-executed command must be rejected after restart"
        );
        assert!(reloaded.mark_if_new("cmd-restart-2"));
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_test_policy_envelope(
        seed_hex: &str,
        key_id: &str,
        org_id: &str,
        device_id: &str,
        envelope_id: &str,
        policy_version: u64,
        sequence: u64,
        configuration: serde_json::Value,
    ) -> (String, String, PolicyReplayState) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use veyonix_policy::{
            build_policy_signing_message, canonical_json_string, compute_policy_configuration_hash,
            PolicyEnvelopePayload, PolicyScope, SignedPolicyEnvelope,
            POLICY_ENVELOPE_DOMAIN_V1_STR, POLICY_ENVELOPE_FORMAT_V1,
        };

        let seed = hex::decode(seed_hex).expect("valid seed hex");
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).expect("valid ed25519 seed");
        let pub_hex = hex::encode(kp.public_key().as_ref());
        let policy_hash = compute_policy_configuration_hash(&configuration).expect("hash config");

        let payload_obj = PolicyEnvelopePayload {
            envelope_id: envelope_id.to_string(),
            policy_id: "0195f2c0-0000-7000-8000-000000002001".to_string(),
            policy_version,
            sequence,
            organization_id: org_id.to_string(),
            scope: PolicyScope::Device,
            device_id: Some(device_id.to_string()),
            policy_hash: policy_hash.clone(),
            configuration,
            compiled_at: "2026-12-28T10:00:00.000Z".to_string(),
            issued_at: "2026-12-28T10:00:01.000Z".to_string(),
            rollback: None,
        };
        let payload_val = serde_json::to_value(&payload_obj).expect("payload value");
        let payload_str = canonical_json_string(&payload_val).expect("canonical payload");
        let signing_msg =
            build_policy_signing_message(POLICY_ENVELOPE_FORMAT_V1, key_id, payload_str.as_bytes())
                .expect("signing msg");
        let sig_hex = hex::encode(kp.sign(&signing_msg).as_ref());

        let env = SignedPolicyEnvelope {
            format_version: POLICY_ENVELOPE_FORMAT_V1,
            signing_domain: POLICY_ENVELOPE_DOMAIN_V1_STR.to_string(),
            key_id: key_id.to_string(),
            payload: payload_str,
            signature: sig_hex,
        };
        let env_json = serde_json::to_string(&env).expect("serialize envelope");
        let replay_state = PolicyReplayState {
            last_accepted_sequence: sequence,
            last_accepted_policy_version: policy_version,
            last_envelope_id: envelope_id.to_string(),
            last_policy_hash: policy_hash,
        };
        (env_json, pub_hex, replay_state)
    }

    #[tokio::test]
    async fn boot_restores_verified_signed_cached_policy_offline() {
        let dir = TestTempDir::new("cached-policy-verified");
        let storage = StorageEngine::open(&dir.0, [0x77u8; 32]).expect("open storage");

        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let (env_json, pub_hex, replay_state) = sign_test_policy_envelope(
            seed_hex,
            "policy-signing-test-v1",
            "org-offline-1",
            "dev-offline-1",
            "env-boot-1",
            4,
            4,
            serde_json::json!({
                "focus_mode": {
                    "start_time": "00:00",
                    "end_time": "23:59",
                    "allow_weekends": true,
                    "blocked_domains": [],
                    "blocked_executables": []
                }
            }),
        );

        let mut trust_store = PolicyTrustStore::default();
        trust_store
            .pin_key("policy-signing-test-v1", pub_hex)
            .expect("pin test key");

        storage
            .set_json(namespaces::POLICIES, CACHED_POLICY_ENVELOPE_KEY, &env_json)
            .expect("seed verified envelope");
        storage
            .set_json(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY, &replay_state)
            .expect("seed replay state");

        let store = RwLock::new(PolicyStore::new());
        let mut engine = EnforcementEngine::new();
        engine.register(Arc::new(veyonix_enforcement_focus::FocusModeEnforcer::new()));

        let restored = load_cached_policy_at_boot(
            "org-offline-1",
            "dev-offline-1",
            &trust_store,
            &storage,
            &store,
            &engine,
        )
        .await;
        let (restored_hash, restored_replay) =
            restored.expect("verified cached boot policy must be restored");
        assert_eq!(
            store.read().await.current_hash(),
            Some(restored_hash.as_str())
        );
        assert_eq!(restored_replay.last_accepted_sequence, 4);
        assert_eq!(restored_replay.last_accepted_policy_version, 4);
    }

    #[tokio::test]
    async fn boot_rejects_tampered_cached_envelope_and_records_redacted_event() {
        let dir = TestTempDir::new("cached-policy-tampered");
        let storage = StorageEngine::open(&dir.0, [0x78u8; 32]).expect("open storage");

        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let (env_json, pub_hex, replay_state) = sign_test_policy_envelope(
            seed_hex,
            "policy-signing-test-v1",
            "org-offline-1",
            "dev-offline-1",
            "env-boot-2",
            4,
            4,
            serde_json::json!({ "focus_mode": { "allow_weekends": true } }),
        );
        // Tamper with the persisted envelope payload after signing
        let tampered = env_json.replace("true", "false");

        let mut trust_store = PolicyTrustStore::default();
        trust_store
            .pin_key("policy-signing-test-v1", pub_hex)
            .expect("pin test key");

        storage
            .set_json(namespaces::POLICIES, CACHED_POLICY_ENVELOPE_KEY, &tampered)
            .expect("seed tampered envelope");
        storage
            .set_json(namespaces::POLICIES, POLICY_REPLAY_STATE_KEY, &replay_state)
            .expect("seed replay state");

        let store = RwLock::new(PolicyStore::new());
        let engine = EnforcementEngine::new();

        let restored = load_cached_policy_at_boot(
            "org-offline-1",
            "dev-offline-1",
            &trust_store,
            &storage,
            &store,
            &engine,
        )
        .await;
        assert!(
            restored.is_none(),
            "tampered cached envelope must be rejected at boot"
        );
        assert!(store.read().await.current().is_none());

        let events = storage
            .get_json::<VecDeque<PolicySecurityEvent>>(namespaces::META, POLICY_SECURITY_EVENTS_KEY)
            .expect("read events")
            .expect("security event recorded");
        assert_eq!(
            events.back().unwrap().event_code,
            "POLICY_INVALID_SIGNATURE"
        );
    }

    #[tokio::test]
    async fn boot_rejects_legacy_unsigned_cached_policy() {
        let dir = TestTempDir::new("cached-policy-legacy-unsigned");
        let storage = StorageEngine::open(&dir.0, [0x79u8; 32]).expect("open storage");

        storage
            .set_json(
                namespaces::POLICIES,
                LEGACY_UNSIGNED_POLICY_STORAGE_KEY,
                &serde_json::json!({ "version": 4, "configuration": {} }),
            )
            .expect("seed legacy unsigned policy");

        let trust_store = PolicyTrustStore::default();
        let store = RwLock::new(PolicyStore::new());
        let engine = EnforcementEngine::new();

        let restored =
            load_cached_policy_at_boot("org-1", "dev-1", &trust_store, &storage, &store, &engine)
                .await;
        assert!(restored.is_none(), "legacy unsigned policy must never load");
        assert!(store.read().await.current().is_none());
    }

    #[tokio::test]
    async fn failed_sync_preserves_last_known_good_policy_and_disk_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = TestTempDir::new("sync-preserve-lkg");
        let storage = StorageEngine::open(&dir.0, [0x7au8; 32]).expect("open storage");

        let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        let (valid_env_json, pub_hex, _) = sign_test_policy_envelope(
            seed_hex,
            "policy-signing-test-v1",
            "org-sync-1",
            "dev-sync-1",
            "env-sync-1",
            2,
            2,
            serde_json::json!({
                "focus_mode": {
                    "start_time": "00:00",
                    "end_time": "23:59",
                    "allow_weekends": true,
                    "blocked_domains": ["blocked.example"],
                    "blocked_executables": []
                }
            }),
        );
        let tampered_env_json = valid_env_json.replace("blocked.example", "allowed.example");

        // Spin up local HTTP mock returning valid signed envelope on 1st request and tampered on 2nd
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let resp1 = format!(r#"{{"success":true,"data":{{"envelope":{valid_env_json}}}}}"#);
        let resp2 = format!(r#"{{"success":true,"data":{{"envelope":{tampered_env_json}}}}}"#);

        let server_task = tokio::spawn(async move {
            for body in [resp1, resp2] {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut req_buf = [0u8; 4096];
                let _ = socket.read(&mut req_buf).await;
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
            }
        });

        let mut trust_store = PolicyTrustStore::default();
        trust_store
            .pin_key("policy-signing-test-v1", pub_hex)
            .expect("pin key");
        let token = Arc::new(RwLock::new(Some("test-device-jwt".to_string())));
        let syncer = Mutex::new(PolicySyncer::new_with_tls(
            "dev-sync-1",
            "org-sync-1",
            format!("http://{addr}"),
            token,
            false,
            trust_store,
        ));
        let store = RwLock::new(PolicyStore::new());
        let mut engine = EnforcementEngine::new();
        engine.register(Arc::new(veyonix_enforcement_focus::FocusModeEnforcer::new()));

        // 1st sync: valid signed envelope succeeds and persists to disk
        let first = sync_and_apply_policy("dev-sync-1", &storage, &store, &engine, &syncer)
            .await
            .expect("valid signed policy sync must succeed");
        assert!(first.updated);
        let lkg_hash = first.policy_hash.clone().expect("lkg hash");
        let persisted_before = storage
            .get_json::<String>(namespaces::POLICIES, CACHED_POLICY_ENVELOPE_KEY)
            .expect("read disk cache")
            .expect("cached envelope persisted");

        // 2nd sync: tampered envelope fails verification — LKG MUST remain completely intact
        let second_err = sync_and_apply_policy("dev-sync-1", &storage, &store, &engine, &syncer)
            .await
            .expect_err("tampered envelope must fail verification");
        assert!(matches!(second_err, PolicyError::InvalidSignature));
        assert_eq!(store.read().await.current_hash(), Some(lkg_hash.as_str()));
        assert_eq!(syncer.lock().await.current_hash(), Some(lkg_hash.as_str()));
        let persisted_after = storage
            .get_json::<String>(namespaces::POLICIES, CACHED_POLICY_ENVELOPE_KEY)
            .expect("read disk cache after")
            .expect("cached envelope still persisted");
        assert_eq!(persisted_before, persisted_after);

        let _ = server_task.await;
    }

    #[test]
    fn c2_focus_rule_includes_rfc3339_expires_at() {
        let rule = build_c2_focus_mode_rule("cmd-exp-1", 600, &serde_json::json!({}));
        let exp = rule.payload["expires_at"]
            .as_str()
            .expect("expires_at present");
        let parsed = DateTime::parse_from_rfc3339(exp).expect("valid rfc3339");
        assert!(parsed.with_timezone(&Utc) > Utc::now());
    }

    #[tokio::test]
    async fn unconfigured_service_stands_by_cleanly_until_shutdown_without_crash_loop() {
        let dir = TestTempDir::new("unconfigured-standby");
        let storage = Arc::new(StorageEngine::open(&dir.0, [0x55u8; 32]).expect("open storage"));
        let mut cfg = veyonix_config::load(None).expect("load default config");
        cfg.enrollment.token = Some(String::new());
        let engine = Arc::new(EnforcementEngine::new());
        let orchestrator =
            AgentOrchestrator::new(cfg, storage.clone(), engine).expect("construct orchestrator");

        let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<()>(1);
        let task = tokio::spawn(async move {
            orchestrator
                .ensure_enrollment_and_auth(&mut shutdown_rx)
                .await
        });

        // Confirm orchestrator stays alive in standby rather than failing immediately
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !task.is_finished(),
            "T0M7-PREFLIGHT-001: unconfigured service must stand by cleanly instead of crashing SCM"
        );

        let _ = shutdown_tx.send(());
        let res = task
            .await
            .expect("join standby task")
            .expect("standby shutdown must return Ok");
        assert!(res.is_none());
        // Fail-closed: no fabricated credentials were written
        assert!(storage
            .get_json::<DeviceCredentials>(namespaces::IDENTITY, "credentials_ed25519")
            .expect("read storage")
            .is_none());
    }

    #[test]
    fn provision_and_recover_trust_anchor_persists_in_encrypted_storage_and_blocks_silent_overwrite(
    ) {
        let dir = TestTempDir::new("t0m9-trust-prov-storage");
        let storage = StorageEngine::open(&dir.0, [0x61u8; 32]).expect("open storage");

        let vectors_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("read vectors"))
                .expect("parse vectors");
        let org_a = vectors["audience"]["organizationA"].as_str().unwrap();
        let root1_pub = vectors["publicKeys"]["trust-root-test-v1"]
            .as_str()
            .unwrap();

        let initial_artifact = serde_json::json!({
            "formatVersion": 1,
            "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
            "provisioningId": "prov-orch-001",
            "provisioningVersion": 1,
            "organizationId": org_a,
            "trustAnchors": { "trust-root-test-v1": root1_pub },
            "createdAt": "2026-12-28T10:00:00.000Z"
        })
        .to_string();

        let ref_now: chrono::DateTime<Utc> = vectors["referenceNowUtc"]
            .as_str()
            .unwrap()
            .parse()
            .expect("parse referenceNowUtc");
        let test_opts = TrustVerificationOptions {
            clock: TrustVerificationClock::Fixed(ref_now),
            clock_skew_tolerance_secs: 300,
            allow_test_keys: true,
            ..TrustVerificationOptions::default()
        };

        // Production default (allow_test_keys=false) MUST reject RFC 8032 test anchors fail-closed (T0M10-AUD-001)
        assert!(provision_trust_into_storage_with_options(
            &storage,
            &initial_artifact,
            Some(org_a),
            TrustVerificationOptions {
                clock: TrustVerificationClock::Fixed(ref_now),
                clock_skew_tolerance_secs: 300,
                allow_test_keys: false,
                ..TrustVerificationOptions::default()
            },
        )
        .is_err());

        // First boot provisioning succeeds & persists when test vectors are explicitly enabled
        let out1 = provision_trust_into_storage_with_options(
            &storage,
            &initial_artifact,
            Some(org_a),
            test_opts,
        )
        .unwrap();
        assert!(matches!(out1, ProvisioningOutcome::Provisioned { .. }));

        // Repeated identical provisioning is idempotent
        let out2 = provision_trust_into_storage_with_options(
            &storage,
            &initial_artifact,
            Some(org_a),
            test_opts,
        )
        .unwrap();
        assert!(matches!(
            out2,
            ProvisioningOutcome::AlreadyProvisionedIdentical { .. }
        ));

        // Silent overwrite with different root MUST fail closed
        let recovery_artifact =
            vectors["compromisedRootRecovery"]["provisioningArtifact"].to_string();
        assert!(provision_trust_into_storage_with_options(
            &storage,
            &recovery_artifact,
            Some(org_a),
            test_opts,
        )
        .is_err());

        // Explicit out-of-band recovery replaces anchor, increments provisioning_version, and records security event
        let rec = recover_trust_into_storage_with_options(
            &storage,
            &recovery_artifact,
            Some(org_a),
            "INC-T0M9-ROOT-RESET",
            true,
            test_opts,
        )
        .expect("explicit recovery must succeed");
        assert!(matches!(
            rec,
            ProvisioningOutcome::Provisioned {
                provisioning_version: 2,
                ..
            }
        ));
        let persisted = storage
            .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
            .unwrap()
            .expect("trust state persisted");
        assert!(persisted.trust_anchors.contains_key("trust-root-test-v3"));
        assert!(persisted
            .revoked_root_key_ids
            .contains("trust-root-test-v1"));
    }

    #[test]
    fn offline_boot_restores_stale_authentic_trust_bundle_with_warning_and_rejects_tampered_trust_cache(
    ) {
        use chrono::TimeZone;

        let dir = TestTempDir::new("t0m9-offline-trust-boot");
        let storage = StorageEngine::open(&dir.0, [0x62u8; 32]).expect("open storage");
        let mut cfg = veyonix_config::load(None).expect("load default config");
        cfg.policy.allow_test_keys = true;

        let vectors_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("read vectors"))
                .expect("parse vectors");
        let org_a = vectors["audience"]["organizationA"].as_str().unwrap();
        let root1_pub = vectors["publicKeys"]["trust-root-test-v1"]
            .as_str()
            .unwrap();
        let v1_bundle = &vectors["sequentialValidVectors"][0]["envelope"];

        let prov_artifact = serde_json::json!({
            "formatVersion": 1,
            "artifactType": "VEYONIX-TRUST-PROVISIONING-V1",
            "provisioningId": "prov-offline-001",
            "provisioningVersion": 1,
            "organizationId": org_a,
            "trustAnchors": { "trust-root-test-v1": root1_pub },
            "initialTrustBundle": v1_bundle,
            "createdAt": "2026-12-28T10:00:00.000Z"
        })
        .to_string();
        let ref_now: chrono::DateTime<Utc> = vectors["referenceNowUtc"]
            .as_str()
            .unwrap()
            .parse()
            .expect("parse referenceNowUtc");
        provision_trust_into_storage_with_options(
            &storage,
            &prov_artifact,
            Some(org_a),
            TrustVerificationOptions {
                clock: TrustVerificationClock::Fixed(ref_now),
                clock_skew_tolerance_secs: 300,
                allow_test_keys: true,
                ..TrustVerificationOptions::default()
            },
        )
        .unwrap();

        // Simulate multi-week offline boot PAST expiresAt (2028-01-01):
        // Must STILL preserve authentic policy signing keys AND emit TRUST_BUNDLE_OFFLINE_STALE warning!
        let stale_clock =
            TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2028, 1, 1, 0, 0, 0).unwrap());
        let restored = load_or_bootstrap_trust_state(&cfg, &storage, Some(org_a), stale_clock);
        let derived = restored.derive_policy_trust_store(&cfg.policy.trusted_keys, &[]);
        assert!(derived.trusted_keys.contains_key("policy-signing-test-v1"));

        let events = storage
            .get_json::<VecDeque<PolicySecurityEvent>>(namespaces::META, POLICY_SECURITY_EVENTS_KEY)
            .unwrap()
            .unwrap_or_default();
        assert!(events
            .iter()
            .any(|e| e.event_code == "TRUST_BUNDLE_OFFLINE_STALE"));

        // Now tamper with the persisted raw bundle JSON on disk -> MUST fail closed and clear untrusted policy keys!
        let mut tampered_state = storage
            .get_json::<TrustAnchorState>(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY)
            .unwrap()
            .unwrap();
        tampered_state.active_bundle_raw_json = Some(
            tampered_state
                .active_bundle_raw_json
                .unwrap()
                .replace("policy-signing-test-v1", "policy-evil-tampered"),
        );
        storage
            .set_json(namespaces::TRUST, TRUST_ANCHOR_STATE_KEY, &tampered_state)
            .unwrap();

        let ref_clock =
            TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2026, 12, 28, 15, 0, 0).unwrap());
        let failed_restore = load_or_bootstrap_trust_state(&cfg, &storage, Some(org_a), ref_clock);
        let failed_derived =
            failed_restore.derive_policy_trust_store(&cfg.policy.trusted_keys, &[]);
        assert!(failed_derived.trusted_keys.is_empty());
    }

    #[tokio::test]
    async fn live_trust_bundle_sync_rotates_policy_keys_and_preserves_lkg_on_invalid_bundle() {
        use chrono::TimeZone;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = TestTempDir::new("t0m9-live-trust-sync");
        let storage = StorageEngine::open(&dir.0, [0x63u8; 32]).expect("open storage");
        let mut cfg = veyonix_config::load(None).expect("load default config");
        cfg.policy.allow_test_keys = true;

        let vectors_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(vectors_path).expect("read vectors"))
                .expect("parse vectors");
        let org_a = vectors["audience"]["organizationA"]
            .as_str()
            .unwrap()
            .to_string();
        let root1_pub = vectors["publicKeys"]["trust-root-test-v1"]
            .as_str()
            .unwrap()
            .to_string();
        let v1_bundle = vectors["sequentialValidVectors"][0]["envelope"].clone();
        let mut tampered_v2 = vectors["sequentialValidVectors"][1]["envelope"].clone();
        tampered_v2["signature"] = serde_json::json!("f".repeat(128));

        let resp1 =
            serde_json::json!({ "success": true, "data": { "envelope": v1_bundle } }).to_string();
        let resp2 =
            serde_json::json!({ "success": true, "data": { "envelope": tampered_v2 } }).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for body in [resp1, resp2] {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let mut initial_anchors = std::collections::HashMap::new();
        initial_anchors.insert("trust-root-test-v1".to_string(), root1_pub);
        let trust_state = Mutex::new(TrustAnchorState::from_anchors(
            initial_anchors,
            HashSet::new(),
        ));
        let token = Arc::new(RwLock::new(Some("device-jwt".to_string())));
        let trust_syncer = Mutex::new(TrustBundleSyncer::new_with_tls(
            &org_a,
            format!("http://{addr}"),
            token.clone(),
            true,
        ));
        let policy_syncer = Mutex::new(PolicySyncer::new_with_tls(
            "dev-trust-1",
            &org_a,
            format!("http://{addr}"),
            token,
            true,
            PolicyTrustStore::default(),
        ));
        let ref_clock =
            TrustVerificationClock::Fixed(Utc.with_ymd_and_hms(2026, 12, 28, 15, 0, 0).unwrap());

        // 1st sync: valid v1 bundle populates PolicySyncer trust store and persists to disk
        let updated = sync_trust_bundle_and_refresh_store(
            &org_a,
            &cfg,
            &storage,
            &trust_state,
            &trust_syncer,
            &policy_syncer,
            ref_clock,
        )
        .await
        .expect("valid v1 bundle sync must succeed");
        assert!(updated);
        assert_eq!(trust_state.lock().await.active_bundle_version, 1);
        assert!(policy_syncer
            .lock()
            .await
            .trust_store_mut()
            .trusted_keys
            .contains_key("policy-signing-test-v1"));

        // 2nd sync: tampered v2 bundle MUST fail closed and preserve LKG v1 trust state!
        let err = sync_trust_bundle_and_refresh_store(
            &org_a,
            &cfg,
            &storage,
            &trust_state,
            &trust_syncer,
            &policy_syncer,
            ref_clock,
        )
        .await
        .expect_err("tampered v2 bundle must be rejected");
        assert!(matches!(err, PolicyError::InvalidSignature));
        assert_eq!(trust_state.lock().await.active_bundle_version, 1);
        assert!(policy_syncer
            .lock()
            .await
            .trust_store_mut()
            .trusted_keys
            .contains_key("policy-signing-test-v1"));

        let _ = server.await;
    }
}
