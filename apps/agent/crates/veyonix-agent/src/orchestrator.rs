use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, RwLock};
use tracing::{error, info, warn};

use veyonix_commands::dispatch;
use veyonix_config::AgentConfig;
use veyonix_crypto::DeviceIdentity;
use veyonix_enforcement::{EnforcementEngine, PolicyRule};
use veyonix_heartbeat::sender::HeartbeatSender;
use veyonix_network::ApiClient;
use veyonix_policy::{PolicyStore, PolicySyncOutcome, PolicySyncer};
use veyonix_storage::{namespaces, StorageEngine};
use veyonix_telemetry::{SystemCollector, TelemetryFlusher, TelemetryQueue};
use veyonix_websocket::{run_with_reconnect, MsgType, ReconnectPolicy, WireMessage};

#[derive(Serialize, Deserialize)]
struct DeviceCredentials {
    device_id: String,
    organization_id: String,
    identity: DeviceIdentity,
}

/// Orchestrates the full lifecycle of the Veyonix endpoint agent using Ed25519
/// identity, config-driven intervals, encrypted storage, and ACK-gated telemetry.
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
        let creds = self.ensure_enrollment_and_auth().await?;
        info!(
            device_id = %creds.device_id,
            org_id = %creds.organization_id,
            key_fingerprint = %creds.identity.key_fingerprint,
            "Agent authenticated via Ed25519 challenge-response"
        );

        // 2. Policy Synchronization Setup
        let token_lock = Arc::new(RwLock::new(self.get_cached_token().await));
        let mut policy_syncer = PolicySyncer::new(
            &creds.device_id,
            &self.config.server.base_url,
            token_lock.clone(),
        );

        // 3. Initial Policy Sync and Application
        info!("Performing initial policy synchronization...");
        self.sync_and_apply_policy(&creds.device_id, &mut policy_syncer)
            .await?;

        // 4. WebSocket Client Connection Loop
        let ws_api_url = self.config.server.ws_url.clone();
        let ws_token = self.get_cached_token().await.unwrap_or_default();
        let (ws_tx, mut ws_rx) = mpsc::channel::<WireMessage>(100);

        tokio::spawn(async move {
            info!(ws_url = %ws_api_url, "Starting background WebSocket task...");
            run_with_reconnect(ws_api_url, ws_token, ws_tx, ReconnectPolicy::default()).await;
        });

        // 5. WebSocket Event & Command Pump
        let device_id_clone = creds.device_id.clone();
        let store_clone = self.policy_store.clone();
        let engine_clone = self.engine.clone();
        let config_url_clone = self.config.server.base_url.clone();
        let token_lock_clone = token_lock.clone();

        tokio::spawn(async move {
            let mut syncer = PolicySyncer::new(&device_id_clone, &config_url_clone, token_lock_clone);

            while let Some(msg) = ws_rx.recv().await {
                info!(msg_id = %msg.id, msg_type = ?msg.msg_type, "Received WebSocket message");

                match msg.msg_type {
                    MsgType::PolicyInvalidated => {
                        let mut store_guard = store_clone.write().await;
                        match syncer.check_and_sync(&mut store_guard).await {
                            Ok(PolicySyncOutcome::Updated { new_hash }) => {
                                info!(hash = %new_hash, "Policy updated via WebSocket invalidation");
                                if let Some(policy) = store_guard.current() {
                                    let rules = map_policy_to_rules(policy);
                                    engine_clone
                                        .apply_policy(&rules, &device_id_clone, policy.version)
                                        .await;
                                }
                            }
                            Ok(PolicySyncOutcome::UpToDate) => info!("Policy already up to date"),
                            Ok(PolicySyncOutcome::Error(e)) => {
                                error!(error = ?e, "Policy sync reported error")
                            }
                            Err(e) => error!(error = %e, "Failed to sync policy"),
                        }
                    }
                    MsgType::Command => {
                        if let Ok(cmd) =
                            serde_json::from_value::<veyonix_commands::Command>(msg.payload)
                        {
                            let result = dispatch(cmd).await;
                            info!(outcome = ?result, "Command execution outcome");
                        }
                    }
                    _ => {}
                }
            }
        });

        // 6. Config-Driven Background Loops (no hardcoded cron schedules!)
        let telemetry_queue = Arc::new(TelemetryQueue::new(self.storage.clone()));
        let telemetry_flusher =
            TelemetryFlusher::new(telemetry_queue.clone(), self.api_client.clone());
        let heartbeat_sender = HeartbeatSender::new(self.api_client.clone(), creds.device_id.clone());

        let mut heartbeat_ticker =
            tokio::time::interval(Duration::from_secs(self.config.heartbeat.interval_secs));
        let mut collect_ticker =
            tokio::time::interval(Duration::from_secs(self.config.telemetry.collect_interval_secs));
        let mut flush_ticker =
            tokio::time::interval(Duration::from_secs(self.config.telemetry.flush_interval_secs));

        info!(
            heartbeat_secs = self.config.heartbeat.interval_secs,
            collect_secs = self.config.telemetry.collect_interval_secs,
            flush_secs = self.config.telemetry.flush_interval_secs,
            "Starting config-driven background loops"
        );

        loop {
            tokio::select! {
                _ = shutdown_rx.recv() => {
                    info!("Orchestrator shutting down cleanly...");
                    break;
                }
                _ = heartbeat_ticker.tick() => {
                    let hash = {
                        let guard = self.policy_store.read().await;
                        guard.current_hash().map(|h| h.to_string())
                    };
                    if let Err(e) = heartbeat_sender.send_ping("ONLINE", hash.as_deref()).await {
                        warn!(error = %e, "Heartbeat ping failed");
                    }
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

    async fn ensure_enrollment_and_auth(&self) -> Result<DeviceCredentials> {
        if let Some(creds) = self
            .storage
            .get_json::<DeviceCredentials>(namespaces::IDENTITY, "credentials_ed25519")?
        {
            let token = self.authenticate(&creds).await?;
            self.api_client.set_token(token);
            Ok(creds)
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
            info!(
                device_id = %creds.device_id,
                key_fingerprint = %creds.identity.key_fingerprint,
                "Device enrolled with Ed25519 identity"
            );

            let token = self.authenticate(&creds).await?;
            self.api_client.set_token(token);
            Ok(creds)
        }
    }

    /// Zero-trust Ed25519 challenge-response authentication (no shared secrets).
    async fn authenticate(&self, creds: &DeviceCredentials) -> Result<String> {
        info!(device_id = %creds.device_id, "Requesting Ed25519 auth challenge...");
        let challenge = self
            .api_client
            .auth_challenge(&creds.device_id)
            .await
            .context("auth challenge request failed")?;

        let signature = creds
            .identity
            .sign_auth_challenge(&creds.device_id, &challenge.challenge_id, &challenge.nonce)
            .context("failed to sign Ed25519 auth challenge")?;

        let response = self
            .api_client
            .auth_verify(&creds.device_id, &challenge.challenge_id, &signature)
            .await
            .context("Ed25519 auth verification failed")?;

        self.storage
            .set(namespaces::IDENTITY, "token", response.access_token.as_bytes())?;
        Ok(response.access_token)
    }

    async fn get_cached_token(&self) -> Option<String> {
        self.storage
            .get(namespaces::IDENTITY, "token")
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    }

    async fn sync_and_apply_policy(&self, device_id: &str, syncer: &mut PolicySyncer) -> Result<()> {
        let mut store_guard = self.policy_store.write().await;
        match syncer.check_and_sync(&mut store_guard).await {
            Ok(PolicySyncOutcome::Updated { new_hash }) => {
                info!(hash = %new_hash, "New policy compiled");
                if let Some(policy) = store_guard.current() {
                    let rules = map_policy_to_rules(policy);
                    self.engine.apply_policy(&rules, device_id, policy.version).await;
                }
            }
            Ok(PolicySyncOutcome::UpToDate) => {
                info!("Policy is up-to-date");
                if let Some(policy) = store_guard.current() {
                    let rules = map_policy_to_rules(policy);
                    self.engine.apply_policy(&rules, device_id, policy.version).await;
                }
            }
            Ok(PolicySyncOutcome::Error(e)) => {
                warn!(error = ?e, "Policy sync reported error — retaining cached enforcement");
            }
            Err(e) => {
                warn!(error = %e, "Initial policy sync failed — retaining cached enforcement");
            }
        }
        Ok(())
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
