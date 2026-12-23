use std::sync::{Arc, Mutex, OnceLock};
use sysinfo::{Disks, System};
use thiserror::Error;
use tracing::debug;
use veyonix_network::{
    models::{HeartbeatMetrics, HeartbeatRequest, HeartbeatResponse},
    ApiClient, NetworkError,
};

#[derive(Debug, Error)]
pub enum HeartbeatError {
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),
}

static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();

fn get_system() -> &'static Mutex<System> {
    SYSTEM.get_or_init(|| Mutex::new(System::new_all()))
}

#[derive(Clone)]
pub struct HeartbeatSender {
    api: Arc<ApiClient>,
    device_id: String,
}

impl HeartbeatSender {
    pub fn new(api: Arc<ApiClient>, device_id: String) -> Self {
        Self { api, device_id }
    }

    pub async fn send_ping(
        &self,
        status: &str,
        policy_hash: Option<&str>,
    ) -> Result<HeartbeatResponse, HeartbeatError> {
        let sys_mutex = get_system();
        let (cpu, mem_used, mem_total) = if let Ok(mut sys) = sys_mutex.lock() {
            sys.refresh_all();
            let cpu = Some(sys.global_cpu_usage());
            let mem_used = Some((sys.used_memory() as f64) / 1024.0 / 1024.0);
            let mem_total = Some((sys.total_memory() as f64) / 1024.0 / 1024.0);
            (cpu, mem_used, mem_total)
        } else {
            (None, None, None)
        };

        let disks = Disks::new_with_refreshed_list();
        let free_bytes: u64 = disks.iter().map(|d| d.available_space()).sum();
        let disk_free = Some((free_bytes as f64) / 1024.0 / 1024.0 / 1024.0);

        let body = HeartbeatRequest {
            agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            policy_hash: policy_hash.map(str::to_string),
            status: Some(status.to_string()),
            uptime_secs: Some(System::uptime()),
            metrics: Some(HeartbeatMetrics {
                cpu_percent: cpu,
                memory_used_mb: mem_used,
                memory_total_mb: mem_total,
                disk_free_gb: disk_free,
            }),
        };

        let resp = self.api.heartbeat(&body).await?;
        debug!(
            device_id = %self.device_id,
            has_pending_commands = resp.has_pending_commands,
            "Heartbeat sent successfully with real system stats"
        );
        Ok(resp)
    }
}
