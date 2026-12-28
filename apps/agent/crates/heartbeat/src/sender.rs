use std::sync::{Arc, Mutex, OnceLock};
use sysinfo::{Disks, System};
use thiserror::Error;
use tracing::debug;
use veyonix_network::{
    models::{HeartbeatMetrics, HeartbeatRequest, HeartbeatResponse, HeartbeatTrustPosture},
    ApiClient, NetworkError,
};

#[derive(Debug, Error)]
pub enum HeartbeatError {
    #[error("Network error: {0}")]
    Network(#[from] NetworkError),
}

static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();

fn get_system() -> &'static Mutex<System> {
    SYSTEM.get_or_init(|| Mutex::new(System::new()))
}

/// Collect lightweight CPU, memory, and disk telemetry off the async executor
/// (T0M7-PREFLIGHT-005: avoids full `refresh_all()` process/component enumeration on Tokio workers).
async fn collect_heartbeat_metrics() -> (HeartbeatMetrics, u64) {
    tokio::task::spawn_blocking(|| {
        let sys_mutex = get_system();
        let (cpu, mem_used, mem_total) = if let Ok(mut sys) = sys_mutex.lock() {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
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

        (
            HeartbeatMetrics {
                cpu_percent: cpu,
                memory_used_mb: mem_used,
                memory_total_mb: mem_total,
                disk_free_gb: disk_free,
            },
            System::uptime(),
        )
    })
    .await
    .unwrap_or((
        HeartbeatMetrics {
            cpu_percent: None,
            memory_used_mb: None,
            memory_total_mb: None,
            disk_free_gb: None,
        },
        0,
    ))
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
        self.send_ping_with_trust_posture(status, policy_hash, None)
            .await
    }

    pub async fn send_ping_with_trust_posture(
        &self,
        status: &str,
        policy_hash: Option<&str>,
        trust_posture: Option<HeartbeatTrustPosture>,
    ) -> Result<HeartbeatResponse, HeartbeatError> {
        let (metrics, uptime_secs) = collect_heartbeat_metrics().await;

        let body = HeartbeatRequest {
            agent_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            policy_hash: policy_hash.map(str::to_string),
            status: Some(status.to_string()),
            uptime_secs: Some(uptime_secs),
            metrics: Some(metrics),
            trust_posture,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collects_heartbeat_metrics_via_blocking_pool() {
        let (metrics, _uptime) = collect_heartbeat_metrics().await;
        assert!(metrics.memory_total_mb.unwrap_or(0.0) > 0.0);
        assert!(metrics.disk_free_gb.unwrap_or(-1.0) >= 0.0);
    }
}
