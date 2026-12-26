use chrono::{DateTime, Utc};
use std::sync::Arc;
use tracing::{info, warn};
use uuid::Uuid;
use veyonix_network::{
    models::{ActivityEventItem, HostMetricItem, TelemetryBatchRequest},
    ApiClient,
};

use crate::error::TelemetryError;
use crate::models::TelemetryType;
use crate::queue::TelemetryQueue;

const DEFAULT_FLUSH_BATCH_SIZE: usize = 100;

#[derive(Clone)]
pub struct TelemetryFlusher {
    queue: Arc<TelemetryQueue>,
    api: Arc<ApiClient>,
    flush_lock: Arc<tokio::sync::Mutex<()>>,
}

impl TelemetryFlusher {
    pub fn new(queue: Arc<TelemetryQueue>, api: Arc<ApiClient>) -> Self {
        Self {
            queue,
            api,
            flush_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Durable ACK-gated flush serialized by an async mutex so periodic ticks and
    /// C2 `SYNC_TELEMETRY` commands cannot send overlapping duplicate batches (T0K-RUST-010).
    pub async fn flush(&self) -> Result<usize, TelemetryError> {
        let _flush_guard = self.flush_lock.lock().await;
        let peeked = self.queue.peek_batch(DEFAULT_FLUSH_BATCH_SIZE)?;
        if peeked.is_empty() {
            return Ok(0);
        }

        let mut keys = Vec::with_capacity(peeked.len());
        let mut host_metrics = Vec::new();
        let mut activity_events = Vec::new();

        for (key, ev) in peeked {
            keys.push(key);
            let occurred_at = DateTime::<Utc>::from_timestamp_millis(ev.timestamp_ms)
                .unwrap_or_else(Utc::now)
                .to_rfc3339();

            match ev.event_type {
                TelemetryType::Cpu | TelemetryType::Memory | TelemetryType::Disk => {
                    host_metrics.push(HostMetricItem {
                        event_id: ev.id,
                        occurred_at,
                        cpu_percent: ev.payload.get("usage_percent").and_then(|v| v.as_f64()),
                        memory_used_mb: ev.payload.get("used_mb").and_then(|v| v.as_f64()),
                        memory_total_mb: ev.payload.get("total_mb").and_then(|v| v.as_f64()),
                        disk_free_gb: ev.payload.get("free_gb").and_then(|v| v.as_f64()),
                        payload: Some(ev.payload),
                    });
                }
                _ => {
                    activity_events.push(ActivityEventItem {
                        event_id: ev.id,
                        occurred_at,
                        event_type: format!("{:?}", ev.event_type).to_uppercase(),
                        action: "OBSERVED".to_string(),
                        target: None,
                        payload: Some(ev.payload),
                    });
                }
            }
        }

        let batch = TelemetryBatchRequest {
            batch_id: Uuid::new_v4().to_string(),
            host_metrics,
            activity_events,
        };

        match self.api.send_telemetry_batch(&batch).await {
            Ok(ack) => {
                self.queue.ack_batch(&keys)?;
                info!(
                    batch_id = %ack.batch_id,
                    accepted = ack.accepted_count,
                    duplicates = ack.duplicate_count,
                    "Flushed and acknowledged telemetry batch"
                );
                Ok(keys.len())
            }
            Err(err) => {
                warn!(
                    error = %err,
                    buffered = keys.len(),
                    "Telemetry batch delivery failed — retaining events in encrypted WAL for retry"
                );
                Err(TelemetryError::Network(err))
            }
        }
    }
}
