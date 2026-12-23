use std::sync::Arc;
use veyonix_storage::{namespaces, StorageEngine};

use crate::error::TelemetryError;
use crate::models::TelemetryEvent;

pub struct TelemetryQueue {
    storage: Arc<StorageEngine>,
}

impl TelemetryQueue {
    pub fn new(storage: Arc<StorageEngine>) -> Self {
        Self { storage }
    }

    pub fn push(&self, event: &TelemetryEvent) -> Result<(), TelemetryError> {
        let data = serde_json::to_vec(event)?;
        self.storage
            .set(namespaces::TELEMETRY_QUEUE, &event.id, &data)?;
        Ok(())
    }

    /// Peek up to `max_items` queued telemetry events WITHOUT deleting them.
    /// Callers MUST invoke [`Self::ack_batch`] only after the control plane returns HTTP 200 ACK.
    pub fn peek_batch(
        &self,
        max_items: usize,
    ) -> Result<Vec<(String, TelemetryEvent)>, TelemetryError> {
        let mut events = Vec::new();
        let keys = self.storage.scan_keys(namespaces::TELEMETRY_QUEUE)?;

        for key in keys.into_iter().take(max_items) {
            if let Some(data) = self.storage.get(namespaces::TELEMETRY_QUEUE, &key)? {
                if let Ok(event) = serde_json::from_slice::<TelemetryEvent>(&data) {
                    events.push((key, event));
                } else {
                    // Discard corrupt unreadable entries so queue never stalls
                    let _ = self.storage.delete(namespaces::TELEMETRY_QUEUE, &key);
                }
            }
        }

        Ok(events)
    }

    /// Delete previously peeked event keys AFTER receiving control-plane HTTP 200 ACK.
    pub fn ack_batch(&self, keys: &[String]) -> Result<(), TelemetryError> {
        for key in keys {
            self.storage.delete(namespaces::TELEMETRY_QUEUE, key)?;
        }
        Ok(())
    }

    pub fn pop_batch(&self, max_items: usize) -> Result<Vec<TelemetryEvent>, TelemetryError> {
        let peeked = self.peek_batch(max_items)?;
        let keys: Vec<String> = peeked.iter().map(|(k, _)| k.clone()).collect();
        self.ack_batch(&keys)?;
        Ok(peeked.into_iter().map(|(_, ev)| ev).collect())
    }

    pub fn len(&self) -> Result<usize, TelemetryError> {
        let keys = self.storage.scan_keys(namespaces::TELEMETRY_QUEUE)?;
        Ok(keys.len())
    }

    pub fn is_empty(&self) -> Result<bool, TelemetryError> {
        Ok(self.len()? == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TelemetryType;
    use serde_json::json;

    #[test]
    fn peek_preserves_events_until_ack_batch() {
        let dir = std::env::temp_dir().join(format!("veyonix_tqueue_{}", uuid::Uuid::new_v4()));
        let storage = Arc::new(StorageEngine::open(&dir, [7u8; 32]).unwrap());
        let queue = TelemetryQueue::new(storage);

        let ev1 = TelemetryEvent::new(TelemetryType::Cpu, json!({ "usage_percent": 15.0 }));
        let ev2 = TelemetryEvent::new(TelemetryType::Memory, json!({ "used_mb": 2048.0 }));
        queue.push(&ev1).unwrap();
        queue.push(&ev2).unwrap();
        assert_eq!(queue.len().unwrap(), 2);

        // Peek must NOT delete from encrypted storage
        let peeked = queue.peek_batch(10).unwrap();
        assert_eq!(peeked.len(), 2);
        assert_eq!(queue.len().unwrap(), 2);

        // Ack deletes only acknowledged keys
        let keys: Vec<String> = peeked.iter().map(|(k, _)| k.clone()).collect();
        queue.ack_batch(&keys).unwrap();
        assert_eq!(queue.len().unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
