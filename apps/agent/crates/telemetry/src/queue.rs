use std::sync::Arc;
use tracing::warn;
use veyonix_storage::{namespaces, StorageEngine, StorageError};

use crate::error::TelemetryError;
use crate::models::TelemetryEvent;

const DEFAULT_MAX_QUEUE_SIZE: usize = 10_000;

pub struct TelemetryQueue {
    storage: Arc<StorageEngine>,
    max_queue_size: usize,
}

impl TelemetryQueue {
    pub fn new(storage: Arc<StorageEngine>) -> Self {
        Self::new_bounded(storage, DEFAULT_MAX_QUEUE_SIZE)
    }

    /// Construct a queue enforcing an upper bound on stored WAL events (T0K-RUST-010).
    pub fn new_bounded(storage: Arc<StorageEngine>, max_queue_size: usize) -> Self {
        Self {
            storage,
            max_queue_size: max_queue_size.max(100),
        }
    }

    pub fn push(&self, event: &TelemetryEvent) -> Result<(), TelemetryError> {
        // Enforce bounded disk WAL size: evict oldest keys when at capacity (T0K-RUST-010)
        let current_len = self.storage.count_keys(namespaces::TELEMETRY_QUEUE)?;
        if current_len >= self.max_queue_size {
            let overflow = (current_len - self.max_queue_size) + 1;
            let oldest = self
                .storage
                .scan_keys_bounded(namespaces::TELEMETRY_QUEUE, overflow)?;
            for old_key in oldest {
                let _ = self.storage.delete(namespaces::TELEMETRY_QUEUE, &old_key);
            }
            warn!(
                evicted = overflow,
                max_queue_size = self.max_queue_size,
                "Telemetry WAL at capacity — evicted oldest buffered event(s)"
            );
        }

        let data = serde_json::to_vec(event)?;
        self.storage
            .set(namespaces::TELEMETRY_QUEUE, &event.id, &data)?;
        Ok(())
    }

    /// Peek up to `max_items` queued telemetry events WITHOUT deleting them.
    /// Callers MUST invoke [`Self::ack_batch`] only after the control plane returns HTTP 200 ACK.
    /// Corrupt/undecryptable WAL entries are automatically quarantined (deleted) so a single bad
    /// record can never permanently wedge telemetry delivery (T0K-RUST-010).
    pub fn peek_batch(
        &self,
        max_items: usize,
    ) -> Result<Vec<(String, TelemetryEvent)>, TelemetryError> {
        let mut events = Vec::with_capacity(max_items);
        // Scan up to 2x max_items in case some leading entries are corrupt and quarantined
        let keys = self.storage.scan_keys_bounded(
            namespaces::TELEMETRY_QUEUE,
            max_items.saturating_mul(2).max(1),
        )?;

        for key in keys {
            if events.len() >= max_items {
                break;
            }
            match self.storage.get(namespaces::TELEMETRY_QUEUE, &key) {
                Ok(Some(data)) => {
                    if let Ok(event) = serde_json::from_slice::<TelemetryEvent>(&data) {
                        events.push((key, event));
                    } else {
                        warn!(key = %key, "Quarantining corrupt JSON telemetry WAL entry");
                        let _ = self.storage.delete(namespaces::TELEMETRY_QUEUE, &key);
                    }
                }
                Ok(None) => {}
                Err(StorageError::Decryption(_) | StorageError::CiphertextTooShort) => {
                    warn!(key = %key, "Quarantining undecryptable/corrupt telemetry WAL entry");
                    let _ = self.storage.delete(namespaces::TELEMETRY_QUEUE, &key);
                }
                Err(other) => return Err(TelemetryError::Storage(other)),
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
        Ok(self.storage.count_keys(namespaces::TELEMETRY_QUEUE)?)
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

    #[test]
    fn quarantines_corrupt_ciphertext_without_wedging_queue() {
        let dir = std::env::temp_dir().join(format!("veyonix_tcorrupt_{}", uuid::Uuid::new_v4()));
        let storage = Arc::new(StorageEngine::open(&dir, [9u8; 32]).unwrap());
        let queue = TelemetryQueue::new(storage.clone());

        // Inject corrupt ciphertext directly into sled WAL
        storage
            .set_raw_corrupt_for_test(namespaces::TELEMETRY_QUEUE, "0000-corrupt-entry", b"BAD")
            .unwrap();
        let valid = TelemetryEvent::new(TelemetryType::Cpu, json!({ "usage_percent": 42.0 }));
        queue.push(&valid).unwrap();

        let peeked = queue.peek_batch(10).unwrap();
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].1.id, valid.id);
        // Corrupt entry must have been removed so only the valid event remains
        assert_eq!(queue.len().unwrap(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
