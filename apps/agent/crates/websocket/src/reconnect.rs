use std::future::Future;
use std::sync::Arc;

use tokio::{
    sync::{broadcast, mpsc, RwLock},
    time,
};
use tracing::{error, info, warn};

use crate::{
    connection::{connect_and_run_duplex, WsConnOutcome},
    error::WsError,
    message::WireMessage,
};

fn add_bounded_jitter_ms(delay_ms: u64, max_delay_ms: u64, attempt: u32) -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let jitter_span = (delay_ms / 4).max(1);
    let jitter = (nanos ^ (u64::from(attempt).wrapping_mul(0x9E37_79B9))) % jitter_span;
    delay_ms.saturating_add(jitter).min(max_delay_ms)
}

/// Parameters controlling the exponential back-off strategy used when
/// reconnecting after a dropped WebSocket connection.
#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    pub backoff_factor: f64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            base_delay_ms: 1_000,
            max_delay_ms: 30_000,
            backoff_factor: 2.0,
        }
    }
}

/// Reason why [`run_with_reconnect_duplex`] exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsExitReason {
    Shutdown,
    Revoked(String),
}

/// Resilient bidirectional WebSocket loop with dynamic JWT token reads,
/// automatic re-authentication trigger on `4401`/HTTP `401`, and permanent
/// termination on device revocation (`4403`/HTTP `403`/`session.revoke`).
pub async fn run_with_reconnect_duplex<F, Fut>(
    url: String,
    token_store: Arc<RwLock<Option<String>>>,
    inbound_tx: mpsc::Sender<WireMessage>,
    mut outbound_rx: mpsc::Receiver<WireMessage>,
    mut shutdown_rx: broadcast::Receiver<()>,
    policy: ReconnectPolicy,
    refresh_token: F,
) -> WsExitReason
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    let mut delay_ms = policy.base_delay_ms;
    let mut attempt: u32 = 0;

    loop {
        if attempt > 0 {
            let sleep_ms = add_bounded_jitter_ms(delay_ms, policy.max_delay_ms, attempt);
            warn!(
                attempt = attempt,
                delay_ms = sleep_ms,
                url = %url,
                "WebSocket disconnected — reconnecting after delay"
            );
            tokio::select! {
                _ = shutdown_rx.recv() => return WsExitReason::Shutdown,
                _ = time::sleep(time::Duration::from_millis(sleep_ms)) => {}
            }
        }

        // Honor shutdown signaled prior to connect attempt (T0K-RUST-006)
        if !matches!(
            shutdown_rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ) {
            return WsExitReason::Shutdown;
        }

        let current_token = {
            let guard = token_store.read().await;
            guard.clone()
        };

        let token = match current_token {
            Some(t) if !t.is_empty() => t,
            _ => match refresh_token().await {
                Ok(fresh) => fresh,
                Err(e) => {
                    warn!(error = %e, "Failed to acquire fresh token before WS connect");
                    attempt += 1;
                    delay_ms =
                        ((delay_ms as f64 * policy.backoff_factor) as u64).min(policy.max_delay_ms);
                    continue;
                }
            },
        };

        attempt += 1;
        info!(attempt = attempt, url = %url, "starting WebSocket connection attempt");

        match connect_and_run_duplex(
            &url,
            &token,
            inbound_tx.clone(),
            &mut outbound_rx,
            &mut shutdown_rx,
        )
        .await
        {
            Ok(WsConnOutcome::Shutdown) => {
                // T0K-RUST-006: Return immediately on shutdown (no lost broadcast signal)
                return WsExitReason::Shutdown;
            }
            Ok(WsConnOutcome::ServerClosed) => {
                if !matches!(
                    shutdown_rx.try_recv(),
                    Err(broadcast::error::TryRecvError::Empty)
                ) {
                    return WsExitReason::Shutdown;
                }
                info!(url = %url, "WebSocket connection closed cleanly by server; will reconnect");
                delay_ms = policy.base_delay_ms;
            }
            Err(WsError::Revoked(reason)) => {
                error!(
                    url = %url,
                    reason = %reason,
                    "Device revoked by control plane — stopping WebSocket reconnect loop permanently"
                );
                return WsExitReason::Revoked(reason);
            }
            Err(WsError::Unauthorized(reason)) => {
                warn!(
                    url = %url,
                    reason = %reason,
                    "WebSocket rejected token (4401/401) — refreshing Ed25519 device JWT"
                );
                if let Err(err) = refresh_token().await {
                    warn!(error = %err, "Token refresh after WS 4401 failed");
                    delay_ms =
                        ((delay_ms as f64 * policy.backoff_factor) as u64).min(policy.max_delay_ms);
                } else {
                    delay_ms = policy.base_delay_ms;
                }
            }
            Err(e) => {
                warn!(error = %e, attempt = attempt, "WebSocket connection failed");
                delay_ms =
                    ((delay_ms as f64 * policy.backoff_factor) as u64).min(policy.max_delay_ms);
            }
        }
    }
}

/// Legacy reconnect loop retained for compatibility.
pub async fn run_with_reconnect(
    url: String,
    token: String,
    tx: mpsc::Sender<WireMessage>,
    policy: ReconnectPolicy,
) {
    let token_store = Arc::new(RwLock::new(Some(token.clone())));
    let (_out_tx, out_rx) = mpsc::channel::<WireMessage>(1);
    let (_shut_tx, shut_rx) = broadcast::channel::<()>(1);
    let _ = run_with_reconnect_duplex(url, token_store, tx, out_rx, shut_rx, policy, || {
        let tok = token.clone();
        async move { Ok(tok) }
    })
    .await;
}
