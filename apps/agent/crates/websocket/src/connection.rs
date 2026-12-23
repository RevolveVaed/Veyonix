use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{error::Error as TungsteniteError, Message},
};
use tracing::{debug, error, info, warn};

use crate::{
    error::WsError,
    message::{MsgType, WireMessage},
};

/// Maximum allowed clock skew between inbound frame timestamp and local clock (ms).
const MAX_TIMESTAMP_SKEW_MS: i64 = 60_000;

/// Custom WebSocket application close codes matching `/ws/v1/agent`.
pub const CLOSE_CODE_UNAUTHORIZED: u16 = 4401;
pub const CLOSE_CODE_REVOKED: u16 = 4403;

/// A configured WebSocket connection descriptor (url + auth token).
pub struct WsConnection {
    pub url: String,
    pub token: String,
}

impl WsConnection {
    pub fn new(url: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            token: token.into(),
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_millis() as i64
}

/// Connects to `url` with a Bearer JWT and runs a bidirectional frame loop:
/// - Streams validated inbound [`WireMessage`]s into `inbound_tx`.
/// - Drains outbound [`WireMessage`]s from `outbound_rx` and writes them onto the socket.
/// - Automatically answers WS control pings and application-level `ping` frames with `pong`.
/// - Classifies HTTP 401 / close 4401 as [`WsError::Unauthorized`] and HTTP 403 / close 4403 /
///   `session.revoke` as [`WsError::Revoked`].
pub async fn connect_and_run_duplex(
    url: &str,
    token: &str,
    inbound_tx: mpsc::Sender<WireMessage>,
    outbound_rx: &mut mpsc::Receiver<WireMessage>,
    shutdown_rx: &mut broadcast::Receiver<()>,
) -> Result<(), WsError> {
    let request = {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut req = url
            .into_client_request()
            .map_err(|e| WsError::Connect(e.to_string()))?;
        req.headers_mut().insert(
            "Authorization",
            format!("Bearer {token}").parse().map_err(
                |e: tokio_tungstenite::tungstenite::http::header::InvalidHeaderValue| {
                    WsError::Connect(e.to_string())
                },
            )?,
        );
        req
    };

    info!(url = %url, "connecting to WebSocket endpoint");

    let (ws_stream, _response) = connect_async(request).await.map_err(|err| match err {
        TungsteniteError::Http(resp) if resp.status().as_u16() == 401 => {
            WsError::Unauthorized("HTTP 401 during WebSocket handshake".to_string())
        }
        TungsteniteError::Http(resp) if resp.status().as_u16() == 403 => {
            WsError::Revoked("HTTP 403 during WebSocket handshake".to_string())
        }
        other => WsError::Connect(other.to_string()),
    })?;

    info!(url = %url, "WebSocket connection established");

    let (mut write, mut read) = ws_stream.split();

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                info!(url = %url, "closing WebSocket on shutdown signal");
                let _ = write.send(Message::Close(None)).await;
                return Ok(());
            }
            maybe_out = outbound_rx.recv() => {
                match maybe_out {
                    Some(frame) => {
                        let serialized = serde_json::to_string(&frame)
                            .map_err(|e| WsError::Parse(e.to_string()))?;
                        write
                            .send(Message::Text(serialized))
                            .await
                            .map_err(|e| WsError::Send(e.to_string()))?;
                    }
                    None => {
                        let _ = write.send(Message::Close(None)).await;
                        return Ok(());
                    }
                }
            }
            maybe_in = read.next() => {
                match maybe_in {
                    Some(Ok(Message::Text(text))) => {
                        debug!(raw = %text, "received text frame");

                        let wire_msg: WireMessage = match serde_json::from_str(&text) {
                            Ok(m) => m,
                            Err(e) => {
                                warn!(error = %e, "failed to deserialize WireMessage; dropping frame");
                                continue;
                            }
                        };

                        let skew = (now_ms() - wire_msg.timestamp_ms).abs();
                        if skew > MAX_TIMESTAMP_SKEW_MS {
                            warn!(
                                msg_id = %wire_msg.id,
                                skew_ms = skew,
                                "dropping WebSocket frame exceeding replay skew window"
                            );
                            continue;
                        }

                        if wire_msg.msg_type == MsgType::Ping {
                            let pong = WireMessage::pong();
                            if let Ok(serialized) = serde_json::to_string(&pong) {
                                let _ = write.send(Message::Text(serialized)).await;
                            }
                            continue;
                        }

                        let is_revoke = wire_msg.msg_type == MsgType::SessionRevoke;
                        let revoke_reason = wire_msg
                            .payload
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("session.revoke")
                            .to_string();

                        if let Err(e) = inbound_tx.send(wire_msg).await {
                            error!(error = %e, "inbound WebSocket channel closed");
                            return Err(WsError::Send(e.to_string()));
                        }

                        if is_revoke {
                            let _ = write.send(Message::Close(None)).await;
                            return Err(WsError::Revoked(revoke_reason));
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        let _ = write.send(Message::Pong(data)).await;
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
                    Some(Ok(Message::Binary(_))) => {
                        warn!("ignoring unexpected binary WebSocket frame");
                    }
                    Some(Ok(Message::Close(frame))) => {
                        if let Some(cf) = frame {
                            let code: u16 = cf.code.into();
                            let reason = cf.reason.to_string();
                            info!(code = code, reason = %reason, "WebSocket closed by server");
                            if code == CLOSE_CODE_REVOKED {
                                return Err(WsError::Revoked(reason));
                            }
                            if code == CLOSE_CODE_UNAUTHORIZED {
                                return Err(WsError::Unauthorized(reason));
                            }
                        }
                        return Ok(());
                    }
                    Some(Err(e)) => {
                        return Err(WsError::Connect(e.to_string()));
                    }
                    None => {
                        return Err(WsError::Closed);
                    }
                }
            }
        }
    }
}

/// Legacy read-only convenience wrapper retained for compatibility with simple callers.
pub async fn connect_and_run(
    url: &str,
    token: &str,
    tx: mpsc::Sender<WireMessage>,
) -> Result<(), WsError> {
    let (_out_tx, mut out_rx) = mpsc::channel::<WireMessage>(1);
    let (_shut_tx, mut shut_rx) = broadcast::channel::<()>(1);
    connect_and_run_duplex(url, token, tx, &mut out_rx, &mut shut_rx).await
}
