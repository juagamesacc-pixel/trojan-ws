use crate::client::ClientConfig;
use crate::protocol::trojan::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, CMD_CONNECT, TargetAddr};
use crate::stats::Stats;
use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tracing::debug;

const TCP_BUF_SIZE: usize = 32 * 1024;

pub type ClientWsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Open a Trojan-over-WebSocket CONNECT stream to the remote server.
/// Coalesces `initial_payload` with the Trojan header in the very first WS frame to save 1 RTT.
pub async fn open_connect(
    cfg: &ClientConfig,
    target: &TargetAddr,
    port: u16,
    initial_payload: &[u8],
) -> Result<ClientWsStream> {
    let mut req = cfg
        .ws_url
        .as_str()
        .into_client_request()
        .context("failed to build WebSocket client request")?;

    if let Ok(hv) = HeaderValue::from_str(&cfg.ws_host) {
        req.headers_mut().insert("Host", hv);
    }

    let (mut ws, _resp) = tokio::time::timeout(cfg.connect_timeout, connect_async(req))
        .await
        .context("upstream WebSocket connect timed out")?
        .context("upstream WebSocket connect failed")?;

    let mut frame = Vec::with_capacity(64 + initial_payload.len());
    frame.extend_from_slice(&cfg.password_hash_hex);
    frame.extend_from_slice(b"\r\n");
    frame.push(CMD_CONNECT);
    match target {
        TargetAddr::Ipv4(ip) => {
            frame.push(ATYP_IPV4);
            frame.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ipv6(ip) => {
            frame.push(ATYP_IPV6);
            frame.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(d) => {
            let b = d.as_bytes();
            frame.push(ATYP_DOMAIN);
            frame.push(b.len() as u8);
            frame.extend_from_slice(b);
        }
    }
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(initial_payload);

    ws.send(Message::Binary(Bytes::from(frame)))
        .await
        .context("failed to send Trojan CONNECT header")?;

    Ok(ws)
}

/// High-efficiency bidirectional relay between a local client TCP stream and the upstream Trojan WS stream.
pub async fn relay_tcp(
    local: TcpStream,
    ws: ClientWsStream,
    idle_timeout: Duration,
    stats: &Stats,
    target: &str,
) {
    let (mut tcp_rx, mut tcp_tx) = local.into_split();
    let (mut ws_tx, mut ws_rx) = ws.split();

    let mut up_buf = vec![0u8; TCP_BUF_SIZE];
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    let mut up_open = true;
    let mut down_open = true;

    while up_open || down_open {
        tokio::select! {
            res = tcp_rx.read(&mut up_buf), if up_open => {
                match res {
                    Ok(0) => {
                        up_open = false;
                        let _ = ws_tx.close().await;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let payload = Bytes::copy_from_slice(&up_buf[..n]);
                        if let Err(e) = ws_tx.send(Message::Binary(payload)).await {
                            stats.on_relay_error();
                            debug!(target = %target, error = %e, "client TCP->WS send error");
                            break;
                        }
                        stats.add_up(n as u64);
                    }
                    Err(e) => {
                        stats.on_relay_error();
                        debug!(target = %target, error = %e, "client TCP read error");
                        break;
                    }
                }
            }
            msg = ws_rx.next(), if down_open => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        if !data.is_empty() {
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            let len = data.len() as u64;
                            if let Err(e) = tcp_tx.write_all(&data).await {
                                debug!(target = %target, error = %e, "client WS->TCP write error");
                                break;
                            }
                            stats.add_down(len);
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        let data: Bytes = text.into();
                        if !data.is_empty() {
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            let len = data.len() as u64;
                            if let Err(e) = tcp_tx.write_all(&data).await {
                                debug!(target = %target, error = %e, "client WS->TCP write error");
                                break;
                            }
                            stats.add_down(len);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        down_open = false;
                        let _ = tcp_tx.shutdown().await;
                    }
                    Some(Ok(Message::Ping(_)))
                    | Some(Ok(Message::Pong(_)))
                    | Some(Ok(Message::Frame(_))) => continue,
                    Some(Err(e)) => {
                        stats.on_relay_error();
                        debug!(target = %target, error = %e, "client WS read error");
                        break;
                    }
                }
            }
            _ = &mut sleep => {
                debug!(target = %target, "client relay idle timeout");
                break;
            }
        }
    }

    let _ = tcp_tx.shutdown().await;
    let _ = ws_tx.close().await;
}
