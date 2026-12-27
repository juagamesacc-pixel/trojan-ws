use crate::config::AppConfig;
use crate::protocol::trojan::{encode_udp_packet, read_addr_and_port, TargetAddr, TrojanError, MAX_UDP_PAYLOAD};
use crate::protocol::ws_stream::WsBufferedReader;
use crate::server::handler::resolve_and_validate;
use crate::stats::Stats;
use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::SinkExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};

const TCP_BUF_SIZE: usize = 32 * 1024;

/// High-efficiency bidirectional relay between WebSocket binary frames and an outbound TCP stream.
pub async fn relay_tcp(
    mut ws_tx: SplitSink<WebSocketStream<TcpStream>, Message>,
    mut ws_rx: WsBufferedReader<TcpStream>,
    outbound: TcpStream,
    idle_timeout: Duration,
    stats: &Stats,
    client_ip: &str,
    target: &str,
) {
    let (mut tcp_rx, mut tcp_tx) = outbound.into_split();

    // Flush any initial payload that arrived coalesced with the Trojan header frame.
    if let Some(initial) = ws_rx.take_buffered() {
        let len = initial.len() as u64;
        if let Err(e) = tcp_tx.write_all(&initial).await {
            stats.on_relay_error();
            debug!(client = %client_ip, target = %target, error = %e, "initial TCP write failed");
            let _ = ws_tx.close().await;
            return;
        }
        stats.add_up(len);
    }

    let mut down_buf = vec![0u8; TCP_BUF_SIZE];
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    let mut up_open = true;
    let mut down_open = true;

    while up_open || down_open {
        tokio::select! {
            res = ws_rx.next_chunk(), if up_open => {
                match res {
                    Ok(Some(chunk)) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let len = chunk.len() as u64;
                        if let Err(e) = tcp_tx.write_all(&chunk).await {
                            stats.on_relay_error();
                            debug!(client = %client_ip, target = %target, error = %e, "WS->TCP write error");
                            break;
                        }
                        stats.add_up(len);
                    }
                    Ok(None) => {
                        up_open = false;
                        let _ = tcp_tx.shutdown().await;
                    }
                    Err(e) => {
                        debug!(client = %client_ip, target = %target, error = %e, "WS read error");
                        break;
                    }
                }
            }
            res = tcp_rx.read(&mut down_buf), if down_open => {
                match res {
                    Ok(0) => {
                        down_open = false;
                        let _ = ws_tx.close().await;
                    }
                    Ok(n) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let payload = Bytes::copy_from_slice(&down_buf[..n]);
                        if let Err(e) = ws_tx.send(Message::Binary(payload)).await {
                            debug!(client = %client_ip, target = %target, error = %e, "TCP->WS send error");
                            break;
                        }
                        stats.add_down(n as u64);
                    }
                    Err(e) => {
                        stats.on_relay_error();
                        debug!(client = %client_ip, target = %target, error = %e, "TCP read error");
                        break;
                    }
                }
            }
            _ = &mut sleep => {
                debug!(client = %client_ip, target = %target, "TCP relay idle timeout");
                break;
            }
        }
    }

    let _ = tcp_tx.shutdown().await;
    let _ = ws_tx.close().await;
}

/// Trojan UDP associate relay over WebSocket binary frames.
pub async fn relay_udp(
    mut ws_tx: SplitSink<WebSocketStream<TcpStream>, Message>,
    mut ws_rx: WsBufferedReader<TcpStream>,
    config: Arc<AppConfig>,
    stats: &Stats,
    client_ip: &str,
) {
    // Bind IPv4 ephemeral UDP socket (works everywhere including Colab/containers).
    let udp_v4 = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            stats.on_relay_error();
            warn!(client = %client_ip, error = %e, "failed to bind IPv4 UDP socket");
            let _ = ws_tx.close().await;
            return;
        }
    };

    let idle_timeout = config.idle_timeout;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    let mut recv_buf = vec![0u8; MAX_UDP_PAYLOAD + 64];
    let mut encode_buf = Vec::with_capacity(2048);
    let mut payload_buf = Vec::with_capacity(2048);

    loop {
        tokio::select! {
            pkt = read_udp_packet(&mut ws_rx, &mut payload_buf) => {
                match pkt {
                    Ok(Some((target, port, len))) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        let dest: SocketAddr = match resolve_and_validate(&target, port, &config).await {
                            Ok(addr) => addr,
                            Err(e) => {
                                debug!(client = %client_ip, target = %target, error = %e, "UDP target blocked/unresolved");
                                continue;
                            }
                        };
                        if dest.is_ipv6() {
                            debug!(client = %client_ip, dest = %dest, "IPv6 UDP egress skipped (IPv4-only relay socket)");
                            continue;
                        }
                        if let Err(e) = udp_v4.send_to(&payload_buf[..len], dest).await {
                            stats.on_relay_error();
                            debug!(client = %client_ip, dest = %dest, error = %e, "UDP send_to error");
                        } else {
                            stats.add_up(len as u64);
                        }
                    }
                    Ok(None) => {
                        break;
                    }
                    Err(e) => {
                        warn!(client = %client_ip, error = %e, "malformed Trojan UDP frame");
                        break;
                    }
                }
            }
            res = udp_v4.recv_from(&mut recv_buf) => {
                match res {
                    Ok((n, src)) => {
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        encode_buf.clear();
                        let target = match src.ip() {
                            IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
                            IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
                        };
                        if let Err(e) = encode_udp_packet(&mut encode_buf, &target, src.port(), &recv_buf[..n]) {
                            debug!(client = %client_ip, error = %e, "failed to encode UDP reply");
                            continue;
                        }
                        let msg = Message::Binary(Bytes::copy_from_slice(&encode_buf));
                        if let Err(e) = ws_tx.send(msg).await {
                            debug!(client = %client_ip, error = %e, "UDP->WS send error");
                            break;
                        }
                        stats.add_down(n as u64);
                    }
                    Err(e) => {
                        stats.on_relay_error();
                        debug!(client = %client_ip, error = %e, "UDP recv_from error");
                        break;
                    }
                }
            }
            _ = &mut sleep => {
                debug!(client = %client_ip, "UDP relay idle timeout");
                break;
            }
        }
    }

    let _ = ws_tx.close().await;
}

async fn read_udp_packet(
    reader: &mut WsBufferedReader<TcpStream>,
    payload_buf: &mut Vec<u8>,
) -> Result<Option<(TargetAddr, u16, usize)>, TrojanError> {
    let (addr, port) = match read_addr_and_port(reader).await {
        Ok(pair) => pair,
        Err(TrojanError::UnexpectedEof) => return Ok(None),
        Err(e) => return Err(e),
    };

    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > MAX_UDP_PAYLOAD {
        return Err(TrojanError::UdpPayloadTooLarge(len));
    }

    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(TrojanError::InvalidCrlf);
    }

    payload_buf.resize(len, 0);
    if len > 0 {
        reader.read_exact(&mut payload_buf[..len]).await?;
    }

    Ok(Some((addr, port, len)))
}
