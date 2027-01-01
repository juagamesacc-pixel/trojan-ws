use crate::config::AppConfig;
use crate::protocol::trojan::{read_trojan_request, Command, TargetAddr, TrojanError};
use crate::protocol::ws_stream::WsBufferedReader;
use crate::server::relay;
use crate::stats::Stats;
use crate::warp;
use futures_util::{SinkExt, StreamExt};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{lookup_host, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};

pub async fn handle_ws(
    ws_stream: WebSocketStream<TcpStream>,
    client_ip: String,
    config: Arc<AppConfig>,
    stats: Arc<Stats>,
) {
    let (mut ws_tx, ws_rx) = ws_stream.split();
    let mut reader = WsBufferedReader::new(ws_rx);

    let req = match tokio::time::timeout(
        config.connect_timeout,
        read_trojan_request(&mut reader, &config.password_hash_hex),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(TrojanError::AuthFailed)) => {
            stats.on_auth_failure();
            warn!(client = %client_ip, "trojan authentication failed");
            let _ = ws_tx.close().await;
            return;
        }
        Ok(Err(TrojanError::UnexpectedEof)) => {
            debug!(client = %client_ip, "client disconnected before sending trojan header");
            return;
        }
        Ok(Err(e)) => {
            warn!(client = %client_ip, error = %e, "invalid trojan request header");
            let _ = ws_tx.close().await;
            return;
        }
        Err(_) => {
            debug!(client = %client_ip, "timed out waiting for trojan header");
            let _ = ws_tx.close().await;
            return;
        }
    };

    match req.command {
        Command::Connect => {
            let target_str = format!("{}:{}", req.target, req.port);
            let outbound = if let Some(socks_addr) = config.effective_socks5_upstream() {
                if let Err(e) = validate_target_literal(&req.target, &config) {
                    stats.on_connect_error();
                    warn!(client = %client_ip, target = %target_str, error = %e, "target policy failed");
                    let _ = ws_tx.close().await;
                    return;
                }
                match warp::dial_socks5(socks_addr, &req.target, req.port, config.connect_timeout)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        stats.on_connect_error();
                        warn!(client = %client_ip, target = %target_str, proxy = %socks_addr, error = %format!("{e:#}"), "outbound WARP/SOCKS5 connect failed");
                        let _ = ws_tx.close().await;
                        return;
                    }
                }
            } else {
                let target_addr = match resolve_and_validate(&req.target, req.port, &config).await {
                    Ok(addr) => addr,
                    Err(e) => {
                        stats.on_connect_error();
                        warn!(client = %client_ip, target = %target_str, error = %e, "target resolution/policy failed");
                        let _ = ws_tx.close().await;
                        return;
                    }
                };

                match tokio::time::timeout(
                    config.connect_timeout,
                    TcpStream::connect(target_addr),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        stats.on_connect_error();
                        warn!(client = %client_ip, target = %target_str, resolved = %target_addr, error = %e, "outbound TCP connect failed");
                        let _ = ws_tx.close().await;
                        return;
                    }
                    Err(_) => {
                        stats.on_connect_error();
                        warn!(client = %client_ip, target = %target_str, "outbound TCP connect timed out");
                        let _ = ws_tx.close().await;
                        return;
                    }
                }
            };

            if let Err(e) = outbound.set_nodelay(true) {
                debug!(target = %target_str, error = %e, "failed to set outbound TCP_NODELAY");
            }

            debug!(client = %client_ip, target = %target_str, "TCP relay started");
            relay::relay_tcp(
                ws_tx,
                reader,
                outbound,
                config.idle_timeout,
                &stats,
                &client_ip,
                &target_str,
            )
            .await;
        }
        Command::UdpAssociate => {
            if config.effective_socks5_upstream().is_some() {
                warn!(
                    client = %client_ip,
                    egress = ?config.egress,
                    "UDP associate rejected to prevent bypassing WARP/SOCKS5 egress with the server IP"
                );
                let _ = ws_tx.close().await;
                return;
            }
            debug!(client = %client_ip, "UDP associate started");
            relay::relay_udp(ws_tx, reader, config, &stats, &client_ip).await;
        }
    }
}

fn validate_target_literal(target: &TargetAddr, config: &AppConfig) -> anyhow::Result<()> {
    match target {
        TargetAddr::Ipv4(ip) => config.validate_target_ip(std::net::IpAddr::V4(*ip)),
        TargetAddr::Ipv6(ip) => config.validate_target_ip(std::net::IpAddr::V6(*ip)),
        TargetAddr::Domain(_) => Ok(()),
    }
}

pub async fn resolve_and_validate(
    target: &TargetAddr,
    port: u16,
    config: &AppConfig,
) -> anyhow::Result<SocketAddr> {
    match target {
        TargetAddr::Ipv4(ip) => {
            let ip_addr = std::net::IpAddr::V4(*ip);
            config.validate_target_ip(ip_addr)?;
            Ok(SocketAddr::new(ip_addr, port))
        }
        TargetAddr::Ipv6(ip) => {
            let ip_addr = std::net::IpAddr::V6(*ip);
            config.validate_target_ip(ip_addr)?;
            Ok(SocketAddr::new(ip_addr, port))
        }
        TargetAddr::Domain(domain) => {
            let addrs = tokio::time::timeout(
                config.connect_timeout,
                lookup_host((domain.as_str(), port)),
            )
            .await
            .map_err(|_| anyhow::anyhow!("DNS lookup timed out for {domain}"))?
            .map_err(|e| anyhow::anyhow!("DNS lookup failed for {domain}: {e}"))?;

            let mut first_valid: Option<SocketAddr> = None;
            for addr in addrs {
                config.validate_target_ip(addr.ip())?;
                if addr.is_ipv4() {
                    // Prefer IPv4 first on Colab/cloud environments where IPv6 egress is often absent.
                    return Ok(addr);
                }
                if first_valid.is_none() {
                    first_valid = Some(addr);
                }
            }

            first_valid.ok_or_else(|| anyhow::anyhow!("DNS returned no addresses for {domain}"))
        }
    }
}
