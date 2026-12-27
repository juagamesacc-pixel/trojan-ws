use crate::client::trojan_ws;
use crate::client::ClientConfig;
use crate::protocol::trojan::TargetAddr;
use crate::stats::Stats;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

/// Minimal, fast RFC 1928 SOCKS5 server (no-auth, CONNECT for IPv4/Domain/IPv6).
/// Fully compatible with `ALL_PROXY=socks5h://127.0.0.1:10808` so DNS is resolved remotely.
pub async fn handle(
    mut client: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ClientConfig>,
    stats: Arc<Stats>,
) {
    // 1. Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
    let mut head = [0u8; 2];
    if tokio::time::timeout(cfg.connect_timeout, client.read_exact(&mut head))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
        || head[0] != 0x05
    {
        return;
    }

    let mut methods = vec![0u8; head[1] as usize];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xff]).await;
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    // 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req_head = [0u8; 4];
    if client.read_exact(&mut req_head).await.is_err() || req_head[0] != 0x05 {
        return;
    }
    if req_head[1] != 0x01 {
        // Only CONNECT supported
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let target = match req_head[3] {
        0x01 => {
            let mut b = [0u8; 4];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            TargetAddr::Ipv4(Ipv4Addr::from(b))
        }
        0x04 => {
            let mut b = [0u8; 16];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            TargetAddr::Ipv6(Ipv6Addr::from(b))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            if client.read_exact(&mut len_b).await.is_err() || len_b[0] == 0 {
                return;
            }
            let mut dom = vec![0u8; len_b[0] as usize];
            if client.read_exact(&mut dom).await.is_err() {
                return;
            }
            match String::from_utf8(dom) {
                Ok(s) => TargetAddr::Domain(s),
                Err(_) => return,
            }
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    let mut port_b = [0u8; 2];
    if client.read_exact(&mut port_b).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_b);
    let target_label = format!("{target}:{port}");

    let ws = match trojan_ws::open_connect(&cfg, &target, port, &[]).await {
        Ok(ws) => ws,
        Err(e) => {
            stats.on_connect_error();
            warn!(target = %target_label, error = %format!("{e:#}"), "SOCKS5 upstream connect failed");
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
    };

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .is_err()
    {
        return;
    }

    debug!(peer = %peer, target = %target_label, "SOCKS5 relay started");
    trojan_ws::relay_tcp(client, ws, cfg.idle_timeout, &stats, &target_label).await;
}
