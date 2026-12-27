use crate::client::trojan_ws;
use crate::client::ClientConfig;
use crate::protocol::trojan::TargetAddr;
use crate::stats::Stats;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};
use url::Url;

const MAX_HEADER_BYTES: usize = 32 * 1024;

/// Handle an HTTP/HTTPS proxy connection from opencode or any standard HTTP client.
/// Supports both:
/// - `CONNECT host:port HTTP/1.1` (HTTPS, TLS, WebSockets, SSE streaming, websearch)
/// - Plain HTTP absolute-URI forwarding (`GET http://host/path HTTP/1.1`)
pub async fn handle(
    mut client: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ClientConfig>,
    stats: Arc<Stats>,
) {
    let mut header_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match tokio::time::timeout(cfg.connect_timeout, client.read(&mut tmp)).await {
            Ok(Ok(0)) => return,
            Ok(Ok(n)) => {
                header_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_end(&header_buf) {
                    break pos;
                }
                if header_buf.len() > MAX_HEADER_BYTES {
                    let _ = client
                        .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                        .await;
                    return;
                }
            }
            Ok(Err(e)) => {
                debug!(peer = %peer, error = %e, "HTTP proxy read error");
                return;
            }
            Err(_) => {
                debug!(peer = %peer, "HTTP proxy header read timed out");
                return;
            }
        }
    };

    let raw_headers = match std::str::from_utf8(&header_buf[..header_end]) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return;
        }
    };
    let body_prefix = &header_buf[header_end + 4..];

    let mut lines = raw_headers.split("\r\n");
    let request_line = match lines.next() {
        Some(l) if !l.is_empty() => l,
        _ => {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return;
        }
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (target, port) = match parse_host_port(target_uri, 443) {
            Some(tp) => tp,
            None => {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return;
            }
        };

        let target_label = format!("{target}:{port}");
        let ws = match trojan_ws::open_connect(&cfg, &target, port, body_prefix).await {
            Ok(ws) => ws,
            Err(e) => {
                stats.on_connect_error();
                warn!(target = %target_label, error = %format!("{e:#}"), "HTTP CONNECT tunnel failed");
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            }
        };

        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }

        debug!(peer = %peer, target = %target_label, "HTTP CONNECT relay started");
        trojan_ws::relay_tcp(client, ws, cfg.idle_timeout, &stats, &target_label).await;
    } else {
        // Plain HTTP proxy request: `GET http://example.com/path?q=1 HTTP/1.1`
        let parsed = match Url::parse(target_uri) {
            Ok(u) if u.scheme() == "http" => u,
            _ => {
                let _ = client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return;
            }
        };

        let host_str = match parsed.host_str() {
            Some(h) => h,
            None => {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return;
            }
        };
        let port = parsed.port_or_known_default().unwrap_or(80);
        let target = parse_target_addr(host_str);
        let target_label = format!("{target}:{port}");

        // Rewrite absolute URI to origin-form path + query and strip Proxy-* headers.
        let mut origin_path = parsed.path().to_string();
        if origin_path.is_empty() {
            origin_path.push('/');
        }
        if let Some(q) = parsed.query() {
            origin_path.push('?');
            origin_path.push_str(q);
        }

        let mut rewritten = Vec::with_capacity(header_buf.len());
        rewritten.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
        for hline in lines {
            let lower = hline.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
                continue;
            }
            rewritten.extend_from_slice(hline.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        rewritten.extend_from_slice(b"\r\n");
        rewritten.extend_from_slice(body_prefix);

        let ws = match trojan_ws::open_connect(&cfg, &target, port, &rewritten).await {
            Ok(ws) => ws,
            Err(e) => {
                stats.on_connect_error();
                warn!(target = %target_label, error = %format!("{e:#}"), "plain HTTP proxy failed");
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return;
            }
        };

        debug!(peer = %peer, target = %target_label, "plain HTTP relay started");
        trojan_ws::relay_tcp(client, ws, cfg.idle_timeout, &stats, &target_label).await;
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_target_addr(host: &str) -> TargetAddr {
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    match stripped.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => TargetAddr::Ipv4(v4),
        Ok(IpAddr::V6(v6)) => TargetAddr::Ipv6(v6),
        Err(_) => TargetAddr::Domain(stripped.to_string()),
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(TargetAddr, u16)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((parse_target_addr(host), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Some((parse_target_addr(host), port));
        }
    }
    Some((parse_target_addr(authority), default_port))
}
