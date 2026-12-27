pub mod handler;
pub mod relay;

use crate::config::AppConfig;
use crate::stats::{ActiveConnGuard, Stats};
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tracing::{debug, error, warn};

/// Bind the local TCP listener (returns the listener and actual bound address).
pub async fn bind(addr: SocketAddr) -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {addr}"))?;
    let local_addr = listener
        .local_addr()
        .context("failed to read local listener address")?;
    Ok((listener, local_addr))
}

/// Accept loop with connection semaphore and graceful shutdown.
pub async fn serve(
    listener: TcpListener,
    config: Arc<AppConfig>,
    stats: Arc<Stats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let semaphore = Arc::new(Semaphore::new(config.max_connections));

    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    debug!("accept loop received shutdown signal");
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!(error = %e, "TCP accept error");
                        // Brief backoff avoids spinning at 100% CPU on EMFILE/ENFILE
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };

                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        stats.on_rejected();
                        warn!(
                            peer = %peer_addr,
                            max = config.max_connections,
                            "connection limit reached; rejecting client"
                        );
                        drop(stream);
                        continue;
                    }
                };

                let cfg = Arc::clone(&config);
                let st = Arc::clone(&stats);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveConnGuard::enter(&st);

                    if let Err(e) = stream.set_nodelay(true) {
                        debug!(peer = %peer_addr, error = %e, "failed to set TCP_NODELAY");
                    }

                    if let Err(e) = handle_tcp_conn(stream, peer_addr, cfg, Arc::clone(&st)).await {
                        debug!(peer = %peer_addr, error = %e, "connection closed with error");
                    }
                });
            }
        }
    }
}

async fn handle_tcp_conn(
    stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<AppConfig>,
    stats: Arc<Stats>,
) -> anyhow::Result<()> {
    let expected_path = config.ws_path.clone();
    let mut client_ip = peer_addr.ip().to_string();

    // Perform WebSocket handshake with strict path check and real-IP extraction.
    let ws_result = tokio::time::timeout(
        config.connect_timeout,
        accept_hdr_async(stream, |req: &Request, response: Response| {
            // Extract true client IP when behind Cloudflare or ngrok
            if let Some(cf_ip) = req.headers().get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
                let ip = cf_ip.trim();
                if !ip.is_empty() {
                    client_ip = ip.to_string();
                }
            } else if let Some(xff) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
                    client_ip = first.to_string();
                }
            }

            let path = req.uri().path();
            if path != expected_path {
                debug!(peer = %client_ip, path = %path, "rejected request for wrong WS path");
                let mut err_resp = ErrorResponse::new(Some("Not Found\n".to_string()));
                *err_resp.status_mut() = StatusCode::NOT_FOUND;
                return Err(err_resp);
            }

            Ok(response)
        }),
    )
    .await;

    let ws_stream = match ws_result {
        Ok(Ok(ws)) => ws,
        Ok(Err(e)) => {
            // Non-WS probes, health checks, or wrong-path hits are noisy; log concisely at debug.
            debug!(peer = %client_ip, error = %e, "WebSocket handshake rejected");
            return Ok(());
        }
        Err(_) => {
            debug!(peer = %client_ip, "WebSocket handshake timed out");
            return Ok(());
        }
    };

    handler::handle_ws(ws_stream, client_ip, config, stats).await;
    Ok(())
}
