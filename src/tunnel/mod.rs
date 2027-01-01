pub mod cloudflared;
pub mod ngrok;

use crate::config::{AppConfig, TunnelMode};
use crate::uri::print_connection_banner;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tracing::{error, info, warn};

/// Run the selected tunnel backend with automatic exponential-backoff reconnection
/// until the shutdown signal fires.
pub async fn run_supervisor(
    config: Arc<AppConfig>,
    local_addr: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) {
    let local_url = format!("http://{local_addr}");

    if config.tunnel == TunnelMode::None {
        let public_url = format!("http://{local_addr}");
        print_connection_banner(
            "local-only",
            &config.egress_label(),
            &public_url,
            &config.ws_path,
            &config.password,
            &config.label,
        );
        let _ = shutdown.changed().await;
        return;
    }

    let mut backoff = Duration::from_secs(2);
    let max_backoff = config.tunnel_max_backoff;
    let mut attempt: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        attempt = attempt.saturating_add(1);

        let result = match config.tunnel {
            TunnelMode::Ngrok => {
                ngrok::run_once(&config, &local_url, shutdown.clone(), || {
                    // Reset backoff once tunnel successfully comes up
                    backoff = Duration::from_secs(2);
                })
                .await
            }
            TunnelMode::Trycloudflare => {
                cloudflared::run_once(&config, &local_url, shutdown.clone(), || {
                    backoff = Duration::from_secs(2);
                })
                .await
            }
            TunnelMode::None => unreachable!(),
        };

        if *shutdown.borrow() {
            info!("tunnel supervisor stopped");
            break;
        }

        match result {
            Ok(()) => {
                warn!(
                    mode = ?config.tunnel,
                    attempt,
                    retry_in_secs = backoff.as_secs(),
                    "tunnel exited unexpectedly; restarting"
                );
            }
            Err(e) => {
                error!(
                    mode = ?config.tunnel,
                    attempt,
                    retry_in_secs = backoff.as_secs(),
                    error = %format!("{e:#}"),
                    "tunnel error; restarting after backoff"
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("tunnel supervisor stopped during backoff");
                    break;
                }
            }
        }

        backoff = (backoff * 2).min(max_backoff);
    }
}
