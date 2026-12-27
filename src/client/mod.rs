pub mod http_proxy;
pub mod socks5;
pub mod trojan_ws;

use crate::config::ClientCli;
use crate::protocol::trojan::hash_password_hex;
use crate::stats::{format_bytes, ActiveConnGuard, Stats};
use crate::uri::parse_trojan_ws_uri;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub ws_url: String,
    pub ws_host: String,
    pub password_hash_hex: [u8; 56],
    pub http_listen: SocketAddr,
    pub socks_listen: SocketAddr,
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub stats_interval: Option<Duration>,
}

impl ClientConfig {
    pub fn from_cli(cli: ClientCli) -> Result<Self> {
        let parsed = parse_trojan_ws_uri(&cli.uri)?;
        let password_hash_hex = hash_password_hex(&parsed.password);
        Ok(Self {
            ws_url: parsed.ws_url,
            ws_host: parsed.host,
            password_hash_hex,
            http_listen: cli.http_listen,
            socks_listen: cli.socks_listen,
            max_connections: cli.max_connections.max(1),
            connect_timeout: Duration::from_secs(cli.connect_timeout_secs.max(1)),
            idle_timeout: Duration::from_secs(cli.idle_timeout_secs.max(1)),
            stats_interval: (cli.stats_interval_secs > 0)
                .then(|| Duration::from_secs(cli.stats_interval_secs)),
        })
    }
}

pub async fn run(cfg: Arc<ClientConfig>, shutdown_rx: watch::Receiver<bool>) -> Result<()> {
    let http_listener = TcpListener::bind(cfg.http_listen)
        .await
        .with_context(|| format!("failed to bind HTTP proxy on {}", cfg.http_listen))?;
    let http_addr = http_listener.local_addr()?;

    let socks_listener = TcpListener::bind(cfg.socks_listen)
        .await
        .with_context(|| format!("failed to bind SOCKS5 proxy on {}", cfg.socks_listen))?;
    let socks_addr = socks_listener.local_addr()?;

    info!(
        upstream = %cfg.ws_url,
        http_proxy = %http_addr,
        socks5_proxy = %socks_addr,
        max_conns = cfg.max_connections,
        "trojan-ws client listening"
    );

    println!();
    println!("================================================================");
    println!("  trojan-ws CLIENT READY");
    println!("----------------------------------------------------------------");
    println!("  Upstream     : {}", cfg.ws_url);
    println!("  HTTP Proxy   : http://{http_addr}");
    println!("  SOCKS5 Proxy : socks5h://{socks_addr}");
    println!("----------------------------------------------------------------");
    println!("  For opencode / curl / git (copy & run in shell):");
    crate::uri::print_proxy_exports(&http_addr.to_string(), &socks_addr.to_string());
    println!("     opencode");
    println!();
    println!("  Tip: Verify routing with `curl -s https://api.ipify.org; echo`");
    println!("================================================================");
    println!();

    let stats = Arc::new(Stats::default());
    let sem = Arc::new(Semaphore::new(cfg.max_connections));

    let http_task = {
        let cfg = Arc::clone(&cfg);
        let st = Arc::clone(&stats);
        let sem = Arc::clone(&sem);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => if *rx.borrow() { break; },
                    res = http_listener.accept() => {
                        let (stream, peer) = match res {
                            Ok(p) => p,
                            Err(e) => {
                                error!(error = %e, "HTTP proxy accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let permit = match sem.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                st.on_rejected();
                                warn!(peer = %peer, "client connection limit reached");
                                continue;
                            }
                        };
                        let cfg = Arc::clone(&cfg);
                        let st = Arc::clone(&st);
                        tokio::spawn(async move {
                            let _p = permit;
                            let _g = ActiveConnGuard::enter(&st);
                            let _ = stream.set_nodelay(true);
                            http_proxy::handle(stream, peer, cfg, Arc::clone(&st)).await;
                        });
                    }
                }
            }
        })
    };

    let socks_task = {
        let cfg = Arc::clone(&cfg);
        let st = Arc::clone(&stats);
        let sem = Arc::clone(&sem);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => if *rx.borrow() { break; },
                    res = socks_listener.accept() => {
                        let (stream, peer) = match res {
                            Ok(p) => p,
                            Err(e) => {
                                error!(error = %e, "SOCKS5 proxy accept error");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                continue;
                            }
                        };
                        let permit = match sem.clone().try_acquire_owned() {
                            Ok(p) => p,
                            Err(_) => {
                                st.on_rejected();
                                warn!(peer = %peer, "client connection limit reached");
                                continue;
                            }
                        };
                        let cfg = Arc::clone(&cfg);
                        let st = Arc::clone(&st);
                        tokio::spawn(async move {
                            let _p = permit;
                            let _g = ActiveConnGuard::enter(&st);
                            let _ = stream.set_nodelay(true);
                            socks5::handle(stream, peer, cfg, Arc::clone(&st)).await;
                        });
                    }
                }
            }
        })
    };

    let stats_task = cfg.stats_interval.map(|interval| {
        let st = Arc::clone(&stats);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let s = st.snapshot();
                        info!(
                            active = s.active,
                            total = s.total,
                            rejected = s.rejected,
                            connect_err = s.connect_errors,
                            relay_err = s.relay_errors,
                            up = %format_bytes(s.bytes_up),
                            down = %format_bytes(s.bytes_down),
                            "client stats"
                        );
                    }
                    _ = rx.changed() => if *rx.borrow() { break; },
                }
            }
        })
    });

    let mut rx = shutdown_rx;
    let _ = rx.changed().await;
    http_task.abort();
    socks_task.abort();
    if let Some(t) = stats_task {
        t.abort();
    }

    let s = stats.snapshot();
    info!(
        total = s.total,
        rejected = s.rejected,
        connect_err = s.connect_errors,
        relay_err = s.relay_errors,
        up = %format_bytes(s.bytes_up),
        down = %format_bytes(s.bytes_down),
        "trojan-ws client exited cleanly"
    );
    Ok(())
}
