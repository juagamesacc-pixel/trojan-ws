mod client;
mod config;
mod logging;
mod protocol;
mod server;
mod stats;
mod tunnel;
mod uri;
mod warp;

use anyhow::Result;
use clap::Parser;
use config::{AppConfig, RootCli, SubCmd};
use stats::{format_bytes, Stats};
use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<()> {
    logging::install_panic_hook();
    // Both `ring` and `aws-lc-rs` may be enabled transitively on rustls 0.23;
    // install `ring` explicitly so TLS client/server builders never panic.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let root = RootCli::parse();
    match root.command {
        SubCmd::Server(cli) => run_server(cli).await,
        SubCmd::Client(cli) => run_client(cli).await,
    }
}

async fn run_client(cli: config::ClientCli) -> Result<()> {
    let log_level = cli.log_level.clone();
    let log_format = cli.log_format;
    let cfg = match client::ClientConfig::from_cli(cli) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(2);
        }
    };

    logging::init(&log_level, log_format)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let client_task = tokio::spawn(async move {
        if let Err(e) = client::run(cfg, shutdown_rx).await {
            error!(error = %format!("{e:#}"), "client failed");
        }
    });

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; stopping client");
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), client_task).await;
    Ok(())
}

async fn run_server(cli: config::Cli) -> Result<()> {
    let cfg = match AppConfig::from_cli(cli) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(2);
        }
    };

    logging::init(&cfg.log_level, cfg.log_format)?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        tunnel = ?cfg.tunnel,
        egress = ?cfg.egress,
        listen = %cfg.listen,
        ws_path = %cfg.ws_path,
        password = %cfg.redacted_password(),
        pw_generated = cfg.password_generated,
        path_generated = cfg.ws_path_generated,
        max_conns = cfg.max_connections,
        connect_timeout_s = cfg.connect_timeout.as_secs(),
        idle_timeout_s = cfg.idle_timeout.as_secs(),
        allow_private = cfg.allow_private,
        "starting trojan-ws server"
    );

    let (listener, local_addr) = server::bind(cfg.listen).await?;
    info!(local_addr = %local_addr, "local WebSocket server listening");

    let stats = Arc::new(Stats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let server_cfg = Arc::clone(&cfg);
    let server_stats = Arc::clone(&stats);
    let server_shutdown = shutdown_rx.clone();
    let server_task = tokio::spawn(async move {
        server::serve(listener, server_cfg, server_stats, server_shutdown).await;
    });

    let warp_task = (cfg.egress == config::EgressMode::Warp).then(|| {
        let warp_cfg = Arc::clone(&cfg);
        let warp_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            warp::run_supervisor(warp_cfg, warp_shutdown).await;
        })
    });

    let tunnel_cfg = Arc::clone(&cfg);
    let tunnel_shutdown = shutdown_rx.clone();
    let tunnel_task = tokio::spawn(async move {
        tunnel::run_supervisor(tunnel_cfg, local_addr, tunnel_shutdown).await;
    });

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
                            auth_fail = s.auth_failures,
                            connect_err = s.connect_errors,
                            relay_err = s.relay_errors,
                            up = %format_bytes(s.bytes_up),
                            down = %format_bytes(s.bytes_down),
                            "stats"
                        );
                    }
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    });

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; stopping server and tunnel");
    let _ = shutdown_tx.send(true);

    if let Err(e) = tokio::time::timeout(std::time::Duration::from_secs(5), tunnel_task).await {
        error!(error = %e, "tunnel task did not stop within timeout");
    }
    if let Some(wt) = warp_task {
        if let Err(e) = tokio::time::timeout(std::time::Duration::from_secs(5), wt).await {
            error!(error = %e, "WARP task did not stop within timeout");
        }
    }
    if let Err(e) = tokio::time::timeout(std::time::Duration::from_secs(3), server_task).await {
        error!(error = %e, "server task did not stop within timeout");
    }
    if let Some(t) = stats_task {
        t.abort();
    }

    let s = stats.snapshot();
    info!(
        total = s.total,
        rejected = s.rejected,
        auth_fail = s.auth_failures,
        connect_err = s.connect_errors,
        relay_err = s.relay_errors,
        up = %format_bytes(s.bytes_up),
        down = %format_bytes(s.bytes_down),
        "trojan-ws exited cleanly"
    );

    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                error!(error = %e, "failed to install SIGTERM handler; falling back to Ctrl+C");
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(e) = res {
                    error!(error = %e, "Ctrl+C signal listener failed");
                }
            }
            _ = sigterm.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!(error = %e, "Ctrl+C signal listener failed");
        }
    }
}
