use crate::config::AppConfig;
use crate::uri::print_connection_banner;
use anyhow::{Context, Result};
use ngrok::prelude::*;
use tokio::sync::watch;
use tracing::{info, warn};
use url::Url;

pub async fn run_once(
    config: &AppConfig,
    local_url: &str,
    mut shutdown: watch::Receiver<bool>,
    mut on_ready: impl FnMut(),
) -> Result<()> {
    let authtoken = config
        .ngrok_authtoken
        .as_deref()
        .context("missing ngrok authtoken")?;

    let forward_url =
        Url::parse(local_url).with_context(|| format!("invalid local forward URL: {local_url}"))?;

    info!(
        forward = %local_url,
        domain = config.ngrok_domain.as_deref().unwrap_or("<ephemeral>"),
        "connecting embedded ngrok session"
    );

    let session = ngrok::Session::builder()
        .authtoken(authtoken)
        .connect()
        .await
        .context("failed to connect ngrok session")?;

    let mut builder = session.http_endpoint();
    if let Some(domain) = config.ngrok_domain.as_deref() {
        builder.domain(domain);
    }

    let mut tunnel = builder
        .listen_and_forward(forward_url)
        .await
        .context("failed to start ngrok HTTP endpoint tunnel")?;

    let public_url = tunnel.url().to_string();
    on_ready();
    info!(url = %public_url, "ngrok tunnel established");
    print_connection_banner(
        "ngrok",
        &config.egress_label(),
        &public_url,
        &config.ws_path,
        &config.password,
        &config.label,
    );

    // Wait for either shutdown signal or tunnel completion/disconnect.
    let join_result = tokio::select! {
        res = tunnel.join() => {
            if let Err(e) = res {
                warn!(error = %e, "ngrok tunnel forwarder exited with error");
                Err(anyhow::anyhow!("ngrok forwarder error: {e}"))
            } else {
                Ok(())
            }
        }
        changed = shutdown.changed() => {
            let _ = changed;
            info!("closing ngrok tunnel gracefully");
            let _ = tunnel.close().await;
            Ok(())
        }
    };

    join_result
}
