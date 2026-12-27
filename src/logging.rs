use crate::config::LogFormat;
use anyhow::{Context, Result};
use tracing_subscriber::EnvFilter;

/// Initialize structured, low-noise logging.
/// Suppresses verbose third-party crate chatter unless explicitly overridden by RUST_LOG.
pub fn init(level: &str, format: LogFormat) -> Result<()> {
    let default_directives = format!(
        "{level},hyper=warn,hyper_util=warn,h2=warn,ngrok=warn,rustls=warn,tokio_tungstenite=warn,tungstenite=warn,reqwest=warn,tower=warn"
    );

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&default_directives))
        .with_context(|| format!("invalid log filter '{level}'"))?;

    match format {
        LogFormat::Compact => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_thread_ids(false)
                .with_thread_names(false)
                .compact()
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init compact logger: {e}"))?;
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .json()
                .with_current_span(false)
                .with_span_list(false)
                .try_init()
                .map_err(|e| anyhow::anyhow!("failed to init json logger: {e}"))?;
        }
    }

    Ok(())
}

/// Install a panic hook so any unexpected runtime/code panic is logged clearly
/// with location and message rather than failing silently.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());

        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            *s
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.as_str()
        } else {
            "non-string panic payload"
        };

        tracing::error!(
            target: "trojan_ws::panic",
            location = %location,
            payload = %payload,
            "unexpected panic captured"
        );

        // Preserve default stderr output for fatal diagnostics
        default_hook(info);
    }));
}
