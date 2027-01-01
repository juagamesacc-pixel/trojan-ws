use crate::config::AppConfig;
use crate::uri::print_connection_banner;
use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;
use tracing::{debug, info, warn};

/// Locate an existing `cloudflared` binary or download the official release binary
/// into the configured cache directory (using pure-Rust rustls HTTPS).
pub async fn ensure_binary(config: &AppConfig) -> Result<PathBuf> {
    if let Some(explicit) = &config.cloudflared_path {
        if explicit.is_file() {
            return Ok(explicit.clone());
        }
        bail!(
            "--cloudflared-path '{}' does not exist or is not a file",
            explicit.display()
        );
    }

    if let Some(in_path) = find_in_path(binary_name()) {
        debug!(path = %in_path.display(), "found cloudflared on PATH");
        return Ok(in_path);
    }

    config.ensure_cache_dir()?;
    let cached = config.cache_dir.join(binary_name());
    if cached.is_file() {
        debug!(path = %cached.display(), "using cached cloudflared binary");
        return Ok(cached);
    }

    let download_url = cloudflared_download_url()?;
    info!(
        url = %download_url,
        dest = %cached.display(),
        "cloudflared not found locally; downloading official release binary"
    );

    download_file(download_url, &cached).await?;
    make_executable(&cached)?;
    info!(path = %cached.display(), "cloudflared downloaded successfully");
    Ok(cached)
}

pub async fn run_once(
    config: &AppConfig,
    local_url: &str,
    mut shutdown: watch::Receiver<bool>,
    mut on_ready: impl FnMut(),
) -> Result<()> {
    let bin = ensure_binary(config).await?;
    info!(
        binary = %bin.display(),
        target = %local_url,
        "starting trycloudflare quick tunnel"
    );

    let mut child = Command::new(&bin)
        .args([
            "tunnel",
            "--no-autoupdate",
            "--url",
            local_url,
            "--protocol",
            "http2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn {}", bin.display()))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (url_tx, mut url_rx) = tokio::sync::mpsc::channel::<String>(1);

    let stdout_task = stdout.map(|out| {
        let tx = url_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(url) = extract_trycloudflare_url(&line) {
                    let _ = tx.try_send(url);
                }
                debug!(stream = "stdout", "{line}");
            }
        })
    });

    let stderr_task = stderr.map(|err| {
        let tx = url_tx.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(url) = extract_trycloudflare_url(&line) {
                    let _ = tx.try_send(url);
                }
                if line.contains("ERR ") || line.contains("error=") || line.contains("failed") {
                    warn!(source = "cloudflared", "{line}");
                } else {
                    debug!(stream = "stderr", "{line}");
                }
            }
        })
    });
    drop(url_tx);

    let mut announced = false;
    let status = loop {
        tokio::select! {
            maybe_url = url_rx.recv(), if !announced => {
                if let Some(public_url) = maybe_url {
                    announced = true;
                    on_ready();
                    info!(url = %public_url, "trycloudflare tunnel established");
                    print_connection_banner(
                        "trycloudflare",
                        &config.egress_label(),
                        &public_url,
                        &config.ws_path,
                        &config.password,
                        &config.label,
                    );
                }
            }
            wait_res = child.wait() => {
                break wait_res.context("failed waiting on cloudflared process")?;
            }
            changed = shutdown.changed() => {
                let _ = changed;
                info!("stopping cloudflared tunnel gracefully");
                let _ = child.kill().await;
                let _ = child.wait().await;
                if let Some(t) = stdout_task { t.abort(); }
                if let Some(t) = stderr_task { t.abort(); }
                return Ok(());
            }
        }
    };

    if let Some(t) = stdout_task {
        t.abort();
    }
    if let Some(t) = stderr_task {
        t.abort();
    }

    bail!("cloudflared exited with status: {status}")
}

/// Extract `https://<subdomain>.trycloudflare.com` without regex crate overhead.
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let prefix = "https://";
    let suffix = ".trycloudflare.com";
    let mut search = line;
    while let Some(start) = search.find(prefix) {
        let rest = &search[start..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == ':' || c == '/'))
            .unwrap_or(rest.len());
        let candidate = &rest[..end];
        if let Some(suf_pos) = candidate.find(suffix) {
            let full = &candidate[..suf_pos + suffix.len()];
            let host = &full[prefix.len()..];
            // Ignore Cloudflare's control-plane API host appearing in error logs
            // (e.g. `Post "https://api.trycloudflare.com/tunnel"`).
            if host.len() > suffix.len() && !host.eq_ignore_ascii_case("api.trycloudflare.com") {
                return Some(full.to_string());
            }
        }
        search = &rest[prefix.len()..];
    }
    None
}

fn binary_name() -> &'static str {
    if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    }
}

fn cloudflared_download_url() -> Result<&'static str> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let url = match (os, arch) {
        ("linux", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
        }
        ("linux", "aarch64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64"
        }
        ("linux", "arm") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm"
        }
        ("windows", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
        }
        ("windows", "x86") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-386.exe"
        }
        ("macos", "x86_64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-amd64.tgz"
        }
        ("macos", "aarch64") => {
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-arm64.tgz"
        }
        ("android", _) => bail!(
            "Android cannot run the upstream Linux cloudflared binary due to missing /etc/resolv.conf; install Termux's patched package with `pkg install cloudflared` or pass --cloudflared-path"
        ),
        _ => bail!(
            "no prebuilt cloudflared download URL for OS={os} ARCH={arch}; install manually or pass --cloudflared-path"
        ),
    };
    if url.ends_with(".tgz") {
        bail!(
            "macOS cloudflared releases are distributed as .tgz archives; install via `brew install cloudflared` or pass --cloudflared-path"
        );
    }
    Ok(url)
}

async fn download_file(url: &str, dest: &Path) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .context("failed to build HTTP client")?;

    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to request {url}"))?
        .error_for_status()
        .with_context(|| format!("non-success HTTP status downloading {url}"))?;

    let tmp_path = dest.with_extension("download.tmp");
    let mut file = tokio::fs::File::create(&tmp_path)
        .await
        .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;

    let mut stream = resp.bytes_stream();
    let mut total: u64 = 0;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.context("error reading cloudflared download stream")?;
        file.write_all(&bytes)
            .await
            .context("error writing cloudflared binary to disk")?;
        total += bytes.len() as u64;
    }
    file.flush().await.context("failed to flush temp binary")?;
    drop(file);

    if total < 1024 * 1024 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        bail!("downloaded cloudflared binary is unexpectedly small ({total} bytes)");
    }

    tokio::fs::rename(&tmp_path, dest)
        .await
        .with_context(|| format!("failed to move binary to {}", dest.display()))?;

    Ok(())
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)
        .with_context(|| format!("failed to chmod +x {}", path.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trycloudflare_url_from_log_line() {
        let line = "2026-12-27T06:00:00Z INF |  https://fast-fox-1234.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line).as_deref(),
            Some("https://fast-fox-1234.trycloudflare.com")
        );
        let err_line =
            r#"failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel": timeout"#;
        assert_eq!(extract_trycloudflare_url(err_line), None);
        assert_eq!(extract_trycloudflare_url("no url here"), None);
    }
}
