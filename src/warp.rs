use crate::config::AppConfig;
use crate::protocol::trojan::TargetAddr;
use anyhow::{bail, Context, Result};
use futures_util::StreamExt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

const WGCF_VERSION: &str = "2.3.1";
const WIREPROXY_VERSION: &str = "1.1.3";

/// Supervise a local `wireproxy` SOCKS5 proxy backed by a Cloudflare WARP
/// WireGuard profile generated/cached via `wgcf`.
pub async fn run_supervisor(config: Arc<AppConfig>, mut shutdown: watch::Receiver<bool>) {
    let mut backoff = Duration::from_secs(2);
    let max_backoff = config.tunnel_max_backoff;
    let mut attempt: u32 = 0;

    loop {
        if *shutdown.borrow() {
            break;
        }
        attempt = attempt.saturating_add(1);

        let result = run_once(&config, shutdown.clone(), || {
            backoff = Duration::from_secs(2);
        })
        .await;

        if *shutdown.borrow() {
            info!("WARP supervisor stopped");
            break;
        }

        match result {
            Ok(()) => {
                warn!(
                    attempt,
                    retry_in_secs = backoff.as_secs(),
                    "WARP wireproxy exited unexpectedly; restarting"
                );
            }
            Err(e) => {
                error!(
                    attempt,
                    retry_in_secs = backoff.as_secs(),
                    error = %format!("{e:#}"),
                    "WARP error; restarting after backoff"
                );
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("WARP supervisor stopped during backoff");
                    break;
                }
            }
        }

        backoff = (backoff * 2).min(max_backoff);
    }
}

async fn run_once(
    config: &AppConfig,
    mut shutdown: watch::Receiver<bool>,
    mut on_ready: impl FnMut(),
) -> Result<()> {
    let wgcf_bin = ensure_wgcf(config).await?;
    let wireproxy_bin = ensure_wireproxy(config).await?;
    let conf_path = ensure_warp_config(config, &wgcf_bin).await?;

    info!(
        wireproxy = %wireproxy_bin.display(),
        listen = %config.warp_listen,
        config = %conf_path.display(),
        "starting Cloudflare WARP (wireproxy) SOCKS5 proxy"
    );

    let mut child = Command::new(&wireproxy_bin)
        .args(["-c", &conf_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn {}", wireproxy_bin.display()))?;

    let stderr_task = child.stderr.take().map(|err| {
        tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, BufReader};
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("ERROR") || line.contains("error") || line.contains("failed") {
                    warn!(source = "wireproxy", "{line}");
                } else {
                    debug!(source = "wireproxy", "{line}");
                }
            }
        })
    });

    // Wait briefly until wireproxy accepts TCP connections on warp_listen.
    let listen = config.warp_listen;
    let mut ready = false;
    for _ in 0..40 {
        if *shutdown.borrow() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(t) = stderr_task {
                t.abort();
            }
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            if let Some(t) = stderr_task {
                t.abort();
            }
            bail!("wireproxy exited early with status: {status}");
        }
        if TcpStream::connect(listen).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if ready {
        on_ready();
        info!(listen = %listen, "Cloudflare WARP SOCKS5 proxy ready");
    } else {
        warn!(listen = %listen, "wireproxy did not open SOCKS5 port within 10s; continuing to monitor");
    }

    let status = tokio::select! {
        res = child.wait() => res.context("failed waiting on wireproxy process")?,
        changed = shutdown.changed() => {
            let _ = changed;
            info!("stopping Cloudflare WARP (wireproxy) gracefully");
            let _ = child.kill().await;
            let _ = child.wait().await;
            if let Some(t) = stderr_task {
                t.abort();
            }
            return Ok(());
        }
    };

    if let Some(t) = stderr_task {
        t.abort();
    }

    bail!("wireproxy exited with status: {status}")
}

/// Ensure a WARP account + WireGuard profile exist in `<cache_dir>/warp/` and
/// write `wireproxy.conf` configured to expose a local SOCKS5 proxy on `config.warp_listen`.
pub async fn ensure_warp_config(config: &AppConfig, wgcf_bin: &Path) -> Result<PathBuf> {
    let warp_dir = config.cache_dir.join("warp");
    std::fs::create_dir_all(&warp_dir)
        .with_context(|| format!("failed to create WARP dir {}", warp_dir.display()))?;

    let account_path = warp_dir.join("wgcf-account.toml");
    if !account_path.is_file() {
        info!(dir = %warp_dir.display(), "registering Cloudflare WARP identity via wgcf");
        let output = Command::new(wgcf_bin)
            .current_dir(&warp_dir)
            .args(["register", "--accept-tos"])
            .output()
            .await
            .with_context(|| format!("failed to run {} register", wgcf_bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "wgcf register failed ({}): {}{}",
                output.status,
                stdout.trim(),
                if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(" | {}", stderr.trim())
                }
            );
        }
    }

    let profile_path = warp_dir.join("wgcf-profile.conf");
    if !profile_path.is_file() {
        info!(dir = %warp_dir.display(), "generating WireGuard profile via wgcf");
        let output = Command::new(wgcf_bin)
            .current_dir(&warp_dir)
            .arg("generate")
            .output()
            .await
            .with_context(|| format!("failed to run {} generate", wgcf_bin.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "wgcf generate failed ({}): {}{}",
                output.status,
                stdout.trim(),
                if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(" | {}", stderr.trim())
                }
            );
        }
    }

    let raw_profile = tokio::fs::read_to_string(&profile_path)
        .await
        .with_context(|| format!("failed to read {}", profile_path.display()))?;

    let conf_content = build_wireproxy_config(
        &raw_profile,
        config.warp_listen,
        config.warp_endpoint.as_deref(),
    );

    let conf_path = warp_dir.join("wireproxy.conf");
    tokio::fs::write(&conf_path, conf_content)
        .await
        .with_context(|| format!("failed to write {}", conf_path.display()))?;

    Ok(conf_path)
}

/// Build a `wireproxy.conf` from a `wgcf-profile.conf`, optionally overriding the
/// WireGuard `Endpoint` and appending a `[Socks5]` listener section.
pub fn build_wireproxy_config(
    wgcf_profile: &str,
    socks_listen: SocketAddr,
    endpoint_override: Option<&str>,
) -> String {
    let mut out = String::with_capacity(wgcf_profile.len() + 96);
    for line in wgcf_profile.lines() {
        if let Some(ep) = endpoint_override {
            if line.trim_start().starts_with("Endpoint") {
                out.push_str(&format!("Endpoint = {ep}\n"));
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!(
        "\n[Socks5]\nBindAddress = {socks_listen}\n"
    ));
    out
}

/// Open a TCP stream to `target:port` through a local SOCKS5h proxy (remote DNS).
pub async fn dial_socks5(
    proxy_addr: SocketAddr,
    target: &TargetAddr,
    port: u16,
    connect_timeout: Duration,
) -> Result<TcpStream> {
    tokio::time::timeout(connect_timeout, dial_socks5_inner(proxy_addr, target, port))
        .await
        .with_context(|| format!("SOCKS5 connect to {target}:{port} via {proxy_addr} timed out"))?
}

async fn dial_socks5_inner(
    proxy_addr: SocketAddr,
    target: &TargetAddr,
    port: u16,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .with_context(|| format!("failed to connect to SOCKS5 proxy at {proxy_addr} (is WARP ready?)"))?;
    let _ = stream.set_nodelay(true);

    // 1. Greeting: SOCKS5, 1 method, no auth (0x00)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .context("failed to send SOCKS5 greeting")?;

    let mut greeting_reply = [0u8; 2];
    stream
        .read_exact(&mut greeting_reply)
        .await
        .context("failed to read SOCKS5 greeting reply")?;
    if greeting_reply != [0x05, 0x00] {
        bail!("unexpected SOCKS5 auth reply: {greeting_reply:?}");
    }

    // 2. CONNECT request (remote DNS for domains via ATYP=0x03)
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ipv4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        TargetAddr::Ipv6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                bail!("invalid domain length for SOCKS5: {}", bytes.len());
            }
            req.push(0x03);
            req.push(bytes.len() as u8);
            req.extend_from_slice(bytes);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .context("failed to send SOCKS5 CONNECT request")?;

    // 3. Reply header: VER, REP, RSV, ATYP
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("failed to read SOCKS5 CONNECT reply")?;
    if head[0] != 0x05 {
        bail!("invalid SOCKS5 version in reply: {}", head[0]);
    }
    if head[1] != 0x00 {
        bail!("SOCKS5 proxy rejected CONNECT to {target}:{port} (code 0x{:02x})", head[1]);
    }

    // Consume BND.ADDR + BND.PORT
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => bail!("unsupported SOCKS5 ATYP in reply: 0x{other:02x}"),
    }

    Ok(stream)
}

async fn ensure_wgcf(config: &AppConfig) -> Result<PathBuf> {
    if let Some(explicit) = &config.wgcf_path {
        if explicit.is_file() {
            return Ok(explicit.clone());
        }
        bail!(
            "--wgcf-path '{}' does not exist or is not a file",
            explicit.display()
        );
    }

    let name = if cfg!(windows) { "wgcf.exe" } else { "wgcf" };
    if let Some(in_path) = find_in_path(name) {
        debug!(path = %in_path.display(), "found wgcf on PATH");
        return Ok(in_path);
    }

    config.ensure_cache_dir()?;
    let cached = config.cache_dir.join(name);
    if cached.is_file() {
        debug!(path = %cached.display(), "using cached wgcf binary");
        return Ok(cached);
    }

    let url = wgcf_download_url()?;
    info!(url = %url, dest = %cached.display(), "downloading wgcf binary for Cloudflare WARP");
    download_file(&url, &cached).await?;
    make_executable(&cached)?;
    info!(path = %cached.display(), "wgcf downloaded successfully");
    Ok(cached)
}

async fn ensure_wireproxy(config: &AppConfig) -> Result<PathBuf> {
    if let Some(explicit) = &config.wireproxy_path {
        if explicit.is_file() {
            return Ok(explicit.clone());
        }
        bail!(
            "--wireproxy-path '{}' does not exist or is not a file",
            explicit.display()
        );
    }

    let name = if cfg!(windows) {
        "wireproxy.exe"
    } else {
        "wireproxy"
    };
    if let Some(in_path) = find_in_path(name) {
        debug!(path = %in_path.display(), "found wireproxy on PATH");
        return Ok(in_path);
    }

    config.ensure_cache_dir()?;
    let cached = config.cache_dir.join(name);
    if cached.is_file() {
        debug!(path = %cached.display(), "using cached wireproxy binary");
        return Ok(cached);
    }

    let url = wireproxy_download_url()?;
    let archive = config.cache_dir.join("wireproxy.tar.gz");
    info!(url = %url, dest = %cached.display(), "downloading wireproxy binary for Cloudflare WARP");
    download_file(&url, &archive).await?;

    let status = Command::new("tar")
        .args([
            "-xzf",
            &archive.to_string_lossy(),
            "-C",
            &config.cache_dir.to_string_lossy(),
            name,
        ])
        .status()
        .await
        .context("failed to invoke `tar` to extract wireproxy archive")?;
    let _ = tokio::fs::remove_file(&archive).await;
    if !status.success() || !cached.is_file() {
        bail!("failed to extract {name} from downloaded wireproxy archive (status: {status})");
    }

    make_executable(&cached)?;
    info!(path = %cached.display(), "wireproxy extracted successfully");
    Ok(cached)
}

fn wgcf_download_url() -> Result<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let asset = match (os, arch) {
        ("linux", "x86_64") => format!("wgcf_{WGCF_VERSION}_linux_amd64"),
        ("linux", "aarch64") => format!("wgcf_{WGCF_VERSION}_linux_arm64"),
        ("linux", "arm") => format!("wgcf_{WGCF_VERSION}_linux_armv7"),
        ("windows", "x86_64") => format!("wgcf_{WGCF_VERSION}_windows_amd64.exe"),
        ("windows", "x86") => format!("wgcf_{WGCF_VERSION}_windows_386.exe"),
        ("macos", "x86_64") => format!("wgcf_{WGCF_VERSION}_darwin_amd64"),
        ("macos", "aarch64") => format!("wgcf_{WGCF_VERSION}_darwin_arm64"),
        ("android", _) => bail!(
            "auto-download for wgcf is not supported on Android; pass --wgcf-path and --wireproxy-path, or use --egress direct"
        ),
        _ => bail!(
            "no prebuilt wgcf download for OS={os} ARCH={arch}; pass --wgcf-path or use --egress direct"
        ),
    };
    Ok(format!(
        "https://github.com/ViRb3/wgcf/releases/download/v{WGCF_VERSION}/{asset}"
    ))
}

fn wireproxy_download_url() -> Result<String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let asset = match (os, arch) {
        ("linux", "x86_64") => "wireproxy_linux_amd64.tar.gz",
        ("linux", "aarch64") => "wireproxy_linux_arm64.tar.gz",
        ("linux", "arm") => "wireproxy_linux_arm.tar.gz",
        ("windows", "x86_64") => "wireproxy_windows_amd64.tar.gz",
        ("windows", "x86") => "wireproxy_windows_386.tar.gz",
        ("macos", "x86_64") => "wireproxy_darwin_amd64.tar.gz",
        ("macos", "aarch64") => "wireproxy_darwin_arm64.tar.gz",
        ("android", _) => bail!(
            "auto-download for wireproxy is not supported on Android; pass --wireproxy-path and --wgcf-path, or use --egress direct"
        ),
        _ => bail!(
            "no prebuilt wireproxy download for OS={os} ARCH={arch}; pass --wireproxy-path or use --egress direct"
        ),
    };
    Ok(format!(
        "https://github.com/windtf/wireproxy/releases/download/v{WIREPROXY_VERSION}/{asset}"
    ))
}

async fn download_file(url: &str, dest: &Path) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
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
        let bytes = chunk.context("error reading download stream")?;
        file.write_all(&bytes)
            .await
            .context("error writing binary to disk")?;
        total += bytes.len() as u64;
    }
    file.flush().await.context("failed to flush temp binary")?;
    drop(file);

    if total < 512 * 1024 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        bail!("downloaded file from {url} is unexpectedly small ({total} bytes)");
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
    use tokio::net::TcpListener;

    #[test]
    fn builds_wireproxy_config_with_optional_endpoint_override() {
        let profile = "\
[Interface]
PrivateKey = abc
Address = 172.16.0.2/32
[Peer]
PublicKey = xyz
Endpoint = engage.cloudflareclient.com:2408
";
        let listen: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let conf = build_wireproxy_config(profile, listen, Some("162.159.192.1:2408"));
        assert!(conf.contains("Endpoint = 162.159.192.1:2408"));
        assert!(!conf.contains("engage.cloudflareclient.com:2408"));
        assert!(conf.contains("[Socks5]\nBindAddress = 127.0.0.1:18080"));
    }

    #[tokio::test]
    async fn dial_socks5_sends_domain_connect_and_relays() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[0..4], &[0x05, 0x01, 0x00, 0x03]);
            let dlen = head[4] as usize;
            let mut rest = vec![0u8; dlen + 2];
            sock.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest[..dlen], b"example.com");
            assert_eq!(u16::from_be_bytes([rest[dlen], rest[dlen + 1]]), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00])
                .await
                .unwrap();

            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            sock.write_all(&buf).await.unwrap();
        });

        let mut stream = dial_socks5(
            addr,
            &TargetAddr::Domain("example.com".to_string()),
            443,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        stream.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        server.await.unwrap();
    }
}
