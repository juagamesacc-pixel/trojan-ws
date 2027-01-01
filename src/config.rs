use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use rand::RngCore;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TunnelMode {
    /// Embedded official ngrok Rust SDK (requires NGROK_AUTHTOKEN / --ngrok-authtoken)
    Ngrok,
    /// Cloudflare Quick Tunnel (*.trycloudflare.com); auto-downloads cloudflared if missing
    Trycloudflare,
    /// Local server only (no built-in tunnel)
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EgressMode {
    /// Route all external server requests through Cloudflare WARP (default; auto-manages wgcf + wireproxy)
    Warp,
    /// Connect directly using the server's own IP (original behavior, secondary option)
    Direct,
    /// Route all external server requests through an external SOCKS5 proxy (--socks5-upstream)
    Socks5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Compact,
    Json,
}

#[derive(Debug, Parser, Clone)]
#[command(
    name = "trojan-ws",
    version,
    about = "Fast, resilient Trojan-over-WebSocket VPN/proxy server & opencode-ready client"
)]
pub struct RootCli {
    #[command(subcommand)]
    pub command: SubCmd,
}

#[derive(Debug, Subcommand, Clone)]
pub enum SubCmd {
    /// Run the Trojan-over-WebSocket server (Colab / cloud / PC)
    Server(Cli),
    /// Run the local HTTP/HTTPS + SOCKS5h proxy client (for opencode, curl, browsers)
    Client(ClientCli),
}

#[derive(Debug, Args, Clone)]
pub struct ClientCli {
    /// Share URI printed by `trojan-ws server` (e.g. trojan://pw@host:443?security=tls&type=ws&path=...)
    #[arg(long, env = "TROJAN_URI")]
    pub uri: String,

    /// Local HTTP/HTTPS proxy listen address (for HTTP_PROXY / HTTPS_PROXY)
    #[arg(long, env = "HTTP_LISTEN", default_value = "127.0.0.1:10809")]
    pub http_listen: SocketAddr,

    /// Local SOCKS5h proxy listen address (for ALL_PROXY)
    #[arg(long, env = "SOCKS_LISTEN", default_value = "127.0.0.1:10808")]
    pub socks_listen: SocketAddr,

    /// Maximum concurrent proxied connections
    #[arg(long, env = "MAX_CONNECTIONS", default_value_t = 1024)]
    pub max_connections: usize,

    /// Connect & handshake timeout in seconds
    #[arg(long, env = "CONNECT_TIMEOUT_SECS", default_value_t = 15)]
    pub connect_timeout_secs: u64,

    /// Idle timeout for active streams in seconds
    #[arg(long, env = "IDLE_TIMEOUT_SECS", default_value_t = 180)]
    pub idle_timeout_secs: u64,

    /// Log level filter (error, warn, info, debug, trace)
    #[arg(long, env = "LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Log output format
    #[arg(long, env = "LOG_FORMAT", value_enum, default_value_t = LogFormat::Compact)]
    pub log_format: LogFormat,

    /// Stats log interval in seconds (0 disables periodic stats)
    #[arg(long, env = "STATS_INTERVAL_SECS", default_value_t = 300)]
    pub stats_interval_secs: u64,
}

#[derive(Debug, Args, Clone)]
pub struct Cli {
    /// Tunnel backend to expose the local WebSocket server
    #[arg(long, env = "TUNNEL_MODE", value_enum, default_value_t = TunnelMode::Trycloudflare)]
    pub tunnel: TunnelMode,

    /// Outbound egress mode for external requests made by the server
    #[arg(long, env = "EGRESS_MODE", value_enum, default_value_t = EgressMode::Warp)]
    pub egress: EgressMode,

    /// Local SOCKS5 bind address for the auto-managed Cloudflare WARP proxy (when --egress warp)
    #[arg(long, env = "WARP_LISTEN", default_value = "127.0.0.1:18080")]
    pub warp_listen: SocketAddr,

    /// Optional Cloudflare WARP WireGuard endpoint override (e.g. 162.159.192.1:2408)
    #[arg(long, env = "WARP_ENDPOINT")]
    pub warp_endpoint: Option<String>,

    /// Optional explicit path to wgcf binary (auto-downloaded if omitted & missing)
    #[arg(long, env = "WGCF_PATH")]
    pub wgcf_path: Option<PathBuf>,

    /// Optional explicit path to wireproxy binary (auto-downloaded if omitted & missing)
    #[arg(long, env = "WIREPROXY_PATH")]
    pub wireproxy_path: Option<PathBuf>,

    /// External SOCKS5 upstream proxy address (required when --egress socks5)
    #[arg(long, env = "SOCKS5_UPSTREAM")]
    pub socks5_upstream: Option<SocketAddr>,

    /// Trojan password (auto-generated if omitted)
    #[arg(long, env = "TROJAN_PASSWORD")]
    pub password: Option<String>,

    /// WebSocket upgrade path (must start with '/'; auto-generated if omitted)
    #[arg(long, env = "WS_PATH")]
    pub ws_path: Option<String>,

    /// Local listen address (use port 0 to let the OS pick a free port)
    #[arg(long, env = "LISTEN_ADDR", default_value = "127.0.0.1:0")]
    pub listen: SocketAddr,

    /// Label appended as #fragment in generated trojan:// share URIs
    #[arg(long, env = "NODE_LABEL", default_value = "trojan-ws")]
    pub label: String,

    /// ngrok authtoken (required when --tunnel ngrok)
    #[arg(long, env = "NGROK_AUTHTOKEN")]
    pub ngrok_authtoken: Option<String>,

    /// Optional reserved ngrok domain (e.g. my-node.ngrok-free.app)
    #[arg(long, env = "NGROK_DOMAIN")]
    pub ngrok_domain: Option<String>,

    /// Optional explicit path to cloudflared binary (auto-downloaded if omitted & missing)
    #[arg(long, env = "CLOUDFLARED_PATH")]
    pub cloudflared_path: Option<PathBuf>,

    /// Cache directory for auto-downloaded cloudflared binary
    #[arg(long, env = "CACHE_DIR")]
    pub cache_dir: Option<PathBuf>,

    /// Maximum concurrent client connections
    #[arg(long, env = "MAX_CONNECTIONS", default_value_t = 1024)]
    pub max_connections: usize,

    /// Outbound TCP connect timeout in seconds
    #[arg(long, env = "CONNECT_TIMEOUT_SECS", default_value_t = 10)]
    pub connect_timeout_secs: u64,

    /// Idle timeout for TCP/UDP relays in seconds
    #[arg(long, env = "IDLE_TIMEOUT_SECS", default_value_t = 180)]
    pub idle_timeout_secs: u64,

    /// Allow dialing loopback/private/link-local targets (disabled by default for safety)
    #[arg(long, env = "ALLOW_PRIVATE", default_value_t = false)]
    pub allow_private: bool,

    /// Log level filter (error, warn, info, debug, trace)
    #[arg(long, env = "LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Log output format
    #[arg(long, env = "LOG_FORMAT", value_enum, default_value_t = LogFormat::Compact)]
    pub log_format: LogFormat,

    /// Stats log interval in seconds (0 disables periodic stats)
    #[arg(long, env = "STATS_INTERVAL_SECS", default_value_t = 300)]
    pub stats_interval_secs: u64,

    /// Maximum backoff seconds between tunnel reconnect attempts
    #[arg(long, env = "TUNNEL_MAX_BACKOFF_SECS", default_value_t = 60)]
    pub tunnel_max_backoff_secs: u64,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub tunnel: TunnelMode,
    pub egress: EgressMode,
    pub warp_listen: SocketAddr,
    pub warp_endpoint: Option<String>,
    pub wgcf_path: Option<PathBuf>,
    pub wireproxy_path: Option<PathBuf>,
    pub socks5_upstream: Option<SocketAddr>,
    pub password: String,
    pub password_generated: bool,
    pub password_hash_hex: [u8; 56],
    pub ws_path: String,
    pub ws_path_generated: bool,
    pub listen: SocketAddr,
    pub label: String,
    pub ngrok_authtoken: Option<String>,
    pub ngrok_domain: Option<String>,
    pub cloudflared_path: Option<PathBuf>,
    pub cache_dir: PathBuf,
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub allow_private: bool,
    pub log_level: String,
    pub log_format: LogFormat,
    pub stats_interval: Option<Duration>,
    pub tunnel_max_backoff: Duration,
}

impl AppConfig {
    pub fn from_cli(cli: Cli) -> Result<Self> {
        if cli.max_connections == 0 {
            bail!("--max-connections must be >= 1");
        }
        if cli.connect_timeout_secs == 0 {
            bail!("--connect-timeout-secs must be >= 1");
        }
        if cli.idle_timeout_secs == 0 {
            bail!("--idle-timeout-secs must be >= 1");
        }

        let (password, password_generated) = match cli.password {
            Some(p) if !p.is_empty() => (p, false),
            _ => (random_hex(16), true),
        };

        let (ws_path, ws_path_generated) = match cli.ws_path {
            Some(p) if !p.is_empty() => {
                let normalized = if p.starts_with('/') {
                    p
                } else {
                    format!("/{p}")
                };
                (normalized, false)
            }
            _ => (format!("/{}", random_hex(8)), true),
        };

        if ws_path.contains('?') || ws_path.contains('#') || ws_path.contains(' ') {
            bail!("--ws-path must not contain '?', '#', or whitespace");
        }

        let ngrok_authtoken = cli.ngrok_authtoken.filter(|s| !s.trim().is_empty());
        if cli.tunnel == TunnelMode::Ngrok && ngrok_authtoken.is_none() {
            bail!(
                "--tunnel ngrok requires an authtoken via --ngrok-authtoken or NGROK_AUTHTOKEN env var"
            );
        }

        if cli.egress == EgressMode::Socks5 && cli.socks5_upstream.is_none() {
            bail!("--egress socks5 requires --socks5-upstream <ip:port> or SOCKS5_UPSTREAM env var");
        }

        let cache_dir = cli.cache_dir.unwrap_or_else(default_cache_dir);
        let password_hash_hex = crate::protocol::trojan::hash_password_hex(&password);

        // Sanity check that label isn't blank
        let label = if cli.label.trim().is_empty() {
            "trojan-ws".to_string()
        } else {
            cli.label.trim().to_string()
        };

        let stats_interval = (cli.stats_interval_secs > 0)
            .then(|| Duration::from_secs(cli.stats_interval_secs));

        Ok(Self {
            tunnel: cli.tunnel,
            egress: cli.egress,
            warp_listen: cli.warp_listen,
            warp_endpoint: cli.warp_endpoint.filter(|s| !s.trim().is_empty()),
            wgcf_path: cli.wgcf_path,
            wireproxy_path: cli.wireproxy_path,
            socks5_upstream: cli.socks5_upstream,
            password,
            password_generated,
            password_hash_hex,
            ws_path,
            ws_path_generated,
            listen: cli.listen,
            label,
            ngrok_authtoken,
            ngrok_domain: cli.ngrok_domain.filter(|s| !s.trim().is_empty()),
            cloudflared_path: cli.cloudflared_path,
            cache_dir,
            max_connections: cli.max_connections,
            connect_timeout: Duration::from_secs(cli.connect_timeout_secs),
            idle_timeout: Duration::from_secs(cli.idle_timeout_secs),
            allow_private: cli.allow_private,
            log_level: cli.log_level,
            log_format: cli.log_format,
            stats_interval,
            tunnel_max_backoff: Duration::from_secs(cli.tunnel_max_backoff_secs.max(5)),
        })
    }

    pub fn validate_target_ip(&self, ip: IpAddr) -> Result<()> {
        if self.allow_private {
            return Ok(());
        }
        let blocked = match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || v4.is_unspecified()
                    || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.to_ipv4_mapped()
                        .map(|v4| {
                            v4.is_loopback()
                                || v4.is_private()
                                || v4.is_link_local()
                                || v4.is_unspecified()
                        })
                        .unwrap_or(false)
            }
        };
        if blocked {
            bail!("target IP {ip} is blocked (private/loopback/link-local); pass --allow-private to override");
        }
        Ok(())
    }

    pub fn redacted_password(&self) -> String {
        mask_secret(&self.password)
    }

    pub fn ensure_cache_dir(&self) -> Result<()> {
        std::fs::create_dir_all(&self.cache_dir)
            .with_context(|| format!("failed to create cache dir {}", self.cache_dir.display()))
    }

    pub fn effective_socks5_upstream(&self) -> Option<SocketAddr> {
        match self.egress {
            EgressMode::Warp => Some(self.warp_listen),
            EgressMode::Socks5 => self.socks5_upstream,
            EgressMode::Direct => None,
        }
    }

    pub fn egress_label(&self) -> String {
        match self.egress {
            EgressMode::Warp => format!("warp (Cloudflare WARP via {})", self.warp_listen),
            EgressMode::Direct => "direct (server IP)".to_string(),
            EgressMode::Socks5 => match self.socks5_upstream {
                Some(addr) => format!("socks5 ({addr})"),
                None => "socks5".to_string(),
            },
        }
    }
}

pub fn mask_secret(s: &str) -> String {
    let len = s.len();
    if len <= 6 {
        "***".to_string()
    } else {
        format!("{}***{} ({} chars)", &s[..2], &s[len - 2..], len)
    }
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("trojan-ws");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".cache").join("trojan-ws");
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("trojan-ws");
        }
    }
    std::env::temp_dir().join("trojan-ws")
}
