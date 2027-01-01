# trojan-ws

Fast, resilient, single-binary **Trojan-over-WebSocket** VPN/proxy **server & client** in Rust, built for Google Colab, Kaggle, cloud VMs, Android/Termux, Linux/Windows PCs, and **opencode** integration.

## Features

- **Single binary with `server` and `client` modes** (zero external runtime deps, pure-Rust `rustls` + bundled `webpki-roots` Mozilla CAs — no OpenSSL).
- **opencode-ready local client** (`trojan-ws client`):
  - **HTTP/HTTPS proxy** (`HTTP_PROXY` / `HTTPS_PROXY`): supports both `CONNECT` tunneling (HTTPS, websearch, LLM APIs, SSE streaming, WebSockets) and plain HTTP absolute-URI forwarding.
  - **SOCKS5h proxy** (`ALL_PROXY`): remote DNS resolution (no DNS leaks) for IPv4, Domain, and IPv6.
  - **1-RTT coalesced Trojan header** + 32 KiB streaming relay buffers.
- **Cloudflare WARP outbound egress (primary/default)** (`trojan-ws server`):
  - `--egress warp` *(default)*: Routes every external TCP request from the server (e.g., Google Colab) through **Cloudflare WARP** so websites see a Cloudflare IP instead of Colab's Google Cloud IP. Automatically downloads and manages `wgcf` + `wireproxy` (zero root, zero TUN device required) and caches the WARP identity under `~/.cache/trojan-ws/warp/`. Direct UDP relay is blocked in WARP/SOCKS5 mode so the server's real IP cannot leak.
  - `--egress direct` *(secondary)*: Original behavior — connects directly from the server's own IP (no WARP).
  - `--egress socks5 --socks5-upstream 127.0.0.1:40000`: Routes outbound requests through an existing external SOCKS5 proxy (such as `warp-cli` proxy mode).
- **Two built-in server tunnel options** (`trojan-ws server`, used to reach the server):
  - `--tunnel trycloudflare` *(default)*: Cloudflare Quick Tunnel (`https://*.trycloudflare.com`); auto-downloads `cloudflared` on Linux/Windows if missing. On **Android/Termux**, run `pkg install cloudflared` once so DNS resolves via `$PREFIX/etc/resolv.conf`.
  - `--tunnel ngrok`: Embedded official **ngrok Rust SDK** (`ngrok 0.19`, no external ngrok binary required; just supply `NGROK_AUTHTOKEN`).
  - `--tunnel none`: Local WebSocket server only.
- **Standard client compatibility**: Outputs a `trojan://` URI compatible with `trojan-ws client`, **v2rayN**, **sing-box**, **Clash Meta / Mihomo**, **NekoBox**, and **Shadowrocket**.
- **Failure-proof & efficient**:
  - Constant-time SHA-224 auth (`subtle`), exponential-backoff tunnel reconnection, lock-free `AtomicU64` stats, concurrency semaphore limits, SSRF private/loopback guard, `SIGINT`/`SIGTERM` graceful shutdown, panic hook.
  - Concise, structured logs (`compact` / `json`) with crate noise suppressed and secrets masked.

---

## One-Command Setup (`trojan-ws.sh`)

Download the helper script once (works on **Colab / Kaggle / Linux x86_64**, **Linux arm64**, and **Android / Termux arm64-v8a**):

```bash
curl -fsSL https://raw.githubusercontent.com/juagamesacc-pixel/trojan-ws/main/trojan-ws.sh -o trojan-ws.sh && chmod +x trojan-ws.sh
```

Or run directly via `bash <(curl ...)`:

### 1. Start the Server (background with `nohup`)

```bash
# Primary (default): Cloudflare WARP outbound egress + trycloudflare tunnel
bash <(curl -fsSL https://raw.githubusercontent.com/juagamesacc-pixel/trojan-ws/main/trojan-ws.sh) server --label colab

# Explicit WARP + trycloudflare
bash <(curl -fsSL https://raw.githubusercontent.com/juagamesacc-pixel/trojan-ws/main/trojan-ws.sh) server --egress warp --tunnel trycloudflare --label colab

# Secondary (original direct IP, no WARP)
bash <(curl -fsSL https://raw.githubusercontent.com/juagamesacc-pixel/trojan-ws/main/trojan-ws.sh) server --egress direct --tunnel trycloudflare --label colab

# Embedded ngrok Rust SDK + Cloudflare WARP egress
NGROK_AUTHTOKEN="your_token" bash <(curl -fsSL https://raw.githubusercontent.com/juagamesacc-pixel/trojan-ws/main/trojan-ws.sh) server --egress warp --tunnel ngrok --label colab
```

> **Note:** On **Android/Termux**, auto-downloading `wgcf`/`wireproxy` is skipped; pass `--wgcf-path` and `--wireproxy-path` or use `--egress direct`. For `trycloudflare` on Termux, install Termux's patched `cloudflared` first:

```bash
pkg install cloudflared
```

The script automatically downloads the right release binary to `~/.local/bin/trojan-ws`, runs it detached with `nohup`, waits for the tunnel URL, saves the URI to `~/.config/trojan-ws/server.uri`, and prints the full connection banner.

### 2. Start the Client (background with `nohup` + save proxy env vars)

```bash
./trojan-ws.sh client --uri 'trojan://...'
```

*(If you've already run it once, `--uri` is optional — it reuses `~/.config/trojan-ws/client.uri`.)*

It starts the client detached with `nohup` and saves all 8 proxy exports to `~/.config/trojan-ws/proxy.env`:

```bash
source ~/.config/trojan-ws/proxy.env
opencode
```

Verify outbound routing:

```bash
curl -s https://api.ipify.org; echo
```

### 3. Manage Background Processes

```bash
./trojan-ws.sh status            # Show server/client PIDs, binary path, and saved files
./trojan-ws.sh logs server       # Last 50 lines of server log
./trojan-ws.sh logs client       # Last 50 lines of client log
./trojan-ws.sh env               # Print saved proxy export commands
./trojan-ws.sh stop server       # Stop server only
./trojan-ws.sh stop client       # Stop client only
./trojan-ws.sh stop              # Stop both server and client
./trojan-ws.sh install           # Only download/update binary in ~/.local/bin/trojan-ws
./trojan-ws.sh install --version v0.1.3
```

### Saved Paths

| Purpose | Path |
|---|---|
| Binary | `~/.local/bin/trojan-ws` |
| Proxy env vars | `~/.config/trojan-ws/proxy.env` |
| Saved client URI | `~/.config/trojan-ws/client.uri` |
| Saved client ports | `~/.config/trojan-ws/client.conf` |
| Saved server URI | `~/.config/trojan-ws/server.uri` |
| Logs & PID files | `~/.local/state/trojan-ws/{server,client}.{log,pid}` |

### Troubleshooting

- **`404` downloading from `releases/latest/download/...`**: Make sure a GitHub Release has been published on the [Releases page](https://github.com/juagamesacc-pixel/trojan-ws/releases) (or pass an explicit tag with `./trojan-ws.sh install --version v0.1.3`).
- **Android / Termux DNS failure on `trycloudflare`**: Use `trojan-ws-android-arm64-v8a` (selected automatically by `trojan-ws.sh`) and install Termux's patched `cloudflared` via `pkg install cloudflared`.

---

## Direct Binary Usage

### Server Outbound Egress Flags

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `--egress` | `EGRESS_MODE` | `warp` | `warp` (Cloudflare WARP), `direct` (server IP), or `socks5` (custom proxy) |
| `--warp-listen` | `WARP_LISTEN` | `127.0.0.1:18080` | Local SOCKS5 bind address for managed `wireproxy` |
| `--warp-endpoint` | `WARP_ENDPOINT` | *(profile default)* | Optional WireGuard endpoint override (e.g. `162.159.192.1:2408`) |
| `--wgcf-path` | `WGCF_PATH` | *(auto-download)* | Explicit path to `wgcf` binary |
| `--wireproxy-path` | `WIREPROXY_PATH` | *(auto-download)* | Explicit path to `wireproxy` binary |
| `--socks5-upstream` | `SOCKS5_UPSTREAM` | *(none)* | External SOCKS5 `ip:port` (required when `--egress socks5`) |

Verify WARP egress from the client after loading `proxy.env`:

```bash
curl -s https://www.cloudflare.com/cdn-cgi/trace | grep -E '^(ip|warp|colo|loc)='
```

### Proxy Environment Variables (for `opencode`, `curl`, `git`, etc.)

```bash
export HTTP_PROXY="http://127.0.0.1:10809"
export HTTPS_PROXY="http://127.0.0.1:10809"
export http_proxy="http://127.0.0.1:10809"
export https_proxy="http://127.0.0.1:10809"
export ALL_PROXY="socks5h://127.0.0.1:10808"
export all_proxy="socks5h://127.0.0.1:10808"
export NO_PROXY="localhost,127.0.0.1,::1"
export no_proxy="localhost,127.0.0.1,::1"
```

### Windows PowerShell

Download `trojan-ws-windows-x86_64.exe` from [Releases](https://github.com/juagamesacc-pixel/trojan-ws/releases):

```powershell
.\trojan-ws-windows-x86_64.exe client --uri "trojan://..."
```

---

## Release Build Targets

Built automatically via [`.github/workflows/build.yml`](.github/workflows/build.yml) (no macOS builds):

| Artifact | Target | Notes |
|---|---|---|
| `trojan-ws-linux-x86_64` | `x86_64-unknown-linux-musl` | Static binary for Colab, Kaggle, Linux PCs |
| `trojan-ws-termux-arm64-v8a` | `aarch64-unknown-linux-musl` | Static ARM64 Linux binary |
| `trojan-ws-android-arm64-v8a` | `aarch64-linux-android` | Native bionic binary (uses Android DNS natively) |
| `trojan-ws-windows-x86_64.exe` | `x86_64-pc-windows-msvc` | Windows x86_64 executable |
