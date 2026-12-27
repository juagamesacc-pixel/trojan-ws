# trojan-ws

Fast, resilient, single-binary **Trojan-over-WebSocket** VPN/proxy **server & client** in Rust, built for Google Colab, Kaggle, cloud VMs, personal PCs, and **opencode** integration.

## Features

- **Single binary with `server` and `client` modes** (zero external runtime deps, pure-Rust `rustls` + bundled `webpki-roots` Mozilla CAs — no OpenSSL).
- **opencode-ready local client** (`trojan-ws client`):
  - **HTTP/HTTPS proxy** (`HTTP_PROXY` / `HTTPS_PROXY`): supports both `CONNECT` tunneling (HTTPS, websearch, LLM APIs, SSE streaming, WebSockets) and plain HTTP absolute-URI forwarding.
  - **SOCKS5h proxy** (`ALL_PROXY`): remote DNS resolution (no DNS leaks) for IPv4, Domain, and IPv6.
  - **1-RTT coalesced Trojan header** + 32 KiB streaming relay buffers.
- **Two built-in server tunnel options** (`trojan-ws server`):
  - `--tunnel trycloudflare` *(default)*: Cloudflare Quick Tunnel (`https://*.trycloudflare.com`); auto-downloads `cloudflared` if missing.
  - `--tunnel ngrok`: Embedded official **ngrok Rust SDK** (no external ngrok binary required; just supply `NGROK_AUTHTOKEN`).
  - `--tunnel none`: Local WebSocket server only.
- **Standard client compatibility**: Outputs a `trojan://` URI compatible with `trojan-ws client`, **v2rayN**, **sing-box**, **Clash Meta / Mihomo**, **NekoBox**, and **Shadowrocket**.
- **Failure-proof & efficient**:
  - Constant-time SHA-224 auth (`subtle`), exponential-backoff tunnel reconnection, lock-free `AtomicU64` stats, concurrency semaphore limits, SSRF private/loopback guard, `SIGINT`/`SIGTERM` graceful shutdown, panic hook.
  - Concise, structured logs (`compact` / `json`) with crate noise suppressed and secrets masked.

## Quick Start

### 1. Start the Server (e.g. Google Colab / Kaggle / cloud VM)

```bash
# Option 1: Cloudflare Quick Tunnel (default)
./trojan-ws server --tunnel trycloudflare --label colab

# Option 2: Embedded ngrok Rust SDK
NGROK_AUTHTOKEN="your_token" ./trojan-ws server --tunnel ngrok --label colab
```

Copy the printed `Share URI` (`trojan://...`).

### 2. Start the Client on your PC / Termux / opencode host

```bash
./trojan-ws client --uri "trojan://..."
```

It listens on:
- HTTP/HTTPS proxy: `http://127.0.0.1:10809`
- SOCKS5h proxy: `socks5h://127.0.0.1:10808`

### 3. Route **opencode** Through It

```bash
export HTTP_PROXY="http://127.0.0.1:10809"
export HTTPS_PROXY="http://127.0.0.1:10809"
export ALL_PROXY="socks5h://127.0.0.1:10808"
export NO_PROXY="localhost,127.0.0.1,::1"
opencode
```

## Building Static Cross-Platform Binaries

Push to GitHub to run `.github/workflows/build.yml`, which builds single-file binaries for:
- `x86_64-unknown-linux-musl` (Colab, Kaggle, Linux PCs)
- `aarch64-unknown-linux-musl` (ARM cloud / servers)
- `x86_64-apple-darwin` & `aarch64-apple-darwin` (macOS)
- `x86_64-pc-windows-msvc` (Windows)
