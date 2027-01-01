#!/usr/bin/env bash
# trojan-ws.sh — One-command installer & background runner for trojan-ws
# Supports: Linux x86_64 (Colab/Kaggle/PC), Linux arm64, Termux / Android arm64-v8a
# Repo:     https://github.com/juagamesacc-pixel/trojan-ws
set -euo pipefail

REPO="${TROJAN_WS_REPO:-juagamesacc-pixel/trojan-ws}"
DEFAULT_VERSION="${TROJAN_WS_VERSION:-v0.1.3}"
INSTALL_DIR="${TROJAN_WS_INSTALL_DIR:-$HOME/.local/bin}"
BIN_PATH="$INSTALL_DIR/trojan-ws"
CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/trojan-ws"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/trojan-ws"

PROXY_ENV_FILE="$CONFIG_DIR/proxy.env"
CLIENT_URI_FILE="$CONFIG_DIR/client.uri"
SERVER_URI_FILE="$CONFIG_DIR/server.uri"
CLIENT_CONF_FILE="$CONFIG_DIR/client.conf"

SERVER_PID_FILE="$STATE_DIR/server.pid"
CLIENT_PID_FILE="$STATE_DIR/client.pid"
SERVER_LOG_FILE="$STATE_DIR/server.log"
CLIENT_LOG_FILE="$STATE_DIR/client.log"

DEFAULT_HTTP_LISTEN="127.0.0.1:10809"
DEFAULT_SOCKS_LISTEN="127.0.0.1:10808"

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR"

log()  { printf '[trojan-ws] %s\n' "$*"; }
warn() { printf '[trojan-ws] WARN: %s\n' "$*" >&2; }
err()  { printf '[trojan-ws] ERROR: %s\n' "$*" >&2; exit 1; }

is_android() {
  # Termux sets TERMUX_VERSION / PREFIX containing com.termux; AntiGem uses in.antigem.
  [[ -n "${TERMUX_VERSION:-}" ]] \
    || [[ -d /system/bin && -d /system/lib64 ]] \
    || [[ "$(uname -o 2>/dev/null || true)" == "Android" ]]
}

detect_asset() {
  local os arch
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"

  case "$os" in
    linux)
      if is_android; then
        case "$arch" in
          aarch64|arm64) echo "trojan-ws-android-arm64-v8a" ;;
          *) err "Unsupported Android architecture: $arch (only arm64-v8a is built)" ;;
        esac
      else
        case "$arch" in
          x86_64|amd64) echo "trojan-ws-linux-x86_64" ;;
          aarch64|arm64) echo "trojan-ws-termux-arm64-v8a" ;;
          *) err "Unsupported Linux architecture: $arch" ;;
        esac
      fi
      ;;
    mingw*|msys*|cygwin*)
      echo "trojan-ws-windows-x86_64.exe"
      ;;
    *)
      err "Unsupported OS: $os (supported: Linux x86_64/arm64, Android/Termux arm64-v8a, Windows x86_64)"
      ;;
  esac
}

ensure_path_hint() {
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *)
      warn "$INSTALL_DIR is not on your PATH. Add it with:"
      warn "  export PATH=\"$INSTALL_DIR:\$PATH\""
      ;;
  esac
}

download_url_for() {
  local asset="$1"
  local version="${2:-$DEFAULT_VERSION}"
  if [[ "$version" == "latest" ]]; then
    echo "https://github.com/$REPO/releases/latest/download/$asset"
  else
    echo "https://github.com/$REPO/releases/download/$version/$asset"
  fi
}

cmd_install() {
  local version="$DEFAULT_VERSION"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version|-v) version="${2:-}"; shift 2 ;;
      *) err "Unknown install flag: $1" ;;
    esac
  done

  command -v curl >/dev/null 2>&1 || err "curl is required to download trojan-ws"

  local asset url tmp
  asset="$(detect_asset)"
  url="$(download_url_for "$asset" "$version")"
  tmp="$INSTALL_DIR/.trojan-ws.tmp.$$"

  log "Detected asset: $asset"
  log "Downloading: $url"
  curl -fSL --retry 3 --retry-delay 2 -o "$tmp" "$url" || {
    rm -f "$tmp"
    err "Download failed. Check release assets at https://github.com/$REPO/releases"
  }

  chmod 755 "$tmp"
  mv -f "$tmp" "$BIN_PATH"
  log "Installed to: $BIN_PATH"
  "$BIN_PATH" --version || true
  ensure_path_hint
}

ensure_installed() {
  local target_ver="${DEFAULT_VERSION#v}"
  local current_ver=""
  if [[ ! -x "$BIN_PATH" ]]; then
    if command -v trojan-ws >/dev/null 2>&1; then
      BIN_PATH="$(command -v trojan-ws)"
    else
      cmd_install --version "$DEFAULT_VERSION"
      return
    fi
  fi

  if [[ "$DEFAULT_VERSION" != "latest" ]]; then
    current_ver="$("$BIN_PATH" --version 2>/dev/null | awk '{print $2}' || true)"
    if [[ -n "$current_ver" && "$current_ver" != "$target_ver" ]]; then
      log "Installed version ($current_ver) differs from required ($target_ver); updating..."
      cmd_install --version "$DEFAULT_VERSION"
    fi
  fi
}

pid_running() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] || return 1
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null
}

stop_one() {
  local name="$1" pid_file="$2"
  if ! pid_running "$pid_file"; then
    rm -f "$pid_file"
    log "$name is not running"
    return 0
  fi
  local pid
  pid="$(cat "$pid_file")"
  log "Stopping $name (PID $pid)..."
  kill -TERM "$pid" 2>/dev/null || true
  local i
  for i in $(seq 1 20); do
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$pid_file"
      log "$name stopped"
      return 0
    fi
    sleep 0.25
  done
  kill -KILL "$pid" 2>/dev/null || true
  rm -f "$pid_file"
  log "$name force-stopped"
}

write_proxy_env() {
  local http_addr="$1"
  local socks_addr="$2"
  cat >"$PROXY_ENV_FILE" <<EOF
export HTTP_PROXY="http://$http_addr"
export HTTPS_PROXY="http://$http_addr"
export http_proxy="http://$http_addr"
export https_proxy="http://$http_addr"
export ALL_PROXY="socks5h://$socks_addr"
export all_proxy="socks5h://$socks_addr"
export NO_PROXY="localhost,127.0.0.1,::1"
export no_proxy="localhost,127.0.0.1,::1"
EOF
  chmod 600 "$PROXY_ENV_FILE"
}

print_proxy_env() {
  cat "$PROXY_ENV_FILE"
}

cmd_server() {
  ensure_installed

  local tunnel="trycloudflare"
  local egress="warp"
  local -a args=()
  local saw_tunnel=0
  local saw_egress=0
  local has_cloudflared_path=0
  local i=0
  local argv=("$@")
  while [[ $i -lt ${#argv[@]} ]]; do
    case "${argv[$i]}" in
      --tunnel)
        saw_tunnel=1
        tunnel="${argv[$((i+1))]:-trycloudflare}"
        args+=("${argv[$i]}" "$tunnel")
        i=$((i+2))
        ;;
      --egress)
        saw_egress=1
        egress="${argv[$((i+1))]:-warp}"
        args+=("${argv[$i]}" "$egress")
        i=$((i+2))
        ;;
      --cloudflared-path)
        has_cloudflared_path=1
        args+=("${argv[$i]}" "${argv[$((i+1))]:-}")
        i=$((i+2))
        ;;
      *)
        args+=("${argv[$i]}")
        i=$((i+1))
        ;;
    esac
  done
  if [[ $saw_tunnel -eq 0 ]]; then
    args=(--tunnel "$tunnel" "${args[@]}")
  fi
  if [[ $saw_egress -eq 0 ]]; then
    args=(--egress "$egress" "${args[@]}")
  fi

  # On Android/Termux, upstream Linux cloudflared lacks /etc/resolv.conf DNS.
  if [[ "$tunnel" == "trycloudflare" && $has_cloudflared_path -eq 0 ]] && is_android; then
    if ! command -v cloudflared >/dev/null 2>&1; then
      warn "On Android/Termux, trycloudflare needs Termux's patched cloudflared package."
      err  "Run 'pkg install cloudflared' first (or pass --tunnel ngrok / --cloudflared-path <bin>)."
    fi
  fi

  if pid_running "$SERVER_PID_FILE"; then
    stop_one "server" "$SERVER_PID_FILE"
  fi

  : >"$SERVER_LOG_FILE"
  chmod 600 "$SERVER_LOG_FILE"

  log "Starting trojan-ws server in background (tunnel=$tunnel, egress=$egress)..."
  nohup "$BIN_PATH" server "${args[@]}" </dev/null >>"$SERVER_LOG_FILE" 2>&1 &
  local pid=$!
  echo "$pid" >"$SERVER_PID_FILE"

  if [[ "$tunnel" == "none" ]]; then
    sleep 1
    if ! kill -0 "$pid" 2>/dev/null; then
      tail -n 30 "$SERVER_LOG_FILE" >&2 || true
      err "trojan-ws server exited immediately"
    fi
    log "Server running (PID $pid). Log: $SERVER_LOG_FILE"
    return 0
  fi

  local uri=""
  for i in $(seq 1 40); do
    if ! kill -0 "$pid" 2>/dev/null; then
      tail -n 30 "$SERVER_LOG_FILE" >&2 || true
      rm -f "$SERVER_PID_FILE"
      err "trojan-ws server exited before tunnel became ready"
    fi
    uri="$(grep -m1 'Share URI' "$SERVER_LOG_FILE" | sed 's/.*Share URI[[:space:]]*:[[:space:]]*//' | tr -d '\r' || true)"
    if [[ -n "$uri" ]]; then
      break
    fi
    sleep 1
  done

  if [[ -n "$uri" ]]; then
    printf '%s\n' "$uri" >"$SERVER_URI_FILE"
    chmod 600 "$SERVER_URI_FILE"
    log "Server READY (PID $pid)"
    log "Saved URI : $SERVER_URI_FILE"
    log "Log file  : $SERVER_LOG_FILE"
    echo ""
    sed -n '/^===/,/^===/p' "$SERVER_LOG_FILE" || echo "Share URI: $uri"
  else
    warn "Server is still starting (PID $pid). Check progress with: $0 logs server"
  fi
}

cmd_client() {
  ensure_installed

  local uri=""
  local http_listen="$DEFAULT_HTTP_LISTEN"
  local socks_listen="$DEFAULT_SOCKS_LISTEN"
  local -a extra_args=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --uri) uri="${2:-}"; shift 2 ;;
      --http-listen) http_listen="${2:-}"; shift 2 ;;
      --socks-listen) socks_listen="${2:-}"; shift 2 ;;
      *) extra_args+=("$1"); shift ;;
    esac
  done

  if [[ -z "$uri" && -f "$CLIENT_URI_FILE" ]]; then
    uri="$(cat "$CLIENT_URI_FILE")"
    log "Reusing saved URI from $CLIENT_URI_FILE"
  fi
  [[ -n "$uri" ]] || err "Missing --uri 'trojan://...' (and no saved URI at $CLIENT_URI_FILE)"

  printf '%s\n' "$uri" >"$CLIENT_URI_FILE"
  chmod 600 "$CLIENT_URI_FILE"
  cat >"$CLIENT_CONF_FILE" <<EOF
HTTP_LISTEN=$http_listen
SOCKS_LISTEN=$socks_listen
EOF
  chmod 600 "$CLIENT_CONF_FILE"
  write_proxy_env "$http_listen" "$socks_listen"

  if pid_running "$CLIENT_PID_FILE"; then
    stop_one "client" "$CLIENT_PID_FILE"
  fi

  : >"$CLIENT_LOG_FILE"
  chmod 600 "$CLIENT_LOG_FILE"

  log "Starting trojan-ws client in background..."
  nohup "$BIN_PATH" client \
    --uri "$uri" \
    --http-listen "$http_listen" \
    --socks-listen "$socks_listen" \
    "${extra_args[@]}" \
    </dev/null >>"$CLIENT_LOG_FILE" 2>&1 &
  local pid=$!
  echo "$pid" >"$CLIENT_PID_FILE"

  sleep 1
  if ! kill -0 "$pid" 2>/dev/null; then
    tail -n 30 "$CLIENT_LOG_FILE" >&2 || true
    rm -f "$CLIENT_PID_FILE"
    err "trojan-ws client exited immediately"
  fi

  log "Client READY (PID $pid)"
  log "Saved proxy env : $PROXY_ENV_FILE"
  log "Saved URI       : $CLIENT_URI_FILE"
  log "Log file        : $CLIENT_LOG_FILE"
  echo ""
  echo "Load proxy env vars into your current shell:"
  echo "  source \"$PROXY_ENV_FILE\""
  echo ""
  echo "Or copy & run directly:"
  print_proxy_env
  echo "opencode"
  echo ""
  echo "Verify routing:"
  echo "  curl -s https://api.ipify.org; echo"
}

cmd_stop() {
  local target="${1:-all}"
  case "$target" in
    server) stop_one "server" "$SERVER_PID_FILE" ;;
    client) stop_one "client" "$CLIENT_PID_FILE" ;;
    all|both)
      stop_one "client" "$CLIENT_PID_FILE"
      stop_one "server" "$SERVER_PID_FILE"
      ;;
    *) err "Usage: $0 stop [server|client|all]" ;;
  esac
}

cmd_status() {
  if pid_running "$SERVER_PID_FILE"; then
    log "server : RUNNING (PID $(cat "$SERVER_PID_FILE"))  log=$SERVER_LOG_FILE"
    [[ -f "$SERVER_URI_FILE" ]] && log "  uri  : $(cat "$SERVER_URI_FILE")"
  else
    log "server : STOPPED"
  fi

  if pid_running "$CLIENT_PID_FILE"; then
    log "client : RUNNING (PID $(cat "$CLIENT_PID_FILE"))  log=$CLIENT_LOG_FILE"
    [[ -f "$CLIENT_CONF_FILE" ]] && log "  cfg  : $(tr '\n' ' ' <"$CLIENT_CONF_FILE")"
    [[ -f "$PROXY_ENV_FILE" ]] && log "  env  : $PROXY_ENV_FILE"
  else
    log "client : STOPPED"
  fi

  if [[ -x "$BIN_PATH" ]]; then
    log "binary : $BIN_PATH ($("$BIN_PATH" --version 2>/dev/null || echo unknown))"
  else
    log "binary : NOT INSTALLED ($BIN_PATH)"
  fi
}

cmd_logs() {
  local target="${1:-}"
  case "$target" in
    server)
      [[ -f "$SERVER_LOG_FILE" ]] || err "No server log at $SERVER_LOG_FILE"
      tail -n 50 "$SERVER_LOG_FILE"
      ;;
    client)
      [[ -f "$CLIENT_LOG_FILE" ]] || err "No client log at $CLIENT_LOG_FILE"
      tail -n 50 "$CLIENT_LOG_FILE"
      ;;
    *)
      err "Usage: $0 logs <server|client>"
      ;;
  esac
}

cmd_env() {
  if [[ -f "$PROXY_ENV_FILE" ]]; then
    print_proxy_env
  else
    err "No saved proxy env yet. Run: $0 client --uri 'trojan://...'"
  fi
}

usage() {
  cat <<EOF
Usage: $0 <command> [options]

Commands:
  install [--version vX.Y.Z]       Download & install the right trojan-ws binary to $INSTALL_DIR
  server  [trojan-ws server args]  Start server in background with nohup
            [--egress MODE]        Outbound IP mode: warp (default), direct, socks5
            [--warp-listen ADDR]   Local WARP SOCKS5 port (default: 127.0.0.1:18080)
            [--warp-endpoint ADDR] Optional WARP endpoint override (e.g. 162.159.192.1:2408)
            [--socks5-upstream A]  External SOCKS5 proxy address (when --egress socks5)
            [--tunnel MODE]        Inbound tunnel: trycloudflare (default), ngrok, none
  client  --uri 'trojan://...'     Start client in background with nohup & save proxy env vars
            [--http-listen ADDR]   HTTP/HTTPS proxy address (default: $DEFAULT_HTTP_LISTEN)
            [--socks-listen ADDR]  SOCKS5h proxy address    (default: $DEFAULT_SOCKS_LISTEN)
  stop    [server|client|all]      Stop background process(es) (default: all)
  status                           Show server/client running status, PIDs, and paths
  logs    <server|client>          Show last 50 lines of server or client log
  env                              Print saved proxy export lines (eval "\$($0 env)")
  help                             Show this help message

One-line examples:
  # Primary (Colab server exits through Cloudflare WARP IPs, reached via trycloudflare)
  bash <(curl -fsSL https://raw.githubusercontent.com/$REPO/main/trojan-ws.sh) server --egress warp --tunnel trycloudflare --label colab

  # Secondary (original direct egress, no WARP)
  bash <(curl -fsSL https://raw.githubusercontent.com/$REPO/main/trojan-ws.sh) server --egress direct --tunnel trycloudflare --label colab

  # With ngrok tunnel + Cloudflare WARP egress
  NGROK_AUTHTOKEN="your_token" bash <(curl -fsSL https://raw.githubusercontent.com/$REPO/main/trojan-ws.sh) server --egress warp --tunnel ngrok --label colab

Saved files:
  Binary     : $BIN_PATH
  Proxy env  : $PROXY_ENV_FILE
  Client URI : $CLIENT_URI_FILE
  Server URI : $SERVER_URI_FILE
  Logs/PIDs  : $STATE_DIR/
EOF
}

case "${1:-help}" in
  install) shift; cmd_install "$@" ;;
  server)  shift; cmd_server "$@" ;;
  client)  shift; cmd_client "$@" ;;
  stop)    shift; cmd_stop "$@" ;;
  status)  shift; cmd_status "$@" ;;
  logs)    shift; cmd_logs "$@" ;;
  env)     shift; cmd_env "$@" ;;
  -h|--help|help) usage ;;
  *) err "Unknown command: $1 (run '$0 help' for usage)" ;;
esac
