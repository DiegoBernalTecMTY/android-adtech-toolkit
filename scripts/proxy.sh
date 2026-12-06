#!/usr/bin/env bash
# Point the emulator at mitmproxy (on) or give it direct internet (off).
# With the proxy ON but mitmproxy not running, apps have no internet (e.g. Maps shows a beige map).
# Usage: scripts/proxy.sh on|off|status [port]
set -euo pipefail
case "${1:-status}" in
  on)  adb shell settings put global http_proxy "10.0.2.2:${2:-8080}" ;;
  off) adb shell settings put global http_proxy :0 ;;
  status) ;;
  *) echo "usage: $0 on|off|status [port]" >&2; exit 1 ;;
esac
echo "emulator proxy: $(adb shell settings get global http_proxy | tr -d '\r')"
lsof -nP -iTCP:"${2:-8080}" -sTCP:LISTEN >/dev/null 2>&1 && echo "mitmproxy: listening" || echo "mitmproxy: NOT running"
