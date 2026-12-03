#!/usr/bin/env bash
set -euo pipefail

# 使用方法：
#   ./launch-orca-macos.sh https://orca.example.com
# 或提前设置环境变量 ORCA_SELF_HOSTED_URL。

SELF_HOSTED_URL="${1:-${ORCA_SELF_HOSTED_URL:-}}"
if [[ -z "$SELF_HOSTED_URL" ]]; then
  echo "Usage: $0 https://orca.example.com" >&2
  exit 1
fi
SELF_HOSTED_URL="${SELF_HOSTED_URL%/}"

APP_BIN="${ORCA_APP_BIN:-/Applications/Orca.app/Contents/MacOS/Orca}"
if [[ ! -x "$APP_BIN" ]]; then
  echo "Orca.app not found at $APP_BIN. Set ORCA_APP_BIN if installed elsewhere." >&2
  exit 1
fi

export ORCA_CLOUD_API_URL="$SELF_HOSTED_URL"
export ORCA_RELAY_URL="$SELF_HOSTED_URL"
export ORCA_CONNECTOR_URL="${ORCA_CONNECTOR_URL:-$SELF_HOSTED_URL}"
export ORCA_MOBILE_PUSH_MODE="${ORCA_MOBILE_PUSH_MODE:-disabled}"

echo "Launching Orca Desktop -> $SELF_HOSTED_URL (connector=$ORCA_CONNECTOR_URL, push=$ORCA_MOBILE_PUSH_MODE)"
nohup "$APP_BIN" >/dev/null 2>&1 &
