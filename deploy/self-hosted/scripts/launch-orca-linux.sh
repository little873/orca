#!/usr/bin/env bash
set -euo pipefail

SELF_HOSTED_URL="${1:-${ORCA_SELF_HOSTED_URL:-}}"
if [[ -z "$SELF_HOSTED_URL" ]]; then
  echo "Usage: $0 https://orca.example.com" >&2
  exit 1
fi
SELF_HOSTED_URL="${SELF_HOSTED_URL%/}"

ORCA_BIN="${ORCA_BIN:-$(command -v orca-ide || command -v orca || true)}"
if [[ -z "$ORCA_BIN" ]]; then
  echo "orca-ide / orca binary not found on PATH. Set ORCA_BIN to your AppImage or binary path." >&2
  exit 1
fi

export ORCA_CLOUD_API_URL="$SELF_HOSTED_URL"
export ORCA_RELAY_URL="$SELF_HOSTED_URL"
export ORCA_CONNECTOR_URL="${ORCA_CONNECTOR_URL:-$SELF_HOSTED_URL}"
export ORCA_MOBILE_PUSH_MODE="${ORCA_MOBILE_PUSH_MODE:-disabled}"

echo "Launching Orca -> $SELF_HOSTED_URL (connector=$ORCA_CONNECTOR_URL, push=$ORCA_MOBILE_PUSH_MODE)"
exec "$ORCA_BIN" "${@:2}"
