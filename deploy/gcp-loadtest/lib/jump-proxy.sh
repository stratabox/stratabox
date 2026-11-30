#!/usr/bin/env bash
# ProxyCommand helper: tunnels SSH through ctrl bastion (via optional local HTTP proxy).
# Usage: jump-proxy.sh <target_host> <target_port>
set -euo pipefail
TARGET_HOST="$1"
TARGET_PORT="$2"
KEY="${HOME}/.ssh/google_compute_engine"
JUMP_OPTS=(
  -i "${KEY}"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=20
)
if [[ -n "${LOCAL_PROXY_HOST:-}" && -n "${LOCAL_PROXY_PORT:-}" ]] && command -v socat >/dev/null 2>&1; then
  JUMP_OPTS+=(-o "ProxyCommand=socat - PROXY:${LOCAL_PROXY_HOST}:%h:%p,proxyport=${LOCAL_PROXY_PORT}")
fi
exec ssh "${JUMP_OPTS[@]}" -W "${TARGET_HOST}:${TARGET_PORT}" "${USER:-root}@${CTRL_EXTERNAL_IP}"
