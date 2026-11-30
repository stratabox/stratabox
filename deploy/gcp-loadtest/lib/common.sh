#!/usr/bin/env bash
# Shared shell helpers for StrataBox GCP Spot load testing scripts.

log()  { printf '[%s] [INFO] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
warn() { printf '[%s] [WARN] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] [FATAL] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }

load_config() {
  local cfg="${STRATABOX_GCP_CONFIG:-${SCRIPT_DIR}/config.env}"
  if [[ ! -f "${cfg}" ]]; then
    die "Missing config file: ${cfg}. Copy config.env.example -> config.env and set GCP_PROJECT first."
  fi
  # shellcheck source=/dev/null
  source "${cfg}"
  if [[ -n "${LOCAL_PROXY_HOST:-}" && -n "${LOCAL_PROXY_PORT:-}" ]]; then
    export HTTP_PROXY="http://${LOCAL_PROXY_HOST}:${LOCAL_PROXY_PORT}"
    export HTTPS_PROXY="http://${LOCAL_PROXY_HOST}:${LOCAL_PROXY_PORT}"
    export http_proxy="${HTTP_PROXY}"
    export https_proxy="${HTTPS_PROXY}"
    export CLOUDSDK_PROXY_TYPE="http"
    export CLOUDSDK_PROXY_ADDRESS="${LOCAL_PROXY_HOST}"
    export CLOUDSDK_PROXY_PORT="${LOCAL_PROXY_PORT}"
  fi
  if [[ -z "${GCP_PROJECT:-}" ]]; then
    # Fallback to gcloud active project if configured
    GCP_PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
  fi
  [[ -n "${GCP_PROJECT:-}" && "${GCP_PROJECT}" != "(unset)" ]] || \
    die "GCP_PROJECT is empty. Set GCP_PROJECT in ${cfg} or run: gcloud config set project <PROJECT_ID>"
}

load_inventory() {
  local inv="${SCRIPT_DIR}/.state/inventory.env"
  [[ -f "${inv}" ]] || die "Inventory file not found: ${inv}. Run ./01-provision-gcp.sh first."
  # shellcheck source=/dev/null
  source "${inv}"
}

require_gcloud_ready() {
  command -v gcloud >/dev/null 2>&1 || die "'gcloud' CLI not found in PATH."
  local acct
  acct="$(gcloud auth list --filter=status:ACTIVE --format='value(account)' 2>/dev/null || true)"
  if [[ -z "${acct}" ]]; then
    die "No active gcloud account. Please run: gcloud auth login && gcloud config set project <PROJECT_ID>"
  fi
  log "Authenticated gcloud account: ${acct}"
}

resolve_vm_external_ip() {
  local vm="$1"
  if [[ "${vm}" == "${CTRL_NAME:-}" && -n "${CTRL_EXTERNAL_IP:-}" ]]; then
    echo "${CTRL_EXTERNAL_IP}"; return 0
  fi
  if [[ "${vm}" == "${LOADGEN_NAME:-}" && -n "${LOADGEN_EXTERNAL_IP:-}" ]]; then
    echo "${LOADGEN_EXTERNAL_IP}"; return 0
  fi
  if [[ -n "${EDGE_NAMES+x}" ]]; then
    local i
    for i in "${!EDGE_NAMES[@]}"; do
      if [[ "${EDGE_NAMES[$i]}" == "${vm}" && -n "${EDGE_EXTERNAL_IPS[$i]:-}" ]]; then
        echo "${EDGE_EXTERNAL_IPS[$i]}"; return 0
      fi
    done
  fi
  return 1
}

resolve_vm_internal_ip() {
  local vm="$1"
  if [[ "${vm}" == "${CTRL_NAME:-}" && -n "${CTRL_INTERNAL_IP:-}" ]]; then
    echo "${CTRL_INTERNAL_IP}"; return 0
  fi
  if [[ "${vm}" == "${LOADGEN_NAME:-}" && -n "${LOADGEN_INTERNAL_IP:-}" ]]; then
    echo "${LOADGEN_INTERNAL_IP}"; return 0
  fi
  if [[ -n "${EDGE_NAMES+x}" ]]; then
    local i
    for i in "${!EDGE_NAMES[@]}"; do
      if [[ "${EDGE_NAMES[$i]}" == "${vm}" && -n "${EDGE_INTERNAL_IPS[$i]:-}" ]]; then
        echo "${EDGE_INTERNAL_IPS[$i]}"; return 0
      fi
    done
  fi
  return 1
}

build_ssh_opts() {
  SSH_COMMON_OPTS=(
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ServerAliveInterval=15
    -o ServerAliveCountMax=6
    -o ConnectTimeout=20
    -o LogLevel=ERROR
  )
  if [[ -n "${LOCAL_PROXY_HOST:-}" && -n "${LOCAL_PROXY_PORT:-}" ]] && command -v socat >/dev/null 2>&1; then
    SSH_COMMON_OPTS+=(-o "ProxyCommand=socat - PROXY:${LOCAL_PROXY_HOST}:%h:%p,proxyport=${LOCAL_PROXY_PORT}")
  fi
}

gcloud_ssh() {
  local vm="$1"
  shift
  local key="${HOME}/.ssh/google_compute_engine"
  local ext_ip="" int_ip=""
  build_ssh_opts

  if [[ -f "${key}" ]]; then
    if ext_ip="$(resolve_vm_external_ip "${vm}")" && [[ "${ext_ip}" != "NONE" ]]; then
      ssh -i "${key}" "${SSH_COMMON_OPTS[@]}" "${USER:-root}@${ext_ip}" "$*"
      return $?
    fi
    # Private-IP-only VM (--no-address): jump cleanly through ctrl bastion
    if int_ip="$(resolve_vm_internal_ip "${vm}")" && [[ -n "${CTRL_EXTERNAL_IP:-}" ]]; then
      local jump_helper="${SCRIPT_DIR}/lib/jump-proxy.sh"
      CTRL_EXTERNAL_IP="${CTRL_EXTERNAL_IP}" \
      LOCAL_PROXY_HOST="${LOCAL_PROXY_HOST:-}" \
      LOCAL_PROXY_PORT="${LOCAL_PROXY_PORT:-}" \
      ssh -i "${key}" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o ServerAliveInterval=15 \
        -o ServerAliveCountMax=6 \
        -o ConnectTimeout=25 \
        -o LogLevel=ERROR \
        -o "ProxyCommand=${jump_helper} %h %p" \
        "${USER:-root}@${int_ip}" "$*"
      return $?
    fi
  fi

  local extra=()
  if [[ -n "${GCLOUD_SSH_EXTRA_FLAGS:-}" ]]; then
    # shellcheck disable=SC2206
    extra=(${GCLOUD_SSH_EXTRA_FLAGS})
  fi
  local ssh_flags=()
  local opt
  for opt in "${SSH_COMMON_OPTS[@]}"; do
    ssh_flags+=(--ssh-flag="${opt}")
  done
  gcloud compute ssh "${vm}" \
    --project="${GCP_PROJECT}" \
    --zone="${GCP_ZONE}" \
    --quiet \
    "${extra[@]}" \
    "${ssh_flags[@]}" \
    --command="$*"
}

gcloud_scp() {
  local key="${HOME}/.ssh/google_compute_engine"
  build_ssh_opts

  # Fast path for simple 2-arg (or --recurse + 2-arg) scp when VM external IP is known
  local recurse_flag=()
  local args=("$@")
  if [[ "${args[0]:-}" == "--recurse" ]]; then
    recurse_flag=(-r)
    args=("${args[@]:1}")
  fi
  if [[ -f "${key}" && "${#args[@]}" -eq 2 ]]; then
    local src="${args[0]}" dst="${args[1]}" resolved=0
    if [[ "${src}" == *:* ]]; then
      local vm="${src%%:*}" path="${src#*:}" ip=""
      if ip="$(resolve_vm_external_ip "${vm}")"; then
        src="${USER:-root}@${ip}:${path}"; resolved=1
      fi
    fi
    if [[ "${dst}" == *:* ]]; then
      local vm="${dst%%:*}" path="${dst#*:}" ip=""
      if ip="$(resolve_vm_external_ip "${vm}")"; then
        dst="${USER:-root}@${ip}:${path}"; resolved=1
      fi
    fi
    if [[ "${resolved}" -eq 1 ]]; then
      scp -i "${key}" "${SSH_COMMON_OPTS[@]}" "${recurse_flag[@]}" "${src}" "${dst}"
      return $?
    fi
  fi

  local extra=()
  if [[ -n "${GCLOUD_SSH_EXTRA_FLAGS:-}" ]]; then
    # shellcheck disable=SC2206
    extra=(${GCLOUD_SSH_EXTRA_FLAGS})
  fi
  local scp_flags=()
  local opt
  for opt in "${SSH_COMMON_OPTS[@]}"; do
    scp_flags+=(--scp-flag="${opt}")
  done
  gcloud compute scp \
    --project="${GCP_PROJECT}" \
    --zone="${GCP_ZONE}" \
    --quiet \
    "${extra[@]}" \
    "${scp_flags[@]}" \
    "$@"
}

wait_for_ssh() {
  local vm="$1"
  local max_attempts="${2:-40}"
  local attempt
  for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    if gcloud_ssh "${vm}" "echo ready" >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done
  warn "Timed out waiting for SSH on ${vm}"
  return 1
}
