#!/usr/bin/env bash
# StrataBox Edge Container Entrypoint (Kubernetes DaemonSet & Docker Runtime)
#
# Responsibilities:
# 1. Pass through non-edge subcommands (doctor, layer, etc.) or direct helper scripts unchanged.
# 2. Auto-wire hostPath-mounted Firecracker artifacts under /var/lib/stratabox/store/firecracker
#    when Firecracker/jailer/vmlinux are provided by the host rather than baked into the image.
# 3. Enforce an explicit, non-empty --work-dir (preventing clean_work_dir_on_drop=true data loss).
# 4. When STRATABOX_CONTROL_REGISTER_URL is set, asynchronously wait for local /v1/edge/heartbeat
#    readiness and POST RegisterEdgeRequest to Control Plane POST /v1/watcher/edges/register
#    with retries (plus optional periodic re-registration for in-memory Watcher recovery).
# 5. Replace PID 1 via `exec /usr/local/bin/stratabox edge ...` so SIGTERM/SIGINT reach the daemon directly.

set -euo pipefail

STRATABOX_BIN="${STRATABOX_BIN:-/usr/local/bin/stratabox}"
HOST_FC_DIR="${STRATABOX_HOST_FIRECRACKER_DIR:-/var/lib/stratabox/store/firecracker}"

log_info() {
  printf '{"ts":"%s","level":"INFO","target":"edge-entrypoint","msg":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

log_warn() {
  printf '{"ts":"%s","level":"WARN","target":"edge-entrypoint","msg":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

log_error() {
  printf '{"ts":"%s","level":"ERROR","target":"edge-entrypoint","msg":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

# Wire hostPath-mounted Firecracker binaries & guest kernel if not baked into /usr/local/bin
wire_host_firecracker_artifacts() {
  if [[ -d "${HOST_FC_DIR}" ]]; then
    if [[ ! -x /usr/local/bin/firecracker && -x "${HOST_FC_DIR}/firecracker" ]]; then
      ln -sf "${HOST_FC_DIR}/firecracker" /usr/local/bin/firecracker 2>/dev/null || true
    fi
    if [[ ! -x /usr/local/bin/jailer && -x "${HOST_FC_DIR}/jailer" ]]; then
      ln -sf "${HOST_FC_DIR}/jailer" /usr/local/bin/jailer 2>/dev/null || true
      if [[ -z "${STRATABOX_FIRECRACKER_JAILER:-}" ]]; then
        export STRATABOX_FIRECRACKER_JAILER="${HOST_FC_DIR}/jailer"
      fi
    fi
    if [[ -z "${STRATABOX_FIRECRACKER_KERNEL:-}" && -f "${HOST_FC_DIR}/vmlinux" ]]; then
      export STRATABOX_FIRECRACKER_KERNEL="${HOST_FC_DIR}/vmlinux"
    fi
  fi
}

wire_host_firecracker_artifacts

# 1. Extract leading global CLI options (`--log-format <text|json>`) before subcommand dispatch
GLOBAL_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --log-format)
      if [[ $# -lt 2 ]]; then
        log_error "FATAL: --log-format requires a value (text or json)"
        exit 1
      fi
      GLOBAL_ARGS+=(--log-format "$2")
      shift 2
      ;;
    --log-format=*)
      GLOBAL_ARGS+=("$1")
      shift
      ;;
    *)
      break
      ;;
  esac
done

# Command passthrough for diagnostics, auxiliary CLI subcommands, or shell/helper execution
if [[ $# -gt 0 ]]; then
  case "$1" in
    edge)
      shift
      ;;
    -*)
      # Treat bare flags (e.g. --edge-id ... --work-dir ...) as `stratabox edge` arguments
      ;;
    doctor|cluster|control|fleet|status|layer|ps|exec|rm|bench|--help|-h|--version|-V)
      exec "${STRATABOX_BIN}" "${GLOBAL_ARGS[@]}" "$@"
      ;;
    *)
      if [[ ${#GLOBAL_ARGS[@]} -eq 0 ]] && { command -v "$1" >/dev/null 2>&1 || [[ -x "$1" ]]; }; then
        exec "$@"
      fi
      exec "${STRATABOX_BIN}" "${GLOBAL_ARGS[@]}" "$@"
      ;;
  esac
fi

# 2. Build/inspect effective `stratabox edge` arguments
EDGE_ARGS=("$@")

ARG_EDGE_ID=""
ARG_LISTEN=""
ARG_PUBLIC_ENDPOINT=""
ARG_WORK_DIR=""
ARG_IS_CLOUD="false"

i=0
while [[ $i -lt ${#EDGE_ARGS[@]} ]]; do
  arg="${EDGE_ARGS[$i]}"
  next_i=$((i + 1))
  case "${arg}" in
    --edge-id)
      [[ $next_i -lt ${#EDGE_ARGS[@]} ]] && ARG_EDGE_ID="${EDGE_ARGS[$next_i]}"
      i=$((i + 2)); continue
      ;;
    --edge-id=*)
      ARG_EDGE_ID="${arg#--edge-id=}"
      ;;
    --listen)
      [[ $next_i -lt ${#EDGE_ARGS[@]} ]] && ARG_LISTEN="${EDGE_ARGS[$next_i]}"
      i=$((i + 2)); continue
      ;;
    --listen=*)
      ARG_LISTEN="${arg#--listen=}"
      ;;
    --public-endpoint)
      [[ $next_i -lt ${#EDGE_ARGS[@]} ]] && ARG_PUBLIC_ENDPOINT="${EDGE_ARGS[$next_i]}"
      i=$((i + 2)); continue
      ;;
    --public-endpoint=*)
      ARG_PUBLIC_ENDPOINT="${arg#--public-endpoint=}"
      ;;
    --work-dir)
      [[ $next_i -lt ${#EDGE_ARGS[@]} ]] && ARG_WORK_DIR="${EDGE_ARGS[$next_i]}"
      i=$((i + 2)); continue
      ;;
    --work-dir=*)
      ARG_WORK_DIR="${arg#--work-dir=}"
      ;;
    --is-cloud)
      ARG_IS_CLOUD="true"
      ;;
  esac
  i=$((i + 1))
done

# Fill defaults from environment when flags were not explicitly supplied
if [[ -z "${ARG_EDGE_ID}" ]]; then
  ARG_EDGE_ID="${STRATABOX_EDGE_ID:-${NODE_NAME:-$(hostname)}}"
  EDGE_ARGS+=(--edge-id "${ARG_EDGE_ID}")
fi

if [[ -z "${ARG_LISTEN}" ]]; then
  ARG_LISTEN="${STRATABOX_EDGE_LISTEN:-127.0.0.1:19001}"
  EDGE_ARGS+=(--listen "${ARG_LISTEN}")
fi

if [[ -z "${ARG_PUBLIC_ENDPOINT}" && -n "${STRATABOX_EDGE_PUBLIC_ENDPOINT:-}" ]]; then
  ARG_PUBLIC_ENDPOINT="${STRATABOX_EDGE_PUBLIC_ENDPOINT}"
  EDGE_ARGS+=(--public-endpoint "${ARG_PUBLIC_ENDPOINT}")
fi

if [[ -z "${ARG_WORK_DIR}" && -n "${STRATABOX_WORK_DIR:-}" ]]; then
  ARG_WORK_DIR="${STRATABOX_WORK_DIR}"
  EDGE_ARGS+=(--work-dir "${ARG_WORK_DIR}")
fi

if [[ "${ARG_IS_CLOUD}" != "true" && "${STRATABOX_IS_CLOUD:-false}" == "true" ]]; then
  ARG_IS_CLOUD="true"
  EDGE_ARGS+=(--is-cloud)
fi

# 3. Hard safety gate: --work-dir MUST be explicit and non-empty
#    (omitting --work-dir sets clean_work_dir_on_drop=true in crates/stratabox-daemon/src/{ops_cli/,node/})
if [[ -z "${ARG_WORK_DIR}" ]]; then
  log_error "FATAL: --work-dir (or STRATABOX_WORK_DIR) must be explicitly set to a persistent ext4/xfs path (e.g. /var/lib/stratabox/runtime); refusing to start in ephemeral clean-on-drop mode."
  exit 1
fi

if [[ "${ARG_WORK_DIR}" == "/" || "${ARG_WORK_DIR}" == "/tmp" || "${ARG_WORK_DIR}" == "/tmp/"* ]]; then
  log_error "FATAL: invalid --work-dir='${ARG_WORK_DIR}'; must be a dedicated persistent block-backed directory (not / or /tmp)."
  exit 1
fi

mkdir -p "${ARG_WORK_DIR}"

# Determine advertised endpoint for Control Plane registration and local heartbeat URL
LISTEN_PORT="${ARG_LISTEN##*:}"
LOCAL_HEARTBEAT_URL="http://127.0.0.1:${LISTEN_PORT}/v1/edge/heartbeat"
EFFECTIVE_ENDPOINT="${ARG_PUBLIC_ENDPOINT:-http://${ARG_LISTEN}}"

# 4. Optional asynchronous Control Plane registration (`POST /v1/watcher/edges/register`)
start_control_plane_registrar() {
  local raw_url="${STRATABOX_CONTROL_REGISTER_URL:-}"
  [[ -n "${raw_url}" ]] || return 0

  # Accept either base Control Plane URL (http://svc:18080) or full registration URL
  local register_url="${raw_url%/}"
  if [[ "${register_url}" != */v1/watcher/edges/register ]]; then
    register_url="${register_url}/v1/watcher/edges/register"
  fi

  local wait_ready_secs="${STRATABOX_REGISTER_WAIT_READY_SECS:-60}"
  local max_retries="${STRATABOX_REGISTER_MAX_RETRIES:-30}"
  local retry_interval="${STRATABOX_REGISTER_RETRY_INTERVAL_SECS:-3}"
  # Periodic re-registration heals in-memory Watcher state after Control Plane restarts (0 disables)
  local reregister_interval="${STRATABOX_CONTROL_REREGISTER_INTERVAL_SECS:-60}"
  local auth_token="${STRATABOX_CONTROL_REGISTER_TOKEN:-${STRATABOX_TOKEN:-}}"
  local daemon_pid="$$"

  (
    local payload
    payload="$(jq -nc \
      --arg edge_id "${ARG_EDGE_ID}" \
      --arg endpoint "${EFFECTIVE_ENDPOINT}" \
      --argjson is_cloud "${ARG_IS_CLOUD}" \
      '{edge_id: $edge_id, endpoint: $endpoint, is_cloud: $is_cloud}')"

    local curl_args=(-fsS --connect-timeout 3 --max-time 10 -X POST -H "Content-Type: application/json")
    if [[ -n "${auth_token}" ]]; then
      curl_args+=(-H "Authorization: Bearer ${auth_token}")
    fi

    # Wait until local Edge daemon responds 200 on /v1/edge/heartbeat so Watcher's immediate
    # post-registration poll_once() succeeds on the first try.
    local waited=0
    while [[ "${waited}" -lt "${wait_ready_secs}" ]]; do
      kill -0 "${daemon_pid}" 2>/dev/null || exit 0
      if curl -fsS --max-time 2 "${LOCAL_HEARTBEAT_URL}" >/dev/null 2>&1; then
        break
      fi
      sleep 1
      waited=$((waited + 1))
    done

    if ! curl -fsS --max-time 2 "${LOCAL_HEARTBEAT_URL}" >/dev/null 2>&1; then
      log_warn "local edge heartbeat not ready after ${wait_ready_secs}s; proceeding with control-plane registration attempts"
    fi

    register_once() {
      local attempt=1 resp
      while [[ "${attempt}" -le "${max_retries}" ]]; do
        kill -0 "${daemon_pid}" 2>/dev/null || exit 0
        if resp="$(curl "${curl_args[@]}" -d "${payload}" "${register_url}" 2>&1)"; then
          log_info "registered edge_id=${ARG_EDGE_ID} endpoint=${EFFECTIVE_ENDPOINT} at ${register_url}"
          return 0
        fi
        log_warn "registration attempt ${attempt}/${max_retries} to ${register_url} failed; retrying in ${retry_interval}s"
        sleep "${retry_interval}"
        attempt=$((attempt + 1))
      done
      log_error "control-plane registration failed after ${max_retries} attempts to ${register_url}"
      return 1
    }

    register_once || true

    # Optional lightweight periodic re-registration loop to survive Control Plane restarts
    if [[ "${reregister_interval}" =~ ^[0-9]+$ ]] && [[ "${reregister_interval}" -gt 0 ]]; then
      while kill -0 "${daemon_pid}" 2>/dev/null; do
        sleep "${reregister_interval}"
        kill -0 "${daemon_pid}" 2>/dev/null || exit 0
        # Skip re-registering if node is currently cordoned for maintenance drain
        if [[ -f /var/run/stratabox-drain/cordoned ]]; then
          continue
        fi
        if ! curl "${curl_args[@]}" -d "${payload}" "${register_url}" >/dev/null 2>&1; then
          log_warn "periodic re-registration to ${register_url} failed; will retry in ${reregister_interval}s"
        fi
      done
    fi
  ) </dev/null &
}

start_control_plane_registrar

log_info "starting stratabox edge (edge_id=${ARG_EDGE_ID}, listen=${ARG_LISTEN}, work_dir=${ARG_WORK_DIR}, public_endpoint=${EFFECTIVE_ENDPOINT})"

# 5. exec directly into stratabox edge so PID 1 receives SIGTERM/SIGINT cleanly
exec "${STRATABOX_BIN}" "${GLOBAL_ARGS[@]}" edge "${EDGE_ARGS[@]}"
