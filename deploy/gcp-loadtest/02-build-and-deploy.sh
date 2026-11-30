#!/usr/bin/env bash
# ==============================================================================
# 02-build-and-deploy.sh
# Packages local StrataBox release binaries + static musl agent + Firecracker
# v1.18.0 + guest kernel/modules + sysctl/AppArmor configs, uploads ONCE to
# stratabox-ctrl, distributes inside GCP VPC at line rate, configures all nodes,
# optionally upgrades Edge kernels to HWE 6.14+, starts systemd services, and
# runs `stratabox doctor` + `stratabox fleet` readiness checks.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

SKIP_BUILD=0
SKIP_UPLOAD=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-upload) SKIP_UPLOAD=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--skip-build] [--skip-upload]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

load_config
require_gcloud_ready
load_inventory

STATE_DIR="${SCRIPT_DIR}/.state"
BUNDLE_PATH="${STATE_DIR}/stratabox-bundle.tar.gz"
STAGE_DIR="$(mktemp -d "${STATE_DIR}/stage.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

# ------------------------------------------------------------------------------
# 1. Verify (or build) release artifacts locally
# ------------------------------------------------------------------------------
DAEMON_BIN="${REPO_ROOT}/target/release/stratabox-daemon"
CLI_BIN="${REPO_ROOT}/target/release/stratabox"
AGENT_BIN="${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/stratabox-agent"
FC_BIN="${STRATABOX_LOCAL_FIRECRACKER_BIN:-/usr/local/bin/firecracker}"
FC_VAR_DIR="${REPO_ROOT}/var/firecracker"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  if [[ ! -x "${DAEMON_BIN}" || ! -x "${CLI_BIN}" || ! -x "${AGENT_BIN}" ]]; then
    log "Building release daemon, CLI, and static musl agent (make build)..."
    (cd "${REPO_ROOT}" && make build)
  else
    log "Using existing release binaries (pass 'make build' beforehand if you modified Rust code)."
  fi
fi

for req_file in "${DAEMON_BIN}" "${CLI_BIN}" "${AGENT_BIN}" "${FC_BIN}" "${FC_VAR_DIR}/jailer" "${FC_VAR_DIR}/vmlinux"; do
  [[ -e "${req_file}" ]] || die "Required artifact missing: ${req_file}"
done

# Sanity check static musl agent
if command -v readelf >/dev/null 2>&1; then
  if readelf -l "${AGENT_BIN}" | grep -q "INTERP"; then
    die "${AGENT_BIN} is not statically linked! Run 'make build-agent' first."
  fi
fi

# ------------------------------------------------------------------------------
# 2. Assemble self-contained deployment tarball
# ------------------------------------------------------------------------------
log "Staging deployment bundle..."
mkdir -p \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/firecracker/modules" \
  "${STAGE_DIR}/config" \
  "${STAGE_DIR}/remote"

cp -f "${DAEMON_BIN}" "${STAGE_DIR}/bin/stratabox-daemon"
cp -f "${CLI_BIN}"    "${STAGE_DIR}/bin/stratabox"
cp -f "${AGENT_BIN}"  "${STAGE_DIR}/bin/stratabox-agent"
cp -f "${FC_BIN}"     "${STAGE_DIR}/firecracker/firecracker"
cp -f "${FC_VAR_DIR}/jailer"  "${STAGE_DIR}/firecracker/jailer"
cp -f "${FC_VAR_DIR}/vmlinux" "${STAGE_DIR}/firecracker/vmlinux"
cp -f "${FC_VAR_DIR}/modules.txt" "${STAGE_DIR}/firecracker/modules.txt"
cp -a "${FC_VAR_DIR}/modules/." "${STAGE_DIR}/firecracker/modules/"

# Best-effort: also bundle virtio-pmem / DAX guest modules matching vmlinux release if present locally
GUEST_KVER="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[a-z0-9]+' "${FC_VAR_DIR}/modules.txt" | head -n1 || true)"
if [[ -n "${GUEST_KVER}" && -d "/lib/modules/${GUEST_KVER}/kernel" ]]; then
  for mod_rel in \
    drivers/nvdimm/nd_btt.ko \
    drivers/nvdimm/nd_pmem.ko \
    drivers/nvdimm/nd_virtio.ko \
    drivers/nvdimm/virtio_pmem.ko \
    drivers/dax/dax_pmem.ko; do
    src="/lib/modules/${GUEST_KVER}/kernel/${mod_rel}"
    if [[ -f "${src}" ]]; then
      cp -f "${src}" "${STAGE_DIR}/firecracker/modules/$(basename "${src}")"
    elif [[ -f "${src}.zst" ]] && command -v zstd >/dev/null 2>&1; then
      zstd -dc "${src}.zst" > "${STAGE_DIR}/firecracker/modules/$(basename "${src}")"
    elif [[ -f "${src}.xz" ]] && command -v xz >/dev/null 2>&1; then
      xz -dc "${src}.xz" > "${STAGE_DIR}/firecracker/modules/$(basename "${src}")"
    fi
  done
fi

cp -f "${REPO_ROOT}/deploy/k8s/node-prep/99-stratabox-edge.conf" "${STAGE_DIR}/config/99-stratabox-edge.conf"
cp -f "${REPO_ROOT}/deploy/k8s/node-prep/stratabox-sandbox.apparmor" "${STAGE_DIR}/config/stratabox-sandbox.apparmor"
cp -a "${SCRIPT_DIR}/remote/." "${STAGE_DIR}/remote/"
cp -f "${SCRIPT_DIR}/loadtest.py" "${STAGE_DIR}/remote/loadtest.py"
cp -f "${SCRIPT_DIR}/extreme_loadtest.py" "${STAGE_DIR}/remote/extreme_loadtest.py"
chmod +x "${STAGE_DIR}/bin/"* "${STAGE_DIR}/firecracker/firecracker" "${STAGE_DIR}/firecracker/jailer" "${STAGE_DIR}/remote/"*.sh "${STAGE_DIR}/remote/loadtest.py" "${STAGE_DIR}/remote/extreme_loadtest.py"

tar -C "${STAGE_DIR}" -czf "${BUNDLE_PATH}" .
BUNDLE_SIZE="$(du -h "${BUNDLE_PATH}" | awk '{print $1}')"
log "Bundle created: ${BUNDLE_PATH} (${BUNDLE_SIZE})"

# ------------------------------------------------------------------------------
# 3. Upload bundle ONCE to Control VM, then fan out over internal VPC HTTP
# ------------------------------------------------------------------------------
if [[ "${SKIP_UPLOAD}" -eq 0 ]]; then
  log "Uploading bundle (${BUNDLE_SIZE}) once to ${CTRL_NAME}..."
  gcloud_scp "${BUNDLE_PATH}" "${CTRL_NAME}:/tmp/stratabox-bundle.tar.gz"
else
  log "Skipping upload (--skip-upload); reusing /tmp/stratabox-bundle.tar.gz on ${CTRL_NAME}."
fi

log "Starting temporary internal HTTP artifact server on ${CTRL_NAME} (${CTRL_INTERNAL_IP}:8888)..."
gcloud_ssh "${CTRL_NAME}" "sudo mkdir -p /opt/stratabox-deploy && sudo tar -xzf /tmp/stratabox-bundle.tar.gz -C /opt/stratabox-deploy && sudo systemctl stop stratabox-bundle-http.service 2>/dev/null || true; sudo systemctl reset-failed stratabox-bundle-http.service 2>/dev/null || true; sudo systemd-run --unit=stratabox-bundle-http /usr/bin/python3 -m http.server 8888 --directory /tmp && sleep 1"

BUNDLE_URL="http://${CTRL_INTERNAL_IP}:8888/stratabox-bundle.tar.gz"

fetch_bundle_remote() {
  local vm="$1"
  gcloud_ssh "${vm}" "curl -fsSL '${BUNDLE_URL}' -o /tmp/stratabox-bundle.tar.gz && sudo mkdir -p /opt/stratabox-deploy && sudo tar -xzf /tmp/stratabox-bundle.tar.gz -C /opt/stratabox-deploy"
}

log "Distributing bundle in parallel to ${LOADGEN_NAME} and ${#EDGE_NAMES[@]} Edge VMs over VPC..."
FETCH_PIDS=()
fetch_bundle_remote "${LOADGEN_NAME}" &
FETCH_PIDS+=($!)
for ename in "${EDGE_NAMES[@]}"; do
  fetch_bundle_remote "${ename}" &
  FETCH_PIDS+=($!)
done
for pid in "${FETCH_PIDS[@]}"; do
  wait "${pid}" || die "Failed to distribute bundle to one or more VMs."
done

# Stop temporary HTTP server on ctrl
gcloud_ssh "${CTRL_NAME}" "sudo systemctl stop stratabox-bundle-http.service 2>/dev/null || true"

# ------------------------------------------------------------------------------
# 4. Optional HWE Kernel Upgrade (6.8 -> 6.14+) on Edges for loop-free EROFS
# ------------------------------------------------------------------------------
if [[ "${UPGRADE_HWE_KERNEL}" == "true" ]]; then
  log "Checking/upgrading Edge VMs to Ubuntu 24.04 HWE kernel (>= 6.12 for loop-free EROFS & Landlock ABI v6+)..."
  HWE_PIDS=()
  for ename in "${EDGE_NAMES[@]}"; do
    gcloud_ssh "${ename}" "sudo bash /opt/stratabox-deploy/remote/setup-edge.sh --kernel-only" &
    HWE_PIDS+=($!)
  done
  for pid in "${HWE_PIDS[@]}"; do
    wait "${pid}" || die "HWE kernel check/install failed on an Edge VM."
  done

  # Reboot any edge whose running kernel is still < 6.12 and has newer kernel installed
  REBOOTED=()
  for ename in "${EDGE_NAMES[@]}"; do
    need_reboot="$(gcloud_ssh "${ename}" "test -f /run/stratabox-needs-reboot && echo yes || echo no" | tr -d '\r')"
    if [[ "${need_reboot}" == "yes" ]]; then
      log "Rebooting ${ename} into HWE kernel..."
      gcloud_ssh "${ename}" "sudo rm -f /run/stratabox-needs-reboot && sudo nohup bash -c 'sleep 1 && reboot' >/dev/null 2>&1 &" || true
      REBOOTED+=("${ename}")
    fi
  done

  if [[ "${#REBOOTED[@]}" -gt 0 ]]; then
    log "Waiting 20s before polling SSH on ${#REBOOTED[@]} rebooted Edge VM(s)..."
    sleep 20
    WAIT_PIDS=()
    for ename in "${REBOOTED[@]}"; do
      wait_for_ssh "${ename}" 45 &
      WAIT_PIDS+=($!)
    done
    for pid in "${WAIT_PIDS[@]}"; do
      wait "${pid}" || die "Rebooted Edge VM failed to come back online."
    done
  fi
fi

# ------------------------------------------------------------------------------
# 5. Provision & Start All Edge Nodes in Parallel
# ------------------------------------------------------------------------------
log "Configuring NVMe, Swap/zswap, sysctl, AppArmor, KVM, node_exporter, and starting stratabox-edge on all ${#EDGE_NAMES[@]} Edges..."
EDGE_PIDS=()
for i in "${!EDGE_NAMES[@]}"; do
  ename="${EDGE_NAMES[$i]}"
  eid="${EDGE_IDS[$i]}"
  eip="${EDGE_INTERNAL_IPS[$i]}"
  gcloud_ssh "${ename}" "sudo \
    EDGE_ID='${eid}' \
    EDGE_INTERNAL_IP='${eip}' \
    EDGE_PORT='${EDGE_PORT}' \
    EDGE_MAX_SANDBOXES='${EDGE_MAX_SANDBOXES}' \
    EDGE_MEMORY_MB='${EDGE_MEMORY_MB}' \
    EDGE_CPU_CORES='${EDGE_CPU_CORES}' \
    EDGE_PIDS_MAX='${EDGE_PIDS_MAX}' \
    EDGE_SWAP_GB='${EDGE_SWAP_GB}' \
    EDGE_FIRECRACKER_JAILER_MODE='${EDGE_FIRECRACKER_JAILER_MODE}' \
    bash /opt/stratabox-deploy/remote/setup-edge.sh" &
  EDGE_PIDS+=($!)
done
for pid in "${EDGE_PIDS[@]}"; do
  wait "${pid}" || die "Edge setup failed on one or more nodes."
done

# ------------------------------------------------------------------------------
# 6. Configure & Start Control Plane + LoadGen / Prometheus in Parallel
# ------------------------------------------------------------------------------
SEED_EDGES_CSV=""
for i in "${!EDGE_INTERNAL_IPS[@]}"; do
  url="http://${EDGE_INTERNAL_IPS[$i]}:${EDGE_PORT}"
  if [[ -z "${SEED_EDGES_CSV}" ]]; then
    SEED_EDGES_CSV="${url}"
  else
    SEED_EDGES_CSV="${SEED_EDGES_CSV},${url}"
  fi
done

EDGE_TARGETS_CSV=""
for i in "${!EDGE_INTERNAL_IPS[@]}"; do
  entry="${EDGE_IDS[$i]}=${EDGE_INTERNAL_IPS[$i]}"
  if [[ -z "${EDGE_TARGETS_CSV}" ]]; then
    EDGE_TARGETS_CSV="${entry}"
  else
    EDGE_TARGETS_CSV="${EDGE_TARGETS_CSV},${entry}"
  fi
done

log "Configuring Control Plane (${CTRL_NAME}) and LoadGen/Prometheus (${LOADGEN_NAME})..."
gcloud_ssh "${CTRL_NAME}" "sudo \
  CONTROL_PORT='${CONTROL_PORT}' \
  STRATABOX_ROOT_TOKEN='${STRATABOX_ROOT_TOKEN}' \
  CONTROL_POLL_INTERVAL_MS='${CONTROL_POLL_INTERVAL_MS}' \
  CONTROL_PLACEMENT_K='${CONTROL_PLACEMENT_K}' \
  SEED_EDGES_CSV='${SEED_EDGES_CSV}' \
  bash /opt/stratabox-deploy/remote/setup-ctrl.sh" &
CTRL_PID=$!

gcloud_ssh "${LOADGEN_NAME}" "sudo \
  CTRL_INTERNAL_IP='${CTRL_INTERNAL_IP}' \
  CONTROL_PORT='${CONTROL_PORT}' \
  EDGE_PORT='${EDGE_PORT}' \
  EDGE_TARGETS_CSV='${EDGE_TARGETS_CSV}' \
  bash /opt/stratabox-deploy/remote/setup-loadgen.sh" &
LG_PID=$!

wait "${CTRL_PID}" || die "Control Plane setup failed."
wait "${LG_PID}"   || die "LoadGen / Prometheus setup failed."

# ------------------------------------------------------------------------------
# 7. Final End-to-End Health Verification (`stratabox fleet` + Edge `doctor`)
# ------------------------------------------------------------------------------
log "Verifying live cluster fleet status from ${CTRL_NAME}..."
gcloud_ssh "${CTRL_NAME}" "/usr/local/bin/stratabox fleet --endpoint http://127.0.0.1:${CONTROL_PORT} --token '${STRATABOX_ROOT_TOKEN}'"

echo ""
log "Cluster deployment COMPLETE!"
log "  Control Plane : http://${CTRL_INTERNAL_IP}:${CONTROL_PORT}"
log "  Prometheus    : http://${LOADGEN_INTERNAL_IP}:9090 (SSH tunnel: gcloud compute ssh ${LOADGEN_NAME} --zone=${GCP_ZONE} -- -L 9090:127.0.0.1:9090)"
log "  Next step     : ./03-run-loadtest.sh --profile smoke   (quick validation)"
log "                  ./03-run-loadtest.sh --profile medium  (full-stack burst storm)"
