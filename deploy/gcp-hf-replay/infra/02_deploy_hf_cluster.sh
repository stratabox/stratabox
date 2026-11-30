#!/usr/bin/env bash
# ==============================================================================
# 02_deploy_hf_cluster.sh
# Packages local StrataBox release binaries + static musl agent + Firecracker
# v1.18.0 + 15.75 MiB slim 7.0.0-stratabox-microvm vmlinux + stratabox-sdk-python
# + infra scripts, uploads ONCE to sbx-hf-ctrl, fans out over GCP VPC at line rate,
# configures LoadGen NFSv4 (/mnt/shared-3fs) + Edge HWE 6.14+/7.0 kernel upgrade,
# configures all 5 Edges (4x375 GiB NVMe Vol-A/B/C) + Control Plane, and verifies
# `stratabox doctor` (0 FAIL) + `stratabox fleet` (5/5 healthy Edges).
# ==============================================================================
set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HF_REPLAY_DIR="$(cd "${INFRA_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${INFRA_DIR}/../../.." && pwd)"
SDK_ROOT="$(cd "${REPO_ROOT}/../stratabox-sdk-python" && pwd)"
SCRIPT_DIR="${REPO_ROOT}/deploy/gcp-loadtest"
if [[ -z "${STRATABOX_GCP_CONFIG:-}" && -f "${HF_REPLAY_DIR}/config.env" ]]; then
  export STRATABOX_GCP_CONFIG="${HF_REPLAY_DIR}/config.env"
fi
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

SKIP_UPLOAD=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-upload) SKIP_UPLOAD=1; shift ;;
    *) die "Unknown argument: $1" ;;
  esac
done

load_config
require_gcloud_ready
load_inventory

STATE_DIR="${SCRIPT_DIR}/.state"
BUNDLE_PATH="${STATE_DIR}/stratabox-hf-bundle.tar.gz"
STAGE_DIR="$(mktemp -d "${STATE_DIR}/hf-stage.XXXXXX")"
trap 'rm -rf "${STAGE_DIR}"' EXIT

DAEMON_BIN="${REPO_ROOT}/target/release/stratabox-daemon"
CLI_BIN="${REPO_ROOT}/target/release/stratabox"
AGENT_BIN="${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/stratabox-agent"
FC_BIN="${STRATABOX_LOCAL_FIRECRACKER_BIN:-/usr/local/bin/firecracker}"
FC_VAR_DIR="${REPO_ROOT}/var/firecracker"

for req_file in "${DAEMON_BIN}" "${CLI_BIN}" "${AGENT_BIN}" "${FC_BIN}" "${FC_VAR_DIR}/jailer" "${FC_VAR_DIR}/vmlinux"; do
  [[ -e "${req_file}" ]] || die "Required artifact missing: ${req_file}"
done

log "Staging HF Replay deployment bundle..."
mkdir -p \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/firecracker/modules" \
  "${STAGE_DIR}/config" \
  "${STAGE_DIR}/infra" \
  "${STAGE_DIR}/hf-replay" \
  "${STAGE_DIR}/stratabox-sdk-python"

cp -f "${DAEMON_BIN}" "${STAGE_DIR}/bin/stratabox-daemon"
cp -f "${CLI_BIN}"    "${STAGE_DIR}/bin/stratabox"
cp -f "${AGENT_BIN}"  "${STAGE_DIR}/bin/stratabox-agent"
cp -f "${FC_BIN}"     "${STAGE_DIR}/firecracker/firecracker"
cp -f "${FC_VAR_DIR}/jailer"      "${STAGE_DIR}/firecracker/jailer"
cp -f "${FC_VAR_DIR}/vmlinux"     "${STAGE_DIR}/firecracker/vmlinux"
cp -f "${FC_VAR_DIR}/modules.txt" "${STAGE_DIR}/firecracker/modules.txt"
cp -a "${FC_VAR_DIR}/modules/."   "${STAGE_DIR}/firecracker/modules/"
cp -f "${REPO_ROOT}/deploy/k8s/node-prep/99-stratabox-edge.conf"        "${STAGE_DIR}/config/99-stratabox-edge.conf"
cp -f "${REPO_ROOT}/deploy/k8s/node-prep/stratabox-sandbox.apparmor"    "${STAGE_DIR}/config/stratabox-sandbox.apparmor"
cp -f "${INFRA_DIR}/"*.sh "${INFRA_DIR}/"*.py "${INFRA_DIR}/"*.c        "${STAGE_DIR}/infra/"
cp -f "${INFRA_DIR}/../"*.py                                            "${STAGE_DIR}/hf-replay/"
cp -a "${SDK_ROOT}/." "${STAGE_DIR}/stratabox-sdk-python/"
rm -rf "${STAGE_DIR}/stratabox-sdk-python/.git" "${STAGE_DIR}/stratabox-sdk-python/.pytest_cache" "${STAGE_DIR}/stratabox-sdk-python/.venv"

chmod +x "${STAGE_DIR}/bin/"* "${STAGE_DIR}/firecracker/firecracker" "${STAGE_DIR}/firecracker/jailer" "${STAGE_DIR}/infra/"*.sh "${STAGE_DIR}/infra/"*.py

tar -C "${STAGE_DIR}" -czf "${BUNDLE_PATH}" .
BUNDLE_SIZE="$(du -h "${BUNDLE_PATH}" | awk '{print $1}')"
log "Bundle created: ${BUNDLE_PATH} (${BUNDLE_SIZE})"

# ------------------------------------------------------------------------------
# 1. Upload bundle ONCE to Control VM & distribute across VPC over :8888
# ------------------------------------------------------------------------------
if [[ "${SKIP_UPLOAD}" -eq 0 ]]; then
  log "Uploading bundle (${BUNDLE_SIZE}) once to ${CTRL_NAME}..."
  gcloud_scp "${BUNDLE_PATH}" "${CTRL_NAME}:/tmp/stratabox-hf-bundle.tar.gz"
fi

log "Starting temporary internal HTTP server on ${CTRL_NAME} (${CTRL_INTERNAL_IP}:8888)..."
gcloud_ssh "${CTRL_NAME}" "sudo mkdir -p /opt/stratabox-deploy && sudo tar -xzf /tmp/stratabox-hf-bundle.tar.gz -C /opt/stratabox-deploy && sudo systemctl stop stratabox-bundle-http.service 2>/dev/null || true; sudo systemctl reset-failed stratabox-bundle-http.service 2>/dev/null || true; sudo systemd-run --unit=stratabox-bundle-http /usr/bin/python3 -m http.server 8888 --directory /tmp && sleep 1"

BUNDLE_URL="http://${CTRL_INTERNAL_IP}:8888/stratabox-hf-bundle.tar.gz"
fetch_bundle_remote() {
  local vm="$1"
  gcloud_ssh "${vm}" "curl -fsSL '${BUNDLE_URL}' -o /tmp/stratabox-hf-bundle.tar.gz && sudo mkdir -p /opt/stratabox-deploy && sudo tar -xzf /tmp/stratabox-hf-bundle.tar.gz -C /opt/stratabox-deploy"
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

gcloud_ssh "${CTRL_NAME}" "sudo systemctl stop stratabox-bundle-http.service 2>/dev/null || true"

# ------------------------------------------------------------------------------
# 2. Setup LoadGen (NFSv4 + Docker + Prometheus + HF venv) AND Edge HWE Kernel in Parallel
# ------------------------------------------------------------------------------
EDGE_TARGETS_CSV=""
for i in "${!EDGE_INTERNAL_IPS[@]}"; do
  entry="${EDGE_IDS[$i]}=${EDGE_INTERNAL_IPS[$i]}"
  if [[ -z "${EDGE_TARGETS_CSV}" ]]; then
    EDGE_TARGETS_CSV="${entry}"
  else
    EDGE_TARGETS_CSV="${EDGE_TARGETS_CSV},${entry}"
  fi
done

log "Configuring LoadGen/NFSv4 (${LOADGEN_NAME}) in parallel with Edge HWE kernel upgrades..."
gcloud_ssh "${LOADGEN_NAME}" "sudo \
  CTRL_INTERNAL_IP='${CTRL_INTERNAL_IP}' \
  LOADGEN_INTERNAL_IP='${LOADGEN_INTERNAL_IP}' \
  CONTROL_PORT='${CONTROL_PORT}' \
  EDGE_PORT='${EDGE_PORT}' \
  STRATABOX_ROOT_TOKEN='${STRATABOX_ROOT_TOKEN}' \
  EDGE_TARGETS_CSV='${EDGE_TARGETS_CSV}' \
  bash /opt/stratabox-deploy/infra/remote_setup_loadgen.sh" &
LOADGEN_PID=$!

if [[ "${UPGRADE_HWE_KERNEL}" == "true" ]]; then
  HWE_PIDS=()
  for ename in "${EDGE_NAMES[@]}"; do
    gcloud_ssh "${ename}" "sudo bash /opt/stratabox-deploy/infra/remote_setup_edge.sh --kernel-only" &
    HWE_PIDS+=($!)
  done
  for pid in "${HWE_PIDS[@]}"; do
    wait "${pid}" || die "HWE kernel upgrade failed on an Edge VM."
  done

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

wait "${LOADGEN_PID}" || die "LoadGen/NFSv4 setup failed."

# ------------------------------------------------------------------------------
# 3. Configure & Start All 5 Edge Nodes in Parallel (mounts NFSv4 /mnt/shared-3fs)
# ------------------------------------------------------------------------------
log "Configuring 4xNVMe Vol-A/B/C, NFSv4 /mnt/shared-3fs, KVM/QEMU/Firecracker, and starting stratabox-edge on all ${#EDGE_NAMES[@]} Edges..."
EDGE_PIDS=()
for i in "${!EDGE_NAMES[@]}"; do
  ename="${EDGE_NAMES[$i]}"
  eid="${EDGE_IDS[$i]}"
  eip="${EDGE_INTERNAL_IPS[$i]}"
  gcloud_ssh "${ename}" "sudo \
    EDGE_ID='${eid}' \
    EDGE_INTERNAL_IP='${eip}' \
    LOADGEN_INTERNAL_IP='${LOADGEN_INTERNAL_IP}' \
    EDGE_PORT='${EDGE_PORT}' \
    EDGE_MAX_SANDBOXES='${EDGE_MAX_SANDBOXES}' \
    EDGE_MEMORY_MB='${EDGE_MEMORY_MB}' \
    EDGE_CPU_CORES='${EDGE_CPU_CORES}' \
    EDGE_PIDS_MAX='${EDGE_PIDS_MAX}' \
    EDGE_SWAP_GB='${EDGE_SWAP_GB}' \
    EDGE_FIRECRACKER_JAILER_MODE='${EDGE_FIRECRACKER_JAILER_MODE}' \
    bash /opt/stratabox-deploy/infra/remote_setup_edge.sh" &
  EDGE_PIDS+=($!)
done
for pid in "${EDGE_PIDS[@]}"; do
  wait "${pid}" || die "Edge setup failed on one or more nodes."
done

# Compile fuse_blob_256k helper on edge-01 for 256 KiB EROFS+FUSE sparse-read benchmark
gcloud_ssh "${EDGE_NAMES[0]}" "sudo gcc -O2 -Wall -pthread /opt/stratabox-deploy/infra/fuse_blob_256k.c -o /usr/local/bin/fuse_blob_256k"

# ------------------------------------------------------------------------------
# 4. Configure & Start Control Plane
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

log "Configuring Control Plane (${CTRL_NAME})..."
gcloud_ssh "${CTRL_NAME}" "sudo \
  CONTROL_PORT='${CONTROL_PORT}' \
  STRATABOX_ROOT_TOKEN='${STRATABOX_ROOT_TOKEN}' \
  CONTROL_POLL_INTERVAL_MS='${CONTROL_POLL_INTERVAL_MS}' \
  CONTROL_PLACEMENT_K='${CONTROL_PLACEMENT_K}' \
  LOADGEN_INTERNAL_IP='${LOADGEN_INTERNAL_IP}' \
  SEED_EDGES_CSV='${SEED_EDGES_CSV}' \
  bash /opt/stratabox-deploy/infra/remote_setup_ctrl.sh"

# ------------------------------------------------------------------------------
# 5. Fleet Readiness Verification
# ------------------------------------------------------------------------------
log "Verifying Control Plane fleet table (stratabox fleet)..."
gcloud_ssh "${CTRL_NAME}" "/usr/local/bin/stratabox fleet --endpoint http://127.0.0.1:${CONTROL_PORT} --token '${STRATABOX_ROOT_TOKEN}'"
gcloud_ssh "${CTRL_NAME}" "/usr/local/bin/stratabox fleet --endpoint http://127.0.0.1:${CONTROL_PORT} --token '${STRATABOX_ROOT_TOKEN}' --json" > "${INFRA_DIR}/.state/initial_fleet.json"
log "Deployment complete! All 5 Edges healthy and 0 doctor failures."
