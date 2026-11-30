#!/usr/bin/env bash
# ==============================================================================
# 01-provision-gcp.sh
# Provisions a multi-node GCP Spot cluster for StrataBox full-stack load testing:
#   - 1x Control Plane (stratabox-control)
#   - 1x Load Generator + Prometheus Monitoring
#   - Nx Edge Compute Nodes with nested KVM (/dev/kvm) + Local NVMe SSD
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

load_config
require_gcloud_ready

STATE_DIR="${SCRIPT_DIR}/.state"
mkdir -p "${STATE_DIR}"

log "Provisioning StrataBox GCP Spot Load Test Cluster"
log "  Project      : ${GCP_PROJECT}"
log "  Zone         : ${GCP_ZONE}"
log "  Prefix       : ${CLUSTER_PREFIX}"
log "  Ctrl / Load  : ${CTRL_MACHINE_TYPE} (spot=${CTRL_SPOT}) / ${LOADGEN_MACHINE_TYPE} (spot=${LOADGEN_SPOT})"
log "  Edges        : ${EDGE_COUNT}x ${EDGE_MACHINE_TYPE} (spot=${EDGE_SPOT}, min_cpu='${EDGE_MIN_CPU_PLATFORM}', local_ssd=${EDGE_LOCAL_SSD_COUNT}x375GB)"

# ------------------------------------------------------------------------------
# 1. Create VPC Internal Firewall Rule (scoped strictly to NETWORK_TAG)
# ------------------------------------------------------------------------------
FW_INTERNAL="${CLUSTER_PREFIX}-allow-internal"
if gcloud compute firewall-rules describe "${FW_INTERNAL}" --project="${GCP_PROJECT}" >/dev/null 2>&1; then
  log "Ensuring internal firewall rule '${FW_INTERNAL}' includes tcp:22 for bastion jump..."
  gcloud compute firewall-rules update "${FW_INTERNAL}" \
    --project="${GCP_PROJECT}" \
    --allow="tcp:22,tcp:${CONTROL_PORT},tcp:${EDGE_PORT},tcp:9090,tcp:9100,tcp:8888,icmp" \
    --quiet >/dev/null
else
  log "Creating internal VPC firewall rule '${FW_INTERNAL}' (ports 22,18080,19001,9090,9100,8888,icmp)..."
  gcloud compute firewall-rules create "${FW_INTERNAL}" \
    --project="${GCP_PROJECT}" \
    --network="${GCP_NETWORK}" \
    --direction=INGRESS \
    --action=ALLOW \
    --rules="tcp:22,tcp:${CONTROL_PORT},tcp:${EDGE_PORT},tcp:9090,tcp:9100,tcp:8888,icmp" \
    --source-tags="${NETWORK_TAG}" \
    --target-tags="${NETWORK_TAG}" \
    --description="Internal StrataBox loadtest traffic between ctrl, loadgen, and edge nodes"
fi

# ------------------------------------------------------------------------------
# 1b. Optional Cloud Router + Cloud NAT when Edges run with --no-address
# ------------------------------------------------------------------------------
GCP_REGION="${GCP_ZONE%-*}"
if [[ "${EDGE_NO_EXTERNAL_IP:-false}" == "true" ]]; then
  NAT_ROUTER="${CLUSTER_PREFIX}-nat-router"
  NAT_NAME="${CLUSTER_PREFIX}-nat"
  if ! gcloud compute routers describe "${NAT_ROUTER}" --project="${GCP_PROJECT}" --region="${GCP_REGION}" >/dev/null 2>&1; then
    log "Creating Cloud Router '${NAT_ROUTER}' in ${GCP_REGION} for private-IP Edge outbound internet..."
    gcloud compute routers create "${NAT_ROUTER}" \
      --project="${GCP_PROJECT}" \
      --region="${GCP_REGION}" \
      --network="${GCP_NETWORK}" \
      --quiet
  fi
  if ! gcloud compute routers nats describe "${NAT_NAME}" --router="${NAT_ROUTER}" --project="${GCP_PROJECT}" --region="${GCP_REGION}" >/dev/null 2>&1; then
    log "Creating Cloud NAT '${NAT_NAME}' on '${NAT_ROUTER}'..."
    gcloud compute routers nats create "${NAT_NAME}" \
      --router="${NAT_ROUTER}" \
      --project="${GCP_PROJECT}" \
      --region="${GCP_REGION}" \
      --auto-allocate-nat-external-ips \
      --nat-all-subnet-ip-ranges \
      --quiet
  fi
fi

# ------------------------------------------------------------------------------
# 2. Helper to create a VM (idempotent if instance already exists)
# ------------------------------------------------------------------------------
SUBNET_ARGS=()
if [[ -n "${GCP_SUBNET}" ]]; then
  SUBNET_ARGS+=(--subnet="${GCP_SUBNET}")
else
  SUBNET_ARGS+=(--network="${GCP_NETWORK}")
fi

create_vm() {
  local name="$1"
  local role="$2"
  local machine_type="$3"
  local is_spot="$4"
  local enable_nested_kvm="$5"
  local local_ssd_count="$6"
  local min_cpu="$7"
  local boot_disk_gb="$8"

  if gcloud compute instances describe "${name}" --project="${GCP_PROJECT}" --zone="${GCP_ZONE}" >/dev/null 2>&1; then
    log "VM '${name}' already exists; skipping creation."
    return 0
  fi

  local boot_disk_type="pd-balanced"
  if [[ "${role}" == "edge" && -n "${EDGE_BOOT_DISK_TYPE:-}" ]]; then
    boot_disk_type="${EDGE_BOOT_DISK_TYPE}"
  fi

  local args=(
    compute instances create "${name}"
    --project="${GCP_PROJECT}"
    --zone="${GCP_ZONE}"
    --machine-type="${machine_type}"
    --image-family="${SOURCE_IMAGE_FAMILY}"
    --image-project="${SOURCE_IMAGE_PROJECT}"
    --boot-disk-size="${boot_disk_gb}GB"
    --boot-disk-type="${boot_disk_type}"
    --tags="${NETWORK_TAG}"
    --labels="app=stratabox,purpose=loadtest,cluster=${CLUSTER_PREFIX},role=${role}"
    --metadata="enable-oslogin=FALSE"
    "${SUBNET_ARGS[@]}"
  )

  if [[ "${role}" == "edge" && "${EDGE_NO_EXTERNAL_IP:-false}" == "true" ]]; then
    args+=(--no-address)
  fi

  if [[ "${enable_nested_kvm}" == "true" ]]; then
    args+=(--enable-nested-virtualization)
  fi

  if [[ "${is_spot}" == "true" ]]; then
    args+=(--provisioning-model=SPOT --instance-termination-action=DELETE)
  fi

  if [[ -n "${min_cpu}" ]]; then
    args+=(--min-cpu-platform="${min_cpu}")
  fi

  local i
  for ((i = 0; i < local_ssd_count; i++)); do
    args+=(--local-ssd=interface=NVME)
  done

  log "Creating VM '${name}' (role=${role}, type=${machine_type}, spot=${is_spot}, local_ssd=${local_ssd_count})..."
  gcloud "${args[@]}" --quiet
}

# ------------------------------------------------------------------------------
# 4. Launch Control, LoadGen, and Edge VMs in parallel
# ------------------------------------------------------------------------------
CTRL_NAME="${CLUSTER_PREFIX}-ctrl"
LOADGEN_NAME="${CLUSTER_PREFIX}-loadgen"

PIDS=()
create_vm "${CTRL_NAME}" "control" "${CTRL_MACHINE_TYPE}" "${CTRL_SPOT}" "false" 0 "" 40 &
PIDS+=($!)

create_vm "${LOADGEN_NAME}" "loadgen" "${LOADGEN_MACHINE_TYPE}" "${LOADGEN_SPOT}" "false" 0 "" 60 &
PIDS+=($!)

EDGE_NAMES=()
for ((idx = 1; idx <= EDGE_COUNT; idx++)); do
  ename="$(printf '%s-edge-%02d' "${CLUSTER_PREFIX}" "${idx}")"
  EDGE_NAMES+=("${ename}")
  create_vm "${ename}" "edge" "${EDGE_MACHINE_TYPE}" "${EDGE_SPOT}" "true" \
    "${EDGE_LOCAL_SSD_COUNT}" "${EDGE_MIN_CPU_PLATFORM}" "${EDGE_BOOT_DISK_GB}" &
  PIDS+=($!)
  sleep 0.5
done

FAILED=0
for pid in "${PIDS[@]}"; do
  if ! wait "${pid}"; then
    FAILED=1
  fi
done
if [[ "${FAILED}" -ne 0 ]]; then
  die "One or more VM creations failed (check Spot quota / zone capacity above). Tip: try EDGE_MIN_CPU_PLATFORM='Intel Cascade Lake', EDGE_MACHINE_TYPE='n2d-standard-32', or another GCP_ZONE."
fi

# ------------------------------------------------------------------------------
# 5. Collect Inventory (Internal & External IPs) & Verify SSH Readiness
# ------------------------------------------------------------------------------
log "Collecting VM inventory..."

get_vm_ip() {
  local name="$1"
  local field="$2"
  gcloud compute instances describe "${name}" \
    --project="${GCP_PROJECT}" \
    --zone="${GCP_ZONE}" \
    --format="get(${field})"
}

CTRL_INTERNAL_IP="$(get_vm_ip "${CTRL_NAME}" 'networkInterfaces[0].networkIP')"
CTRL_EXTERNAL_IP="$(get_vm_ip "${CTRL_NAME}" 'networkInterfaces[0].accessConfigs[0].natIP')"
LOADGEN_INTERNAL_IP="$(get_vm_ip "${LOADGEN_NAME}" 'networkInterfaces[0].networkIP')"
LOADGEN_EXTERNAL_IP="$(get_vm_ip "${LOADGEN_NAME}" 'networkInterfaces[0].accessConfigs[0].natIP')"

INVENTORY_FILE="${STATE_DIR}/inventory.env"
{
  echo "# Auto-generated by 01-provision-gcp.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "GCP_PROJECT='${GCP_PROJECT}'"
  echo "GCP_ZONE='${GCP_ZONE}'"
  echo "CLUSTER_PREFIX='${CLUSTER_PREFIX}'"
  echo "CTRL_NAME='${CTRL_NAME}'"
  echo "CTRL_INTERNAL_IP='${CTRL_INTERNAL_IP}'"
  echo "CTRL_EXTERNAL_IP='${CTRL_EXTERNAL_IP}'"
  echo "LOADGEN_NAME='${LOADGEN_NAME}'"
  echo "LOADGEN_INTERNAL_IP='${LOADGEN_INTERNAL_IP}'"
  echo "LOADGEN_EXTERNAL_IP='${LOADGEN_EXTERNAL_IP}'"
  echo "EDGE_NAMES=(${EDGE_NAMES[*]})"

  EDGE_INTERNAL_IPS=()
  EDGE_EXTERNAL_IPS=()
  EDGE_IDS=()
  idx=1
  for ename in "${EDGE_NAMES[@]}"; do
    eip="$(get_vm_ip "${ename}" 'networkInterfaces[0].networkIP')"
    xip="$(get_vm_ip "${ename}" 'networkInterfaces[0].accessConfigs[0].natIP')"
    [[ -n "${xip}" ]] || xip="NONE"
    eid="$(printf 'edge-%02d' "${idx}")"
    EDGE_INTERNAL_IPS+=("${eip}")
    EDGE_EXTERNAL_IPS+=("${xip}")
    EDGE_IDS+=("${eid}")
    idx=$((idx + 1))
  done
  echo "EDGE_INTERNAL_IPS=(${EDGE_INTERNAL_IPS[*]})"
  echo "EDGE_EXTERNAL_IPS=(${EDGE_EXTERNAL_IPS[*]})"
  echo "EDGE_IDS=(${EDGE_IDS[*]})"
} > "${INVENTORY_FILE}"

# Source inventory so ProxyJump SSH knows CTRL_EXTERNAL_IP and EDGE_INTERNAL_IPS
# shellcheck source=/dev/null
source "${INVENTORY_FILE}"

log "Waiting for SSH readiness across all $((EDGE_COUNT + 2)) VMs..."
ALL_VMS=("${CTRL_NAME}" "${LOADGEN_NAME}" "${EDGE_NAMES[@]}")
SSH_PIDS=()
for vm in "${ALL_VMS[@]}"; do
  wait_for_ssh "${vm}" &
  SSH_PIDS+=($!)
done
for pid in "${SSH_PIDS[@]}"; do
  wait "${pid}" || die "SSH readiness check failed for one or more VMs."
done

log "All VMs are up and reachable via SSH! Inventory saved to ${INVENTORY_FILE}"
echo ""
echo "=== Cluster Inventory ==="
printf "  %-22s  internal=%-15s  external=%-15s\n" "${CTRL_NAME}" "${CTRL_INTERNAL_IP}" "${CTRL_EXTERNAL_IP}"
printf "  %-22s  internal=%-15s  external=%-15s\n" "${LOADGEN_NAME}" "${LOADGEN_INTERNAL_IP}" "${LOADGEN_EXTERNAL_IP}"
# shellcheck source=/dev/null
source "${INVENTORY_FILE}"
for i in "${!EDGE_NAMES[@]}"; do
  printf "  %-22s  internal=%-15s  external=%-15s  edge_id=%s\n" \
    "${EDGE_NAMES[$i]}" "${EDGE_INTERNAL_IPS[$i]}" "${EDGE_EXTERNAL_IPS[$i]}" "${EDGE_IDS[$i]}"
done
echo ""
log "Next step: ./02-build-and-deploy.sh"
