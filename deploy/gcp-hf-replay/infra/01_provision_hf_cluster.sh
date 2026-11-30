#!/usr/bin/env bash
# ==============================================================================
# 01_provision_hf_cluster.sh
# Provisions the 5-Edge High-Spec GCP Spot Cluster for Multi-Track HF RL Replay:
#   - 1x sbx-hf-ctrl    (n2-standard-16, 35 GB pd-balanced)
#   - 1x sbx-hf-loadgen (n2-standard-16, 200 GB pd-ssd + 2x375 GiB Local NVMe SSD)
#   - 5x sbx-hf-edge-01..05 (n2-standard-32 Spot, nested KVM, 4x375 GiB Local NVMe SSD, --no-address + Cloud NAT)
#   - VPC firewall rule allowing SSH, Control (:18080), Edge (:19001-19020),
#     Prometheus (:9090), node_exporter (:9100), HTTP bundle (:8888), and NFSv4 (:2049)
# ==============================================================================
set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HF_REPLAY_DIR="$(cd "${INFRA_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${INFRA_DIR}/../../.." && pwd)"
SCRIPT_DIR="${REPO_ROOT}/deploy/gcp-loadtest"
if [[ -z "${STRATABOX_GCP_CONFIG:-}" && -f "${HF_REPLAY_DIR}/config.env" ]]; then
  export STRATABOX_GCP_CONFIG="${HF_REPLAY_DIR}/config.env"
fi
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

load_config
require_gcloud_ready

STATE_DIR="${SCRIPT_DIR}/.state"
LOCAL_STATE_DIR="${INFRA_DIR}/.state"
mkdir -p "${STATE_DIR}" "${LOCAL_STATE_DIR}"

CTRL_BOOT_DISK_GB="${CTRL_BOOT_DISK_GB:-35}"
LOADGEN_BOOT_DISK_GB="${LOADGEN_BOOT_DISK_GB:-200}"
LOADGEN_BOOT_DISK_TYPE="${LOADGEN_BOOT_DISK_TYPE:-pd-ssd}"
LOADGEN_LOCAL_SSD_COUNT="${LOADGEN_LOCAL_SSD_COUNT:-2}"

log "Provisioning StrataBox HF RL Replay GCP Spot Cluster"
log "  Project      : ${GCP_PROJECT}"
log "  Zone         : ${GCP_ZONE}"
log "  Prefix       : ${CLUSTER_PREFIX}"
log "  Ctrl         : ${CTRL_MACHINE_TYPE} (spot=${CTRL_SPOT}, disk=${CTRL_BOOT_DISK_GB}GB pd-balanced)"
log "  LoadGen/NFS  : ${LOADGEN_MACHINE_TYPE} (spot=${LOADGEN_SPOT}, disk=${LOADGEN_BOOT_DISK_GB}GB ${LOADGEN_BOOT_DISK_TYPE} + ${LOADGEN_LOCAL_SSD_COUNT}x375GiB NVMe)"
log "  Edges        : ${EDGE_COUNT}x ${EDGE_MACHINE_TYPE} (spot=${EDGE_SPOT}, min_cpu='${EDGE_MIN_CPU_PLATFORM}', local_ssd=${EDGE_LOCAL_SSD_COUNT}x375GiB NVMe)"

# ------------------------------------------------------------------------------
# 1. VPC Internal Firewall Rule (includes NFSv4 2049 + Edge multi-port 19001-19020)
# ------------------------------------------------------------------------------
FW_INTERNAL="${CLUSTER_PREFIX}-allow-internal"
FW_RULES="tcp:22,tcp:111,tcp:2049,tcp:8888,tcp:9090,tcp:9100,tcp:${CONTROL_PORT},tcp:19001-19020,tcp:20048,udp:111,udp:2049,udp:20048,icmp"
if gcloud compute firewall-rules describe "${FW_INTERNAL}" --project="${GCP_PROJECT}" >/dev/null 2>&1; then
  log "Updating internal VPC firewall rule '${FW_INTERNAL}'..."
  gcloud compute firewall-rules update "${FW_INTERNAL}" \
    --project="${GCP_PROJECT}" \
    --allow="${FW_RULES}" \
    --quiet >/dev/null
else
  log "Creating internal VPC firewall rule '${FW_INTERNAL}' (${FW_RULES})..."
  gcloud compute firewall-rules create "${FW_INTERNAL}" \
    --project="${GCP_PROJECT}" \
    --network="${GCP_NETWORK}" \
    --direction=INGRESS \
    --action=ALLOW \
    --rules="${FW_RULES}" \
    --source-tags="${NETWORK_TAG}" \
    --target-tags="${NETWORK_TAG}" \
    --description="Internal StrataBox HF RL replay traffic + NFSv4 between ctrl, loadgen, and edges" \
    --quiet
fi

# ------------------------------------------------------------------------------
# 2. Cloud Router + Cloud NAT for private-IP Edge outbound internet access
# ------------------------------------------------------------------------------
GCP_REGION="${GCP_ZONE%-*}"
if [[ "${EDGE_NO_EXTERNAL_IP:-false}" == "true" ]]; then
  NAT_ROUTER="${CLUSTER_PREFIX}-nat-router"
  NAT_NAME="${CLUSTER_PREFIX}-nat"
  if ! gcloud compute routers describe "${NAT_ROUTER}" --project="${GCP_PROJECT}" --region="${GCP_REGION}" >/dev/null 2>&1; then
    log "Creating Cloud Router '${NAT_ROUTER}' in ${GCP_REGION}..."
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
# 3. VM Creation Helper (with automatic CPU-platform fallback on Spot stockout)
# ------------------------------------------------------------------------------
SUBNET_ARGS=()
if [[ -n "${GCP_SUBNET}" ]]; then
  SUBNET_ARGS+=(--subnet="${GCP_SUBNET}")
else
  SUBNET_ARGS+=(--network="${GCP_NETWORK}")
fi

create_vm_once() {
  local name="$1"
  local role="$2"
  local machine_type="$3"
  local is_spot="$4"
  local enable_nested_kvm="$5"
  local local_ssd_count="$6"
  local min_cpu="$7"
  local boot_disk_gb="$8"
  local boot_disk_type="$9"

  if gcloud compute instances describe "${name}" --project="${GCP_PROJECT}" --zone="${GCP_ZONE}" >/dev/null 2>&1; then
    log "VM '${name}' already exists; skipping creation."
    return 0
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

  if [[ "${role}" == "edge_pd" ]]; then
    args=(
      compute instances create "${name}"
      --project="${GCP_PROJECT}"
      --zone="${GCP_ZONE}"
      --machine-type="${machine_type}"
      --image-family="${SOURCE_IMAGE_FAMILY}"
      --image-project="${SOURCE_IMAGE_PROJECT}"
      --boot-disk-size="30GB"
      --boot-disk-type="pd-balanced"
      --create-disk="name=${name}-vola,size=500GB,type=pd-standard,device-name=vola,auto-delete=yes"
      --create-disk="name=${name}-volb,size=140GB,type=pd-ssd,device-name=volb,auto-delete=yes"
      --create-disk="name=${name}-volc,size=70GB,type=pd-ssd,device-name=volc,auto-delete=yes"
      --tags="${NETWORK_TAG}"
      --labels="app=stratabox,purpose=loadtest,cluster=${CLUSTER_PREFIX},role=edge"
      --metadata="enable-oslogin=FALSE"
      "${SUBNET_ARGS[@]}"
    )
    if [[ "${EDGE_NO_EXTERNAL_IP:-false}" == "true" ]]; then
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
  fi

  log "Creating VM '${name}' (role=${role}, type=${machine_type}, spot=${is_spot}, min_cpu='${min_cpu}', disk=${boot_disk_gb}GB ${boot_disk_type}, nvme=${local_ssd_count})..."
  gcloud "${args[@]}" --quiet
}

create_edge_with_fallback() {
  local name="$1"
  local idx="$2"
  local boot_type="${EDGE_BOOT_DISK_TYPE:-pd-balanced}"
  # GCP enforces 6,000 GB (16x375 GB) N2 Local SSD per region; edges 1..4 take 16x375 GB NVMe,
  # and edge 5+ uses dedicated vola/volb(pd-ssd)/volc(pd-ssd) on the same n2-standard-32 Ice Lake CPU.
  if [[ "${idx}" -le 4 ]]; then
    if create_vm_once "${name}" "edge" "${EDGE_MACHINE_TYPE}" "${EDGE_SPOT}" "true" \
        "${EDGE_LOCAL_SSD_COUNT}" "${EDGE_MIN_CPU_PLATFORM}" "${EDGE_BOOT_DISK_GB}" "${boot_type}"; then
      return 0
    fi
    warn "Primary Spot creation failed for ${name}; retrying Cascade Lake..."
    if create_vm_once "${name}" "edge" "${EDGE_MACHINE_TYPE}" "${EDGE_SPOT}" "true" \
        "${EDGE_LOCAL_SSD_COUNT}" "Intel Cascade Lake" "${EDGE_BOOT_DISK_GB}" "${boot_type}"; then
      return 0
    fi
  fi
  warn "Provisioning ${name} with dedicated 3-volume PD layout (vola/volb/volc) on ${EDGE_MACHINE_TYPE}..."
  if create_vm_once "${name}" "edge_pd" "${EDGE_MACHINE_TYPE}" "${EDGE_SPOT}" "true" \
      0 "${EDGE_MIN_CPU_PLATFORM}" 30 "${boot_type}"; then
    return 0
  fi
  create_vm_once "${name}" "edge_pd" "${EDGE_MACHINE_TYPE}" "${EDGE_SPOT}" "true" \
    0 "Intel Cascade Lake" 30 "${boot_type}"
}

create_aux_with_fallback() {
  local name="$1"
  local role="$2"
  local mtype="$3"
  local spot="$4"
  local ssd_cnt="$5"
  local disk_gb="$6"
  local disk_type="$7"
  if create_vm_once "${name}" "${role}" "${mtype}" "${spot}" "false" "${ssd_cnt}" "" "${disk_gb}" "${disk_type}"; then
    return 0
  fi
  warn "Spot creation failed for ${name}; retrying on-demand ${mtype}..."
  create_vm_once "${name}" "${role}" "${mtype}" "false" "false" "${ssd_cnt}" "" "${disk_gb}" "${disk_type}"
}

# ------------------------------------------------------------------------------
# 4. Launch Control, LoadGen, and all 5 Edge VMs in parallel
# ------------------------------------------------------------------------------
CTRL_NAME="${CLUSTER_PREFIX}-ctrl"
LOADGEN_NAME="${CLUSTER_PREFIX}-loadgen"

PIDS=()
create_aux_with_fallback "${CTRL_NAME}" "control" "${CTRL_MACHINE_TYPE}" "${CTRL_SPOT}" 0 "${CTRL_BOOT_DISK_GB}" "pd-balanced" &
PIDS+=($!)

create_aux_with_fallback "${LOADGEN_NAME}" "loadgen" "${LOADGEN_MACHINE_TYPE}" "${LOADGEN_SPOT}" "${LOADGEN_LOCAL_SSD_COUNT}" "${LOADGEN_BOOT_DISK_GB}" "${LOADGEN_BOOT_DISK_TYPE}" &
PIDS+=($!)

EDGE_NAMES=()
for ((idx = 1; idx <= EDGE_COUNT; idx++)); do
  ename="$(printf '%s-edge-%02d' "${CLUSTER_PREFIX}" "${idx}")"
  EDGE_NAMES+=("${ename}")
  create_edge_with_fallback "${ename}" "${idx}" &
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
  die "One or more VM creations failed in ${GCP_ZONE}."
fi

# ------------------------------------------------------------------------------
# 5. Collect Inventory & Verify SSH Readiness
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
  echo "# Auto-generated by 01_provision_hf_cluster.sh at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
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

cp -f "${INVENTORY_FILE}" "${LOCAL_STATE_DIR}/inventory.env"

# Ensure ~/.ssh/google_compute_engine key exists & is registered in GCP metadata if not yet created
if [[ ! -f "${HOME}/.ssh/google_compute_engine" ]]; then
  log "Initializing gcloud SSH keypair via ${CTRL_NAME}..."
  gcloud compute ssh "${CTRL_NAME}" --project="${GCP_PROJECT}" --zone="${GCP_ZONE}" --quiet --command="echo ssh-key-initialized" || true
fi

# shellcheck source=/dev/null
source "${INVENTORY_FILE}"

log "Waiting for SSH readiness on ${CTRL_NAME} and ${LOADGEN_NAME} first..."
wait_for_ssh "${CTRL_NAME}" 40
wait_for_ssh "${LOADGEN_NAME}" 40

log "Waiting for SSH readiness across all ${EDGE_COUNT} Edge VMs via bastion..."
SSH_PIDS=()
for vm in "${EDGE_NAMES[@]}"; do
  wait_for_ssh "${vm}" 40 &
  SSH_PIDS+=($!)
done
for pid in "${SSH_PIDS[@]}"; do
  wait "${pid}" || die "SSH readiness check failed for one or more Edge VMs."
done

log "All $((EDGE_COUNT + 2)) VMs are up and reachable via SSH!"
printf '  %-20s %-16s %-16s\n' "NAME" "INTERNAL_IP" "EXTERNAL_IP"
printf '  %-20s %-16s %-16s\n' "${CTRL_NAME}" "${CTRL_INTERNAL_IP}" "${CTRL_EXTERNAL_IP}"
printf '  %-20s %-16s %-16s\n' "${LOADGEN_NAME}" "${LOADGEN_INTERNAL_IP}" "${LOADGEN_EXTERNAL_IP}"
for i in "${!EDGE_NAMES[@]}"; do
  printf '  %-20s %-16s %-16s\n' "${EDGE_NAMES[$i]}" "${EDGE_INTERNAL_IPS[$i]}" "${EDGE_EXTERNAL_IPS[$i]}"
done
