#!/usr/bin/env bash
# ==============================================================================
# 99-teardown-gcp.sh
# Safely tears down ALL GCP Spot VMs and firewall rules created for this load test
# so zero billable compute resources are left behind.
#
# Usage:
#   ./99-teardown-gcp.sh                 # Delete VMs + firewall rule (keep custom image for fast re-runs)
#   ./99-teardown-gcp.sh --delete-image  # Also delete the custom nested-KVM image
#   ./99-teardown-gcp.sh -y              # Non-interactive confirmation
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

DELETE_IMAGE=0
AUTO_YES=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --delete-image) DELETE_IMAGE=1; shift ;;
    -y|--yes) AUTO_YES=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--delete-image] [-y|--yes]"
      exit 0
      ;;
    *) die "Unknown option: $1" ;;
  esac
done

load_config
require_gcloud_ready

log "Discovering GCP instances with label cluster=${CLUSTER_PREFIX} in zone ${GCP_ZONE}..."
mapfile -t INSTANCES < <(
  gcloud compute instances list \
    --project="${GCP_PROJECT}" \
    --zones="${GCP_ZONE}" \
    --filter="labels.app=stratabox AND labels.purpose=loadtest AND labels.cluster=${CLUSTER_PREFIX}" \
    --format="value(name)"
)

FW_INTERNAL="${CLUSTER_PREFIX}-allow-internal"
HAS_FW=0
if gcloud compute firewall-rules describe "${FW_INTERNAL}" --project="${GCP_PROJECT}" >/dev/null 2>&1; then
  HAS_FW=1
fi

echo ""
echo "Resources scheduled for deletion (project=${GCP_PROJECT}, zone=${GCP_ZONE}):"
if [[ "${#INSTANCES[@]}" -gt 0 ]]; then
  printf '  - VM: %s\n' "${INSTANCES[@]}"
else
  echo "  - (No matching VMs found)"
fi
if [[ "${HAS_FW}" -eq 1 ]]; then
  echo "  - Firewall rule: ${FW_INTERNAL}"
fi
if [[ "${DELETE_IMAGE}" -eq 1 ]]; then
  echo "  - Custom image: ${NESTED_IMAGE_NAME}"
fi
echo ""

if [[ "${AUTO_YES}" -eq 0 ]]; then
  read -r -p "Proceed with deletion? [y/N] " reply
  case "${reply}" in
    y|Y|yes|YES) ;;
    *) log "Aborted."; exit 0 ;;
  esac
fi

if [[ "${#INSTANCES[@]}" -gt 0 ]]; then
  log "Deleting ${#INSTANCES[@]} VM instance(s)..."
  gcloud compute instances delete "${INSTANCES[@]}" \
    --project="${GCP_PROJECT}" \
    --zone="${GCP_ZONE}" \
    --quiet
fi

if [[ "${HAS_FW}" -eq 1 ]]; then
  log "Deleting firewall rule '${FW_INTERNAL}'..."
  gcloud compute firewall-rules delete "${FW_INTERNAL}" \
    --project="${GCP_PROJECT}" \
    --quiet
fi

GCP_REGION="${GCP_ZONE%-*}"
NAT_ROUTER="${CLUSTER_PREFIX}-nat-router"
NAT_NAME="${CLUSTER_PREFIX}-nat"
if gcloud compute routers nats describe "${NAT_NAME}" --router="${NAT_ROUTER}" --project="${GCP_PROJECT}" --region="${GCP_REGION}" >/dev/null 2>&1; then
  log "Deleting Cloud NAT '${NAT_NAME}'..."
  gcloud compute routers nats delete "${NAT_NAME}" \
    --router="${NAT_ROUTER}" \
    --project="${GCP_PROJECT}" \
    --region="${GCP_REGION}" \
    --quiet
fi
if gcloud compute routers describe "${NAT_ROUTER}" --project="${GCP_PROJECT}" --region="${GCP_REGION}" >/dev/null 2>&1; then
  log "Deleting Cloud Router '${NAT_ROUTER}'..."
  gcloud compute routers delete "${NAT_ROUTER}" \
    --project="${GCP_PROJECT}" \
    --region="${GCP_REGION}" \
    --quiet
fi

if [[ "${DELETE_IMAGE}" -eq 1 ]]; then
  if gcloud compute images describe "${NESTED_IMAGE_NAME}" --project="${GCP_PROJECT}" >/dev/null 2>&1; then
    log "Deleting custom image '${NESTED_IMAGE_NAME}'..."
    gcloud compute images delete "${NESTED_IMAGE_NAME}" \
      --project="${GCP_PROJECT}" \
      --quiet
  fi
fi

# Double-check zero leftover VMs
REMAINING="$(gcloud compute instances list \
  --project="${GCP_PROJECT}" \
  --zones="${GCP_ZONE}" \
  --filter="labels.app=stratabox AND labels.purpose=loadtest AND labels.cluster=${CLUSTER_PREFIX}" \
  --format="value(name)")"

if [[ -n "${REMAINING}" ]]; then
  warn "Some instances still exist: ${REMAINING}"
  exit 1
fi

rm -f "${SCRIPT_DIR}/.state/inventory.env"
log "Teardown complete — 0 remaining loadtest VMs in ${GCP_PROJECT}/${GCP_ZONE}."
