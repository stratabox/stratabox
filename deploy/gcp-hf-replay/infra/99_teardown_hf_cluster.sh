#!/usr/bin/env bash
# ==============================================================================
# 99_teardown_hf_cluster.sh
# Destroys ALL GCP VMs, Cloud NAT/Router, and VPC firewall rules created for
# the HF RL Replay benchmark, and verifies ZERO running instances remain.
# ==============================================================================
set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HF_REPLAY_DIR="$(cd "${INFRA_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${INFRA_DIR}/../../.." && pwd)"
SCRIPT_DIR="${REPO_ROOT}/deploy/gcp-loadtest"
if [[ -z "${STRATABOX_GCP_CONFIG:-}" && -f "${HF_REPLAY_DIR}/config.env" ]]; then
  export STRATABOX_GCP_CONFIG="${HF_REPLAY_DIR}/config.env"
fi

bash "${SCRIPT_DIR}/99-teardown-gcp.sh" -y "$@"
rm -f "${INFRA_DIR}/.state/inventory.env"

# Verify across ALL zones in the project that zero instances remain
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"
load_config

ALL_REMAINING="$(gcloud compute instances list --project="${GCP_PROJECT}" --format="value(name,zone,status)")"
if [[ -n "${ALL_REMAINING}" ]]; then
  warn "Remaining GCP instances detected in project ${GCP_PROJECT}:"
  echo "${ALL_REMAINING}" >&2
  exit 1
fi
log "Verified: 0 GCP VM instances remain across entire project ${GCP_PROJECT}."
