#!/usr/bin/env bash
# ==============================================================================
# 03_ingest_hf_and_oci.sh
# Runs `prep_track_ac.py` and `prep_track_b.py` sequentially on `sbx-hf-loadgen`
# to ingest real Hugging Face RL trajectories, pull & compact real Docker Hub
# SWE/TerminalBench/GCC images into `/mnt/shared-3fs`, generate 256 KiB chunked
# `--multi-device` EROFS artifacts under `/mnt/shared-3fs/multidev`, and seed
# Firecracker `MicroVm` snapshots across all 5 Edges.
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
load_inventory

log "Verifying 5/5 healthy Edges on Control Plane (${CTRL_INTERNAL_IP}:${CONTROL_PORT})..."
gcloud_ssh "${CTRL_NAME}" "curl -fsS -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/watcher/fleet | jq '{total_edges: (.edges | length), healthy_edges: ([.edges[] | select(.healthy)] | length), edges: [.edges[] | {edge_id, healthy, cpu_cores, memory_total_mb, active_sandboxes}]}'" | tee "${REPO_ROOT}/deploy/gcp-hf-replay/results/initial_fleet.json"

log "=== Phase A/C: Running prep_track_ac.py on ${LOADGEN_NAME} ==="
gcloud_ssh "${LOADGEN_NAME}" "sudo -E HF_HOME=/mnt/nvme/hf-cache /opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-loadgen/prep_track_ac.py \
  --data-dir /opt/stratabox-loadgen/hf-track-ac \
  --shared-3fs-dir /mnt/shared-3fs \
  --stratabox-bin /usr/local/bin/stratabox \
  --control-url 'http://${CTRL_INTERNAL_IP}:${CONTROL_PORT}' \
  --token '${STRATABOX_ROOT_TOKEN}'"

log "=== Phase B: Running prep_track_b.py on ${LOADGEN_NAME} ==="
gcloud_ssh "${LOADGEN_NAME}" "sudo -E HF_HOME=/mnt/nvme/hf-cache /opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-loadgen/prep_track_b.py \
  --data-dir /opt/stratabox-loadgen/hf-track-b \
  --shared-3fs-dir /mnt/shared-3fs \
  --work-dir /var/tmp/stratabox-prep-track-b \
  --control-url 'http://${CTRL_INTERNAL_IP}:${CONTROL_PORT}' \
  --token '${STRATABOX_ROOT_TOKEN}' \
  --b1-image-count 5 \
  --b1-target-trajectories 400 \
  --b2-swegym-images 8 \
  --b2-swerebench-images 6 \
  --multidev-count 6 \
  --import-jobs 4"

log "Pulling ingestion manifests to local results directory..."
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/hf-track-ac/manifest.json" "${REPO_ROOT}/deploy/gcp-hf-replay/results/track_ac_manifest.json"
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/hf-track-b/track_b_manifest.json" "${REPO_ROOT}/deploy/gcp-hf-replay/results/track_b_manifest.json"

log "Ingestion complete! Both Track A/C and Track B datasets + EROFS layers + snapshots are ready."
