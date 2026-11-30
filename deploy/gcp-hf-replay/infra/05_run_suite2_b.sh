#!/usr/bin/env bash
# ==============================================================================
# 05_run_suite2_b.sh
# Runs Suite 2 (`track_b_runner.py`: Track B1 SWE-smith high-fanout + frozen
# SYS_openat2 diff read, and Track B2 SWE-Gym + SWE-rebench 64-turn low-fanout
# sparse paging across Mode 1 & Mode 2) on the quiet 5-Edge cluster, capturing
# pre/post 5-Edge `/proc/self/mountstats` NFSv4 wire read bytes and Prometheus telemetry.
# ==============================================================================
set -euo pipefail

INFRA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HF_REPLAY_DIR="$(cd "${INFRA_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${INFRA_DIR}/../../.." && pwd)"
SCRIPT_DIR="${REPO_ROOT}/deploy/gcp-loadtest"
RESULTS_DIR="${REPO_ROOT}/deploy/gcp-hf-replay/results"
if [[ -z "${STRATABOX_GCP_CONFIG:-}" && -f "${HF_REPLAY_DIR}/config.env" ]]; then
  export STRATABOX_GCP_CONFIG="${HF_REPLAY_DIR}/config.env"
fi
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

load_config
load_inventory
mkdir -p "${RESULTS_DIR}"

log "Checking quiet cluster state before Suite 2..."
ACTIVE_BEFORE="$(gcloud_ssh "${CTRL_NAME}" "curl -fsS -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/watcher/fleet | jq '[.edges[].active_sandboxes] | add'")"
log "Active sandboxes before Suite 2: ${ACTIVE_BEFORE}"
[[ "${ACTIVE_BEFORE}" == "0" ]] || die "Cluster is not quiet (active_sandboxes=${ACTIVE_BEFORE})!"

EDGE_URLS_CSV=""
for i in "${!EDGE_INTERNAL_IPS[@]}"; do
  url="http://${EDGE_INTERNAL_IPS[$i]}:${EDGE_PORT}"
  if [[ -z "${EDGE_URLS_CSV}" ]]; then
    EDGE_URLS_CSV="${url}"
  else
    EDGE_URLS_CSV="${EDGE_URLS_CSV},${url}"
  fi
done

log "Snapshotting 5-Edge kernel NFSv4 /proc/self/mountstats BEFORE Suite 2..."
bash "${INFRA_DIR}/snapshot_nfs_mountstats.sh" "${RESULTS_DIR}/suite2_nfs_mountstats_before.json"

START_TS="$(date +%s)"
log "=== Running Suite 2: track_b_runner.py (Track B1 & B2, Mode 1 & Mode 2) on ${LOADGEN_NAME} ==="
gcloud_ssh "${LOADGEN_NAME}" "bash -lc 'ulimit -n 262144 && /opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-loadgen/track_b_runner.py \
  --control-url http://${CTRL_INTERNAL_IP}:${CONTROL_PORT} \
  --edge-urls \"${EDGE_URLS_CSV}\" \
  --prometheus-url http://127.0.0.1:9090 \
  --token ${STRATABOX_ROOT_TOKEN} \
  --data-dir /opt/stratabox-loadgen/hf-track-b \
  --shared-3fs-dir /mnt/shared-3fs \
  --output /opt/stratabox-loadgen/results/track_b_results.json'"
END_TS="$(date +%s)"

log "Snapshotting 5-Edge kernel NFSv4 /proc/self/mountstats AFTER Suite 2..."
bash "${INFRA_DIR}/snapshot_nfs_mountstats.sh" "${RESULTS_DIR}/suite2_nfs_mountstats_after.json"

log "Collecting Suite 2 2s-granularity Prometheus telemetry window (${START_TS}..${END_TS})..."
gcloud_ssh "${LOADGEN_NAME}" "/opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-deploy/infra/collect_cluster_telemetry.py \
  --prom-url http://127.0.0.1:9090 \
  --ctrl-url http://${CTRL_INTERNAL_IP}:${CONTROL_PORT} \
  --token '${STRATABOX_ROOT_TOKEN}' \
  --start-ts '${START_TS}' \
  --end-ts '${END_TS}' \
  --label 'suite2_track_b' \
  --out /opt/stratabox-loadgen/results/suite2_prometheus_telemetry.json"

ACTIVE_AFTER="$(gcloud_ssh "${CTRL_NAME}" "curl -fsS -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/watcher/fleet | jq '[.edges[].active_sandboxes] | add'")"
log "Active sandboxes after Suite 2: ${ACTIVE_AFTER}"
[[ "${ACTIVE_AFTER}" == "0" ]] || die "Sandbox leak detected after Suite 2 (active_sandboxes=${ACTIVE_AFTER})!"

log "Downloading Suite 2 results to ${RESULTS_DIR}..."
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/results/track_b_results.json" "${RESULTS_DIR}/track_b_results.json"
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/results/suite2_prometheus_telemetry.json" "${RESULTS_DIR}/suite2_prometheus_telemetry.json"

log "Suite 2 finished cleanly with 0 leaked sandboxes!"
