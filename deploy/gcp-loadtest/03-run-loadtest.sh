#!/usr/bin/env bash
# ==============================================================================
# 03-run-loadtest.sh
# Syncs the latest loadtest.py to stratabox-loadgen, executes the full-stack
# burst storm test inside GCP VPC, and downloads report.md + summary.json +
# Prometheus /metrics snapshots back to ./results/<run_id>/.
#
# Usage:
#   ./03-run-loadtest.sh --profile smoke
#   ./03-run-loadtest.sh --profile medium
#   ./03-run-loadtest.sh --profile medium --phases container,microvm
#   ./03-run-loadtest.sh --profile max
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "${SCRIPT_DIR}/lib/common.sh"

PROFILE="medium"
PHASES="all"
RUN_ID="run-$(date -u +%Y%m%d-%H%M%S)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --phases) PHASES="$2"; shift 2 ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--profile smoke|medium|max] [--phases all|fncall,container,microvm,oversubscribe] [--run-id <id>]"
      exit 0
      ;;
    *) die "Unknown argument: $1" ;;
  esac
done

load_config
require_gcloud_ready
load_inventory

REMOTE_OUT="/opt/stratabox-loadgen/results/${RUN_ID}"
LOCAL_OUT="${SCRIPT_DIR}/results/${RUN_ID}"
mkdir -p "${LOCAL_OUT}"

log "Uploading latest loadtest.py to ${LOADGEN_NAME}..."
gcloud_scp "${SCRIPT_DIR}/loadtest.py" "${LOADGEN_NAME}:/tmp/loadtest.py"
gcloud_ssh "${LOADGEN_NAME}" "sudo install -m 0755 /tmp/loadtest.py /opt/stratabox-loadgen/loadtest.py"

log "Starting load test '${RUN_ID}' (profile=${PROFILE}, phases=${PHASES}) against http://${CTRL_INTERNAL_IP}:${CONTROL_PORT}..."
gcloud_ssh "${LOADGEN_NAME}" "sudo bash -c 'ulimit -n 262144 && /opt/stratabox-loadgen/venv/bin/python /opt/stratabox-loadgen/loadtest.py --endpoint http://${CTRL_INTERNAL_IP}:${CONTROL_PORT} --token \"${STRATABOX_ROOT_TOKEN}\" --profile ${PROFILE} --phases ${PHASES} --out-dir ${REMOTE_OUT}'"

log "Downloading results from ${LOADGEN_NAME}:${REMOTE_OUT} -> ${LOCAL_OUT}..."
gcloud_scp --recurse "${LOADGEN_NAME}:${REMOTE_OUT}/." "${LOCAL_OUT}/"

echo ""
log "Load test finished! Local artifacts:"
ls -lh "${LOCAL_OUT}"
echo ""
if [[ -f "${LOCAL_OUT}/report.md" ]]; then
  cat "${LOCAL_OUT}/report.md"
fi
