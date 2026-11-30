#!/usr/bin/env bash
# ==============================================================================
# 04_run_suite1_ac_and_fuse.sh
# Runs Suite 1 (`track_ac_runner.py`: Track A1, A2-Py, A2-CPP, C1 MicroVm, C2 FullVm
# in Mode 1 & Mode 2) followed sequentially on the quiet cluster by the 256 KiB
# chunked `EROFS+FUSE` (`--multi-device` + raw `/dev/fuse` `FOPEN_DIRECT_IO`)
# sparse-read benchmark on real `SWE-Gym` / `SWE-rebench` images & HF commands.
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

log "Checking quiet cluster state before Suite 1..."
ACTIVE_BEFORE="$(gcloud_ssh "${CTRL_NAME}" "curl -fsS -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/watcher/fleet | jq '[.edges[].active_sandboxes] | add'")"
log "Active sandboxes before Suite 1: ${ACTIVE_BEFORE}"
[[ "${ACTIVE_BEFORE}" == "0" ]] || die "Cluster is not quiet (active_sandboxes=${ACTIVE_BEFORE})!"

log "Ensuring IAM projects exist on Control Plane for Track A2-CPP, C1, and C2..."
gcloud_ssh "${CTRL_NAME}" "for pid in hf-a2-cpp-mode1 hf-a2-cpp-mode2 hf-c1-uvm-mode1 hf-c1-uvm-mode2 hf-c2-vm-mode1 hf-c2-vm-mode2; do
  code=\$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/iam/projects/\${pid})
  if [ \"\${code}\" != '200' ]; then
    curl -fsS -X POST -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' -H 'Content-Type: application/json' \
      http://127.0.0.1:${CONTROL_PORT}/v1/iam/projects \
      -d \"{\\\"project_id\\\":\\\"\${pid}\\\",\\\"name\\\":\\\"\${pid}\\\",\\\"quotas\\\":{\\\"max_cpu_cores\\\":100000,\\\"max_memory_mb\\\":100000000,\\\"max_sandboxes_total\\\":100000}}\" >/dev/null
    echo \"Created IAM project: \${pid}\"
  fi
done"

START_TS="$(date +%s)"
log "=== Running Suite 1: track_ac_runner.py (Mode 1 & Mode 2) on ${LOADGEN_NAME} ==="
gcloud_ssh "${LOADGEN_NAME}" "bash -lc 'ulimit -n 262144 && /opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-loadgen/track_ac_runner.py \
  --control-url http://${CTRL_INTERNAL_IP}:${CONTROL_PORT} \
  --prometheus-url http://127.0.0.1:9090 \
  --token ${STRATABOX_ROOT_TOKEN} \
  --data-dir /opt/stratabox-loadgen/hf-track-ac \
  --output /opt/stratabox-loadgen/results/track_ac_results.json'"
END_TS="$(date +%s)"

log "Collecting Suite 1 2s-granularity Prometheus telemetry window (${START_TS}..${END_TS})..."
gcloud_ssh "${LOADGEN_NAME}" "/opt/stratabox-loadgen/venv/bin/python3 /opt/stratabox-deploy/infra/collect_cluster_telemetry.py \
  --prom-url http://127.0.0.1:9090 \
  --ctrl-url http://${CTRL_INTERNAL_IP}:${CONTROL_PORT} \
  --token '${STRATABOX_ROOT_TOKEN}' \
  --start-ts '${START_TS}' \
  --end-ts '${END_TS}' \
  --label 'suite1_track_ac' \
  --out /opt/stratabox-loadgen/results/suite1_prometheus_telemetry.json"

ACTIVE_AFTER="$(gcloud_ssh "${CTRL_NAME}" "curl -fsS -H 'Authorization: Bearer ${STRATABOX_ROOT_TOKEN}' http://127.0.0.1:${CONTROL_PORT}/v1/watcher/fleet | jq '[.edges[].active_sandboxes] | add'")"
log "Active sandboxes after Suite 1: ${ACTIVE_AFTER}"
[[ "${ACTIVE_AFTER}" == "0" ]] || die "Sandbox leak detected after Suite 1 (active_sandboxes=${ACTIVE_AFTER})!"

log "=== Extracting real HF SWE trajectory bash commands for 256 KiB EROFS+FUSE sparse-read benchmark ==="
gcloud_scp "${INFRA_DIR}/measure_erofs_fuse_256k.py" "${LOADGEN_NAME}:/mnt/shared-3fs/measure_erofs_fuse_256k.py"
gcloud_scp "${INFRA_DIR}/fuse_blob_256k.c" "${LOADGEN_NAME}:/mnt/shared-3fs/fuse_blob_256k.c"
gcloud_ssh "${LOADGEN_NAME}" "python3 - <<'PY'
import json
from pathlib import Path

def safe_slug(layer_id: str) -> str:
    return ''.join(ch if (ch.isalnum() or ch in ('-','_','.')) else '_' for ch in layer_id.strip()).strip('_')

b2_jsonl = Path('/opt/stratabox-loadgen/hf-track-b/track_b2_sparse_long.jsonl')
cmd_map = {}
if b2_jsonl.exists():
    for line in b2_jsonl.read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        lid = rec.get('layer_id', '')
        slug = safe_slug(lid)
        if slug in cmd_map:
            continue
        cmds = [s['cmd'] for s in rec.get('steps', []) if isinstance(s, dict) and s.get('kind') == 'bash' and s.get('cmd')]
        if cmds:
            cmd_map[slug] = {
                'workdir': rec.get('workdir', '/testbed'),
                'workspace_aliases': rec.get('workspace_aliases', []),
                'commands': cmds[:25],
            }
    if cmd_map:
        cmd_map['default'] = next(iter(cmd_map.values()))
Path('/mnt/shared-3fs/multidev/real_swe_commands.json').write_text(json.dumps(cmd_map, indent=2))
print('Mapped real SWE bash steps for slugs:', list(cmd_map.keys()))
PY"

log "=== Running 256 KiB Chunked EROFS+FUSE Sparse-Read Benchmark on ${EDGE_NAMES[0]} ==="
gcloud_ssh "${EDGE_NAMES[0]}" "sudo python3 /mnt/shared-3fs/measure_erofs_fuse_256k.py \
  --multidev-dir /mnt/shared-3fs/multidev \
  --commands-json /mnt/shared-3fs/multidev/real_swe_commands.json \
  --work-base /var/lib/stratabox/store \
  --out /mnt/shared-3fs/erofs_fuse_256k_results.json"

log "Downloading Suite 1 & 256 KiB FUSE results to ${RESULTS_DIR}..."
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/results/track_ac_results.json" "${RESULTS_DIR}/track_ac_results.json"
gcloud_scp "${LOADGEN_NAME}:/opt/stratabox-loadgen/results/suite1_prometheus_telemetry.json" "${RESULTS_DIR}/suite1_prometheus_telemetry.json"
gcloud_scp "${LOADGEN_NAME}:/mnt/shared-3fs/erofs_fuse_256k_results.json" "${RESULTS_DIR}/erofs_fuse_256k_results.json"

log "Suite 1 + 256 KiB EROFS+FUSE benchmark finished cleanly!"
