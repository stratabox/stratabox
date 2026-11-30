#!/usr/bin/env bash
# ==============================================================================
# snapshot_nfs_mountstats.sh
# Collects exact Linux kernel NFSv4 client `mountstats` (`NFSIOS_NORMALREADBYTES`,
# `NFSIOS_VFSREADPAGE`, RPC `READ` ops & bytes) for `/mnt/shared-3fs` across all
# 5 Edge VMs into a single JSON file so sparse network read bytes during Track B
# (SWE-smith / SWE-Gym / SWE-rebench) are measured directly from kernel counters.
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

OUT_JSON="${1:?Usage: $0 <output.json>}"
load_config
load_inventory

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

PIDS=()
for i in "${!EDGE_NAMES[@]}"; do
  ename="${EDGE_NAMES[$i]}"
  eid="${EDGE_IDS[$i]}"
  gcloud_ssh "${ename}" "python3 - <<'PY'
import json, re, time
from pathlib import Path
txt = Path('/proc/self/mountstats').read_text()
blocks = txt.split('device ')
entry = {'found': False, 'timestamp': time.time()}
for b in blocks[1:]:
    if 'mounted on /mnt/shared-3fs ' in b:
        entry['found'] = True
        for line in b.splitlines():
            s = line.strip()
            if s.startswith('bytes:'):
                nums = [int(x) for x in s.split()[1:]]
                # Linux nfs mountstats `bytes:` -> normalread, normalwrite, directread, directwrite, serverread, serverwrite, readpages, writepages
                keys = ['normal_read_bytes','normal_write_bytes','direct_read_bytes','direct_write_bytes','server_read_bytes','server_write_bytes','read_pages','write_pages']
                entry['bytes'] = dict(zip(keys, nums))
            elif s.startswith('READ:'):
                nums = [int(x) for x in s.split()[1:]]
                # ops, trans, timeouts, bytes_sent, bytes_recv, queue_ms, rtt_ms, exec_ms
                rkeys = ['ops','transmissions','timeouts','bytes_sent','bytes_recv','queue_ms','rtt_ms','exec_ms']
                entry['rpc_read'] = dict(zip(rkeys, nums))
            elif s.startswith('GETATTR:'):
                nums = [int(x) for x in s.split()[1:]]
                entry['rpc_getattr_ops'] = nums[0] if nums else 0
            elif s.startswith('LOOKUP:'):
                nums = [int(x) for x in s.split()[1:]]
                entry['rpc_lookup_ops'] = nums[0] if nums else 0
        break
print(json.dumps(entry))
PY" > "${TMP_DIR}/${eid}.json" &
  PIDS+=($!)
done

for pid in "${PIDS[@]}"; do
  wait "${pid}"
done

python3 - "${TMP_DIR}" "${OUT_JSON}" <<'PY'
import json, sys, time
from pathlib import Path
tmp_dir = Path(sys.argv[1])
out_path = Path(sys.argv[2])
edges = {}
tot_server_read = 0
tot_rpc_recv = 0
tot_rpc_ops = 0
for p in sorted(tmp_dir.glob("*.json")):
    eid = p.stem
    d = json.loads(p.read_text())
    edges[eid] = d
    tot_server_read += d.get("bytes", {}).get("server_read_bytes", 0)
    tot_rpc_recv += d.get("rpc_read", {}).get("bytes_recv", 0)
    tot_rpc_ops += d.get("rpc_read", {}).get("ops", 0)
doc = {
    "captured_at_epoch": time.time(),
    "total_server_read_bytes": tot_server_read,
    "total_rpc_read_bytes_recv": tot_rpc_recv,
    "total_rpc_read_ops": tot_rpc_ops,
    "per_edge": edges,
}
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(doc, indent=2) + "\n")
print(json.dumps({"saved": str(out_path), "total_server_read_bytes": tot_server_read, "total_rpc_read_ops": tot_rpc_ops}))
PY
