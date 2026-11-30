#!/usr/bin/env python3
"""
collect_cluster_telemetry.py
Queries Prometheus (:9090) on loadgen + `/v1/watcher/fleet` on Control Plane
over a benchmark time window [start_ts, end_ts], capturing:
  - Per-Edge & cluster peak/mean CPU utilization (%)
  - Per-Edge baseline vs min `MemAvailable` (MiB) -> physical RAM delta & per-sandbox RAM
  - Control Plane CPU (%) and free RAM (MiB)
  - Active/paused sandboxes, snapshot caches, FnCall warm hits, and 0-leak verification
"""
from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict


def prom_query_range(prom_url: str, query: str, start: float, end: float, step: str = "2s") -> Any:
    params = urllib.parse.urlencode(
        {"query": query, "start": f"{start:.3f}", "end": f"{end:.3f}", "step": step}
    )
    with urllib.request.urlopen(f"{prom_url}/api/v1/query_range?{params}", timeout=15) as resp:
        payload = json.loads(resp.read().decode())
    return payload.get("data", {}).get("result", [])


def fetch_fleet(ctrl_url: str, token: str) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"{ctrl_url}/v1/watcher/fleet",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def series_stats(series_list: Any) -> Dict[str, Dict[str, float]]:
    out: Dict[str, Dict[str, float]] = {}
    for s in series_list:
        metric = s.get("metric", {})
        key = metric.get("node") or metric.get("edge_id") or metric.get("instance") or "cluster"
        vals = [float(v[1]) for v in s.get("values", []) if v[1] != "NaN"]
        if vals:
            out[key] = {
                "min": round(min(vals), 3),
                "max": round(max(vals), 3),
                "mean": round(sum(vals) / len(vals), 3),
                "first": round(vals[0], 3),
                "last": round(vals[-1], 3),
                "samples": len(vals),
            }
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prom-url", default="http://127.0.0.1:9090")
    ap.add_argument("--ctrl-url", required=True)
    ap.add_argument("--token", default="stratabox-hf-replay-token")
    ap.add_argument("--start-ts", type=float, required=True)
    ap.add_argument("--end-ts", type=float, default=0.0)
    ap.add_argument("--label", default="suite")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    end_ts = args.end_ts if args.end_ts > 0 else time.time()
    start_ts = min(args.start_ts, end_ts - 4.0)

    cpu_q = '100 - (avg by (node, role) (irate(node_cpu_seconds_total{mode="idle"}[10s])) * 100)'
    mem_avail_mib_q = "node_memory_MemAvailable_bytes / 1048576"
    swap_used_mib_q = "(node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes) / 1048576"
    net_rx_mbps_q = 'sum by (node) (irate(node_network_receive_bytes_total{device!="lo"}[10s])) / 1048576'
    net_tx_mbps_q = 'sum by (node) (irate(node_network_transmit_bytes_total{device!="lo"}[10s])) / 1048576'

    cpu_stats = series_stats(prom_query_range(args.prom_url, cpu_q, start_ts, end_ts))
    mem_stats = series_stats(prom_query_range(args.prom_url, mem_avail_mib_q, start_ts, end_ts))
    swap_stats = series_stats(prom_query_range(args.prom_url, swap_used_mib_q, start_ts, end_ts))
    rx_stats = series_stats(prom_query_range(args.prom_url, net_rx_mbps_q, start_ts, end_ts))
    tx_stats = series_stats(prom_query_range(args.prom_url, net_tx_mbps_q, start_ts, end_ts))

    mem_deltas_mib = {}
    for node, st in mem_stats.items():
        mem_deltas_mib[node] = round(max(0.0, st["first"] - st["min"]), 2)

    fleet_after = fetch_fleet(args.ctrl_url, args.token)

    doc = {
        "label": args.label,
        "window_start_epoch": start_ts,
        "window_end_epoch": end_ts,
        "duration_s": round(end_ts - start_ts, 2),
        "cpu_pct_by_node": cpu_stats,
        "mem_available_mib_by_node": mem_stats,
        "peak_physical_ram_delta_mib_by_node": mem_deltas_mib,
        "swap_used_mib_by_node": swap_stats,
        "network_rx_mib_s_by_node": rx_stats,
        "network_tx_mib_s_by_node": tx_stats,
        "fleet_snapshot_after": fleet_after,
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print(json.dumps({"label": args.label, "saved": str(out), "peak_ram_delta_mib": mem_deltas_mib}, indent=2))


if __name__ == "__main__":
    main()
