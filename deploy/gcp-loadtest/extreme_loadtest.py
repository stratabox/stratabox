#!/usr/bin/env python3
"""StrataBox Multi-Process Extreme Ceiling Load Tester.

Uses `multiprocessing` across all cores of `sbx-lt-loadgen` so the client GIL
never bottlenecks the cluster, pushing:
  1. fncall_max    : 12-process warm FnCall QPS ceiling (384 -> 768 -> 1536 concurrency, 60k calls)
  2. container_max : 8-process Container density storm (1000 -> 2000 -> 3000 -> 3600 + 200 pause/wake)
  3. microvm_max   : 8-process Firecracker Nested-KVM storm (200 -> 400 -> 600 -> 800 + 50 pause/wake)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import multiprocessing as mp
import os
import statistics
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def summarize_lat(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"count": 0, "avg": 0.0, "p50": 0.0, "p90": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    s = sorted(vals)
    return {
        "count": len(s),
        "avg": round(statistics.fmean(s), 2),
        "p50": round(percentile(s, 50), 2),
        "p90": round(percentile(s, 90), 2),
        "p95": round(percentile(s, 95), 2),
        "p99": round(percentile(s, 99), 2),
        "max": round(s[-1], 2),
    }


def skew_ratio(counts: dict[str, int]) -> float:
    vals = [v for v in counts.values() if v > 0]
    return round(max(vals) / min(vals), 2) if vals else 0.0


def prom_query(expr: str, prom_url: str = "http://127.0.0.1:9090") -> list[dict[str, Any]]:
    try:
        url = f"{prom_url}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("data", {}).get("result", [])
    except Exception:
        return []


def collect_prom_window(window_s: int) -> dict[str, Any]:
    w = max(window_s, 15)
    out: dict[str, Any] = {}
    queries = {
        "peak_cpu_pct": f'max_over_time((100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[10s])) * 100)[{w}s:2s])',
        "min_mem_avail_gib": f'min_over_time((node_memory_MemAvailable_bytes / 1073741824)[{w}s:2s])',
        "max_swap_used_gib": f'max_over_time(((node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes) / 1073741824)[{w}s:2s])',
        "max_conntrack": f"max_over_time(node_nf_conntrack_entries[{w}s:2s])",
        "max_filefd": f"max_over_time(node_filefd_allocated[{w}s:2s])",
    }
    for key, expr in queries.items():
        rows = {}
        for r in prom_query(expr):
            node = r["metric"].get("node", r["metric"].get("instance", "unknown"))
            rows[node] = round(float(r["value"][1]), 2)
        out[key] = dict(sorted(rows.items()))
    return out


def fetch_fleet(endpoint: str, token: str) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{endpoint.rstrip('/')}/v1/watcher/fleet",
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"error": str(exc)}


def fetch_text(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return f"# error: {exc}\n"


# ------------------------------------------------------------------------------
# Worker 1: Multi-Process FnCall Hammer
# ------------------------------------------------------------------------------
def _fncall_worker(task: tuple[str, str, int, int, int]) -> dict[str, Any]:
    endpoint, token, worker_id, concurrency, total_calls = task

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connector = aiohttp.TCPConnector(limit=concurrency + 32, limit_per_host=concurrency + 32, keepalive_timeout=60)
        timeout = aiohttp.ClientTimeout(total=30, connect=10)
        sem = asyncio.Semaphore(concurrency)
        lat_ms: list[float] = []
        ok = 0
        warm = 0
        statuses: Counter[str] = Counter()
        edges: Counter[str] = Counter()
        url = f"{endpoint.rstrip('/')}/v1/fncall/invoke"

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async def one(i: int) -> None:
                nonlocal ok, warm
                payload = {
                    "language": "python",
                    "code": f"print({worker_id} * 100000 + {i})",
                    "use_warm_python": True,
                    "timeout_ms": 15000,
                }
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        async with session.post(url, json=payload, headers=headers) as resp:
                            body = await resp.json(content_type=None)
                            dt = (time.perf_counter() - t0) * 1000.0
                            statuses[str(resp.status)] += 1
                            if resp.status == 200 and isinstance(body, dict) and body.get("exit_code") == 0:
                                ok += 1
                                lat_ms.append(dt)
                                if body.get("warm_hit"):
                                    warm += 1
                                edges[body.get("edge_id", "unknown")] += 1
                    except Exception as exc:
                        statuses[f"ERR:{type(exc).__name__}"] += 1

            await asyncio.gather(*[one(i) for i in range(total_calls)])
        return {
            "ok": ok,
            "warm": warm,
            "lat_ms": lat_ms,
            "statuses": dict(statuses),
            "edges": dict(edges),
        }

    return asyncio.run(run())


def run_fncall_max(endpoint: str, token: str, workers: int) -> list[dict[str, Any]]:
    print(f"\n=== EXTREME PHASE 1: Multi-Process FnCall QPS Ceiling (workers={workers}) ===", flush=True)
    # Levels: (per_worker_concurrency, total_calls)
    levels = [
        (32, 20000),   # total c = 512 (with 16 workers)
        (64, 35000),   # total c = 1024
        (128, 50000),  # total c = 2048
    ]
    rows: list[dict[str, Any]] = []
    with mp.Pool(processes=workers) as pool:
        for per_c, total_n in levels:
            base = total_n // workers
            rem = total_n % workers
            tasks = [
                (endpoint, token, w, per_c, base + (1 if w < rem else 0))
                for w in range(workers)
            ]
            t0 = time.perf_counter()
            outs = pool.map(_fncall_worker, tasks)
            wall_s = time.perf_counter() - t0

            all_lat: list[float] = []
            statuses: Counter[str] = Counter()
            edges: Counter[str] = Counter()
            ok = 0
            warm = 0
            for o in outs:
                ok += o["ok"]
                warm += o["warm"]
                all_lat.extend(o["lat_ms"])
                statuses.update(o["statuses"])
                edges.update(o["edges"])

            lat = summarize_lat(all_lat)
            qps = round(ok / wall_s, 1) if wall_s > 0 else 0.0
            warm_pct = round(100.0 * warm / ok, 2) if ok else 0.0
            row = {
                "workers": workers,
                "total_concurrency": workers * per_c,
                "total": total_n,
                "succeeded": ok,
                "failed": total_n - ok,
                "wall_s": round(wall_s, 2),
                "qps": qps,
                "warm_hit_pct": warm_pct,
                "e2e_ms": lat,
                "statuses": dict(statuses),
                "edge_distribution": dict(sorted(edges.items())),
                "edge_skew": skew_ratio(dict(edges)),
            }
            rows.append(row)
            print(
                f"  [FnCall w={workers:2d} c={workers*per_c:4d} n={total_n:5d}] "
                f"ok={ok}/{total_n} wall={wall_s:.2f}s QPS={qps:8.1f} warm={warm_pct:.1f}% "
                f"p50={lat['p50']}ms p99={lat['p99']}ms skew={row['edge_skew']}x statuses={dict(statuses)}",
                flush=True,
            )
    return rows


# ------------------------------------------------------------------------------
# Worker 2: Multi-Process Sandbox Burst (Create / Exec / Pause-Wake / Delete)
# ------------------------------------------------------------------------------
def _create_worker(
    task: tuple[str, str, str, int, int, int, int, int, str | None, str | None],
) -> dict[str, Any]:
    (
        endpoint,
        token,
        backend,
        worker_id,
        count,
        concurrency,
        mem_mb,
        create_timeout_ms,
        from_snapshot_id,
        snapshot_restore_mode,
    ) = task

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connector = aiohttp.TCPConnector(limit=concurrency + 64, limit_per_host=concurrency + 64, keepalive_timeout=60)
        timeout = aiohttp.ClientTimeout(total=(create_timeout_ms / 1000.0) + 30.0, connect=15)
        sem = asyncio.Semaphore(concurrency)
        url = f"{endpoint.rstrip('/')}/v1/sandboxes"

        created_ids: list[str] = []
        lat_ms: list[float] = []
        statuses: Counter[str] = Counter()
        err_codes: Counter[str] = Counter()
        edges: Counter[str] = Counter()

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async def one(i: int) -> None:
                payload: dict[str, Any] = {
                    "backend": backend,
                    "base_layer": "base:default",
                    "memory_limit_mb": mem_mb,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 300,
                    "ttl_max_lifetime": 600,
                    "create_timeout_ms": create_timeout_ms,
                    "task_id": f"ext-{backend}-w{worker_id}-{i}",
                }
                if from_snapshot_id:
                    payload["from_snapshot_id"] = from_snapshot_id
                if snapshot_restore_mode:
                    payload["snapshot_restore_mode"] = snapshot_restore_mode
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        async with session.post(url, json=payload, headers=headers) as resp:
                            raw = await resp.text()
                            dt = (time.perf_counter() - t0) * 1000.0
                            statuses[str(resp.status)] += 1
                            body = None
                            try:
                                body = json.loads(raw) if raw else None
                            except json.JSONDecodeError:
                                pass
                            if resp.status in (200, 201) and isinstance(body, dict) and body.get("sandbox_id"):
                                created_ids.append(body["sandbox_id"])
                                lat_ms.append(dt)
                                edges[body.get("edge_id", "unknown")] += 1
                            else:
                                code = (body or {}).get("code", str(resp.status))
                                err_codes[str(code)] += 1
                    except Exception as exc:
                        statuses[f"ERR:{type(exc).__name__}"] += 1
                        err_codes[type(exc).__name__] += 1

            await asyncio.gather(*[one(i) for i in range(count)])

        return {
            "created_ids": created_ids,
            "lat_ms": lat_ms,
            "statuses": dict(statuses),
            "err_codes": dict(err_codes),
            "edges": dict(edges),
        }

    return asyncio.run(run())


def _exec_worker(task: tuple[str, str, list[str], str, int]) -> dict[str, Any]:
    endpoint, token, sids, cmd, concurrency = task

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connector = aiohttp.TCPConnector(limit=concurrency + 64, limit_per_host=concurrency + 64, keepalive_timeout=60)
        timeout = aiohttp.ClientTimeout(total=60, connect=15)
        sem = asyncio.Semaphore(concurrency)
        ok = 0
        fail = 0
        lat_ms: list[float] = []

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async def one(sid: str) -> None:
                nonlocal ok, fail
                url = f"{endpoint.rstrip('/')}/v1/sandboxes/{sid}/exec"
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        async with session.post(url, json={"cmd": cmd, "timeout_ms": 45000}, headers=headers) as resp:
                            body = await resp.json(content_type=None)
                            dt = (time.perf_counter() - t0) * 1000.0
                            if resp.status == 200 and isinstance(body, dict) and body.get("exit_code") == 0:
                                ok += 1
                                lat_ms.append(dt)
                            else:
                                fail += 1
                    except Exception:
                        fail += 1

            await asyncio.gather(*[one(sid) for sid in sids])
        return {"ok": ok, "fail": fail, "lat_ms": lat_ms}

    return asyncio.run(run())


def _pause_wake_worker(task: tuple[str, str, list[str], int]) -> dict[str, Any]:
    endpoint, token, sids, concurrency = task

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connector = aiohttp.TCPConnector(limit=concurrency + 32, limit_per_host=concurrency + 32, keepalive_timeout=60)
        timeout = aiohttp.ClientTimeout(total=90, connect=15)
        sem = asyncio.Semaphore(concurrency)
        pause_ok = 0
        wake_ok = 0
        reclaimed = 0
        pause_lat: list[float] = []
        wake_lat: list[float] = []

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async def one(sid: str) -> None:
                nonlocal pause_ok, wake_ok, reclaimed
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        async with session.post(f"{endpoint.rstrip('/')}/v1/sandboxes/{sid}/pause", json={}, headers=headers) as pr:
                            pbody = await pr.json(content_type=None)
                            pdt = (time.perf_counter() - t0) * 1000.0
                            if pr.status == 200 and isinstance(pbody, dict):
                                pause_ok += 1
                                pause_lat.append(pdt)
                                reclaimed += int(pbody.get("reclaimed_bytes", 0))
                                t1 = time.perf_counter()
                                async with session.post(
                                    f"{endpoint.rstrip('/')}/v1/sandboxes/{sid}/exec",
                                    json={"cmd": "echo woke", "timeout_ms": 45000},
                                    headers=headers,
                                ) as wr:
                                    wbody = await wr.json(content_type=None)
                                    wdt = (time.perf_counter() - t1) * 1000.0
                                    if wr.status == 200 and isinstance(wbody, dict) and wbody.get("exit_code") == 0:
                                        wake_ok += 1
                                        ams = wbody.get("auto_resume_ms")
                                        wake_lat.append(float(ams) if ams is not None else wdt)
                    except Exception:
                        pass

            await asyncio.gather(*[one(sid) for sid in sids])
        return {
            "pause_ok": pause_ok,
            "wake_ok": wake_ok,
            "reclaimed_bytes": reclaimed,
            "pause_lat": pause_lat,
            "wake_lat": wake_lat,
        }

    return asyncio.run(run())


def _delete_worker(task: tuple[str, str, list[str], int]) -> dict[str, Any]:
    endpoint, token, sids, concurrency = task

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}"}
        connector = aiohttp.TCPConnector(limit=concurrency + 64, limit_per_host=concurrency + 64, keepalive_timeout=60)
        timeout = aiohttp.ClientTimeout(total=60, connect=15)
        sem = asyncio.Semaphore(concurrency)
        ok = 0
        lat_ms: list[float] = []

        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            async def one(sid: str) -> None:
                nonlocal ok
                async with sem:
                    t0 = time.perf_counter()
                    try:
                        async with session.delete(f"{endpoint.rstrip('/')}/v1/sandboxes/{sid}", headers=headers) as resp:
                            await resp.read()
                            dt = (time.perf_counter() - t0) * 1000.0
                            if resp.status in (200, 204, 404):
                                ok += 1
                                lat_ms.append(dt)
                    except Exception:
                        pass

            await asyncio.gather(*[one(sid) for sid in sids])
        return {"ok": ok, "lat_ms": lat_ms}

    return asyncio.run(run())


def chunk_list(items: list[str], n: int) -> list[list[str]]:
    if not items:
        return []
    k = max(1, min(n, len(items)))
    return [items[i::k] for i in range(k)]


def run_sandbox_extreme_phase(
    endpoint: str,
    token: str,
    backend: str,
    bursts: list[int],
    workers: int,
    per_worker_concurrency: int,
    mem_mb: int,
    exec_cmd: str,
    pause_sample: int,
    create_timeout_ms: int,
    stop_fail_pct: float = 10.0,
    from_snapshot_id: str | None = None,
    snapshot_restore_mode: str | None = None,
    phase_label: str | None = None,
) -> list[dict[str, Any]]:
    label = phase_label or backend.upper()
    snap_desc = f", snap={from_snapshot_id}({snapshot_restore_mode or 'default'})" if from_snapshot_id else ""
    print(
        f"\n=== EXTREME PHASE: {label} Storm (bursts={bursts}, workers={workers}, total_c={workers*per_worker_concurrency}, mem={mem_mb}MiB{snap_desc}) ===",
        flush=True,
    )
    rows: list[dict[str, Any]] = []

    with mp.Pool(processes=workers) as pool:
        for idx, target in enumerate(bursts):
            t_step_start = time.perf_counter()
            base = target // workers
            rem = target % workers
            tasks = [
                (
                    endpoint,
                    token,
                    backend,
                    w,
                    base + (1 if w < rem else 0),
                    per_worker_concurrency,
                    mem_mb,
                    create_timeout_ms,
                    from_snapshot_id,
                    snapshot_restore_mode,
                )
                for w in range(workers)
                if base + (1 if w < rem else 0) > 0
            ]

            created_ids: list[str] = []
            create_lat: list[float] = []
            statuses: Counter[str] = Counter()
            err_codes: Counter[str] = Counter()
            edges: Counter[str] = Counter()

            t_c0 = time.perf_counter()
            try:
                c_outs = pool.map(_create_worker, tasks)
                create_wall_s = time.perf_counter() - t_c0
                for o in c_outs:
                    created_ids.extend(o["created_ids"])
                    create_lat.extend(o["lat_ms"])
                    statuses.update(o["statuses"])
                    err_codes.update(o["err_codes"])
                    edges.update(o["edges"])

                time.sleep(1.5)
                peak_fleet = fetch_fleet(endpoint, token)

                # Concurrent exec across ALL created sandboxes
                exec_ok = 0
                exec_fail = 0
                exec_lat: list[float] = []
                t_e0 = time.perf_counter()
                if created_ids:
                    e_chunks = chunk_list(created_ids, workers)
                    e_outs = pool.map(
                        _exec_worker,
                        [(endpoint, token, ch, exec_cmd, per_worker_concurrency) for ch in e_chunks],
                    )
                    for o in e_outs:
                        exec_ok += o["ok"]
                        exec_fail += o["fail"]
                        exec_lat.extend(o["lat_ms"])
                exec_wall_s = time.perf_counter() - t_e0

                # Pause + auto-resume sample on the largest step (or if requested)
                pause_info = None
                if pause_sample > 0 and created_ids and idx == len(bursts) - 1:
                    sample_ids = created_ids[: min(pause_sample, len(created_ids))]
                    p_chunks = chunk_list(sample_ids, min(workers, len(sample_ids)))
                    p_outs = pool.map(
                        _pause_wake_worker,
                        [(endpoint, token, ch, max(4, per_worker_concurrency // 2)) for ch in p_chunks],
                    )
                    p_ok = sum(o["pause_ok"] for o in p_outs)
                    w_ok = sum(o["wake_ok"] for o in p_outs)
                    rec_b = sum(o["reclaimed_bytes"] for o in p_outs)
                    p_lat = [x for o in p_outs for x in o["pause_lat"]]
                    w_lat = [x for o in p_outs for x in o["wake_lat"]]
                    pause_info = {
                        "sampled": len(sample_ids),
                        "pause_ok": p_ok,
                        "wake_ok": w_ok,
                        "pause_ms": summarize_lat(p_lat),
                        "auto_resume_ms": summarize_lat(w_lat),
                        "reclaimed_mib": round(rec_b / (1024 * 1024), 2),
                    }
            finally:
                # Always clean up all created sandboxes
                t_d0 = time.perf_counter()
                del_ok = 0
                del_lat: list[float] = []
                if created_ids:
                    d_chunks = chunk_list(created_ids, workers)
                    d_outs = pool.map(
                        _delete_worker,
                        [(endpoint, token, ch, per_worker_concurrency) for ch in d_chunks],
                    )
                    for o in d_outs:
                        del_ok += o["ok"]
                        del_lat.extend(o["lat_ms"])
                del_wall_s = time.perf_counter() - t_d0

            # Let Watcher heartbeat + Prometheus settle
            time.sleep(2.5)
            post_fleet = fetch_fleet(endpoint, token)
            leaked = sum(int(e.get("active_sandboxes", 0)) for e in post_fleet.get("edges", []))
            step_dur_s = int(math.ceil(time.perf_counter() - t_step_start)) + 6
            prom_snap = collect_prom_window(step_dur_s)

            c_stats = summarize_lat(create_lat)
            e_stats = summarize_lat(exec_lat)
            d_stats = summarize_lat(del_lat)
            rate = round(len(created_ids) / create_wall_s, 2) if create_wall_s > 0 else 0.0
            fail_cnt = target - len(created_ids)
            fail_pct = round(100.0 * fail_cnt / target, 2) if target else 0.0

            row: dict[str, Any] = {
                "backend": backend,
                "target": target,
                "created": len(created_ids),
                "failed": fail_cnt,
                "fail_pct": fail_pct,
                "create_wall_s": round(create_wall_s, 2),
                "create_rate_per_s": rate,
                "create_ms": c_stats,
                "exec_ok": exec_ok,
                "exec_fail": exec_fail,
                "exec_wall_s": round(exec_wall_s, 2),
                "exec_ms": e_stats,
                "teardown_ok": del_ok,
                "teardown_wall_s": round(del_wall_s, 2),
                "teardown_ms": d_stats,
                "leaked_active": leaked,
                "statuses": dict(statuses),
                "err_codes": dict(err_codes),
                "edge_distribution": dict(sorted(edges.items())),
                "edge_skew": skew_ratio(dict(edges)),
                "peak_on_prem_util": round(float(peak_fleet.get("on_prem_utilization", 0.0)), 4),
                "host_telemetry": prom_snap,
            }
            if pause_info:
                row["pause_resume"] = pause_info
            rows.append(row)

            cpu_max = max(prom_snap.get("peak_cpu_pct", {}).values(), default=0.0)
            mem_min = min(
                [v for k, v in prom_snap.get("min_mem_avail_gib", {}).items() if k.startswith("edge")],
                default=0.0,
            )
            print(
                f"  [{backend:9s} target={target:4d}] ok={len(created_ids)}/{target} (fail={fail_pct}%) "
                f"wall={create_wall_s:.2f}s ({rate:.1f}/s) p50={c_stats['p50']}ms p99={c_stats['p99']}ms "
                f"exec={exec_ok}/{len(created_ids)} (p99={e_stats['p99']}ms) del={del_wall_s:.2f}s "
                f"skew={row['edge_skew']}x leaked={leaked} max_cpu={cpu_max}% min_edge_mem={mem_min}GiB",
                flush=True,
            )
            if err_codes:
                print(f"    -> errors: {dict(err_codes)}", flush=True)
            if pause_info:
                print(
                    f"    -> pause/wake ({pause_info['wake_ok']}/{pause_info['sampled']}): "
                    f"pause_p50={pause_info['pause_ms']['p50']}ms wake_p50={pause_info['auto_resume_ms']['p50']}ms "
                    f"reclaimed={pause_info['reclaimed_mib']} MiB",
                    flush=True,
                )

            exec_fail_pct = round(100.0 * exec_fail / max(1, len(created_ids)), 2) if created_ids else 0.0
            if fail_pct > stop_fail_pct or exec_fail_pct > stop_fail_pct:
                print(
                    f"  [STOP-ON-LIMIT] Breaking point reached for {backend} at target={target} "
                    f"(create_fail={fail_pct}%, exec_fail={exec_fail_pct}%, leaked={leaked}).",
                    flush=True,
                )
                break
    return rows


def seed_snapshot_on_edges(
    ctrl_endpoint: str,
    token: str,
    edges: list[dict[str, Any]],
    snapshot_id: str,
    mem_mb: int = 256,
) -> dict[str, Any]:
    """Create a slim-kernel MicroVM snapshot template directly on each target Edge in parallel,
    delete the seed VMs, and wait for Control Plane Watcher to observe `cached_snapshots` on all target Edges."""

    async def run() -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        timeout = aiohttp.ClientTimeout(total=120, connect=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async def seed_one(edge: dict[str, Any]) -> dict[str, Any]:
                eid = edge["edge_id"]
                ep = edge["endpoint"].rstrip("/")
                t0 = time.perf_counter()
                # Clean up any prior snapshot with same ID (ignore 404)
                try:
                    async with session.delete(f"{ep}/v1/edge/snapshots/{snapshot_id}", headers=headers) as _:
                        pass
                except Exception:
                    pass

                create_payload = {
                    "backend": "microvm",
                    "base_layer": "base:default",
                    "memory_limit_mb": mem_mb,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 300,
                    "ttl_max_lifetime": 600,
                    "create_timeout_ms": 60000,
                    "task_id": f"seed-{snapshot_id}-{eid}",
                }
                async with session.post(f"{ep}/v1/edge/sandboxes", json=create_payload, headers=headers) as resp:
                    body = await resp.json(content_type=None)
                    if resp.status not in (200, 201) or not isinstance(body, dict) or not body.get("sandbox_id"):
                        raise RuntimeError(f"seed create failed on {eid} ({ep}): status={resp.status} body={body}")
                    sid = body["sandbox_id"]

                try:
                    async with session.post(
                        f"{ep}/v1/edge/sandboxes/{sid}/exec",
                        json={"cmd": "uname -r", "timeout_ms": 30000},
                        headers=headers,
                    ) as er:
                        ebody = await er.json(content_type=None)
                        uname = (ebody or {}).get("stdout", "").strip()
                    async with session.post(
                        f"{ep}/v1/edge/sandboxes/{sid}/snapshots",
                        json={"snapshot_id": snapshot_id, "snapshot_kind": "full", "keep_running": False},
                        headers=headers,
                    ) as sr:
                        sbody = await sr.json(content_type=None)
                        if sr.status not in (200, 201):
                            raise RuntimeError(f"seed snapshot failed on {eid}: status={sr.status} body={sbody}")
                finally:
                    async with session.delete(f"{ep}/v1/edge/sandboxes/{sid}", headers=headers) as dr:
                        await dr.read()

                return {
                    "edge_id": eid,
                    "uname": uname,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                    "snapshot": sbody.get("snapshot", {}),
                }

            results = await asyncio.gather(*[seed_one(e) for e in edges])
            return {"snapshot_id": snapshot_id, "seeded_edges": results}

    info = asyncio.run(run())
    target_ids = {e["edge_id"] for e in edges}
    deadline = time.perf_counter() + 15.0
    advertised: list[str] = []
    while time.perf_counter() < deadline:
        fl = fetch_fleet(ctrl_endpoint, token)
        advertised = [
            e["edge_id"]
            for e in fl.get("edges", [])
            if e.get("healthy") and snapshot_id in (e.get("cached_snapshots") or [])
        ]
        if target_ids.issubset(set(advertised)):
            break
        time.sleep(0.5)
    info["advertised_edges"] = sorted(advertised)
    if not target_ids.issubset(set(advertised)):
        raise RuntimeError(
            f"Watcher did not observe snapshot '{snapshot_id}' on all target edges: expected={sorted(target_ids)}, saw={sorted(advertised)}"
        )
    print(
        f"  [SEED] snapshot='{snapshot_id}' ready & advertised on {len(advertised)} edge(s): "
        f"{sorted(advertised)} (kernel={info['seeded_edges'][0]['uname']})",
        flush=True,
    )
    return info


def cleanup_snapshot_on_edges(token: str, edges: list[dict[str, Any]], snapshot_id: str) -> None:
    async def run() -> None:
        headers = {"Authorization": f"Bearer {token}"}
        timeout = aiohttp.ClientTimeout(total=30, connect=10)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async def del_one(edge: dict[str, Any]) -> None:
                ep = edge["endpoint"].rstrip("/")
                try:
                    async with session.delete(f"{ep}/v1/edge/snapshots/{snapshot_id}", headers=headers) as resp:
                        await resp.read()
                except Exception:
                    pass

            await asyncio.gather(*[del_one(e) for e in edges])

    asyncio.run(run())


def render_report(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = summary["meta"]
    lines.append("# StrataBox GCP Spot Extreme Ceiling Load Test Report")
    lines.append("")
    lines.append(f"- **Run ID**: `{meta['run_id']}`")
    lines.append(f"- **Timestamp (UTC)**: `{meta['started_at_utc']}` -> `{meta['finished_at_utc']}` ({meta['total_duration_s']} s)")
    lines.append(f"- **Tests**: `{','.join(meta['tests'])}`")
    lines.append("")

    if "fncall_max" in summary["results"]:
        lines.append("## 1. Multi-Process FnCall QPS Ceiling (12 Workers)")
        lines.append("")
        lines.append("| Workers | Total Concurrency | Calls | Succeeded | Wall (s) | **Cluster QPS** | Warm Hit | E2E p50 (ms) | E2E p99 (ms) | Skew |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in summary["results"]["fncall_max"]:
            lines.append(
                f"| `{r['workers']}` | `{r['total_concurrency']}` | `{r['total']}` | `{r['succeeded']}` | "
                f"`{r['wall_s']}` | **`{r['qps']}`** | `{r['warm_hit_pct']}%` | `{r['e2e_ms']['p50']}` | **`{r['e2e_ms']['p99']}`** | `{r['edge_skew']}x` |"
            )
        lines.append("")

    for key, title in [
        ("container_max", "## 2. Container Breaking-Point Storm (12,000 -> 40,000)"),
        ("microvm_max", "## 3. Slim-Kernel Firecracker MicroVm Cold-Boot Storm (1,000 -> 8,000)"),
        ("microvm_subset_sched", "## 4. Multi-Edge Subset Snapshot Affinity Proof (3 of 10 Edges)"),
        ("microvm_clone_max", "## 5. 10-Edge MicroVm File-Backed Snapshot Clone Ceiling (1,000 -> 20,000)"),
        ("fullvm_max", "## 6. QEMU/KVM FullVm Breaking-Point Storm (1,200 -> 3,000)"),
    ]:
        if key not in summary["results"]:
            continue
        lines.append(title)
        lines.append("")
        lines.append("| Target | Created | Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p99 (ms) | Exec OK / p99 (ms) | Del (s) | Skew | Peak CPU % | Min Edge Free GiB | Leaked |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |")
        for r in summary["results"][key]:
            tel = r.get("host_telemetry", {})
            cpu_max = max(tel.get("peak_cpu_pct", {}).values(), default=0.0)
            mem_min = min([v for k, v in tel.get("min_mem_avail_gib", {}).items() if k.startswith("edge")], default=0.0)
            lines.append(
                f"| `{r['target']}` | `{r['created']}` | `{r['failed']}` | `{r['create_wall_s']}` | **`{r['create_rate_per_s']}`** | "
                f"`{r['create_ms']['p50']}` | **`{r['create_ms']['p99']}`** | `{r['exec_ok']}/{r['created']}` ({r['exec_ms']['p99']}ms) | "
                f"`{r['teardown_wall_s']}` | `{r['edge_skew']}x` | `{cpu_max}%` | `{mem_min}` | `{r['leaked_active']}` |"
            )
        lines.append("")
        last = summary["results"][key][-1]
        lines.append(f"- **Peak step edge distribution**: `{json.dumps(last['edge_distribution'])}`")
        lines.append(f"- **Peak step host CPU (%)**: `{json.dumps(last['host_telemetry'].get('peak_cpu_pct', {}))}`")
        lines.append(f"- **Peak step min free RAM (GiB)**: `{json.dumps(last['host_telemetry'].get('min_mem_avail_gib', {}))}`")
        lines.append(f"- **Peak step max open FDs**: `{json.dumps(last['host_telemetry'].get('max_filefd', {}))}`")
        if last["err_codes"]:
            lines.append(f"- **Error breakdown**: `{json.dumps(last['err_codes'])}`")
        if "pause_resume" in last:
            pr = last["pause_resume"]
            lines.append(
                f"- **Batch Pause / Auto-Resume (`{pr['wake_ok']}/{pr['sampled']}`)**: "
                f"pause p50=`{pr['pause_ms']['p50']} ms` (p99=`{pr['pause_ms']['p99']} ms`), "
                f"wake p50=`{pr['auto_resume_ms']['p50']} ms` (p99=`{pr['auto_resume_ms']['p99']} ms`), "
                f"reclaimed=`{pr['reclaimed_mib']} MiB`"
            )
        lines.append("")

    final_fleet = summary.get("final_fleet", {})
    final_active = sum(int(e.get("active_sandboxes", 0)) for e in final_fleet.get("edges", []))
    lines.append("## 4. Post-Test Zero-Leak & Fleet Summary")
    lines.append("")
    lines.append(f"- **Final active sandboxes**: `{final_active}` ({'PASS' if final_active == 0 else 'WARN'})")
    lines.append(f"- **Cumulative FnCall warm hits / total**: `{final_fleet.get('total_fncall_warm_hits', 0)}` / `{final_fleet.get('total_fncall_invocations', 0)}`")
    lines.append(f"- **Cumulative reclaimed memory**: `{round(int(final_fleet.get('total_reclaimed_bytes', 0)) / (1024 * 1024), 2)} MiB`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="StrataBox Multi-Process Extreme Ceiling Load Test")
    parser.add_argument("--endpoint", default="http://127.0.0.1:18080")
    parser.add_argument("--token", default="stratabox-loadtest-token")
    parser.add_argument("--tests", default="fncall_max,container_max,microvm_max")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tests = [t.strip() for t in args.tests.split(",") if t.strip()]

    t0 = time.perf_counter()
    started_utc = datetime.now(timezone.utc).isoformat()

    fleet0 = fetch_fleet(args.endpoint, args.token)
    healthy = [e for e in fleet0.get("edges", []) if e.get("healthy")]
    if not healthy:
        print(f"FATAL: no healthy edges: {fleet0}", file=sys.stderr)
        return 1
    total_cap = sum(int(e.get("max_sandboxes", 0)) for e in healthy)
    print(f"Extreme LoadTest connected: {len(healthy)} healthy edges, total_max_sandboxes={total_cap}, tests={tests}", flush=True)

    (out_dir / "control_metrics_before.txt").write_text(
        fetch_text(f"{args.endpoint.rstrip('/')}/metrics"), encoding="utf-8"
    )

    results: dict[str, Any] = {}
    if "fncall_max" in tests:
        results["fncall_max"] = run_fncall_max(args.endpoint, args.token, workers=16)

    if "container_max" in tests:
        bursts = [b for b in [12000, 16000, 20000, 25000, 30000, 40000] if b <= total_cap]
        results["container_max"] = run_sandbox_extreme_phase(
            endpoint=args.endpoint,
            token=args.token,
            backend="container",
            bursts=bursts,
            workers=8,
            per_worker_concurrency=96,  # 8 * 96 = 768 concurrent requests
            mem_mb=32,
            exec_cmd="echo ok",
            pause_sample=0,
            create_timeout_ms=120000,
            stop_fail_pct=2.0,
        )

    if "microvm_max" in tests:
        bursts = [b for b in [4200, 5500, 7000, 8000, 9000] if b <= total_cap]
        results["microvm_max"] = run_sandbox_extreme_phase(
            endpoint=args.endpoint,
            token=args.token,
            backend="microvm",
            bursts=bursts,
            workers=8,
            per_worker_concurrency=12,  # 8 * 12 = 96 concurrent boots (stays under 98% host CPU watermark)
            mem_mb=256,
            exec_cmd="uname -r",
            pause_sample=50,
            create_timeout_ms=150000,
            stop_fail_pct=2.0,
            phase_label="MICROVM_SLIM_COLD",
        )

    if "microvm_subset_sched" in tests:
        subset_edges = sorted(healthy, key=lambda e: e["edge_id"])[: min(3, len(healthy))]
        snap_id = "tpl-subset-3"
        seed_snapshot_on_edges(args.endpoint, args.token, subset_edges, snap_id, mem_mb=256)
        try:
            rows = run_sandbox_extreme_phase(
                endpoint=args.endpoint,
                token=args.token,
                backend="microvm",
                bursts=[600],
                workers=8,
                per_worker_concurrency=32,
                mem_mb=256,
                exec_cmd="uname -r",
                pause_sample=0,
                create_timeout_ms=120000,
                stop_fail_pct=2.0,
                from_snapshot_id=snap_id,
                snapshot_restore_mode="file",
                phase_label="MICROVM_SUBSET_3_CLONE",
            )
            allowed = {e["edge_id"] for e in subset_edges}
            landed = set(rows[0]["edge_distribution"].keys()) if rows else set()
            off_target = landed - allowed
            print(
                f"  [AFFINITY CHECK] allowed={sorted(allowed)} landed={rows[0]['edge_distribution'] if rows else {}} off_target={sorted(off_target)}",
                flush=True,
            )
            results["microvm_subset_sched"] = rows
        finally:
            cleanup_snapshot_on_edges(args.token, subset_edges, snap_id)
            time.sleep(1.5)

    if "microvm_clone_max" in tests:
        all_edges = sorted(healthy, key=lambda e: e["edge_id"])
        snap_id = "tpl-microvm-slim"
        seed_snapshot_on_edges(args.endpoint, args.token, all_edges, snap_id, mem_mb=256)
        try:
            bursts = [b for b in [4000, 6000, 8000, 10000, 12000] if b <= total_cap]
            results["microvm_clone_max"] = run_sandbox_extreme_phase(
                endpoint=args.endpoint,
                token=args.token,
                backend="microvm",
                bursts=bursts,
                workers=8,
                per_worker_concurrency=8,  # 8 * 8 = 64 concurrent file-backed MicroVM clones (stays under 98% host CPU watermark)
                mem_mb=256,
                exec_cmd="uname -r",
                pause_sample=0,
                create_timeout_ms=150000,
                stop_fail_pct=2.0,
                from_snapshot_id=snap_id,
                snapshot_restore_mode="file",
                phase_label="MICROVM_10EDGE_CLONE",
            )
        finally:
            cleanup_snapshot_on_edges(args.token, all_edges, snap_id)
            time.sleep(1.5)

    if "fullvm_max" in tests:
        bursts = [b for b in [1200, 1600, 2000, 2500, 3000] if b <= total_cap]
        results["fullvm_max"] = run_sandbox_extreme_phase(
            endpoint=args.endpoint,
            token=args.token,
            backend="fullvm",
            bursts=bursts,
            workers=8,
            per_worker_concurrency=16,  # 8 * 16 = 128 concurrent QEMU/KVM boots
            mem_mb=512,
            exec_cmd="uname -r",
            pause_sample=0,
            create_timeout_ms=180000,
            stop_fail_pct=2.0,
        )

    final_fleet = fetch_fleet(args.endpoint, args.token)
    (out_dir / "control_metrics_after.txt").write_text(
        fetch_text(f"{args.endpoint.rstrip('/')}/metrics"), encoding="utf-8"
    )

    summary = {
        "meta": {
            "run_id": out_dir.name,
            "started_at_utc": started_utc,
            "finished_at_utc": datetime.now(timezone.utc).isoformat(),
            "total_duration_s": round(time.perf_counter() - t0, 2),
            "tests": tests,
        },
        "initial_fleet": fleet0,
        "final_fleet": final_fleet,
        "results": results,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(render_report(summary), encoding="utf-8")
    print(f"\n=== EXTREME LOAD TEST COMPLETE ({summary['meta']['total_duration_s']}s) ===", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
