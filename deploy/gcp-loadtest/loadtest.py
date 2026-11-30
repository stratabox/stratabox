#!/usr/bin/env python3
"""StrataBox GCP Spot Full-Stack Burst Provisioning Storm Load Generator.

Exercises all three target backends (`fncall`, `container`, `microvm`) through the
stateless Control Plane (`ApiServer` + `PlacementEngine` + `Watcher`):
  1. fncall       : Warm Python fast-path QPS, warm_hit ratio & tail latency.
  2. container    : Step-up RL rollout burst storms (100 -> 300 -> 600 -> 1000),
                    concurrent create + shell exec + fleet balance + teardown.
  3. microvm      : Firecracker KVM nested-virt burst storms + pause()/auto-resume.
  4. oversubscribe: Intentional capacity oversubscription to stress Edge 503
                    RESOURCE_EXHAUSTED admission & Control Plane placement retries.

Outputs:
  <out_dir>/report.md
  <out_dir>/summary.json
  <out_dir>/control_metrics_before.txt
  <out_dir>/control_metrics_after.txt
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import statistics
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp

PROFILES: dict[str, dict[str, Any]] = {
    "smoke": {
        "fncall_levels": [(32, 320)],
        "container_bursts": [20, 60],
        "container_concurrency": 64,
        "microvm_bursts": [5, 15],
        "microvm_concurrency": 16,
        "microvm_pause_sample": 5,
        "oversubscribe_multiplier": 1.15,
        "oversubscribe_cap": 160,
    },
    "medium": {
        "fncall_levels": [(64, 1500), (256, 4000), (512, 6000)],
        "container_bursts": [100, 300, 600, 1000],
        "container_concurrency": 256,
        "microvm_bursts": [20, 50, 100, 180],
        "microvm_concurrency": 64,
        "microvm_pause_sample": 20,
        "oversubscribe_multiplier": 1.15,
        "oversubscribe_cap": 1500,
    },
    "max": {
        "fncall_levels": [(128, 3000), (512, 10000), (1024, 15000)],
        "container_bursts": [200, 500, 1000, 1250],
        "container_concurrency": 512,
        "microvm_bursts": [40, 100, 200, 300],
        "microvm_concurrency": 128,
        "microvm_pause_sample": 32,
        "oversubscribe_multiplier": 1.25,
        "oversubscribe_cap": 1800,
    },
}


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


def summarize_latencies(latencies_ms: list[float]) -> dict[str, float]:
    if not latencies_ms:
        return {"count": 0, "avg": 0.0, "p50": 0.0, "p90": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    s = sorted(latencies_ms)
    return {
        "count": len(s),
        "avg": round(statistics.fmean(s), 2),
        "p50": round(percentile(s, 50), 2),
        "p90": round(percentile(s, 90), 2),
        "p95": round(percentile(s, 95), 2),
        "p99": round(percentile(s, 99), 2),
        "max": round(s[-1], 2),
    }


def edge_skew_ratio(edge_counts: dict[str, int]) -> float:
    vals = [v for v in edge_counts.values() if v > 0]
    if not vals:
        return 0.0
    return round(max(vals) / min(vals), 2)


@dataclass
class HttpResp:
    status: int
    latency_ms: float
    body: dict[str, Any] | None
    text: str
    headers: dict[str, str]
    error: str | None = None


class LoadClient:
    def __init__(self, endpoint: str, token: str, max_connections: int = 2048) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        connector = aiohttp.TCPConnector(
            limit=max_connections,
            limit_per_host=max_connections,
            ttl_dns_cache=300,
            enable_cleanup_closed=True,
            keepalive_timeout=60,
        )
        timeout = aiohttp.ClientTimeout(total=180, connect=15)
        self.session = aiohttp.ClientSession(connector=connector, timeout=timeout)

    async def close(self) -> None:
        await self.session.close()

    async def request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout_s: float | None = None,
    ) -> HttpResp:
        url = f"{self.endpoint}{path}"
        t0 = time.perf_counter()
        req_timeout = aiohttp.ClientTimeout(total=timeout_s) if timeout_s else None
        try:
            async with self.session.request(
                method,
                url,
                json=payload,
                headers=self.headers,
                timeout=req_timeout,
            ) as resp:
                raw = await resp.text()
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                parsed: dict[str, Any] | None = None
                try:
                    parsed = json.loads(raw) if raw else None
                except json.JSONDecodeError:
                    parsed = None
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResp(resp.status, elapsed_ms, parsed, raw[:300], hdrs)
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return HttpResp(0, elapsed_ms, None, "", {}, error=f"{type(exc).__name__}: {exc}")

    async def get_text(self, path: str) -> str:
        url = f"{self.endpoint}{path}"
        try:
            async with self.session.get(url, headers=self.headers) as resp:
                return await resp.text()
        except Exception as exc:
            return f"# fetch error: {exc}\n"

    async def get_fleet(self) -> dict[str, Any]:
        resp = await self.request_json("GET", "/v1/watcher/fleet", timeout_s=15)
        if resp.status == 200 and isinstance(resp.body, dict):
            return resp.body
        return {"error": resp.error or resp.text, "status": resp.status}


async def run_fncall_phase(client: LoadClient, levels: list[tuple[int, int]]) -> list[dict[str, Any]]:
    print("\n=== Phase 1: FnCall Stateless Burst (use_warm_python=True) ===", flush=True)
    # Warm-up pass across edges so warm Python workers are primed
    await asyncio.gather(
        *[
            client.request_json(
                "POST",
                "/v1/fncall/invoke",
                {"language": "python", "code": "print(1 + 1)", "use_warm_python": True, "timeout_ms": 15000},
                timeout_s=30,
            )
            for _ in range(32)
        ]
    )

    results: list[dict[str, Any]] = []
    for concurrency, total_calls in levels:
        sem = asyncio.Semaphore(concurrency)
        latencies: list[float] = []
        run_durs: list[float] = []
        status_counts: Counter[str] = Counter()
        edge_counts: Counter[str] = Counter()
        retries_hist: Counter[int] = Counter()
        warm_hits = 0
        ok = 0

        async def one_call(idx: int) -> None:
            nonlocal warm_hits, ok
            async with sem:
                resp = await client.request_json(
                    "POST",
                    "/v1/fncall/invoke",
                    {
                        "language": "python",
                        "code": f"print({idx} * 7 + 1)",
                        "use_warm_python": True,
                        "timeout_ms": 15000,
                    },
                    timeout_s=30,
                )
            status_key = str(resp.status) if resp.status else f"ERR:{resp.error}"
            status_counts[status_key] += 1
            retries = int(resp.headers.get("x-stratabox-placement-retries", "0") or "0")
            retries_hist[retries] += 1
            if resp.status == 200 and resp.body and resp.body.get("exit_code") == 0:
                ok += 1
                latencies.append(resp.latency_ms)
                run_durs.append(float(resp.body.get("run_duration_ms", 0)))
                if resp.body.get("warm_hit"):
                    warm_hits += 1
                edge_counts[resp.body.get("edge_id", "unknown")] += 1

        t0 = time.perf_counter()
        await asyncio.gather(*[one_call(i) for i in range(total_calls)])
        wall_s = time.perf_counter() - t0
        qps = round(ok / wall_s, 1) if wall_s > 0 else 0.0
        warm_pct = round(100.0 * warm_hits / ok, 2) if ok else 0.0
        lat_stats = summarize_latencies(latencies)
        run_stats = summarize_latencies(run_durs)

        row = {
            "concurrency": concurrency,
            "total": total_calls,
            "succeeded": ok,
            "failed": total_calls - ok,
            "wall_s": round(wall_s, 2),
            "qps": qps,
            "warm_hit_pct": warm_pct,
            "e2e_ms": lat_stats,
            "server_run_ms": run_stats,
            "status_counts": dict(status_counts),
            "edge_distribution": dict(sorted(edge_counts.items())),
            "edge_skew": edge_skew_ratio(dict(edge_counts)),
            "placement_retries": dict(sorted(retries_hist.items())),
        }
        results.append(row)
        print(
            f"  [FnCall c={concurrency:4d} n={total_calls:5d}] ok={ok}/{total_calls} "
            f"wall={wall_s:.2f}s qps={qps:.1f} warm={warm_pct:.1f}% "
            f"p50={lat_stats['p50']}ms p99={lat_stats['p99']}ms skew={row['edge_skew']}x",
            flush=True,
        )
    return results


async def run_sandbox_burst_step(
    client: LoadClient,
    backend: str,
    target_count: int,
    concurrency: int,
    memory_limit_mb: int,
    exec_cmd: str,
    run_pause_resume_sample: int = 0,
    create_timeout_ms: int = 90000,
) -> dict[str, Any]:
    sem = asyncio.Semaphore(concurrency)
    created_ids: list[str] = []
    create_lat_ms: list[float] = []
    status_counts: Counter[str] = Counter()
    error_codes: Counter[str] = Counter()
    edge_counts: Counter[str] = Counter()
    retries_hist: Counter[int] = Counter()

    async def create_one(i: int) -> None:
        async with sem:
            resp = await client.request_json(
                "POST",
                "/v1/sandboxes",
                {
                    "backend": backend,
                    "base_layer": "base:default",
                    "memory_limit_mb": memory_limit_mb,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 300,
                    "ttl_max_lifetime": 600,
                    "create_timeout_ms": create_timeout_ms,
                    "task_id": f"lt-{backend}-{target_count}-{i}",
                },
                timeout_s=(create_timeout_ms / 1000.0) + 15.0,
            )
        status_key = str(resp.status) if resp.status else f"ERR:{resp.error}"
        status_counts[status_key] += 1
        retries = int(resp.headers.get("x-stratabox-placement-retries", "0") or "0")
        retries_hist[retries] += 1
        if resp.status in (200, 201) and resp.body and resp.body.get("sandbox_id"):
            created_ids.append(resp.body["sandbox_id"])
            create_lat_ms.append(resp.latency_ms)
            edge_counts[resp.body.get("edge_id", "unknown")] += 1
        else:
            code = (resp.body or {}).get("code", status_key)
            error_codes[str(code)] += 1

    exec_lat_ms: list[float] = []
    exec_ok = 0
    exec_fail = 0
    pause_lat_ms: list[float] = []
    resume_lat_ms: list[float] = []
    reclaimed_bytes_total = 0
    pause_ok = 0
    resume_ok = 0
    teardown_lat_ms: list[float] = []
    teardown_ok = 0
    peak_fleet: dict[str, Any] = {}

    t_create_0 = time.perf_counter()
    try:
        await asyncio.gather(*[create_one(i) for i in range(target_count)])
        create_wall_s = time.perf_counter() - t_create_0

        # Snapshot peak fleet state while all sandboxes are alive
        await asyncio.sleep(0.8)
        peak_fleet = await client.get_fleet()

        # Verify every created sandbox via concurrent shell exec
        async def exec_one(sid: str) -> None:
            nonlocal exec_ok, exec_fail
            async with sem:
                resp = await client.request_json(
                    "POST",
                    f"/v1/sandboxes/{sid}/exec",
                    {"cmd": exec_cmd, "timeout_ms": 30000},
                    timeout_s=45,
                )
            if resp.status == 200 and resp.body and resp.body.get("exit_code") == 0:
                exec_ok += 1
                exec_lat_ms.append(resp.latency_ms)
            else:
                exec_fail += 1

        t_exec_0 = time.perf_counter()
        if created_ids:
            await asyncio.gather(*[exec_one(sid) for sid in created_ids])
        exec_wall_s = time.perf_counter() - t_exec_0

        # Optional pause() + transparent auto-resume sample (especially valuable for Firecracker MicroVm)
        if run_pause_resume_sample > 0 and created_ids:
            sample_ids = created_ids[: min(run_pause_resume_sample, len(created_ids))]

            async def pause_and_wake(sid: str) -> None:
                nonlocal pause_ok, resume_ok, reclaimed_bytes_total
                async with sem:
                    p_resp = await client.request_json(
                        "POST", f"/v1/sandboxes/{sid}/pause", {}, timeout_s=60
                    )
                    if p_resp.status == 200 and p_resp.body:
                        pause_ok += 1
                        pause_lat_ms.append(p_resp.latency_ms)
                        reclaimed_bytes_total += int(p_resp.body.get("reclaimed_bytes", 0))
                        # Trigger transparent auto-resume via exec
                        w_resp = await client.request_json(
                            "POST",
                            f"/v1/sandboxes/{sid}/exec",
                            {"cmd": "echo woke", "timeout_ms": 30000},
                            timeout_s=45,
                        )
                        if w_resp.status == 200 and w_resp.body and w_resp.body.get("exit_code") == 0:
                            resume_ok += 1
                            auto_ms = w_resp.body.get("auto_resume_ms")
                            resume_lat_ms.append(float(auto_ms) if auto_ms is not None else w_resp.latency_ms)

            await asyncio.gather(*[pause_and_wake(sid) for sid in sample_ids])
    finally:
        # Always tear down every created sandbox cleanly
        t_del_0 = time.perf_counter()

        async def delete_one(sid: str) -> None:
            nonlocal teardown_ok
            async with sem:
                resp = await client.request_json("DELETE", f"/v1/sandboxes/{sid}", timeout_s=45)
            if resp.status in (200, 204, 404):
                teardown_ok += 1
                teardown_lat_ms.append(resp.latency_ms)

        if created_ids:
            await asyncio.gather(*[delete_one(sid) for sid in created_ids])
        teardown_wall_s = time.perf_counter() - t_del_0

    # Wait briefly for Watcher heartbeat to reflect teardown
    await asyncio.sleep(1.2)
    post_fleet = await client.get_fleet()
    leaked_active = sum(int(e.get("active_sandboxes", 0)) for e in post_fleet.get("edges", []))

    create_stats = summarize_latencies(create_lat_ms)
    exec_stats = summarize_latencies(exec_lat_ms)
    teardown_stats = summarize_latencies(teardown_lat_ms)
    throughput = round(len(created_ids) / create_wall_s, 2) if create_wall_s > 0 else 0.0

    result: dict[str, Any] = {
        "backend": backend,
        "target": target_count,
        "concurrency": concurrency,
        "created": len(created_ids),
        "failed": target_count - len(created_ids),
        "create_wall_s": round(create_wall_s, 2),
        "create_throughput_per_s": throughput,
        "create_ms": create_stats,
        "exec_ok": exec_ok,
        "exec_fail": exec_fail,
        "exec_wall_s": round(exec_wall_s, 2),
        "exec_ms": exec_stats,
        "teardown_ok": teardown_ok,
        "teardown_wall_s": round(teardown_wall_s, 2),
        "teardown_ms": teardown_stats,
        "post_teardown_active_sandboxes": leaked_active,
        "status_counts": dict(status_counts),
        "error_codes": dict(error_codes),
        "edge_distribution": dict(sorted(edge_counts.items())),
        "edge_skew": edge_skew_ratio(dict(edge_counts)),
        "placement_retries": dict(sorted(retries_hist.items())),
        "peak_on_prem_utilization": round(float(peak_fleet.get("on_prem_utilization", 0.0)), 4),
    }

    if run_pause_resume_sample > 0:
        result["pause_resume"] = {
            "sampled": min(run_pause_resume_sample, len(created_ids)),
            "pause_ok": pause_ok,
            "resume_ok": resume_ok,
            "pause_ms": summarize_latencies(pause_lat_ms),
            "auto_resume_ms": summarize_latencies(resume_lat_ms),
            "reclaimed_mib_total": round(reclaimed_bytes_total / (1024 * 1024), 2),
        }

    retried_reqs = sum(cnt for r, cnt in retries_hist.items() if r > 0)
    print(
        f"  [{backend:9s} target={target_count:4d} c={concurrency:3d}] "
        f"ok={len(created_ids)}/{target_count} wall={create_wall_s:.2f}s ({throughput:.1f}/s) "
        f"p50={create_stats['p50']}ms p99={create_stats['p99']}ms "
        f"exec_p99={exec_stats['p99']}ms retries={retried_reqs} skew={result['edge_skew']}x "
        f"leaked={leaked_active}",
        flush=True,
    )
    if run_pause_resume_sample > 0 and "pause_resume" in result:
        pr = result["pause_resume"]
        print(
            f"    -> pause/auto-resume sample ({pr['resume_ok']}/{pr['sampled']}): "
            f"pause_p50={pr['pause_ms']['p50']}ms wake_p50={pr['auto_resume_ms']['p50']}ms "
            f"reclaimed={pr['reclaimed_mib_total']} MiB",
            flush=True,
        )
    return result


def render_markdown_report(summary: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = summary["meta"]
    fleet0 = summary.get("initial_fleet", {})
    edges = fleet0.get("edges", [])
    total_slots = sum(int(e.get("max_sandboxes", 0)) for e in edges)
    total_cores = sum(int(e.get("cpu_cores_total", 0)) for e in edges)
    total_mem_gib = round(sum(int(e.get("memory_total_mb", 0)) for e in edges) / 1024.0, 1)

    lines.append(f"# StrataBox GCP Spot Large-Scale Burst Load Test Report")
    lines.append("")
    lines.append(f"- **Run ID**: `{meta['run_id']}`")
    lines.append(f"- **Timestamp (UTC)**: `{meta['started_at_utc']}` -> `{meta['finished_at_utc']}` ({meta['total_duration_s']} s)")
    lines.append(f"- **Profile / Phases**: `{meta['profile']}` / `{','.join(meta['phases'])}`")
    lines.append(f"- **Cluster Topology**: `{len(edges)}` healthy Edges | `{total_cores}` vCPUs | `{total_mem_gib} GiB` admission RAM | `{total_slots}` total sandbox slots")
    lines.append("")

    if "fncall" in summary["phases"]:
        lines.append("## 1. FnCall Stateless Fast-Path Burst")
        lines.append("")
        lines.append("| Concurrency | Total | Succeeded | Wall (s) | QPS | Warm Hit % | E2E p50 (ms) | E2E p99 (ms) | Edge Skew |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in summary["phases"]["fncall"]:
            lines.append(
                f"| `{r['concurrency']}` | `{r['total']}` | `{r['succeeded']}` | `{r['wall_s']}` | "
                f"**`{r['qps']}`** | `{r['warm_hit_pct']}%` | `{r['e2e_ms']['p50']}` | **`{r['e2e_ms']['p99']}`** | `{r['edge_skew']}x` |"
            )
        lines.append("")

    for key, title in [
        ("container", "## 2. Container Provisioning Storm (RL Rollout Burst)"),
        ("microvm", "## 3. Firecracker MicroVm Provisioning Storm (Nested KVM)"),
        ("oversubscribe", "## 4. Capacity Oversubscription & 503 Placement Retry Storm"),
    ]:
        if key not in summary["phases"]:
            continue
        lines.append(title)
        lines.append("")
        lines.append("| Target | Created | Failed | Wall (s) | Rate (/s) | Create p50 (ms) | Create p95 (ms) | Create p99 (ms) | Exec p99 (ms) | Retried Reqs | Edge Skew | Leaked |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for r in summary["phases"][key]:
            retried = sum(cnt for k_str, cnt in r["placement_retries"].items() if int(k_str) > 0)
            lines.append(
                f"| `{r['target']}` | `{r['created']}` | `{r['failed']}` | `{r['create_wall_s']}` | "
                f"**`{r['create_throughput_per_s']}`** | `{r['create_ms']['p50']}` | `{r['create_ms']['p95']}` | "
                f"**`{r['create_ms']['p99']}`** | `{r['exec_ms']['p99']}` | `{retried}` | `{r['edge_skew']}x` | `{r['post_teardown_active_sandboxes']}` |"
            )
        lines.append("")
        # Include per-edge distribution & error codes for the largest step
        last = summary["phases"][key][-1]
        lines.append(f"- **Peak step edge placement distribution**: `{json.dumps(last['edge_distribution'])}`")
        lines.append(f"- **Peak step `x-stratabox-placement-retries` histogram**: `{json.dumps(last['placement_retries'])}`")
        if last["error_codes"]:
            lines.append(f"- **Peak step error breakdown**: `{json.dumps(last['error_codes'])}`")
        if "pause_resume" in last:
            pr = last["pause_resume"]
            lines.append(
                f"- **Pause / Transparent Auto-Resume (`{pr['resume_ok']}/{pr['sampled']}`)**: "
                f"pause p50=`{pr['pause_ms']['p50']} ms` (p99=`{pr['pause_ms']['p99']} ms`), "
                f"auto-resume p50=`{pr['auto_resume_ms']['p50']} ms` (p99=`{pr['auto_resume_ms']['p99']} ms`), "
                f"reclaimed=`{pr['reclaimed_mib_total']} MiB`"
            )
        lines.append("")

    final_fleet = summary.get("final_fleet", {})
    final_active = sum(int(e.get("active_sandboxes", 0)) for e in final_fleet.get("edges", []))
    lines.append("## 5. Post-Test Fleet Health & Leak Audit")
    lines.append("")
    lines.append(f"- **Final active sandboxes across all Edges**: `{final_active}` ({'PASS (0 leaks)' if final_active == 0 else 'WARN: non-zero active sandboxes'})")
    lines.append(f"- **Total FnCall invocations / warm hits**: `{final_fleet.get('total_fncall_invocations', 0)}` / `{final_fleet.get('total_fncall_warm_hits', 0)}`")
    lines.append(f"- **Total reclaimed memory reported by Watcher**: `{round(int(final_fleet.get('total_reclaimed_bytes', 0)) / (1024 * 1024), 2)} MiB`")
    lines.append("")
    return "\n".join(lines)


async def async_main(args: argparse.Namespace) -> int:
    profile_cfg = PROFILES[args.profile]
    phases = [p.strip() for p in args.phases.split(",") if p.strip()]
    if "all" in phases:
        phases = ["fncall", "container", "microvm", "oversubscribe"]

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    run_id = out_dir.name

    client = LoadClient(args.endpoint, args.token, max_connections=2048)
    started_utc = datetime.now(timezone.utc).isoformat()
    t_all_0 = time.perf_counter()

    try:
        initial_fleet = await client.get_fleet()
        healthy_edges = [e for e in initial_fleet.get("edges", []) if e.get("healthy")]
        if not healthy_edges:
            print(f"FATAL: No healthy edges reported by {args.endpoint}/v1/watcher/fleet: {initial_fleet}", file=sys.stderr)
            return 1

        total_capacity = sum(int(e.get("max_sandboxes", 0)) for e in healthy_edges)
        print(
            f"Connected to {args.endpoint}: {len(healthy_edges)} healthy Edges, "
            f"total_max_sandboxes={total_capacity}, profile={args.profile}, phases={phases}",
            flush=True,
        )

        # Save baseline Prometheus metrics from Control Plane
        (out_dir / "control_metrics_before.txt").write_text(
            await client.get_text("/metrics"), encoding="utf-8"
        )

        phase_results: dict[str, Any] = {}

        if "fncall" in phases:
            phase_results["fncall"] = await run_fncall_phase(client, profile_cfg["fncall_levels"])

        if "container" in phases:
            print("\n=== Phase 2: Container Provisioning Storm ===", flush=True)
            ctr_rows = []
            for target in profile_cfg["container_bursts"]:
                # Cap step to cluster capacity so normal burst phase measures clean provisioning
                eff_target = min(target, total_capacity)
                if eff_target <= 0:
                    continue
                ctr_rows.append(
                    await run_sandbox_burst_step(
                        client=client,
                        backend="container",
                        target_count=eff_target,
                        concurrency=profile_cfg["container_concurrency"],
                        memory_limit_mb=128,
                        exec_cmd="echo ok && uname -r",
                    )
                )
            phase_results["container"] = ctr_rows

        if "microvm" in phases:
            print("\n=== Phase 3: Firecracker MicroVm Provisioning Storm (Nested KVM) ===", flush=True)
            uvm_rows = []
            bursts = profile_cfg["microvm_bursts"]
            for idx, target in enumerate(bursts):
                eff_target = min(target, total_capacity)
                if eff_target <= 0:
                    continue
                # Run pause/auto-resume sample on the first & last MicroVM step
                pause_sample = profile_cfg["microvm_pause_sample"] if idx == len(bursts) - 1 else 0
                uvm_rows.append(
                    await run_sandbox_burst_step(
                        client=client,
                        backend="microvm",
                        target_count=eff_target,
                        concurrency=profile_cfg["microvm_concurrency"],
                        memory_limit_mb=256,
                        exec_cmd="uname -r && id -u",
                        run_pause_resume_sample=pause_sample,
                        create_timeout_ms=120000,
                    )
                )
            phase_results["microvm"] = uvm_rows

        if "oversubscribe" in phases:
            print("\n=== Phase 4: Oversubscription & 503 Placement Retry Storm ===", flush=True)
            over_target = min(
                int(math.ceil(total_capacity * profile_cfg["oversubscribe_multiplier"])),
                int(profile_cfg["oversubscribe_cap"]),
            )
            over_row = await run_sandbox_burst_step(
                client=client,
                backend="container",
                target_count=over_target,
                concurrency=max(profile_cfg["container_concurrency"], 256),
                memory_limit_mb=128,
                exec_cmd="echo over-ok",
            )
            phase_results["oversubscribe"] = [over_row]

        final_fleet = await client.get_fleet()
        (out_dir / "control_metrics_after.txt").write_text(
            await client.get_text("/metrics"), encoding="utf-8"
        )

        finished_utc = datetime.now(timezone.utc).isoformat()
        summary = {
            "meta": {
                "run_id": run_id,
                "endpoint": args.endpoint,
                "profile": args.profile,
                "phases": phases,
                "started_at_utc": started_utc,
                "finished_at_utc": finished_utc,
                "total_duration_s": round(time.perf_counter() - t_all_0, 2),
            },
            "initial_fleet": initial_fleet,
            "final_fleet": final_fleet,
            "phases": phase_results,
        }

        (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        report_md = render_markdown_report(summary)
        (out_dir / "report.md").write_text(report_md, encoding="utf-8")

        print(f"\n=== Load Test Complete ({summary['meta']['total_duration_s']}s) ===", flush=True)
        print(f"Report written to: {out_dir / 'report.md'}", flush=True)
        return 0
    finally:
        await client.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="StrataBox GCP Spot Full-Stack Burst Load Tester")
    parser.add_argument("--endpoint", default=os.environ.get("STRATABOX_ENDPOINT", "http://127.0.0.1:18080"))
    parser.add_argument("--token", default=os.environ.get("STRATABOX_TOKEN", "stratabox-loadtest-token"))
    parser.add_argument("--profile", choices=sorted(PROFILES.keys()), default="medium")
    parser.add_argument("--phases", default="all", help="Comma-separated: all,fncall,container,microvm,oversubscribe")
    parser.add_argument(
        "--out-dir",
        default=f"/opt/stratabox-loadgen/results/run-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}",
    )
    args = parser.parse_args()
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
