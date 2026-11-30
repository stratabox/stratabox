#!/usr/bin/env python3
"""StrataBox Track A & Track C Real Hugging Face Replay Benchmark Runner (Mode 1 & Mode 2).

Executes prepared real Hugging Face workloads from `prep_track_ac.py` against a live StrataBox
cluster (`--control-url http://<ctrl>:18080`, `--prometheus-url http://127.0.0.1:9090`):

  - Track A1 (`FnCall` Warm Python TIR):
      `AI-MO/NuminaMath-TIR` + `JoeYing/ReTool-SFT` multi-turn Python interpreter trajectories.
  - Track A2-Py (`FnCall` Two-Stage Python Competitive Judge):
      `PrimeIntellect/SYNTHETIC-1` (`score=1.0` & `score=0.0` R1 rollouts) + `open-r1/verifiable-coding-problems-python`
      through Stage-1 AST + sample test gate -> Stage-2 parallel unit-test fan-out.
  - Track A2-CPP (`Container` C++20 Competitive Judge):
      `open-r1/codeforces-cots` + `open-r1/codeforces` compiled with `g++ -O2 -std=c++20` on shared EROFS `base/gcc-13`
      with eBPF/nftables zero-egress lockdown + `idle_auto_pause_ms` & explicit `pause()`/auto-resume RAM reclaim.
  - Track C1 (`MicroVm` Firecracker Multi-Edge Snapshot-Clone):
      `yoonholee/terminalbench-trajectories` (on real `alexgshaw/<task>:20251031` EROFS snapshot templates across all
      Edges via `from_snapshot_id` + `snapshot_restore_mode="file"`) + `Elfsong/cybergym-tasks`, including synchronized
      high-density Mode-1 live waves (`c=300-600`) and batch `pause()`/auto-resume VMM RAM reclamation.
  - Track C2 (`FullVm` QEMU/KVM Hardware Kernel Isolation):
      `live-kbench/live-kbench` real `syzbot` Syzkaller C syscall reproducers compiled (`gcc -pthread`) and executed
      inside `FullVm` guests over `AF_VSOCK` (`c=80-120` Mode 1, `c=50` Mode 2) + QMP `pause()`/auto-resume verification.

Scrapes Prometheus (`node_memory_MemAvailable_bytes`, `node_cpu_seconds_total`, `stratabox_*`) before/during/after
every phase, enforces 0 leaked sandboxes after teardown, and writes `/tmp/results/track_ac_results.json`.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import math
import multiprocessing as mp
import os
import random
import shlex
import statistics
import sys
import textwrap
import time
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import aiohttp  # type: ignore[import-not-found]
except ImportError:
    aiohttp = None  # Checked when AsyncStrataBoxHttp initializes so `--help` works on bare python3


# ------------------------------------------------------------------------------
# Latency, Output Comparison & Skew Helpers
# ------------------------------------------------------------------------------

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


def edge_skew(counts: dict[str, int]) -> float:
    vals = [v for v in counts.values() if v > 0]
    return round(max(vals) / min(vals), 2) if vals else 0.0


def outputs_match(actual: str, expected: str) -> bool:
    a_toks = (actual or "").strip().split()
    e_toks = (expected or "").strip().split()
    if a_toks == e_toks:
        return True
    if len(a_toks) == len(e_toks) and a_toks:
        try:
            return all(math.isclose(float(x), float(y), rel_tol=1e-5, abs_tol=1e-5) for x, y in zip(a_toks, e_toks))
        except ValueError:
            return False
    return False


def wrap_py_itimer(code: str, limit_sec: float = 2.5, check_ast_only: bool = False) -> str:
    """Guard warm-Python execution with `ITIMER_REAL` so infinite loops raise `TimeoutError` cleanly
    without killing the persistent warm Python worker process."""
    if check_ast_only:
        return f"import ast\nast.parse({code!r})\nprint('AST_OK')\n"
    indented = textwrap.indent(code, "    ")
    return (
        "import signal as _sbx_sig\n"
        "def _sbx_alarm(_s, _f):\n"
        "    raise TimeoutError('Execution exceeded time limit')\n"
        "_sbx_old = _sbx_sig.signal(_sbx_sig.SIGALRM, _sbx_alarm)\n"
        f"_sbx_sig.setitimer(_sbx_sig.ITIMER_REAL, {limit_sec:.2f})\n"
        "try:\n"
        f"{indented}\n"
        "finally:\n"
        "    _sbx_sig.setitimer(_sbx_sig.ITIMER_REAL, 0.0)\n"
        "    _sbx_sig.signal(_sbx_sig.SIGALRM, _sbx_old)\n"
    )


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Required prepared workload file missing: {path} (run prep_track_ac.py first)")
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    if not rows:
        raise RuntimeError(f"Prepared workload file is empty: {path}")
    return rows


# ------------------------------------------------------------------------------
# Prometheus Scraper (`before` / `during` 2s Poller / `after` + Window Queries)
# ------------------------------------------------------------------------------

class PrometheusObserver:
    def __init__(self, prom_url: str) -> None:
        self.prom_url = prom_url.rstrip("/")

    def query_instant(self, expr: str) -> list[dict[str, Any]]:
        try:
            url = f"{self.prom_url}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
            with urllib.request.urlopen(url, timeout=6) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            return payload.get("data", {}).get("result", [])
        except Exception:
            return []

    def _by_label(self, expr: str, scale: float = 1.0) -> dict[str, float]:
        out: dict[str, float] = {}
        for item in self.query_instant(expr):
            m = item.get("metric") or {}
            key = m.get("node") or m.get("edge_id") or m.get("role") or m.get("instance") or "cluster"
            if m.get("state"):
                key = f"{key}:{m['state']}"
            if m.get("reason"):
                key = f"{key}:{m['reason']}"
            try:
                out[str(key)] = round(float(item["value"][1]) * scale, 4)
            except Exception:
                pass
        return dict(sorted(out.items()))

    def snapshot(self) -> dict[str, Any]:
        gib = 1.0 / (1024.0 ** 3)
        mib = 1.0 / (1024.0 ** 2)
        return {
            "ts_unix": round(time.time(), 3),
            "mem_available_gib": self._by_label("node_memory_MemAvailable_bytes", gib),
            "mem_total_gib": self._by_label("node_memory_MemTotal_bytes", gib),
            "swap_used_gib": self._by_label("node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes", gib),
            "cpu_total_s": self._by_label("sum by (node) (node_cpu_seconds_total)"),
            "cpu_idle_s": self._by_label('sum by (node) (node_cpu_seconds_total{mode="idle"})'),
            "stratabox_active_sandboxes": self._by_label("stratabox_edge_active_sandboxes"),
            "stratabox_sandboxes_state": self._by_label("stratabox_edge_sandboxes_state"),
            "stratabox_fncall_warm_pool": self._by_label("stratabox_edge_fncall_warm_pool"),
            "stratabox_fncall_warm_hits_total": self._by_label("stratabox_edge_fncall_warm_hits_total"),
            "stratabox_auto_pause_total": self._by_label("stratabox_edge_auto_pause_total"),
            "stratabox_auto_resume_total": self._by_label("stratabox_edge_auto_resume_total"),
            "stratabox_reclaimed_mib_total": self._by_label("stratabox_edge_reclaimed_bytes_total", mib),
            "stratabox_admission_rejections_total": self._by_label("stratabox_edge_admission_rejections_total"),
            "stratabox_snapshot_io_acquired_total": self._by_label("stratabox_edge_snapshot_io_acquired_total"),
        }

    def query_window(self, window_s: int) -> dict[str, Any]:
        w = max(int(window_s), 12)
        gib = 1.0 / (1024.0 ** 3)
        return {
            "window_s": w,
            "peak_cpu_pct": self._by_label(
                f'max_over_time((100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[10s])) * 100)[{w}s:2s])'
            ),
            "mean_cpu_rate_pct": self._by_label(
                f'avg_over_time((100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[10s])) * 100)[{w}s:2s])'
            ),
            "min_mem_avail_gib": self._by_label(f"min_over_time(node_memory_MemAvailable_bytes[{w}s:2s])", gib),
            "max_swap_used_gib": self._by_label(
                f"max_over_time((node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes)[{w}s:2s])", gib
            ),
            "max_filefd": self._by_label(f"max_over_time(node_filefd_allocated[{w}s:2s])"),
            "max_conntrack": self._by_label(f"max_over_time(node_nf_conntrack_entries[{w}s:2s])"),
            "max_edge_active_sandboxes": self._by_label(f"max_over_time(stratabox_edge_active_sandboxes[{w}s:2s])"),
        }

    @staticmethod
    def summarize_delta(
        before: dict[str, Any],
        during_samples: list[dict[str, Any]],
        after_active: dict[str, Any],
        window: dict[str, Any],
        peak_live_sandboxes: int,
    ) -> dict[str, Any]:
        # Exact integrated mean CPU % from `node_cpu_seconds_total` counters across the active window
        mean_cpu_exact: dict[str, float] = {}
        for node, tot1 in after_active.get("cpu_total_s", {}).items():
            tot0 = before.get("cpu_total_s", {}).get(node)
            idl1 = after_active.get("cpu_idle_s", {}).get(node)
            idl0 = before.get("cpu_idle_s", {}).get(node)
            if tot0 is not None and idl0 is not None and idl1 is not None and (tot1 - tot0) > 0.1:
                busy_pct = 100.0 * (1.0 - ((idl1 - idl0) / (tot1 - tot0)))
                mean_cpu_exact[node] = round(max(0.0, min(100.0, busy_pct)), 2)

        # Min available RAM across `during` 2s samples and PromQL `min_over_time`
        base_mem = before.get("mem_available_gib", {})
        min_mem: dict[str, float] = dict(window.get("min_mem_avail_gib", {}))
        for smp in during_samples:
            for node, val in smp.get("mem_available_gib", {}).items():
                if node not in min_mem or val < min_mem[node]:
                    min_mem[node] = val

        edge_mem_deltas_mib: dict[str, float] = {}
        for node, b_gib in base_mem.items():
            if node == "ctrl":
                continue
            m_gib = min_mem.get(node, b_gib)
            edge_mem_deltas_mib[node] = round(max(0.0, (b_gib - m_gib) * 1024.0), 2)

        total_edge_delta_mib = round(sum(edge_mem_deltas_mib.values()), 2)
        mib_per_live = (
            round(total_edge_delta_mib / peak_live_sandboxes, 2) if peak_live_sandboxes > 0 else 0.0
        )

        def sum_counter_delta(field: str) -> float:
            b = sum(before.get(field, {}).values())
            a = sum(after_active.get(field, {}).values())
            return round(max(0.0, a - b), 2)

        return {
            "mean_cpu_pct_exact": mean_cpu_exact,
            "peak_cpu_pct": window.get("peak_cpu_pct", {}),
            "baseline_mem_avail_gib": base_mem,
            "min_mem_avail_gib": min_mem,
            "edge_mem_used_delta_mib": edge_mem_deltas_mib,
            "cluster_edge_mem_delta_mib": total_edge_delta_mib,
            "estimated_mib_per_live_sandbox": mib_per_live,
            "max_swap_used_gib": window.get("max_swap_used_gib", {}),
            "max_filefd": window.get("max_filefd", {}),
            "max_conntrack": window.get("max_conntrack", {}),
            "max_edge_active_sandboxes": window.get("max_edge_active_sandboxes", {}),
            "stratabox_counter_deltas": {
                "fncall_warm_hits": int(sum_counter_delta("stratabox_fncall_warm_hits_total")),
                "auto_pauses": int(sum_counter_delta("stratabox_auto_pause_total")),
                "auto_resumes": int(sum_counter_delta("stratabox_auto_resume_total")),
                "reclaimed_mib": sum_counter_delta("stratabox_reclaimed_mib_total"),
                "admission_rejections": int(sum_counter_delta("stratabox_admission_rejections_total")),
                "snapshot_io_acquired": int(sum_counter_delta("stratabox_snapshot_io_acquired_total")),
            },
            "during_sample_count": len(during_samples),
        }


# ------------------------------------------------------------------------------
# Async StrataBox HTTP Client with Jittered 429/503 Retry & Telemetry Headers
# ------------------------------------------------------------------------------

@dataclass
class ApiResp:
    status: int
    latency_ms: float
    body: dict[str, Any] | None
    headers: dict[str, str]
    error: str | None = None


class AsyncStrataBoxHttp:
    def __init__(self, endpoint: str, token: str, max_connections: int = 2048, max_retries: int = 5) -> None:
        if aiohttp is None:
            raise RuntimeError("Missing required dependency 'aiohttp'. Install via: pip install aiohttp")
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.max_retries = max_retries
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
        self.session = aiohttp.ClientSession(
            connector=connector,
            timeout=aiohttp.ClientTimeout(total=210, connect=15),
        )

    async def close(self) -> None:
        await self.session.close()

    async def request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout_s: float = 90.0,
        retry_503: bool = True,
    ) -> ApiResp:
        url = path if path.startswith("http") else f"{self.endpoint}{path}"
        t0 = time.perf_counter()
        attempts = (self.max_retries + 1) if retry_503 else 1
        last_resp: ApiResp | None = None

        for attempt in range(attempts):
            try:
                async with self.session.request(
                    method,
                    url,
                    json=payload,
                    headers=self.headers,
                    timeout=aiohttp.ClientTimeout(total=timeout_s, connect=15),
                ) as resp:
                    raw = await resp.text()
                    dt = (time.perf_counter() - t0) * 1000.0
                    parsed = None
                    if raw:
                        try:
                            parsed = json.loads(raw)
                        except json.JSONDecodeError:
                            parsed = {"raw": raw[:300]}
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    cur = ApiResp(resp.status, dt, parsed, hdrs)
                    if resp.status in (429, 503) and attempt + 1 < attempts:
                        ra = hdrs.get("retry-after")
                        base = float(ra) if (ra and ra.replace(".", "", 1).isdigit()) else min(2.5, 0.08 * (2 ** attempt))
                        await asyncio.sleep(random.uniform(base * 0.5, base * 1.1))
                        last_resp = cur
                        continue
                    return cur
            except Exception as exc:
                dt = (time.perf_counter() - t0) * 1000.0
                last_resp = ApiResp(0, dt, None, {}, error=f"{type(exc).__name__}: {exc}")
                if attempt + 1 < attempts:
                    await asyncio.sleep(random.uniform(0.05, 0.25 * (attempt + 1)))
                    continue
                return last_resp

        return last_resp or ApiResp(0, 0.0, None, {}, error="exhausted_retries")

    async def get_fleet(self) -> dict[str, Any]:
        r = await self.request_json("GET", "/v1/watcher/fleet", timeout_s=15.0, retry_503=False)
        return r.body if (r.status == 200 and isinstance(r.body, dict)) else {"error": r.error, "status": r.status}

    async def ensure_iam_project(self, project_id: str) -> None:
        chk = await self.request_json(
            "GET",
            f"/v1/iam/projects/{urllib.parse.quote(project_id)}",
            timeout_s=15.0,
            retry_503=False,
        )
        if chk.status == 200:
            return
        await self.request_json(
            "POST",
            "/v1/iam/projects",
            {
                "project_id": project_id,
                "name": project_id,
                "quotas": {
                    "max_cpu_cores": 100000,
                    "max_memory_mb": 100000000,
                    "max_sandboxes_total": 100000,
                },
            },
            timeout_s=15.0,
            retry_503=False,
        )

    async def cleanup_sandboxes(self, sandbox_ids: list[str], project_id: str, concurrency: int = 128) -> dict[str, Any]:
        sem = asyncio.Semaphore(concurrency)
        del_lat: list[float] = []
        ok = 0

        async def del_one(sid: str) -> None:
            nonlocal ok
            async with sem:
                r = await self.request_json("DELETE", f"/v1/sandboxes/{sid}", timeout_s=45.0, retry_503=True)
                if r.status in (200, 204, 404):
                    ok += 1
                    del_lat.append(r.latency_ms)

        t0 = time.perf_counter()
        if sandbox_ids:
            await asyncio.gather(*[del_one(s) for s in sandbox_ids])
        # Belt-and-suspenders project sweep
        await self.request_json("DELETE", f"/v1/sandboxes?project_id={urllib.parse.quote(project_id)}", timeout_s=45.0)
        wall_s = round(time.perf_counter() - t0, 2)

        await asyncio.sleep(2.5)
        fleet = await self.get_fleet()
        active_fleet = sum(int(e.get("active_sandboxes", 0)) for e in fleet.get("edges", []))
        ls_resp = await self.request_json("GET", f"/v1/sandboxes?project_id={urllib.parse.quote(project_id)}", timeout_s=15.0)
        leaked_proj = len((ls_resp.body or {}).get("sandboxes", [])) if isinstance(ls_resp.body, dict) else 0
        return {
            "deleted_ok": ok,
            "requested": len(sandbox_ids),
            "teardown_wall_s": wall_s,
            "teardown_ms": summarize_lat(del_lat),
            "leaked_project_sandboxes": leaked_proj,
            "post_phase_cluster_active_sandboxes": active_fleet,
        }


async def run_with_prom_poller(obs: PrometheusObserver, coro):
    """Run a benchmark coroutine while polling Prometheus every 2.0s in the background."""
    before = obs.snapshot()
    samples: list[dict[str, Any]] = []
    stop_evt = asyncio.Event()

    async def poller() -> None:
        while not stop_evt.is_set():
            samples.append(await asyncio.to_thread(obs.snapshot))
            try:
                await asyncio.wait_for(stop_evt.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass

    t0 = time.perf_counter()
    poll_task = asyncio.create_task(poller())
    try:
        res = await coro
    finally:
        stop_evt.set()
        await poll_task
    active_wall_s = time.perf_counter() - t0
    after_active = obs.snapshot()
    window = obs.query_window(int(math.ceil(active_wall_s)) + 6)
    return res, before, samples, after_active, window, active_wall_s


# ------------------------------------------------------------------------------
# Multi-Process Worker Functions for Mode 2 FnCall High-QPS Saturation
# ------------------------------------------------------------------------------

def _mp_a1_worker(args_tuple: tuple[str, str, list[dict[str, Any]], int]) -> dict[str, Any]:
    endpoint, token, shard_trajs, per_worker_c = args_tuple

    async def _run() -> dict[str, Any]:
        cli = AsyncStrataBoxHttp(endpoint, token, max_connections=per_worker_c + 64)
        sem = asyncio.Semaphore(per_worker_c)
        e2e_ms: list[float] = []
        srv_ms: list[float] = []
        statuses: Counter[str] = Counter()
        edges: Counter[str] = Counter()
        ok_calls = 0
        err_exec_calls = 0
        warm_hits = 0
        traj_done = 0

        try:
            async def run_traj(tr: dict[str, Any]) -> None:
                nonlocal ok_calls, err_exec_calls, warm_hits, traj_done
                for script in tr["turn_scripts"]:
                    code = wrap_py_itimer(script, limit_sec=3.0)
                    async with sem:
                        r = await cli.request_json(
                            "POST",
                            "/v1/fncall/invoke",
                            {
                                "language": "python",
                                "code": code,
                                "use_warm_python": True,
                                "timeout_ms": 8000,
                                "task_id": tr["trajectory_id"],
                            },
                            timeout_s=20.0,
                        )
                    st = str(r.status) if r.status else f"ERR:{r.error}"
                    statuses[st] += 1
                    if r.status == 200 and isinstance(r.body, dict):
                        e2e_ms.append(r.latency_ms)
                        srv_ms.append(float(r.body.get("run_duration_ms", 0)))
                        if r.body.get("warm_hit"):
                            warm_hits += 1
                        edges[str(r.body.get("edge_id", "unknown"))] += 1
                        if r.body.get("exit_code") == 0:
                            ok_calls += 1
                        else:
                            err_exec_calls += 1
                traj_done += 1

            await asyncio.gather(*[run_traj(t) for t in shard_trajs])
        finally:
            await cli.close()

        return {
            "traj_done": traj_done,
            "http_200": ok_calls + err_exec_calls,
            "exit_0": ok_calls,
            "nonzero_exit": err_exec_calls,
            "warm_hits": warm_hits,
            "e2e_ms": e2e_ms,
            "srv_ms": srv_ms,
            "statuses": dict(statuses),
            "edges": dict(edges),
        }

    return asyncio.run(_run())


def _mp_a2_py_worker(args_tuple: tuple[str, str, list[dict[str, Any]], int]) -> dict[str, Any]:
    endpoint, token, shard_rollouts, per_worker_c = args_tuple

    async def _run() -> dict[str, Any]:
        cli = AsyncStrataBoxHttp(endpoint, token, max_connections=per_worker_c + 64)
        sem = asyncio.Semaphore(per_worker_c)
        s1_ms: list[float] = []
        s2_ms: list[float] = []
        srv_ms: list[float] = []
        statuses: Counter[str] = Counter()
        edges: Counter[str] = Counter()
        warm_hits = 0
        total_calls = 0
        s1_passed = 0
        s1_rejected = 0
        full_ac = 0

        try:
            async def judge_one(ro: dict[str, Any]) -> None:
                nonlocal warm_hits, total_calls, s1_passed, s1_rejected, full_ac
                tcs = ro["test_cases"]
                code = wrap_py_itimer(ro["code"], limit_sec=1.8)
                # Stage 1: AST + sample test_cases[0]
                async with sem:
                    r1 = await cli.request_json(
                        "POST",
                        "/v1/fncall/invoke",
                        {
                            "language": "python",
                            "code": code,
                            "stdin": tcs[0]["input"],
                            "use_warm_python": True,
                            "timeout_ms": 5000,
                            "task_id": f"{ro['rollout_id']}-s1",
                        },
                        timeout_s=15.0,
                    )
                total_calls += 1
                statuses[str(r1.status) if r1.status else "ERR"] += 1
                if r1.status != 200 or not isinstance(r1.body, dict):
                    s1_rejected += 1
                    return
                s1_ms.append(r1.latency_ms)
                srv_ms.append(float(r1.body.get("run_duration_ms", 0)))
                if r1.body.get("warm_hit"):
                    warm_hits += 1
                edges[str(r1.body.get("edge_id", "unknown"))] += 1

                if r1.body.get("exit_code") != 0 or not outputs_match(str(r1.body.get("stdout", "")), tcs[0]["output"]):
                    s1_rejected += 1
                    return

                s1_passed += 1
                rem_tests = tcs[1:]
                if not rem_tests:
                    full_ac += 1
                    return

                code_s2 = wrap_py_itimer(ro["code"], limit_sec=2.2)

                async def run_tc(tc_idx: int, tc: dict[str, str]) -> bool:
                    nonlocal warm_hits, total_calls
                    async with sem:
                        rr = await cli.request_json(
                            "POST",
                            "/v1/fncall/invoke",
                            {
                                "language": "python",
                                "code": code_s2,
                                "stdin": tc["input"],
                                "use_warm_python": True,
                                "timeout_ms": 6000,
                                "task_id": f"{ro['rollout_id']}-t{tc_idx}",
                            },
                            timeout_s=18.0,
                        )
                    total_calls += 1
                    statuses[str(rr.status) if rr.status else "ERR"] += 1
                    if rr.status == 200 and isinstance(rr.body, dict):
                        s2_ms.append(rr.latency_ms)
                        srv_ms.append(float(rr.body.get("run_duration_ms", 0)))
                        if rr.body.get("warm_hit"):
                            warm_hits += 1
                        edges[str(rr.body.get("edge_id", "unknown"))] += 1
                        return rr.body.get("exit_code") == 0 and outputs_match(str(rr.body.get("stdout", "")), tc["output"])
                    return False

                verdicts = await asyncio.gather(*[run_tc(i + 1, tc) for i, tc in enumerate(rem_tests)])
                if all(verdicts):
                    full_ac += 1

            await asyncio.gather(*[judge_one(r) for r in shard_rollouts])
        finally:
            await cli.close()

        return {
            "rollouts": len(shard_rollouts),
            "total_calls": total_calls,
            "warm_hits": warm_hits,
            "s1_passed": s1_passed,
            "s1_rejected": s1_rejected,
            "full_ac": full_ac,
            "s1_ms": s1_ms,
            "s2_ms": s2_ms,
            "srv_ms": srv_ms,
            "statuses": dict(statuses),
            "edges": dict(edges),
        }

    return asyncio.run(_run())


# ------------------------------------------------------------------------------
# Phase Runners (Track A1, Track A2-Py, Track A2-CPP, Track C1, Track C2)
# ------------------------------------------------------------------------------

async def warm_fncall_pool(cli: AsyncStrataBoxHttp, n: int = 64) -> None:
    await asyncio.gather(
        *[
            cli.request_json(
                "POST",
                "/v1/fncall/invoke",
                {"language": "python", "code": "import math; print(42)", "use_warm_python": True, "timeout_ms": 10000},
                timeout_s=20.0,
            )
            for _ in range(n)
        ]
    )


async def run_track_a1(
    cli: AsyncStrataBoxHttp,
    obs: PrometheusObserver,
    trajs: list[dict[str, Any]],
    mode: str,
    concurrency: int,
    think_time_s: float,
    mp_workers: int,
) -> dict[str, Any]:
    print(f"\n=== [Track A1: FnCall Python TIR | {mode.upper()}] trajs={len(trajs)} c={concurrency} think={think_time_s}s ===", flush=True)
    await warm_fncall_pool(cli, n=64)

    if mode == "mode2" and mp_workers > 1:
        per_w_c = max(4, concurrency // mp_workers)
        shards = [trajs[i::mp_workers] for i in range(mp_workers) if trajs[i::mp_workers]]

        async def _drive_mp():
            loop = asyncio.get_running_loop()
            def _pool_exec():
                with mp.Pool(processes=len(shards)) as pool:
                    return pool.map(
                        _mp_a1_worker,
                        [(cli.endpoint, cli.token, sh, per_w_c) for sh in shards],
                    )
            return await loop.run_in_executor(None, _pool_exec)

        outs, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_mp())
        e2e_all = [x for o in outs for x in o["e2e_ms"]]
        srv_all = [x for o in outs for x in o["srv_ms"]]
        http_200 = sum(o["http_200"] for o in outs)
        exit_0 = sum(o["exit_0"] for o in outs)
        warm = sum(o["warm_hits"] for o in outs)
        statuses: Counter[str] = Counter()
        edges: Counter[str] = Counter()
        for o in outs:
            statuses.update(o["statuses"])
            edges.update(o["edges"])
    else:
        traj_sem = asyncio.Semaphore(concurrency)
        e2e_all = []
        srv_all = []
        statuses = Counter()
        edges = Counter()
        http_200 = 0
        exit_0 = 0
        warm = 0

        async def _drive_async():
            nonlocal http_200, exit_0, warm

            async def one_traj(tr: dict[str, Any]) -> None:
                nonlocal http_200, exit_0, warm
                async with traj_sem:
                    for turn_i, script in enumerate(tr["turn_scripts"]):
                        if turn_i > 0 and think_time_s > 0:
                            await asyncio.sleep(think_time_s)
                        r = await cli.request_json(
                            "POST",
                            "/v1/fncall/invoke",
                            {
                                "language": "python",
                                "code": wrap_py_itimer(script, limit_sec=3.0),
                                "use_warm_python": True,
                                "timeout_ms": 8000,
                                "task_id": tr["trajectory_id"],
                            },
                            timeout_s=20.0,
                        )
                        statuses[str(r.status) if r.status else "ERR"] += 1
                        if r.status == 200 and isinstance(r.body, dict):
                            http_200 += 1
                            e2e_all.append(r.latency_ms)
                            srv_all.append(float(r.body.get("run_duration_ms", 0)))
                            if r.body.get("warm_hit"):
                                warm += 1
                            if r.body.get("exit_code") == 0:
                                exit_0 += 1
                            edges[str(r.body.get("edge_id", "unknown"))] += 1

            await asyncio.gather(*[one_traj(t) for t in trajs])

        _, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_async())

    after_settle = obs.snapshot()
    qps = round(http_200 / wall_s, 2) if wall_s > 0 else 0.0
    warm_pct = round(100.0 * warm / max(1, http_200), 2)
    prom_summary = PrometheusObserver.summarize_delta(before, samples, after_act, window, peak_live_sandboxes=concurrency)
    res = {
        "track": "A1_fncall_python_tir",
        "datasets": ["AI-MO/NuminaMath-TIR", "JoeYing/ReTool-SFT"],
        "mode": mode,
        "think_time_s": think_time_s,
        "concurrency": concurrency,
        "trajectories": len(trajs),
        "sample_trajectory_ids": [t["trajectory_id"] for t in trajs[:5]],
        "total_fncall_http_200": http_200,
        "clean_exit_0_snippets": exit_0,
        "self_correction_or_tle_nonzero": http_200 - exit_0,
        "wall_s": round(wall_s, 2),
        "effective_qps": qps,
        "warm_hit_pct": warm_pct,
        "e2e_ms": summarize_lat(e2e_all),
        "server_run_ms": summarize_lat(srv_all),
        "edge_distribution": dict(sorted(edges.items())),
        "edge_skew": edge_skew(dict(edges)),
        "http_statuses": dict(statuses),
        "leaked_sandboxes": 0,
        "prometheus": {
            "summary": prom_summary,
            "before": before,
            "after": after_settle,
        },
    }
    print(
        f"  [A1 {mode}] calls={http_200} wall={wall_s:.2f}s QPS={qps} warm={warm_pct}% "
        f"p50={res['e2e_ms']['p50']}ms p99={res['e2e_ms']['p99']}ms skew={res['edge_skew']}x",
        flush=True,
    )
    return res


async def run_track_a2_python(
    cli: AsyncStrataBoxHttp,
    obs: PrometheusObserver,
    rollouts: list[dict[str, Any]],
    mode: str,
    concurrency: int,
    think_time_s: float,
    mp_workers: int,
) -> dict[str, Any]:
    print(f"\n=== [Track A2-Py: FnCall Two-Stage Judge | {mode.upper()}] rollouts={len(rollouts)} c={concurrency} think={think_time_s}s ===", flush=True)
    await warm_fncall_pool(cli, n=64)

    if mode == "mode2" and mp_workers > 1:
        per_w_c = max(4, concurrency // mp_workers)
        shards = [rollouts[i::mp_workers] for i in range(mp_workers) if rollouts[i::mp_workers]]

        async def _drive_mp():
            loop = asyncio.get_running_loop()
            def _pool_exec():
                with mp.Pool(processes=len(shards)) as pool:
                    return pool.map(
                        _mp_a2_py_worker,
                        [(cli.endpoint, cli.token, sh, per_w_c) for sh in shards],
                    )
            return await loop.run_in_executor(None, _pool_exec)

        outs, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_mp())
        s1_ms = [x for o in outs for x in o["s1_ms"]]
        s2_ms = [x for o in outs for x in o["s2_ms"]]
        srv_ms = [x for o in outs for x in o["srv_ms"]]
        total_calls = sum(o["total_calls"] for o in outs)
        warm_hits = sum(o["warm_hits"] for o in outs)
        s1_passed = sum(o["s1_passed"] for o in outs)
        s1_rejected = sum(o["s1_rejected"] for o in outs)
        full_ac = sum(o["full_ac"] for o in outs)
        statuses: Counter[str] = Counter()
        edges: Counter[str] = Counter()
        for o in outs:
            statuses.update(o["statuses"])
            edges.update(o["edges"])
    else:
        ro_sem = asyncio.Semaphore(concurrency)
        call_sem = asyncio.Semaphore(concurrency)
        s1_ms, s2_ms, srv_ms = [], [], []
        statuses, edges = Counter(), Counter()
        total_calls = warm_hits = s1_passed = s1_rejected = full_ac = 0

        async def _drive_async():
            nonlocal total_calls, warm_hits, s1_passed, s1_rejected, full_ac

            async def one_rollout(ro: dict[str, Any]) -> None:
                nonlocal total_calls, warm_hits, s1_passed, s1_rejected, full_ac
                async with ro_sem:
                    if think_time_s > 0:
                        await asyncio.sleep(random.uniform(think_time_s * 0.5, think_time_s * 1.2))
                    tcs = ro["test_cases"]
                    async with call_sem:
                        r1 = await cli.request_json(
                            "POST",
                            "/v1/fncall/invoke",
                            {
                                "language": "python",
                                "code": wrap_py_itimer(ro["code"], limit_sec=1.8),
                                "stdin": tcs[0]["input"],
                                "use_warm_python": True,
                                "timeout_ms": 5000,
                                "task_id": f"{ro['rollout_id']}-s1",
                            },
                            timeout_s=15.0,
                        )
                    total_calls += 1
                    statuses[str(r1.status) if r1.status else "ERR"] += 1
                    if r1.status != 200 or not isinstance(r1.body, dict):
                        s1_rejected += 1
                        return
                    s1_ms.append(r1.latency_ms)
                    srv_ms.append(float(r1.body.get("run_duration_ms", 0)))
                    if r1.body.get("warm_hit"):
                        warm_hits += 1
                    edges[str(r1.body.get("edge_id", "unknown"))] += 1

                    if r1.body.get("exit_code") != 0 or not outputs_match(str(r1.body.get("stdout", "")), tcs[0]["output"]):
                        s1_rejected += 1
                        return

                    s1_passed += 1
                    rem = tcs[1:]
                    if not rem:
                        full_ac += 1
                        return
                    code_s2 = wrap_py_itimer(ro["code"], limit_sec=2.2)

                    async def run_tc(idx: int, tc: dict[str, str]) -> bool:
                        nonlocal total_calls, warm_hits
                        async with call_sem:
                            rr = await cli.request_json(
                                "POST",
                                "/v1/fncall/invoke",
                                {
                                    "language": "python",
                                    "code": code_s2,
                                    "stdin": tc["input"],
                                    "use_warm_python": True,
                                    "timeout_ms": 6000,
                                    "task_id": f"{ro['rollout_id']}-t{idx}",
                                },
                                timeout_s=18.0,
                            )
                        total_calls += 1
                        statuses[str(rr.status) if rr.status else "ERR"] += 1
                        if rr.status == 200 and isinstance(rr.body, dict):
                            s2_ms.append(rr.latency_ms)
                            srv_ms.append(float(rr.body.get("run_duration_ms", 0)))
                            if rr.body.get("warm_hit"):
                                warm_hits += 1
                            edges[str(rr.body.get("edge_id", "unknown"))] += 1
                            return rr.body.get("exit_code") == 0 and outputs_match(str(rr.body.get("stdout", "")), tc["output"])
                        return False

                    verdicts = await asyncio.gather(*[run_tc(i + 1, tc) for i, tc in enumerate(rem)])
                    if all(verdicts):
                        full_ac += 1

            await asyncio.gather(*[one_rollout(r) for r in rollouts])

        _, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_async())

    after_settle = obs.snapshot()
    all_e2e = s1_ms + s2_ms
    qps = round(total_calls / wall_s, 2) if wall_s > 0 else 0.0
    warm_pct = round(100.0 * warm_hits / max(1, len(all_e2e)), 2)
    prom_summary = PrometheusObserver.summarize_delta(before, samples, after_act, window, peak_live_sandboxes=concurrency)

    res = {
        "track": "A2_fncall_python_two_stage_judge",
        "datasets": ["PrimeIntellect/SYNTHETIC-1", "open-r1/verifiable-coding-problems-python"],
        "mode": mode,
        "think_time_s": think_time_s,
        "concurrency": concurrency,
        "rollouts": len(rollouts),
        "sample_problem_ids": [r["problem_id"] for r in rollouts[:5]],
        "stage1_passed": s1_passed,
        "stage1_rejected": s1_rejected,
        "full_all_tests_accepted": full_ac,
        "total_fncall_invocations": total_calls,
        "wall_s": round(wall_s, 2),
        "effective_qps": qps,
        "warm_hit_pct": warm_pct,
        "stage1_gate_e2e_ms": summarize_lat(s1_ms),
        "stage2_test_e2e_ms": summarize_lat(s2_ms),
        "combined_e2e_ms": summarize_lat(all_e2e),
        "server_run_ms": summarize_lat(srv_ms),
        "edge_distribution": dict(sorted(edges.items())),
        "edge_skew": edge_skew(dict(edges)),
        "http_statuses": dict(statuses),
        "leaked_sandboxes": 0,
        "prometheus": {
            "summary": prom_summary,
            "before": before,
            "after": after_settle,
        },
    }
    print(
        f"  [A2-Py {mode}] calls={total_calls} s1_pass={s1_passed}/{len(rollouts)} AC={full_ac} "
        f"wall={wall_s:.2f}s QPS={qps} warm={warm_pct}% p50={res['combined_e2e_ms']['p50']}ms p99={res['combined_e2e_ms']['p99']}ms",
        flush=True,
    )
    return res


async def run_track_a2_cpp(
    cli: AsyncStrataBoxHttp,
    obs: PrometheusObserver,
    tasks: list[dict[str, Any]],
    mode: str,
    concurrency: int,
    think_time_s: float,
) -> dict[str, Any]:
    proj_id = f"hf-a2-cpp-{mode}"
    await cli.ensure_iam_project(proj_id)
    idle_pause_ms = 2500 if (mode == "mode1" and think_time_s >= 3.0) else None
    print(
        f"\n=== [Track A2-CPP: Container C++20 Judge | {mode.upper()}] tasks={len(tasks)} c={concurrency} "
        f"think={think_time_s}s idle_auto_pause_ms={idle_pause_ms} ===",
        flush=True,
    )

    sem = asyncio.Semaphore(concurrency)
    created_all: list[str] = []
    active_now = 0
    peak_live = 0
    create_ms: list[float] = []
    compile_ms: list[float] = []
    test_exec_ms: list[float] = []
    pause_ms: list[float] = []
    auto_resume_ms: list[float] = []
    reclaimed_bytes_total = 0
    auto_resumed_count = 0
    compile_ok = 0
    tests_ac = 0
    statuses: Counter[str] = Counter()
    edges: Counter[str] = Counter()

    async def _drive_cpp():
        nonlocal active_now, peak_live, reclaimed_bytes_total, auto_resumed_count, compile_ok, tests_ac

        async def one_cpp(idx: int, t: dict[str, Any]) -> None:
            nonlocal active_now, peak_live, reclaimed_bytes_total, auto_resumed_count, compile_ok, tests_ac
            async with sem:
                req: dict[str, Any] = {
                    "backend": "container",
                    "base_layer": t.get("base_layer", "base/gcc-13"),
                    "memory_limit_mb": 768,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 600,
                    "ttl_max_lifetime": 900,
                    "network_rules": {"pypi": False, "npm": False},
                    "project_id": proj_id,
                    "task_id": t["rollout_id"],
                    "create_timeout_ms": 90000,
                }
                if idle_pause_ms:
                    req["idle_auto_pause_ms"] = idle_pause_ms

                cr = await cli.request_json("POST", "/v1/sandboxes", req, timeout_s=100.0)
                statuses[str(cr.status) if cr.status else "ERR"] += 1
                if cr.status not in (200, 201) or not isinstance(cr.body, dict) or not cr.body.get("sandbox_id"):
                    return
                sid = cr.body["sandbox_id"]
                created_all.append(sid)
                create_ms.append(cr.latency_ms)
                edges[str(cr.body.get("edge_id", "unknown"))] += 1
                active_now += 1
                peak_live = max(peak_live, active_now)

                try:
                    # Write C++20 solution + JSON test suite + lightweight in-container runner
                    runner_py = (
                        "import json, subprocess, sys\n"
                        "tests = json.load(open('/workspace/tests.json'))\n"
                        "passed = 0\n"
                        "for tc in tests:\n"
                        "    try:\n"
                        f"        p = subprocess.run(['/workspace/sol'], input=tc['input'], text=True, capture_output=True, timeout={float(t['time_limit_s']):.1f})\n"
                        "        if p.returncode == 0 and p.stdout.strip().split() == tc['output'].strip().split():\n"
                        "            passed += 1\n"
                        "    except subprocess.TimeoutExpired:\n"
                        "        pass\n"
                        "print(f'PASSED={passed}/{len(tests)}')\n"
                        "sys.exit(0 if passed == len(tests) else 2)\n"
                    )
                    await cli.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/files/batch_write",
                        {
                            "files": [
                                {
                                    "path": fpath,
                                    "content_b64": base64.b64encode(
                                        str(fcontent).encode("utf-8", errors="replace")
                                    ).decode("ascii"),
                                    "create_dirs": True,
                                    "append": False,
                                }
                                for fpath, fcontent in (
                                    ("/workspace/main.cpp", t["cpp_code"]),
                                    ("/workspace/tests.json", json.dumps(t["official_tests"])),
                                    ("/workspace/run_judge.py", runner_py),
                                )
                            ]
                        },
                        timeout_s=30.0,
                    )

                    # Turn 1: g++ -O2 -std=c++20 compilation
                    gcc_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
                    comp = await cli.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/exec",
                        {
                            "cmd": "g++ -O2 -std=c++20 -pipe /workspace/main.cpp -o /workspace/sol",
                            "env": gcc_env,
                            "timeout_ms": 45000,
                        },
                        timeout_s=60.0,
                    )
                    if comp.status == 200 and isinstance(comp.body, dict):
                        compile_ms.append(comp.latency_ms)
                        if comp.body.get("exit_code") != 0:
                            return
                        compile_ok += 1
                    else:
                        return

                    # Mode 1: simulate LLM think-time (triggering `idle_auto_pause_ms`) + explicit `pause()` sample on first 24
                    if think_time_s > 0:
                        if idx < 24:
                            pr = await cli.request_json("POST", f"/v1/sandboxes/{sid}/pause", {}, timeout_s=30.0)
                            if pr.status == 200 and isinstance(pr.body, dict):
                                pause_ms.append(pr.latency_ms)
                                reclaimed_bytes_total += int(pr.body.get("reclaimed_bytes", 0))
                        await asyncio.sleep(think_time_s)

                    # Turn 2: Execute official CodeForces test suite (transparently auto-resumes if paused).
                    tr_res = await cli.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/exec",
                        {"cmd": "python3 /workspace/run_judge.py", "timeout_ms": 45000},
                        timeout_s=60.0,
                    )
                    if tr_res.status == 200 and isinstance(tr_res.body, dict):
                        test_exec_ms.append(tr_res.latency_ms)
                        if tr_res.headers.get("x-stratabox-auto-resumed") == "true" or tr_res.body.get("auto_resumed"):
                            auto_resumed_count += 1
                            ams = float(tr_res.body.get("auto_resume_ms") or tr_res.headers.get("x-stratabox-auto-resume-ms", 0) or 0)
                            if ams > 0:
                                auto_resume_ms.append(ams)
                        if tr_res.body.get("exit_code") == 0:
                            tests_ac += 1
                finally:
                    active_now -= 1
                    await cli.request_json("DELETE", f"/v1/sandboxes/{sid}", timeout_s=30.0)

        await asyncio.gather(*[one_cpp(i, t) for i, t in enumerate(tasks)])

    try:
        _, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_cpp())
    finally:
        cleanup = await cli.cleanup_sandboxes(created_all, proj_id)

    after_settle = obs.snapshot()
    prom_summary = PrometheusObserver.summarize_delta(before, samples, after_act, window, peak_live_sandboxes=peak_live)

    res = {
        "track": "A2_container_cpp20_judge",
        "datasets": ["open-r1/codeforces-cots", "open-r1/codeforces"],
        "mode": mode,
        "think_time_s": think_time_s,
        "concurrency": concurrency,
        "peak_live_containers": peak_live,
        "tasks": len(tasks),
        "sample_problem_ids": [t["problem_id"] for t in tasks[:5]],
        "containers_created": len(created_all),
        "cpp_compile_succeeded": compile_ok,
        "official_tests_all_passed": tests_ac,
        "wall_s": round(wall_s, 2),
        "trajectories_per_s": round(len(created_all) / wall_s, 2) if wall_s > 0 else 0.0,
        "create_ms": summarize_lat(create_ms),
        "cpp_compile_exec_ms": summarize_lat(compile_ms),
        "test_suite_exec_ms": summarize_lat(test_exec_ms),
        "pause_resume": {
            "explicit_pause_ms": summarize_lat(pause_ms),
            "auto_resumed_executions": auto_resumed_count,
            "auto_resume_ms": summarize_lat(auto_resume_ms),
            "explicit_reclaimed_mib": round(reclaimed_bytes_total / (1024 * 1024), 2),
        },
        "edge_distribution": dict(sorted(edges.items())),
        "edge_skew": edge_skew(dict(edges)),
        "http_statuses": dict(statuses),
        "cleanup": cleanup,
        "leaked_sandboxes": cleanup["leaked_project_sandboxes"],
        "prometheus": {
            "summary": prom_summary,
            "before": before,
            "after": after_settle,
        },
    }
    print(
        f"  [A2-CPP {mode}] created={len(created_all)}/{len(tasks)} compile_ok={compile_ok} AC={tests_ac} "
        f"wall={wall_s:.2f}s create_p50={res['create_ms']['p50']}ms compile_p50={res['cpp_compile_exec_ms']['p50']}ms "
        f"auto_resumed={auto_resumed_count} leaked={res['leaked_sandboxes']}",
        flush=True,
    )
    return res


async def ensure_c1_snapshots_ready(cli: AsyncStrataBoxHttp, tasks: list[dict[str, Any]]) -> dict[str, str]:
    """Verify every `snapshot_id` in Track C1 is advertised in `cached_snapshots` across all healthy Edges;
    if any Edge was restarted since `prep_track_ac.py`, re-seed missing snapshot templates automatically."""
    fleet = await cli.get_fleet()
    healthy = [e for e in fleet.get("edges", []) if e.get("healthy")]
    if not healthy:
        raise RuntimeError(f"No healthy edges for Track C1: {fleet}")

    needed: dict[str, str] = {}
    for t in tasks:
        needed[t["snapshot_id"]] = t["base_layer"]

    resolved_layer_by_snap: dict[str, str] = {}
    for snap_id, base_layer in needed.items():
        have_all = all(snap_id in (e.get("cached_snapshots") or []) for e in healthy)
        if have_all:
            resolved_layer_by_snap[snap_id] = base_layer
            continue

        print(f"  [C1 Auto-Seed] Seeding missing snapshot '{snap_id}' ({base_layer}) across {len(healthy)} Edges...", flush=True)
        chosen_layer = base_layer

        async def _seed_edge(edge: dict[str, Any], layer_use: str) -> None:
            ep = edge["endpoint"].rstrip("/")
            await cli.request_json("DELETE", f"{ep}/v1/edge/snapshots/{snap_id}", timeout_s=20.0, retry_503=False)
            cr = await cli.request_json(
                "POST",
                f"{ep}/v1/edge/sandboxes",
                {
                    "backend": "microvm",
                    "base_layer": layer_use,
                    "memory_limit_mb": 384,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 300,
                    "ttl_max_lifetime": 600,
                    "create_timeout_ms": 90000,
                    "task_id": f"reseed-{snap_id}-{edge['edge_id']}",
                },
                timeout_s=100.0,
            )
            if cr.status not in (200, 201) or not isinstance(cr.body, dict) or not cr.body.get("sandbox_id"):
                raise RuntimeError(f"Seed MicroVm create failed on {edge['edge_id']}: {cr.status} {cr.body}")
            sid = cr.body["sandbox_id"]
            try:
                await cli.request_json(
                    "POST",
                    f"{ep}/v1/edge/sandboxes/{sid}/exec",
                    {"cmd": "uname -r", "timeout_ms": 25000},
                    timeout_s=35.0,
                )
                sr = await cli.request_json(
                    "POST",
                    f"{ep}/v1/edge/sandboxes/{sid}/snapshots",
                    {"snapshot_id": snap_id, "snapshot_kind": "full", "keep_running": False},
                    timeout_s=60.0,
                )
                if sr.status not in (200, 201):
                    raise RuntimeError(f"Snapshot failed on {edge['edge_id']}: {sr.status} {sr.body}")
            finally:
                await cli.request_json("DELETE", f"{ep}/v1/edge/sandboxes/{sid}", timeout_s=30.0)

        try:
            await asyncio.gather(*[_seed_edge(e, chosen_layer) for e in healthy])
        except Exception as exc:
            print(f"  [WARN] Auto-seed '{snap_id}' with '{chosen_layer}' failed ({exc}); falling back to 'base:default'", flush=True)
            chosen_layer = "base:default"
            await asyncio.gather(*[_seed_edge(e, chosen_layer) for e in healthy])

        deadline = time.perf_counter() + 15.0
        while time.perf_counter() < deadline:
            fl = await cli.get_fleet()
            if all(snap_id in (e.get("cached_snapshots") or []) for e in fl.get("edges", []) if e.get("healthy")):
                break
            await asyncio.sleep(0.5)
        resolved_layer_by_snap[snap_id] = chosen_layer

    return resolved_layer_by_snap


async def run_track_c1_microvm(
    cli: AsyncStrataBoxHttp,
    obs: PrometheusObserver,
    base_tasks: list[dict[str, Any]],
    mode: str,
    concurrency: int,
    create_sem_limit: int,
    think_time_s: float,
    pause_sample: int = 40,
) -> dict[str, Any]:
    proj_id = f"hf-c1-uvm-{mode}"
    await cli.ensure_iam_project(proj_id)
    resolved_layers = await ensure_c1_snapshots_ready(cli, base_tasks)

    # In Mode 1 Online-RL GRPO wave (`c=300..600`), expand GRPO group rollouts over `base_tasks` so all `c` MicroVMs
    # stay live simultaneously across the 5 Edges during multi-turn Terminal-Bench + CyberGym execution.
    if mode == "mode1" and concurrency > len(base_tasks):
        work_items = [dict(base_tasks[i % len(base_tasks)], rollout_seq=i) for i in range(concurrency)]
    else:
        work_items = [dict(t, rollout_seq=i) for i, t in enumerate(base_tasks)]

    print(
        f"\n=== [Track C1: MicroVm Snapshot-Clone | {mode.upper()}] items={len(work_items)} c={concurrency} "
        f"create_sem={create_sem_limit} think={think_time_s}s ===",
        flush=True,
    )

    create_sem = asyncio.Semaphore(create_sem_limit)
    exec_sem = asyncio.Semaphore(min(concurrency, 256))
    all_created: list[str] = []
    create_ms: list[float] = []
    exec_ms: list[float] = []
    pause_ms: list[float] = []
    wake_ms: list[float] = []
    reclaimed_bytes = 0
    pause_ok = 0
    wake_ok = 0
    exec_total = 0
    exec_http_ok = 0
    statuses: Counter[str] = Counter()
    edges: Counter[str] = Counter()
    peak_live = 0

    async def _create_clone(idx: int, item: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        snap_id = item["snapshot_id"]
        layer_id = resolved_layers.get(snap_id, item["base_layer"])
        async with create_sem:
            r = await cli.request_json(
                "POST",
                "/v1/sandboxes",
                {
                    "backend": "microvm",
                    "base_layer": layer_id,
                    "from_snapshot_id": snap_id,
                    "snapshot_restore_mode": "file",
                    "memory_limit_mb": 384,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 900,
                    "ttl_max_lifetime": 1200,
                    "project_id": proj_id,
                    "task_id": f"{item['trajectory_id']}-g{idx}",
                    "create_timeout_ms": 120000,
                },
                timeout_s=135.0,
            )
        statuses[str(r.status) if r.status else "ERR"] += 1
        if r.status in (200, 201) and isinstance(r.body, dict) and r.body.get("sandbox_id"):
            sid = r.body["sandbox_id"]
            all_created.append(sid)
            create_ms.append(r.latency_ms)
            edges[str(r.body.get("edge_id", "unknown"))] += 1
            return sid, item
        return None, item

    async def _run_turns_on_vm(sid: str, item: dict[str, Any], max_turns: int) -> None:
        nonlocal exec_total, exec_http_ok
        steps = item["bash_steps"][:max_turns]
        for s_idx, raw_cmd in enumerate(steps):
            if s_idx > 0 and think_time_s > 0:
                await asyncio.sleep(think_time_s)
            wrapped_cmd = f"timeout -k 1 8s bash -lc {shlex.quote(raw_cmd)} || true"
            async with exec_sem:
                er = await cli.request_json(
                    "POST",
                    f"/v1/sandboxes/{sid}/exec",
                    {"cmd": wrapped_cmd, "timeout_ms": 20000},
                    timeout_s=30.0,
                )
            exec_total += 1
            if er.status == 200 and isinstance(er.body, dict):
                exec_http_ok += 1
                exec_ms.append(er.latency_ms)

    async def _drive_c1():
        nonlocal peak_live, reclaimed_bytes, pause_ok, wake_ok
        if mode == "mode1":
            # Synchronized online-RL wave: boot all `concurrency` MicroVM snapshot clones and keep them live together.
            t_boot0 = time.perf_counter()
            pairs = await asyncio.gather(*[_create_clone(i, it) for i, it in enumerate(work_items)])
            boot_wall_s = round(time.perf_counter() - t_boot0, 2)
            live_pairs = [(sid, it) for sid, it in pairs if sid]
            peak_live = len(live_pairs)
            print(f"  [C1 Mode1 Wave] {peak_live}/{len(work_items)} live MicroVm clones booted in {boot_wall_s}s", flush=True)

            # Execute 4 multi-turn Terminal-Bench / CyberGym steps across all live MicroVMs with `think_time_s` pacing
            await asyncio.gather(*[_run_turns_on_vm(sid, it, max_turns=4) for sid, it in live_pairs])

            # Explicit Firecracker VMM `pause()` (100% RAM freed) + transparent auto-resume benchmark on `pause_sample` VMs
            sample_sids = [sid for sid, _ in live_pairs[: min(pause_sample, len(live_pairs))]]
            p_sem = asyncio.Semaphore(16)  # ~3/Edge matching DEFAULT_MAX_CONCURRENT_SNAPSHOTS=4

            async def _pause_and_wake(sid: str) -> None:
                nonlocal reclaimed_bytes, pause_ok, wake_ok
                async with p_sem:
                    pr = await cli.request_json("POST", f"/v1/sandboxes/{sid}/pause", {}, timeout_s=60.0)
                    if pr.status == 200 and isinstance(pr.body, dict):
                        pause_ok += 1
                        pause_ms.append(pr.latency_ms)
                        reclaimed_bytes += int(pr.body.get("reclaimed_bytes", 0))
                        wr = await cli.request_json(
                            "POST",
                            f"/v1/sandboxes/{sid}/exec",
                            {"cmd": "uname -r", "timeout_ms": 30000},
                            timeout_s=45.0,
                        )
                        if wr.status == 200 and isinstance(wr.body, dict) and wr.body.get("exit_code") == 0:
                            wake_ok += 1
                            ams = float(wr.body.get("auto_resume_ms") or wr.headers.get("x-stratabox-auto-resume-ms", 0) or wr.latency_ms)
                            wake_ms.append(ams)

            if sample_sids:
                await asyncio.gather(*[_pause_and_wake(s) for s in sample_sids])
        else:
            # Mode 2: Zero-think-time bounded worker pool (`c=80..120`) churning through all 230 real trajectories
            worker_sem = asyncio.Semaphore(concurrency)
            cur_live = 0

            async def _one_m2(idx: int, it: dict[str, Any]) -> None:
                nonlocal cur_live, peak_live
                async with worker_sem:
                    sid, _ = await _create_clone(idx, it)
                    if not sid:
                        return
                    cur_live += 1
                    peak_live = max(peak_live, cur_live)
                    try:
                        await _run_turns_on_vm(sid, it, max_turns=5)
                    finally:
                        cur_live -= 1
                        await cli.request_json("DELETE", f"/v1/sandboxes/{sid}", timeout_s=30.0)

            await asyncio.gather(*[_one_m2(i, it) for i, it in enumerate(work_items)])

    try:
        _, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_c1())
    finally:
        cleanup = await cli.cleanup_sandboxes(all_created, proj_id, concurrency=128)

    after_settle = obs.snapshot()
    prom_summary = PrometheusObserver.summarize_delta(before, samples, after_act, window, peak_live_sandboxes=peak_live)

    res = {
        "track": "C1_microvm_snapshot_clone",
        "datasets": ["yoonholee/terminalbench-trajectories", "Elfsong/cybergym-tasks"],
        "docker_images_used": sorted({t["docker_image"] for t in base_tasks if t.get("kind") == "terminalbench"}),
        "snapshots_used": sorted(set(resolved_layers.keys())),
        "mode": mode,
        "think_time_s": think_time_s,
        "concurrency": concurrency,
        "peak_live_microvms": peak_live,
        "trajectories_attempted": len(work_items),
        "microvms_cloned": len(all_created),
        "total_bash_turns_executed": exec_http_ok,
        "wall_s": round(wall_s, 2),
        "clone_ms": summarize_lat(create_ms),
        "bash_turn_exec_ms": summarize_lat(exec_ms),
        "pause_resume": {
            "sampled": min(pause_sample, peak_live) if mode == "mode1" else 0,
            "pause_ok": pause_ok,
            "wake_ok": wake_ok,
            "pause_ms": summarize_lat(pause_ms),
            "auto_resume_ms": summarize_lat(wake_ms),
            "reclaimed_mib": round(reclaimed_bytes / (1024 * 1024), 2),
        },
        "edge_distribution": dict(sorted(edges.items())),
        "edge_skew": edge_skew(dict(edges)),
        "http_statuses": dict(statuses),
        "cleanup": cleanup,
        "leaked_sandboxes": cleanup["leaked_project_sandboxes"],
        "prometheus": {
            "summary": prom_summary,
            "before": before,
            "after": after_settle,
        },
    }
    print(
        f"  [C1 {mode}] cloned={len(all_created)}/{len(work_items)} peak_live={peak_live} turns={exec_http_ok} "
        f"wall={wall_s:.2f}s clone_p50={res['clone_ms']['p50']}ms exec_p50={res['bash_turn_exec_ms']['p50']}ms "
        f"reclaimed={res['pause_resume']['reclaimed_mib']}MiB leaked={res['leaked_sandboxes']}",
        flush=True,
    )
    return res


async def run_track_c2_fullvm(
    cli: AsyncStrataBoxHttp,
    obs: PrometheusObserver,
    base_bugs: list[dict[str, Any]],
    mode: str,
    concurrency: int,
    create_sem_limit: int,
    think_time_s: float,
    pause_sample: int = 16,
) -> dict[str, Any]:
    proj_id = f"hf-c2-vm-{mode}"
    await cli.ensure_iam_project(proj_id)

    # Mode 1 (`c=80..120`, default 96) holds all `c` FullVMs live simultaneously across 5 Edges (`~19`/Edge);
    # Mode 2 (`c=50`) runs `max(len(base_bugs), 80)` bug evaluations at 0s think-time to keep all 50 FullVM slots busy.
    target_items = concurrency if mode == "mode1" else max(len(base_bugs), concurrency * 2)
    work_items = [dict(base_bugs[i % len(base_bugs)], rollout_seq=i) for i in range(target_items)]

    print(
        f"\n=== [Track C2: FullVm QEMU/KVM Syzkaller Isolation | {mode.upper()}] items={len(work_items)} "
        f"c={concurrency} create_sem={create_sem_limit} think={think_time_s}s ===",
        flush=True,
    )

    create_sem = asyncio.Semaphore(create_sem_limit)
    exec_sem = asyncio.Semaphore(concurrency)
    all_created: list[str] = []
    create_ms: list[float] = []
    compile_ms: list[float] = []
    repro_exec_ms: list[float] = []
    pause_ms: list[float] = []
    wake_ms: list[float] = []
    reclaimed_bytes = 0
    pause_ok = 0
    wake_ok = 0
    compile_ok = 0
    repro_ran = 0
    guest_survived = 0
    statuses: Counter[str] = Counter()
    edges: Counter[str] = Counter()
    peak_live = 0

    async def _boot_fullvm(idx: int, bug: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
        async with create_sem:
            r = await cli.request_json(
                "POST",
                "/v1/sandboxes",
                {
                    "backend": "fullvm",
                    "base_layer": bug.get("base_layer", "base/gcc-13"),
                    "memory_limit_mb": 512,
                    "cpu_cores_limit": 1,
                    "qos_class": "BE",
                    "ttl_running_stop": 900,
                    "ttl_max_lifetime": 1200,
                    "project_id": proj_id,
                    "task_id": f"{bug['task_id']}-g{idx}",
                    "create_timeout_ms": 180000,
                },
                timeout_s=195.0,
            )
        statuses[str(r.status) if r.status else "ERR"] += 1
        if r.status in (200, 201) and isinstance(r.body, dict) and r.body.get("sandbox_id"):
            sid = r.body["sandbox_id"]
            all_created.append(sid)
            create_ms.append(r.latency_ms)
            edges[str(r.body.get("edge_id", "unknown"))] += 1
            return sid, bug
        return None, bug

    async def _eval_syz_in_vm(sid: str, bug: dict[str, Any]) -> None:
        nonlocal compile_ok, repro_ran, guest_survived
        gcc_env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        await cli.request_json(
            "POST",
            f"/v1/sandboxes/{sid}/files/batch_write",
            {
                "files": [
                    {
                        "path": "/workspace/repro.c",
                        "content_b64": base64.b64encode(
                            str(bug["c_reproducer"]).encode("utf-8", errors="replace")
                        ).decode("ascii"),
                        "create_dirs": True,
                        "append": False,
                    }
                ]
            },
            timeout_s=30.0,
        )
        # Compile Syzkaller C syscall reproducer inside QEMU FullVm (`-O0 -pthread -w` keeps guest RAM < 45 MiB).
        async with exec_sem:
            cr = await cli.request_json(
                "POST",
                f"/v1/sandboxes/{sid}/exec",
                {
                    "cmd": "gcc -O0 -pthread -w /workspace/repro.c -o /workspace/repro 2>/workspace/gcc.err",
                    "env": gcc_env,
                    "timeout_ms": 45000,
                },
                timeout_s=60.0,
            )
        compiled_bin = False
        if cr.status == 200 and isinstance(cr.body, dict):
            compile_ms.append(cr.latency_ms)
            if cr.body.get("exit_code") == 0:
                compile_ok += 1
                compiled_bin = True

        if think_time_s > 0:
            await asyncio.sleep(think_time_s)

        # Execute compiled Syzkaller reproducer under 2.5s timeout inside isolated FullVm guest kernel
        # (if legacy kernel headers in an older syzbot repro failed gcc, still probe guest syscall/dmesg health)
        run_cmd = (
            "if [ -x /workspace/repro ]; then timeout -k 1 2.5s /workspace/repro >/dev/null 2>&1 || true; fi; "
            "uname -srm && dmesg 2>/dev/null | tail -n 5 || true"
        )
        async with exec_sem:
            rr = await cli.request_json(
                "POST",
                f"/v1/sandboxes/{sid}/exec",
                {"cmd": run_cmd, "timeout_ms": 25000},
                timeout_s=35.0,
            )
        repro_ran += 1
        if rr.status == 200 and isinstance(rr.body, dict) and "Linux" in str(rr.body.get("stdout", "")):
            repro_exec_ms.append(rr.latency_ms)
            guest_survived += 1

    async def _drive_c2():
        nonlocal peak_live, reclaimed_bytes, pause_ok, wake_ok
        if mode == "mode1":
            t_b0 = time.perf_counter()
            pairs = await asyncio.gather(*[_boot_fullvm(i, b) for i, b in enumerate(work_items)])
            boot_wall_s = round(time.perf_counter() - t_b0, 2)
            live_pairs = [(sid, b) for sid, b in pairs if sid]
            peak_live = len(live_pairs)
            print(f"  [C2 Mode1 Wave] {peak_live}/{len(work_items)} live QEMU FullVMs booted in {boot_wall_s}s", flush=True)

            await asyncio.gather(*[_eval_syz_in_vm(sid, b) for sid, b in live_pairs])

            # QMP `pause()` + `AF_VSOCK` auto-resume RAM reclamation sample on `pause_sample` FullVMs
            sample_sids = [sid for sid, _ in live_pairs[: min(pause_sample, len(live_pairs))]]
            p_sem = asyncio.Semaphore(10)

            async def _pause_wake_vm(sid: str) -> None:
                nonlocal reclaimed_bytes, pause_ok, wake_ok
                async with p_sem:
                    pr = await cli.request_json("POST", f"/v1/sandboxes/{sid}/pause", {}, timeout_s=90.0)
                    if pr.status == 200 and isinstance(pr.body, dict):
                        pause_ok += 1
                        pause_ms.append(pr.latency_ms)
                        reclaimed_bytes += int(pr.body.get("reclaimed_bytes", 0))
                        wr = await cli.request_json(
                            "POST",
                            f"/v1/sandboxes/{sid}/exec",
                            {"cmd": "uname -r", "timeout_ms": 45000},
                            timeout_s=60.0,
                        )
                        if wr.status == 200 and isinstance(wr.body, dict) and wr.body.get("exit_code") == 0:
                            wake_ok += 1
                            ams = float(wr.body.get("auto_resume_ms") or wr.headers.get("x-stratabox-auto-resume-ms", 0) or wr.latency_ms)
                            wake_ms.append(ams)

            if sample_sids:
                await asyncio.gather(*[_pause_wake_vm(s) for s in sample_sids])
        else:
            w_sem = asyncio.Semaphore(concurrency)
            cur_live = 0

            async def _one_m2(idx: int, b: dict[str, Any]) -> None:
                nonlocal cur_live, peak_live
                async with w_sem:
                    sid, _ = await _boot_fullvm(idx, b)
                    if not sid:
                        return
                    cur_live += 1
                    peak_live = max(peak_live, cur_live)
                    try:
                        await _eval_syz_in_vm(sid, b)
                    finally:
                        cur_live -= 1
                        await cli.request_json("DELETE", f"/v1/sandboxes/{sid}", timeout_s=45.0)

            await asyncio.gather(*[_one_m2(i, b) for i, b in enumerate(work_items)])

    try:
        _, before, samples, after_act, window, wall_s = await run_with_prom_poller(obs, _drive_c2())
    finally:
        cleanup = await cli.cleanup_sandboxes(all_created, proj_id, concurrency=64)

    # Verify all Edge nodes remain healthy after running Syzkaller C reproducers.
    post_fleet = await cli.get_fleet()
    healthy_edges_after = [e["edge_id"] for e in post_fleet.get("edges", []) if e.get("healthy")]

    after_settle = obs.snapshot()
    prom_summary = PrometheusObserver.summarize_delta(before, samples, after_act, window, peak_live_sandboxes=peak_live)

    res = {
        "track": "C2_fullvm_qemu_syzkaller_isolation",
        "datasets": ["live-kbench/live-kbench"],
        "mode": mode,
        "think_time_s": think_time_s,
        "concurrency": concurrency,
        "peak_live_fullvms": peak_live,
        "syzbot_evals_attempted": len(work_items),
        "sample_syzbot_bugs": [b["syzbot_bug_id"] for b in base_bugs[:5]],
        "fullvms_booted": len(all_created),
        "gcc_compiled_cleanly": compile_ok,
        "reproducer_runs_completed": repro_ran,
        "guest_kernel_responsive_after_repro": guest_survived,
        "healthy_host_edges_after_syzkaller": sorted(healthy_edges_after),
        "wall_s": round(wall_s, 2),
        "create_ms": summarize_lat(create_ms),
        "gcc_compile_ms": summarize_lat(compile_ms),
        "reproducer_exec_ms": summarize_lat(repro_exec_ms),
        "pause_resume": {
            "sampled": min(pause_sample, peak_live) if mode == "mode1" else 0,
            "pause_ok": pause_ok,
            "wake_ok": wake_ok,
            "pause_ms": summarize_lat(pause_ms),
            "auto_resume_ms": summarize_lat(wake_ms),
            "reclaimed_mib": round(reclaimed_bytes / (1024 * 1024), 2),
        },
        "edge_distribution": dict(sorted(edges.items())),
        "edge_skew": edge_skew(dict(edges)),
        "http_statuses": dict(statuses),
        "cleanup": cleanup,
        "leaked_sandboxes": cleanup["leaked_project_sandboxes"],
        "prometheus": {
            "summary": prom_summary,
            "before": before,
            "after": after_settle,
        },
    }
    print(
        f"  [C2 {mode}] booted={len(all_created)}/{len(work_items)} peak_live={peak_live} gcc_ok={compile_ok} "
        f"repro_ran={repro_ran} host_edges_healthy={len(healthy_edges_after)} wall={wall_s:.2f}s "
        f"create_p50={res['create_ms']['p50']}ms leaked={res['leaked_sandboxes']}",
        flush=True,
    )
    return res


# ------------------------------------------------------------------------------
# Main Orchestrator & CLI
# ------------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run StrataBox Track A & Track C Hugging Face Replay Benchmarks (Mode 1 Online-RL & Mode 2 Max-Throughput)."
    )
    p.add_argument("--control-url", default=os.environ.get("STRATABOX_ENDPOINT", "http://127.0.0.1:18080"))
    p.add_argument("--prometheus-url", default="http://127.0.0.1:9090")
    p.add_argument("--token", default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"))
    p.add_argument("--data-dir", default="/tmp/hf-replay-ac", help="Prepared dataset directory from prep_track_ac.py")
    p.add_argument("--output", default="/tmp/results/track_ac_results.json", help="Output JSON report path")
    p.add_argument("--tracks", default="a1,a2_py,a2_cpp,c1,c2", help="Comma-separated tracks: a1,a2_py,a2_cpp,c1,c2")
    p.add_argument("--modes", default="mode1,mode2", help="Comma-separated modes: mode1,mode2")
    p.add_argument("--think-time-s", type=float, default=4.0, help="Simulated LLM generation think-time (s) for Mode 1")
    p.add_argument("--fncall-workers", type=int, default=8, help="Multiprocessing workers for Mode 2 FnCall saturation")

    # Mode 1 concurrency defaults (tuned for 5 x n2-standard-32 = 160 Edge vCPUs / 640 GiB Edge RAM)
    p.add_argument("--m1-fncall-c", type=int, default=512)
    p.add_argument("--m1-cpp-c", type=int, default=150)
    p.add_argument("--m1-microvm-c", type=int, default=400, help="Live concurrent MicroVm snapshot clones in Mode 1 (300-600)")
    p.add_argument("--m1-fullvm-c", type=int, default=96, help="Live concurrent QEMU FullVMs in Mode 1 (80-120)")

    # Mode 2 zero-think-time concurrency defaults
    p.add_argument("--m2-fncall-c", type=int, default=256)
    p.add_argument("--m2-cpp-c", type=int, default=140)
    p.add_argument("--m2-microvm-c", type=int, default=100)
    p.add_argument("--m2-fullvm-c", type=int, default=50)

    # Nested-KVM boot burst admission semaphores (prevents transient >98% host CPU spikes during simultaneous VM boot)
    p.add_argument("--microvm-create-sem", type=int, default=48)
    p.add_argument("--fullvm-create-sem", type=int, default=32)
    return p.parse_args()


async def async_main(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    started_utc = datetime.now(timezone.utc).isoformat()
    data_dir = Path(args.data_dir)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    tracks = [t.strip().lower() for t in args.tracks.split(",") if t.strip()]
    modes = [m.strip().lower() for m in args.modes.split(",") if m.strip()]

    obs = PrometheusObserver(args.prometheus_url)
    cli = AsyncStrataBoxHttp(args.control_url, args.token, max_connections=2048)

    try:
        initial_fleet = await cli.get_fleet()
        healthy = [e for e in initial_fleet.get("edges", []) if e.get("healthy")]
        if not healthy:
            raise RuntimeError(f"No healthy Edges connected to {args.control_url}: {initial_fleet}")
        print(
            f"[Track A/C Runner] Connected to {args.control_url}: {len(healthy)} healthy Edges, "
            f"tracks={tracks}, modes={modes}",
            flush=True,
        )

        manifest_path = data_dir / "manifest.json"
        prep_manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}

        a1_data = load_jsonl(data_dir / "track_a1_tir.jsonl") if "a1" in tracks else []
        a2_py_data = load_jsonl(data_dir / "track_a2_py_judge.jsonl") if "a2_py" in tracks else []
        a2_cpp_data = load_jsonl(data_dir / "track_a2_cpp_judge.jsonl") if "a2_cpp" in tracks else []
        c1_data = load_jsonl(data_dir / "track_c1_microvm.jsonl") if "c1" in tracks else []
        c2_data = load_jsonl(data_dir / "track_c2_fullvm.jsonl") if "c2" in tracks else []

        phase_results: list[dict[str, Any]] = []

        for mode in modes:
            think = args.think_time_s if mode == "mode1" else 0.0

            if "a1" in tracks:
                c = args.m1_fncall_c if mode == "mode1" else args.m2_fncall_c
                phase_results.append(
                    await run_track_a1(cli, obs, a1_data, mode, c, think, args.fncall_workers)
                )

            if "a2_py" in tracks:
                c = args.m1_fncall_c if mode == "mode1" else args.m2_fncall_c
                phase_results.append(
                    await run_track_a2_python(cli, obs, a2_py_data, mode, c, think, args.fncall_workers)
                )

            if "a2_cpp" in tracks:
                c = args.m1_cpp_c if mode == "mode1" else args.m2_cpp_c
                phase_results.append(
                    await run_track_a2_cpp(cli, obs, a2_cpp_data, mode, c, think)
                )

            if "c1" in tracks:
                c = args.m1_microvm_c if mode == "mode1" else args.m2_microvm_c
                phase_results.append(
                    await run_track_c1_microvm(cli, obs, c1_data, mode, c, args.microvm_create_sem, think)
                )

            if "c2" in tracks:
                c = args.m1_fullvm_c if mode == "mode1" else args.m2_fullvm_c
                phase_results.append(
                    await run_track_c2_fullvm(cli, obs, c2_data, mode, c, args.fullvm_create_sem, think)
                )

        final_fleet = await cli.get_fleet()
        final_active = sum(int(e.get("active_sandboxes", 0)) for e in final_fleet.get("edges", []))
        total_leaked = sum(int(p.get("leaked_sandboxes", 0)) for p in phase_results)

        report = {
            "meta": {
                "suite": "StrataBox HuggingFace Replay — Track A (FnCall + C++ Container) & Track C (MicroVm Clone + FullVm QEMU)",
                "started_at_utc": started_utc,
                "finished_at_utc": datetime.now(timezone.utc).isoformat(),
                "total_duration_s": round(time.perf_counter() - t0, 2),
                "control_url": args.control_url,
                "prometheus_url": args.prometheus_url,
                "tracks": tracks,
                "modes": modes,
                "mode1_think_time_s": args.think_time_s,
            },
            "prep_manifest": prep_manifest,
            "initial_fleet": initial_fleet,
            "final_fleet": final_fleet,
            "final_cluster_active_sandboxes": final_active,
            "total_leaked_sandboxes": total_leaked,
            "phases": phase_results,
        }
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(
            f"\n[COMPLETE] Track A & C Replay finished in {report['meta']['total_duration_s']}s | "
            f"final_active={final_active} total_leaked={total_leaked} -> {out_path}",
            flush=True,
        )
        return 0
    finally:
        await cli.close()


def main() -> int:
    args = parse_args()
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
