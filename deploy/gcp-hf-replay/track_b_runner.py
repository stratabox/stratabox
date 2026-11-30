#!/usr/bin/env python3
"""StrataBox Track B Live Replay Runner (Multi-Turn SWE `Container` + `EROFS` + `OverlayFS`).

Executes prepared real Hugging Face SWE trajectories (`prep_track_b.py`) on a live StrataBox
cluster across BOTH pacing regimes:

  * Track B1 (`SWE-smith` High-Fanout Page-Cache Sharing & Frozen `SYS_openat2` Diff Read):
      - 4-6 real `jyangballin/swesmith.x86_64.*` EROFS layers shared across hundreds to 1,000+
        concurrent multi-turn SWE containers (`bash` + stateless `str_replace` + initial bug patch).
      - Explicitly benchmarks zero-wake frozen-container `/workspace/patch.diff` & `diff_files`
        reads via `SYS_openat2` while `Paused`, asserting `x-stratabox-auto-resumed: false`.

  * Track B2 (`SWE-Gym` + `SWE-rebench` Low-Fanout 256 KiB Sparse Paging & 64-Turn Horizon):
      - 14-22 distinct `xingyaoww/sweb.eval.x86_64.*` + `swerebench/sweb.eval.x86_64.*` layers
        (~2-3 trajectories/image, including 50-95 turn OpenHands traces).
      - Captures exact sparse-read ratios via 3 independent sources:
          1) Linux `nfsd` server wire read bytes (`/proc/net/rpc/nfsd` on `loadgen`),
          2) Kernel `mincore(2)` 4 KiB page & 256 KiB (`262,144 B`) chunk residency across
             `/mnt/shared-3fs/*.erofs` compared against `--multi-device` chunk manifests,
          3) Prometheus Edge NFS/network read bytes, `MemAvailable`, page cache, swap, and CPU.

  * Modes:
      - Mode 1 (`Online-RL Pacing`): `think_time_s=5.0`, `idle_auto_pause_ms=3500`,
        `memory_limit_mb=1024`, scaling burst concurrency (`c=256 -> c=1024+`) + freeze/2ms wake.
      - Mode 2 (`Zero-Think-Time Max-Throughput`): `think_time_s=0.0`, `idle_auto_pause_ms=0`,
        concurrency bounded to Edge vCPUs (`c=140-180`), back-to-back SWE turns with `timeout 15s`
        guards on heavy test suites.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import ctypes
import json
import math
import mmap
import os
import random
import re
import shlex
import statistics
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import aiohttp

ON_DEMAND_CHUNK_BYTES = 262_144  # 256 KiB
MAP_FAILED = (1 << (ctypes.sizeof(ctypes.c_void_p) * 8)) - 1

SWE_DEFAULT_PATH = (
    "/opt/miniconda3/envs/testbed/bin:"
    "/opt/conda/envs/testbed/bin:"
    "/opt/miniconda3/bin:"
    "/opt/conda/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

SIMPLE_CD_RE = re.compile(r"^\s*cd\s+([^\s;&|]+)\s*$")
HEAVY_TEST_RE = re.compile(
    r"\b(pytest|py\.test|tox|nosetests|unittest|manage\.py\s+test|sphinx-build|pip\s+install)\b"
)


def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[track-b {ts}] {msg}", flush=True)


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


def summarize_lat(vals: list[float]) -> dict[str, float | int]:
    if not vals:
        return {
            "count": 0,
            "avg": 0.0,
            "p50": 0.0,
            "p90": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "max": 0.0,
        }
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
    return round(max(vals) / min(vals), 3) if vals else 0.0


# ---------------------------------------------------------------------------
# Linux Kernel `mincore(2)` + `posix_fadvise` + `/proc/net/rpc/nfsd` Telemetry
# ---------------------------------------------------------------------------
def _load_libc() -> Any | None:
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.mmap.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_long,
        ]
        libc.mmap.restype = ctypes.c_void_p
        libc.mincore.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_ubyte),
        ]
        libc.mincore.restype = ctypes.c_int
        libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        libc.munmap.restype = ctypes.c_int
        return libc
    except Exception:
        return None


_LIBC = _load_libc()


def drop_file_page_cache(path: Path) -> bool:
    """Flush dirty pages (`fsync`) then advise kernel (`POSIX_FADV_DONTNEED`) to evict clean page-cache pages."""
    if not path.is_file() or not hasattr(os, "posix_fadvise") or not hasattr(os, "POSIX_FADV_DONTNEED"):
        return False
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            sz = os.fstat(fd).st_size
            if sz > 0:
                try:
                    os.fsync(fd)
                except OSError:
                    pass
                os.posix_fadvise(fd, 0, sz, os.POSIX_FADV_DONTNEED)
            return True
        finally:
            os.close(fd)
    except Exception:
        return False


def mincore_file_residency(path: Path, chunk_bytes: int = ON_DEMAND_CHUNK_BYTES) -> dict[str, int]:
    """Inspect exact 4 KiB page & 256 KiB chunk residency of an `.erofs` file via `mincore(2)`."""
    if not path.is_file():
        return {
            "file_bytes": 0,
            "total_pages_4k": 0,
            "resident_pages_4k": 0,
            "resident_bytes_4k": 0,
            "total_chunks_256k": 0,
            "touched_chunks_256k": 0,
            "touched_chunk_bytes_256k": 0,
        }

    file_bytes = path.stat().st_size
    page_size = os.sysconf("SC_PAGE_SIZE")
    pages_per_chunk = max(1, chunk_bytes // page_size)
    total_pages = math.ceil(file_bytes / page_size) if file_bytes > 0 else 0
    total_chunks = math.ceil(file_bytes / chunk_bytes) if file_bytes > 0 else 0

    if file_bytes == 0 or _LIBC is None:
        return {
            "file_bytes": file_bytes,
            "total_pages_4k": total_pages,
            "resident_pages_4k": 0,
            "resident_bytes_4k": 0,
            "total_chunks_256k": total_chunks,
            "touched_chunks_256k": 0,
            "touched_chunk_bytes_256k": 0,
        }

    # Scan in 64 MiB windows (aligned to 256 KiB chunks & page_size)
    window_bytes = 64 * 1024 * 1024
    resident_pages = 0
    touched_chunks = 0

    fd = os.open(str(path), os.O_RDONLY)
    try:
        offset = 0
        while offset < file_bytes:
            length = min(window_bytes, file_bytes - offset)
            n_pages = (length + page_size - 1) // page_size
            addr = _LIBC.mmap(None, length, mmap.PROT_READ, mmap.MAP_SHARED, fd, offset)
            if addr is None or addr == MAP_FAILED:
                break
            try:
                vec = (ctypes.c_ubyte * n_pages)()
                rc = _LIBC.mincore(addr, length, vec)
                if rc == 0:
                    raw = bytes(vec)
                    for p_idx in range(n_pages):
                        if raw[p_idx] & 1:
                            resident_pages += 1
                    for c_start in range(0, n_pages, pages_per_chunk):
                        c_end = min(n_pages, c_start + pages_per_chunk)
                        if any(raw[i] & 1 for i in range(c_start, c_end)):
                            touched_chunks += 1
            finally:
                _LIBC.munmap(addr, length)
            offset += length
    finally:
        os.close(fd)

    resident_bytes = min(file_bytes, resident_pages * page_size)
    touched_chunk_bytes = min(file_bytes, touched_chunks * chunk_bytes)
    return {
        "file_bytes": file_bytes,
        "total_pages_4k": total_pages,
        "resident_pages_4k": resident_pages,
        "resident_bytes_4k": resident_bytes,
        "total_chunks_256k": total_chunks,
        "touched_chunks_256k": touched_chunks,
        "touched_chunk_bytes_256k": touched_chunk_bytes,
    }


def read_nfsd_io_bytes() -> dict[str, int] | None:
    """Read Linux kernel NFS server `/proc/net/rpc/nfsd` `io <read_bytes> <write_bytes>`."""
    p = Path("/proc/net/rpc/nfsd")
    if not p.is_file():
        return None
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "io":
                return {"read_bytes": int(parts[1]), "write_bytes": int(parts[2])}
    except Exception:
        pass
    return None


def summarize_layers_sparse_residency(
    layers: list[dict[str, Any]],
    shared_3fs_dir: Path,
    nfsd_before: dict[str, int] | None,
    nfsd_after: dict[str, int] | None,
    prom_nfs_read_delta_bytes: float | None,
) -> dict[str, Any]:
    per_layer: list[dict[str, Any]] = []
    sum_uncomp = 0
    sum_comp = 0
    sum_erofs = 0
    sum_res_4k = 0
    sum_touch_256k_bytes = 0
    sum_total_chunks = 0
    sum_touched_chunks = 0
    multidev_samples: list[dict[str, Any]] = []

    for lmeta in layers:
        uncomp = int(lmeta.get("oci_uncompressed_bytes") or 0)
        comp = int(lmeta.get("compressed_bytes") or 0)
        erofs_files = lmeta.get("shared_erofs_files") or []
        if not erofs_files and lmeta.get("slug"):
            cand = f"{lmeta['slug']}.erofs"
            if (shared_3fs_dir / cand).is_file():
                erofs_files = [cand]

        layer_erofs = 0
        layer_res_4k = 0
        layer_touch_256k = 0
        layer_tot_chunks = 0
        layer_touch_chunks = 0
        for fname in erofs_files:
            st = mincore_file_residency(shared_3fs_dir / fname)
            layer_erofs += st["file_bytes"]
            layer_res_4k += st["resident_bytes_4k"]
            layer_touch_256k += st["touched_chunk_bytes_256k"]
            layer_tot_chunks += st["total_chunks_256k"]
            layer_touch_chunks += st["touched_chunks_256k"]

        if layer_erofs == 0:
            layer_erofs = int(lmeta.get("erofs_total_bytes") or 0)

        denom_uncomp = max(1, uncomp or layer_erofs)
        denom_erofs = max(1, layer_erofs)
        entry = {
            "layer_id": lmeta.get("layer_id"),
            "docker_image": lmeta.get("docker_image"),
            "source_family": lmeta.get("source_family"),
            "oci_uncompressed_bytes": uncomp,
            "oci_compressed_bytes": comp,
            "erofs_bytes": layer_erofs,
            "resident_4k_bytes": layer_res_4k,
            "touched_256k_chunk_bytes": layer_touch_256k,
            "total_256k_chunks": layer_tot_chunks,
            "touched_256k_chunks": layer_touch_chunks,
            "sparse_4k_pct_of_uncompressed": round(100.0 * layer_res_4k / denom_uncomp, 2),
            "sparse_256k_chunk_pct_of_erofs": round(100.0 * layer_touch_256k / denom_erofs, 2),
            "sparse_256k_chunk_pct_of_uncompressed": round(
                100.0 * layer_touch_256k / denom_uncomp, 2
            ),
        }
        if lmeta.get("multidev_256k"):
            mdev = dict(lmeta["multidev_256k"])
            # Include prefetched `meta.erofs` + touched 256 KiB data chunks model
            est_mdev_bytes = int(mdev.get("meta_erofs_bytes", 0)) + layer_touch_256k
            mdev["estimated_ondemand_bytes_with_meta"] = est_mdev_bytes
            mdev["estimated_ondemand_pct_of_uncompressed"] = round(
                100.0 * est_mdev_bytes / denom_uncomp, 2
            )
            multidev_samples.append({"layer_id": lmeta.get("layer_id"), **mdev})
        per_layer.append(entry)

        sum_uncomp += uncomp
        sum_comp += comp
        sum_erofs += layer_erofs
        sum_res_4k += layer_res_4k
        sum_touch_256k_bytes += layer_touch_256k
        sum_total_chunks += layer_tot_chunks
        sum_touched_chunks += layer_touch_chunks

    nfsd_delta = None
    if nfsd_before is not None and nfsd_after is not None:
        nfsd_delta = max(0, nfsd_after["read_bytes"] - nfsd_before["read_bytes"])

    denom_u = max(1, sum_uncomp or sum_erofs)
    denom_e = max(1, sum_erofs)
    out: dict[str, Any] = {
        "unique_layers_count": len(layers),
        "total_oci_uncompressed_bytes": sum_uncomp,
        "total_oci_compressed_bytes": sum_comp,
        "total_erofs_bytes": sum_erofs,
        "mincore_resident_4k_bytes": sum_res_4k,
        "mincore_touched_256k_chunk_bytes": sum_touch_256k_bytes,
        "total_256k_chunks": sum_total_chunks,
        "touched_256k_chunks": sum_touched_chunks,
        "sparse_4k_pct_of_uncompressed": round(100.0 * sum_res_4k / denom_u, 2),
        "sparse_256k_chunk_pct_of_erofs": round(100.0 * sum_touch_256k_bytes / denom_e, 2),
        "sparse_256k_chunk_pct_of_uncompressed": round(
            100.0 * sum_touch_256k_bytes / denom_u, 2
        ),
        "nfsd_server_read_bytes_delta": nfsd_delta,
        "nfsd_read_pct_of_single_copy_uncompressed": (
            round(100.0 * nfsd_delta / denom_u, 2) if nfsd_delta is not None else None
        ),
        "prom_edge_nfs_or_net_read_bytes_delta": (
            round(prom_nfs_read_delta_bytes, 0) if prom_nfs_read_delta_bytes is not None else None
        ),
        "multidev_256k_manifests": multidev_samples,
        "per_layer": per_layer,
    }
    return out


# ---------------------------------------------------------------------------
# Prometheus & Fleet Observability Helpers
# ---------------------------------------------------------------------------
def prom_query_instant(expr: str, prom_url: str) -> list[dict[str, Any]]:
    if not prom_url:
        return []
    try:
        url = f"{prom_url.rstrip('/')}/api/v1/query?" + urllib.parse.urlencode({"query": expr})
        with urllib.request.urlopen(url, timeout=6) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            return payload.get("data", {}).get("result", [])
    except Exception:
        return []


def snapshot_prom_node_state(prom_url: str) -> dict[str, Any]:
    """Capture instantaneous per-node RAM, page-cache, swap, and cumulative NFS/net read bytes."""
    mem_avail_gib: dict[str, float] = {}
    for r in prom_query_instant("node_memory_MemAvailable_bytes / 1073741824", prom_url):
        node = r["metric"].get("node") or r["metric"].get("instance", "unknown")
        mem_avail_gib[node] = round(float(r["value"][1]), 3)

    cached_gib: dict[str, float] = {}
    for r in prom_query_instant(
        "(node_memory_Cached_bytes + node_memory_Buffers_bytes) / 1073741824", prom_url
    ):
        node = r["metric"].get("node") or r["metric"].get("instance", "unknown")
        cached_gib[node] = round(float(r["value"][1]), 3)

    swap_used_gib: dict[str, float] = {}
    for r in prom_query_instant(
        "(node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes) / 1073741824", prom_url
    ):
        node = r["metric"].get("node") or r["metric"].get("instance", "unknown")
        swap_used_gib[node] = round(float(r["value"][1]), 3)

    nfs_read_bytes = 0.0
    nfs_rows = prom_query_instant(
        'sum(node_mountstats_nfs_total_read_bytes_total{role="edge"})', prom_url
    )
    if nfs_rows:
        nfs_read_bytes = float(nfs_rows[0]["value"][1])
    else:
        net_rows = prom_query_instant(
            'sum(node_network_receive_bytes_total{role="edge",device!~"lo|veth.*|sbx.*|docker.*"})',
            prom_url,
        )
        if net_rows:
            nfs_read_bytes = float(net_rows[0]["value"][1])

    return {
        "mem_avail_gib": dict(sorted(mem_avail_gib.items())),
        "page_cache_gib": dict(sorted(cached_gib.items())),
        "swap_used_gib": dict(sorted(swap_used_gib.items())),
        "edge_nfs_or_net_read_bytes_total": nfs_read_bytes,
    }


def collect_prom_window(window_s: float, prom_url: str) -> dict[str, Any]:
    w = max(int(math.ceil(window_s)), 15)
    queries = {
        "avg_cpu_pct": f'avg_over_time((100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[10s])) * 100)[{w}s:2s])',
        "peak_cpu_pct": f'max_over_time((100 - avg by (node) (rate(node_cpu_seconds_total{{mode="idle"}}[10s])) * 100)[{w}s:2s])',
        "min_mem_avail_gib": f"min_over_time((node_memory_MemAvailable_bytes / 1073741824)[{w}s:2s])",
        "max_page_cache_gib": f"max_over_time(((node_memory_Cached_bytes + node_memory_Buffers_bytes) / 1073741824)[{w}s:2s])",
        "max_swap_used_gib": f"max_over_time(((node_memory_SwapTotal_bytes - node_memory_SwapFree_bytes) / 1073741824)[{w}s:2s])",
        "max_filefd": f"max_over_time(node_filefd_allocated[{w}s:2s])",
    }
    out: dict[str, Any] = {}
    for key, expr in queries.items():
        rows: dict[str, float] = {}
        for r in prom_query_instant(expr, prom_url):
            node = r["metric"].get("node") or r["metric"].get("instance", "unknown")
            rows[node] = round(float(r["value"][1]), 2)
        out[key] = dict(sorted(rows.items()))
    return out


def compute_edge_ram_delta(
    pre_snap: dict[str, Any],
    window_metrics: dict[str, Any],
    peak_live_sandboxes: int,
) -> dict[str, Any]:
    pre_mem = pre_snap.get("mem_avail_gib") or {}
    min_mem = window_metrics.get("min_mem_avail_gib") or {}
    edge_deltas_gib: dict[str, float] = {}
    for node, before_val in pre_mem.items():
        if node == "ctrl":
            continue
        if node in min_mem:
            edge_deltas_gib[node] = round(max(0.0, before_val - min_mem[node]), 3)
    total_delta_gib = round(sum(edge_deltas_gib.values()), 3)
    mib_per_sandbox = (
        round((total_delta_gib * 1024.0) / peak_live_sandboxes, 2)
        if peak_live_sandboxes > 0
        else 0.0
    )
    return {
        "edge_mem_used_delta_gib_by_node": edge_deltas_gib,
        "total_edge_mem_used_delta_gib": total_delta_gib,
        "peak_live_sandboxes": peak_live_sandboxes,
        "effective_physical_mib_per_sandbox": mib_per_sandbox,
    }


# ---------------------------------------------------------------------------
# Async StrataBox REST Client Helpers (Retry-Aware + Telemetry Headers)
# ---------------------------------------------------------------------------
class StrataBoxReplayHttp:
    def __init__(self, control_url: str, token: str, max_connections: int) -> None:
        import aiohttp as _aiohttp

        self._aiohttp = _aiohttp
        self.base_url = control_url.rstrip("/")
        self.token = token
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        self._connector = _aiohttp.TCPConnector(
            limit=max_connections,
            limit_per_host=max_connections,
            keepalive_timeout=75,
        )
        self._timeout = _aiohttp.ClientTimeout(total=180, connect=20)
        self.session: aiohttp.ClientSession | None = None
        self.retries_503 = 0

    async def __aenter__(self) -> StrataBoxReplayHttp:
        self.session = self._aiohttp.ClientSession(
            connector=self._connector, timeout=self._timeout
        )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.session is not None:
            await self.session.close()
            self.session = None

    async def request_json(
        self,
        method: str,
        path: str,
        json_body: Any | None = None,
        *,
        max_retries: int = 5,
        timeout_s: float | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str], float]:
        assert self.session is not None
        url = f"{self.base_url}{path}"
        req_timeout = self._aiohttp.ClientTimeout(total=timeout_s) if timeout_s else None

        for attempt in range(max_retries + 1):
            t0 = time.perf_counter()
            try:
                async with self.session.request(
                    method,
                    url,
                    json=json_body,
                    headers=self.headers,
                    timeout=req_timeout,
                ) as resp:
                    raw = await resp.text()
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    body: dict[str, Any] = {}
                    if raw:
                        try:
                            parsed = json.loads(raw)
                            body = parsed if isinstance(parsed, dict) else {"data": parsed}
                        except Exception:
                            body = {"raw_text": raw[:512]}

                    if resp.status in (429, 503) and attempt < max_retries:
                        self.retries_503 += 1
                        retry_after = hdrs.get("retry-after")
                        base_sleep = float(retry_after) if (retry_after and retry_after.replace(".", "", 1).isdigit()) else (0.35 * (1.8**attempt))
                        await asyncio.sleep(min(4.0, base_sleep + random.uniform(0.02, 0.25)))
                        continue

                    return resp.status, body, hdrs, dt_ms
            except (self._aiohttp.ClientError, asyncio.TimeoutError) as exc:
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if attempt < max_retries and method in ("GET", "DELETE", "POST"):
                    await asyncio.sleep(min(3.0, 0.3 * (attempt + 1) + random.uniform(0.02, 0.2)))
                    continue
                return 599, {"error": f"{type(exc).__name__}: {exc}"}, {}, dt_ms

        return 599, {"error": "exhausted_retries"}, {}, 0.0

    async def fetch_fleet(self) -> dict[str, Any]:
        status, body, _, _ = await self.request_json("GET", "/v1/watcher/fleet", max_retries=2)
        return body if status == 200 else {"status": status, **body}

    async def list_sandboxes(self) -> list[dict[str, Any]]:
        status, body, _, _ = await self.request_json("GET", "/v1/sandboxes", max_retries=2)
        if status == 200:
            items = body.get("sandboxes")
            if isinstance(items, list):
                return items
        return []

    async def force_delete_many(self, sandbox_ids: list[str], concurrency: int = 128) -> list[float]:
        if not sandbox_ids:
            return []
        sem = asyncio.Semaphore(concurrency)
        del_lats: list[float] = []

        async def _del(sid: str) -> None:
            async with sem:
                st, _, _, dt = await self.request_json(
                    "DELETE", f"/v1/sandboxes/{sid}", max_retries=3, timeout_s=45.0
                )
                if st in (200, 204, 404):
                    del_lats.append(dt)

        await asyncio.gather(*[_del(sid) for sid in sandbox_ids], return_exceptions=True)
        return del_lats


# ---------------------------------------------------------------------------
# In-Container SWE Workspace Setup & Step Execution
# ---------------------------------------------------------------------------
def build_init_shell_cmd(traj: dict[str, Any], has_init_patch: bool) -> str:
    workdir = traj.get("workdir") or "/testbed"
    aliases = traj.get("workspace_aliases") or []
    iid = traj.get("instance_id") or ""

    parts = [
        f"export PATH={shlex.quote(SWE_DEFAULT_PATH)}:$PATH",
        "mkdir -p /workspace",
        f"if [ -d {shlex.quote(workdir)} ]; then ln -sfn {shlex.quote(workdir)} /workspace/repo; fi",
    ]
    for alias in aliases[:8]:
        safe_alias = re.sub(r"[^A-Za-z0-9_.-]", "", str(alias))
        if safe_alias and safe_alias != "repo":
            parts.append(
                f"if [ -d {shlex.quote(workdir)} ] && [ ! -e /workspace/{safe_alias} ]; then ln -sfn {shlex.quote(workdir)} /workspace/{safe_alias}; fi"
            )

    if iid and workdir:
        parts.append(
            f"if [ -d {shlex.quote(workdir)}/.git ]; then "
            f"git -C {shlex.quote(workdir)} checkout -f {shlex.quote(iid)} >/dev/null 2>&1 || true; "
            f"fi"
        )
    if has_init_patch:
        parts.append(
            f"if [ -f /tmp/swesmith_init.patch ] && [ -d {shlex.quote(workdir)} ]; then "
            f"git -C {shlex.quote(workdir)} apply /tmp/swesmith_init.patch >/dev/null 2>&1 || "
            f"git -C {shlex.quote(workdir)} apply -R /tmp/swesmith_init.patch >/dev/null 2>&1 || true; "
            f"rm -f /tmp/swesmith_init.patch; "
            f"fi"
        )
    return " && ".join(parts)


def wrap_swe_bash_cmd(raw_cmd: str, step_timeout_s: int) -> str:
    # Bound heavy test runners (`pytest`, `tox`, etc.) to `step_timeout_s` so runaway tests
    # inside buggy intermediate repo states never stall replay workers.
    inner = f"export PATH={shlex.quote(SWE_DEFAULT_PATH)}:$PATH; {raw_cmd}"
    if HEAVY_TEST_RE.search(raw_cmd):
        return f"timeout -k 3s {step_timeout_s}s bash -c {shlex.quote(inner)}"
    return f"timeout -k 3s {max(step_timeout_s, 20)}s bash -c {shlex.quote(inner)}"


def resolve_sandbox_path(raw_path: str, current_cwd: str) -> str:
    if raw_path.startswith("/"):
        return raw_path
    return str(Path(current_cwd) / raw_path)


async def execute_swe_step(
    http: StrataBoxReplayHttp,
    sid: str,
    step: dict[str, Any],
    current_cwd: str,
    step_timeout_s: int,
) -> tuple[bool, str, float, bool | None, float | None, str]:
    """Execute one SWE trajectory step (`bash`, `str_replace`, `write_file`, `insert`).

    Returns `(ok, updated_cwd, latency_ms, auto_resumed_flag, auto_resume_ms, op_kind)`.
    """
    kind = step.get("kind") or "bash"

    if kind == "bash":
        raw_cmd = str(step.get("cmd") or "").strip()
        if not raw_cmd:
            return True, current_cwd, 0.0, None, None, "noop"

        m_cd = SIMPLE_CD_RE.match(raw_cmd)
        if m_cd:
            target = m_cd.group(1).strip("'\"")
            next_cwd = resolve_sandbox_path(target, current_cwd)
            return True, next_cwd, 0.0, None, None, "cd"

        wrapped = wrap_swe_bash_cmd(raw_cmd, step_timeout_s)
        status, body, hdrs, dt_ms = await http.request_json(
            "POST",
            f"/v1/sandboxes/{sid}/exec",
            json_body={
                "cmd": wrapped,
                "cwd": current_cwd,
                "timeout_ms": (max(step_timeout_s, 20) + 10) * 1000,
            },
            timeout_s=float(max(step_timeout_s, 20) + 25),
        )
        ar_hdr = hdrs.get("x-stratabox-auto-resumed", "").strip().lower()
        auto_resumed: bool | None = (
            True if ar_hdr in ("true", "1") else (False if ar_hdr in ("false", "0") else None)
        )
        ar_ms: float | None = None
        if body.get("auto_resume_ms") is not None:
            ar_ms = float(body["auto_resume_ms"])
        elif hdrs.get("x-stratabox-auto-resume-ms"):
            try:
                ar_ms = float(hdrs["x-stratabox-auto-resume-ms"])
            except Exception:
                pass
        # Note: non-zero exit codes inside SWE exploratory `grep` / failing `pytest` turns are
        # normal in real agent trajectories; HTTP 200 means the sandbox executed cleanly.
        return (status == 200), current_cwd, dt_ms, auto_resumed, ar_ms, "exec"

    if kind == "write_file":
        target_path = resolve_sandbox_path(str(step.get("path") or ""), current_cwd)
        content_bytes = str(step.get("content") or "").encode("utf-8", errors="replace")
        status, _, hdrs, dt_ms = await http.request_json(
            "POST",
            f"/v1/sandboxes/{sid}/files/write",
            json_body={
                "path": target_path,
                "content_b64": base64.b64encode(content_bytes).decode("ascii"),
                "create_dirs": True,
                "append": False,
            },
            timeout_s=30.0,
        )
        ar_hdr = hdrs.get("x-stratabox-auto-resumed", "").strip().lower()
        auto_resumed = (
            True if ar_hdr in ("true", "1") else (False if ar_hdr in ("false", "0") else None)
        )
        return (status == 200), current_cwd, dt_ms, auto_resumed, None, "file_edit"

    if kind in ("str_replace", "insert"):
        target_path = resolve_sandbox_path(str(step.get("path") or ""), current_cwd)
        t0 = time.perf_counter()
        r_status, r_body, r_hdrs, _ = await http.request_json(
            "POST",
            f"/v1/sandboxes/{sid}/files/read",
            json_body={"path": target_path, "max_bytes": 4 * 1024 * 1024},
            max_retries=2,
            timeout_s=30.0,
        )
        if r_status != 200 or "content_b64" not in r_body:
            # Target file may reside under `/testbed` if path had `/workspace/<alias>/...`
            if target_path.startswith("/workspace/"):
                parts = target_path.split("/", 3)
                if len(parts) == 4:
                    alt_path = f"/testbed/{parts[3]}"
                    r_status, r_body, r_hdrs, _ = await http.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/files/read",
                        json_body={"path": alt_path, "max_bytes": 4 * 1024 * 1024},
                        max_retries=2,
                        timeout_s=30.0,
                    )
                    if r_status == 200:
                        target_path = alt_path

        if r_status != 200 or "content_b64" not in r_body:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            return False, current_cwd, dt_ms, None, None, "file_edit"

        text = base64.b64decode(r_body["content_b64"]).decode("utf-8", errors="replace")
        if kind == "str_replace":
            old_str = str(step.get("old_str") or "")
            new_str = str(step.get("new_str") or "")
            if old_str and old_str in text:
                updated = text.replace(old_str, new_str, 1)
            else:
                updated = text
        else:
            ins_line = max(0, int(step.get("insert_line") or 0))
            lines = text.splitlines(keepends=True)
            ins_text = str(step.get("new_str") or "")
            if ins_text and not ins_text.endswith("\n"):
                ins_text += "\n"
            lines.insert(min(ins_line, len(lines)), ins_text)
            updated = "".join(lines)

        w_status, _, w_hdrs, _ = await http.request_json(
            "POST",
            f"/v1/sandboxes/{sid}/files/write",
            json_body={
                "path": target_path,
                "content_b64": base64.b64encode(updated.encode("utf-8")).decode("ascii"),
                "create_dirs": True,
                "append": False,
            },
            timeout_s=30.0,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        ar_hdr = (w_hdrs.get("x-stratabox-auto-resumed") or r_hdrs.get("x-stratabox-auto-resumed") or "").strip().lower()
        auto_resumed = (
            True if ar_hdr in ("true", "1") else (False if ar_hdr in ("false", "0") else None)
        )
        return (w_status == 200), current_cwd, dt_ms, auto_resumed, None, "file_edit"

    return True, current_cwd, 0.0, None, None, "noop"


# ---------------------------------------------------------------------------
# Zero-Wake Frozen-Container `/workspace/patch.diff` (`SYS_openat2`) Verification
# ---------------------------------------------------------------------------
async def run_frozen_openat2_verification(
    http: StrataBoxReplayHttp,
    sandbox_workdirs: list[tuple[str, str]],
    *,
    idle_auto_pause_ms: int,
    concurrency: int = 64,
) -> dict[str, Any]:
    """Verify host-direct `SYS_openat2` reads on `Paused` containers with 0 unfreezes."""
    if not sandbox_workdirs:
        return {"tested_count": 0}

    sem = asyncio.Semaphore(concurrency)
    prep_ok: list[str] = []

    async def _write_diff(sid: str, workdir: str) -> None:
        cmd = (
            f"mkdir -p /workspace && "
            f"(git -C {shlex.quote(workdir)} diff > /workspace/patch.diff 2>/dev/null || true) && "
            f"echo '# stratabox-frozen-probe' >> /workspace/patch.diff"
        )
        async with sem:
            st, body, _, _ = await http.request_json(
                "POST",
                f"/v1/sandboxes/{sid}/exec",
                json_body={"cmd": cmd, "timeout_ms": 20000},
                timeout_s=30.0,
            )
            if st == 200 and body.get("exit_code") == 0:
                prep_ok.append(sid)

    await asyncio.gather(*[_write_diff(sid, wd) for sid, wd in sandbox_workdirs])

    # Wait for `idle_auto_pause_ms` sweep (250 ms tick) to freeze containers naturally,
    # then explicitly pause any remaining so 100% are verified in `PAUSED` state.
    if idle_auto_pause_ms > 0:
        await asyncio.sleep((idle_auto_pause_ms / 1000.0) + 1.25)

    auto_paused_naturally = 0
    explicit_pause_lats: list[float] = []
    reclaimed_bytes_total = 0
    verified_paused_sids: list[str] = []

    async def _ensure_paused(sid: str) -> None:
        nonlocal auto_paused_naturally, reclaimed_bytes_total
        async with sem:
            st, info, _, _ = await http.request_json("GET", f"/v1/sandboxes/{sid}")
            state_str = str(info.get("state") or "").upper()
            if st == 200 and state_str == "PAUSED":
                auto_paused_naturally += 1
                verified_paused_sids.append(sid)
                return
            pst, pbody, _, pdt = await http.request_json(
                "POST", f"/v1/sandboxes/{sid}/pause", json_body={}
            )
            if pst == 200:
                explicit_pause_lats.append(pdt)
                reclaimed_bytes_total += int(pbody.get("reclaimed_bytes") or 0)
                verified_paused_sids.append(sid)

    await asyncio.gather(*[_ensure_paused(sid) for sid in prep_ok])

    frozen_read_lats: list[float] = []
    frozen_diff_list_lats: list[float] = []
    zero_wake_file_read_ok = 0
    zero_wake_diff_files_ok = 0
    still_paused_after_reads = 0
    total_patch_bytes_read = 0
    wake_exec_lats: list[float] = []

    async def _probe_frozen(sid: str) -> None:
        nonlocal zero_wake_file_read_ok, zero_wake_diff_files_ok, still_paused_after_reads, total_patch_bytes_read
        async with sem:
            # 1. Read `/workspace/patch.diff` via `SYS_openat2` while container is frozen
            rst, rbody, rhdrs, rdt = await http.request_json(
                "POST",
                f"/v1/sandboxes/{sid}/files/read",
                json_body={"path": "/workspace/patch.diff"},
            )
            if rst == 200 and "content_b64" in rbody:
                frozen_read_lats.append(rdt)
                raw_diff = base64.b64decode(rbody["content_b64"])
                total_patch_bytes_read += len(raw_diff)
                if rhdrs.get("x-stratabox-auto-resumed", "").strip().lower() == "false":
                    zero_wake_file_read_ok += 1

            # 2. Scan OverlayFS `upperdir` modified files via `/diff_files` while frozen
            dst, dbody, dhdrs, ddt = await http.request_json(
                "GET",
                f"/v1/sandboxes/{sid}/diff_files",
            )
            if dst == 200 and isinstance(dbody.get("files"), list):
                frozen_diff_list_lats.append(ddt)
                if dhdrs.get("x-stratabox-auto-resumed", "").strip().lower() == "false":
                    zero_wake_diff_files_ok += 1

            # 3. Confirm container remains `Paused` (`0` unfreezes, `0` swap page-ins).
            gst, ginfo, _, _ = await http.request_json("GET", f"/v1/sandboxes/{sid}")
            if gst == 200 and str(ginfo.get("state") or "").upper() == "PAUSED":
                still_paused_after_reads += 1

            # 4. Trigger transparent auto-resume via `exec` and record `auto_resume_ms`
            wst, wbody, whdrs, wdt = await http.request_json(
                "POST",
                f"/v1/sandboxes/{sid}/exec",
                json_body={"cmd": "test -s /workspace/patch.diff", "timeout_ms": 20000},
            )
            if wst == 200 and wbody.get("exit_code") == 0:
                ams = wbody.get("auto_resume_ms")
                if ams is None and whdrs.get("x-stratabox-auto-resume-ms"):
                    try:
                        ams = float(whdrs["x-stratabox-auto-resume-ms"])
                    except Exception:
                        ams = None
                wake_exec_lats.append(float(ams) if ams is not None else wdt)

    await asyncio.gather(*[_probe_frozen(sid) for sid in verified_paused_sids])

    return {
        "tested_count": len(verified_paused_sids),
        "auto_paused_naturally_via_idle_timer": auto_paused_naturally,
        "explicit_pause_ms": summarize_lat(explicit_pause_lats),
        "explicit_pause_reclaimed_bytes": reclaimed_bytes_total,
        "zero_wake_file_read_header_false_count": zero_wake_file_read_ok,
        "zero_wake_diff_files_header_false_count": zero_wake_diff_files_ok,
        "post_read_still_paused_count": still_paused_after_reads,
        "total_patch_diff_bytes_read": total_patch_bytes_read,
        "frozen_openat2_file_read_ms": summarize_lat(frozen_read_lats),
        "frozen_openat2_diff_files_ms": summarize_lat(frozen_diff_list_lats),
        "transparent_auto_resume_ms": summarize_lat(wake_exec_lats),
    }


# ---------------------------------------------------------------------------
# Mode 1: Synchronized Online-RL Wave Runner (`think_time_s > idle_auto_pause_ms`)
# ---------------------------------------------------------------------------
async def run_mode1_wave(
    http: StrataBoxReplayHttp,
    phase_name: str,
    trajectories: list[dict[str, Any]],
    *,
    wave_size: int,
    max_turns: int,
    think_time_s: float,
    idle_auto_pause_ms: int,
    memory_limit_mb: int,
    rpc_concurrency: int,
    step_timeout_s: int,
    prom_url: str,
    run_frozen_probe_sample: int = 0,
) -> dict[str, Any]:
    """Provision `wave_size` live SWE containers simultaneously, step through multi-turn RL
    generations separated by `think_time_s` (triggering `idle_auto_pause_ms` freezes + ~2ms wakes),
    optionally run zero-wake `SYS_openat2` frozen diff verification, and tear down cleanly.
    """
    log(
        f"--- [{phase_name}] Starting Mode 1 wave: wave_size={wave_size}, max_turns={max_turns}, "
        f"think={think_time_s}s, idle_auto_pause_ms={idle_auto_pause_ms}, mem={memory_limit_mb}MiB ---"
    )
    pre_prom = snapshot_prom_node_state(prom_url)
    nfsd_before = read_nfsd_io_bytes()
    t_phase_start = time.perf_counter()

    sem = asyncio.Semaphore(rpc_concurrency)
    active_slots: list[dict[str, Any]] = []
    created_sids_all: list[str] = []
    create_lats: list[float] = []
    init_lats: list[float] = []
    exec_lats: list[float] = []
    edit_lats: list[float] = []
    auto_resume_lats: list[float] = []
    auto_resumed_turn_count = 0
    create_statuses: Counter[str] = Counter()
    edge_counts: Counter[str] = Counter()
    total_steps_ok = 0
    total_steps_failed = 0

    try:
        # Phase A: Burst-create `wave_size` live stateful SWE containers
        t_burst0 = time.perf_counter()

        async def _spawn_slot(slot_idx: int) -> None:
            traj = trajectories[slot_idx % len(trajectories)]
            payload: dict[str, Any] = {
                "backend": "container",
                "base_layer": traj["layer_id"],
                "container_image": traj["layer_id"],
                "workspace_layers": [],
                "toolkit_layers": [],
                "memory_limit_mb": memory_limit_mb,
                "cpu_cores_limit": 2,
                "qos_class": "BE",
                "ttl_running_stop": 3600,
                "ttl_max_lifetime": 7200,
                "apply_oci_config": True,
                "create_timeout_ms": 120000,
                "task_id": f"{phase_name}-s{slot_idx}",
            }
            if idle_auto_pause_ms > 0:
                payload["idle_auto_pause_ms"] = idle_auto_pause_ms

            async with sem:
                st, body, _, dt = await http.request_json(
                    "POST", "/v1/sandboxes", json_body=payload, timeout_s=135.0
                )
                create_statuses[str(st)] += 1
                sid = body.get("sandbox_id") if st in (200, 201) else None
                if not sid:
                    return
                created_sids_all.append(sid)
                create_lats.append(dt)
                edge_counts[str(body.get("edge_id") or "unknown")] += 1

                # Apply SWE-smith initial bug patch / workspace aliases
                t_init0 = time.perf_counter()
                init_patch = str(traj.get("init_patch") or "")
                if init_patch:
                    await http.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/files/write",
                        json_body={
                            "path": "/tmp/swesmith_init.patch",
                            "content_b64": base64.b64encode(init_patch.encode("utf-8")).decode("ascii"),
                            "create_dirs": True,
                            "append": False,
                        },
                        timeout_s=30.0,
                    )
                init_cmd = build_init_shell_cmd(traj, bool(init_patch))
                ist, _, _, _ = await http.request_json(
                    "POST",
                    f"/v1/sandboxes/{sid}/exec",
                    json_body={"cmd": init_cmd, "timeout_ms": 30000},
                    timeout_s=40.0,
                )
                if ist == 200:
                    init_lats.append((time.perf_counter() - t_init0) * 1000.0)
                active_slots.append(
                    {
                        "sid": sid,
                        "traj": traj,
                        "cwd": traj.get("workdir") or "/testbed",
                    }
                )

        await asyncio.gather(*[_spawn_slot(i) for i in range(wave_size)])
        burst_wall_s = time.perf_counter() - t_burst0
        create_rate_s = round(len(active_slots) / burst_wall_s, 2) if burst_wall_s > 0 else 0.0
        log(
            f"  [{phase_name}] Created {len(active_slots)}/{wave_size} live SWE containers in "
            f"{burst_wall_s:.2f}s ({create_rate_s}/s, skew={skew_ratio(dict(edge_counts))}x)"
        )

        # Phase B: Multi-turn RL rollout waves with `think_time_s` LLM generation pauses
        for turn_idx in range(max_turns):
            eligible = [
                slot for slot in active_slots if turn_idx < len(slot["traj"]["steps"])
            ]
            if not eligible:
                break

            if turn_idx > 0 and think_time_s > 0:
                await asyncio.sleep(think_time_s)

            async def _step_slot(slot: dict[str, Any]) -> None:
                nonlocal auto_resumed_turn_count, total_steps_ok, total_steps_failed
                step = slot["traj"]["steps"][turn_idx]
                async with sem:
                    ok, next_cwd, dt_ms, auto_resumed, ar_ms, op_kind = await execute_swe_step(
                        http,
                        slot["sid"],
                        step,
                        slot["cwd"],
                        step_timeout_s,
                    )
                    slot["cwd"] = next_cwd
                    if ok:
                        total_steps_ok += 1
                        if op_kind == "exec" and dt_ms > 0:
                            exec_lats.append(dt_ms)
                        elif op_kind == "file_edit" and dt_ms > 0:
                            edit_lats.append(dt_ms)
                        if auto_resumed is True:
                            auto_resumed_turn_count += 1
                        if ar_ms is not None and ar_ms > 0:
                            auto_resume_lats.append(ar_ms)
                    else:
                        total_steps_failed += 1

            await asyncio.gather(*[_step_slot(s) for s in eligible])
            log(
                f"  [{phase_name}] Turn {turn_idx + 1}/{max_turns}: active={len(eligible)}, "
                f"cum_steps_ok={total_steps_ok}, cum_auto_resumes={auto_resumed_turn_count}"
            )

        # Phase C: Optional `SYS_openat2` zero-wake frozen `/workspace/patch.diff` verification
        frozen_probe_report = None
        if run_frozen_probe_sample > 0 and active_slots:
            sample_slots = active_slots[: min(run_frozen_probe_sample, len(active_slots))]
            log(
                f"  [{phase_name}] Running zero-wake `SYS_openat2` frozen diff probe on {len(sample_slots)} containers..."
            )
            frozen_probe_report = await run_frozen_openat2_verification(
                http,
                [(s["sid"], s["cwd"]) for s in sample_slots],
                idle_auto_pause_ms=idle_auto_pause_ms,
                concurrency=min(64, rpc_concurrency),
            )
            log(
                f"  [{phase_name}] Frozen probe: zero_wake_file={frozen_probe_report.get('zero_wake_file_read_header_false_count')}/"
                f"{frozen_probe_report.get('tested_count')}, still_paused={frozen_probe_report.get('post_read_still_paused_count')}"
            )

        active_wall_s = time.perf_counter() - t_phase_start
        prom_window = collect_prom_window(active_wall_s, prom_url)
        post_prom = snapshot_prom_node_state(prom_url)
        nfsd_after = read_nfsd_io_bytes()
    finally:
        del_lats = await http.force_delete_many(created_sids_all, concurrency=min(192, rpc_concurrency))

    total_wall_s = round(time.perf_counter() - t_phase_start, 2)
    prom_nfs_delta = max(
        0.0,
        post_prom["edge_nfs_or_net_read_bytes_total"] - pre_prom["edge_nfs_or_net_read_bytes_total"],
    )
    return {
        "phase": phase_name,
        "mode": "Mode 1 (Online-RL Pacing)",
        "requested_wave_size": wave_size,
        "created_count": len(active_slots),
        "think_time_s": think_time_s,
        "idle_auto_pause_ms": idle_auto_pause_ms,
        "memory_limit_mb": memory_limit_mb,
        "max_turns_configured": max_turns,
        "burst_create_wall_s": round(burst_wall_s, 2),
        "burst_create_rate_per_s": create_rate_s,
        "total_wall_s": total_wall_s,
        "steps_succeeded": total_steps_ok,
        "steps_failed": total_steps_failed,
        "auto_resumed_turns_count": auto_resumed_turn_count,
        "create_ms": summarize_lat(create_lats),
        "init_workspace_ms": summarize_lat(init_lats),
        "exec_turn_ms": summarize_lat(exec_lats),
        "file_edit_ms": summarize_lat(edit_lats),
        "auto_resume_ms": summarize_lat(auto_resume_lats),
        "delete_ms": summarize_lat(del_lats),
        "create_statuses": dict(create_statuses),
        "edge_distribution": dict(sorted(edge_counts.items())),
        "edge_skew": skew_ratio(dict(edge_counts)),
        "ram_efficiency": compute_edge_ram_delta(pre_prom, prom_window, len(active_slots)),
        "prometheus_window": prom_window,
        "frozen_openat2_verification": frozen_probe_report,
        "_nfsd_before": nfsd_before,
        "_nfsd_after": nfsd_after,
        "_prom_nfs_delta_bytes": prom_nfs_delta,
    }


# ---------------------------------------------------------------------------
# Mode 2: Zero-Think-Time Continuous Worker Pool (`think_time_s = 0.0`)
# ---------------------------------------------------------------------------
async def run_mode2_continuous_replay(
    http: StrataBoxReplayHttp,
    phase_name: str,
    trajectories: list[dict[str, Any]],
    *,
    concurrency: int,
    max_turns: int,
    memory_limit_mb: int,
    step_timeout_s: int,
    prom_url: str,
) -> dict[str, Any]:
    """Replay trajectories back-to-back with `0s` think time at bounded Edge-vCPU concurrency."""
    log(
        f"--- [{phase_name}] Starting Mode 2 zero-think-time replay: trajectories={len(trajectories)}, "
        f"concurrency={concurrency}, max_turns={max_turns}, mem={memory_limit_mb}MiB ---"
    )
    pre_prom = snapshot_prom_node_state(prom_url)
    nfsd_before = read_nfsd_io_bytes()
    retries_before = http.retries_503
    t_start = time.perf_counter()

    queue: asyncio.Queue[tuple[int, dict[str, Any]]] = asyncio.Queue()
    for idx, traj in enumerate(trajectories):
        queue.put_nowait((idx, traj))

    live_sids: set[str] = set()
    peak_live = 0
    trajs_completed = 0
    trajs_failed = 0
    steps_ok = 0
    steps_failed = 0
    create_lats: list[float] = []
    exec_lats: list[float] = []
    edit_lats: list[float] = []
    delete_lats: list[float] = []
    traj_wall_s: list[float] = []
    edge_counts: Counter[str] = Counter()
    auto_resumed_count = 0

    async def _worker(worker_id: int) -> None:
        nonlocal peak_live, trajs_completed, trajs_failed, steps_ok, steps_failed, auto_resumed_count
        while True:
            try:
                idx, traj = queue.get_nowait()
            except asyncio.QueueEmpty:
                return

            t_traj0 = time.perf_counter()
            sid: str | None = None
            try:
                payload: dict[str, Any] = {
                    "backend": "container",
                    "base_layer": traj["layer_id"],
                    "container_image": traj["layer_id"],
                    "workspace_layers": [],
                    "toolkit_layers": [],
                    "memory_limit_mb": memory_limit_mb,
                    "cpu_cores_limit": 2,
                    "qos_class": "BE",
                    "ttl_running_stop": 1800,
                    "ttl_max_lifetime": 3600,
                    "apply_oci_config": True,
                    "create_timeout_ms": 120000,
                    "task_id": f"{phase_name}-w{worker_id}-t{idx}",
                }
                st, body, _, c_dt = await http.request_json(
                    "POST", "/v1/sandboxes", json_body=payload, max_retries=6, timeout_s=135.0
                )
                sid = body.get("sandbox_id") if st in (200, 201) else None
                if not sid:
                    trajs_failed += 1
                    continue

                live_sids.add(sid)
                if len(live_sids) > peak_live:
                    peak_live = len(live_sids)
                create_lats.append(c_dt)
                edge_counts[str(body.get("edge_id") or "unknown")] += 1

                init_patch = str(traj.get("init_patch") or "")
                if init_patch:
                    await http.request_json(
                        "POST",
                        f"/v1/sandboxes/{sid}/files/write",
                        json_body={
                            "path": "/tmp/swesmith_init.patch",
                            "content_b64": base64.b64encode(init_patch.encode("utf-8")).decode("ascii"),
                            "create_dirs": True,
                            "append": False,
                        },
                        timeout_s=30.0,
                    )
                init_cmd = build_init_shell_cmd(traj, bool(init_patch))
                await http.request_json(
                    "POST",
                    f"/v1/sandboxes/{sid}/exec",
                    json_body={"cmd": init_cmd, "timeout_ms": 30000},
                    timeout_s=40.0,
                )

                cwd = traj.get("workdir") or "/testbed"
                for step in traj["steps"][:max_turns]:
                    ok, cwd, dt_ms, auto_resumed, _, op_kind = await execute_swe_step(
                        http, sid, step, cwd, step_timeout_s
                    )
                    if ok:
                        steps_ok += 1
                        if op_kind == "exec" and dt_ms > 0:
                            exec_lats.append(dt_ms)
                        elif op_kind == "file_edit" and dt_ms > 0:
                            edit_lats.append(dt_ms)
                        if auto_resumed is True:
                            auto_resumed_count += 1
                    else:
                        steps_failed += 1

                trajs_completed += 1
                traj_wall_s.append((time.perf_counter() - t_traj0) * 1000.0 / 1000.0)
                if trajs_completed % 25 == 0 or trajs_completed == len(trajectories):
                    elapsed = time.perf_counter() - t_start
                    log(
                        f"  [{phase_name}] Progress: {trajs_completed}/{len(trajectories)} trajs "
                        f"({steps_ok} steps ok, {steps_ok / max(0.1, elapsed):.1f} steps/s)"
                    )
            finally:
                if sid:
                    live_sids.discard(sid)
                    dst, _, _, d_dt = await http.request_json(
                        "DELETE", f"/v1/sandboxes/{sid}", max_retries=3, timeout_s=45.0
                    )
                    if dst in (200, 204, 404):
                        delete_lats.append(d_dt)
                queue.task_done()

    try:
        num_workers = max(1, min(concurrency, len(trajectories)))
        await asyncio.gather(*[_worker(w) for w in range(num_workers)])
        wall_s = time.perf_counter() - t_start
        prom_window = collect_prom_window(wall_s, prom_url)
        post_prom = snapshot_prom_node_state(prom_url)
        nfsd_after = read_nfsd_io_bytes()
    finally:
        if live_sids:
            await http.force_delete_many(list(live_sids))
            live_sids.clear()

    prom_nfs_delta = max(
        0.0,
        post_prom["edge_nfs_or_net_read_bytes_total"] - pre_prom["edge_nfs_or_net_read_bytes_total"],
    )
    return {
        "phase": phase_name,
        "mode": "Mode 2 (Zero-Think-Time Max-Throughput)",
        "concurrency": concurrency,
        "think_time_s": 0.0,
        "idle_auto_pause_ms": 0,
        "memory_limit_mb": memory_limit_mb,
        "max_turns_configured": max_turns,
        "trajectories_total": len(trajectories),
        "trajectories_completed": trajs_completed,
        "trajectories_failed": trajs_failed,
        "peak_live_sandboxes": peak_live,
        "wall_s": round(wall_s, 2),
        "trajectories_per_min": round(60.0 * trajs_completed / max(0.01, wall_s), 2),
        "steps_succeeded": steps_ok,
        "steps_failed": steps_failed,
        "effective_step_qps": round(steps_ok / max(0.01, wall_s), 2),
        "auto_resumed_turns_count": auto_resumed_count,
        "admission_503_retries": http.retries_503 - retries_before,
        "trajectory_duration_s": summarize_lat(traj_wall_s),
        "create_ms": summarize_lat(create_lats),
        "exec_turn_ms": summarize_lat(exec_lats),
        "file_edit_ms": summarize_lat(edit_lats),
        "delete_ms": summarize_lat(delete_lats),
        "edge_distribution": dict(sorted(edge_counts.items())),
        "edge_skew": skew_ratio(dict(edge_counts)),
        "ram_efficiency": compute_edge_ram_delta(pre_prom, prom_window, peak_live),
        "prometheus_window": prom_window,
        "_nfsd_before": nfsd_before,
        "_nfsd_after": nfsd_after,
        "_prom_nfs_delta_bytes": prom_nfs_delta,
    }


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fp:
        for line in fp:
            s = line.strip()
            if s:
                rows.append(json.loads(s))
    return rows


def strip_internal_keys(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if not k.startswith("_")}


async def async_main(args: argparse.Namespace) -> int:
    manifest_path = args.data_dir / "track_b_manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Track B manifest not found at {manifest_path}; run `prep_track_b.py` first."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    b1_layers = manifest.get("track_b1", {}).get("layers") or []
    b2_layers = manifest.get("track_b2", {}).get("layers") or []
    b1_jsonl = Path(manifest.get("track_b1", {}).get("jsonl_path") or (args.data_dir / "track_b1_swesmith.jsonl"))
    b2_jsonl = Path(manifest.get("track_b2", {}).get("jsonl_path") or (args.data_dir / "track_b2_sparse_long.jsonl"))

    b1_trajs = load_jsonl(b1_jsonl) if (args.suites in ("all", "b1") and b1_jsonl.is_file()) else []
    b2_trajs = load_jsonl(b2_jsonl) if (args.suites in ("all", "b2") and b2_jsonl.is_file()) else []

    max_conns = max(512, args.mode1_rpc_concurrency + 128, args.mode2_concurrency * 2)
    results: dict[str, Any] = {
        "schema_version": 1,
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "control_url": args.control_url,
        "edge_urls": [u.strip() for u in args.edge_urls.split(",") if u.strip()],
        "prometheus_url": args.prometheus_url,
        "shared_3fs_dir": str(args.shared_3fs_dir),
        "dataset_manifest_summary": {
            "track_b1_trajectories": len(b1_trajs),
            "track_b1_unique_images": len(b1_layers),
            "track_b2_trajectories": len(b2_trajs),
            "track_b2_unique_images": len(b2_layers),
        },
        "track_b1_swesmith": {},
        "track_b2_sparse_long": {},
    }

    async with StrataBoxReplayHttp(args.control_url, args.token, max_connections=max_conns) as http:
        fleet_pre = await http.fetch_fleet()
        results["fleet_initial"] = fleet_pre

        # =====================================================================
        # Track B1: SWE-smith High-Fanout Page-Cache Sharing & Frozen Diff Read
        # =====================================================================
        if args.suites in ("all", "b1") and b1_trajs:
            for lmeta in b1_layers:
                for fname in lmeta.get("shared_erofs_files") or []:
                    drop_file_page_cache(args.shared_3fs_dir / fname)
            b1_nfsd_start = read_nfsd_io_bytes()
            b1_prom_start = snapshot_prom_node_state(args.prometheus_url)

            if args.modes in ("all", "mode1"):
                bursts = [int(x.strip()) for x in args.mode1_b1_bursts.split(",") if x.strip()]
                m1_waves: list[dict[str, Any]] = []
                for b_idx, wave_c in enumerate(bursts):
                    is_last = b_idx == len(bursts) - 1
                    wave_res = await run_mode1_wave(
                        http,
                        f"b1-swesmith-mode1-c{wave_c}",
                        b1_trajs,
                        wave_size=wave_c,
                        max_turns=args.mode1_b1_turns_per_burst,
                        think_time_s=args.mode1_think_time_s,
                        idle_auto_pause_ms=args.mode1_idle_auto_pause_ms,
                        memory_limit_mb=args.mode1_memory_limit_mb,
                        rpc_concurrency=args.mode1_rpc_concurrency,
                        step_timeout_s=args.step_timeout_s,
                        prom_url=args.prometheus_url,
                        run_frozen_probe_sample=(args.frozen_probe_count if is_last else 0),
                    )
                    m1_waves.append(strip_internal_keys(wave_res))
                results["track_b1_swesmith"]["mode1_online_rl_waves"] = m1_waves

            if args.modes in ("all", "mode2"):
                b1_m2_slice = b1_trajs[: args.mode2_b1_trajectories]
                m2_res = await run_mode2_continuous_replay(
                    http,
                    "b1-swesmith-mode2-max-tput",
                    b1_m2_slice,
                    concurrency=args.mode2_concurrency,
                    max_turns=args.mode2_b1_max_turns,
                    memory_limit_mb=args.mode2_memory_limit_mb,
                    step_timeout_s=args.step_timeout_s,
                    prom_url=args.prometheus_url,
                )
                results["track_b1_swesmith"]["mode2_max_throughput"] = strip_internal_keys(m2_res)

            b1_nfsd_end = read_nfsd_io_bytes()
            b1_prom_end = snapshot_prom_node_state(args.prometheus_url)
            results["track_b1_swesmith"]["sparse_erofs_telemetry"] = summarize_layers_sparse_residency(
                b1_layers,
                args.shared_3fs_dir,
                b1_nfsd_start,
                b1_nfsd_end,
                max(
                    0.0,
                    b1_prom_end["edge_nfs_or_net_read_bytes_total"]
                    - b1_prom_start["edge_nfs_or_net_read_bytes_total"],
                ),
            )

        # =====================================================================
        # Track B2: SWE-Gym + SWE-rebench Low-Fanout Sparse Paging & 64-Turn
        # =====================================================================
        if args.suites in ("all", "b2") and b2_trajs:
            # Drop `loadgen` page cache on Track B2 `.erofs` files so `mincore(2)` + `nfsd`
            # capture clean runtime-faulted 256 KiB sparse chunks.
            evicted_files = 0
            for lmeta in b2_layers:
                for fname in lmeta.get("shared_erofs_files") or []:
                    if drop_file_page_cache(args.shared_3fs_dir / fname):
                        evicted_files += 1
            log(f"[Track B2] Dropped local page cache on {evicted_files} B2 `.erofs` files before sparse-paging run.")

            b2_nfsd_start = read_nfsd_io_bytes()
            b2_prom_start = snapshot_prom_node_state(args.prometheus_url)

            if args.modes in ("all", "mode1"):
                m1_b2 = await run_mode1_wave(
                    http,
                    f"b2-swegym-rebench-mode1-c{args.mode1_b2_concurrency}",
                    b2_trajs,
                    wave_size=args.mode1_b2_concurrency,
                    max_turns=args.mode1_b2_max_turns,
                    think_time_s=args.mode1_think_time_s,
                    idle_auto_pause_ms=args.mode1_idle_auto_pause_ms,
                    memory_limit_mb=args.mode1_memory_limit_mb,
                    rpc_concurrency=args.mode1_rpc_concurrency,
                    step_timeout_s=args.step_timeout_s,
                    prom_url=args.prometheus_url,
                    run_frozen_probe_sample=min(32, args.mode1_b2_concurrency),
                )
                b2_nfsd_mid = read_nfsd_io_bytes()
                b2_prom_mid = snapshot_prom_node_state(args.prometheus_url)
                results["track_b2_sparse_long"]["mode1_online_rl"] = strip_internal_keys(m1_b2)
                results["track_b2_sparse_long"]["mode1_cold_sparse_erofs_telemetry"] = (
                    summarize_layers_sparse_residency(
                        b2_layers,
                        args.shared_3fs_dir,
                        b2_nfsd_start,
                        b2_nfsd_mid,
                        max(
                            0.0,
                            b2_prom_mid["edge_nfs_or_net_read_bytes_total"]
                            - b2_prom_start["edge_nfs_or_net_read_bytes_total"],
                        ),
                    )
                )

            if args.modes in ("all", "mode2"):
                b2_m2_slice = b2_trajs[: args.mode2_b2_trajectories]
                m2_b2 = await run_mode2_continuous_replay(
                    http,
                    "b2-swegym-rebench-mode2-long-horizon",
                    b2_m2_slice,
                    concurrency=min(args.mode2_concurrency, max(len(b2_m2_slice), 1)),
                    max_turns=args.mode2_b2_max_turns,
                    memory_limit_mb=args.mode2_memory_limit_mb,
                    step_timeout_s=args.step_timeout_s,
                    prom_url=args.prometheus_url,
                )
                results["track_b2_sparse_long"]["mode2_max_throughput"] = strip_internal_keys(m2_b2)

            b2_nfsd_end = read_nfsd_io_bytes()
            b2_prom_end = snapshot_prom_node_state(args.prometheus_url)
            results["track_b2_sparse_long"]["cumulative_sparse_erofs_telemetry"] = (
                summarize_layers_sparse_residency(
                    b2_layers,
                    args.shared_3fs_dir,
                    b2_nfsd_start,
                    b2_nfsd_end,
                    max(
                        0.0,
                        b2_prom_end["edge_nfs_or_net_read_bytes_total"]
                        - b2_prom_start["edge_nfs_or_net_read_bytes_total"],
                    ),
                )
            )

        # =====================================================================
        # Post-Run Leak Verification (`0` Leaked Sandboxes)
        # =====================================================================
        await asyncio.sleep(1.5)
        remaining = await http.list_sandboxes()
        if remaining:
            # Clean any stragglers from our `b1-` / `b2-` tasks and re-verify
            our_stragglers = [
                str(s.get("sandbox_id"))
                for s in remaining
                if str(s.get("task_id") or "").startswith(("b1-", "b2-")) and s.get("sandbox_id")
            ]
            if our_stragglers:
                await http.force_delete_many(our_stragglers)
                await asyncio.sleep(1.0)
                remaining = await http.list_sandboxes()

        fleet_post = await http.fetch_fleet()
        results["leak_verification"] = {
            "remaining_sandboxes_count": len(remaining),
            "zero_leaks_confirmed": len(remaining) == 0,
            "fleet_final": fleet_post,
        }

    results["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    log(
        f"Saved complete Track B results -> {args.output} "
        f"(zero_leaks={results['leak_verification']['zero_leaks_confirmed']})"
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Run StrataBox Track B (Multi-Turn SWE `Container` + `EROFS`) in Mode 1 & Mode 2."
    )
    p.add_argument(
        "--control-url",
        type=str,
        default=os.environ.get("STRATABOX_ENDPOINT", "http://127.0.0.1:18080"),
        help="StrataBox Control Plane URL (`http://<ctrl>:18080`).",
    )
    p.add_argument(
        "--edge-urls",
        type=str,
        default="",
        help="Optional comma-separated Edge URLs (`http://<edge0>:19001,...`).",
    )
    p.add_argument(
        "--prometheus-url",
        type=str,
        default="http://127.0.0.1:9090",
        help="Prometheus server URL on `loadgen`.",
    )
    p.add_argument(
        "--token",
        type=str,
        default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"),
        help="StrataBox IAM bearer token.",
    )
    p.add_argument(
        "--data-dir",
        type=Path,
        default=Path("/opt/stratabox-loadgen/hf-track-b"),
        help="Directory containing `track_b_manifest.json` and JSONL trajectories from `prep_track_b.py`.",
    )
    p.add_argument(
        "--shared-3fs-dir",
        type=Path,
        default=Path("/mnt/shared-3fs"),
        help="Shared NFSv4 / 3FS directory storing published `.erofs` layers.",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=Path("/tmp/results/track_b_results.json"),
        help="Output JSON report path.",
    )
    p.add_argument(
        "--suites",
        type=str,
        choices=["all", "b1", "b2"],
        default="all",
        help="Track B sub-suites to run (`all`, `b1`, or `b2`).",
    )
    p.add_argument(
        "--modes",
        type=str,
        choices=["all", "mode1", "mode2"],
        default="all",
        help="Replay pacing modes to run (`all`, `mode1`, or `mode2`).",
    )

    # Mode 1: Online-RL Pacing + Auto-Pause + Frozen `SYS_openat2` Diff Read
    p.add_argument(
        "--mode1-think-time-s",
        type=float,
        default=5.0,
        help="Simulated LLM generation think-time (seconds) between turns in Mode 1.",
    )
    p.add_argument(
        "--mode1-idle-auto-pause-ms",
        type=int,
        default=3500,
        help="Per-container `idle_auto_pause_ms` in Mode 1 (freezes during 5.0s think time).",
    )
    p.add_argument(
        "--mode1-memory-limit-mb",
        type=int,
        default=1024,
        help="Container `memory_limit_mb` in Mode 1.",
    )
    p.add_argument(
        "--mode1-rpc-concurrency",
        type=int,
        default=256,
        help="Max concurrent HTTP RPCs from `loadgen` during Mode 1 burst waves.",
    )
    p.add_argument(
        "--mode1-b1-bursts",
        type=str,
        default="256,1024",
        help="Comma-separated live container wave sizes for Track B1 Mode 1 (e.g. `256,1024`).",
    )
    p.add_argument(
        "--mode1-b1-turns-per-burst",
        type=int,
        default=6,
        help="Multi-turn SWE steps executed per container in each B1 Mode 1 density wave.",
    )
    p.add_argument(
        "--frozen-probe-count",
        type=int,
        default=128,
        help="Number of paused SWE containers probed via zero-wake `SYS_openat2` `/files/read` & `/diff_files`.",
    )
    p.add_argument(
        "--mode1-b2-concurrency",
        type=int,
        default=96,
        help="Concurrent live containers across Track B2 (`SWE-Gym` + `SWE-rebench`) in Mode 1.",
    )
    p.add_argument(
        "--mode1-b2-max-turns",
        type=int,
        default=18,
        help="Max turns per container in Track B2 Mode 1.",
    )

    # Mode 2: Zero-Think-Time Max-Throughput Continuous Replay
    p.add_argument(
        "--mode2-concurrency",
        type=int,
        default=160,
        help="Concurrent active containers in Mode 2 (bounded to ~1.0x cluster Edge vCPUs, e.g. 140-180).",
    )
    p.add_argument(
        "--mode2-memory-limit-mb",
        type=int,
        default=1024,
        help="Container `memory_limit_mb` in Mode 2.",
    )
    p.add_argument(
        "--mode2-b1-trajectories",
        type=int,
        default=320,
        help="Number of SWE-smith trajectories to replay back-to-back in Track B1 Mode 2.",
    )
    p.add_argument(
        "--mode2-b1-max-turns",
        type=int,
        default=36,
        help="Max turns executed per SWE-smith trajectory in Mode 2.",
    )
    p.add_argument(
        "--mode2-b2-trajectories",
        type=int,
        default=64,
        help="Number of SWE-Gym + SWE-rebench trajectories to replay in Track B2 Mode 2.",
    )
    p.add_argument(
        "--mode2-b2-max-turns",
        type=int,
        default=85,
        help="Max turns executed per Track B2 trajectory in Mode 2 (covers 50-85+ turn SWE-rebench traces).",
    )
    p.add_argument(
        "--step-timeout-s",
        type=int,
        default=15,
        help="Per-step `timeout` guard (seconds) around heavy `pytest`/build commands.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    return asyncio.run(async_main(args))


if __name__ == "__main__":
    raise SystemExit(main())
