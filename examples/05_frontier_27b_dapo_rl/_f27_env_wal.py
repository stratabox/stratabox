"""Shared cluster/WAL loader and 3-turn telemetry aggregators for Frontier 27B."""

from __future__ import annotations

import asyncio
import importlib.util
import inspect
import json
import math
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import ModuleType
from typing import Any

from stratabox import TransportTimeoutError

from frontier_tasks import BACKEND_ORDER, BackendName

_THIS_DIR = Path(__file__).resolve().parent
_SHARED_ROUTER_PATH = _THIS_DIR.parent / "03_heterogeneous_4backend_rl" / "router_env.py"
_SHARED_ROUTER_NAME = "_stratabox_ex03_shared_router"


def _load_shared_router_module() -> ModuleType:
    existing = sys.modules.get(_SHARED_ROUTER_NAME)
    if existing is not None:
        return existing
    if not _SHARED_ROUTER_PATH.is_file():
        raise FileNotFoundError(
            f"Shared router module not found at {_SHARED_ROUTER_PATH}. "
            "Ensure `examples/03_heterogeneous_4backend_rl/router_env.py` exists in this checkout."
        )
    spec = importlib.util.spec_from_file_location(_SHARED_ROUTER_NAME, _SHARED_ROUTER_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create import spec for {_SHARED_ROUTER_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[_SHARED_ROUTER_NAME] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(_SHARED_ROUTER_NAME, None)
        raise
    return mod


_shared_router = _load_shared_router_module()
TrajectoryWAL = _shared_router.TrajectoryWAL
open_stratabox_client = _shared_router.open_stratabox_client
DEFAULT_BOOT_CONCURRENCY = _shared_router.DEFAULT_BOOT_CONCURRENCY

PolicyGenerateFn = Callable[..., dict[str, Any] | Awaitable[dict[str, Any]]]


def _avg(xs: list[float]) -> float:
    return round(sum(xs) / len(xs), 2) if xs else 0.0


def _p95(xs: list[float]) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    pos = 0.95 * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = min(len(s) - 1, lo + 1)
    frac = pos - lo
    return round(float(s[lo] * (1.0 - frac) + s[hi] * frac), 2)


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, (TransportTimeoutError, TimeoutError, asyncio.TimeoutError)):
        return True
    msg = f"{type(exc).__name__}: {exc}".lower()
    return any(tok in msg for tok in ("timeout", "timed out", "deadline exceeded"))


def extract_verify_payload(stdout: str, marker: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        if marker in line:
            tail = line.split(marker, 1)[1].strip()
            try:
                return json.loads(tail)
            except json.JSONDecodeError:
                continue
    return None


async def _invoke_policy(policy_fn: PolicyGenerateFn, *args: Any, **kwargs: Any) -> dict[str, Any]:
    res = policy_fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return await res
    return res


def create_empty_3turn_telemetry() -> dict[BackendName, dict[str, Any]]:
    return {
        b: {
            "sandboxes_created": 0,
            "trajectories": 0,
            "create_ms": [],
            "turn1_exec_ms": [],
            "selftest_ms": [],
            "verify_ms": [],
            "stop_ms": [],
            "pregate_calls": 0,
            "pregate_warm_hits": 0,
            "pregate_rejects": 0,
            "pregate_ms": [],
            "auto_pause_hits": 0,
            "auto_resume_hits": 0,
            "auto_resume_ms": [],
            "reclaimed_bytes": 0,
            "isolation_ok": 0,
            "isolation_checks": 0,
            "timeouts": 0,
            "sandbox_errors": 0,
            "edge_placements": {},
            "status_counts": {},
            "truncated_final": 0,
            "self_debug_triggered": 0,
            "self_debug_recovered": 0,
        }
        for b in BACKEND_ORDER
    }


def summarize_3turn_telemetry(
    raw: dict[BackendName, dict[str, Any]],
) -> dict[BackendName, dict[str, Any]]:
    out: dict[BackendName, dict[str, Any]] = {}
    for b in BACKEND_ORDER:
        t = raw[b]
        out[b] = {
            "sandboxes_created": t["sandboxes_created"],
            "trajectories": t["trajectories"],
            "avg_create_ms": _avg(t["create_ms"]),
            "p95_create_ms": _p95(t["create_ms"]),
            "avg_t1_exec_ms": _avg(t["turn1_exec_ms"]),
            "avg_selftest_ms": _avg(t["selftest_ms"]),
            "avg_verify_ms": _avg(t["verify_ms"]),
            "avg_stop_ms": _avg(t["stop_ms"]),
            "pregate_calls": t["pregate_calls"],
            "pregate_warm_hits": t["pregate_warm_hits"],
            "pregate_rejects": t["pregate_rejects"],
            "avg_pregate_ms": _avg(t["pregate_ms"]),
            "auto_pause_hits": t["auto_pause_hits"],
            "auto_resume_hits": t["auto_resume_hits"],
            "avg_auto_resume_ms": _avg(t["auto_resume_ms"]),
            "reclaimed_mb": round(t["reclaimed_bytes"] / (1024 * 1024), 2),
            "isolation_ok": t["isolation_ok"],
            "isolation_checks": t["isolation_checks"],
            "timeouts": t["timeouts"],
            "sandbox_errors": t["sandbox_errors"],
            "edge_placements": dict(t["edge_placements"]),
            "status_counts": dict(t["status_counts"]),
            "truncated_final": t["truncated_final"],
            "self_debug_triggered": t["self_debug_triggered"],
            "self_debug_recovered": t["self_debug_recovered"],
        }
    return out


def summarize_multi_eval(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize per-rollout Avg@K and per-task Pass@K across evaluation trajectories."""
    by_task: dict[str, list[dict[str, Any]]] = {}
    for e in entries:
        by_task.setdefault(e["task"].task_id, []).append(e)

    n_tasks = len(by_task)
    pass_at_k_cnt = sum(1 for subs in by_task.values() if any(x["info"]["all_passed"] for x in subs))
    avg_solve_pct = round(sum(1 for e in entries if e["info"]["all_passed"]) / max(1, len(entries)) * 100.0, 1)
    avg_pass_pct = round(sum(e["info"]["pass_ratio"] for e in entries) / max(1, len(entries)) * 100.0, 1)
    mean_reward = round(sum(e["reward"] for e in entries) / max(1, len(entries)), 4)

    per_tier: dict[str, dict[str, Any]] = {}
    for b in BACKEND_ORDER:
        b_entries = [e for e in entries if e["task"].backend == b]
        b_tasks = {e["task"].task_id for e in b_entries}
        if not b_entries:
            continue
        b_pass_k = sum(1 for tid in b_tasks if any(x["info"]["all_passed"] for x in by_task[tid]))
        per_tier[b] = {
            "avg_solve_pct": round(sum(1 for e in b_entries if e["info"]["all_passed"]) / len(b_entries) * 100.0, 1),
            "pass_at_k_solved": b_pass_k,
            "total_tasks": len(b_tasks),
            "avg_pass_pct": round(sum(e["info"]["pass_ratio"] for e in b_entries) / len(b_entries) * 100.0, 1),
        }

    per_task: dict[str, dict[str, Any]] = {}
    for tid, subs in by_task.items():
        per_task[tid] = {
            "backend": subs[0]["task"].backend,
            "k": len(subs),
            "solved_n": sum(1 for x in subs if x["info"]["all_passed"]),
            "avg_solve_pct": round(sum(1 for x in subs if x["info"]["all_passed"]) / len(subs) * 100.0, 1),
            "pass_at_k": any(x["info"]["all_passed"] for x in subs),
            "avg_pass_pct": round(sum(x["info"]["pass_ratio"] for x in subs) / len(subs) * 100.0, 1),
            "self_debug_recovered": sum(1 for x in subs if x["info"]["self_debug_recovered"]),
            "truncated": sum(1 for x in subs if x["info"]["truncated_final"]),
        }

    return {
        "total_tasks": n_tasks,
        "total_rollouts": len(entries),
        "avg_solve_pct": avg_solve_pct,
        "pass_at_k_count": pass_at_k_cnt,
        "pass_at_k_pct": round(pass_at_k_cnt / max(1, n_tasks) * 100.0, 1),
        "avg_pass_pct": avg_pass_pct,
        "mean_reward": mean_reward,
        "truncated_final": sum(1 for e in entries if e["info"]["truncated_final"]),
        "self_debug_triggered": sum(1 for e in entries if e["info"]["self_debug_triggered"]),
        "self_debug_recovered": sum(1 for e in entries if e["info"]["self_debug_recovered"]),
        "per_tier": per_tier,
        "per_task": per_task,
    }
