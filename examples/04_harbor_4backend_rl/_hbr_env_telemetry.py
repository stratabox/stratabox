"""Telemetry, write-ahead logging, and cluster helpers for Harbor 4-backend RL."""

from __future__ import annotations

import asyncio
import json
import math
import os
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import ExitStack, asynccontextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from harbor.models.trial.paths import TrialPaths
from stratabox import (
    DEFAULT_ROOT_TOKEN,
    TransportTimeoutError,
    local_cluster,
)

from harbor_tasks import BACKEND_ORDER, BackendName, parse_backends_arg

PolicyGenerateFn = Callable[..., dict[str, Any] | Awaitable[dict[str, Any]]]

DEFAULT_TURN1_MAX_TOKENS = 140
DEFAULT_CODE_MAX_TOKENS = 1024


def ensure_loopback_no_proxy() -> None:
    """Keep loopback traffic to local StrataBox clusters out of HTTP proxies."""
    existing = [
        item.strip() for item in os.environ.get("NO_PROXY", "").split(",") if item.strip()
    ]
    for host in ("127.0.0.1", "localhost"):
        if host not in existing:
            existing.append(host)
    os.environ["NO_PROXY"] = ",".join(existing)
    os.environ["no_proxy"] = os.environ["NO_PROXY"]


def _avg(values: Sequence[float]) -> float:
    return round(sum(values) / len(values), 2) if values else 0.0


def _p95(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    pos = 0.95 * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = min(len(ordered) - 1, lo + 1)
    frac = pos - lo
    return round(float(ordered[lo] * (1.0 - frac) + ordered[hi] * frac), 2)


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, (TransportTimeoutError, TimeoutError, asyncio.TimeoutError)):
        return True
    msg = f"{type(exc).__name__}: {exc}".lower()
    return any(tok in msg for tok in ("timeout", "timed out", "deadline exceeded"))


def _read_verifier_meta(trial_paths: TrialPaths) -> dict[str, Any]:
    meta_path = trial_paths.verifier_dir / "verifier_meta.json"
    if not meta_path.is_file():
        return {}
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


class TrajectoryWAL:
    """Write-ahead log (`fsync` per wave) for RL trajectories and wave metrics."""

    def __init__(self, traj_path: str | Path, metrics_path: str | Path) -> None:
        self.traj_path = Path(traj_path)
        self.metrics_path = Path(metrics_path)
        self.traj_path.parent.mkdir(parents=True, exist_ok=True)
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        self._stack = ExitStack()
        try:
            self._traj_f = self._stack.enter_context(
                self.traj_path.open("w", encoding="utf-8")
            )
            self._metrics_f = self._stack.enter_context(
                self.metrics_path.open("w", encoding="utf-8")
            )
        except BaseException:
            self._stack.close()
            raise
        self.total_saved = 0

    def append_trajectories(self, records: Sequence[dict[str, Any]]) -> None:
        for rec in records:
            self.total_saved += 1
            row = {"traj_seq": self.total_saved, **rec}
            self._traj_f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self._traj_f.flush()
        os.fsync(self._traj_f.fileno())

    def append_wave_metric(self, metric: dict[str, Any]) -> None:
        self._metrics_f.write(json.dumps(metric, ensure_ascii=False) + "\n")
        self._metrics_f.flush()
        os.fsync(self._metrics_f.fileno())

    append_step_metric = append_wave_metric

    def close(self) -> None:
        self._stack.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


@asynccontextmanager
async def open_stratabox_cluster(
    *,
    endpoint: str | None = None,
    token: str | None = None,
    edges: int = 3,
    poll_interval_ms: int = 100,
) -> AsyncIterator[tuple[str, str, bool]]:
    """Connect to an existing StrataBox cluster or boot an ephemeral one via `local_cluster()`.

    Yields `(resolved_endpoint, resolved_token, is_ephemeral)`.
    """
    resolved_endpoint = endpoint or os.environ.get("STRATABOX_ENDPOINT")
    resolved_token = token or os.environ.get("STRATABOX_TOKEN") or DEFAULT_ROOT_TOKEN

    if resolved_endpoint:
        yield resolved_endpoint.rstrip("/"), resolved_token, False
        return

    extra_args = ("--poll-interval-ms", str(max(10, int(poll_interval_ms))))
    async with local_cluster(
        edges=max(1, int(edges)),
        root_token=resolved_token,
        extra_args=extra_args,
    ) as cluster:
        yield cluster.endpoint.rstrip("/"), cluster.token, True


def create_empty_telemetry(backends: Sequence[BackendName] = BACKEND_ORDER) -> dict[str, Any]:
    """Initialize per-backend Harbor lifecycle and FnCall pre-gate telemetry."""
    selected = parse_backends_arg(backends)
    return {
        "per_backend": {
            b: {
                "sandboxes_created": 0,
                "trajectories": 0,
                "start_ms": [],
                "turn1_exec_ms": [],
                "verify_ms": [],
                "stop_ms": [],
                "pregate_calls": 0,
                "pregate_warm_hits": 0,
                "pregate_rejects": 0,
                "pregate_ms": [],
                "auto_pause_hits": 0,
                "auto_resume_hits": 0,
                "reclaimed_bytes": 0,
                "isolation_checks": 0,
                "isolation_ok": 0,
                "timeouts": 0,
                "sandbox_errors": 0,
                "edge_placements": {},
                "status_counts": {},
                "truncated_final": 0,
                "fence_unclosed": 0,
                "no_patch": 0,
            }
            for b in selected
        },
        "fncall_pregate": {
            "calls": 0,
            "warm_hits": 0,
            "passed": 0,
            "rejected": 0,
            "latencies_ms": [],
        },
    }


def summarize_telemetry(
    telemetry: dict[str, Any],
    backends: Sequence[BackendName] = BACKEND_ORDER,
) -> dict[str, Any]:
    """Aggregate per-backend latency, auto-pause reclamation, and FnCall pre-gate metrics."""
    selected = parse_backends_arg(backends)
    per_backend_summary: dict[str, Any] = {}
    for b in selected:
        bt = telemetry["per_backend"][b]
        per_backend_summary[b] = {
            "sandboxes_created": bt["sandboxes_created"],
            "trajectories": bt["trajectories"],
            "avg_start_ms": _avg(bt["start_ms"]),
            "p95_start_ms": _p95(bt["start_ms"]),
            "avg_t1_exec_ms": _avg(bt["turn1_exec_ms"]),
            "avg_verify_ms": _avg(bt["verify_ms"]),
            "avg_stop_ms": _avg(bt["stop_ms"]),
            "pregate_calls": bt["pregate_calls"],
            "pregate_warm_hits": bt["pregate_warm_hits"],
            "pregate_rejects": bt["pregate_rejects"],
            "avg_pregate_ms": _avg(bt["pregate_ms"]),
            "auto_pause_hits": bt["auto_pause_hits"],
            "auto_resume_hits": bt["auto_resume_hits"],
            "reclaimed_mb": round(bt["reclaimed_bytes"] / (1024 * 1024), 2),
            "isolation_ok": bt["isolation_ok"],
            "isolation_checks": bt["isolation_checks"],
            "timeouts": bt["timeouts"],
            "sandbox_errors": bt["sandbox_errors"],
            "edge_placements": bt["edge_placements"],
            "status_counts": bt["status_counts"],
            "truncated_final": bt["truncated_final"],
            "fence_unclosed": bt["fence_unclosed"],
            "no_patch": bt["no_patch"],
        }

    fg = telemetry["fncall_pregate"]
    return {
        "per_backend": per_backend_summary,
        "fncall_pregate": {
            "calls": fg["calls"],
            "warm_hits": fg["warm_hits"],
            "passed": fg["passed"],
            "rejected": fg["rejected"],
            "avg_ms": _avg(fg["latencies_ms"]),
        },
    }


def summarize_eval(
    entries: Sequence[dict[str, Any]],
    backends: Sequence[BackendName] = BACKEND_ORDER,
) -> dict[str, Any]:
    """Summarize greedy evaluation entries overall, per tier, and per task."""
    selected = parse_backends_arg(backends)
    solved = sum(1 for e in entries if e["info"]["all_passed"])
    pass_ratios = [float(e["info"]["pass_ratio"]) for e in entries]
    per_tier: dict[str, dict[str, Any]] = {}
    for b in selected:
        sub = [e for e in entries if e["task"].backend == b]
        if not sub:
            continue
        s_cnt = sum(1 for e in sub if e["info"]["all_passed"])
        per_tier[b] = {
            "solved": s_cnt,
            "total": len(sub),
            "solve_pct": round(s_cnt / len(sub) * 100.0, 1),
            "avg_pass_pct": round(
                sum(float(e["info"]["pass_ratio"]) for e in sub) / len(sub) * 100.0, 1
            ),
        }
    return {
        "solved_count": solved,
        "total_tasks": len(entries),
        "solve_pct": round(solved / max(1, len(entries)) * 100.0, 1),
        "avg_pass_pct": round(sum(pass_ratios) / max(1, len(pass_ratios)) * 100.0, 1),
        "truncated_final": sum(1 for e in entries if e["info"]["truncated_final"]),
        "fence_unclosed": sum(1 for e in entries if e["info"]["fence_unclosed"]),
        "no_patch": sum(1 for e in entries if e["info"]["verify_status"] == "no_patch"),
        "per_tier": per_tier,
        "per_task": {
            e["task"].task_id: {
                "backend": e["task"].backend,
                "solved": bool(e["info"]["all_passed"]),
                "pass_ratio": float(e["info"]["pass_ratio"]),
                "reward": float(e["info"]["reward"]),
                "status": str(e["info"]["verify_status"]),
                "gen_tokens": int(e["info"]["gen_tokens_final"]),
                "truncated": bool(e["info"]["truncated_final"]),
            }
            for e in entries
        },
    }
