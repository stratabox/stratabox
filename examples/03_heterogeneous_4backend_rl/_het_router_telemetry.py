"""Cluster client lifecycle, crash-safe trajectory WAL, and per-backend telemetry helpers."""

from __future__ import annotations

import asyncio
import json
import math
import os
import sys
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, Self

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

_REPO_ROOT = _THIS_DIR.parents[2]
try:
    import stratabox as _stratabox_probe  # noqa: F401
except ModuleNotFoundError:
    _sibling_sdk = _REPO_ROOT.parent / "stratabox-sdk-python"
    if _sibling_sdk.is_dir() and str(_sibling_sdk) not in sys.path:
        sys.path.insert(0, str(_sibling_sdk))

try:
    from stratabox import (
        DEFAULT_ROOT_TOKEN,
        StrataBoxClient,
        TransportTimeoutError,
        local_cluster,
    )
except ImportError as exc:
    raise ImportError(
        "The StrataBox Python SDK (`stratabox`) is required. Install it with:\n"
        '  pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"\n'
        "or from a sibling checkout:\n"
        "  pip install -e ../stratabox-sdk-python"
    ) from exc

from tasks import (  # noqa: E402
    BACKEND_ORDER,
    BACKEND_POLICIES,
    BackendName,
)

PolicyGenerateFn = Callable[..., dict[str, Any] | Awaitable[dict[str, Any]]]

# Per-backend boot concurrency bounds prevent host CPU/KVM saturation while keeping
# stateful sandboxes active across Turn 1, Turn 2, and verification.
DEFAULT_BOOT_CONCURRENCY: dict[BackendName, int] = {
    "fncall": 16,
    "container": 12,
    "microvm": 8,
    "fullvm": 6,
}


@asynccontextmanager
async def open_stratabox_client(
    *,
    endpoint: str | None = None,
    token: str | None = None,
    edges: int = 3,
    poll_interval_ms: int = 100,
    max_retries: int = 5,
) -> AsyncIterator[tuple[StrataBoxClient, str]]:
    """Connect to an existing cluster or launch an ephemeral `stratabox.local_cluster()`."""
    resolved_endpoint = (endpoint or os.environ.get("STRATABOX_ENDPOINT") or "").strip()
    if resolved_endpoint:
        resolved_token = token if token is not None else os.environ.get("STRATABOX_TOKEN")
        if endpoint is None and token is None:
            async with StrataBoxClient(max_retries=max_retries) as client:
                yield client, resolved_endpoint.rstrip("/")
        else:
            async with StrataBoxClient(
                endpoint=resolved_endpoint,
                token=resolved_token,
                max_retries=max_retries,
            ) as client:
                yield client, resolved_endpoint.rstrip("/")
        return

    cluster_token = token or os.environ.get("STRATABOX_TOKEN") or DEFAULT_ROOT_TOKEN
    prev_ep = os.environ.get("STRATABOX_ENDPOINT")
    prev_tok = os.environ.get("STRATABOX_TOKEN")

    async with local_cluster(
        edges=max(1, int(edges)),
        root_token=cluster_token,
        extra_args=("--poll-interval-ms", str(int(poll_interval_ms))),
    ) as cluster:
        os.environ["STRATABOX_ENDPOINT"] = cluster.endpoint
        os.environ["STRATABOX_TOKEN"] = cluster.token
        try:
            async with StrataBoxClient(max_retries=max_retries) as client:
                yield client, cluster.endpoint
        finally:
            if prev_ep is None:
                os.environ.pop("STRATABOX_ENDPOINT", None)
            else:
                os.environ["STRATABOX_ENDPOINT"] = prev_ep
            if prev_tok is None:
                os.environ.pop("STRATABOX_TOKEN", None)
            else:
                os.environ["STRATABOX_TOKEN"] = prev_tok


class TrajectoryWAL:
    """Write-ahead log (`fsync` per flush) for RL trajectories and wave metrics."""

    def __init__(self, traj_path: Path, metrics_path: Path, *, append: bool = False) -> None:
        self.traj_path = Path(traj_path)
        self.metrics_path = Path(metrics_path)
        self.traj_path.parent.mkdir(parents=True, exist_ok=True)
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        existing = 0
        if append and self.traj_path.is_file():
            existing = sum(
                1 for ln in self.traj_path.read_text(encoding="utf-8").splitlines() if ln.strip()
            )
        mode = "a" if append else "w"
        self._traj_f = open(self.traj_path, mode, encoding="utf-8")  # noqa: SIM115
        self._metrics_f = open(self.metrics_path, mode, encoding="utf-8")  # noqa: SIM115
        self.total_saved = existing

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
        if not self._traj_f.closed:
            self._traj_f.close()
        if not self._metrics_f.closed:
            self._metrics_f.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


def create_empty_telemetry(backends: Sequence[BackendName] = BACKEND_ORDER) -> dict[str, Any]:
    """Create an empty per-backend telemetry accumulator dictionary."""
    return {
        b: {
            "sandboxes_created": 0,
            "trajectories": 0,
            "create_ms": [],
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
            "total_paused_ms": 0,
            "auto_resume_ms": [],
            "isolation_checks": 0,
            "isolation_ok": 0,
            "timeouts": 0,
            "sandbox_errors": 0,
            "edge_placements": {},
            "status_counts": {},
            "truncated_t1": 0,
            "truncated_final": 0,
            "fence_unclosed": 0,
            "no_patch": 0,
        }
        for b in backends
    }


def _avg(xs: Sequence[float]) -> float:
    return round(sum(xs) / len(xs), 2) if xs else 0.0


def _p95(xs: Sequence[float]) -> float:
    if not xs:
        return 0.0
    ordered = sorted(xs)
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


def summarize_backend_telemetry(
    raw: dict[str, Any],
    backends: Sequence[BackendName] | None = None,
) -> dict[str, Any]:
    """Summarize raw per-backend telemetry counters into JSON-serializable report stats."""
    active = tuple(backends) if backends is not None else tuple(raw.keys())
    out: dict[str, Any] = {}
    for b in active:
        if b not in raw:
            continue
        t = raw[b]
        pol = BACKEND_POLICIES[b]
        out[b] = {
            "tier": pol.tier,
            "domain": pol.domain,
            "qos_class": pol.qos_class,
            "sandboxes_created": t["sandboxes_created"],
            "trajectories": t["trajectories"],
            "avg_create_ms": _avg(t["create_ms"]),
            "p95_create_ms": _p95(t["create_ms"]),
            "avg_t1_exec_ms": _avg(t["turn1_exec_ms"]),
            "avg_verify_ms": _avg(t["verify_ms"]),
            "avg_stop_ms": _avg(t["stop_ms"]),
            "pregate_calls": t["pregate_calls"],
            "pregate_warm_hits": t["pregate_warm_hits"],
            "pregate_rejects": t["pregate_rejects"],
            "avg_pregate_ms": _avg(t["pregate_ms"]),
            "auto_pause_hits": t["auto_pause_hits"],
            "auto_resume_hits": t["auto_resume_hits"],
            "reclaimed_mb": round(t["reclaimed_bytes"] / (1024 * 1024), 2),
            "total_paused_ms": t["total_paused_ms"],
            "avg_auto_resume_ms": _avg(t["auto_resume_ms"]),
            "p95_auto_resume_ms": _p95(t["auto_resume_ms"]),
            "isolation_ok": t["isolation_ok"],
            "isolation_checks": t["isolation_checks"],
            "timeouts": t["timeouts"],
            "sandbox_errors": t["sandbox_errors"],
            "edge_placements": t["edge_placements"],
            "status_counts": t["status_counts"],
            "truncated_t1": t["truncated_t1"],
            "truncated_final": t["truncated_final"],
            "fence_unclosed": t["fence_unclosed"],
            "no_patch": t["no_patch"],
        }
    return out


def summarize_eval_entries(
    entries: Sequence[dict[str, Any]],
    backends: Sequence[BackendName] = BACKEND_ORDER,
) -> dict[str, Any]:
    """Summarize deterministic evaluation entries into per-tier and per-task scores."""
    solved = sum(1 for e in entries if e["info"]["all_passed"])
    pass_ratios = [float(e["info"]["pass_ratio"]) for e in entries]
    per_tier: dict[str, dict[str, Any]] = {}
    for b in backends:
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
