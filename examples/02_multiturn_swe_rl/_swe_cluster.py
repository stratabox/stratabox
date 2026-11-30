"""Local StrataBox cluster lifecycle manager, binary discovery, and fsync WAL writer."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Self


def discover_stratabox_binary(name: str, env_var: str) -> Path:
    """Locate `stratabox-daemon` or `stratabox-agent` from env override, Cargo target, or PATH.

    For `stratabox-agent`, static `x86_64-unknown-linux-musl` builds take precedence over
    host-linked builds so the guest agent runs inside musl or minimal rootfs images.
    """
    override = os.environ.get(env_var)
    if override:
        p = Path(override).expanduser().resolve()
        if p.is_file():
            return p
        raise FileNotFoundError(f"{env_var}={override!r} does not point to an existing file")

    repo_root = Path(__file__).resolve().parents[2]
    target_roots: list[Path] = []
    if env_target := os.environ.get("CARGO_TARGET_DIR"):
        target_roots.append(Path(env_target).expanduser())
    target_roots.append(repo_root / "target")

    candidates: list[Path] = []
    if name == "stratabox-agent":
        for root in target_roots:
            for profile in ("release", "debug"):
                candidates.append(root / "x86_64-unknown-linux-musl" / profile / name)
    for root in target_roots:
        for profile in ("release", "debug"):
            candidates.append(root / profile / name)

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()

    on_path = shutil.which(name)
    if on_path:
        return Path(on_path).resolve()

    build_hint = (
        "  CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release "
        "--target x86_64-unknown-linux-musl -p stratabox-agent"
        if name == "stratabox-agent"
        else "  cargo build --locked --release -p stratabox-daemon"
    )
    raise FileNotFoundError(
        f"Could not find `{name}` in `{repo_root / 'target'}`, `PATH`, or `${env_var}`.\n"
        "Build it first with:\n"
        f"{build_hint}\n"
        "Or pass `--endpoint http://127.0.0.1:18080` to connect to a running cluster."
    )


class LocalStrataBoxCluster:
    """Context manager for an ephemeral `stratabox-daemon cluster` or external endpoint."""

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        root_token: str = "stratabox-root-token",
        edges: int = 2,
        include_tight: bool = True,
        poll_interval_ms: int = 200,
    ) -> None:
        self.external_endpoint: str | None = endpoint or os.environ.get("STRATABOX_ENDPOINT")
        self.root_token: str = root_token
        self.edges: int = int(edges)
        self.include_tight: bool = bool(include_tight)
        self.poll_interval_ms: int = int(poll_interval_ms)

        self.endpoint: str = self.external_endpoint or ""
        self.manifest: dict[str, Any] = {}
        self._proc: subprocess.Popen[bytes] | None = None
        self._work_dir: Path | None = None

    def start(self) -> str:
        if self.external_endpoint:
            self.endpoint = self.external_endpoint.rstrip("/")
            return self.endpoint

        daemon_bin = discover_stratabox_binary("stratabox-daemon", "STRATABOX_DAEMON_BIN")
        agent_bin = discover_stratabox_binary("stratabox-agent", "STRATABOX_AGENT_BIN")

        work_dir = Path(tempfile.mkdtemp(prefix="stratabox-swe-rl-cluster-"))
        self._work_dir = work_dir
        ready_file = work_dir / "cluster.ready.json"
        log_path = work_dir / "cluster.log"

        cmd = [
            str(daemon_bin),
            "cluster",
            "--listen",
            "127.0.0.1:0",
            "--edges",
            str(self.edges),
            "--root-token",
            self.root_token,
            "--poll-interval-ms",
            str(self.poll_interval_ms),
            "--work-dir",
            str(work_dir / "runtime"),
            "--agent-bin",
            str(agent_bin),
            "--ready-file",
            str(ready_file),
        ]
        if self.include_tight:
            cmd.append("--include-tight-edge")

        with open(log_path, "wb") as log_f:
            self._proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if ready_file.is_file():
                try:
                    self.manifest = json.loads(ready_file.read_text(encoding="utf-8"))
                    self.endpoint = str(self.manifest["endpoint"]).rstrip("/")
                    return self.endpoint
                except (ValueError, KeyError):
                    pass
            if self._proc.poll() is not None:
                log_txt = log_path.read_text(encoding="utf-8", errors="replace")
                rc = self._proc.returncode
                self.stop()
                raise RuntimeError(f"stratabox-daemon exited early (code={rc}):\n{log_txt}")
            time.sleep(0.05)

        log_txt = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        self.stop()
        raise RuntimeError(f"Timed out waiting for stratabox-daemon ready file:\n{log_txt}")

    def stop(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=15.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
            except ProcessLookupError:
                pass

        work_dir = self._work_dir
        self._work_dir = None
        if work_dir is not None and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.stop()

    async def __aenter__(self) -> Self:
        await asyncio.to_thread(self.start)
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await asyncio.to_thread(self.stop)


class TrajectoryWAL:
    """Write-ahead log (`fsync` per batch) for rollout trajectories and step metrics."""

    def __init__(self, traj_path: Path, metrics_path: Path) -> None:
        self.traj_path = Path(traj_path)
        self.metrics_path = Path(metrics_path)
        self.traj_path.parent.mkdir(parents=True, exist_ok=True)
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        self._traj_f = open(self.traj_path, "w", encoding="utf-8")  # noqa: SIM115
        self._metrics_f = open(self.metrics_path, "w", encoding="utf-8")  # noqa: SIM115
        self.total_saved = 0

    def append_trajectories(self, records: Sequence[dict[str, Any]]) -> None:
        for rec in records:
            self.total_saved += 1
            row = {"traj_seq": self.total_saved, **rec}
            self._traj_f.write(json.dumps(row, ensure_ascii=False) + "\n")
        self._traj_f.flush()
        os.fsync(self._traj_f.fileno())

    def append_step_metric(self, metric: dict[str, Any]) -> None:
        self._metrics_f.write(json.dumps(metric, ensure_ascii=False) + "\n")
        self._metrics_f.flush()
        os.fsync(self._metrics_f.fileno())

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


def create_empty_telemetry() -> dict[str, Any]:
    """Create a fresh telemetry accumulator dict for `StrataBoxSweEnv.rollout_group`."""
    return {
        "create_latencies_ms": [],
        "fncall_latencies_ms": [],
        "fncall_warm_hits": 0,
        "edge_placements": {},
        "auto_pause_hits": 0,
        "status_counts": {},
    }
