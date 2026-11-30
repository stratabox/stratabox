"""Shared cluster harness and process utilities for StrataBox multi-edge E2E tests."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import AsyncIterator

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
SIBLING_SDK_SRC = REPO_ROOT.parent / "stratabox-sdk-python"
if SIBLING_SDK_SRC.is_dir() and str(SIBLING_SDK_SRC) not in sys.path:
    sys.path.append(str(SIBLING_SDK_SRC))


def locate_binary(name: str) -> Path:
    short = name.removeprefix("stratabox-").upper().replace("-", "_")
    for env_key in (f"STRATABOX_{short}_BIN", f"STRATABOX_{name.upper().replace('-', '_')}_BIN"):
        if env_val := os.environ.get(env_key):
            p = Path(env_val)
            if p.is_file():
                return p

    candidates: list[Path] = []
    if env_target := os.environ.get("CARGO_TARGET_DIR"):
        tpath = Path(env_target)
        if name == "stratabox-agent":
            candidates.append(tpath / "x86_64-unknown-linux-musl" / "release" / name)
        candidates.extend([tpath / "release" / name, tpath / "debug" / name])

    if name == "stratabox-agent":
        candidates.append(REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / name)
    candidates.extend(
        [
            REPO_ROOT / "target" / "release" / name,
            REPO_ROOT / "target" / "debug" / name,
            Path(f"/tmp/stratabox-target-daemon/release/{name}"),
            Path(f"/tmp/stratabox-target-daemon/debug/{name}"),
            Path(f"/tmp/stratabox-verify-cluster/release/{name}"),
            Path(f"/tmp/stratabox-verify-cluster/debug/{name}"),
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand

    target_dir = os.environ.get("CARGO_TARGET_DIR", "/tmp/stratabox-target-daemon")
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = target_dir
    env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    subprocess.run(
        ["cargo", "build", "--locked", "-p", "stratabox-agent", "-p", "stratabox-daemon"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )
    built = Path(target_dir) / "debug" / name
    assert built.is_file(), f"failed locating built binary {built}"
    return built


class MockRegistryServer:
    """TCP banner listener bound to `0.0.0.0:0` for verifying per-netns egress firewall rules."""

    def __init__(self, banner: bytes) -> None:
        self._banner = banner
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", 0))
        self._sock.listen(64)
        self.port: int = int(self._sock.getsockname()[1])
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            try:
                conn.sendall(self._banner)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def wait_ready_json(path: Path, proc: subprocess.Popen[bytes], timeout_s: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                pass
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(f"daemon process exited early with code {rc} waiting for {path}")
        time.sleep(0.03)
    raise TimeoutError(f"timed out after {timeout_s}s waiting for ready file {path}")


def terminate_proc(proc: subprocess.Popen[bytes] | None, timeout_s: float = 15.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def cleanup_orphan_stratabox_cgroups(cgroups: set[Path]) -> None:
    """Reap residual cgroup v2 directories left behind after an intentional `SIGKILL` test."""
    for cg in sorted(cgroups, key=lambda p: len(str(p)), reverse=True):
        if not cg.exists():
            continue
        for child in sorted(cg.glob("*"), key=lambda p: len(str(p)), reverse=True):
            if child.is_dir():
                try:
                    (child / "cgroup.freeze").write_text("0\n", encoding="utf-8")
                except OSError:
                    pass
                try:
                    (child / "cgroup.kill").write_text("1\n", encoding="utf-8")
                except OSError:
                    pass
                for _ in range(25):
                    try:
                        child.rmdir()
                        break
                    except OSError:
                        time.sleep(0.01)
        try:
            (cg / "cgroup.kill").write_text("1\n", encoding="utf-8")
        except OSError:
            pass
        for _ in range(25):
            try:
                cg.rmdir()
                break
            except OSError:
                time.sleep(0.01)


@dataclass
class LiveClusterHarness:
    endpoint: str
    listen_addr: str
    root_token: str
    work_dir: Path
    shared_3fs_dir: Path
    edge_endpoints: dict[str, str]
    pypi_port: int
    npm_port: int
    daemon_bin: Path
    agent_bin: Path
    control_proc: subprocess.Popen[bytes]
    edge_procs: list[subprocess.Popen[bytes]]

    def restart_control_plane_process(self) -> None:
        """Terminate `stratabox-daemon control` and start a fresh stateless instance on `listen_addr`."""
        terminate_proc(self.control_proc)
        ready_path = self.work_dir / "control_restarted_ready.json"
        if ready_path.exists():
            ready_path.unlink()

        cmd = [
            str(self.daemon_bin),
            "control",
            "--listen",
            self.listen_addr,
            "--root-token",
            self.root_token,
            "--poll-interval-ms",
            "300",
            "--ready-file",
            str(ready_path),
        ]
        for ep in self.edge_endpoints.values():
            cmd.extend(["--seed-edge", ep])

        with open(self.work_dir / "control_restarted.log", "ab") as log_f:
            new_proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
        info = wait_ready_json(ready_path, new_proc)
        assert info["endpoint"] == self.endpoint
        self.control_proc = new_proc


@asynccontextmanager
async def stale_control_with_full_tight_edge(
    cluster_harness: LiveClusterHarness,
    tag: str,
) -> AsyncIterator[str]:
    """Start a secondary control plane whose initial snapshot sees `edge-tight` empty, then fill `edge-tight`.

    Guarantees that initial placement attempts route to `edge-tight` and exercise node-local `503`
    admission rejection and server-side failover onto `edge-01` / `edge-02`.
    """
    tight_ep = cluster_harness.edge_endpoints["edge-tight"]
    e1_ep = cluster_harness.edge_endpoints["edge-01"]
    e2_ep = cluster_harness.edge_endpoints["edge-02"]

    stale_ctrl_proc: subprocess.Popen[bytes] | None = None
    occ_ids: list[tuple[str, str]] = []
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=20.0) as raw_http:
            for ep in (e1_ep, e2_ep):
                r = await raw_http.post(
                    f"{ep}/v1/edge/sandboxes",
                    json={
                        "backend": "container",
                        "base_layer": "base:default",
                        "memory_limit_mb": 256,
                        "cpu_cores_limit": 1,
                    },
                )
                r.raise_for_status()
                occ_ids.append((ep, r.json()["sandbox_id"]))

        stale_ready = cluster_harness.work_dir / f"control_{tag}.ready.json"
        if stale_ready.exists():
            stale_ready.unlink()
        stale_cmd = [
            str(cluster_harness.daemon_bin),
            "control",
            "--listen",
            "127.0.0.1:0",
            "--root-token",
            cluster_harness.root_token,
            "--poll-interval-ms",
            "15000",
            "--placement-k",
            "3",
            "--ready-file",
            str(stale_ready),
        ]
        for ep in cluster_harness.edge_endpoints.values():
            stale_cmd.extend(["--seed-edge", ep])

        with open(cluster_harness.work_dir / f"control_{tag}.log", "wb") as stale_log:
            stale_ctrl_proc = subprocess.Popen(stale_cmd, stdout=stale_log, stderr=subprocess.STDOUT)
        stale_info = wait_ready_json(stale_ready, stale_ctrl_proc)

        async with httpx.AsyncClient(trust_env=False, timeout=20.0) as raw_http:
            occ_resp = await raw_http.post(
                f"{tight_ep}/v1/edge/sandboxes",
                json={
                    "backend": "container",
                    "base_layer": "base:default",
                    "memory_limit_mb": 256,
                    "cpu_cores_limit": 1,
                },
            )
            occ_resp.raise_for_status()
            occ_ids.append((tight_ep, occ_resp.json()["sandbox_id"]))

        yield str(stale_info["endpoint"])
    finally:
        terminate_proc(stale_ctrl_proc)
        async with httpx.AsyncClient(trust_env=False, timeout=20.0) as raw_http:
            for ep, sid in occ_ids:
                await raw_http.delete(f"{ep}/v1/edge/sandboxes/{sid}")
