#!/usr/bin/env python3
"""StrataBox Official Quickstart — Synchronous SDK (`SyncStrataBoxClient`) Tutorial.

Demonstrates the zero-async-boilerplate synchronous `stratabox` API:
  1. Plain synchronous usage: `SyncStrataBoxClient`, `SyncSandbox`, `FnCall`, `write_files`,
     `list_modified_files()`, and explicit `pause()` + transparent auto-resume.
  2. Batch synchronous orchestration: `SyncSandboxGroup` (`count=G`, `pause_all()`,
     `resume_all()`, and automatic `stop_all()` on `with` exit).
  3. Event-loop-safe execution: invoking `SyncStrataBoxClient`, `SyncSandbox`, and
     `SyncSandboxGroup` directly inside an already-running `asyncio` event loop —
     the exact pattern needed in Jupyter Notebooks, Hugging Face TRL reward functions,
     and OpenRLHF training hooks where `asyncio.run()` would fail with `RuntimeError`.

Self-contained by default: if `--endpoint` / `STRATABOX_ENDPOINT` is not provided,
automatically starts an ephemeral local `stratabox-daemon cluster` and tears it down cleanly.
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Iterator

# Allow running directly from a monorepo checkout when a sibling `stratabox-sdk-python` repo exists.
REPO_ROOT = Path(__file__).resolve().parents[2]
try:
    import stratabox as _stratabox_probe  # noqa: F401
except ModuleNotFoundError:
    _sibling_sdk = REPO_ROOT.parent / "stratabox-sdk-python"
    if _sibling_sdk.is_dir() and str(_sibling_sdk) not in sys.path:
        sys.path.insert(0, str(_sibling_sdk))

from stratabox import (  # noqa: E402
    BackendKind,
    DEFAULT_ROOT_TOKEN,
    FileChangeKind,
    QoSClass,
    SandboxState,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
    SyncSandbox,
    SyncSandboxGroup,
    SyncStrataBoxClient,
)


def _locate_binary(name: str) -> Path | None:
    """Discover a StrataBox binary via env var, repo `target/`, or `PATH`."""
    short = name.removeprefix("stratabox-").upper().replace("-", "_")
    for env_key in (f"STRATABOX_{short}_BIN", f"STRATABOX_{name.upper().replace('-', '_')}_BIN"):
        env_val = os.environ.get(env_key)
        if env_val:
            p = Path(env_val).expanduser()
            if p.is_file():
                return p

    candidates: list[Path] = []
    if env_target := os.environ.get("CARGO_TARGET_DIR"):
        tpath = Path(env_target).expanduser()
        if name == "stratabox-agent":
            candidates.append(tpath / "x86_64-unknown-linux-musl" / "release" / name)
        candidates.extend([tpath / "release" / name, tpath / "debug" / name])

    if name == "stratabox-agent":
        candidates.append(REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / name)
    candidates.extend(
        [
            REPO_ROOT / "target" / "release" / name,
            REPO_ROOT / "target" / "debug" / name,
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand

    if found := shutil.which(name):
        return Path(found)
    return None


@contextmanager
def stratabox_cluster_session(
    endpoint: str | None,
    token: str,
    *,
    edges: int = 2,
) -> Iterator[tuple[str, str]]:
    """Connect to an existing cluster or launch a temporary local `stratabox-daemon cluster`."""
    if endpoint:
        print(f"[cluster] Connecting to existing StrataBox cluster at {endpoint}")
        yield endpoint.rstrip("/"), token
        return

    daemon_bin = _locate_binary("stratabox-daemon")
    if daemon_bin is None:
        raise FileNotFoundError(
            "Could not find `stratabox-daemon` in `target/release/`, `PATH`, or `STRATABOX_DAEMON_BIN`.\n"
            "Build it first with: cargo build --locked --release -p stratabox-agent -p stratabox-daemon\n"
            "Or connect to a running cluster via `--endpoint http://127.0.0.1:18080`."
        )
    agent_bin = _locate_binary("stratabox-agent")

    with tempfile.TemporaryDirectory(prefix="stratabox-quickstart-sync-") as tmp:
        tmp_path = Path(tmp)
        ready_file = tmp_path / "cluster_ready.json"
        log_path = tmp_path / "cluster.log"

        cmd = [
            str(daemon_bin),
            "cluster",
            "--listen",
            "127.0.0.1:0",
            "--edges",
            str(max(1, edges)),
            "--root-token",
            token,
            "--poll-interval-ms",
            "250",
            "--ready-file",
            str(ready_file),
        ]
        if agent_bin is not None:
            cmd.extend(["--agent-bin", str(agent_bin)])

        print(f"[cluster] Launching ephemeral local cluster via {daemon_bin.name} ({edges} edges)...")
        with open(log_path, "wb") as log_f:
            proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)

        try:
            deadline = time.monotonic() + 45.0
            manifest: dict | None = None
            while time.monotonic() < deadline:
                if ready_file.is_file():
                    try:
                        manifest = json.loads(ready_file.read_text(encoding="utf-8"))
                        break
                    except ValueError:
                        pass
                rc = proc.poll()
                if rc is not None:
                    logs = log_path.read_text(encoding="utf-8", errors="replace")
                    raise RuntimeError(
                        f"stratabox-daemon cluster exited early (code={rc}):\n{logs[-2000:]}"
                    )
                time.sleep(0.05)

            if manifest is None:
                logs = log_path.read_text(encoding="utf-8", errors="replace")
                raise TimeoutError(
                    f"Timed out waiting for local StrataBox cluster to become ready:\n{logs[-2000:]}"
                )

            resolved_endpoint = str(manifest["endpoint"])
            edge_ids = [e["edge_id"] for e in manifest.get("edges", [])]
            print(f"[cluster] Ready at {resolved_endpoint} (edges={edge_ids})")
            yield resolved_endpoint, token
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=15.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            print("[cluster] Ephemeral cluster stopped cleanly.")


def demo_plain_sync(endpoint: str, token: str, group_size: int) -> None:
    """Part 1 & 2: Plain synchronous script workflow with `SyncSandbox` & `SyncSandboxGroup`."""
    print("\n=== 1. Plain Synchronous `SyncStrataBoxClient` & `SyncSandbox` ===")
    with SyncStrataBoxClient(endpoint=endpoint, token=token) as client:
        # 1a. Stateless FnCall synchronously
        fn = client.run_fncall(
            StrataBoxFnCallArgs(
                language="python",
                code="print(sum(i * i for i in range(10)))",
                use_warm_python=True,
            )
        )
        assert fn.ok and fn.stdout.strip() == "285"
        print(
            f"  FnCall -> stdout={fn.stdout.strip()!r}, warm_hit={fn.warm_hit}, "
            f"run={fn.run_duration_ms}ms"
        )

        # 1b. Single stateful `SyncSandbox`
        with client.run_sandbox(
            StrataBoxSandboxRunArgs(
                backend=BackendKind.CONTAINER,
                base_layer="base:default",
                memory_limit_mb=512,
                cpu_cores_limit=1,
                qos_class=QoSClass.LS,
            )
        ) as sbx:
            assert isinstance(sbx, SyncSandbox)
            bw = sbx.write_files(
                {
                    "/workspace/calc.py": "def add(a, b):\n    return a + b\n",
                    "/workspace/run.py": "from calc import add\nprint(add(19, 23))\n",
                }
            )
            assert bw.files_written == 2
            res = sbx.run_shell("python3 /workspace/run.py")
            assert res.ok and res.stdout.strip() == "42"
            print(f"  SyncSandbox {sbx.id} -> stdout={res.stdout.strip()!r}")

            text = sbx.read_text("/workspace/calc.py")
            assert "def add" in text

            diffs = sbx.list_modified_files()
            added_paths = [d.path for d in diffs if d.change == FileChangeKind.ADDED]
            print(f"  list_modified_files() added -> {added_paths}")
            assert "/workspace/calc.py" in added_paths

            paused = sbx.pause()
            print(
                f"  pause() -> state={paused.state.value}, "
                f"cgroup_reclaimed={paused.cgroup_reclaimed_bytes}B, "
                f"advised_vma={paused.advised_vma_bytes}B"
            )
            assert paused.state == SandboxState.PAUSED

            # Transparently wakes on the next synchronous command!
            resumed_out = sbx.run_shell("echo SYNC_AUTO_RESUMED")
            assert resumed_out.ok and resumed_out.stdout.strip() == "SYNC_AUTO_RESUMED"
            print(f"  auto-resume -> state={sbx.state.value}, stdout={resumed_out.stdout.strip()!r}")

        assert sbx.state == SandboxState.STOPPED

        # 2. Batch `SyncSandboxGroup` (ideal for GRPO rollout groups of size G)
        print(f"\n=== 2. Batch `SyncSandboxGroup` (count={group_size}) ===")
        with client.run_sandbox_group(
            StrataBoxSandboxRunArgs(
                backend=BackendKind.CONTAINER,
                base_layer="base:default",
                memory_limit_mb=256,
                cpu_cores_limit=1,
            ),
            count=group_size,
            concurrency=group_size,
        ) as group:
            assert isinstance(group, SyncSandboxGroup)
            assert len(group) == group_size

            for idx, item in enumerate(group):
                r = item.run_shell(f"echo worker_{idx}_on_$(hostname)")
                assert r.ok, r.stderr
                print(f"  group[{idx}] ({item.edge_id}): {r.stdout.strip()}")

            paused_list = group.pause_all()
            assert all(p.state == SandboxState.PAUSED for p in paused_list)
            print(f"  pause_all() -> {[p.state.value for p in paused_list]}")

            resumed_list = group.resume_all()
            assert all(r.state == SandboxState.RUNNING for r in resumed_list)
            print(f"  resume_all() -> {[r.state.value for r in resumed_list]}")

        assert all(item.state == SandboxState.STOPPED for item in group)
        print("  exited `with` -> all group sandboxes stopped cleanly.")


def score_candidate_patches_sync(
    endpoint: str,
    token: str,
    candidate_bodies: list[str],
) -> list[float]:
    """Synchronous reward callback suitable for TRL `GRPOTrainer` or interactive notebooks.

    `SyncStrataBoxClient` isolates its async HTTP transport on a dedicated background thread,
    so this function executes safely both inside and outside an active `asyncio` event loop.
    """
    rewards: list[float] = []
    with SyncStrataBoxClient(endpoint=endpoint, token=token) as client:
        with client.run_sandbox_group(
            StrataBoxSandboxRunArgs(
                backend=BackendKind.CONTAINER,
                base_layer="base:default",
                memory_limit_mb=256,
                cpu_cores_limit=1,
            ),
            count=len(candidate_bodies),
            concurrency=len(candidate_bodies),
        ) as group:
            assert isinstance(group, SyncSandboxGroup)
            test_harness = (
                "from solution import clamp\n"
                "assert clamp(5, 0, 10) == 5\n"
                "assert clamp(-3, 0, 10) == 0\n"
                "assert clamp(42, 0, 10) == 10\n"
                "print('PASS')\n"
            )
            for sbx, code in zip(group, candidate_bodies):
                sbx.write_files(
                    {
                        "/workspace/solution.py": code,
                        "/workspace/test_solution.py": test_harness,
                    }
                )
                res = sbx.run_shell("python3 /workspace/test_solution.py", timeout=10.0)
                rewards.append(1.0 if (res.ok and "PASS" in res.stdout) else 0.0)
    return rewards


async def demo_inside_running_event_loop(endpoint: str, token: str) -> None:
    """Part 3: Prove `SyncStrataBoxClient` works safely inside a running `asyncio` loop."""
    print("\n=== 3. `SyncStrataBoxClient` Inside an Active `asyncio` Event Loop (Jupyter / TRL) ===")
    running_loop = asyncio.get_running_loop()
    assert running_loop.is_running()
    print(f"  active event loop detected: {running_loop!r}")

    candidates = [
        # Correct implementation -> reward 1.0
        "def clamp(x, lo, hi):\n    return max(lo, min(hi, x))\n",
        # Buggy implementation (forgets upper bound) -> reward 0.0
        "def clamp(x, lo, hi):\n    return max(lo, x)\n",
    ]

    # Direct synchronous call inside an `async def` without conflicting with the active event loop.
    rewards = score_candidate_patches_sync(endpoint, token, candidates)
    print(f"  TRL-style synchronous reward scores (inside running loop) -> {rewards}")
    assert rewards == [1.0, 0.0]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="StrataBox Synchronous Python SDK (`SyncStrataBoxClient`) Quickstart."
    )
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("STRATABOX_ENDPOINT"),
        help="Existing StrataBox control-plane URL (e.g. http://127.0.0.1:18080). "
        "If omitted, auto-launches an ephemeral local cluster.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("STRATABOX_TOKEN", DEFAULT_ROOT_TOKEN),
        help="Bearer token for StrataBox IAM authentication.",
    )
    parser.add_argument(
        "--group-size",
        type=int,
        default=3,
        help="Number of sandboxes in the `SyncSandboxGroup` demo (default: 3).",
    )
    parser.add_argument(
        "--edges",
        type=int,
        default=2,
        help="Number of local Edge nodes when auto-launching an ephemeral cluster (default: 2).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    with stratabox_cluster_session(args.endpoint, args.token, edges=args.edges) as (endpoint, token):
        demo_plain_sync(endpoint, token, group_size=max(1, args.group_size))
        asyncio.run(demo_inside_running_event_loop(endpoint, token))

    print("\nAll sync quickstart checks passed!")


if __name__ == "__main__":
    main()
