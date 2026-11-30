#!/usr/bin/env python3
"""StrataBox Official Quickstart — Async SDK (`StrataBoxClient` + `local_cluster()`).

Demonstrates the full `stratabox` async workflow with zero daemon boilerplate:
  0. Zero-config `async with stratabox.local_cluster()` (or `--endpoint` / `STRATABOX_ENDPOINT`)
  1. Stateless `FnCall` warm Python worker pool (`< 5 ms` warm hits)
  2. Immutable EROFS layer lifecycle (`upload_layer`, `layer_exists`, `list_layers`, `delete_layer`)
  3. Unified `StrataBoxSandboxRunArgs` with direct `async with client.run_sandbox(...)`
     and optional `--microvm` flag switching `BackendKind.CONTAINER` -> `BackendKind.MICROVM`
  4. Batch file injection & upperdir auditing (`write_files`, `upload_tar`, `list_modified_files`)
  5. Automatic idle freeze (`idle_auto_pause_ms`) & transparent auto-resume on the next RPC
  6. Fleet visibility (`list_sandboxes`) & project-wide cleanup (`stop_project_sandboxes`)
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import AsyncIterator
import uuid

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
    LayerKind,
    Permission,
    ProjectQuotas,
    QoSClass,
    SandboxState,
    StrataBoxClient,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
    local_cluster,
)


@asynccontextmanager
async def open_client(
    endpoint: str | None,
    token: str,
    *,
    edges: int = 2,
) -> AsyncIterator[tuple[StrataBoxClient, str]]:
    """Connect to an existing cluster or launch an ephemeral one via `stratabox.local_cluster()`."""
    if endpoint:
        print(f"[cluster] Connecting to existing StrataBox cluster at {endpoint}")
        async with StrataBoxClient(endpoint=endpoint, token=token) as client:
            yield client, endpoint.rstrip("/")
        return

    print(f"[cluster] Launching ephemeral local cluster via stratabox.local_cluster(edges={edges})...")
    async with local_cluster(edges=max(1, edges), root_token=token) as cluster:
        print(f"[cluster] Ready at {cluster.endpoint}")
        async with cluster.client() as client:
            yield client, cluster.endpoint
    print("[cluster] Ephemeral cluster stopped cleanly.")


def _prepare_demo_directories(base_dir: Path) -> tuple[Path, Path]:
    """Create a sample workspace layer source directory and a tar patch bundle directory."""
    layer_src = base_dir / "workspace_layer_src"
    app_dir = layer_src / "workspace" / "demo_app"
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / "app.py").write_text(
        'def greet(name: str) -> str:\n    return f"Hello from EROFS workspace, {name}!"\n\n'
        'if __name__ == "__main__":\n    print(greet("StrataBox"))\n',
        encoding="utf-8",
    )
    (app_dir / "notes.txt").write_text("original immutable layer content\n", encoding="utf-8")
    check_sh = app_dir / "check.sh"
    check_sh.write_text("#!/bin/sh\necho LAYER_SCRIPT_OK\n", encoding="utf-8")
    os.chmod(check_sh, 0o755)

    patch_dir = base_dir / "local_patch_bundle"
    (patch_dir / "utils").mkdir(parents=True, exist_ok=True)
    (patch_dir / "README.txt").write_text("Uploaded in one RPC via upload_tar()\n", encoding="utf-8")
    (patch_dir / "utils" / "math_ops.py").write_text(
        "def square(x: int) -> int:\n    return x * x\n",
        encoding="utf-8",
    )
    return layer_src, patch_dir


async def run_quickstart(
    endpoint: str | None,
    token: str,
    *,
    edges: int,
    use_microvm: bool,
) -> None:
    run_tag = uuid.uuid4().hex[:8]
    layer_id = f"ws/quickstart-demo-{run_tag}:v1"
    backend = BackendKind.MICROVM if use_microvm else BackendKind.CONTAINER

    with tempfile.TemporaryDirectory(prefix="stratabox-qs-files-") as work_tmp:
        layer_src, patch_dir = _prepare_demo_directories(Path(work_tmp))

        async with open_client(endpoint, token, edges=edges) as (client, resolved_endpoint):
            health = await client.healthz()
            print(f"\n=== 0. Cluster Health ===\nhealthz={health}")

            # 1. Stateless FnCall Warm Python Pool
            print("\n=== 1. Stateless FnCall (Warm Python Pool) ===")
            for idx in (1, 2):
                fn = await client.run_fncall(
                    StrataBoxFnCallArgs(
                        language="python",
                        code=(
                            "import math\n"
                            f"print('call={idx}', 'factorial(10)=', math.factorial(10))\n"
                        ),
                        use_warm_python=True,
                    )
                )
                assert fn.ok, f"FnCall failed: {fn.stderr}"
                print(
                    f"  call #{idx}: stdout={fn.stdout.strip()!r} | "
                    f"warm_hit={fn.warm_hit} | run={fn.run_duration_ms}ms | edge={fn.edge_id}"
                )

            # 2. Immutable EROFS Layer Upload, Discovery & Listing
            print("\n=== 2. Immutable EROFS Layer Catalog & Upload ===")
            assert await client.layer_exists(layer_id) is False
            uploaded = await client.upload_layer(layer_id, layer_src, kind=LayerKind.WORKSPACE)
            print(
                f"  upload_layer -> id={uploaded.layer_id} kind={uploaded.kind.value} "
                f"size={uploaded.size_bytes}B sha256={uploaded.sha256[:12]}..."
            )
            assert await client.layer_exists(layer_id) is True

            matching_layers = await client.list_layers(
                kind=LayerKind.WORKSPACE,
                prefix=f"ws/quickstart-demo-{run_tag}",
            )
            print(f"  list_layers(prefix=...) -> {[l.layer_id for l in matching_layers]}")
            assert any(l.layer_id == layer_id for l in matching_layers)

            try:
                # 3. Unified Sandbox + Batch Files + Upperdir Diff
                print(
                    f"\n=== 3. Unified Sandbox ({backend.value}) — "
                    "Direct `async with`, Batch Files & Upperdir Diff ==="
                )
                run_args = StrataBoxSandboxRunArgs(
                    backend=backend,
                    base_layer="base:default",
                    workspace_layers=[layer_id],
                    memory_limit_mb=512,
                    cpu_cores_limit=1,
                    qos_class=QoSClass.LS,
                    idle_auto_pause_ms=1000,
                    task_id=f"quickstart-{run_tag}",
                )

                async with client.run_sandbox(run_args, timeout=45.0) as sbx:
                    print(
                        f"  started sandbox={sbx.id} backend={sbx.backend.value} "
                        f"edge={sbx.edge_id} state={sbx.state.value}"
                    )
                    assert sbx.backend == backend

                    mounted_out = await sbx.run_shell(
                        "python3 /workspace/demo_app/app.py && /workspace/demo_app/check.sh"
                    )
                    assert mounted_out.ok, mounted_out.stderr
                    print(f"  mounted layer output: {mounted_out.stdout.strip().splitlines()}")

                    bw = await sbx.write_files(
                        {
                            "/workspace/scratch/hello.py": "print('written via write_files')\n",
                            "/workspace/scratch/nested/meta.json": '{"demo": true}\n',
                            "/workspace/demo_app/notes.txt": "patched in OverlayFS upperdir\n",
                        }
                    )
                    assert bw.files_written == 3

                    ut = await sbx.upload_tar(patch_dir, "/workspace/uploaded_bundle")
                    assert ut.files_written >= 2

                    del_res = await sbx.delete_file("/workspace/demo_app/check.sh")
                    assert del_res.deleted is True

                    verify_exec = await sbx.run_shell(
                        "python3 /workspace/scratch/hello.py && "
                        "python3 -c 'import sys; sys.path.insert(0, \"/workspace/uploaded_bundle\"); "
                        "from utils.math_ops import square; print(\"square(9)=\", square(9))'"
                    )
                    assert verify_exec.ok, verify_exec.stderr
                    print(f"  batch+tar exec output: {verify_exec.stdout.strip().splitlines()}")

                    diffs = await sbx.list_modified_files()
                    by_path = {entry.path: entry for entry in diffs}
                    print(f"  list_modified_files() -> {len(diffs)} upperdir entries")
                    if backend == BackendKind.CONTAINER:
                        assert by_path["/workspace/scratch/hello.py"].change == FileChangeKind.ADDED
                        assert (
                            by_path["/workspace/uploaded_bundle/utils/math_ops.py"].change
                            == FileChangeKind.ADDED
                        )
                        assert by_path["/workspace/demo_app/notes.txt"].change == FileChangeKind.MODIFIED
                        assert by_path["/workspace/demo_app/check.sh"].change == FileChangeKind.DELETED

                    # 4. Automatic Idle Freeze (`idle_auto_pause_ms`) & Transparent Wake
                    print("\n=== 4. Automatic Idle Freeze (`idle_auto_pause_ms`) & Transparent Wake ===")
                    seed = await sbx.run_shell(
                        "printf 'PERSISTED_ACROSS_AUTO_PAUSE' > /tmp/idle_marker.txt && "
                        "cat /tmp/idle_marker.txt"
                    )
                    assert seed.ok and seed.stdout.strip() == "PERSISTED_ACROSS_AUTO_PAUSE"

                    t_wait_start = time.monotonic()
                    await asyncio.sleep(1.5)
                    while time.monotonic() - t_wait_start < 6.0:
                        if (await sbx.refresh()).state == SandboxState.PAUSED:
                            break
                        await asyncio.sleep(0.25)
                    assert sbx.state == SandboxState.PAUSED

                    t_wake = time.monotonic()
                    woke = await sbx.run_shell(
                        "cat /tmp/idle_marker.txt && echo ' :: AUTO_RESUMED_OK'"
                    )
                    wake_ms = (time.monotonic() - t_wake) * 1000.0
                    assert woke.ok and "PERSISTED_ACROSS_AUTO_PAUSE" in woke.stdout
                    assert (await sbx.refresh()).state == SandboxState.RUNNING
                    print(f"  transparent wake in {wake_ms:.1f}ms -> {woke.stdout.strip()!r}")

                assert sbx.state == SandboxState.STOPPED

                # 5. Fleet Listing & Project-Wide Cleanup
                print("\n=== 5. Fleet Listing (`list_sandboxes`) & `stop_project_sandboxes` ===")
                subproject_id = f"proj-qs-{run_tag}"
                subproj = await client.create_project(
                    name=f"Quickstart Demo {run_tag}",
                    project_id=subproject_id,
                    quotas=ProjectQuotas(
                        max_sandboxes_total=4,
                        max_cpu_cores=4,
                        max_memory_mb=2048,
                        max_sandboxes_per_backend={
                            BackendKind.CONTAINER: 4,
                            BackendKind.MICROVM: 4,
                        },
                    ),
                    permissions=[Permission.CREATE, Permission.DELETE, Permission.PAUSE],
                    issue_initial_token=True,
                )
                assert subproj.initial_token is not None

                try:
                    async with StrataBoxClient(
                        endpoint=resolved_endpoint,
                        token=subproj.initial_token,
                    ) as proj_client:
                        s1 = await proj_client.run_sandbox(
                            StrataBoxSandboxRunArgs(
                                backend=BackendKind.CONTAINER,
                                base_layer="base:default",
                                memory_limit_mb=256,
                                cpu_cores_limit=1,
                                task_id="orphaned-worker-1",
                            )
                        )
                        s2 = await proj_client.run_sandbox(
                            StrataBoxSandboxRunArgs(
                                backend=BackendKind.CONTAINER,
                                base_layer="base:default",
                                memory_limit_mb=256,
                                cpu_cores_limit=1,
                                task_id="orphaned-worker-2",
                            )
                        )

                        active = await client.list_sandboxes(project_id=subproject_id)
                        assert {info.sandbox_id for info in active} == {s1.id, s2.id}

                        stopped = await client.stop_project_sandboxes(subproject_id)
                        assert set(stopped.stopped_ids) == {s1.id, s2.id}
                        assert stopped.failed == {}
                        assert await client.list_sandboxes(project_id=subproject_id) == []
                        print(f"  cleaned up {len(stopped.stopped_ids)} project sandboxes cleanly")
                finally:
                    await client.stop_project_sandboxes(subproject_id)
            finally:
                # 6. Delete the Uploaded EROFS Layer
                print("\n=== 6. Layer Cleanup (`delete_layer`) ===")
                deleted = await client.delete_layer(layer_id)
                assert deleted.deleted is True
                assert await client.layer_exists(layer_id) is False
                print(f"  delete_layer({layer_id!r}) -> deleted={deleted.deleted}")

    print("\nAll async quickstart checks passed!")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="StrataBox Async Python SDK (`StrataBoxClient` + `local_cluster()`) Quickstart."
    )
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("STRATABOX_ENDPOINT"),
        help="Existing StrataBox control-plane URL (e.g. http://127.0.0.1:18080). "
        "If omitted, auto-launches an ephemeral cluster via `stratabox.local_cluster()`.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("STRATABOX_TOKEN", DEFAULT_ROOT_TOKEN),
        help="Bearer token for StrataBox IAM authentication.",
    )
    parser.add_argument(
        "--microvm",
        action="store_true",
        help="Run the unified `StrataBoxSandboxRunArgs` showcase on `BackendKind.MICROVM` "
        "(Firecracker KVM) instead of `BackendKind.CONTAINER`.",
    )
    parser.add_argument(
        "--edges",
        type=int,
        default=2,
        help="Number of local Edge nodes when auto-launching via `local_cluster()` (default: 2).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    asyncio.run(
        run_quickstart(
            args.endpoint,
            args.token,
            edges=args.edges,
            use_microvm=args.microvm,
        )
    )


if __name__ == "__main__":
    main()
