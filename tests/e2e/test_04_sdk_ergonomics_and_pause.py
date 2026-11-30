"""End-to-end tests for SDK context managers, sync-in-async execution, batch file ops, and idle auto-pause."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _helpers import LiveClusterHarness  # noqa: E402
from stratabox import (  # noqa: E402
    BackendKind,
    FileChangeKind,
    QoSClass,
    SandboxState,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
    StrataBoxSandboxRunArgs,
    SyncSandbox,
    SyncSandboxGroup,
    SyncStrataBoxClient,
)


def test_10_ergonomic_async_with_and_sync_client_in_running_loop(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as client:
            async with client.run_container(
                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
            ) as sbx:
                res = await sbx.run_shell("echo NO_AWAIT_ACM_OK")
                assert res.ok and res.stdout.strip() == "NO_AWAIT_ACM_OK"
            assert sbx.state == SandboxState.STOPPED

            async with client.run_container_group(
                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1),
                count=2,
            ) as group:
                assert len(group) == 2
                outs = await asyncio.gather(*[s.run_shell("echo GROUP_NO_AWAIT_OK") for s in group])
                assert all(o.ok and o.stdout.strip() == "GROUP_NO_AWAIT_OK" for o in outs)
            assert all(s.state == SandboxState.STOPPED for s in group)

        assert asyncio.get_running_loop().is_running()
        with SyncStrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as sync_client:
            with sync_client.run_container(
                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
            ) as sync_sbx:
                assert isinstance(sync_sbx, SyncSandbox)
                out = sync_sbx.run_shell("echo SYNC_INSIDE_ASYNC_LOOP_OK")
                assert out.ok and out.stdout.strip() == "SYNC_INSIDE_ASYNC_LOOP_OK"
            assert sync_sbx.state == SandboxState.STOPPED

            with sync_client.run_container_group(
                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1),
                count=2,
            ) as sync_group:
                assert isinstance(sync_group, SyncSandboxGroup)
                assert len(sync_group) == 2
                for idx, item in enumerate(sync_group):
                    r = item.run_shell(f"echo SYNC_GRP_{idx}")
                    assert r.ok and r.stdout.strip() == f"SYNC_GRP_{idx}"
            assert all(item.state == SandboxState.STOPPED for item in sync_group)

    asyncio.run(_run())


def test_11_batch_file_ops_upload_tar_and_upperdir_diff(
    cluster_harness: LiveClusterHarness,
    tmp_path: Path,
) -> None:
    local_repo_dir = tmp_path / "local_repo"
    (local_repo_dir / "pkg").mkdir(parents=True, exist_ok=True)
    (local_repo_dir / "main.py").write_text("print('main_from_tar')\n", encoding="utf-8")
    (local_repo_dir / "pkg" / "util.py").write_text("X = 42\n", encoding="utf-8")

    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as client:
            async with client.run_container(
                StrataBoxContainerRunArgs(
                    base_layer="base:default",
                    workspace_layers=["ws/swe-django-11099:v1"],
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                )
            ) as sbx:
                bw = await sbx.write_files(
                    {
                        "/workspace/a.py": "print('a')\n",
                        "/workspace/sub/b.py": "print('b')\n",
                        "/workspace/repo/bug.py": "VALUE = 'patched_in_upperdir'\n",
                    }
                )
                assert bw.files_written == 3
                assert bw.bytes_written > 0

                ut = await sbx.upload_tar(local_repo_dir, "/workspace/repo_tar")
                assert ut.files_written >= 2
                assert ut.bytes_written > 0

                chk = await sbx.run_shell(
                    "python3 /workspace/a.py && python3 /workspace/sub/b.py && "
                    "python3 /workspace/repo_tar/main.py && cat /workspace/repo/bug.py"
                )
                assert chk.ok, chk.stderr
                assert "a\nb\nmain_from_tar" in chk.stdout
                assert "patched_in_upperdir" in chk.stdout

                del_res = await sbx.delete_file("/etc/stratabox-release")
                assert del_res.deleted is True

                diffs = await sbx.list_modified_files()
                assert all(entry.kind == entry.change for entry in diffs)
                by_path = {entry.path: entry for entry in diffs}

                assert by_path["/workspace/a.py"].change == FileChangeKind.ADDED
                assert by_path["/workspace/a.py"].kind == FileChangeKind.ADDED
                assert by_path["/workspace/sub/b.py"].change == FileChangeKind.ADDED
                assert by_path["/workspace/repo_tar/main.py"].change == FileChangeKind.ADDED
                assert by_path["/workspace/repo_tar/pkg/util.py"].change == FileChangeKind.ADDED
                assert by_path["/workspace/repo/bug.py"].change == FileChangeKind.MODIFIED
                assert by_path["/workspace/repo/bug.py"].kind == FileChangeKind.MODIFIED
                assert by_path["/etc/stratabox-release"].change == FileChangeKind.DELETED
                assert by_path["/etc/stratabox-release"].kind == FileChangeKind.DELETED

    asyncio.run(_run())


def test_12_unified_run_sandbox_backend_switching(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as client:
            async with client.run_sandbox(
                StrataBoxSandboxRunArgs(
                    backend="container",
                    base_layer="base:default",
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                    qos_class=QoSClass.LS,
                    task_id="e2e-unified-ctr",
                )
            ) as ctr:
                assert ctr.backend == BackendKind.CONTAINER
                assert ctr.info.qos_class == QoSClass.LS
                r_ctr = await ctr.run_shell("echo UNIFIED_CTR_OK")
                assert r_ctr.ok and r_ctr.stdout.strip() == "UNIFIED_CTR_OK"

            async with client.run_sandbox(
                StrataBoxSandboxRunArgs(
                    backend="microvm",
                    base_layer="base:default",
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                    task_id="e2e-unified-uvm",
                ),
                timeout=45.0,
            ) as uvm:
                assert uvm.backend == BackendKind.MICROVM
                r_uvm = await uvm.run_shell("uname -s && echo UNIFIED_UVM_OK")
                assert r_uvm.ok, r_uvm.stderr
                assert "Linux" in r_uvm.stdout
                assert "UNIFIED_UVM_OK" in r_uvm.stdout

    asyncio.run(_run())


def test_13_automatic_idle_auto_pause_and_transparent_resume(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as client:
            async with client.run_container(
                StrataBoxContainerRunArgs(
                    base_layer="base:default",
                    memory_limit_mb=512,
                    cpu_cores_limit=1,
                    idle_auto_pause_ms=1000,
                    task_id="e2e-idle-auto-pause",
                )
            ) as sbx:
                assert sbx.info.idle_auto_pause_ms == 1000

                r1 = await sbx.run_shell(
                    "python3 -c 'buf = bytearray(8 * 1024 * 1024); buf[::4096] = b\"Z\" * (len(buf) // 4096); "
                    "open(\"/tmp/idle_marker.txt\", \"w\").write(f\"ALLOC_OK:{len(buf)}\")' && "
                    "cat /tmp/idle_marker.txt"
                )
                assert r1.ok and r1.stdout.strip() == "ALLOC_OK:8388608"
                assert sbx.state == SandboxState.RUNNING

                await asyncio.sleep(1.8)
                refreshed = await sbx.refresh()
                if refreshed.state != SandboxState.PAUSED:
                    for _ in range(20):
                        await asyncio.sleep(0.1)
                        refreshed = await sbx.refresh()
                        if refreshed.state == SandboxState.PAUSED:
                            break
                assert refreshed.state == SandboxState.PAUSED
                assert sbx.state == SandboxState.PAUSED
                if refreshed.total_paused_ms == 0:
                    await asyncio.sleep(0.05)
                    refreshed = await sbx.refresh()
                assert refreshed.auto_pause_count >= 1
                assert refreshed.pause_count >= 1
                assert refreshed.reclaimed_bytes >= 0
                assert refreshed.total_paused_ms > 0

                r2 = await sbx.run_shell("cat /tmp/idle_marker.txt && echo IDLE_AUTO_RESUMED")
                assert r2.ok, r2.stderr
                assert "ALLOC_OK:8388608" in r2.stdout
                assert "IDLE_AUTO_RESUMED" in r2.stdout
                assert r2.auto_resumed is True
                assert r2.auto_resume_ms >= 0
                assert r2.retry_count == 0
                assert sbx.state == SandboxState.RUNNING

                refreshed_after = await sbx.refresh()
                assert refreshed_after.state == SandboxState.RUNNING
                assert refreshed_after.auto_pause_count >= 1
                assert refreshed_after.pause_count >= 1
                assert refreshed_after.auto_resume_count >= 1
                assert refreshed_after.resume_count >= 1
                assert refreshed_after.reclaimed_bytes >= 0
                assert refreshed_after.total_paused_ms > 0

                fleet = await client.get_fleet_snapshot()
                for _ in range(20):
                    if fleet.total_auto_pause_count >= 1 and fleet.total_auto_resume_count >= 1:
                        break
                    await asyncio.sleep(0.15)
                    fleet = await client.get_fleet_snapshot()

                assert fleet.total_auto_pause_count >= 1
                assert fleet.total_auto_resume_count >= 1
                assert fleet.total_reclaimed_bytes >= 0
                assert fleet.total_paused_gib_hours_saved >= 0.0
                assert fleet.total_paused_sandboxes == sum(e.paused_sandboxes for e in fleet.edges)
                assert fleet.total_auto_pause_count == sum(e.auto_pause_count for e in fleet.edges)
                assert fleet.total_auto_resume_count == sum(e.auto_resume_count for e in fleet.edges)
                assert fleet.total_reclaimed_bytes == sum(e.reclaimed_bytes_total for e in fleet.edges)
                assert abs(
                    fleet.total_paused_gib_hours_saved
                    - sum(e.paused_gib_hours_saved for e in fleet.edges)
                ) < 1e-9

    asyncio.run(_run())
