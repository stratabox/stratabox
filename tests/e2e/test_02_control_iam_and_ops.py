"""End-to-end tests for multi-edge placement, IAM project quotas, stateless control restart, and CLI ops."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import subprocess
import sys
import uuid

import pytest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _helpers import LiveClusterHarness, stale_control_with_full_tight_edge  # noqa: E402
from stratabox import (  # noqa: E402
    ErrorCode,
    ForbiddenError,
    Permission,
    ProjectQuotas,
    QuotaExceededError,
    ResourceExhaustedError,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
)


def test_04_multi_edge_503_admission_retry_and_nested_3_level_iam_quotas(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as root_client:
            async with stale_control_with_full_tight_edge(cluster_harness, "stale_503") as stale_endpoint:
                async with StrataBoxClient(
                    endpoint=stale_endpoint, token=cluster_harness.root_token
                ) as stale_client:
                    overflow_sbx = await stale_client.run_container(
                        StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                    )
                    try:
                        assert overflow_sbx.edge_id in {"edge-01", "edge-02"}
                        assert overflow_sbx.info.placement_retries >= 1
                        assert overflow_sbx.info.retry_count == 0
                    finally:
                        await overflow_sbx.stop()

                    with pytest.raises(ResourceExhaustedError) as exc_info:
                        await stale_client.run_container(
                            StrataBoxContainerRunArgs(
                                memory_limit_mb=256,
                                cpu_cores_limit=1,
                                hardware_tags=["tight-only"],
                            )
                        )
                    assert exc_info.value.status_code == 503
                    assert exc_info.value.code == ErrorCode.RESOURCE_EXHAUSTED
                    assert exc_info.value.edge_id == "edge-tight"

                    burst = await asyncio.gather(
                        *[
                            stale_client.run_container(
                                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                            )
                            for _ in range(6)
                        ]
                    )
                    try:
                        placed_edges = {s.edge_id for s in burst}
                        assert "edge-tight" not in placed_edges
                        assert placed_edges.issubset({"edge-01", "edge-02"})
                        assert all(s.info.retry_count == 0 for s in burst)
                    finally:
                        await asyncio.gather(*[s.stop() for s in burst])

            with pytest.raises(TypeError):
                ProjectQuotas(4, 16, 4096)  # type: ignore[misc]

            team = await root_client.create_project(
                name="RL Training Team",
                project_id="proj-team",
                quotas=ProjectQuotas(
                    max_sandboxes_total=4,
                    max_cpu_cores=16,
                    max_memory_mb=4096,
                    max_sandboxes_per_backend={"container": 4},
                ),
                permissions=[
                    Permission.CREATE,
                    Permission.DELETE,
                    Permission.PAUSE,
                    Permission.MANAGE_SUBPROJECT,
                ],
                issue_initial_token=True,
            )
            assert team.initial_token is not None

            async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=team.initial_token) as team_client:
                with pytest.raises(ForbiddenError) as perm_exc:
                    await team_client.create_project(
                        name="Illegal Escalation",
                        quotas=ProjectQuotas(
                            max_sandboxes_total=1, max_cpu_cores=2, max_memory_mb=512
                        ),
                        permissions=[Permission.CREATE, Permission.FN_CALL],
                    )
                assert perm_exc.value.status_code == 403
                assert perm_exc.value.code == ErrorCode.FORBIDDEN

                harness_proj = await team_client.create_project(
                    name="SWE Harness",
                    project_id="proj-harness",
                    quotas=ProjectQuotas(
                        max_sandboxes_total=2,
                        max_cpu_cores=8,
                        max_memory_mb=2048,
                        max_sandboxes_per_backend={"container": 2},
                    ),
                    permissions=[
                        Permission.CREATE,
                        Permission.DELETE,
                        Permission.MANAGE_SUBPROJECT,
                    ],
                    issue_initial_token=True,
                )
                assert harness_proj.initial_token is not None

            async with StrataBoxClient(
                endpoint=cluster_harness.endpoint, token=harness_proj.initial_token
            ) as harness_client:
                leaf_proj = await harness_client.create_project(
                    name="Sub-Agent Leaf",
                    project_id="proj-leaf",
                    quotas=ProjectQuotas(
                        max_sandboxes_total=1,
                        max_cpu_cores=4,
                        max_memory_mb=1024,
                        max_sandboxes_per_backend={"container": 1},
                    ),
                    permissions=[Permission.CREATE, Permission.DELETE],
                    issue_initial_token=True,
                )
                assert leaf_proj.initial_token is not None

            async with StrataBoxClient(
                endpoint=cluster_harness.endpoint, token=leaf_proj.initial_token
            ) as leaf_client:
                sbx1 = await leaf_client.run_container(
                    StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                )
                try:
                    with pytest.raises(QuotaExceededError) as q_exc:
                        await leaf_client.run_container(
                            StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                        )
                    assert q_exc.value.status_code == 429
                    assert q_exc.value.code == ErrorCode.QUOTA_EXCEEDED
                finally:
                    await sbx1.stop()

                sbx2 = await leaf_client.run_container(
                    StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                )
                await sbx2.stop()

    asyncio.run(_run())


def test_05_stateless_apiserver_and_watcher_os_process_restart_mid_session(
    cluster_harness: LiveClusterHarness,
) -> None:
    async def _create_and_seed() -> str:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            sbx = await client.run_container(
                StrataBoxContainerRunArgs(
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                    task_id="survive-ctrl-restart",
                )
            )
            r = await sbx.run_shell(
                "cd /tmp && export LIVE_TOKEN=alive_across_apiserver_kill_99 && pwd",
                session_id="survivor",
            )
            assert r.ok and "/tmp" in r.stdout
            return sbx.id

    sandbox_id = asyncio.run(_create_and_seed())
    cluster_harness.restart_control_plane_process()

    async def _verify_and_cleanup(sbx_id: str) -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            sbx = await client.get_sandbox(sbx_id)
            try:
                res = await sbx.run_shell("pwd && echo $LIVE_TOKEN", session_id="survivor")
                assert res.ok, res.stderr
                assert res.stdout.splitlines() == ["/tmp", "alive_across_apiserver_kill_99"]

                fleet = await client.get_fleet_snapshot()
                assert len(fleet.edges) == 3
                assert any(
                    g.task_id == "survive-ctrl-restart" and g.count >= 1
                    for e in fleet.edges
                    for g in e.counts_by_group
                )
            finally:
                await sbx.stop()

    asyncio.run(_verify_and_cleanup(sandbox_id))


def test_09_sandbox_listing_project_cleanup_and_cli_ps_rm(
    cluster_harness: LiveClusterHarness,
) -> None:
    subproject_id = f"proj-dx-ops-{uuid.uuid4().hex[:6]}"

    async def _run() -> None:
        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint, token=cluster_harness.root_token
        ) as root_client:
            subproj = await root_client.create_project(
                name="DX Ops Subproject",
                project_id=subproject_id,
                quotas=ProjectQuotas(
                    max_sandboxes_total=2,
                    max_cpu_cores=8,
                    max_memory_mb=2048,
                    max_sandboxes_per_backend={"container": 2},
                ),
                permissions=[Permission.CREATE, Permission.DELETE, Permission.PAUSE],
                issue_initial_token=True,
            )
            assert subproj.initial_token is not None

            async with StrataBoxClient(
                endpoint=cluster_harness.endpoint, token=subproj.initial_token
            ) as proj_client:
                sbx_a = await proj_client.run_container(
                    StrataBoxContainerRunArgs(
                        memory_limit_mb=256, cpu_cores_limit=1, task_id="dx-ops-cli"
                    )
                )
                sbx_b = await proj_client.run_container(
                    StrataBoxContainerRunArgs(
                        memory_limit_mb=256, cpu_cores_limit=1, task_id="dx-ops-cli"
                    )
                )
                expected_ids = {sbx_a.id, sbx_b.id}

                try:
                    with pytest.raises(QuotaExceededError):
                        await proj_client.run_container(
                            StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                        )

                    listed = await root_client.list_sandboxes(project_id=subproject_id)
                    assert {s.sandbox_id for s in listed} == expected_ids

                    ps_table = subprocess.run(
                        [
                            str(cluster_harness.daemon_bin),
                            "ps",
                            "--endpoint",
                            cluster_harness.endpoint,
                            "--token",
                            cluster_harness.root_token,
                            "--project-id",
                            subproject_id,
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    assert "SANDBOX_ID" in ps_table.stdout
                    for sid in expected_ids:
                        assert sid in ps_table.stdout

                    ps_json = subprocess.run(
                        [
                            str(cluster_harness.daemon_bin),
                            "ps",
                            "--endpoint",
                            cluster_harness.endpoint,
                            "--token",
                            cluster_harness.root_token,
                            "--project-id",
                            subproject_id,
                            "--json",
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    ps_parsed = json.loads(ps_json.stdout)
                    assert {s["sandbox_id"] for s in ps_parsed["sandboxes"]} == expected_ids

                    rm_res = subprocess.run(
                        [
                            str(cluster_harness.daemon_bin),
                            "rm",
                            "--endpoint",
                            cluster_harness.endpoint,
                            "--token",
                            cluster_harness.root_token,
                            "--project-id",
                            subproject_id,
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    for sid in expected_ids:
                        assert sid in rm_res.stdout

                    assert await root_client.list_sandboxes(project_id=subproject_id) == []

                    sbx_c = await proj_client.run_container(
                        StrataBoxContainerRunArgs(
                            memory_limit_mb=256, cpu_cores_limit=1, task_id="dx-ops-sdk"
                        )
                    )
                    sbx_d = await proj_client.run_container(
                        StrataBoxContainerRunArgs(
                            memory_limit_mb=256, cpu_cores_limit=1, task_id="dx-ops-sdk"
                        )
                    )
                    batch_stop = await root_client.stop_project_sandboxes(subproject_id)
                    assert set(batch_stop.stopped_ids) == {sbx_c.id, sbx_d.id}
                    assert batch_stop.stopped_count == len(batch_stop.stopped_ids) == 2
                    assert batch_stop.failed == {}
                    assert await root_client.list_sandboxes(project_id=subproject_id) == []

                    async with proj_client.run_container(
                        StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
                    ) as sbx_e:
                        chk = await sbx_e.run_shell("echo QUOTA_FREED_OK")
                        assert chk.ok and chk.stdout.strip() == "QUOTA_FREED_OK"
                finally:
                    await root_client.stop_project_sandboxes(subproject_id)

    asyncio.run(_run())
