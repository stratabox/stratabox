"""Tests for `StrataBoxRolloutEnv`, `branch_trajectory(count=8)` Step-GRPO branching,
semaphore-bounded batch concurrency, and `StrataBoxRayWorker`.
"""

from __future__ import annotations

from typing import Any

import pytest

from stratabox import InternalError, SandboxState, StrataBoxClient
from stratabox_verl import (
    StrataBoxRayWorker,
    StrataBoxRolloutEnv,
    VerlSandboxConfig,
    create_ray_rollout_workers,
)

from .conftest import MockVerlClusterState


async def test_step_grpo_branch_trajectory_count_8_clones_state_and_evaluates_zero_wake(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    target_patch = "+def solve(): return 42\n"
    cfg = VerlSandboxConfig(
        backend="container",
        knowledge_cutoff="2025-03-01",
        blocked_repos=("django/django",),
        idle_auto_pause_ms=5000,
        max_concurrency=32,
    )

    async with StrataBoxRolloutEnv(cfg, client=mock_client) as env:
        [(root_id, _)] = await env.reset_batch(
            [
                {
                    "instance_id": "step-root",
                    "ground_truth": target_patch,
                    "files": {"/workspace/context.txt": "shared-prefix-state\n"},
                }
            ]
        )
        # Perform shared prefix step before branching
        await env.step_batch(
            [(root_id, {"action": "bash", "command": "echo preparing_prefix"})]
        )

        # Fork 8 parallel trajectories (`POST /v1/sandboxes/{id}/fork` with `count=8`)
        branch_ids = await env.branch_trajectory(
            root_id,
            count=8,
            labels={"stage": "step-grpo"},
        )
        assert len(branch_ids) == 8
        assert len(set(branch_ids)) == 8
        assert env.active_count == 9  # 1 root + 8 forked branches
        assert len(cluster_state.fork_calls) == 1
        assert cluster_state.fork_calls[0][1]["count"] == 8
        assert cluster_state.fork_calls[0][1]["labels"] == {"stage": "step-grpo"}

        # Verify all 8 branches inherited `/workspace/context.txt` from the parent sandbox.
        read_results = await env.step_batch(
            [(bid, {"action": "read_file", "path": "/workspace/context.txt"}) for bid in branch_ids]
        )
        assert all(resp.text == "shared-prefix-state\n" for resp, _, _ in read_results)

        # Diverge the 8 branches with 8 candidate patches (branches #2 and #6 produce the winning fix)
        write_actions = []
        for idx, bid in enumerate(branch_ids):
            candidate = target_patch if idx in (2, 6) else f"+def solve(): return {idx}\n"
            write_actions.append(
                (
                    bid,
                    {
                        "action": "write_file",
                        "path": "/workspace/patch.diff",
                        "content": candidate,
                    },
                )
            )
        await env.step_batch(write_actions)

        # Simulate all 8 branches auto-pausing while LLM finishes reasoning
        for bid in branch_ids:
            sbx = env.get_instance(bid).sandbox
            assert sbx is not None
            await sbx.pause()
            assert sbx.state == SandboxState.PAUSED

        exec_before_eval = len(cluster_state.exec_calls)
        rewards = await env.evaluate_batch(branch_ids)
        assert rewards == [0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 0.0]
        # Zero `/exec` calls and all 8 containers remain PAUSED.
        assert len(cluster_state.exec_calls) == exec_before_eval
        for bid in branch_ids:
            inst = env.get_instance(bid)
            assert inst.last_reward_zero_wake is True
            assert inst.sandbox is not None and inst.sandbox.state == SandboxState.PAUSED

        await env.close_batch()
        assert env.active_count == 0

    await mock_client.close()


async def test_batch_rollout_semaphore_concurrency_cap_and_partial_failure_cleanup(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    cluster_state.simulated_latency_secs = 0.01
    cfg = VerlSandboxConfig(backend="container", max_concurrency=6)

    async with StrataBoxRolloutEnv(cfg, client=mock_client) as env:
        created = await env.reset_batch(24)
        assert len(created) == 24
        assert env.peak_in_flight <= 6
        assert cluster_state.peak_http_calls <= 6

        ids = [iid for iid, _ in created]
        step_out = await env.step_batch(
            [
                (
                    iid,
                    {
                        "action": "write_file",
                        "path": "/workspace/patch.diff",
                        "content": f"+patch-{i}\n",
                    },
                )
                for i, iid in enumerate(ids)
            ]
        )
        assert len(step_out) == 24
        assert env.peak_in_flight <= 6
        assert cluster_state.peak_http_calls <= 6

        scores = await env.evaluate_batch(ids)
        assert scores == [1.0] * 24
        await env.close_batch(ids)
        assert env.active_count == 0

        # Partial failure during reset_batch cleans up already-spawned sandboxes
        cluster_state.simulated_latency_secs = 0.0
        cluster_state.fail_on_create_seq = cluster_state.next_seq + 2
        with pytest.raises(InternalError):
            await env.reset_batch(5, cleanup_on_error=True)
        assert env.active_count == 0

    await mock_client.close()


async def test_ray_worker_standalone_and_ray_remote_decorator_factory(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    cfg = VerlSandboxConfig(backend="container", max_concurrency=16)
    worker = StrataBoxRayWorker(cfg, client=mock_client)

    reset_res = await worker.reset_batch([{"instance_id": "ray-1"}])
    assert reset_res[0][0] == "ray-1"
    assert "ready" in reset_res[0][1]["text"]

    forked = await worker.branch_trajectory("ray-1", count=3)
    assert len(forked) == 3

    step_res = await worker.step_batch(
        [
            (forked[0], {"action": "write_file", "path": "/workspace/patch.diff", "content": "+ok\n"}),
            (forked[1], {"action": "bash", "command": "echo hi"}),
        ]
    )
    assert step_res[0][2]["action"] == "write_file"
    assert "ran:echo hi" in step_res[1][0]["text"]

    eval_res = await worker.evaluate_batch(forked)
    assert eval_res == [1.0, 0.0, 0.0]

    stats = await worker.get_stats()
    assert stats["active_count"] == 4
    assert stats["max_concurrency"] == 16

    await worker.shutdown()
    await mock_client.close()

    # Verify `@ray.remote` actor factory with a mock Ray module (and ImportError without Ray)
    with pytest.raises(ImportError):
        StrataBoxRayWorker.as_ray_actor()

    recorded_opts: list[dict[str, Any]] = []

    class FakeRayModule:
        @staticmethod
        def remote(**opts: Any) -> Any:
            recorded_opts.append(opts)

            def _wrap(cls: type[Any]) -> Any:
                class _ActorHandleFactory:
                    @staticmethod
                    def remote(config_dict: dict[str, Any]) -> dict[str, Any]:
                        return {"cls": cls.__name__, "config": config_dict, "opts": opts}

                return _ActorHandleFactory

            return _wrap

    handles = create_ray_rollout_workers(
        cfg,
        num_workers=4,
        _ray_module=FakeRayModule,
        num_cpus=1,
    )
    assert len(handles) == 4
    assert recorded_opts == [{"num_cpus": 1, "max_concurrency": 256}]
    assert handles[0]["cls"] == "StrataBoxRayWorker"
    assert handles[0]["config"]["max_concurrency"] == 16
