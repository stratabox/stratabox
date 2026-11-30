"""Tests for `StrataBoxVerlTool` multi-turn execution, L7 Time-Machine, GPU leasing, and zero-wake `calc_reward`."""

from __future__ import annotations

import json

from stratabox import GpuMode, SandboxState, StrataBoxClient
from stratabox_verl import StrataBoxVerlTool, VerlSandboxConfig

from .conftest import MockVerlClusterState


async def test_verl_tool_create_execute_zero_wake_calc_reward_and_release(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    expected_diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-def solve(): return 0\n+def solve(): return 42\n"
    cfg = VerlSandboxConfig(
        endpoint="http://127.0.0.1:18080",
        backend="container",
        base_layer="base:cuda-swe",
        gpu_mode="exclusive_mig",
        gpu_count=1,
        knowledge_cutoff="2025-03-01",
        blocked_repos=("django/django",),
        idle_auto_pause_ms=5000,
        reward_patch_path="/workspace/patch.diff",
    )

    async with StrataBoxVerlTool(cfg, client=mock_client) as tool:
        schema = tool.get_openai_tool_schema()
        assert schema["function"]["name"] == "stratabox_sandbox"

        iid, create_resp = await tool.create(
            instance_id="traj-001",
            ground_truth=expected_diff,
            create_kwargs={
                "files": {"/workspace/app.py": "def solve(): return 0\n"},
            },
        )
        assert iid == "traj-001"
        assert "ready" in create_resp.text

        inst = tool.get_instance(iid)
        assert inst.sandbox is not None
        assert inst.sandbox.info.gpu_mode == GpuMode.EXCLUSIVE_MIG
        assert inst.sandbox.info.allocated_gpus == ["MIG-0/0"]
        assert inst.sandbox.info.knowledge_cutoff == "2025-03-01"
        assert inst.sandbox.info.blocked_repos == ["django/django"]

        # 1. Multi-turn bash / python / apply_patch / write_file / read_file
        bash_resp, r1, m1 = await tool.execute(
            iid, {"action": "bash", "command": "git status --short"}
        )
        assert "ran:git status --short" in bash_resp.text
        assert r1 == 0.0
        assert m1["exit_code"] == 0

        py_resp, _, m_py = await tool.execute(
            iid,
            json.dumps({"action": "python", "code": "print(6 * 7)"}),
        )
        assert "py_out:print(6 * 7)" in py_resp.text
        assert m_py["action"] == "python"

        patch_resp, _, m_patch = await tool.execute(
            iid,
            {"action": "apply_patch", "patch": expected_diff},
        )
        assert "Applied patch cleanly." in patch_resp.text
        assert m_patch["exit_code"] == 0

        # 2. Simulate elastic idle auto-pause between LLM turns.
        await inst.sandbox.pause()
        assert inst.sandbox.state == SandboxState.PAUSED
        exec_count_before_paused_ops = len(cluster_state.exec_calls)

        # `read_file` on PAUSED container executes at zero-wake cost (`PAUSED` stays `PAUSED`)
        read_resp, _, m_read = await tool.execute(
            iid,
            {"action": "read_file", "path": "/workspace/patch.diff"},
        )
        assert "+def solve(): return 42" in read_resp.text
        assert m_read["zero_wake"] is True
        assert inst.sandbox.state == SandboxState.PAUSED
        assert len(cluster_state.exec_calls) == exec_count_before_paused_ops

        # `calc_reward` extracts `/workspace/patch.diff` on PAUSED container at zero-wake cost.
        reward = await tool.calc_reward(iid)
        assert reward == 1.0
        assert inst.last_reward_zero_wake is True
        assert inst.sandbox.state == SandboxState.PAUSED
        assert len(cluster_state.exec_calls) == exec_count_before_paused_ops

        # Also verify raw binary streaming reward extraction (`GET .../files/raw`) at zero-wake cost
        stream_reward = await tool.calc_reward(iid, use_raw_stream=True)
        assert stream_reward == 1.0
        assert inst.last_reward_zero_wake is True
        assert inst.sandbox.state == SandboxState.PAUSED

        # Custom async reward_fn receiving `(patch_text, ground_truth, meta)`
        async def custom_scorer(patch_text: str, gt: str, meta: dict) -> float:
            assert meta["zero_wake"] is True
            return 0.75 if patch_text.strip() == gt.strip() else 0.0

        assert await tool.calc_reward(iid, reward_fn=custom_scorer) == 0.75

        # Explicit in-sandbox verifier command (`reward_cmd="pytest -q"`) wakes container & runs tests
        cmd_reward = await tool.calc_reward(iid, reward_cmd="pytest -q")
        assert cmd_reward == 1.0
        assert inst.sandbox.state == SandboxState.RUNNING

        # 3. Release stops sandbox and removes instance idempotently
        await tool.release(iid)
        assert tool.active_count == 0
        assert cluster_state.sandboxes[inst.sandbox.id]["state"] == "STOPPED"
        await tool.release(iid)  # idempotent second release

    await mock_client.close()


async def test_verl_tool_error_resilience_and_fncall_backend(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    cfg = VerlSandboxConfig(backend="fncall", gpu_mode="shared")
    async with StrataBoxVerlTool(cfg, client=mock_client) as tool:
        # Unknown instance returns structured error ToolResponse without crashing batch
        missing_resp, r, m = await tool.execute("missing-id", {"action": "bash", "command": "ls"})
        assert "unknown instance_id" in missing_resp.text
        assert r == 0.0
        assert m["error"] == "instance_not_found"

        iid, _ = await tool.create(instance_id="fn-traj-1")
        bad_json_resp, _, m_bad = await tool.execute(iid, "{not valid json")
        assert "malformed JSON" in bad_json_resp.text
        assert m_bad["error"] == "invalid_json"

        bad_act_resp, _, m_act = await tool.execute(iid, {"action": "teleport"})
        assert "unsupported action" in bad_act_resp.text
        assert m_act["error"] == "unsupported_action"

        py_resp, _, m_py = await tool.execute(
            iid, {"action": "python", "code": "# generate patch.diff\nprint(42)"}
        )
        assert "fncall:python:ok" in py_resp.text
        assert m_py["warm_hit"] is True

        score = await tool.calc_reward(
            iid,
            ground_truth={"must_contain": ["+ans = 42"], "must_not_contain": ["TODO"]},
        )
        assert score == 1.0
        await tool.release(iid)

    await mock_client.close()


async def test_verl_tool_recreate_and_rebranch_with_tight_semaphore_never_deadlocks(
    cluster_state: MockVerlClusterState,
    mock_client: StrataBoxClient,
) -> None:
    import asyncio

    cfg = VerlSandboxConfig(backend="container", max_concurrency=1)
    async with StrataBoxVerlTool(cfg, client=mock_client) as tool:
        iid1, _ = await asyncio.wait_for(tool.create(instance_id="slot-0"), timeout=2.0)
        first_sbx = tool.get_instance(iid1).sandbox
        assert first_sbx is not None
        first_sbx_id = first_sbx.id

        # Re-creating the same instance_id under max_concurrency=1 releases the prior slot cleanly.
        iid2, _ = await asyncio.wait_for(tool.create(instance_id="slot-0"), timeout=2.0)
        assert iid2 == "slot-0"
        assert tool.active_count == 1
        assert cluster_state.sandboxes[first_sbx_id]["state"] == "STOPPED"
        await tool.release("slot-0")

    cfg_branch = VerlSandboxConfig(backend="container", max_concurrency=1)
    async with StrataBoxVerlTool(cfg_branch, client=mock_client) as tool:
        await tool.create(instance_id="parent")
        b1 = await asyncio.wait_for(
            tool.branch_trajectory("parent", count=1, instance_ids=["branch-0"]),
            timeout=2.0,
        )
        assert b1 == ["branch-0"]
        old_branch_sbx_obj = tool.get_instance("branch-0").sandbox
        assert old_branch_sbx_obj is not None
        old_branch_sbx = old_branch_sbx_obj.id

        # Re-branching onto the same explicit instance_id under max_concurrency=1 releases cleanly.
        b2 = await asyncio.wait_for(
            tool.branch_trajectory("parent", count=1, instance_ids=["branch-0"]),
            timeout=2.0,
        )
        assert b2 == ["branch-0"]
        assert cluster_state.sandboxes[old_branch_sbx]["state"] == "STOPPED"

    await mock_client.close()
