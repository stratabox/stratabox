#!/usr/bin/env python3
"""Synchronous HuggingFace TRL `GRPOTrainer` reward callback backed by `SyncStrataBoxClient`.

RL trainers such as `trl.GRPOTrainer`, `OpenRLHF`, and notebooks invoke
`reward_func(prompts, completions, **kwargs) -> list[float]` synchronously, including from
threads that already own a running `asyncio` event loop where `asyncio.run()` would fail.
`SyncStrataBoxClient` dispatches requests to an internal background event-loop thread so
`SyncSandboxGroup` batches, `FnCall` AST checks, `update_network_rules`, isolated verification,
and `list_modified_files()` audits run synchronously in either context.

Usage with HuggingFace TRL (`pip install trl`):
    ```python
    from trl import GRPOConfig, GRPOTrainer
    from stratabox import SyncStrataBoxClient
    from trl_sync_reward import make_stratabox_reward_func

    client = SyncStrataBoxClient(endpoint="http://127.0.0.1:18080", token="stratabox-root-token")
    reward_fn = make_stratabox_reward_func(client)

    trainer = GRPOTrainer(
        model="Qwen/Qwen3.5-9B",
        reward_funcs=[reward_fn],
        args=GRPOConfig(num_generations=4, per_device_train_batch_size=4),
        train_dataset=dataset,  # columns: "prompt", "task_id"
    )
    trainer.train()
    client.close()
    ```

Runnable self-test (no `trl` or GPU required):
    python examples/02_multiturn_swe_rl/trl_sync_reward.py
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import shlex
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from env_runner import LocalStrataBoxCluster
from stratabox import (
    BackendKind,
    LayerKind,
    QoSClass,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
    SyncStrataBoxClient,
)
from tasks import (
    REFERENCE_FIXES,
    TASKS_BY_ID,
    TOOLKIT_LAYER_ID,
    TOOLKIT_VERIFIER_SCRIPT,
    TRAIN_SWE_TASKS,
    VERIFIER_MOUNT_PATH,
    parse_python_patch,
)


def ensure_layers_sync(client: SyncStrataBoxClient, task_ids: list[str]) -> None:
    """Publish toolkit and selected SWE workspace layers via `SyncStrataBoxClient`."""
    with tempfile.TemporaryDirectory(prefix="stratabox-trl-layers-") as tmp_root:
        root_p = Path(tmp_root)

        if not client.layer_exists(TOOLKIT_LAYER_ID):
            tk_dir = root_p / "toolkit"
            vf = tk_dir / VERIFIER_MOUNT_PATH.lstrip("/")
            vf.parent.mkdir(parents=True, exist_ok=True)
            vf.write_text(TOOLKIT_VERIFIER_SCRIPT, encoding="utf-8")
            client.upload_layer(TOOLKIT_LAYER_ID, tk_dir, kind=LayerKind.TOOLKIT)

        for tid in sorted(set(task_ids)):
            task = TASKS_BY_ID[tid]
            if client.layer_exists(task["layer_id"]):
                continue
            t_dir = root_p / tid
            for rel_path, content in task["files"].items():
                fp = t_dir / rel_path
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")
            client.upload_layer(task["layer_id"], t_dir, kind=LayerKind.WORKSPACE)


def _completion_to_text(completion: Any) -> str:
    """Normalize plain-string and chat-message list completions from TRL."""
    if isinstance(completion, str):
        return completion
    if isinstance(completion, list) and completion:
        last = completion[-1]
        if isinstance(last, dict):
            return str(last.get("content", ""))
        return str(last)
    return str(completion)


def make_stratabox_reward_func(
    client: SyncStrataBoxClient,
    *,
    base_layer: str = "base:default",
    default_task_id: str = "swe-discount",
    audit_sink: list[dict[str, Any]] | None = None,
) -> Callable[..., list[float]]:
    """Build a TRL-compatible synchronous `reward_func(prompts, completions, **kwargs)` callback."""

    def reward_func(
        prompts: list[Any],
        completions: list[Any],
        **kwargs: Any,
    ) -> list[float]:
        del prompts
        raw_task_ids = kwargs.get("task_id") or [default_task_id] * len(completions)
        task_ids = list(raw_task_ids)
        ensure_layers_sync(client, task_ids)

        rewards = [0.0] * len(completions)
        valid_indices: list[int] = []
        valid_patches: dict[int, str] = {}
        run_args_list: list[StrataBoxSandboxRunArgs] = []

        for idx, comp in enumerate(completions):
            text = _completion_to_text(comp)
            patch = parse_python_patch(text)
            if not patch:
                if audit_sink is not None:
                    audit_sink.append({"index": idx, "task_id": task_ids[idx], "status": "no_patch", "reward": 0.0})
                continue

            fn = client.run_fncall(
                StrataBoxFnCallArgs(
                    language="python",
                    code=f"import ast\nast.parse({patch!r})\nprint('AST_OK')",
                    use_warm_python=True,
                )
            )
            if not fn.ok or "AST_OK" not in fn.stdout:
                if audit_sink is not None:
                    audit_sink.append({"index": idx, "task_id": task_ids[idx], "status": "syntax_error", "reward": 0.0})
                continue

            rewards[idx] = 0.05
            valid_indices.append(idx)
            valid_patches[idx] = patch
            task = TASKS_BY_ID[task_ids[idx]]
            run_args_list.append(
                StrataBoxSandboxRunArgs(
                    backend=BackendKind.CONTAINER,
                    base_layer=base_layer,
                    workspace_layers=[task["layer_id"]],
                    toolkit_layers=[TOOLKIT_LAYER_ID],
                    memory_limit_mb=512,
                    cpu_cores_limit=1,
                    qos_class=QoSClass.LS,
                    network_rules={"pypi": False, "npm": False},
                    task_id=task["task_id"],
                )
            )

        if not run_args_list:
            return rewards

        with client.run_sandbox_group(run_args_list) as group:
            for sbx, idx in zip(group, valid_indices):
                task = TASKS_BY_ID[task_ids[idx]]
                sbx.write_files({"/workspace/repo/app.py": valid_patches[idx]})
                sbx.update_network_rules({"pypi": False, "npm": False})

                secret_marker = f"__STRATABOX_TRL_{secrets.token_hex(6)}__"
                inputs_json = json.dumps([tc["args"] for tc in task["hidden_cases"]])
                verify_cmd = (
                    f"python3 -I {VERIFIER_MOUNT_PATH} "
                    f"{shlex.quote(secret_marker)} "
                    f"{shlex.quote(task['func_name'])} "
                    f"{shlex.quote(inputs_json)}"
                )
                exec_res = sbx.run_shell(
                    verify_cmd,
                    session_id="verifier_isolated",
                    timeout=3.0,
                    idempotency_key=f"trl-{sbx.id}-{idx}",
                )
                mods = [
                    f"{m.change.value}:{m.path}"
                    for m in sbx.list_modified_files()
                    if "__pycache__" not in m.path
                ]

                payload = None
                for line in exec_res.stdout.splitlines():
                    if line.startswith(secret_marker):
                        payload = json.loads(line[len(secret_marker) :])
                        break

                if not payload or "results" not in payload:
                    if audit_sink is not None:
                        audit_sink.append(
                            {
                                "index": idx,
                                "task_id": task["task_id"],
                                "status": "runtime_error",
                                "modified_files": mods,
                                "reward": rewards[idx],
                            }
                        )
                    continue

                passed = sum(
                    1
                    for got, tc in zip(payload["results"], task["hidden_cases"])
                    if got.get("ok") and type(got["val"]) is type(tc["expected"]) and got["val"] == tc["expected"]
                )
                total = len(task["hidden_cases"])
                ratio = passed / total
                score = round(rewards[idx] + 0.70 * ratio + (0.25 if passed == total else 0.0), 4)
                rewards[idx] = score
                if audit_sink is not None:
                    audit_sink.append(
                        {
                            "index": idx,
                            "task_id": task["task_id"],
                            "status": "all_passed" if passed == total else ("partial" if passed > 0 else "failed"),
                            "pass_ratio": ratio,
                            "modified_files": mods,
                            "reward": score,
                        }
                    )

        return rewards

    return reward_func


def _run_self_test(endpoint: str | None, token: str) -> None:
    """Verify the TRL reward callback synchronously and inside an active asyncio event loop."""
    sample_task_ids = [TRAIN_SWE_TASKS[0]["task_id"], TRAIN_SWE_TASKS[0]["task_id"], TRAIN_SWE_TASKS[1]["task_id"]]
    sample_prompts = [TASKS_BY_ID[tid]["title"] for tid in sample_task_ids]
    sample_completions = [
        f"```python\n{REFERENCE_FIXES['swe-discount']}```",
        f"```python\n{TASKS_BY_ID['swe-discount']['files']['workspace/repo/app.py']}```",
        "```python\ndef make_slug(title: str -> str:\n    return title\n```",
    ]

    with LocalStrataBoxCluster(endpoint=endpoint, root_token=token, edges=2, include_tight=False) as cluster:
        print(f"[TRL Sync Demo] Connected to StrataBox cluster at {cluster.endpoint}", flush=True)
        with SyncStrataBoxClient(endpoint=cluster.endpoint, token=token) as sync_client:
            audits_sync: list[dict[str, Any]] = []
            reward_fn = make_stratabox_reward_func(sync_client, audit_sink=audits_sync)
            scores_sync = reward_fn(sample_prompts, sample_completions, task_id=sample_task_ids)
            print(f"[1/2 Plain Sync Call]   rewards={scores_sync}", flush=True)
            for row in audits_sync:
                print(f"    {row}", flush=True)

            assert scores_sync[0] == 1.0, f"Expected full fix reward 1.0, got {scores_sync[0]}"
            assert 0.0 < scores_sync[1] < scores_sync[0], f"Expected partial reward, got {scores_sync[1]}"
            assert scores_sync[2] == 0.0, f"Expected syntax-error reward 0.0, got {scores_sync[2]}"

            async def _inside_running_event_loop() -> list[float]:
                return reward_fn(sample_prompts[:1], sample_completions[:1], task_id=sample_task_ids[:1])

            scores_in_loop = asyncio.run(_inside_running_event_loop())
            print(f"[2/2 Inside Async Loop] rewards={scores_in_loop}", flush=True)
            assert scores_in_loop == [1.0]

    print("[PASS] SyncStrataBoxClient TRL reward callback verified.", flush=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="TRL GRPOTrainer SyncStrataBoxClient reward callback self-test")
    parser.add_argument(
        "--endpoint",
        type=str,
        default=os.environ.get("STRATABOX_ENDPOINT"),
        help="Existing StrataBox endpoint; if omitted, auto-launches an ephemeral local cluster.",
    )
    parser.add_argument(
        "--token",
        type=str,
        default=os.environ.get("STRATABOX_TOKEN", "stratabox-root-token"),
        help="StrataBox bearer token.",
    )
    args = parser.parse_args(argv)
    _run_self_test(args.endpoint, args.token)


if __name__ == "__main__":
    main()
