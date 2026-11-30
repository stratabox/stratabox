"""Multi-turn SWE RL environment (`StrataBoxSweEnv`) and re-exported cluster/WAL helpers.

Key runtime invariants:
1. Workspace and toolkit directories are published directly into immutable EROFS layers via
   `layer_exists` and `upload_layer`.
2. Rollout groups run under `client.run_sandbox_group(..., idle_auto_pause_ms=...)`, allowing
   edge nodes to freeze idle sandboxes during policy inference and resume on the next RPC.
3. Turn-2 grading runs a two-stage funnel: stateless `FnCall` warm Python AST check, followed
   by `write_files`, `update_network_rules` egress lockdown, isolated `python3 -I` verification
   with a per-rollout `secret_marker`, and an OverlayFS upperdir `list_modified_files()` audit.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import re
import secrets
import shlex
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

try:
    from stratabox import (
        BackendKind,
        LayerKind,
        Permission,
        ProjectQuotas,
        QoSClass,
        SandboxState,
        StrataBoxClient,
        StrataBoxFnCallArgs,
        StrataBoxSandboxRunArgs,
    )
except ImportError as exc:
    raise ImportError(
        "The StrataBox Python SDK (`stratabox`) is required. Install it with:\n"
        '  pip install "git+https://github.com/stratabox/stratabox-sdk-python.git"'
    ) from exc

from _swe_cluster import (
    LocalStrataBoxCluster,
    TrajectoryWAL,
    create_empty_telemetry,
    discover_stratabox_binary,
)
from tasks import (
    AGENT_SYSTEM_PROMPT,
    ALL_TASKS,
    TOOLKIT_LAYER_ID,
    TOOLKIT_VERIFIER_SCRIPT,
    VERIFIER_MOUNT_PATH,
    parse_bash_cmd,
    parse_python_patch,
)

PolicyGenerateFn = Callable[
    [list[list[dict[str, str]]], int, float, bool],
    dict[str, Any] | Awaitable[dict[str, Any]],
]


class StrataBoxSweEnv:
    """Multi-turn SWE RL environment backed by StrataBox sandboxes."""

    def __init__(
        self,
        *,
        backend: BackendKind | str = BackendKind.CONTAINER,
        base_layer: str = "base:default",
        toolkit_layer_id: str = TOOLKIT_LAYER_ID,
        memory_limit_mb: int = 512,
        cpu_cores_limit: int = 1,
        qos_class: QoSClass = QoSClass.LS,
        idle_auto_pause_ms: int = 1500,
    ) -> None:
        self.backend = BackendKind.from_code(backend)
        self.base_layer = base_layer
        self.toolkit_layer_id = toolkit_layer_id
        self.memory_limit_mb = int(memory_limit_mb)
        self.cpu_cores_limit = int(cpu_cores_limit)
        self.qos_class = qos_class
        self.idle_auto_pause_ms = int(idle_auto_pause_ms)

    async def provision_iam_projects(
        self,
        root_client: StrataBoxClient,
        *,
        suffix: str | None = None,
    ) -> tuple[str, str, str]:
        """Create least-privilege builder and rollout IAM projects.

        Returns `(builder_token, rollout_token, rollout_project_id)`.
        """
        tag = suffix or secrets.token_hex(3)
        builder_proj = await root_client.create_project(
            name=f"SWE RL Layer Builder ({tag})",
            project_id=f"proj-swe-builder-{tag}",
            quotas=ProjectQuotas(max_sandboxes_total=6, max_cpu_cores=8, max_memory_mb=4096),
            permissions=[Permission.CREATE, Permission.DELETE, Permission.PACK_DIFF],
            issue_initial_token=True,
        )
        rollout_proj_id = f"proj-swe-rollout-{tag}"
        rollout_proj = await root_client.create_project(
            name=f"SWE RL Rollout ({tag})",
            project_id=rollout_proj_id,
            quotas=ProjectQuotas(max_sandboxes_total=32, max_cpu_cores=32, max_memory_mb=16384),
            permissions=[
                Permission.CREATE,
                Permission.DELETE,
                Permission.PAUSE,
                Permission.UPDATE_NETWORK,
                Permission.FN_CALL,
            ],
            issue_initial_token=True,
        )
        assert builder_proj.initial_token and rollout_proj.initial_token
        return builder_proj.initial_token, rollout_proj.initial_token, rollout_proj_id

    async def ensure_layers(
        self,
        builder_client: StrataBoxClient,
        tasks: Sequence[dict[str, Any]] = ALL_TASKS,
    ) -> dict[str, Any]:
        """Publish toolkit and SWE repository EROFS layers via `layer_exists` and `upload_layer`."""
        t0 = time.perf_counter()
        uploaded = 0
        skipped = 0

        with tempfile.TemporaryDirectory(prefix="stratabox-swe-layers-") as tmp_root:
            root_p = Path(tmp_root)

            if not await builder_client.layer_exists(self.toolkit_layer_id):
                tk_dir = root_p / "toolkit"
                verifier_file = tk_dir / VERIFIER_MOUNT_PATH.lstrip("/")
                verifier_file.parent.mkdir(parents=True, exist_ok=True)
                verifier_file.write_text(TOOLKIT_VERIFIER_SCRIPT, encoding="utf-8")
                await builder_client.upload_layer(
                    self.toolkit_layer_id,
                    tk_dir,
                    kind=LayerKind.TOOLKIT,
                )
                uploaded += 1
            else:
                skipped += 1

            for task in tasks:
                lid = task["layer_id"]
                if await builder_client.layer_exists(lid):
                    skipped += 1
                    continue
                task_dir = root_p / task["task_id"]
                for rel_path, content in task["files"].items():
                    fp = task_dir / rel_path
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(content, encoding="utf-8")
                await builder_client.upload_layer(lid, task_dir, kind=LayerKind.WORKSPACE)
                uploaded += 1

        elapsed = time.perf_counter() - t0
        all_layers = await builder_client.list_layers()
        return {
            "upload_sec": round(elapsed, 3),
            "uploaded": uploaded,
            "skipped": skipped,
            "catalog_total": len(all_layers),
        }

    @staticmethod
    async def _invoke_policy(
        policy_generate_fn: PolicyGenerateFn,
        conversations: list[list[dict[str, str]]],
        *,
        max_new_tokens: int,
        temperature: float,
        greedy: bool,
    ) -> dict[str, Any]:
        res = policy_generate_fn(conversations, max_new_tokens, temperature, greedy)
        if inspect.isawaitable(res):
            return await res
        return res

    async def rollout_group(
        self,
        rollout_client: StrataBoxClient,
        policy_generate_fn: PolicyGenerateFn,
        task: dict[str, Any],
        *,
        group_size: int = 4,
        greedy: bool = False,
        temperature: float = 0.85,
        telemetry: dict[str, Any] | None = None,
    ) -> tuple[list[list[dict[str, str]]], list[float], list[dict[str, Any]], dict[str, Any]]:
        """Execute one GRPO rollout group (`group_size` concurrent two-turn sandboxes)."""
        t_create0 = time.perf_counter()
        run_args = StrataBoxSandboxRunArgs(
            backend=self.backend,
            base_layer=self.base_layer,
            workspace_layers=[task["layer_id"]],
            toolkit_layers=[self.toolkit_layer_id],
            memory_limit_mb=self.memory_limit_mb,
            cpu_cores_limit=self.cpu_cores_limit,
            qos_class=self.qos_class,
            idle_auto_pause_ms=self.idle_auto_pause_ms,
            network_rules={"pypi": True, "npm": False},
            task_id=task["task_id"],
        )
        create_timeout = 45.0 if self.backend == BackendKind.MICROVM else 30.0

        async with rollout_client.run_sandbox_group(
            run_args,
            count=group_size,
            timeout=create_timeout,
        ) as group:
            create_ms = (time.perf_counter() - t_create0) * 1000.0
            if telemetry is not None:
                telemetry["create_latencies_ms"].append(create_ms / max(1, group_size))
                for sbx in group:
                    telemetry["edge_placements"][sbx.edge_id] = (
                        telemetry["edge_placements"].get(sbx.edge_id, 0) + 1
                    )

            convs: list[list[dict[str, str]]] = [
                [
                    {"role": "system", "content": AGENT_SYSTEM_PROMPT},
                    {
                        "role": "user",
                        "content": (
                            f"Task ({task['task_id']}): {task['title']}\n"
                            "First inspect `/workspace/repo/app.py` and run `/workspace/repo/test_public.py`."
                        ),
                    },
                ]
                for _ in range(group_size)
            ]

            gen1 = await self._invoke_policy(
                policy_generate_fn,
                convs,
                max_new_tokens=110,
                temperature=temperature,
                greedy=greedy,
            )
            turn1_replies: list[str] = list(gen1["replies"])

            auto_paused_turn1 = 0
            if telemetry is not None:
                infos_pre1 = await asyncio.gather(*[sbx.refresh() for sbx in group])
                auto_paused_turn1 = sum(1 for inf in infos_pre1 if inf.state == SandboxState.PAUSED)

            async def _exec_turn1(idx: int, sbx: Any, reply_text: str) -> tuple[bool, str, str]:
                cmd = parse_bash_cmd(reply_text)
                premature_code = "```python" in reply_text
                if not cmd:
                    return (
                        False,
                        "",
                        (
                            "No `<bash>...</bash>` inspection command found. "
                            "Now provide the complete fixed `/workspace/repo/app.py` inside ```python ... ```."
                        ),
                    )
                res = await sbx.run_shell(
                    cmd,
                    session_id="swe_main",
                    timeout=3.0,
                    max_output_bytes=4096,
                    rollout_id=f"{task['task_id']}-{sbx.id}",
                    step_seq=1,
                    idempotency_key=f"t1-{sbx.id}-{idx}",
                )
                combined = (
                    res.stdout + ("\n" + res.stderr if res.stderr else "")
                ).strip() or f"(exit_code={res.exit_code})"
                obs_msg = (
                    f"Sandbox output (exit_code={res.exit_code}):\n```\n{combined[:1500]}\n```\n"
                    "State the root cause in `<think>...</think>`, then output ONLY the complete "
                    "fixed `/workspace/repo/app.py` inside ```python ... ```."
                )
                return (not premature_code), cmd, obs_msg

            t_sbx1 = time.perf_counter()
            turn1_outcomes = await asyncio.gather(
                *[_exec_turn1(i, group[i], turn1_replies[i]) for i in range(group_size)]
            )
            sbx1_ms = (time.perf_counter() - t_sbx1) * 1000.0

            clean_explored_flags: list[bool] = []
            bash_cmds: list[str] = []
            for i in range(group_size):
                clean_exp, cmd_str, obs_text = turn1_outcomes[i]
                clean_explored_flags.append(clean_exp)
                bash_cmds.append(cmd_str)
                convs[i].append({"role": "assistant", "content": turn1_replies[i]})
                convs[i].append({"role": "user", "content": obs_text})

            gen2 = await self._invoke_policy(
                policy_generate_fn,
                convs,
                max_new_tokens=1024,
                temperature=temperature,
                greedy=greedy,
            )
            turn2_replies: list[str] = list(gen2["replies"])
            for i in range(group_size):
                convs[i].append({"role": "assistant", "content": turn2_replies[i]})

            auto_paused_turn2 = 0
            if telemetry is not None:
                infos_pre2 = await asyncio.gather(*[sbx.refresh() for sbx in group])
                auto_paused_turn2 = sum(1 for inf in infos_pre2 if inf.state == SandboxState.PAUSED)
                telemetry["auto_pause_hits"] += auto_paused_turn1 + auto_paused_turn2

            async def _apply_and_verify(
                idx: int,
                sbx: Any,
                reply2: str,
                clean_explored: bool,
                has_cmd: bool,
            ) -> tuple[float, dict[str, Any]]:
                reward = 0.20 if clean_explored else (0.08 if has_cmd else 0.0)
                if re.search(r"<think>\s*\S+.*?</think>", reply2, flags=re.DOTALL):
                    reward += 0.05

                patch_code = parse_python_patch(reply2)
                if not patch_code:
                    return round(reward, 4), {
                        "status": "no_patch",
                        "pass_ratio": 0.0,
                        "modified_files": [],
                    }

                t_fn = time.perf_counter()
                fn_check = await rollout_client.run_fncall(
                    StrataBoxFnCallArgs(
                        language="python",
                        code=f"import ast\nast.parse({patch_code!r})\nprint('AST_OK')",
                        use_warm_python=True,
                    )
                )
                fn_ms = (time.perf_counter() - t_fn) * 1000.0
                if telemetry is not None:
                    telemetry["fncall_latencies_ms"].append(fn_ms)
                    if fn_check.warm_hit:
                        telemetry["fncall_warm_hits"] += 1

                if not fn_check.ok or "AST_OK" not in fn_check.stdout:
                    return round(reward, 4), {
                        "status": "syntax_error",
                        "pass_ratio": 0.0,
                        "modified_files": [],
                    }

                reward += 0.05

                await sbx.write_files({"/workspace/repo/app.py": patch_code})
                await sbx.update_network_rules({"pypi": False, "npm": False})

                secret_marker = f"__STRATABOX_SWE_{secrets.token_hex(6)}__"
                inputs_json = json.dumps([tc["args"] for tc in task["hidden_cases"]])
                verify_cmd = (
                    f"python3 -I {VERIFIER_MOUNT_PATH} "
                    f"{shlex.quote(secret_marker)} "
                    f"{shlex.quote(task['func_name'])} "
                    f"{shlex.quote(inputs_json)}"
                )
                exec_res = await sbx.run_shell(
                    verify_cmd,
                    session_id="verifier_isolated",
                    timeout=3.0,
                    idempotency_key=f"v-{sbx.id}-{idx}",
                )

                mod_entries = await sbx.list_modified_files()
                mod_summary = [
                    f"{m.change.value}:{m.path}"
                    for m in mod_entries
                    if "__pycache__" not in m.path
                ][:10]

                payload = None
                for line in exec_res.stdout.splitlines():
                    if line.startswith(secret_marker):
                        try:
                            payload = json.loads(line[len(secret_marker) :])
                        except ValueError:
                            payload = None
                        break

                if not payload or "results" not in payload:
                    return round(reward, 4), {
                        "status": "runtime_error",
                        "pass_ratio": 0.0,
                        "modified_files": mod_summary,
                    }

                passed_cnt = 0
                for got, tc in zip(payload["results"], task["hidden_cases"]):
                    exp = tc["expected"]
                    if got.get("ok") and type(got["val"]) is type(exp) and got["val"] == exp:
                        passed_cnt += 1

                total_cases = len(task["hidden_cases"])
                ratio = passed_cnt / total_cases
                reward += 0.70 * ratio + (0.30 if passed_cnt == total_cases else 0.0)
                status = (
                    "all_passed"
                    if passed_cnt == total_cases
                    else ("partial" if passed_cnt > 0 else "failed")
                )
                return round(reward, 4), {
                    "status": status,
                    "pass_ratio": ratio,
                    "modified_files": mod_summary,
                }

            t_sbx2 = time.perf_counter()
            verify_outcomes = await asyncio.gather(
                *[
                    _apply_and_verify(
                        i,
                        group[i],
                        turn2_replies[i],
                        clean_explored_flags[i],
                        bool(bash_cmds[i]),
                    )
                    for i in range(group_size)
                ]
            )
            sbx2_ms = (time.perf_counter() - t_sbx2) * 1000.0

            rewards = [r for r, _ in verify_outcomes]
            details = [d for _, d in verify_outcomes]
            if telemetry is not None:
                for d in details:
                    telemetry["status_counts"][d["status"]] = (
                        telemetry["status_counts"].get(d["status"], 0) + 1
                    )

            stratabox_total_ms = create_ms + sbx1_ms + sbx2_ms
            per_traj_infos = [
                {
                    "sandbox_id": group[i].id,
                    "edge_id": group[i].edge_id,
                    "explored_turn1": bool(bash_cmds[i]),
                    "clean_explore": clean_explored_flags[i],
                    "bash_cmd": bash_cmds[i],
                    "verify_status": details[i]["status"],
                    "pass_ratio": details[i]["pass_ratio"],
                    "modified_files": details[i]["modified_files"],
                    "reward": rewards[i],
                    "stratabox_ms": round(stratabox_total_ms / max(1, group_size), 2),
                }
                for i in range(group_size)
            ]

            step_meta = {
                "explored_rate": sum(1 for c in bash_cmds if c) / max(1, group_size),
                "clean_explore_rate": sum(1 for x in clean_explored_flags if x) / max(1, group_size),
                "full_solve_rate": sum(1 for d in details if d["status"] == "all_passed")
                / max(1, group_size),
                "mean_pass_ratio": sum(d["pass_ratio"] for d in details) / max(1, group_size),
                "policy_gen_sec": float(gen1.get("gpu_gen_sec", 0.0))
                + float(gen2.get("gpu_gen_sec", 0.0)),
                "stratabox_total_ms": stratabox_total_ms,
                "auto_paused_count": auto_paused_turn1 + auto_paused_turn2,
            }
            return convs, rewards, per_traj_infos, step_meta


__all__ = [
    "LocalStrataBoxCluster",
    "PolicyGenerateFn",
    "StrataBoxSweEnv",
    "TrajectoryWAL",
    "create_empty_telemetry",
    "discover_stratabox_binary",
]
