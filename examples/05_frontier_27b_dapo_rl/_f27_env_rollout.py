"""3-turn iterative self-debug wave rollout orchestrator (`Frontier3TurnEnv`)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from typing import Any

from stratabox import (
    BackendKind,
    StrataBoxClient,
    StrataBoxSandboxRunArgs,
)

import frontier_tasks as fspec
from _f27_env_preflight import _FrontierPreflightMixin
from _f27_env_verify import _FrontierVerifyMixin
from _f27_env_wal import (
    DEFAULT_BOOT_CONCURRENCY,
    PolicyGenerateFn,
    _invoke_policy,
)
from frontier_tasks import (
    ALL_TASKS,
    FNCALL_PUBLIC_TESTS,
    PUBLIC_TEST_CMDS,
    BackendName,
    TaskSpec,
)


class Frontier3TurnEnv(_FrontierPreflightMixin, _FrontierVerifyMixin):
    """Concurrent 3-turn self-debug 4-backend RL environment on StrataBox."""

    def __init__(
        self,
        client: StrataBoxClient,
        *,
        tasks: Sequence[TaskSpec] = ALL_TASKS,
        turn1_max_tokens: int = 140,
        code_max_tokens: int = 1536,
        max_gen_batch_size: int = 48,
        boot_concurrency: dict[BackendName, int] | None = None,
    ) -> None:
        self.client = client
        self.tasks = tuple(tasks)
        self.turn1_max_tokens = int(turn1_max_tokens)
        self.code_max_tokens = int(code_max_tokens)
        self.max_gen_batch_size = max(1, int(max_gen_batch_size))
        self.boot_concurrency = dict(boot_concurrency or DEFAULT_BOOT_CONCURRENCY)
        self._pregate_sem = asyncio.Semaphore(16)
        self._fncall_sem = asyncio.Semaphore(16)

    async def rollout_3turn_wave(
        self,
        tasks: Sequence[TaskSpec],
        *,
        policy_fn: PolicyGenerateFn,
        group_size: int = 6,
        greedy: bool = False,
        temperature: float = 0.80,
        telemetry: dict[BackendName, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Execute one concurrent 3-turn self-debug wave across all selected tasks."""
        t_wave0 = time.perf_counter()
        entries: list[dict[str, Any]] = []
        for g_idx, task in enumerate(tasks):
            for r_idx in range(group_size):
                entries.append(
                    {
                        "group_idx": g_idx,
                        "rollout_idx": r_idx,
                        "task": task,
                        "conv": fspec.build_turn1_messages(task),
                        "sbx": None,
                        "sandbox_id": None,
                        "edge_id": None,
                        "create_ms": 0.0,
                        "t1_exec_ms": 0.0,
                        "selftest_ms": 0.0,
                        "verify_ms": 0.0,
                        "stop_ms": 0.0,
                        "clean_explore": task.backend == "fncall",
                        "turn1_reply": "",
                        "trunc_t1": False,
                        "gen_toks_t1": 0,
                        "draft_code": None,
                        "final_code": None,
                        "final_reply": "",
                        "trunc_final": False,
                        "gen_toks_final": 0,
                        "syntax_ok": False,
                        "public_passed_t2": False,
                        "self_debug_triggered": False,
                        "self_debug_recovered": False,
                        "auto_pause_hits": 0,
                        "auto_resume_hits": 0,
                        "auto_resume_ms": 0.0,
                        "reclaimed_bytes": 0,
                    }
                )

        stateful_entries = [e for e in entries if e["task"].backend != "fncall"]
        boot_sems = {b: asyncio.Semaphore(self.boot_concurrency[b]) for b in ("container", "microvm", "fullvm")}

        async def _create_one(e: dict[str, Any]) -> None:
            task: TaskSpec = e["task"]
            pol = fspec.route_task(task)
            # Keep idle_auto_pause_ms enabled during greedy evaluation so long decode passes
            # pause idle sandboxes rather than hitting the active sandbox TTL.
            run_kw = fspec.build_native_run_args_dict(task)
            run_kw["backend"] = BackendKind.from_code(pol.backend)
            run_args = StrataBoxSandboxRunArgs(**run_kw)
            async with boot_sems[task.backend]:
                t0 = time.perf_counter()
                sbx = await self.client.run_sandbox(run_args, timeout=pol.create_timeout_sec)
                e["create_ms"] = (time.perf_counter() - t0) * 1000.0
                e["sbx"] = sbx
                e["sandbox_id"] = sbx.id
                e["edge_id"] = sbx.edge_id
                if telemetry is not None:
                    bt = telemetry[task.backend]
                    bt["sandboxes_created"] += 1
                    bt["create_ms"].append(e["create_ms"])
                    bt["edge_placements"][sbx.edge_id] = bt["edge_placements"].get(sbx.edge_id, 0) + 1

        t_boot0 = time.perf_counter()
        gpu_t1_sec = 0.0
        gpu_t2_sec = 0.0
        gpu_t3_sec = 0.0
        t1_exec_wall_ms = 0.0
        selftest_wall_ms = 0.0
        verify_wall_ms = 0.0
        stop_wall_ms = 0.0
        eff_bs = len(entries)

        try:
            boot_task = asyncio.gather(*(_create_one(e) for e in stateful_entries)) if stateful_entries else None
            if stateful_entries:
                gen1_task = _invoke_policy(
                    policy_fn,
                    [e["conv"] for e in stateful_entries],
                    max_new_tokens=self.turn1_max_tokens,
                    temperature=temperature,
                    greedy=greedy,
                    max_batch_size=self.max_gen_batch_size,
                )
                assert boot_task is not None
                await boot_task
                boot_wall_ms = (time.perf_counter() - t_boot0) * 1000.0
                gen1 = await gen1_task
                gpu_t1_sec = float(gen1["gpu_gen_sec"])

                for e, reply, gtok, trunc in zip(
                    stateful_entries, gen1["replies"], gen1["gen_token_counts"], gen1["truncated_flags"]
                ):
                    e["turn1_reply"] = reply
                    e["gen_toks_t1"] = int(gtok)
                    e["trunc_t1"] = bool(trunc)
                    e["conv"].append({"role": "assistant", "content": reply})

                t_t1 = time.perf_counter()

                async def _exec_t1(e: dict[str, Any]) -> None:
                    task: TaskSpec = e["task"]
                    pol = fspec.route_task(task)
                    cmd = fspec.extract_bash_command(e["turn1_reply"])
                    e["clean_explore"] = bool(cmd)
                    if not cmd:
                        e["conv"].append(
                            {
                                "role": "user",
                                "content": (
                                    f"No valid <bash> command detected. Output the complete fixed "
                                    f"`{task.target_file}` inside ```{task.patch_lang} ... ```."
                                ),
                            }
                        )
                        return
                    t0 = time.perf_counter()
                    try:
                        res = await e["sbx"].run_shell(
                            cmd,
                            session_id="agent_explore",
                            timeout=pol.exec_timeout_sec,
                            max_output_bytes=4096,
                        )
                        e["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
                        wake_ms = float(getattr(res, "auto_resume_ms", 0.0) or 0.0)
                        if wake_ms > 0:
                            e["auto_resume_ms"] += wake_ms
                            if telemetry is not None:
                                telemetry[task.backend]["auto_resume_ms"].append(wake_ms)
                        obs = ((res.stdout or "") + ("\n" + res.stderr if res.stderr else "")).strip()
                        if len(obs) > 2200:
                            obs = obs[:1200] + "\n...[truncated]...\n" + obs[-900:]
                        e["conv"].append(
                            {
                                "role": "user",
                                "content": (
                                    f"Sandbox execution output (exit_code={res.exit_code}):\n```\n{obs}\n```\n"
                                    f"Summarize the root cause in one sentence, then output the complete fixed "
                                    f"`{task.target_file}` inside ```{task.patch_lang} ... ```."
                                ),
                            }
                        )
                    except Exception as exc:
                        e["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
                        e["conv"].append(
                            {
                                "role": "user",
                                "content": (
                                    f"Inspection command raised {type(exc).__name__}: {str(exc)[:200]}\n"
                                    f"Output the complete fixed `{task.target_file}` inside ```{task.patch_lang} ... ```."
                                ),
                            }
                        )
                    if telemetry is not None:
                        telemetry[task.backend]["turn1_exec_ms"].append(e["t1_exec_ms"])

                await asyncio.gather(*(_exec_t1(e) for e in stateful_entries))
                t1_exec_wall_ms = (time.perf_counter() - t_t1) * 1000.0
            else:
                boot_wall_ms = 0.0

            gen2 = await _invoke_policy(
                policy_fn,
                [e["conv"] for e in entries],
                max_new_tokens=self.code_max_tokens,
                temperature=temperature,
                greedy=greedy,
                max_batch_size=self.max_gen_batch_size,
            )
            gpu_t2_sec = float(gen2["gpu_gen_sec"])
            eff_bs = int(gen2.get("effective_batch_size", len(entries)))

            for e, reply, gtok, trunc in zip(
                entries, gen2["replies"], gen2["gen_token_counts"], gen2["truncated_flags"]
            ):
                e["final_reply"] = reply
                e["gen_toks_final"] = int(gtok)
                e["trunc_final"] = bool(trunc)
                e["conv"].append({"role": "assistant", "content": reply})

            t_st0 = time.perf_counter()

            async def _selftest_t2(e: dict[str, Any]) -> None:
                task: TaskSpec = e["task"]
                pol = fspec.route_task(task)
                code, fence_unclosed = fspec.extract_code_block(e["final_reply"], task.patch_lang)
                e["draft_code"] = code
                e["final_code"] = code
                if not code:
                    e["syntax_ok"] = False
                    e["public_passed_t2"] = False
                    e["self_debug_triggered"] = True
                    e["conv"].append(
                        {
                            "role": "user",
                            "content": (
                                f"No valid ```{task.patch_lang} code block detected (fence_unclosed={fence_unclosed}). "
                                f"Output the complete runnable `{task.target_file}`."
                            ),
                        }
                    )
                    return

                syn_ok, pg_ms, warm_hit, syn_err = await self._run_syntax_pregate(code, task.patch_lang, task.task_id)
                if telemetry is not None:
                    bt = telemetry[task.backend]
                    bt["pregate_calls"] += 1
                    bt["pregate_ms"].append(pg_ms)
                    if warm_hit:
                        bt["pregate_warm_hits"] += 1
                    if not syn_ok:
                        bt["pregate_rejects"] += 1
                e["syntax_ok"] = syn_ok
                if not syn_ok:
                    e["public_passed_t2"] = False
                    e["self_debug_triggered"] = True
                    e["conv"].append(
                        {"role": "user", "content": fspec.build_self_debug_prompt(task, "syntax pre-check", 1, syn_err)}
                    )
                    return

                t0 = time.perf_counter()
                if task.backend == "fncall":
                    rc_pub, out_pub, dt_ms = await self._run_fncall_python_script(
                        code, FNCALL_PUBLIC_TESTS[task.task_id], timeout_sec=12.0
                    )
                    e["selftest_ms"] = dt_ms
                    if rc_pub == 0:
                        e["public_passed_t2"] = True
                    else:
                        e["public_passed_t2"] = False
                        e["self_debug_triggered"] = True
                        e["conv"].append(
                            {"role": "user", "content": fspec.build_self_debug_prompt(task, "public self-test", rc_pub, out_pub)}
                        )
                else:
                    mode = 0o755 if task.patch_lang == "bash" else 0o644
                    try:
                        await e["sbx"].write_file(
                            task.target_file, code + "\n", mode=mode, create_dirs=True, timeout=pol.exec_timeout_sec
                        )
                        res_pub = await e["sbx"].run_shell(
                            PUBLIC_TEST_CMDS[task.task_id],
                            session_id="agent_selftest",
                            timeout=pol.exec_timeout_sec,
                            max_output_bytes=4096,
                        )
                        e["selftest_ms"] = (time.perf_counter() - t0) * 1000.0
                        wake_ms = float(getattr(res_pub, "auto_resume_ms", 0.0) or 0.0)
                        if wake_ms > 0:
                            e["auto_resume_ms"] += wake_ms
                            if telemetry is not None:
                                telemetry[task.backend]["auto_resume_ms"].append(wake_ms)
                        if res_pub.exit_code == 0:
                            e["public_passed_t2"] = True
                        else:
                            e["public_passed_t2"] = False
                            e["self_debug_triggered"] = True
                            out_pub = ((res_pub.stdout or "") + ("\n" + res_pub.stderr if res_pub.stderr else "")).strip()
                            e["conv"].append(
                                {
                                    "role": "user",
                                    "content": fspec.build_self_debug_prompt(
                                        task, "public self-test", res_pub.exit_code, out_pub
                                    ),
                                }
                            )
                    except Exception as exc:
                        e["selftest_ms"] = (time.perf_counter() - t0) * 1000.0
                        e["public_passed_t2"] = False
                        e["self_debug_triggered"] = True
                        e["conv"].append(
                            {
                                "role": "user",
                                "content": fspec.build_self_debug_prompt(
                                    task, "public self-test error", 1, f"{type(exc).__name__}: {exc}"
                                ),
                            }
                        )
                if telemetry is not None:
                    telemetry[task.backend]["selftest_ms"].append(e["selftest_ms"])

            await asyncio.gather(*(_selftest_t2(e) for e in entries))
            selftest_wall_ms = (time.perf_counter() - t_st0) * 1000.0

            need_repair = [e for e in entries if e["self_debug_triggered"]]
            if need_repair:
                gen3 = await _invoke_policy(
                    policy_fn,
                    [e["conv"] for e in need_repair],
                    max_new_tokens=self.code_max_tokens,
                    temperature=temperature,
                    greedy=greedy,
                    max_batch_size=self.max_gen_batch_size,
                )
                gpu_t3_sec = float(gen3["gpu_gen_sec"])
                for e, reply, gtok, trunc in zip(
                    need_repair, gen3["replies"], gen3["gen_token_counts"], gen3["truncated_flags"]
                ):
                    e["final_reply"] = reply
                    e["gen_toks_final"] = int(gtok)
                    e["trunc_final"] = bool(trunc)
                    e["conv"].append({"role": "assistant", "content": reply})

            t_ver0 = time.perf_counter()
            await asyncio.gather(*(self._verify_final_entry(e, telemetry) for e in entries))
            verify_wall_ms = (time.perf_counter() - t_ver0) * 1000.0
        finally:
            t_st = time.perf_counter()
            await asyncio.gather(*(self._stop_stateful_entry(e, telemetry) for e in stateful_entries))
            stop_wall_ms = (time.perf_counter() - t_st) * 1000.0

        wave_meta = {
            "concurrent_stateful_sandboxes": len(stateful_entries),
            "boot_wall_ms": round(boot_wall_ms, 1),
            "t1_exec_wall_ms": round(t1_exec_wall_ms, 1),
            "selftest_wall_ms": round(selftest_wall_ms, 1),
            "verify_wall_ms": round(verify_wall_ms, 1),
            "stop_wall_ms": round(stop_wall_ms, 1),
            "gpu_t1_sec": round(gpu_t1_sec, 2),
            "gpu_t2_sec": round(gpu_t2_sec, 2),
            "gpu_t3_sec": round(gpu_t3_sec, 2),
            "self_debug_triggered": sum(1 for e in entries if e["self_debug_triggered"]),
            "self_debug_recovered": sum(1 for e in entries if e["self_debug_recovered"]),
            "effective_gen_bs": eff_bs,
            "wave_rollout_sec": round(time.perf_counter() - t_wave0, 2),
        }
        return entries, wave_meta
