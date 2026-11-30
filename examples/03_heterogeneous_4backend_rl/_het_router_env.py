"""Wave rollout and evaluation orchestrator (`HeterogeneousFourBackendEnv`) across 4 backends."""

from __future__ import annotations

import asyncio
import datetime
import inspect
import sys
import tempfile
import time
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _het_router_telemetry import (  # noqa: E402
    DEFAULT_BOOT_CONCURRENCY,
    PolicyGenerateFn,
    TrajectoryWAL,
    _avg,
    _is_timeout_exc,
    _p95,
    summarize_eval_entries,
)
from _het_router_verify import _RouterVerifyMixin  # noqa: E402
from stratabox import (  # noqa: E402
    BackendKind,
    ExecResult,
    LayerKind,
    StrataBoxClient,
    StrataBoxSandboxRunArgs,
)
from tasks import (  # noqa: E402
    ALL_TASKS,
    BACKEND_ORDER,
    BackendName,
    TaskSpec,
    build_native_run_args_dict,
    filter_tasks_by_backends,
    get_system_prompt,
    get_turn2_observation_prompt,
    get_user_prompt,
    parse_bash_cmd,
    route_task,
    stage_workspace_layers_dir,
)


class HeterogeneousFourBackendEnv(_RouterVerifyMixin):
    """Routes concurrent multi-task RL waves across `fncall`, `container`, `microvm`, and `fullvm`."""

    def __init__(
        self,
        *,
        backends: Sequence[BackendName] = BACKEND_ORDER,
        idle_auto_pause_ms_override: int | None = None,
        turn1_max_tokens: int = 140,
        code_max_tokens: int = 1024,
        max_gen_batch_size: int = 48,
    ) -> None:
        self.backends: tuple[BackendName, ...] = tuple(backends)
        self.idle_auto_pause_ms_override = idle_auto_pause_ms_override
        self.turn1_max_tokens = int(turn1_max_tokens)
        self.code_max_tokens = int(code_max_tokens)
        self.max_gen_batch_size = max(1, int(max_gen_batch_size))

    async def ensure_layers(
        self,
        client: StrataBoxClient,
        tasks: Sequence[TaskSpec] | None = None,
    ) -> dict[str, Any]:
        """Publish immutable EROFS workspace layers for selected stateful tasks."""
        selected = (
            filter_tasks_by_backends(ALL_TASKS, self.backends) if tasks is None else list(tasks)
        )
        t0 = time.perf_counter()
        uploaded = 0
        skipped = 0

        with tempfile.TemporaryDirectory(prefix="stratabox-4tier-layers-") as tmp_root:
            layer_dirs = stage_workspace_layers_dir(tmp_root, selected)
            for task in selected:
                if not task.layer_id or task.task_id not in layer_dirs:
                    continue
                if await client.layer_exists(task.layer_id):
                    skipped += 1
                    continue
                await client.upload_layer(
                    task.layer_id,
                    layer_dirs[task.task_id],
                    kind=LayerKind.WORKSPACE,
                )
                uploaded += 1

        elapsed = time.perf_counter() - t0
        catalog = await client.list_layers()
        return {
            "upload_sec": round(elapsed, 3),
            "uploaded": uploaded,
            "skipped": skipped,
            "catalog_total": len(catalog),
        }

    @staticmethod
    async def _invoke_policy(
        policy_generate_fn: PolicyGenerateFn,
        conversations: list[list[dict[str, str]]],
        *,
        max_new_tokens: int,
        temperature: float,
        greedy: bool,
        max_batch_size: int,
    ) -> dict[str, Any]:
        sig = inspect.signature(policy_generate_fn)
        accepts_max_bs = "max_batch_size" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        kwargs: dict[str, Any] = {
            "max_new_tokens": max_new_tokens,
            "temperature": temperature,
            "greedy": greedy,
        }
        if accepts_max_bs:
            kwargs["max_batch_size"] = max_batch_size

        if inspect.iscoroutinefunction(policy_generate_fn):
            return await policy_generate_fn(conversations, **kwargs)

        # Run synchronous GPU generation in a worker thread to keep the event loop responsive.
        res = await asyncio.to_thread(policy_generate_fn, conversations, **kwargs)
        if inspect.isawaitable(res):
            return await res
        return res

    @staticmethod
    def _init_wave_entries(tasks: Sequence[TaskSpec], group_size: int) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for g_idx, task in enumerate(tasks):
            for slot in range(group_size):
                entries.append(
                    {
                        "group_idx": g_idx,
                        "slot": slot,
                        "task": task,
                        "conv": [
                            {"role": "system", "content": get_system_prompt(task)},
                            {"role": "user", "content": get_user_prompt(task)},
                        ],
                        "sbx": None,
                        "turn1_reply": None,
                        "final_reply": "",
                        "clean_explore": True,
                        "bash_cmd": "",
                        "trunc_t1": False,
                        "trunc_final": False,
                        "gen_toks_t1": 0,
                        "gen_toks_final": 0,
                        "create_ms": 0.0,
                        "t1_exec_ms": 0.0,
                        "verify_ms": 0.0,
                        "stop_ms": 0.0,
                        "auto_pause_hits": 0,
                        "auto_resume_hits": 0,
                        "reclaimed_bytes": 0,
                        "total_paused_ms": 0,
                        "auto_resume_ms": 0,
                        "auto_resume_ms_samples": [],
                        "edge_id": "",
                        "sandbox_id": "fncall-stateless",
                        "info": {},
                        "reward": 0.0,
                    }
                )
        return entries

    @staticmethod
    async def _create_sandbox_entry(
        client: StrataBoxClient,
        e: dict[str, Any],
        *,
        idle_override: int | None,
        boot_sem: asyncio.Semaphore,
        telemetry: dict[str, Any] | None,
    ) -> None:
        task: TaskSpec = e["task"]
        pol = route_task(task)
        run_kw = build_native_run_args_dict(task, idle_auto_pause_ms_override=idle_override)
        run_kw["backend"] = BackendKind.from_code(pol.backend)
        run_args = StrataBoxSandboxRunArgs(**run_kw)
        async with boot_sem:
            t0 = time.perf_counter()
            sbx = await client.run_sandbox(run_args, timeout=pol.create_timeout_sec)
            e["create_ms"] = (time.perf_counter() - t0) * 1000.0
            e["sbx"] = sbx
            e["sandbox_id"] = sbx.id
            e["edge_id"] = sbx.edge_id
            if telemetry is not None and task.backend in telemetry:
                bt = telemetry[task.backend]
                bt["sandboxes_created"] += 1
                bt["create_ms"].append(e["create_ms"])
                if sbx.edge_id:
                    bt["edge_placements"][sbx.edge_id] = (
                        bt["edge_placements"].get(sbx.edge_id, 0) + 1
                    )

    @staticmethod
    async def _exec_turn1_entry(
        e: dict[str, Any],
        *,
        wave_tag: str,
        telemetry: dict[str, Any] | None,
    ) -> None:
        task: TaskSpec = e["task"]
        pol = route_task(task)
        sbx = e["sbx"]
        rep = e["turn1_reply"] or ""
        cmd = parse_bash_cmd(rep)
        premature = f"```{task.patch_lang}" in rep
        e["bash_cmd"] = cmd or ""
        e["clean_explore"] = bool(cmd) and (not premature)
        if not cmd:
            obs = get_turn2_observation_prompt(task, None)
        else:
            t0 = time.perf_counter()
            try:
                res: ExecResult = await sbx.run_shell(
                    cmd,
                    session_id="agent_main",
                    timeout=pol.exec_timeout_sec,
                    max_output_bytes=4096,
                    rollout_id=f"{wave_tag}-{task.task_id}-{e['slot']}",
                    step_seq=1,
                )
                e["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
                if res.auto_resumed:
                    ar_ms = int(res.auto_resume_ms)
                    e["auto_resume_ms_samples"].append(float(ar_ms))
                    e["auto_resume_ms"] = max(int(e["auto_resume_ms"]), ar_ms)
                if telemetry is not None and task.backend in telemetry:
                    telemetry[task.backend]["turn1_exec_ms"].append(e["t1_exec_ms"])
                comb = (
                    res.stdout + ("\n" + res.stderr if res.stderr else "")
                ).strip() or f"(exit_code={res.exit_code})"
                obs = get_turn2_observation_prompt(task, comb, exit_code=res.exit_code)
            except Exception as exc:  # noqa: BLE001
                e["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
                if telemetry is not None and task.backend in telemetry:
                    if _is_timeout_exc(exc):
                        telemetry[task.backend]["timeouts"] += 1
                    else:
                        telemetry[task.backend]["sandbox_errors"] += 1
                obs = get_turn2_observation_prompt(
                    task, f"ERROR: {type(exc).__name__}: {exc}", exit_code=-1
                )
        e["conv"].append({"role": "assistant", "content": rep})
        e["conv"].append({"role": "user", "content": obs})

    @staticmethod
    async def _stop_sandbox_entry(
        e: dict[str, Any],
        *,
        telemetry: dict[str, Any] | None,
    ) -> None:
        if e["sbx"] is None:
            return
        t0 = time.perf_counter()
        with suppress(Exception):
            await e["sbx"].stop()
        e["stop_ms"] = (time.perf_counter() - t0) * 1000.0
        if telemetry is not None and e["task"].backend in telemetry:
            telemetry[e["task"].backend]["stop_ms"].append(e["stop_ms"])

    async def rollout_concurrent_wave(
        self,
        client: StrataBoxClient,
        policy_generate_fn: PolicyGenerateFn,
        tasks: Sequence[TaskSpec],
        *,
        group_size: int = 4,
        greedy: bool = False,
        temperature: float = 0.85,
        wave_tag: str = "w01",
        telemetry: dict[str, Any] | None = None,
        capture_mid_fleet: bool = False,
        mid_fleet_delay_sec: float = 8.0,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Execute a multi-task heterogeneous wave concurrently across selected backends."""
        t_wave0 = time.perf_counter()
        entries = self._init_wave_entries(tasks, group_size)
        stateful_entries = [e for e in entries if e["task"].backend != "fncall"]
        fncall_entries = [e for e in entries if e["task"].backend == "fncall"]

        boot_sems: dict[BackendName, asyncio.Semaphore] = {
            b: asyncio.Semaphore(limit) for b, limit in DEFAULT_BOOT_CONCURRENCY.items()
        }
        pregate_sem = asyncio.Semaphore(16)
        fncall_exec_sem = asyncio.Semaphore(16)
        idle_override = 0 if greedy else self.idle_auto_pause_ms_override

        t_boot0 = time.perf_counter()
        boot_wall_ms = 0.0
        t1_exec_wall_ms = 0.0
        verify_wall_ms = 0.0
        stop_wall_ms = 0.0
        gpu_t1_sec = 0.0
        gpu_t2_sec = 0.0
        effective_gen_bs = len(entries)
        fleet_mid_snap: dict[str, Any] | None = None

        try:
            if stateful_entries:
                await asyncio.gather(
                    *(
                        self._create_sandbox_entry(
                            client,
                            e,
                            idle_override=idle_override,
                            boot_sem=boot_sems[e["task"].backend],
                            telemetry=telemetry,
                        )
                        for e in stateful_entries
                    )
                )
            boot_wall_ms = (time.perf_counter() - t_boot0) * 1000.0

            if stateful_entries:
                gen1 = await self._invoke_policy(
                    policy_generate_fn,
                    [e["conv"] for e in stateful_entries],
                    max_new_tokens=self.turn1_max_tokens,
                    temperature=temperature,
                    greedy=greedy,
                    max_batch_size=self.max_gen_batch_size,
                )
                gpu_t1_sec = float(gen1.get("gpu_gen_sec", 0.0))
                gen1_tokens = list(gen1.get("gen_token_counts", [0] * len(stateful_entries)))
                gen1_trunc = list(gen1.get("truncated_flags", [False] * len(stateful_entries)))
                for e, rep, tok_c, tr_f in zip(
                    stateful_entries, gen1["replies"], gen1_tokens, gen1_trunc
                ):
                    e["turn1_reply"] = rep
                    e["gen_toks_t1"] = int(tok_c)
                    e["trunc_t1"] = bool(tr_f)

                t_ex1 = time.perf_counter()
                await asyncio.gather(
                    *(
                        self._exec_turn1_entry(e, wave_tag=wave_tag, telemetry=telemetry)
                        for e in stateful_entries
                    )
                )
                t1_exec_wall_ms = (time.perf_counter() - t_ex1) * 1000.0

            all_code_entries = stateful_entries + fncall_entries
            if all_code_entries:
                gen2_task = asyncio.create_task(
                    self._invoke_policy(
                        policy_generate_fn,
                        [e["conv"] for e in all_code_entries],
                        max_new_tokens=self.code_max_tokens,
                        temperature=temperature,
                        greedy=greedy,
                        max_batch_size=self.max_gen_batch_size,
                    )
                )
                if capture_mid_fleet and stateful_entries:
                    await asyncio.sleep(mid_fleet_delay_sec)
                    if not gen2_task.done():
                        with suppress(Exception):
                            snap = await client.get_fleet_snapshot()
                            fleet_mid_snap = {
                                "total_running": snap.total_running_sandboxes,
                                "total_paused": snap.total_paused_sandboxes,
                                "total_auto_pause_count": snap.total_auto_pause_count,
                                "total_reclaimed_mb": round(
                                    snap.total_reclaimed_bytes / (1024 * 1024), 2
                                ),
                            }
                gen2 = await gen2_task
                gpu_t2_sec = float(gen2.get("gpu_gen_sec", 0.0))
                effective_gen_bs = int(gen2.get("effective_batch_size", len(all_code_entries)))
                gen2_tokens = list(gen2.get("gen_token_counts", [0] * len(all_code_entries)))
                gen2_trunc = list(gen2.get("truncated_flags", [False] * len(all_code_entries)))

                for e, rep, tok_c, tr_f in zip(
                    all_code_entries, gen2["replies"], gen2_tokens, gen2_trunc
                ):
                    e["final_reply"] = rep
                    e["gen_toks_final"] = int(tok_c)
                    e["trunc_final"] = bool(tr_f)
                    e["conv"].append({"role": "assistant", "content": rep})

            t_ver0 = time.perf_counter()
            await asyncio.gather(
                *(
                    self._verify_entry(
                        client,
                        e,
                        wave_tag=wave_tag,
                        pregate_sem=pregate_sem,
                        fncall_exec_sem=fncall_exec_sem,
                        telemetry=telemetry,
                    )
                    for e in entries
                )
            )
            verify_wall_ms = (time.perf_counter() - t_ver0) * 1000.0
        finally:
            t_stop0 = time.perf_counter()
            if stateful_entries:
                await asyncio.gather(
                    *(
                        self._stop_sandbox_entry(e, telemetry=telemetry)
                        for e in stateful_entries
                    )
                )
            stop_wall_ms = (time.perf_counter() - t_stop0) * 1000.0

        all_ar_samples = [ms for e in entries for ms in e["auto_resume_ms_samples"]]
        wave_meta = {
            "total_trajectories": len(entries),
            "concurrent_stateful_sandboxes": len(stateful_entries),
            "boot_wall_ms": round(boot_wall_ms, 1),
            "t1_exec_wall_ms": round(t1_exec_wall_ms, 1),
            "verify_wall_ms": round(verify_wall_ms, 1),
            "stop_wall_ms": round(stop_wall_ms, 1),
            "gpu_t1_sec": round(gpu_t1_sec, 2),
            "gpu_t2_sec": round(gpu_t2_sec, 2),
            "effective_gen_bs": effective_gen_bs,
            "avg_auto_resume_ms": _avg(all_ar_samples),
            "p95_auto_resume_ms": _p95(all_ar_samples),
            "wave_rollout_sec": round(time.perf_counter() - t_wave0, 2),
            "fleet_mid_snap": fleet_mid_snap,
        }
        return entries, wave_meta

    async def evaluate_concurrent(
        self,
        client: StrataBoxClient,
        policy_generate_fn: PolicyGenerateFn,
        tasks: Sequence[TaskSpec],
        *,
        wave_num: int,
        phase_suffix: str,
        wal: TrajectoryWAL,
        telemetry: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Run deterministic greedy evaluation across selected train and holdout tasks."""
        entries, meta = await self.rollout_concurrent_wave(
            client,
            policy_generate_fn,
            tasks,
            group_size=1,
            greedy=True,
            temperature=0.0,
            wave_tag=f"eval_{phase_suffix}",
            telemetry=telemetry,
            capture_mid_fleet=False,
        )
        now_iso = datetime.datetime.now(datetime.UTC).isoformat()
        wal.append_trajectories(
            [
                {
                    "timestamp": now_iso,
                    "split": f"eval_{e['task'].split}_{phase_suffix}",
                    "wave": wave_num,
                    **e["info"],
                    "advantage": 0.0,
                    "messages": e["conv"],
                }
                for e in entries
            ]
        )
        train_eval = summarize_eval_entries(
            [e for e in entries if e["task"].split == "train"], backends=self.backends
        )
        holdout_eval = summarize_eval_entries(
            [e for e in entries if e["task"].split == "holdout"], backends=self.backends
        )
        return train_eval, holdout_eval, meta
