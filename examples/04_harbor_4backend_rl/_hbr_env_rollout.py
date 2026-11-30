"""Concurrent multi-task wave rollout orchestration for `HarborFourBackendEnv`."""

from __future__ import annotations

import asyncio
import inspect
import shutil
import time
import uuid
from collections.abc import Sequence
from contextlib import suppress
from typing import TYPE_CHECKING, Any

from stratabox import StrataBoxClient, StrataBoxError

from _hbr_env_telemetry import (
    DEFAULT_CODE_MAX_TOKENS,
    DEFAULT_TURN1_MAX_TOKENS,
    PolicyGenerateFn,
)
from _hbr_env_verify import exec_turn1_entry, verify_harbor_entry
from harbor_tasks import (
    BackendName,
    TaskSpec,
    get_system_prompt,
    get_user_prompt,
)

if TYPE_CHECKING:
    from harbor_env import HarborFourBackendEnv


async def invoke_policy(
    policy_generate_fn: PolicyGenerateFn,
    conversations: list[list[dict[str, str]]],
    *,
    max_new_tokens: int,
    temperature: float,
    greedy: bool,
    max_batch_size: int = 48,
) -> dict[str, Any]:
    """Call a sync or async policy generation callable with optional `max_batch_size`."""
    call_kwargs: dict[str, Any] = {
        "max_new_tokens": max_new_tokens,
        "temperature": temperature,
        "greedy": greedy,
    }
    try:
        sig = inspect.signature(policy_generate_fn)
        if "max_batch_size" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            call_kwargs["max_batch_size"] = max_batch_size
    except (TypeError, ValueError):
        pass

    if inspect.iscoroutinefunction(policy_generate_fn):
        return await policy_generate_fn(conversations, **call_kwargs)

    out = await asyncio.to_thread(policy_generate_fn, conversations, **call_kwargs)
    if inspect.isawaitable(out):
        return await out
    return out


def _build_wave_entries(
    env_mgr: HarborFourBackendEnv,
    tasks: Sequence[TaskSpec],
    *,
    group_size: int,
    greedy: bool,
    wave_tag: str,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for g_idx, task in enumerate(tasks):
        disable_ap = greedy or (task.backend == "fncall")
        for slot in range(group_size):
            sid = f"h4b-{wave_tag}-{task.task_id[:14]}-{slot}-{uuid.uuid4().hex[:5]}"
            tdir = env_mgr.trials_dir / sid
            henv, tp = env_mgr.create_routed_env(
                task,
                sid,
                tdir,
                disable_auto_pause=disable_ap,
            )
            entries.append(
                {
                    "group_idx": g_idx,
                    "slot": slot,
                    "task": task,
                    "harbor_task": env_mgr.harbor_tasks[task.task_id],
                    "env": henv,
                    "trial_paths": tp,
                    "trial_dir": tdir,
                    "conv": [
                        {"role": "system", "content": get_system_prompt(task)},
                        {"role": "user", "content": get_user_prompt(task)},
                    ],
                    "turn1_reply": None,
                    "final_reply": "",
                    "bash_cmd": "",
                    "clean_explore": True,
                    "trunc_t1": False,
                    "trunc_final": False,
                    "gen_toks_t1": 0,
                    "gen_toks_final": 0,
                    "start_ms": 0.0,
                    "t1_exec_ms": 0.0,
                    "verify_ms": 0.0,
                    "stop_ms": 0.0,
                    "auto_pause_hits": 0,
                    "auto_resume_hits": 0,
                    "reclaimed_bytes": 0,
                    "edge_id": "",
                    "sandbox_id": "fncall-stateless",
                    "info": {},
                    "reward": 0.0,
                }
            )
    return entries


async def execute_rollout_wave(
    env_mgr: HarborFourBackendEnv,
    sb_client: StrataBoxClient,
    policy_generate_fn: PolicyGenerateFn,
    tasks: Sequence[TaskSpec],
    *,
    group_size: int = 4,
    temperature: float = 0.85,
    greedy: bool = False,
    turn1_max_tokens: int = DEFAULT_TURN1_MAX_TOKENS,
    code_max_tokens: int = DEFAULT_CODE_MAX_TOKENS,
    max_gen_batch_size: int = 48,
    telemetry: dict[str, Any] | None = None,
    wave_tag: str = "w01",
    record_telemetry: bool = True,
    capture_mid_fleet: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run a concurrent multi-task Harbor rollout wave across `len(tasks) * group_size` trials."""
    t_wave0 = time.perf_counter()
    tel_per_backend = (
        telemetry["per_backend"] if (telemetry is not None and record_telemetry) else None
    )
    tel_pregate = (
        telemetry["fncall_pregate"] if (telemetry is not None and record_telemetry) else None
    )

    entries = _build_wave_entries(
        env_mgr,
        tasks,
        group_size=group_size,
        greedy=greedy,
        wave_tag=wave_tag,
    )
    stateful_entries = [e for e in entries if e["task"].backend != "fncall"]
    fncall_entries = [e for e in entries if e["task"].backend == "fncall"]

    start_sems: dict[BackendName, asyncio.Semaphore] = {
        "fncall": asyncio.Semaphore(16),
        "container": asyncio.Semaphore(12),
        "microvm": asyncio.Semaphore(8),
        "fullvm": asyncio.Semaphore(6),
    }
    pregate_sem = asyncio.Semaphore(16)
    verify_sems: dict[BackendName, asyncio.Semaphore] = {
        "fncall": asyncio.Semaphore(12),
        "container": asyncio.Semaphore(12),
        "microvm": asyncio.Semaphore(8),
        "fullvm": asyncio.Semaphore(6),
    }

    async def _start_one(entry: dict[str, Any]) -> None:
        backend: BackendName = entry["task"].backend
        async with start_sems[backend]:
            t0 = time.perf_counter()
            await entry["env"].start(force_build=False)
            entry["start_ms"] = (time.perf_counter() - t0) * 1000.0
            sbx = getattr(entry["env"], "sandbox", None)
            if sbx is not None:
                entry["sandbox_id"] = sbx.id
                entry["edge_id"] = sbx.edge_id
            else:
                entry["edge_id"] = "fncall-pool"
            if tel_per_backend is not None and backend in tel_per_backend:
                bt = tel_per_backend[backend]
                bt["sandboxes_created"] += 1
                bt["start_ms"].append(entry["start_ms"])
                bt["edge_placements"][entry["edge_id"]] = (
                    bt["edge_placements"].get(entry["edge_id"], 0) + 1
                )

    t_start0 = time.perf_counter()
    fleet_mid_snap: dict[str, Any] | None = None
    start_wall_ms = 0.0
    t1_exec_wall_ms = 0.0
    verify_wall_ms = 0.0
    gpu_t1_sec = 0.0
    gpu_t2_sec = 0.0
    effective_gen_bs = len(entries)

    try:
        await asyncio.gather(*[_start_one(e) for e in entries])
        start_wall_ms = (time.perf_counter() - t_start0) * 1000.0

        if stateful_entries:
            gen1 = await env_mgr._invoke_policy(
                policy_generate_fn,
                [e["conv"] for e in stateful_entries],
                max_new_tokens=turn1_max_tokens,
                temperature=temperature,
                greedy=greedy,
                max_batch_size=max_gen_batch_size,
            )
            gpu_t1_sec = float(gen1.get("gpu_gen_sec", 0.0))
            t1_tok_counts = gen1.get("gen_token_counts", [0] * len(stateful_entries))
            t1_trunc_flags = gen1.get("truncated_flags", [False] * len(stateful_entries))
            for e, rep, tok_c, tr_f in zip(
                stateful_entries,
                gen1["replies"],
                t1_tok_counts,
                t1_trunc_flags,
                strict=True,
            ):
                e["turn1_reply"] = rep
                e["gen_toks_t1"] = int(tok_c)
                e["trunc_t1"] = bool(tr_f)

            t_ex1 = time.perf_counter()
            await asyncio.gather(*[exec_turn1_entry(e, tel_per_backend) for e in stateful_entries])
            t1_exec_wall_ms = (time.perf_counter() - t_ex1) * 1000.0

        all_code_entries = stateful_entries + fncall_entries
        gen2_task = asyncio.create_task(
            env_mgr._invoke_policy(
                policy_generate_fn,
                [e["conv"] for e in all_code_entries],
                max_new_tokens=code_max_tokens,
                temperature=temperature,
                greedy=greedy,
                max_batch_size=max_gen_batch_size,
            )
        )
        if capture_mid_fleet:
            await asyncio.sleep(8.0)
            if not gen2_task.done():
                with suppress(StrataBoxError, OSError, TimeoutError):
                    snap = await sb_client.get_fleet_snapshot()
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

        t2_tok_counts = gen2.get("gen_token_counts", [0] * len(all_code_entries))
        t2_trunc_flags = gen2.get("truncated_flags", [False] * len(all_code_entries))
        for e, rep, tok_c, tr_f in zip(
            all_code_entries,
            gen2["replies"],
            t2_tok_counts,
            t2_trunc_flags,
            strict=True,
        ):
            e["final_reply"] = rep
            e["gen_toks_final"] = int(tok_c)
            e["trunc_final"] = bool(tr_f)
            e["conv"].append({"role": "assistant", "content": rep})

        t_ver0 = time.perf_counter()
        await asyncio.gather(
            *[
                verify_harbor_entry(
                    env_mgr,
                    sb_client,
                    e,
                    pregate_sem=pregate_sem,
                    verify_sems=verify_sems,
                    tel_per_backend=tel_per_backend,
                    tel_pregate=tel_pregate,
                )
                for e in entries
            ]
        )
        verify_wall_ms = (time.perf_counter() - t_ver0) * 1000.0
    finally:

        async def _stop_one(entry: dict[str, Any]) -> None:
            t0 = time.perf_counter()
            with suppress(Exception):
                await entry["env"].stop(delete=True)
            entry["stop_ms"] = (time.perf_counter() - t0) * 1000.0
            if tel_per_backend is not None and entry["task"].backend in tel_per_backend:
                tel_per_backend[entry["task"].backend]["stop_ms"].append(entry["stop_ms"])
            shutil.rmtree(entry["trial_dir"], ignore_errors=True)

        t_stop0 = time.perf_counter()
        await asyncio.gather(*[_stop_one(e) for e in entries])
        stop_wall_ms = (time.perf_counter() - t_stop0) * 1000.0

    wave_meta = {
        "total_trajectories": len(entries),
        "concurrent_stateful_sandboxes": len(stateful_entries),
        "start_wall_ms": round(start_wall_ms, 1),
        "t1_exec_wall_ms": round(t1_exec_wall_ms, 1),
        "verify_wall_ms": round(verify_wall_ms, 1),
        "stop_wall_ms": round(stop_wall_ms, 1),
        "gpu_t1_sec": round(gpu_t1_sec, 2),
        "gpu_t2_sec": round(gpu_t2_sec, 2),
        "effective_gen_bs": effective_gen_bs,
        "wave_rollout_sec": round(time.perf_counter() - t_wave0, 2),
        "fleet_mid_snap": fleet_mid_snap,
    }
    return entries, wave_meta
