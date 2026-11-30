"""Oracle preflight verification across all configured Harbor backends."""

from __future__ import annotations

import shutil
import time
import uuid
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from harbor.verifier.verifier import RewardFileNotFoundError, Verifier
from stratabox import StrataBoxClient

from _hbr_env_telemetry import _read_verifier_meta
from harbor_tasks import ALL_TASKS, TaskSpec, filter_tasks_by_backends

if TYPE_CHECKING:
    from harbor_env import HarborFourBackendEnv


async def _check_buggy_baseline(
    env_mgr: HarborFourBackendEnv,
    task: TaskSpec,
) -> tuple[float, int]:
    htask = env_mgr.harbor_tasks[task.task_id]
    sid_bad = f"pf-bad-{task.task_id[:16]}-{uuid.uuid4().hex[:6]}"
    td_bad = env_mgr.trials_dir / sid_bad
    env_bad, tp_bad = env_mgr.create_routed_env(
        task, sid_bad, td_bad, disable_auto_pause=True
    )
    await env_bad.start(force_build=False)
    try:
        if task.backend == "fncall":
            stub = td_bad / "stub.py"
            stub.write_text("pass\n", encoding="utf-8")
            await env_bad.upload_file(stub, task.target_file)
        try:
            vres_bad = await Verifier(
                task=htask, trial_paths=tp_bad, environment=env_bad
            ).verify()
            bad_rmap = vres_bad.rewards or {}
            bad_ratio = float(bad_rmap.get("reward", 0.0))
            bad_all = int(bad_rmap.get("all_passed", 0))
        except RewardFileNotFoundError:
            bad_ratio = 0.0
            bad_all = 0
        return bad_ratio, bad_all
    finally:
        await env_bad.stop(delete=True)
        shutil.rmtree(td_bad, ignore_errors=True)


async def _check_oracle_solution(
    env_mgr: HarborFourBackendEnv,
    task: TaskSpec,
) -> dict[str, Any]:
    htask = env_mgr.harbor_tasks[task.task_id]
    sid_ok = f"pf-ok-{task.task_id[:16]}-{uuid.uuid4().hex[:6]}"
    td_ok = env_mgr.trials_dir / sid_ok
    env_ok, tp_ok = env_mgr.create_routed_env(
        task, sid_ok, td_ok, disable_auto_pause=True
    )
    t0 = time.perf_counter()
    await env_ok.start(force_build=False)
    st_ms = (time.perf_counter() - t0) * 1000.0
    try:
        patch_file = td_ok / ("oracle.sh" if task.patch_lang == "bash" else "oracle.py")
        patch_file.write_text(task.oracle_solution.rstrip() + "\n", encoding="utf-8")
        if task.patch_lang == "bash":
            patch_file.chmod(0o755)
        await env_ok.upload_file(patch_file, task.target_file)

        t_v = time.perf_counter()
        vres_ok = await Verifier(
            task=htask, trial_paths=tp_ok, environment=env_ok
        ).verify()
        vf_ms = (time.perf_counter() - t_v) * 1000.0

        ok_rmap = vres_ok.rewards or {}
        ok_ratio = float(ok_rmap.get("reward", 0.0))
        ok_all = int(ok_rmap.get("all_passed", 0))
        iso_ok = int(ok_rmap.get("isolation_ok", 1))
        vmeta = _read_verifier_meta(tp_ok)
        iso_note = str(vmeta.get("isolation_note", f"{task.backend}_ok"))

        dl_txt = td_ok / "dl_reward.txt"
        await env_ok.download_file("/logs/verifier/reward.txt", dl_txt)
        dl_val = float(dl_txt.read_text(encoding="utf-8").strip())
        dl_match = abs(dl_val - ok_ratio) < 1e-4
    finally:
        t_sp = time.perf_counter()
        await env_ok.stop(delete=True)
        sp_ms = (time.perf_counter() - t_sp) * 1000.0
        shutil.rmtree(td_ok, ignore_errors=True)

    return {
        "ok_ratio": ok_ratio,
        "ok_all": ok_all,
        "iso_ok": iso_ok,
        "iso_note": iso_note,
        "dl_match": dl_match,
        "st_ms": st_ms,
        "vf_ms": vf_ms,
        "sp_ms": sp_ms,
    }


async def run_harbor_oracle_preflight(
    env_mgr: HarborFourBackendEnv,
    sb_client: StrataBoxClient,
    tasks: Sequence[TaskSpec] | None = None,
) -> dict[str, Any]:
    """Verify buggy baseline < 1.0 and oracle == 1.0 (+ backend isolation) across tasks."""
    selected_tasks = (
        list(tasks)
        if tasks is not None
        else filter_tasks_by_backends(ALL_TASKS, env_mgr.backends)
    )
    t_all = time.perf_counter()
    per_task: dict[str, Any] = {}
    per_backend_counts: dict[str, dict[str, int]] = {
        b: {"passed": 0, "total": 0} for b in env_mgr.backends
    }

    for task in selected_tasks:
        per_backend_counts[task.backend]["total"] += 1

        syn_ok, syn_ms, syn_warm = await env_mgr.run_fncall_syntax_pregate(
            sb_client, task.oracle_solution, task.patch_lang, task_id=task.task_id
        )
        if not syn_ok:
            raise RuntimeError(f"FnCall syntax pre-gate failed on oracle for {task.task_id}")

        bad_ratio, bad_all = await _check_buggy_baseline(env_mgr, task)
        ok_res = await _check_oracle_solution(env_mgr, task)

        passed = (
            bad_all == 0
            and bad_ratio < 1.0
            and ok_res["ok_all"] == 1
            and abs(ok_res["ok_ratio"] - 1.0) < 1e-4
            and ok_res["iso_ok"] == 1
            and ok_res["dl_match"]
        )
        if passed:
            per_backend_counts[task.backend]["passed"] += 1

        per_task[task.task_id] = {
            "backend": task.backend,
            "split": task.split,
            "passed": passed,
            "buggy_reward": bad_ratio,
            "oracle_reward": ok_res["ok_ratio"],
            "isolation_ok": ok_res["iso_ok"],
            "isolation_note": ok_res["iso_note"],
            "download_verified": ok_res["dl_match"],
            "syntax_pregate_ms": round(syn_ms, 2),
            "syntax_warm_hit": syn_warm,
            "env_start_ms": round(ok_res["st_ms"], 2),
            "verifier_ms": round(ok_res["vf_ms"], 2),
            "env_stop_ms": round(ok_res["sp_ms"], 2),
        }
        print(
            f"  [{'PASS' if passed else 'FAIL'}] {task.task_id:28s} "
            f"({task.backend:9s}/{task.split:7s}) "
            f"buggy={bad_ratio:.2f} oracle={ok_res['ok_ratio']:.2f} "
            f"iso={ok_res['iso_note']:29s} "
            f"st={ok_res['st_ms']:6.1f}ms vf={ok_res['vf_ms']:5.1f}ms "
            f"sp={ok_res['sp_ms']:5.1f}ms",
            flush=True,
        )
        if not passed:
            raise RuntimeError(
                f"Harbor 4-backend oracle preflight FAILED for {task.task_id}: "
                f"{per_task[task.task_id]}"
            )

    passed_total = sum(1 for v in per_task.values() if v["passed"])
    return {
        "passed": passed_total == len(selected_tasks),
        "tasks_passed": passed_total,
        "total_tasks": len(selected_tasks),
        "backends": list(env_mgr.backends),
        "per_backend_counts": per_backend_counts,
        "per_task": per_task,
        "elapsed_sec": round(time.perf_counter() - t_all, 2),
    }
