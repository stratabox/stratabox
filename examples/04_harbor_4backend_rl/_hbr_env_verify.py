"""Per-trial Turn-1 execution and Harbor verifier helpers for wave rollouts."""

from __future__ import annotations

import asyncio
import time
from contextlib import suppress
from typing import TYPE_CHECKING, Any

from harbor.verifier.verifier import RewardFileNotFoundError, Verifier
from stratabox import StrataBoxClient, StrataBoxError

from _hbr_env_telemetry import _is_timeout_exc, _read_verifier_meta
from harbor_tasks import (
    BackendName,
    TaskSpec,
    compute_unified_reward,
    get_turn2_observation_prompt,
    parse_bash_cmd,
    parse_code_patch_with_meta,
    route_task,
)

if TYPE_CHECKING:
    from harbor_env import HarborFourBackendEnv

_VERIFIED_STATUSES = (
    "all_passed",
    "partial",
    "failed",
    "runtime_error",
    "isolation_failed",
)


async def exec_turn1_entry(
    entry: dict[str, Any],
    tel_per_backend: dict[str, Any] | None,
) -> None:
    """Execute a stateful trial's Turn-1 `<bash>` inspection command and append observation."""
    task: TaskSpec = entry["task"]
    pol = route_task(task)
    rep = entry["turn1_reply"] or ""
    cmd = parse_bash_cmd(rep)
    premature = f"```{task.patch_lang}" in rep
    entry["bash_cmd"] = cmd or ""
    entry["clean_explore"] = bool(cmd) and (not premature)
    if not cmd:
        obs = get_turn2_observation_prompt(task, None)
    else:
        t0 = time.perf_counter()
        try:
            res = await entry["env"].exec(cmd, timeout_sec=int(pol.exec_timeout_sec))
            entry["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
            if tel_per_backend is not None and task.backend in tel_per_backend:
                tel_per_backend[task.backend]["turn1_exec_ms"].append(entry["t1_exec_ms"])
            out_s = res.stdout or ""
            err_s = res.stderr or ""
            combined = (
                (out_s + ("\n" + err_s if err_s else "")).strip()
                or f"(exit_code={res.return_code})"
            )
            obs = get_turn2_observation_prompt(task, combined, exit_code=res.return_code)
        except Exception as exc:  # noqa: BLE001
            entry["t1_exec_ms"] = (time.perf_counter() - t0) * 1000.0
            if tel_per_backend is not None and task.backend in tel_per_backend:
                if _is_timeout_exc(exc):
                    tel_per_backend[task.backend]["timeouts"] += 1
                else:
                    tel_per_backend[task.backend]["sandbox_errors"] += 1
            obs = get_turn2_observation_prompt(
                task,
                f"ERROR: {type(exc).__name__}: {exc}",
                exit_code=-1,
            )
    entry["conv"].append({"role": "assistant", "content": rep})
    entry["conv"].append({"role": "user", "content": obs})


async def verify_harbor_entry(
    env_mgr: HarborFourBackendEnv,
    sb_client: StrataBoxClient,
    entry: dict[str, Any],
    *,
    pregate_sem: asyncio.Semaphore,
    verify_sems: dict[BackendName, asyncio.Semaphore],
    tel_per_backend: dict[str, Any] | None,
    tel_pregate: dict[str, Any] | None,
) -> None:
    """Run Tier-0 FnCall syntax pre-gate, upload valid patches, and grade via `Verifier`."""
    task: TaskSpec = entry["task"]
    pol = route_task(task)
    reply = entry["final_reply"]
    code, fence_unclosed = parse_code_patch_with_meta(reply, task.patch_lang)
    bt = (
        tel_per_backend[task.backend]
        if (tel_per_backend is not None and task.backend in tel_per_backend)
        else None
    )
    if bt is not None:
        bt["trajectories"] += 1
        if entry["trunc_final"]:
            bt["truncated_final"] += 1
        if fence_unclosed:
            bt["fence_unclosed"] += 1

    status = "no_patch"
    syntax_ok = False
    pregate_ms = 0.0
    pass_ratio = 0.0
    harbor_verifier_reward = 0.0
    all_passed = False
    iso_ok = True
    iso_note = "skipped_no_patch"
    dl_ok = False
    t_v0 = time.perf_counter()

    if not code:
        if bt is not None:
            bt["no_patch"] += 1
    else:
        syn_ok, syn_ms, syn_warm = await env_mgr.run_fncall_syntax_pregate(
            sb_client,
            code,
            task.patch_lang,
            task_id=task.task_id,
            sem=pregate_sem,
        )
        pregate_ms = syn_ms
        syntax_ok = syn_ok
        if bt is not None:
            bt["pregate_calls"] += 1
            bt["pregate_ms"].append(syn_ms)
            if syn_warm:
                bt["pregate_warm_hits"] += 1
        if tel_pregate is not None:
            tel_pregate["calls"] += 1
            tel_pregate["latencies_ms"].append(syn_ms)
            if syn_warm:
                tel_pregate["warm_hits"] += 1
            if syn_ok:
                tel_pregate["passed"] += 1
            else:
                tel_pregate["rejected"] += 1

        if not syn_ok:
            status = "syntax_error"
            iso_note = "rejected_by_fncall_pregate"
            if bt is not None:
                bt["pregate_rejects"] += 1
        else:
            async with verify_sems[task.backend]:
                patch_local = entry["trial_dir"] / (
                    "candidate.sh" if task.patch_lang == "bash" else "candidate.py"
                )
                patch_local.write_text(code.rstrip() + "\n", encoding="utf-8")
                if task.patch_lang == "bash":
                    patch_local.chmod(0o755)
                try:
                    await entry["env"].upload_file(patch_local, task.target_file)
                    if task.patch_lang == "bash":
                        await entry["env"].exec(
                            f"chmod +x {task.target_file}",
                            timeout_sec=int(pol.exec_timeout_sec),
                        )
                    verifier = Verifier(
                        task=entry["harbor_task"],
                        trial_paths=entry["trial_paths"],
                        environment=entry["env"],
                    )
                    vres = await verifier.verify()
                    rmap = (vres.rewards or {}) if vres is not None else {}
                    vmeta = _read_verifier_meta(entry["trial_paths"])
                    harbor_verifier_reward = float(rmap.get("reward", 0.0))
                    pass_ratio = harbor_verifier_reward
                    all_passed = bool(int(rmap.get("all_passed", 0)) == 1)
                    iso_ok = bool(int(rmap.get("isolation_ok", 1)) == 1)
                    err_code = int(rmap.get("err_code", 0))
                    iso_note = str(vmeta.get("isolation_note", f"{task.backend}_ok"))

                    dl_path = entry["trial_dir"] / "dl_reward.txt"
                    await entry["env"].download_file("/logs/verifier/reward.txt", dl_path)
                    dl_val = float(dl_path.read_text(encoding="utf-8").strip())
                    dl_ok = abs(dl_val - harbor_verifier_reward) < 1e-4

                    if not iso_ok:
                        status = "isolation_failed"
                    elif err_code != 0 and not all_passed and pass_ratio <= 0.0:
                        status = "runtime_error"
                    elif all_passed:
                        status = "all_passed"
                    elif pass_ratio > 0.0:
                        status = "partial"
                    else:
                        status = "failed"
                except RewardFileNotFoundError as exc:
                    status = "timeout" if "timeout" in str(exc).lower() else "failed"
                    iso_note = "reward_file_not_found"
                except Exception as exc:  # noqa: BLE001
                    if _is_timeout_exc(exc):
                        status = "timeout"
                        iso_note = f"timeout:{type(exc).__name__}"
                        if bt is not None:
                            bt["timeouts"] += 1
                    else:
                        status = "sandbox_error"
                        iso_note = f"{type(exc).__name__}: {exc}"[:120]
                        if bt is not None:
                            bt["sandbox_errors"] += 1

    entry["verify_ms"] = (time.perf_counter() - t_v0) * 1000.0
    if bt is not None:
        bt["verify_ms"].append(entry["verify_ms"])
        bt["status_counts"][status] = bt["status_counts"].get(status, 0) + 1
        if status in _VERIFIED_STATUSES:
            bt["isolation_checks"] += 1
            if iso_ok:
                bt["isolation_ok"] += 1

    sbx = getattr(entry["env"], "sandbox", None)
    if sbx is not None:
        with suppress(StrataBoxError, OSError, TimeoutError):
            inf = await sbx.refresh()
            entry["auto_pause_hits"] = int(getattr(inf, "auto_pause_count", 0) or 0)
            entry["auto_resume_hits"] = int(getattr(inf, "auto_resume_count", 0) or 0)
            entry["reclaimed_bytes"] = int(getattr(inf, "reclaimed_bytes", 0) or 0)
            if bt is not None:
                bt["auto_pause_hits"] += entry["auto_pause_hits"]
                bt["auto_resume_hits"] += entry["auto_resume_hits"]
                bt["reclaimed_bytes"] += entry["reclaimed_bytes"]

    reward, rbreakdown = compute_unified_reward(
        task,
        turn1_reply=entry["turn1_reply"],
        final_reply=reply,
        syntax_ok=syntax_ok,
        pass_ratio=pass_ratio,
        all_passed=all_passed,
        isolation_ok=iso_ok,
    )
    entry["reward"] = reward
    entry["info"] = {
        "task_id": task.task_id,
        "backend": task.backend,
        "tier": task.tier,
        "domain": task.domain,
        "sandbox_id": entry["sandbox_id"],
        "edge_id": entry["edge_id"],
        "clean_explore": entry["clean_explore"],
        "bash_cmd": entry["bash_cmd"],
        "syntax_ok": syntax_ok,
        "pregate_ms": round(pregate_ms, 2),
        "fence_unclosed": bool(fence_unclosed),
        "truncated_t1": entry["trunc_t1"],
        "truncated_final": entry["trunc_final"],
        "gen_tokens_t1": entry["gen_toks_t1"],
        "gen_tokens_final": entry["gen_toks_final"],
        "verify_status": status,
        "pass_ratio": pass_ratio,
        "harbor_verifier_reward": harbor_verifier_reward,
        "all_passed": bool(rbreakdown["all_passed"]),
        "isolation_ok": iso_ok,
        "isolation_note": iso_note,
        "download_verified": dl_ok,
        "reward": reward,
        "start_ms": round(entry["start_ms"], 1),
        "t1_exec_ms": round(entry["t1_exec_ms"], 1),
        "verify_ms": round(entry["verify_ms"], 1),
        "auto_pause_hits": entry["auto_pause_hits"],
        "auto_resume_hits": entry["auto_resume_hits"],
        "reclaimed_mb": round(entry["reclaimed_bytes"] / (1024 * 1024), 2),
    }
