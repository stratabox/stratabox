"""Hidden verifier execution, auto-pause telemetry collection, and sandbox teardown."""

from __future__ import annotations

import asyncio
import base64
import secrets
import time
from typing import Any

from stratabox import StrataBoxClient, StrataBoxFnCallArgs

import frontier_tasks as fspec
from _f27_env_wal import _is_timeout_exc, extract_verify_payload
from frontier_tasks import BackendName, TaskSpec


class _FrontierVerifyMixin:
    """Final hidden verification and stateful sandbox teardown helpers for Frontier3TurnEnv."""

    client: StrataBoxClient
    _fncall_sem: asyncio.Semaphore

    async def _run_syntax_pregate(
        self, code: str, patch_lang: str, task_id: str
    ) -> tuple[bool, float, bool, str]:
        raise NotImplementedError

    async def _verify_final_entry(
        self,
        e: dict[str, Any],
        telemetry: dict[BackendName, dict[str, Any]] | None,
    ) -> None:
        task: TaskSpec = e["task"]
        pol = fspec.route_task(task)
        if telemetry is not None:
            bt = telemetry[task.backend]
            bt["trajectories"] += 1
            if e["trunc_final"]:
                bt["truncated_final"] += 1
            if e["self_debug_triggered"]:
                bt["self_debug_triggered"] += 1

        if e["self_debug_triggered"]:
            code, _ = fspec.extract_code_block(e["final_reply"], task.patch_lang)
            e["final_code"] = code
            if not code:
                syntax_ok = False
            else:
                syn_ok, pg_ms, warm_hit, _ = await self._run_syntax_pregate(
                    code, task.patch_lang, task.task_id
                )
                if telemetry is not None:
                    bt = telemetry[task.backend]
                    bt["pregate_calls"] += 1
                    bt["pregate_ms"].append(pg_ms)
                    if warm_hit:
                        bt["pregate_warm_hits"] += 1
                    if not syn_ok:
                        bt["pregate_rejects"] += 1
                syntax_ok = syn_ok
            e["syntax_ok"] = syntax_ok
        else:
            code = e["final_code"]
            syntax_ok = e["syntax_ok"]

        t_v0 = time.perf_counter()
        pass_ratio = 0.0
        all_passed = False
        iso_ok = True
        iso_note = f"{task.backend}_ok"
        status = "failed"

        if not code:
            status = "no_patch"
            iso_note = "no_code_block"
        elif not syntax_ok:
            status = "syntax_error"
            iso_note = "rejected_by_fncall_pregate"
        else:
            marker = f"FR27_{secrets.token_hex(4)}:"
            if task.backend == "fncall":
                sol_b64 = base64.b64encode((code + "\n").encode("utf-8")).decode("ascii")
                ver_b64 = base64.b64encode((task.verify_py + "\n").encode("utf-8")).decode("ascii")
                try:
                    async with self._fncall_sem:
                        res = await self.client.run_fncall(
                            StrataBoxFnCallArgs(
                                language="python",
                                code="",
                                files_b64={"solution.py": sol_b64, "_verify.py": ver_b64},
                                run_cmd=f"python3 -I /workspace/_verify.py --marker '{marker}'",
                                use_warm_python=False,
                                timeout_ms=int(pol.verifier_timeout_sec * 1000),
                            ),
                            timeout=pol.verifier_timeout_sec + 5.0,
                        )
                    payload = extract_verify_payload(res.stdout or "", marker)
                    if payload is None:
                        status = "failed"
                        iso_note = f"missing_payload_rc_{res.exit_code}"
                    else:
                        pass_ratio = float(payload.get("reward", 0.0))
                        all_passed = bool(payload.get("all_passed", 0))
                        iso_ok = bool(payload.get("isolation_ok", 1))
                        iso_note = str(payload.get("isolation_note", "fncall_ok"))
                        status = "all_passed" if all_passed else ("partial" if pass_ratio > 0 else "failed")
                except Exception as exc:
                    if _is_timeout_exc(exc):
                        status = "timeout"
                        iso_note = f"timeout:{type(exc).__name__}"
                        if telemetry is not None:
                            telemetry[task.backend]["timeouts"] += 1
                    else:
                        status = "sandbox_error"
                        iso_note = f"{type(exc).__name__}: {exc}"[:120]
                        if telemetry is not None:
                            telemetry[task.backend]["sandbox_errors"] += 1
            else:
                mode = 0o755 if task.patch_lang == "bash" else 0o644
                try:
                    await e["sbx"].write_file(
                        task.target_file, code + "\n", mode=mode, create_dirs=True, timeout=pol.exec_timeout_sec
                    )
                    await e["sbx"].write_file(
                        "/tmp/_verify.py", task.verify_py, create_dirs=True, timeout=pol.exec_timeout_sec
                    )
                    res = await e["sbx"].run_shell(
                        f"python3 -I /tmp/_verify.py --marker {marker}",
                        session_id="verifier_isolated",
                        timeout=pol.verifier_timeout_sec,
                        max_output_bytes=8192,
                    )
                    wake_ms = float(getattr(res, "auto_resume_ms", 0.0) or 0.0)
                    if wake_ms > 0:
                        e["auto_resume_ms"] += wake_ms
                        if telemetry is not None:
                            telemetry[task.backend]["auto_resume_ms"].append(wake_ms)
                    payload = extract_verify_payload(res.stdout or "", marker)
                    if payload is None:
                        status = "failed"
                        iso_note = f"missing_payload_rc_{res.exit_code}"
                    else:
                        pass_ratio = float(payload.get("reward", 0.0))
                        all_passed = bool(payload.get("all_passed", 0))
                        iso_ok = bool(payload.get("isolation_ok", 1))
                        iso_note = str(payload.get("isolation_note", f"{task.backend}_ok"))
                        status = "all_passed" if all_passed else ("partial" if pass_ratio > 0 else "failed")
                except Exception as exc:
                    if _is_timeout_exc(exc):
                        status = "timeout"
                        iso_note = f"timeout:{type(exc).__name__}"
                        if telemetry is not None:
                            telemetry[task.backend]["timeouts"] += 1
                    else:
                        status = "sandbox_error"
                        iso_note = f"{type(exc).__name__}: {exc}"[:120]
                        if telemetry is not None:
                            telemetry[task.backend]["sandbox_errors"] += 1

        e["verify_ms"] = (time.perf_counter() - t_v0) * 1000.0
        e["self_debug_recovered"] = bool(e["self_debug_triggered"] and all_passed)
        if telemetry is not None:
            bt = telemetry[task.backend]
            bt["verify_ms"].append(e["verify_ms"])
            bt["status_counts"][status] = bt["status_counts"].get(status, 0) + 1
            if status in ("all_passed", "partial", "failed"):
                bt["isolation_checks"] += 1
                if iso_ok:
                    bt["isolation_ok"] += 1
            if e["self_debug_recovered"]:
                bt["self_debug_recovered"] += 1

        if e["sbx"] is not None:
            try:
                inf = await e["sbx"].refresh()
                e["auto_pause_hits"] = int(getattr(inf, "auto_pause_count", 0) or 0)
                e["auto_resume_hits"] = int(getattr(inf, "auto_resume_count", 0) or 0)
                e["reclaimed_bytes"] = int(getattr(inf, "reclaimed_bytes", 0) or 0)
                if telemetry is not None:
                    bt = telemetry[task.backend]
                    bt["auto_pause_hits"] += e["auto_pause_hits"]
                    bt["auto_resume_hits"] += e["auto_resume_hits"]
                    bt["reclaimed_bytes"] += e["reclaimed_bytes"]
            except Exception:
                pass

        reward, _ = fspec.compute_frontier_reward(
            pass_ratio=pass_ratio,
            all_passed=all_passed,
            isolation_ok=iso_ok,
            syntax_ok=syntax_ok,
            clean_explore=e["clean_explore"],
            truncated_final=e["trunc_final"],
        )
        e["reward"] = reward
        e["pass_ratio"] = pass_ratio
        e["info"] = {
            "task_id": task.task_id,
            "backend": task.backend,
            "tier": task.tier,
            "domain": task.domain,
            "sandbox_id": e["sandbox_id"],
            "edge_id": e["edge_id"],
            "clean_explore": e["clean_explore"],
            "syntax_ok": syntax_ok,
            "public_passed_t2": e["public_passed_t2"],
            "self_debug_triggered": e["self_debug_triggered"],
            "self_debug_recovered": e["self_debug_recovered"],
            "truncated_t1": e["trunc_t1"],
            "truncated_final": e["trunc_final"],
            "gen_tokens_t1": e["gen_toks_t1"],
            "gen_tokens_final": e["gen_toks_final"],
            "verify_status": status,
            "pass_ratio": pass_ratio,
            "all_passed": all_passed,
            "isolation_ok": iso_ok,
            "isolation_note": iso_note,
            "reward": reward,
            "create_ms": round(e["create_ms"], 1),
            "t1_exec_ms": round(e["t1_exec_ms"], 1),
            "selftest_ms": round(e["selftest_ms"], 1),
            "verify_ms": round(e["verify_ms"], 1),
            "auto_pause_hits": e["auto_pause_hits"],
            "auto_resume_hits": e["auto_resume_hits"],
            "auto_resume_ms": round(e["auto_resume_ms"], 1),
            "reclaimed_mb": round(e["reclaimed_bytes"] / (1024 * 1024), 2),
        }

    @staticmethod
    async def _stop_stateful_entry(
        e: dict[str, Any],
        telemetry: dict[BackendName, dict[str, Any]] | None,
    ) -> None:
        if e["sbx"] is not None:
            t0 = time.perf_counter()
            try:
                await e["sbx"].stop()
            except Exception:
                pass
            dt = (time.perf_counter() - t0) * 1000.0
            e["stop_ms"] = dt
            if telemetry is not None:
                telemetry[e["task"].backend]["stop_ms"].append(dt)
