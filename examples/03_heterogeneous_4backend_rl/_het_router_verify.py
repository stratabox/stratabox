"""Syntax pre-gate and concurrent trajectory verification mixin (`_RouterVerifyMixin`)."""

from __future__ import annotations

import asyncio
import base64
import secrets
import shlex
import sys
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _het_router_oracle import _RouterOracleMixin  # noqa: E402
from _het_router_telemetry import _is_timeout_exc  # noqa: E402
from stratabox import (  # noqa: E402
    ExecResult,
    FnCallResult,
    SandboxInfo,
    StrataBoxClient,
    StrataBoxFnCallArgs,
)
from tasks import (  # noqa: E402
    BackendName,
    PatchLang,
    TaskSpec,
    build_syntax_precheck_fncall_payload,
    compute_unified_reward,
    extract_verify_payload,
    parse_code_patch_with_meta,
    route_task,
)


def _decode_verify_outcome(
    payload: dict[str, Any] | None,
    *,
    default_iso_note: str,
    missing_status: str,
    missing_note: str,
) -> tuple[str, float, bool, bool, str]:
    if payload is None:
        return missing_status, 0.0, False, True, missing_note
    pass_ratio = float(payload.get("reward", 0.0))
    all_passed = bool(payload.get("all_passed", 0))
    iso_ok = bool(payload.get("isolation_ok", 1))
    iso_note = str(payload.get("isolation_note", default_iso_note))
    if all_passed and iso_ok:
        status = "all_passed"
    elif not iso_ok:
        status = "isolation_failed"
    elif pass_ratio > 0:
        status = "partial"
    else:
        status = "failed"
    return status, pass_ratio, all_passed, iso_ok, iso_note


class _RouterVerifyMixin(_RouterOracleMixin):
    """Syntax pre-gate, oracle preflight, and trajectory verification for `HeterogeneousFourBackendEnv`."""

    backends: tuple[BackendName, ...]

    async def run_syntax_pregate(
        self,
        client: StrataBoxClient,
        code: str,
        lang: PatchLang,
        task_id: str,
        *,
        sem: asyncio.Semaphore | None = None,
    ) -> tuple[bool, float, bool, str]:
        """Run cross-tier syntax pre-gate on stateless `FnCall`."""

        async def _call() -> tuple[bool, float, bool, str]:
            t0 = time.perf_counter()
            kw = build_syntax_precheck_fncall_payload(code, lang)
            kw["task_id"] = f"pregate-{task_id}"
            try:
                res: FnCallResult = await client.run_fncall(StrataBoxFnCallArgs(**kw), timeout=10.0)
                ms = (time.perf_counter() - t0) * 1000.0
                ok = bool(res.ok and "SYNTAX_OK" in res.stdout)
                return ok, ms, bool(res.warm_hit), res.edge_id
            except Exception:  # noqa: BLE001
                ms = (time.perf_counter() - t0) * 1000.0
                return False, ms, False, ""

        if sem is None:
            return await _call()
        async with sem:
            return await _call()

    async def _verify_fncall_patch(
        self,
        client: StrataBoxClient,
        e: dict[str, Any],
        code: str,
        *,
        pg_edge: str,
        wave_tag: str,
        fncall_exec_sem: asyncio.Semaphore,
        telemetry: dict[str, Any] | None,
    ) -> tuple[str, float, bool, bool, str]:
        task: TaskSpec = e["task"]
        pol = route_task(task)
        marker = f"__SB4_FN_{secrets.token_hex(4)}__"
        files_b64 = {
            "solution.py": base64.b64encode((code + "\n").encode("utf-8")).decode("ascii"),
            "_verify.py": base64.b64encode(task.verify_py.encode("utf-8")).decode("ascii"),
        }
        async with fncall_exec_sem:
            try:
                res_fn = await client.run_fncall(
                    StrataBoxFnCallArgs(
                        language="bash",
                        code="",
                        files_b64=files_b64,
                        run_cmd=f"python3 -I /workspace/_verify.py --marker {shlex.quote(marker)}",
                        use_warm_python=False,
                        timeout_ms=int(pol.verifier_timeout_sec * 1000),
                        task_id=f"{wave_tag}-{task.task_id}-{e['slot']}",
                    ),
                    timeout=pol.verifier_timeout_sec + 5.0,
                )
                e["edge_id"] = res_fn.edge_id or pg_edge
                if telemetry is not None and "fncall" in telemetry and e["edge_id"]:
                    ep = telemetry["fncall"]["edge_placements"]
                    ep[e["edge_id"]] = ep.get(e["edge_id"], 0) + 1
                payload = extract_verify_payload(res_fn.stdout, marker)
                missing_st = "timeout" if res_fn.exit_code in (-1, 124, 137) else "failed"
                return _decode_verify_outcome(
                    payload,
                    default_iso_note="fncall_ok",
                    missing_status=missing_st,
                    missing_note=f"fncall_exit_{res_fn.exit_code}",
                )
            except Exception as exc:  # noqa: BLE001
                if _is_timeout_exc(exc):
                    if telemetry is not None and "fncall" in telemetry:
                        telemetry["fncall"]["timeouts"] += 1
                    return "timeout", 0.0, False, True, "fncall_user_code_timeout"
                if telemetry is not None and "fncall" in telemetry:
                    telemetry["fncall"]["sandbox_errors"] += 1
                return "sandbox_error", 0.0, False, True, f"{type(exc).__name__}: {exc}"[:120]

    async def _verify_stateful_patch(
        self,
        e: dict[str, Any],
        code: str,
        *,
        wave_tag: str,
        telemetry: dict[str, Any] | None,
    ) -> tuple[str, float, bool, bool, str]:
        task: TaskSpec = e["task"]
        pol = route_task(task)
        sbx = e["sbx"]
        marker = f"__SB4_VER_{secrets.token_hex(4)}__"
        mode = 0o755 if task.patch_lang == "bash" else 0o644
        try:
            await sbx.write_file(
                task.target_file,
                code + "\n",
                mode=mode,
                create_dirs=True,
                timeout=pol.exec_timeout_sec,
            )
            await sbx.write_file(
                "/tmp/_verify.py",
                task.verify_py,
                create_dirs=True,
                timeout=pol.exec_timeout_sec,
            )
            res_ver: ExecResult = await sbx.run_shell(
                f"python3 -I /tmp/_verify.py --marker {shlex.quote(marker)}",
                session_id="verifier_isolated",
                timeout=pol.verifier_timeout_sec,
                max_output_bytes=8192,
                rollout_id=f"{wave_tag}-{task.task_id}-{e['slot']}",
                step_seq=2,
            )
            if res_ver.auto_resumed:
                ar_ms = int(res_ver.auto_resume_ms)
                e["auto_resume_ms_samples"].append(float(ar_ms))
                e["auto_resume_ms"] = max(int(e["auto_resume_ms"]), ar_ms)
            payload = extract_verify_payload(res_ver.stdout, marker)
            return _decode_verify_outcome(
                payload,
                default_iso_note=f"{task.backend}_ok",
                missing_status="failed",
                missing_note=f"missing_payload_rc_{res_ver.exit_code}",
            )
        except Exception as exc:  # noqa: BLE001
            if _is_timeout_exc(exc):
                if telemetry is not None and task.backend in telemetry:
                    telemetry[task.backend]["timeouts"] += 1
                return "timeout", 0.0, False, True, f"timeout:{type(exc).__name__}"
            if telemetry is not None and task.backend in telemetry:
                telemetry[task.backend]["sandbox_errors"] += 1
            return "sandbox_error", 0.0, False, True, f"{type(exc).__name__}: {exc}"[:120]

    async def _verify_entry(
        self,
        client: StrataBoxClient,
        e: dict[str, Any],
        *,
        wave_tag: str,
        pregate_sem: asyncio.Semaphore,
        fncall_exec_sem: asyncio.Semaphore,
        telemetry: dict[str, Any] | None,
    ) -> None:
        task: TaskSpec = e["task"]
        reply = e["final_reply"]
        code, fence_unclosed = parse_code_patch_with_meta(reply, task.patch_lang)

        if telemetry is not None and task.backend in telemetry:
            bt = telemetry[task.backend]
            bt["trajectories"] += 1
            if e["trunc_t1"]:
                bt["truncated_t1"] += 1
            if e["trunc_final"]:
                bt["truncated_final"] += 1
            if fence_unclosed:
                bt["fence_unclosed"] += 1

        status = "no_patch"
        syntax_ok = False
        pass_ratio = 0.0
        all_passed = False
        iso_ok = True
        iso_note = "skipped_no_patch"
        t_v0 = time.perf_counter()

        if not code:
            if telemetry is not None and task.backend in telemetry:
                telemetry[task.backend]["no_patch"] += 1
        else:
            syn_ok, syn_ms, syn_warm, pg_edge = await self.run_syntax_pregate(
                client, code, task.patch_lang, task.task_id, sem=pregate_sem
            )
            if telemetry is not None and task.backend in telemetry:
                bt = telemetry[task.backend]
                bt["pregate_calls"] += 1
                bt["pregate_ms"].append(syn_ms)
                if syn_warm:
                    bt["pregate_warm_hits"] += 1
            syntax_ok = syn_ok
            if not syn_ok:
                status = "syntax_error"
                iso_note = "rejected_by_fncall_pregate"
                if telemetry is not None and task.backend in telemetry:
                    telemetry[task.backend]["pregate_rejects"] += 1
            elif task.backend == "fncall":
                status, pass_ratio, all_passed, iso_ok, iso_note = await self._verify_fncall_patch(
                    client,
                    e,
                    code,
                    pg_edge=pg_edge,
                    wave_tag=wave_tag,
                    fncall_exec_sem=fncall_exec_sem,
                    telemetry=telemetry,
                )
            else:
                (
                    status,
                    pass_ratio,
                    all_passed,
                    iso_ok,
                    iso_note,
                ) = await self._verify_stateful_patch(
                    e, code, wave_tag=wave_tag, telemetry=telemetry
                )

        e["verify_ms"] = (time.perf_counter() - t_v0) * 1000.0
        if telemetry is not None and task.backend in telemetry:
            bt = telemetry[task.backend]
            bt["verify_ms"].append(e["verify_ms"])
            bt["status_counts"][status] = bt["status_counts"].get(status, 0) + 1
            if status in ("all_passed", "partial", "failed", "isolation_failed"):
                bt["isolation_checks"] += 1
                if iso_ok:
                    bt["isolation_ok"] += 1

        if e["sbx"] is not None:
            with suppress(Exception):
                inf: SandboxInfo = await e["sbx"].refresh()
                e["auto_pause_hits"] = int(inf.auto_pause_count)
                e["auto_resume_hits"] = int(inf.auto_resume_count)
                e["reclaimed_bytes"] = int(inf.reclaimed_bytes)
                e["total_paused_ms"] = int(inf.total_paused_ms)
                if telemetry is not None and task.backend in telemetry:
                    bt = telemetry[task.backend]
                    bt["auto_pause_hits"] += e["auto_pause_hits"]
                    bt["auto_resume_hits"] += e["auto_resume_hits"]
                    bt["reclaimed_bytes"] += e["reclaimed_bytes"]
                    bt["total_paused_ms"] += e["total_paused_ms"]
                    if e["auto_resume_ms_samples"]:
                        bt["auto_resume_ms"].extend(e["auto_resume_ms_samples"])

        reward, _ = compute_unified_reward(
            task,
            turn1_reply=e["turn1_reply"],
            final_reply=reply,
            syntax_ok=syntax_ok,
            pass_ratio=pass_ratio,
            all_passed=all_passed,
            isolation_ok=iso_ok,
        )
        e["reward"] = reward
        e["info"] = {
            "task_id": task.task_id,
            "backend": task.backend,
            "tier": task.tier,
            "domain": task.domain,
            "sandbox_id": e["sandbox_id"],
            "edge_id": e["edge_id"],
            "clean_explore": e["clean_explore"],
            "syntax_ok": syntax_ok,
            "fence_unclosed": fence_unclosed,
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
            "verify_ms": round(e["verify_ms"], 1),
            "auto_pause_hits": e["auto_pause_hits"],
            "auto_resume_hits": e["auto_resume_hits"],
            "reclaimed_mb": round(e["reclaimed_bytes"] / (1024 * 1024), 2),
            "auto_resume_ms": int(e["auto_resume_ms"]),
        }
