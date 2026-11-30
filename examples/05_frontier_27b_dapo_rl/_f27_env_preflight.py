"""EROFS workspace layer staging, FnCall helpers, and live oracle preflight for Frontier3TurnEnv."""

from __future__ import annotations

import asyncio
import base64
import secrets
import tempfile
import time
from collections.abc import Sequence
from typing import Any

from stratabox import (
    BackendKind,
    LayerKind,
    StrataBoxClient,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
)

import frontier_tasks as fspec
from _f27_env_wal import extract_verify_payload
from frontier_tasks import (
    FNCALL_PUBLIC_TESTS,
    PUBLIC_TEST_CMDS,
    BackendName,
    TaskSpec,
)


class _FrontierPreflightMixin:
    """Layer upload, FnCall execution, and live oracle preflight methods for Frontier3TurnEnv."""

    client: StrataBoxClient
    tasks: tuple[TaskSpec, ...]
    boot_concurrency: dict[BackendName, int]
    _pregate_sem: asyncio.Semaphore
    _fncall_sem: asyncio.Semaphore

    async def upload_workspace_layers(self, tasks: Sequence[TaskSpec] | None = None) -> int:
        target_tasks = tuple(tasks) if tasks is not None else self.tasks
        stateful = [t for t in target_tasks if t.layer_id]
        if not stateful:
            return 0
        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="stratabox-ex05-layers-") as stage_dir:
            staged = fspec.stage_workspace_layers_dir(stage_dir, stateful)
            uploaded = 0
            for t in stateful:
                lid = t.layer_id
                ldir = staged.get(t.task_id)
                if not lid or ldir is None:
                    continue
                if not await self.client.layer_exists(lid):
                    await self.client.upload_layer(lid, ldir, kind=LayerKind.WORKSPACE)
                    uploaded += 1
        print(
            f"  [EROFS] Ready: {len(staged)} workspace layers ({uploaded} newly uploaded) in {time.perf_counter() - t0:.2f}s",
            flush=True,
        )
        return len(staged)

    async def _run_syntax_pregate(
        self,
        code: str,
        patch_lang: str,
        task_id: str,
    ) -> tuple[bool, float, bool, str]:
        del task_id
        kw = fspec.build_syntax_precheck_fncall_payload(code, patch_lang)
        t0 = time.perf_counter()
        try:
            async with self._pregate_sem:
                res = await self.client.run_fncall(StrataBoxFnCallArgs(**kw), timeout=15.0)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            warm = bool(getattr(res, "warm_pool_hit", False))
            if res.exit_code == 0 and "SYNTAX_OK" in (res.stdout or ""):
                return True, dt_ms, warm, ""
            err_txt = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()[:500]
            return False, dt_ms, warm, err_txt or f"exit_code={res.exit_code}"
        except Exception as exc:
            return False, (time.perf_counter() - t0) * 1000.0, False, f"{type(exc).__name__}: {exc}"

    async def _run_fncall_python_script(
        self,
        solution_code: str,
        script_code: str,
        timeout_sec: float = 12.0,
    ) -> tuple[int, str, float]:
        sol_b64 = base64.b64encode((solution_code + "\n").encode("utf-8")).decode("ascii")
        scr_b64 = base64.b64encode((script_code + "\n").encode("utf-8")).decode("ascii")
        t0 = time.perf_counter()
        try:
            async with self._fncall_sem:
                res = await self.client.run_fncall(
                    StrataBoxFnCallArgs(
                        language="python",
                        code="",
                        files_b64={"solution.py": sol_b64, "_run.py": scr_b64},
                        run_cmd="python3 -I /workspace/_run.py",
                        use_warm_python=False,
                        timeout_ms=int(timeout_sec * 1000),
                    ),
                    timeout=timeout_sec + 5.0,
                )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            out = ((res.stdout or "") + ("\n" + res.stderr if res.stderr else "")).strip()
            return int(res.exit_code), out, dt_ms
        except Exception as exc:
            return -1, f"{type(exc).__name__}: {exc}", (time.perf_counter() - t0) * 1000.0

    async def run_oracle_preflight(self, tasks: Sequence[TaskSpec] | None = None) -> dict[str, Any]:
        """Verify across live backends that buggy baselines fail, public tests pass, and oracles score 1.0."""
        target_tasks = tuple(tasks) if tasks is not None else self.tasks
        await self.upload_workspace_layers(target_tasks)
        print(f"\n[Oracle Preflight] Verifying {len(target_tasks)} Frontier 27B tasks across live backends...", flush=True)
        boot_sems = {b: asyncio.Semaphore(min(4, self.boot_concurrency[b])) for b in ("container", "microvm", "fullvm")}
        failures: list[str] = []

        async def check_one(task: TaskSpec) -> tuple[str, bool]:
            pol = fspec.route_task(task)
            marker = f"PRE_{secrets.token_hex(4)}:"
            if task.backend == "fncall":
                rc_pub, out_pub, _ = await self._run_fncall_python_script(
                    task.oracle_solution, FNCALL_PUBLIC_TESTS[task.task_id], timeout_sec=12.0
                )
                sol_b64 = base64.b64encode((task.oracle_solution + "\n").encode("utf-8")).decode("ascii")
                ver_b64 = base64.b64encode((task.verify_py + "\n").encode("utf-8")).decode("ascii")
                async with self._fncall_sem:
                    res = await self.client.run_fncall(
                        StrataBoxFnCallArgs(
                            language="python",
                            code="",
                            files_b64={"solution.py": sol_b64, "_verify.py": ver_b64},
                            run_cmd=f"python3 -I /workspace/_verify.py --marker '{marker}'",
                            use_warm_python=False,
                            timeout_ms=15_000,
                        ),
                        timeout=20.0,
                    )
                pl = extract_verify_payload(res.stdout or "", marker)
                ok = rc_pub == 0 and pl is not None and pl.get("all_passed") == 1 and pl.get("isolation_ok") == 1
                if not ok:
                    failures.append(f"{task.task_id}: rc_pub={rc_pub} out_pub={out_pub[:200]} pl={pl}")
                line = (
                    f"  [PREFLIGHT {'PASS' if ok else 'FAIL'}] {task.task_id:30s} ({task.backend:9s}) "
                    f"pub_rc={rc_pub} oracle={pl.get('reward') if pl else None} iso={pl.get('isolation_note') if pl else None}"
                )
                return line, ok

            run_kw = fspec.build_native_run_args_dict(task, idle_auto_pause_ms_override=0)
            run_kw["backend"] = BackendKind.from_code(pol.backend)
            run_args = StrataBoxSandboxRunArgs(**run_kw)
            async with boot_sems[task.backend]:
                sbx_bug = await self.client.run_sandbox(run_args, timeout=pol.create_timeout_sec)
            try:
                await sbx_bug.write_file("/tmp/_v.py", task.verify_py, create_dirs=True, timeout=pol.exec_timeout_sec)
                res_bug = await sbx_bug.run_shell(f"python3 -I /tmp/_v.py --marker {marker}", timeout=pol.verifier_timeout_sec)
                pl_bug = extract_verify_payload(res_bug.stdout or "", marker)
            finally:
                await sbx_bug.stop()

            async with boot_sems[task.backend]:
                sbx_ora = await self.client.run_sandbox(run_args, timeout=pol.create_timeout_sec)
            try:
                mode = 0o755 if task.patch_lang == "bash" else 0o644
                await sbx_ora.write_file(task.target_file, task.oracle_solution + "\n", mode=mode, create_dirs=True, timeout=pol.exec_timeout_sec)
                res_pub = await sbx_ora.run_shell(PUBLIC_TEST_CMDS[task.task_id], timeout=pol.exec_timeout_sec)
                await sbx_ora.write_file("/tmp/_v.py", task.verify_py, create_dirs=True, timeout=pol.exec_timeout_sec)
                res_ora = await sbx_ora.run_shell(f"python3 -I /tmp/_v.py --marker {marker}", timeout=pol.verifier_timeout_sec)
                pl_ora = extract_verify_payload(res_ora.stdout or "", marker)
            finally:
                await sbx_ora.stop()

            bug_r = pl_bug.get("reward", 1.0) if pl_bug else 0.0
            ora_ok = pl_ora is not None and pl_ora.get("all_passed") == 1 and pl_ora.get("isolation_ok") == 1
            ok = (bug_r < 1.0) and (res_pub.exit_code == 0) and ora_ok
            if not ok:
                failures.append(
                    f"{task.task_id}: bug={pl_bug} pub_rc={res_pub.exit_code} "
                    f"pub_err={(res_pub.stderr or res_pub.stdout)[:200]} ora={pl_ora}"
                )
            line = (
                f"  [PREFLIGHT {'PASS' if ok else 'FAIL'}] {task.task_id:30s} ({task.backend:9s}) "
                f"bug={bug_r:.2f} pub_rc={res_pub.exit_code} oracle={pl_ora.get('reward') if pl_ora else None} "
                f"iso={pl_ora.get('isolation_note') if pl_ora else None}"
            )
            return line, ok

        results = await asyncio.gather(*(check_one(t) for t in target_tasks))
        passed = sum(1 for _, ok in results if ok)
        for line, _ in results:
            print(line, flush=True)
        return {
            "total": len(target_tasks),
            "passed": passed,
            "failed": len(failures),
            "failures": failures,
        }
