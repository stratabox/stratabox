"""Live 4-backend oracle preflight verification mixin (`_RouterOracleMixin`)."""

from __future__ import annotations

import asyncio
import base64
import secrets
import shlex
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import _het_router_telemetry as _telemetry_bootstrap  # noqa: E402, F401
from stratabox import (  # noqa: E402
    BackendKind,
    StrataBoxClient,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
)
from tasks import (  # noqa: E402
    ALL_TASKS,
    BackendName,
    PatchLang,
    TaskSpec,
    build_native_run_args_dict,
    extract_verify_payload,
    filter_tasks_by_backends,
    route_task,
)


class _RouterOracleMixin:
    """Oracle preflight verification methods for `HeterogeneousFourBackendEnv`."""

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
        raise NotImplementedError

    async def _oracle_check_fncall(
        self,
        client: StrataBoxClient,
        task: TaskSpec,
        marker: str,
        verifier_timeout_sec: float,
    ) -> tuple[dict[str, Any], dict[str, Any], float]:
        bad_files = {
            "solution.py": base64.b64encode(b"pass\n").decode("ascii"),
            "_verify.py": base64.b64encode(task.verify_py.encode("utf-8")).decode("ascii"),
        }
        r_bad = await client.run_fncall(
            StrataBoxFnCallArgs(
                language="bash",
                code="",
                files_b64=bad_files,
                run_cmd=f"python3 -I /workspace/_verify.py --marker {shlex.quote(marker)}",
                use_warm_python=False,
                timeout_ms=int(verifier_timeout_sec * 1000),
                task_id=f"oracle-bad-{task.task_id}",
            ),
            timeout=verifier_timeout_sec + 5.0,
        )
        p_bad = extract_verify_payload(r_bad.stdout, marker) or {"reward": -1.0, "all_passed": -1}

        ok_files = {
            "solution.py": base64.b64encode((task.oracle_solution + "\n").encode("utf-8")).decode(
                "ascii"
            ),
            "_verify.py": base64.b64encode(task.verify_py.encode("utf-8")).decode("ascii"),
        }
        r_ok = await client.run_fncall(
            StrataBoxFnCallArgs(
                language="bash",
                code="",
                files_b64=ok_files,
                run_cmd=f"python3 -I /workspace/_verify.py --marker {shlex.quote(marker)}",
                use_warm_python=False,
                timeout_ms=int(verifier_timeout_sec * 1000),
                task_id=f"oracle-ok-{task.task_id}",
            ),
            timeout=verifier_timeout_sec + 5.0,
        )
        p_ok = extract_verify_payload(r_ok.stdout, marker) or {
            "reward": -1.0,
            "all_passed": 0,
            "isolation_ok": 0,
        }
        return p_bad, p_ok, 0.0

    async def _oracle_check_stateful(
        self,
        client: StrataBoxClient,
        task: TaskSpec,
        marker: str,
    ) -> tuple[dict[str, Any], dict[str, Any], float]:
        pol = route_task(task)
        run_kw = build_native_run_args_dict(task, idle_auto_pause_ms_override=0)
        run_kw["backend"] = BackendKind.from_code(pol.backend)
        run_args = StrataBoxSandboxRunArgs(**run_kw)

        t_b = time.perf_counter()
        async with client.run_sandbox(run_args, timeout=pol.create_timeout_sec) as sbx_bad:
            boot_ms = (time.perf_counter() - t_b) * 1000.0
            await sbx_bad.write_file(
                "/tmp/_verify.py",
                task.verify_py,
                create_dirs=True,
                timeout=pol.exec_timeout_sec,
            )
            r_bad = await sbx_bad.run_shell(
                f"python3 -I /tmp/_verify.py --marker {shlex.quote(marker)}",
                session_id="verifier_isolated",
                timeout=pol.verifier_timeout_sec,
            )
            p_bad = extract_verify_payload(r_bad.stdout, marker) or {
                "reward": -1.0,
                "all_passed": -1,
            }

        async with client.run_sandbox(run_args, timeout=pol.create_timeout_sec) as sbx_ok:
            if task.inspect_hint:
                await sbx_ok.run_shell(
                    task.inspect_hint,
                    session_id="agent_main",
                    timeout=min(12.0, pol.exec_timeout_sec),
                )
            mode = 0o755 if task.patch_lang == "bash" else 0o644
            await sbx_ok.write_file(
                task.target_file,
                task.oracle_solution + "\n",
                mode=mode,
                create_dirs=True,
                timeout=pol.exec_timeout_sec,
            )
            await sbx_ok.write_file(
                "/tmp/_verify.py",
                task.verify_py,
                create_dirs=True,
                timeout=pol.exec_timeout_sec,
            )
            r_ok = await sbx_ok.run_shell(
                f"python3 -I /tmp/_verify.py --marker {shlex.quote(marker)}",
                session_id="verifier_isolated",
                timeout=pol.verifier_timeout_sec,
            )
            p_ok = extract_verify_payload(r_ok.stdout, marker) or {
                "reward": -1.0,
                "all_passed": 0,
                "isolation_ok": 0,
            }
        return p_bad, p_ok, boot_ms

    async def run_oracle_preflight(
        self,
        client: StrataBoxClient,
        tasks: Sequence[TaskSpec] | None = None,
    ) -> dict[str, Any]:
        """Verify buggy baseline < 1.0, oracle == 1.0, and guest isolation on selected tasks."""
        selected = (
            filter_tasks_by_backends(ALL_TASKS, self.backends) if tasks is None else list(tasks)
        )
        t_all = time.perf_counter()
        results: dict[str, Any] = {}
        per_backend: dict[str, dict[str, int]] = {
            b: {"passed": 0, "total": 0} for b in self.backends
        }

        for task in selected:
            pol = route_task(task)
            per_backend.setdefault(task.backend, {"passed": 0, "total": 0})
            per_backend[task.backend]["total"] += 1
            marker = f"__ORACLE_{secrets.token_hex(4)}__"
            t0 = time.perf_counter()

            syn_ok, syn_ms, syn_warm, _ = await self.run_syntax_pregate(
                client, task.oracle_solution, task.patch_lang, task.task_id
            )
            if task.backend == "fncall":
                p_bad, p_ok, boot_ms = await self._oracle_check_fncall(
                    client, task, marker, pol.verifier_timeout_sec
                )
            else:
                p_bad, p_ok, boot_ms = await self._oracle_check_stateful(client, task, marker)

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            buggy_reward = float(p_bad.get("reward", 1.0))
            oracle_reward = float(p_ok.get("reward", 0.0))
            ok = bool(
                syn_ok
                and buggy_reward < 1.0
                and p_bad.get("all_passed") == 0
                and p_ok.get("all_passed") == 1
                and abs(oracle_reward - 1.0) < 1e-6
                and p_ok.get("isolation_ok") == 1
            )
            if ok:
                per_backend[task.backend]["passed"] += 1

            results[task.task_id] = {
                "backend": task.backend,
                "tier": task.tier,
                "split": task.split,
                "syntax_pregate_ok": syn_ok,
                "syntax_pregate_ms": round(syn_ms, 2),
                "syntax_pregate_warm": syn_warm,
                "boot_ms": round(boot_ms, 1),
                "elapsed_ms": round(elapsed_ms, 1),
                "buggy_ratio": buggy_reward,
                "oracle_ratio": oracle_reward,
                "isolation_ok": p_ok.get("isolation_ok"),
                "isolation_note": p_ok.get("isolation_note", ""),
                "oracle_details": p_ok.get("details", []),
                "ok": ok,
            }
            print(
                f"  [{'PASS' if ok else 'FAIL'}] {task.task_id:<28s} ({task.backend:<9s}/{task.split:<7s}) "
                f"buggy={buggy_reward:.2f} oracle={oracle_reward:.2f} "
                f"iso={p_ok.get('isolation_note', '')} pregate={syn_ms:.1f}ms(warm={syn_warm}) "
                f"boot={boot_ms:.0f}ms total={elapsed_ms:.0f}ms",
                flush=True,
            )

        passed_total = sum(1 for v in results.values() if v["ok"])
        return {
            "passed": passed_total,
            "total": len(selected),
            "all_passed": passed_total == len(selected),
            "elapsed_sec": round(time.perf_counter() - t_all, 2),
            "per_backend": per_backend,
            "tasks": results,
        }
