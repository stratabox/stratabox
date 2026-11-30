"""Harbor 4-backend heterogeneous RL environment and trajectory WAL.

Routes concurrent multi-task rollout waves through Harbor APIs:
- Instantiates `stratabox_harbor:StrataBoxEnvironment` via
  `EnvironmentFactory.create_environment_from_import_path(...)` per task backend
  (`fncall`, `container`, `microvm`, `fullvm`).
- Runs concurrent wave rollouts with batched policy decoding and per-tier concurrency limits.
- Applies a stateless Tier-0 `FnCall` syntax pre-gate (`ast.parse` / `bash -n`) before
  uploading candidate patches or waking paused sandboxes for `Verifier.verify()`.
- Connects to an existing StrataBox endpoint or launches an ephemeral multi-edge cluster
  via `stratabox.local_cluster(edges=3)`.
- Records rollout trajectories and wave metrics with `TrajectoryWAL`.
"""

from __future__ import annotations

import asyncio
import shutil
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from types import TracebackType
from typing import Any, Self

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

try:
    from harbor.environments.factory import EnvironmentFactory
    from harbor.models.task.config import NetworkMode, NetworkPolicy
    from harbor.models.task.task import Task
    from harbor.models.trial.paths import TrialPaths
    from harbor.verifier.verifier import RewardFileNotFoundError, Verifier
except ImportError as exc:
    raise ImportError(
        "Harbor (`harbor`) is required for Example 04. Install `stratabox` and `stratabox-harbor` "
        "into the same Python 3.12 virtualenv:\n"
        "  uv venv --python 3.12 ./integrations/harbor/.venv\n"
        "  uv pip install --python ./integrations/harbor/.venv/bin/python \\\n"
        "    -e ../stratabox-sdk-python -e ./integrations/harbor"
    ) from exc

try:
    from stratabox import (
        DEFAULT_ROOT_TOKEN,
        LayerKind,
        StrataBoxClient,
        StrataBoxError,
        StrataBoxFnCallArgs,
        TransportTimeoutError,
        local_cluster,
    )
except ImportError as exc:
    raise ImportError(
        "The StrataBox Python SDK (`stratabox`) is required. Install it alongside `stratabox-harbor`:\n"
        "  uv pip install --python ./integrations/harbor/.venv/bin/python \\\n"
        "    -e ../stratabox-sdk-python -e ./integrations/harbor"
    ) from exc

try:
    import stratabox_harbor  # noqa: F401
    from stratabox_harbor.environment import _LoopClientPool
except ImportError as exc:
    raise ImportError(
        "The Harbor plugin (`stratabox-harbor`) is required. Install it with:\n"
        "  uv pip install --python ./integrations/harbor/.venv/bin/python \\\n"
        "    -e ../stratabox-sdk-python -e ./integrations/harbor"
    ) from exc

from _hbr_env_preflight import run_harbor_oracle_preflight
from _hbr_env_rollout import execute_rollout_wave, invoke_policy
from _hbr_env_telemetry import (
    DEFAULT_CODE_MAX_TOKENS,
    DEFAULT_TURN1_MAX_TOKENS,
    PolicyGenerateFn,
    TrajectoryWAL,
    _avg,
    _is_timeout_exc,
    _p95,
    _read_verifier_meta,
    create_empty_telemetry,
    ensure_loopback_no_proxy,
    open_stratabox_cluster,
    summarize_eval,
    summarize_telemetry,
)
from harbor_tasks import (
    ALL_TASKS,
    BACKEND_ORDER,
    BackendName,
    TaskSpec,
    build_harbor_env_kwargs,
    build_syntax_precheck_fncall_payload,
    compute_unified_reward,
    filter_tasks_by_backends,
    get_system_prompt,
    get_turn2_observation_prompt,
    get_user_prompt,
    materialize_harbor_tasks,
    parse_backends_arg,
    parse_bash_cmd,
    parse_code_patch_with_meta,
    route_task,
    stage_workspace_layers_dir,
)

ensure_loopback_no_proxy()


class HarborFourBackendEnv:
    """4-backend Harbor RL rollout environment built on `StrataBoxEnvironment` and `Verifier`."""

    def __init__(
        self,
        *,
        endpoint: str,
        token: str = DEFAULT_ROOT_TOKEN,
        backends: Sequence[BackendName] = BACKEND_ORDER,
        idle_auto_pause_ms: int | None = None,
        fncall_use_warm_python: bool = True,
        work_dir: str | Path | None = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.backends = parse_backends_arg(backends)
        self.idle_auto_pause_ms = idle_auto_pause_ms
        self.fncall_use_warm_python = bool(fncall_use_warm_python)

        self._owns_work_dir = work_dir is None
        if work_dir is None:
            self.work_dir = Path(tempfile.mkdtemp(prefix="stratabox-harbor-4b-work-"))
        else:
            self.work_dir = Path(work_dir).expanduser().resolve()
            self.work_dir.mkdir(parents=True, exist_ok=True)

        self.tasks_dir = self.work_dir / "harbor_tasks"
        self.trials_dir = self.work_dir / "trials"
        self.layers_stage_dir = self.work_dir / "layers_stage"
        self.trials_dir.mkdir(parents=True, exist_ok=True)

        self.harbor_tasks: dict[str, Task] = {}
        self.task_dirs: dict[str, Path] = {}

    async def aclose(self) -> None:
        """Close pooled Harbor `StrataBoxClient` sessions and clean temporary working files."""
        await _LoopClientPool.aclose_all()
        if self._owns_work_dir and self.work_dir.exists():
            shutil.rmtree(self.work_dir, ignore_errors=True)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    def prepare_harbor_tasks(
        self,
        tasks: Sequence[TaskSpec] | None = None,
    ) -> tuple[dict[str, Task], dict[str, Path]]:
        """Materialize Harbor task directories and load Harbor `Task` models."""
        selected_tasks = (
            list(tasks)
            if tasks is not None
            else filter_tasks_by_backends(ALL_TASKS, self.backends)
        )
        if self.tasks_dir.exists():
            shutil.rmtree(self.tasks_dir)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)
        self.task_dirs = materialize_harbor_tasks(self.tasks_dir, selected_tasks)
        self.harbor_tasks = {tid: Task(tdir) for tid, tdir in self.task_dirs.items()}
        return self.harbor_tasks, self.task_dirs

    async def ensure_workspace_layers(
        self,
        client: StrataBoxClient,
        tasks: Sequence[TaskSpec] | None = None,
    ) -> dict[str, Any]:
        """Upload stateful task workspace EROFS layers idempotently via `upload_layer()`."""
        selected_tasks = (
            list(tasks)
            if tasks is not None
            else filter_tasks_by_backends(ALL_TASKS, self.backends)
        )
        t0 = time.perf_counter()
        staged_dirs = stage_workspace_layers_dir(self.layers_stage_dir, selected_tasks)
        uploaded = 0
        reused = 0
        for task in selected_tasks:
            if not task.layer_id or task.task_id not in staged_dirs:
                continue
            if await client.layer_exists(task.layer_id):
                reused += 1
                continue
            await client.upload_layer(
                task.layer_id,
                staged_dirs[task.task_id],
                kind=LayerKind.WORKSPACE,
            )
            uploaded += 1

        if self.layers_stage_dir.exists():
            shutil.rmtree(self.layers_stage_dir, ignore_errors=True)

        return {
            "upload_sec": round(time.perf_counter() - t0, 3),
            "uploaded": uploaded,
            "reused": reused,
            "total": uploaded + reused,
        }

    def create_routed_env(
        self,
        task: TaskSpec,
        session_id: str,
        trial_dir: Path,
        *,
        disable_auto_pause: bool = False,
    ) -> tuple[Any, TrialPaths]:
        """Instantiate `stratabox_harbor:StrataBoxEnvironment` routed to `task`'s backend."""
        harbor_task = self.harbor_tasks[task.task_id]
        pol = route_task(task)
        trial_paths = TrialPaths(trial_dir=trial_dir)
        trial_paths.mkdir()

        idle_override = 0 if disable_auto_pause else self.idle_auto_pause_ms
        env_kwargs = build_harbor_env_kwargs(
            task,
            endpoint=self.endpoint,
            token=self.token,
            idle_auto_pause_ms_override=idle_override,
            fncall_use_warm_python=self.fncall_use_warm_python,
            use_workspace_layers=True,
        )
        env_kwargs["default_exec_timeout_sec"] = int(
            max(pol.exec_timeout_sec, pol.verifier_timeout_sec) + 8
        )
        env = EnvironmentFactory.create_environment_from_import_path(
            "stratabox_harbor:StrataBoxEnvironment",
            environment_dir=harbor_task.paths.environment_dir,
            environment_name=harbor_task.name,
            session_id=session_id,
            trial_paths=trial_paths,
            task_env_config=harbor_task.config.environment,
            network_policy=NetworkPolicy(network_mode=NetworkMode.NO_NETWORK),
            **env_kwargs,
        )
        return env, trial_paths

    async def run_fncall_syntax_pregate(
        self,
        client: StrataBoxClient,
        code: str,
        lang: str,
        *,
        task_id: str = "pregate",
        sem: asyncio.Semaphore | None = None,
    ) -> tuple[bool, float, bool]:
        """Run syntax pre-check via Tier-0 StrataBox FnCall (`ast.parse` / `bash -n`)."""

        async def _call() -> tuple[bool, float, bool]:
            t0 = time.perf_counter()
            kw = build_syntax_precheck_fncall_payload(code, lang)  # type: ignore[arg-type]
            kw["task_id"] = f"hpregate-{task_id}"
            try:
                res = await client.run_fncall(StrataBoxFnCallArgs(**kw), timeout=10.0)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                ok = bool(res.ok and "SYNTAX_OK" in (res.stdout or ""))
                warm_hit = bool(getattr(res, "warm_hit", False))
                return ok, elapsed_ms, warm_hit
            except Exception:  # noqa: BLE001
                return False, (time.perf_counter() - t0) * 1000.0, False

        if sem is None:
            return await _call()
        async with sem:
            return await _call()

    async def _invoke_policy(
        self,
        policy_generate_fn: PolicyGenerateFn,
        conversations: list[list[dict[str, str]]],
        *,
        max_new_tokens: int,
        temperature: float,
        greedy: bool,
        max_batch_size: int = 48,
    ) -> dict[str, Any]:
        return await invoke_policy(
            policy_generate_fn,
            conversations,
            max_new_tokens=max_new_tokens,
            temperature=temperature,
            greedy=greedy,
            max_batch_size=max_batch_size,
        )

    async def rollout_wave(
        self,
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
        """Execute a concurrent multi-task Harbor rollout wave (`len(tasks) * group_size`)."""
        return await execute_rollout_wave(
            self,
            sb_client,
            policy_generate_fn,
            tasks,
            group_size=group_size,
            temperature=temperature,
            greedy=greedy,
            turn1_max_tokens=turn1_max_tokens,
            code_max_tokens=code_max_tokens,
            max_gen_batch_size=max_gen_batch_size,
            telemetry=telemetry,
            wave_tag=wave_tag,
            record_telemetry=record_telemetry,
            capture_mid_fleet=capture_mid_fleet,
        )

    async def rollout_group(
        self,
        sb_client: StrataBoxClient,
        policy_generate_fn: PolicyGenerateFn,
        task: TaskSpec,
        *,
        group_size: int = 4,
        temperature: float = 0.85,
        greedy: bool = False,
        telemetry: dict[str, Any] | None = None,
        step_tag: str = "step",
        record_telemetry: bool = True,
    ) -> tuple[list[list[dict[str, str]]], list[float], list[dict[str, Any]], dict[str, Any]]:
        """Single-task wrapper around `rollout_wave()`."""
        entries, wave_meta = await self.rollout_wave(
            sb_client,
            policy_generate_fn,
            [task],
            group_size=group_size,
            temperature=temperature,
            greedy=greedy,
            turn1_max_tokens=task.max_new_tokens_t1,
            code_max_tokens=task.max_new_tokens_t2 if task.turns == 2 else task.max_new_tokens_t1,
            telemetry=telemetry,
            wave_tag=step_tag,
            record_telemetry=record_telemetry,
        )
        convs = [e["conv"] for e in entries]
        rewards = [float(e["reward"]) for e in entries]
        infos = [e["info"] for e in entries]
        return convs, rewards, infos, wave_meta

    async def run_oracle_preflight(
        self,
        sb_client: StrataBoxClient,
        tasks: Sequence[TaskSpec] | None = None,
    ) -> dict[str, Any]:
        """Verify buggy baseline < 1.0 and oracle == 1.0 (+ isolation) across tasks."""
        return await run_harbor_oracle_preflight(self, sb_client, tasks)


__all__ = [
    "ALL_TASKS",
    "BACKEND_ORDER",
    "BackendName",
    "DEFAULT_CODE_MAX_TOKENS",
    "DEFAULT_ROOT_TOKEN",
    "DEFAULT_TURN1_MAX_TOKENS",
    "EnvironmentFactory",
    "HarborFourBackendEnv",
    "LayerKind",
    "NetworkMode",
    "NetworkPolicy",
    "PolicyGenerateFn",
    "RewardFileNotFoundError",
    "StrataBoxClient",
    "StrataBoxError",
    "StrataBoxFnCallArgs",
    "Task",
    "TaskSpec",
    "TrajectoryWAL",
    "TransportTimeoutError",
    "TrialPaths",
    "Verifier",
    "_LoopClientPool",
    "_avg",
    "_is_timeout_exc",
    "_p95",
    "_read_verifier_meta",
    "build_harbor_env_kwargs",
    "build_syntax_precheck_fncall_payload",
    "compute_unified_reward",
    "create_empty_telemetry",
    "filter_tasks_by_backends",
    "get_system_prompt",
    "get_turn2_observation_prompt",
    "get_user_prompt",
    "local_cluster",
    "materialize_harbor_tasks",
    "open_stratabox_cluster",
    "parse_backends_arg",
    "parse_bash_cmd",
    "parse_code_patch_with_meta",
    "route_task",
    "stage_workspace_layers_dir",
    "summarize_eval",
    "summarize_telemetry",
]
