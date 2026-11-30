#!/usr/bin/env python3
"""Harbor task bridge and CLI exporter for the 4-backend heterogeneous RL suite.

Imports the shared 16-task, 4-tier specification from
`../03_heterogeneous_4backend_rl/tasks.py`, materializes Harbor task directories
(`task.toml`, `instruction.md`, `environment/`, `solution/solve.sh`, `tests/test.sh`),
and prints `harbor run -p ... -a oracle -e stratabox_harbor:StrataBoxEnvironment`
commands for selected StrataBox backends (`fncall`, `container`, `microvm`, `fullvm`).

Examples:
    ./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/harbor_tasks.py \\
        --export-dir /tmp/stratabox-harbor-tasks

    ./integrations/harbor/.venv/bin/python examples/04_harbor_4backend_rl/harbor_tasks.py \\
        --export-dir /tmp/stratabox-harbor-tasks \\
        --backends fncall,container
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shlex
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

_SHARED_TASKS_PATH = _THIS_DIR.parent / "03_heterogeneous_4backend_rl" / "tasks.py"
_SHARED_MODULE_NAME = "_stratabox_ex03_shared_tasks"


def _load_shared_tasks_module() -> ModuleType:
    """Import `../03_heterogeneous_4backend_rl/tasks.py` under an isolated module name."""
    existing = sys.modules.get(_SHARED_MODULE_NAME)
    if existing is not None:
        return existing
    if not _SHARED_TASKS_PATH.is_file():
        raise FileNotFoundError(
            f"Shared 4-backend task spec not found at {_SHARED_TASKS_PATH}. "
            "Ensure `examples/03_heterogeneous_4backend_rl/tasks.py` exists in this checkout."
        )
    spec = importlib.util.spec_from_file_location(_SHARED_MODULE_NAME, _SHARED_TASKS_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not create import spec for {_SHARED_TASKS_PATH}")
    mod = importlib.util.module_from_spec(spec)
    # Register before exec_module so `@dataclass` with postponed annotations resolves cleanly.
    sys.modules[_SHARED_MODULE_NAME] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(_SHARED_MODULE_NAME, None)
        raise
    return mod


_shared = _load_shared_tasks_module()

BackendName = _shared.BackendName
SplitName = _shared.SplitName
PatchLang = _shared.PatchLang
BackendPolicy = _shared.BackendPolicy
TaskSpec = _shared.TaskSpec

MAX_REWARD: float = _shared.MAX_REWARD
BACKEND_ORDER: tuple[BackendName, ...] = tuple(_shared.BACKEND_ORDER)
BACKEND_POLICIES: dict[BackendName, BackendPolicy] = _shared.BACKEND_POLICIES

TRAIN_TASKS: list[TaskSpec] = list(_shared.TRAIN_TASKS)
HOLDOUT_TASKS: list[TaskSpec] = list(_shared.HOLDOUT_TASKS)
ALL_TASKS: list[TaskSpec] = list(_shared.ALL_TASKS)
TASKS_BY_ID: dict[str, TaskSpec] = dict(_shared.TASKS_BY_ID)
TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = dict(_shared.TASKS_BY_BACKEND)
TRAIN_TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = dict(_shared.TRAIN_TASKS_BY_BACKEND)
HOLDOUT_TASKS_BY_BACKEND: dict[BackendName, list[TaskSpec]] = dict(_shared.HOLDOUT_TASKS_BY_BACKEND)

route_task = _shared.route_task
parse_backends_arg = _shared.parse_backends_arg
filter_tasks_by_backends = _shared.filter_tasks_by_backends
get_system_prompt = _shared.get_system_prompt
get_user_prompt = _shared.get_user_prompt
get_turn2_observation_prompt = _shared.get_turn2_observation_prompt
parse_bash_cmd = _shared.parse_bash_cmd
parse_code_patch = _shared.parse_code_patch
parse_code_patch_with_meta = _shared.parse_code_patch_with_meta
build_syntax_precheck_fncall_payload = _shared.build_syntax_precheck_fncall_payload
compute_unified_reward = _shared.compute_unified_reward
materialize_harbor_tasks = _shared.materialize_harbor_tasks
stage_workspace_layers_dir = _shared.stage_workspace_layers_dir
build_mixed_curriculum = _shared.build_mixed_curriculum


def build_curriculum_for_backends(
    num_steps: int,
    backends: Sequence[BackendName] = BACKEND_ORDER,
) -> list[TaskSpec]:
    """Build a balanced interleaved training curriculum cycling across `backends`."""
    return list(build_mixed_curriculum(num_steps, parse_backends_arg(backends)))


def build_harbor_env_kwargs(
    task: TaskSpec,
    *,
    endpoint: str | None = None,
    token: str | None = None,
    idle_auto_pause_ms_override: int | None = None,
    fncall_use_warm_python: bool = True,
    use_workspace_layers: bool = True,
) -> dict[str, Any]:
    """Build `stratabox_harbor:StrataBoxEnvironment` keyword arguments for `task`."""
    kwargs = dict(
        _shared.build_harbor_env_kwargs(
            task,
            idle_auto_pause_ms_override=idle_auto_pause_ms_override,
            fncall_use_warm_python=fncall_use_warm_python,
        )
    )
    if not use_workspace_layers and "workspace_layers" in kwargs:
        kwargs["workspace_layers"] = []
    if endpoint is not None:
        kwargs["endpoint"] = endpoint
    if token is not None:
        kwargs["token"] = token
    return kwargs


def export_harbor_tasks(
    export_dir: str | Path,
    *,
    backends: Sequence[BackendName] | None = None,
    clean: bool = False,
) -> dict[str, Path]:
    """Materialize Harbor task directories under `export_dir` for selected backends."""
    selected = parse_backends_arg(backends)
    tasks = filter_tasks_by_backends(ALL_TASKS, selected)
    root = Path(export_dir).expanduser().resolve()
    if clean and root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    return materialize_harbor_tasks(root, tasks)


def representative_tasks_by_backend(
    backends: Sequence[BackendName] = BACKEND_ORDER,
) -> dict[BackendName, TaskSpec]:
    """Return one training task per selected backend for CLI verification."""
    out: dict[BackendName, TaskSpec] = {}
    for backend in parse_backends_arg(backends):
        out[backend] = TRAIN_TASKS_BY_BACKEND[backend][0]
    return out


def format_harbor_cli_commands(
    task_dirs: dict[str, Path],
    *,
    backends: Sequence[BackendName] = BACKEND_ORDER,
    endpoint: str | None = None,
    harbor_bin: str = "harbor",
    idle_auto_pause_ms: int = 5000,
) -> dict[BackendName, str]:
    """Format `harbor run -p ... -a oracle` commands per selected backend."""
    selected = parse_backends_arg(backends)
    reps = representative_tasks_by_backend(selected)
    commands: dict[BackendName, str] = {}

    for backend in selected:
        task = reps[backend]
        task_dir = task_dirs.get(task.task_id)
        if task_dir is None:
            continue
        parts = [
            harbor_bin,
            "run",
            "-p",
            str(task_dir),
            "-a",
            "oracle",
            "-e",
            "stratabox_harbor:StrataBoxEnvironment",
        ]
        if endpoint:
            parts.extend(["--ek", f"endpoint={endpoint}"])
        parts.extend(["--ek", f"backend={backend}"])
        if backend == "fncall":
            parts.extend(["--ek", "fncall_use_warm_python=true"])
        else:
            parts.extend(
                [
                    "--ek",
                    "base_layer=base:default",
                    "--ek",
                    f"idle_auto_pause_ms={idle_auto_pause_ms}",
                ]
            )
        commands[backend] = " \\\n  ".join(
            [
                " ".join(shlex.quote(x) for x in parts[:2]),
                *[
                    " ".join(shlex.quote(x) for x in parts[idx : idx + 2])
                    for idx in range(2, len(parts), 2)
                ],
            ]
        )
    return commands


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Export the 16-task 4-Backend StrataBox RL suite as Harbor task directories "
            "and print `harbor run` CLI commands."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--export-dir",
        type=Path,
        default=Path("/tmp/stratabox-harbor-tasks"),
        help="Destination directory for exported Harbor task subdirectories.",
    )
    parser.add_argument(
        "--backends",
        type=str,
        default=",".join(BACKEND_ORDER),
        help="Comma-separated subset of backends to export (fncall,container,microvm,fullvm).",
    )
    parser.add_argument(
        "--endpoint",
        type=str,
        default=None,
        help="Optional StrataBox endpoint URL to embed in printed `harbor run` CLI commands.",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove any existing contents in `--export-dir` before exporting.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print exported task inventory and CLI commands as JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    backends = parse_backends_arg(args.backends)
    task_dirs = export_harbor_tasks(args.export_dir, backends=backends, clean=args.clean)
    cli_commands = format_harbor_cli_commands(
        task_dirs,
        backends=backends,
        endpoint=args.endpoint,
    )

    if args.json:
        payload = {
            "export_dir": str(args.export_dir.expanduser().resolve()),
            "backends": list(backends),
            "task_count": len(task_dirs),
            "tasks": {
                tid: {
                    "path": str(path),
                    "backend": TASKS_BY_ID[tid].backend,
                    "tier": TASKS_BY_ID[tid].tier,
                    "split": TASKS_BY_ID[tid].split,
                    "layer_id": TASKS_BY_ID[tid].layer_id,
                }
                for tid, path in task_dirs.items()
            },
            "harbor_cli_commands": cli_commands,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    resolved_dir = args.export_dir.expanduser().resolve()
    print(f"Exported {len(task_dirs)} Harbor tasks to: {resolved_dir}")
    print(f"Backends: {', '.join(backends)}\n")
    print(f"{'Task ID':30s} {'Backend':10s} {'Tier':4s} {'Split':8s} {'Target File'}")
    print("-" * 82)
    for tid, path in task_dirs.items():
        task = TASKS_BY_ID[tid]
        assert (path / "task.toml").is_file()
        assert (path / "instruction.md").is_file()
        assert (path / "solution" / "solve.sh").is_file()
        assert (path / "tests" / "test.sh").is_file()
        print(
            f"{task.task_id:30s} {task.backend:10s} T{task.tier:<3d} "
            f"{task.split:8s} {task.target_file}"
        )

    print("\nHarbor Oracle CLI commands (start `stratabox-daemon cluster` first):")
    print("  # export STRATABOX_ENDPOINT=http://127.0.0.1:18080")
    print("  # export STRATABOX_TOKEN=stratabox-root-token\n")
    for backend, cmd in cli_commands.items():
        pol = BACKEND_POLICIES[backend]
        print(f"# Tier {pol.tier} ({backend} / {pol.domain})")
        print(cmd)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
