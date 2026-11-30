"""EROFS workspace layer staging and Harbor task directory materialization."""

from __future__ import annotations

import dataclasses
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_holdout import HOLDOUT_TASKS  # noqa: E402
from _het_tasks_models import (  # noqa: E402
    BACKEND_ORDER,
    BACKEND_POLICIES,
    MAX_REWARD,
    BackendName,
    TaskSpec,
    filter_tasks_by_backends,
    route_task,
)
from _het_tasks_prompts import (  # noqa: E402
    ALL_TASKS,
    HOLDOUT_TASKS_BY_BACKEND,
    TRAIN_TASKS,
    TRAIN_TASKS_BY_BACKEND,
    build_mixed_curriculum,
)


def stage_workspace_layers_dir(
    root_dir: str | Path,
    tasks: Sequence[TaskSpec] | None = None,
) -> dict[str, Path]:
    """Write every stateful task's workspace tree to `<root_dir>/<task_id>/` for EROFS upload."""
    root = Path(root_dir)
    root.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    for task in ALL_TASKS if tasks is None else tasks:
        if not task.layer_id or not task.files:
            continue
        tdir = root / task.task_id
        if tdir.exists():
            shutil.rmtree(tdir)
        tdir.mkdir(parents=True, exist_ok=True)
        for rel_path, content in task.files.items():
            fp = tdir / rel_path
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
            if rel_path.endswith(".sh"):
                fp.chmod(0o755)
        staged[task.task_id] = tdir
    return staged


def materialize_harbor_tasks(
    root_dir: str | Path,
    tasks: Sequence[TaskSpec] | None = None,
) -> dict[str, Path]:
    """Materialize selected tasks (default: all 16) as standard Harbor task directories.

    Each directory contains:
      - `task.toml` (per-tier cpu/memory/storage/network_mode/timeouts + `[metadata]` routing tags)
      - `instruction.md`
      - `environment/` (empty dir: no Dockerfile so `fncall` works without `fncall_allow_host_rootfs`,
        and `container`/`microvm`/`fullvm` use `base:default` + EROFS layers)
      - `solution/solve.sh` (oracle script; also restores any missing auxiliary repo file when run
        standalone via `harbor run -p ... -a oracle` without EROFS workspace layers)
      - `tests/test.sh` (runs `verify_py` writing `/logs/verifier/reward.txt`,
        numeric `/logs/verifier/reward.json`, and `/logs/verifier/verifier_meta.json`)
    """
    root = Path(root_dir)
    root.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}

    for task in ALL_TASKS if tasks is None else tasks:
        pol = route_task(task)
        tdir = root / task.task_id
        if tdir.exists():
            shutil.rmtree(tdir)
        (tdir / "environment").mkdir(parents=True, exist_ok=True)
        (tdir / "solution").mkdir(parents=True, exist_ok=True)
        (tdir / "tests").mkdir(parents=True, exist_ok=True)

        toml_txt = (
            'version = "1.0"\n\n'
            "[metadata]\n"
            f'task_id = "{task.task_id}"\n'
            f'backend = "{pol.backend}"\n'
            f"tier = {pol.tier}\n"
            f'domain = "{pol.domain}"\n'
            f'split = "{task.split}"\n'
            f'qos_class = "{pol.qos_class}"\n'
            f'layer_id = "{task.layer_id or ""}"\n'
            f'target_file = "{task.target_file}"\n'
            f'patch_lang = "{task.patch_lang}"\n\n'
            "[environment]\n"
            f"cpus = {int(pol.cpu_cores_limit)}\n"
            f'memory = "{pol.memory_limit_mb}M"\n'
            f'storage = "{pol.storage_mb}M"\n'
            f'network_mode = "{pol.network_mode}"\n'
            f'workdir = "{task.workdir}"\n\n'
            "[verifier]\n"
            f"timeout_sec = {pol.verifier_timeout_sec:.1f}\n\n"
            "[agent]\n"
            "timeout_sec = 90.0\n"
        )
        (tdir / "task.toml").write_text(toml_txt, encoding="utf-8")
        (tdir / "instruction.md").write_text(
            f"# {task.title}\n\n{task.instruction}\n", encoding="utf-8"
        )

        solve_lines = ["#!/bin/sh", "set -eu"]
        for rel_path, content in task.files.items():
            abs_p = "/" + rel_path.lstrip("/")
            if abs_p == task.target_file:
                continue
            parent_p = str(Path(abs_p).parent)
            solve_lines.append(f"if [ ! -f {abs_p} ]; then")
            solve_lines.append(f"  mkdir -p {parent_p}")
            solve_lines.append(f"  cat <<'__SB_AUX_EOF__' > {abs_p}")
            solve_lines.append(content.rstrip("\n"))
            solve_lines.append("__SB_AUX_EOF__")
            if abs_p.endswith(".sh"):
                solve_lines.append(f"  chmod 0755 {abs_p}")
            solve_lines.append("fi")

        target_parent = str(Path(task.target_file).parent)
        solve_lines.append(f"mkdir -p {target_parent}")
        solve_lines.append(f"cat <<'__SB_ORACLE_EOF__' > {task.target_file}")
        solve_lines.append(task.oracle_solution.rstrip("\n"))
        solve_lines.append("__SB_ORACLE_EOF__")
        if task.patch_lang == "bash":
            solve_lines.append(f"chmod 0755 {task.target_file}")
        solve_sh = tdir / "solution" / "solve.sh"
        solve_sh.write_text("\n".join(solve_lines) + "\n", encoding="utf-8")
        solve_sh.chmod(0o755)

        test_sh = tdir / "tests" / "test.sh"
        test_sh.write_text(
            "#!/bin/sh\n"
            "set -u\n"
            "mkdir -p /logs/verifier\n"
            "python3 -I - --write-harbor-dir /logs/verifier <<'__SB_VERIFY_EOF__'\n"
            f"{task.verify_py.rstrip()}\n"
            "__SB_VERIFY_EOF__\n",
            encoding="utf-8",
        )
        test_sh.chmod(0o755)
        out[task.task_id] = tdir

    return out


def summary_dict(backends: Sequence[BackendName] | None = None) -> dict[str, Any]:
    """Return a JSON-serializable overview of the 16-task 4-tier suite."""
    active = tuple(BACKEND_ORDER if backends is None else backends)
    selected_all = filter_tasks_by_backends(ALL_TASKS, active)
    selected_train = filter_tasks_by_backends(TRAIN_TASKS, active)
    selected_holdout = filter_tasks_by_backends(HOLDOUT_TASKS, active)
    return {
        "total_tasks": len(selected_all),
        "train_tasks": len(selected_train),
        "holdout_tasks": len(selected_holdout),
        "max_reward": MAX_REWARD,
        "backends": {
            b: {
                "policy": dataclasses.asdict(BACKEND_POLICIES[b]),
                "train_ids": [t.task_id for t in TRAIN_TASKS_BY_BACKEND[b]],
                "holdout_ids": [t.task_id for t in HOLDOUT_TASKS_BY_BACKEND[b]],
            }
            for b in active
        },
        "curriculum_16": [f"{t.backend}:{t.task_id}" for t in build_mixed_curriculum(16, active)],
    }
