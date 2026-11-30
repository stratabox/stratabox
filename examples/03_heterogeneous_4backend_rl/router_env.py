"""Heterogeneous 4-backend StrataBox RL environment (`HeterogeneousFourBackendEnv`), WAL, and telemetry.

Executes concurrent multi-task waves across all four StrataBox execution backends:
  - Tier 0 (`fncall`)   : Stateless warm Python pool for algorithmic tasks and cross-tier syntax pre-gate
  - Tier 1 (`container`): Stateful multi-file SWE repos over immutable EROFS workspace layers
  - Tier 2 (`microvm`)  : Firecracker KVM + Jailer + `no-network` security tasks
  - Tier 3 (`fullvm`)   : QEMU KVM `q35` dedicated Linux kernel for writable `/proc/sys`, `tmpfs`, and daemons
"""

from __future__ import annotations

import sys
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

_REPO_ROOT = _THIS_DIR.parents[2]
try:
    import stratabox as _stratabox_probe  # noqa: F401
except ModuleNotFoundError:
    _sibling_sdk = _REPO_ROOT.parent / "stratabox-sdk-python"
    if _sibling_sdk.is_dir() and str(_sibling_sdk) not in sys.path:
        sys.path.insert(0, str(_sibling_sdk))

from _het_router_env import HeterogeneousFourBackendEnv  # noqa: E402
from _het_router_telemetry import (  # noqa: E402
    DEFAULT_BOOT_CONCURRENCY,
    PolicyGenerateFn,
    TrajectoryWAL,
    _avg,
    _is_timeout_exc,
    _p95,
    create_empty_telemetry,
    open_stratabox_client,
    summarize_backend_telemetry,
    summarize_eval_entries,
)
from stratabox import (  # noqa: E402
    DEFAULT_ROOT_TOKEN,
    BackendKind,
    ExecResult,
    FnCallResult,
    LayerKind,
    SandboxInfo,
    StrataBoxClient,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
    TransportTimeoutError,
    local_cluster,
)
from tasks import (  # noqa: E402
    ALL_TASKS,
    BACKEND_ORDER,
    BACKEND_POLICIES,
    BackendName,
    PatchLang,
    TaskSpec,
    build_native_run_args_dict,
    build_syntax_precheck_fncall_payload,
    compute_unified_reward,
    extract_verify_payload,
    filter_tasks_by_backends,
    get_system_prompt,
    get_turn2_observation_prompt,
    get_user_prompt,
    parse_bash_cmd,
    parse_code_patch_with_meta,
    route_task,
    stage_workspace_layers_dir,
)

__all__ = [
    "ALL_TASKS",
    "BACKEND_ORDER",
    "BACKEND_POLICIES",
    "BackendKind",
    "BackendName",
    "DEFAULT_BOOT_CONCURRENCY",
    "DEFAULT_ROOT_TOKEN",
    "ExecResult",
    "FnCallResult",
    "HeterogeneousFourBackendEnv",
    "LayerKind",
    "PatchLang",
    "PolicyGenerateFn",
    "SandboxInfo",
    "StrataBoxClient",
    "StrataBoxFnCallArgs",
    "StrataBoxSandboxRunArgs",
    "TaskSpec",
    "TrajectoryWAL",
    "TransportTimeoutError",
    "_REPO_ROOT",
    "_THIS_DIR",
    "_avg",
    "_is_timeout_exc",
    "_p95",
    "build_native_run_args_dict",
    "build_syntax_precheck_fncall_payload",
    "compute_unified_reward",
    "create_empty_telemetry",
    "extract_verify_payload",
    "filter_tasks_by_backends",
    "get_system_prompt",
    "get_turn2_observation_prompt",
    "get_user_prompt",
    "local_cluster",
    "open_stratabox_client",
    "parse_bash_cmd",
    "parse_code_patch_with_meta",
    "route_task",
    "stage_workspace_layers_dir",
    "summarize_backend_telemetry",
    "summarize_eval_entries",
]
