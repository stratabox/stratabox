"""3-Turn Self-Debug 4-Backend RL Environment (`Frontier3TurnEnv`) on StrataBox.

Coordinates 3-turn self-debugging across StrataBox's four backends (`fncall`, `container`,
`microvm`, `fullvm`):
  - Turn 1 (stateful tiers): concurrent sandbox boot + `<bash>` workspace inspection
  - Turn 2 (all tiers): candidate patch generation -> `FnCall` syntax pre-gate -> live public
    self-test inside each sandbox (or `FnCall` pool); passing rollouts proceed directly to hidden
    verification while failing rollouts capture `stderr`/traceback
  - Turn 3 (failing subset): targeted self-repair conditioned on live traceback -> re-gate ->
    concurrent hidden verification across all tiers

Reuses `open_stratabox_client()` and `TrajectoryWAL` from `03_heterogeneous_4backend_rl/router_env.py`,
keeps `idle_auto_pause_ms` enabled across both sampled and greedy rollouts, and records
`ExecResult.auto_resume_ms` wake latencies alongside `SandboxInfo` pause/resume counters.
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import inspect
import json
import math
import secrets
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from stratabox import (  # noqa: E402
    BackendKind,
    LayerKind,
    StrataBoxClient,
    StrataBoxFnCallArgs,
    StrataBoxSandboxRunArgs,
    TransportTimeoutError,
)

import frontier_tasks as fspec  # noqa: E402
from _f27_env_preflight import _FrontierPreflightMixin  # noqa: E402
from _f27_env_rollout import Frontier3TurnEnv  # noqa: E402
from _f27_env_verify import _FrontierVerifyMixin  # noqa: E402
from _f27_env_wal import (  # noqa: E402
    DEFAULT_BOOT_CONCURRENCY,
    PolicyGenerateFn,
    TrajectoryWAL,
    _SHARED_ROUTER_NAME,
    _SHARED_ROUTER_PATH,
    _avg,
    _invoke_policy,
    _is_timeout_exc,
    _load_shared_router_module,
    _p95,
    _shared_router,
    create_empty_3turn_telemetry,
    extract_verify_payload,
    open_stratabox_client,
    summarize_3turn_telemetry,
    summarize_multi_eval,
)
from frontier_tasks import (  # noqa: E402
    ALL_FRONTIER_TASKS,
    ALL_TASKS,
    BACKEND_ORDER,
    FNCALL_PUBLIC_TESTS,
    PUBLIC_TEST_CMDS,
    BackendName,
    TaskSpec,
)

__all__ = [
    "ALL_FRONTIER_TASKS",
    "ALL_TASKS",
    "Any",
    "Awaitable",
    "BACKEND_ORDER",
    "BackendKind",
    "BackendName",
    "Callable",
    "DEFAULT_BOOT_CONCURRENCY",
    "FNCALL_PUBLIC_TESTS",
    "Frontier3TurnEnv",
    "LayerKind",
    "ModuleType",
    "PUBLIC_TEST_CMDS",
    "Path",
    "PolicyGenerateFn",
    "Sequence",
    "StrataBoxClient",
    "StrataBoxFnCallArgs",
    "StrataBoxSandboxRunArgs",
    "TaskSpec",
    "TrajectoryWAL",
    "TransportTimeoutError",
    "_FrontierPreflightMixin",
    "_FrontierVerifyMixin",
    "_SHARED_ROUTER_NAME",
    "_SHARED_ROUTER_PATH",
    "_THIS_DIR",
    "_avg",
    "_invoke_policy",
    "_is_timeout_exc",
    "_load_shared_router_module",
    "_p95",
    "_shared_router",
    "asyncio",
    "base64",
    "create_empty_3turn_telemetry",
    "extract_verify_payload",
    "fspec",
    "importlib",
    "inspect",
    "json",
    "math",
    "open_stratabox_client",
    "secrets",
    "summarize_3turn_telemetry",
    "summarize_multi_eval",
    "sys",
    "tempfile",
    "time",
]
