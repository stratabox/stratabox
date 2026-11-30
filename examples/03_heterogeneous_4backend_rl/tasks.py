#!/usr/bin/env python3
"""16-task 4-tier heterogeneous Agentic RL benchmark specification and routing policy.

Shared by:
  - `examples/03_heterogeneous_4backend_rl/` (Native `stratabox` Python SDK + `SandboxGroup`)
  - `examples/04_harbor_4backend_rl/` (Harbor `stratabox_harbor:StrataBoxEnvironment` + `Verifier`)
  - `examples/05_frontier_27b_dapo_rl/` (Frontier 27B DAPO benchmark suite)

Covers all four StrataBox execution backends in one balanced suite (3 train + 1 holdout per tier):
  - Tier 0 (`fncall`)   : Stateless single-turn algorithmic synthesis + cross-tier syntax pre-gate
  - Tier 1 (`container`): Multi-turn stateful multi-file SWE bug-fixing over immutable EROFS layers
  - Tier 2 (`microvm`)  : Multi-turn untrusted/adversarial security & resource-guard hardening
                          inside Firecracker KVM + Jailer + strict `no-network`
  - Tier 3 (`fullvm`)   : Multi-turn full-OS / SysAdmin / writable `/proc/sys` / `tmpfs` mount /
                          live daemon supervision inside QEMU KVM `q35`

All four tiers share a normalized `[0.00, 1.30]` reward scale (`compute_unified_reward`) and
identical verification scripts (`verify_py`) with isolation checks.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_harbor import (  # noqa: E402
    materialize_harbor_tasks,
    stage_workspace_layers_dir,
    summary_dict,
)
from _het_tasks_holdout import HOLDOUT_TASKS  # noqa: E402
from _het_tasks_models import (  # noqa: E402
    BACKEND_ORDER,
    BACKEND_POLICIES,
    MAX_REWARD,
    BackendName,
    BackendPolicy,
    PatchLang,
    SplitName,
    TaskSpec,
    build_harbor_env_kwargs,
    build_native_run_args_dict,
    filter_tasks_by_backends,
    parse_backends_arg,
    route_task,
)
from _het_tasks_prompts import (  # noqa: E402
    ALL_TASKS,
    HOLDOUT_TASKS_BY_BACKEND,
    TASKS_BY_BACKEND,
    TASKS_BY_ID,
    TRAIN_TASKS,
    TRAIN_TASKS_BY_BACKEND,
    build_mixed_curriculum,
    build_syntax_precheck_fncall_payload,
    compute_unified_reward,
    extract_verify_payload,
    get_system_prompt,
    get_turn2_observation_prompt,
    get_user_prompt,
    local_syntax_check,
    parse_bash_cmd,
    parse_code_patch,
    parse_code_patch_with_meta,
)
from _het_tasks_verify_t0 import (  # noqa: E402
    _T0_CRON_NEXT_VERIFY,
    _T0_EXPR_EVAL_VERIFY,
    _T0_SEMVER_VERIFY,
    _T0_WEIGHTED_SCHEDULE_VERIFY,
    _VERIFY_HARNESS_PRELUDE,
    _make_verify_script,
)
from _het_tasks_verify_t1 import (  # noqa: E402
    _T1_BREAKER_VERIFY,
    _T1_DAG_VERIFY,
    _T1_LEDGER_VERIFY,
    _T1_ROUTER_VERIFY,
)
from _het_tasks_verify_t2 import (  # noqa: E402
    _T2_AST_SANDBOX_VERIFY,
    _T2_RLIMIT_RUNNER_VERIFY,
    _T2_SSRF_GUARD_VERIFY,
    _T2_TAR_GUARD_VERIFY,
)
from _het_tasks_verify_t3 import (  # noqa: E402
    _T3_DAEMON_CTL_VERIFY,
    _T3_LOGROTATE_VERIFY,
    _T3_SYSCTL_NET_VERIFY,
    _T3_TMPFS_UDS_VERIFY,
)

__all__ = [
    "ALL_TASKS",
    "BACKEND_ORDER",
    "BACKEND_POLICIES",
    "BackendName",
    "BackendPolicy",
    "HOLDOUT_TASKS",
    "HOLDOUT_TASKS_BY_BACKEND",
    "MAX_REWARD",
    "PatchLang",
    "SplitName",
    "TASKS_BY_BACKEND",
    "TASKS_BY_ID",
    "TRAIN_TASKS",
    "TRAIN_TASKS_BY_BACKEND",
    "TaskSpec",
    "_T0_CRON_NEXT_VERIFY",
    "_T0_EXPR_EVAL_VERIFY",
    "_T0_SEMVER_VERIFY",
    "_T0_WEIGHTED_SCHEDULE_VERIFY",
    "_T1_BREAKER_VERIFY",
    "_T1_DAG_VERIFY",
    "_T1_LEDGER_VERIFY",
    "_T1_ROUTER_VERIFY",
    "_T2_AST_SANDBOX_VERIFY",
    "_T2_RLIMIT_RUNNER_VERIFY",
    "_T2_SSRF_GUARD_VERIFY",
    "_T2_TAR_GUARD_VERIFY",
    "_T3_DAEMON_CTL_VERIFY",
    "_T3_LOGROTATE_VERIFY",
    "_T3_SYSCTL_NET_VERIFY",
    "_T3_TMPFS_UDS_VERIFY",
    "_VERIFY_HARNESS_PRELUDE",
    "_make_verify_script",
    "build_harbor_env_kwargs",
    "build_mixed_curriculum",
    "build_native_run_args_dict",
    "build_syntax_precheck_fncall_payload",
    "compute_unified_reward",
    "extract_verify_payload",
    "filter_tasks_by_backends",
    "get_system_prompt",
    "get_turn2_observation_prompt",
    "get_user_prompt",
    "local_syntax_check",
    "materialize_harbor_tasks",
    "parse_backends_arg",
    "parse_bash_cmd",
    "parse_code_patch",
    "parse_code_patch_with_meta",
    "route_task",
    "stage_workspace_layers_dir",
    "summary_dict",
]


if __name__ == "__main__":
    print(json.dumps(summary_dict(), indent=2, ensure_ascii=False))
