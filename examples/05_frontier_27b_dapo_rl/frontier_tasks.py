#!/usr/bin/env python3
"""Frontier 27B 4-backend RL task suite (`examples/05_frontier_27b_dapo_rl/frontier_tasks.py`).

Provides 12 tasks across StrataBox's four execution tiers (8 train + 4 holdout, 2+1 per backend),
Turn-2 public self-test runners, 3-turn self-debug prompt builders, Harbor task materialization,
and the outcome-dominated `compute_frontier_reward` function:
  - Tier 0 `fncall`   : MVCC+SSI store, Raft log replicator, B+ Tree range store
  - Tier 1 `container`: ACID ledger, HTTP router, segmented CRC32 WAL with compaction
  - Tier 2 `microvm`  : AST expression sandbox, RLIMIT subprocess runner, SSRF URL guard
  - Tier 3 `fullvm`   : HTTP daemon supervisor, Linux loopback VIP policy routing, tmpfs UDS daemon
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _f27_tasks_prompts import (  # noqa: E402
    ALL_FRONTIER_TASKS,
    ALL_TASKS,
    FRONTIER_TASKS,
    FRONTIER_TASKS_BY_ID,
    HOLDOUT_FRONTIER_TASKS,
    HOLDOUT_TASKS,
    TASK_FN_HOLDOUT_BPLUS,
    TASK_FN_MVCC_SSI,
    TASK_FN_RAFT_LOG,
    TASKS_BY_ID,
    TRAIN_FRONTIER_TASKS,
    TRAIN_TASKS,
    build_self_debug_prompt,
    build_turn1_messages,
    materialize_harbor_tasks,
    summary_dict,
)
from _f27_tasks_spec import (  # noqa: E402
    BACKEND_ORDER,
    BACKEND_POLICIES,
    FNCALL_PUBLIC_TESTS,
    PUBLIC_TEST_CMDS,
    BackendName,
    BackendPolicy,
    PatchLang,
    SplitName,
    TaskSpec,
    _BASE_BY_ID,
    _SHARED_MODULE_NAME,
    _SHARED_TASKS_PATH,
    _load_shared_tasks_module,
    _make_verify_script,
    base_spec,
    build_harbor_env_kwargs,
    build_native_run_args_dict,
    build_syntax_precheck_fncall_payload,
    compute_frontier_reward,
    extract_bash_command,
    extract_code_block,
    filter_tasks_by_backends,
    local_syntax_check,
    parse_backends_arg,
    parse_bash_cmd,
    parse_code_patch,
    parse_code_patch_with_meta,
    route_task,
    stage_workspace_layers_dir,
)
from _f27_tasks_t0_bplus import (  # noqa: E402
    _T0_BPLUS_ORACLE,
    _T0_BPLUS_VERIFY,
)
from _f27_tasks_t0_ssi_raft import (  # noqa: E402
    _T0_MVCC_SSI_ORACLE,
    _T0_MVCC_SSI_VERIFY,
    _T0_RAFT_ORACLE,
    _T0_RAFT_VERIFY,
)
from _f27_tasks_t1_t2 import (  # noqa: E402
    TASK_CTR_HOLDOUT_WAL,
    TASK_CTR_LEDGER,
    TASK_CTR_ROUTER,
    TASK_MVM_AST_SANDBOX,
    TASK_MVM_HOLDOUT_SSRF,
    TASK_MVM_RLIMIT_RUNNER,
    _T1_WAL_FILES,
    _T1_WAL_ORACLE,
    _T1_WAL_VERIFY,
)
from _f27_tasks_t3 import (  # noqa: E402
    TASK_FVM_DAEMON,
    TASK_FVM_HOLDOUT_TMPFS,
    TASK_FVM_POLICY_VIP,
    _T3_NETNS_FILES,
    _T3_NETNS_ORACLE,
    _T3_NETNS_VERIFY,
    _T3_TMPFS_QUOTA_FILES,
    _T3_TMPFS_QUOTA_ORACLE,
    _T3_TMPFS_QUOTA_VERIFY,
)


def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Inspect or materialize the 12-task Frontier 27B 4-backend RL suite",
    )
    parser.add_argument(
        "--backends",
        default=None,
        help="Optional comma-separated backend filter (fncall,container,microvm,fullvm)",
    )
    parser.add_argument(
        "--materialize-dir",
        default=None,
        help="Optional directory in which to materialize Harbor task folders",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_cli_args(argv)
    backends = parse_backends_arg(args.backends)
    if args.materialize_dir:
        selected = filter_tasks_by_backends(ALL_FRONTIER_TASKS, backends)
        written = materialize_harbor_tasks(args.materialize_dir, selected)
        print(
            json.dumps(
                {"materialized_dir": str(args.materialize_dir), "tasks": sorted(written.keys())},
                indent=2,
            )
        )
        return
    print(json.dumps(summary_dict(backends), indent=2))


__all__ = [
    "ALL_FRONTIER_TASKS",
    "ALL_TASKS",
    "BACKEND_ORDER",
    "BACKEND_POLICIES",
    "BackendName",
    "BackendPolicy",
    "FNCALL_PUBLIC_TESTS",
    "FRONTIER_TASKS",
    "FRONTIER_TASKS_BY_ID",
    "HOLDOUT_FRONTIER_TASKS",
    "HOLDOUT_TASKS",
    "PUBLIC_TEST_CMDS",
    "PatchLang",
    "SplitName",
    "TASKS_BY_ID",
    "TASK_CTR_HOLDOUT_WAL",
    "TASK_CTR_LEDGER",
    "TASK_CTR_ROUTER",
    "TASK_FN_HOLDOUT_BPLUS",
    "TASK_FN_MVCC_SSI",
    "TASK_FN_RAFT_LOG",
    "TASK_FVM_DAEMON",
    "TASK_FVM_HOLDOUT_TMPFS",
    "TASK_FVM_POLICY_VIP",
    "TASK_MVM_AST_SANDBOX",
    "TASK_MVM_HOLDOUT_SSRF",
    "TASK_MVM_RLIMIT_RUNNER",
    "TRAIN_FRONTIER_TASKS",
    "TRAIN_TASKS",
    "TaskSpec",
    "_BASE_BY_ID",
    "_SHARED_MODULE_NAME",
    "_SHARED_TASKS_PATH",
    "_T0_BPLUS_ORACLE",
    "_T0_BPLUS_VERIFY",
    "_T0_MVCC_SSI_ORACLE",
    "_T0_MVCC_SSI_VERIFY",
    "_T0_RAFT_ORACLE",
    "_T0_RAFT_VERIFY",
    "_T1_WAL_FILES",
    "_T1_WAL_ORACLE",
    "_T1_WAL_VERIFY",
    "_T3_NETNS_FILES",
    "_T3_NETNS_ORACLE",
    "_T3_NETNS_VERIFY",
    "_T3_TMPFS_QUOTA_FILES",
    "_T3_TMPFS_QUOTA_ORACLE",
    "_T3_TMPFS_QUOTA_VERIFY",
    "_THIS_DIR",
    "_load_shared_tasks_module",
    "_make_verify_script",
    "base_spec",
    "build_harbor_env_kwargs",
    "build_native_run_args_dict",
    "build_self_debug_prompt",
    "build_syntax_precheck_fncall_payload",
    "build_turn1_messages",
    "compute_frontier_reward",
    "extract_bash_command",
    "extract_code_block",
    "filter_tasks_by_backends",
    "importlib",
    "local_syntax_check",
    "main",
    "materialize_harbor_tasks",
    "ModuleType",
    "Any",
    "parse_backends_arg",
    "parse_bash_cmd",
    "parse_cli_args",
    "parse_code_patch",
    "parse_code_patch_with_meta",
    "route_task",
    "stage_workspace_layers_dir",
    "summary_dict",
]

if __name__ == "__main__":
    main()
