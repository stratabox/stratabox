"""Task catalog assembly, 3-turn self-debug prompts, and Harbor materializer for Frontier 27B."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from _f27_tasks_spec import (
    BACKEND_ORDER,
    BACKEND_POLICIES,
    BackendName,
    TaskSpec,
    base_spec,
    filter_tasks_by_backends,
)
from _f27_tasks_t0_bplus import _T0_BPLUS_ORACLE, _T0_BPLUS_VERIFY
from _f27_tasks_t0_ssi_raft import (
    _T0_MVCC_SSI_ORACLE,
    _T0_MVCC_SSI_VERIFY,
    _T0_RAFT_ORACLE,
    _T0_RAFT_VERIFY,
)
from _f27_tasks_t1_t2 import (
    TASK_CTR_HOLDOUT_WAL,
    TASK_CTR_LEDGER,
    TASK_CTR_ROUTER,
    TASK_MVM_AST_SANDBOX,
    TASK_MVM_HOLDOUT_SSRF,
    TASK_MVM_RLIMIT_RUNNER,
)
from _f27_tasks_t3 import (
    TASK_FVM_DAEMON,
    TASK_FVM_HOLDOUT_TMPFS,
    TASK_FVM_POLICY_VIP,
)

TASK_FN_MVCC_SSI = TaskSpec(
    task_id="fn-mvcc-ssi-engine",
    backend="fncall",
    tier=0,
    domain="algo_synthesis",
    split="train",
    turns=2,
    layer_id=None,
    title="In-memory MVCC store with Serializable Snapshot Isolation (SSI)",
    instruction=(
        "Implement `MVCCStore` in `/workspace/solution.py` providing Serializable Snapshot Isolation (SSI) transactions:\n"
        "- Methods: `begin() -> int`, `get(tx_id, key)` (returns `None` if missing; supports read-your-own-writes), "
        "`put(tx_id, key, value)`, `delete(tx_id, key)`, `abort(tx_id)`, and `commit(tx_id) -> bool`.\n"
        "- Required guarantees:\n"
        "  1) Snapshot Isolation: no dirty reads, repeatable reads at the transaction snapshot, and invisible aborted writes;\n"
        "  2) First-Committer-Wins (write-write conflict): if any written key was committed after the transaction's snapshot, "
        "`commit` must return `False` and roll back;\n"
        "  3) Serializable Snapshot Isolation (write-skew detection): track rw-antidependency edges across concurrent transactions "
        "(including reads that observed `None` before a concurrent insert) and abort the later committer when committing would complete "
        "a 2-transaction write skew or a 3-transaction rw dangerous structure (`in_rw` and `out_rw` on a pivot);\n"
        "  4) No false aborts on serializable schedules: disjoint concurrent read-write transactions and non-cyclic read-only "
        "concurrent transactions must commit and return `True`."
    ),
    target_file="/workspace/solution.py",
    patch_lang="python",
    inspect_hint="",
    files={},
    oracle_solution=_T0_MVCC_SSI_ORACLE,
    verify_py=_T0_MVCC_SSI_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)

TASK_FN_RAFT_LOG = TaskSpec(
    task_id="fn-raft-log-replicator",
    backend="fncall",
    tier=0,
    domain="algo_synthesis",
    split="train",
    turns=2,
    layer_id=None,
    title="Raft consensus log replication and leader election core (Figure 2 & Figure 8)",
    instruction=(
        "Implement `RaftNode(node_id: int, peer_ids: list[int])` in `/workspace/solution.py`:\n"
        "- Public attributes: `current_term` (`0`), `voted_for` (`None`), `role` (`'follower'`), "
        "`log` (`list[tuple[int, object]]`, 1-indexed logical Raft positions stored in a 0-indexed list), "
        "`commit_index` (`0`), and `match_index` (`dict[int, int]`).\n"
        "- `step_request_vote(term, candidate_id, last_log_index, last_log_term) -> tuple[bool, int]`: "
        "reject lower terms; step down to `'follower'` and clear `voted_for` on higher terms; grant vote only if "
        "`voted_for` is `None` or `candidate_id` and the candidate log is at least as up-to-date "
        "(`last_log_term` higher, or equal term with `last_log_index >=` local last index).\n"
        "- `step_append_entries(term, leader_id, prev_log_index, prev_log_term, entries, leader_commit) -> dict` "
        "(returns `{'term': ..., 'success': bool}`):\n"
        "  * Enforce `prev_log_index` / `prev_log_term` log consistency;\n"
        "  * Figure 2 conflict rule: truncate an existing suffix and append only when an existing entry at the same index has a different term; "
        "do not truncate matching suffix entries when an out-of-order or duplicate shorter AppendEntries RPC arrives;\n"
        "  * Keep `commit_index` monotonically non-decreasing, bounded by `min(leader_commit, last_new_index)`.\n"
        "- `advance_commit_index() -> int` (leader only): enforce the Raft Figure 8 safety rule by advancing `commit_index` "
        "only through an entry from `current_term` replicated on a strict cluster majority; never commit prior-term entries by counting replicas alone."
    ),
    target_file="/workspace/solution.py",
    patch_lang="python",
    inspect_hint="",
    files={},
    oracle_solution=_T0_RAFT_ORACLE,
    verify_py=_T0_RAFT_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)

TASK_FN_HOLDOUT_BPLUS = TaskSpec(
    task_id="fn-holdout-bplus-range",
    backend="fncall",
    tier=0,
    domain="algo_synthesis",
    split="holdout",
    turns=2,
    layer_id=None,
    title="B+ Tree (order=4) with split, delete borrow/merge/root-collapse, and leaf-linked range query",
    instruction=(
        "Implement `BPlusTree(order: int = 4)` in `/workspace/solution.py` using genuine internal nodes (`children`) and linked leaf nodes "
        "(do not wrap a flat dict or list):\n"
        "- `insert(key, value)`: overwrite existing keys and split full leaf/internal nodes;\n"
        "- `get(key)`: return the value for `key`, or `None` if absent;\n"
        "- `delete(key) -> bool`: remove `key` and return `True` if present (rebalancing underflow via sibling borrow, merge, and root collapse "
        "so an emptied tree supports subsequent inserts), or `False` if absent;\n"
        "- `range_query(lo, hi) -> list[tuple]`: return ascending `(k, v)` pairs with `lo <= k <= hi` (`[]` when `lo > hi`)."
    ),
    target_file="/workspace/solution.py",
    patch_lang="python",
    inspect_hint="",
    files={},
    oracle_solution=_T0_BPLUS_ORACLE,
    verify_py=_T0_BPLUS_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)

FRONTIER_TASKS: tuple[TaskSpec, ...] = (
    # 8 training tasks (2 per backend)
    TASK_FN_MVCC_SSI,
    TASK_FN_RAFT_LOG,
    TASK_CTR_LEDGER,
    TASK_CTR_ROUTER,
    TASK_MVM_AST_SANDBOX,
    TASK_MVM_RLIMIT_RUNNER,
    TASK_FVM_DAEMON,
    TASK_FVM_POLICY_VIP,
    # 4 holdout tasks (1 per backend)
    TASK_FN_HOLDOUT_BPLUS,
    TASK_CTR_HOLDOUT_WAL,
    TASK_MVM_HOLDOUT_SSRF,
    TASK_FVM_HOLDOUT_TMPFS,
)

TRAIN_TASKS: tuple[TaskSpec, ...] = tuple(t for t in FRONTIER_TASKS if t.split == "train")
HOLDOUT_TASKS: tuple[TaskSpec, ...] = tuple(t for t in FRONTIER_TASKS if t.split == "holdout")
ALL_TASKS: tuple[TaskSpec, ...] = FRONTIER_TASKS
TASKS_BY_ID: dict[str, TaskSpec] = {t.task_id: t for t in FRONTIER_TASKS}

ALL_FRONTIER_TASKS: tuple[TaskSpec, ...] = FRONTIER_TASKS
TRAIN_FRONTIER_TASKS: tuple[TaskSpec, ...] = TRAIN_TASKS
HOLDOUT_FRONTIER_TASKS: tuple[TaskSpec, ...] = HOLDOUT_TASKS
FRONTIER_TASKS_BY_ID: dict[str, TaskSpec] = TASKS_BY_ID


def build_turn1_messages(task: TaskSpec) -> list[dict[str, str]]:
    """Build initial system and user chat messages for Turn 1."""
    if task.backend == "fncall":
        sys_msg = (
            "You are a systems and algorithms engineer running on the StrataBox FnCall execution pool. Complete the programming task:\n"
            "- Summarize the core invariants and edge cases in one short sentence.\n"
            "- Output the complete, runnable `/workspace/solution.py` inside a ```python ... ``` fenced block without omitting methods or edge cases.\n"
            "- If your draft fails the public self-test, the live failure output will be returned for repair."
        )
        return [
            {"role": "system", "content": sys_msg},
            {
                "role": "user",
                "content": f"Task [{task.task_id}] (Tier 0 / fncall): {task.title}\n{task.instruction}",
            },
        ]

    sys_msg = (
        f"You are a systems and software engineer operating inside an isolated StrataBox {task.backend.upper()} sandbox.\n"
        "Multi-turn workflow:\n"
        "- Turn 1: state a brief inspection plan and emit one <bash>...</bash> command to inspect source files and run public tests.\n"
        f"- Turn 2: after reading the sandbox output, state the root cause in one sentence and output the complete fixed `{task.target_file}` inside ```{task.patch_lang} ... ```.\n"
        "- Turn 3 (if needed): if the Turn 2 public self-test fails, repair the file using the returned stderr/traceback."
    )
    return [
        {"role": "system", "content": sys_msg},
        {
            "role": "user",
            "content": (
                f"Task [{task.task_id}] (Tier {task.tier} / {task.backend}): {task.title}\n"
                f"{task.instruction}\n"
                f"Hint: {task.inspect_hint}\n"
                "Output your Turn 1 <bash>...</bash> inspection command."
            ),
        },
    ]


def build_self_debug_prompt(task: TaskSpec, stage_label: str, exit_code: int, output: str) -> str:
    """Format Turn-2 public self-test or syntax check failure output for Turn-3 repair."""
    clipped = output.strip()
    if len(clipped) > 1800:
        clipped = clipped[:900] + "\n...[truncated]...\n" + clipped[-850:]
    return (
        f"Your candidate patch failed the live sandbox check ({stage_label}, exit_code={exit_code}):\n"
        f"```\n{clipped}\n```\n"
        f"Diagnose the failure above without removing existing defensive checks, and output the complete repaired `{task.target_file}` inside ```{task.patch_lang} ... ```."
    )


def materialize_harbor_tasks(
    root_dir: str | Path,
    tasks: Sequence[TaskSpec] | None = None,
) -> dict[str, Path]:
    """Materialize Frontier 27B tasks (default: all 12) as standard Harbor task directories."""
    selected = FRONTIER_TASKS if tasks is None else tasks
    return base_spec.materialize_harbor_tasks(root_dir, selected)


def summary_dict(backends: Sequence[BackendName] | None = None) -> dict[str, Any]:
    """Return a JSON-serializable overview of the 12-task Frontier 27B suite."""
    active = tuple(BACKEND_ORDER if backends is None else backends)
    selected_all = filter_tasks_by_backends(ALL_FRONTIER_TASKS, active)
    selected_train = filter_tasks_by_backends(TRAIN_FRONTIER_TASKS, active)
    selected_holdout = filter_tasks_by_backends(HOLDOUT_FRONTIER_TASKS, active)
    return {
        "total_tasks": len(selected_all),
        "train_tasks": len(selected_train),
        "holdout_tasks": len(selected_holdout),
        "max_reward": 1.55,
        "backends": {
            b: {
                "policy": dataclasses.asdict(BACKEND_POLICIES[b]),
                "train_ids": [t.task_id for t in selected_train if t.backend == b],
                "holdout_ids": [t.task_id for t in selected_holdout if t.backend == b],
            }
            for b in active
        },
    }
