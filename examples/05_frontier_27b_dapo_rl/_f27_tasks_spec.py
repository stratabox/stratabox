"""Shared task specification loader, public self-tests, and reward function for Frontier 27B."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

_THIS_DIR = Path(__file__).resolve().parent
_SHARED_TASKS_PATH = _THIS_DIR.parent / "03_heterogeneous_4backend_rl" / "tasks.py"
_SHARED_MODULE_NAME = "_stratabox_ex03_shared_tasks"


def _load_shared_tasks_module() -> ModuleType:
    """Import `../03_heterogeneous_4backend_rl/tasks.py` without mutating `sys.path`."""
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
    sys.modules[_SHARED_MODULE_NAME] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(_SHARED_MODULE_NAME, None)
        raise
    return mod


base_spec = _load_shared_tasks_module()
BACKEND_ORDER = base_spec.BACKEND_ORDER
BACKEND_POLICIES = base_spec.BACKEND_POLICIES
BackendPolicy = base_spec.BackendPolicy
BackendName = base_spec.BackendName
PatchLang = base_spec.PatchLang
SplitName = base_spec.SplitName
TaskSpec = base_spec.TaskSpec
_make_verify_script = base_spec._make_verify_script
build_harbor_env_kwargs = base_spec.build_harbor_env_kwargs
build_native_run_args_dict = base_spec.build_native_run_args_dict
build_syntax_precheck_fncall_payload = base_spec.build_syntax_precheck_fncall_payload
extract_bash_command = base_spec.parse_bash_cmd
extract_code_block = base_spec.parse_code_patch_with_meta
parse_bash_cmd = base_spec.parse_bash_cmd
parse_code_patch = base_spec.parse_code_patch
parse_code_patch_with_meta = base_spec.parse_code_patch_with_meta
local_syntax_check = base_spec.local_syntax_check
filter_tasks_by_backends = base_spec.filter_tasks_by_backends
parse_backends_arg = base_spec.parse_backends_arg
route_task = base_spec.route_task
stage_workspace_layers_dir = base_spec.stage_workspace_layers_dir

_BASE_BY_ID: dict[str, TaskSpec] = {t.task_id: t for t in base_spec.ALL_TASKS}

PUBLIC_TEST_CMDS: dict[str, str] = {
    "ctr-ledger-txn": "python3 /workspace/repo/test_public.py",
    "ctr-http-router": "python3 /workspace/repo/test_public.py",
    "ctr-holdout-event-wal": "python3 /workspace/wal/test_public.py",
    "mvm-ast-expr-sandbox": "python3 /workspace/sec/test_public.py",
    "mvm-subproc-rlimit-runner": "python3 /workspace/sec/test_public.py",
    "mvm-holdout-ssrf-url-guard": "python3 /workspace/sec/test_public.py",
    "fvm-daemon-supervise": "python3 /workspace/ops/check_public.py",
    "fvm-policy-route-vip": "bash /workspace/ops/check_public.sh",
    "fvm-holdout-tmpfs-quota-svc": "bash /workspace/ops/check_public.sh",
}

FNCALL_PUBLIC_TESTS: dict[str, str] = {
    "fn-mvcc-ssi-engine": r'''
import importlib.util, sys
spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
db = mod.MVCCStore()
t0 = db.begin(); db.put(t0, "x", 10); db.put(t0, "y", 10); assert db.commit(t0) is True
t1 = db.begin(); t2 = db.begin()
db.put(t2, "x", 20); assert db.commit(t2) is True
assert db.get(t1, "x") == 10, f"snapshot broken: {db.get(t1, 'x')}"
t3 = db.begin()
assert db.get(t3, "x") == 20
db.put(t3, "y", 30)
db.put(t1, "x", 15)
assert db.commit(t1) is False, "WW conflict should abort t1"
assert db.commit(t3) is True, "t3 should commit cleanly"
ta = db.begin(); tb = db.begin()
_ = db.get(ta, "x"); _ = db.get(tb, "y")
db.put(ta, "y", 100); db.put(tb, "x", 200)
ra = db.commit(ta); rb = db.commit(tb)
assert not (ra and rb), f"Write skew NOT detected! ra={ra}, rb={rb}"
print("PUBLIC_TESTS_OK")
''',
    "fn-raft-log-replicator": r'''
import importlib.util
spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
node = mod.RaftNode(node_id=1, peer_ids=[2, 3])
ok, term = node.step_request_vote(term=1, candidate_id=2, last_log_index=0, last_log_term=0)
assert ok is True and term == 1, f"vote failed: {(ok, term)}"
r1 = node.step_append_entries(term=2, leader_id=2, prev_log_index=0, prev_log_term=0, entries=[(2, "a"), (2, "b")], leader_commit=1)
assert r1["success"] is True and node.commit_index == 1 and len(node.log) == 2
r2 = node.step_append_entries(term=2, leader_id=2, prev_log_index=0, prev_log_term=0, entries=[(2, "a")], leader_commit=1)
assert r2["success"] is True and len(node.log) == 2, f"stale RPC truncated suffix! log={node.log}"
leader = mod.RaftNode(node_id=1, peer_ids=[2, 3])
leader.current_term = 3; leader.role = "leader"; leader.log = [(2, "old")]
leader.match_index = {2: 1, 3: 1}
leader.advance_commit_index()
assert leader.commit_index == 0, f"Figure 8 violation! commit_index={leader.commit_index}"
print("PUBLIC_TESTS_OK")
''',
    "fn-holdout-bplus-range": r'''
import importlib.util
spec = importlib.util.spec_from_file_location("sol", "/workspace/solution.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
bt = mod.BPlusTree(order=4)
for k in [10, 20, 5, 6, 12, 30, 7, 17]:
    bt.insert(k, f"v{k}")
assert bt.get(12) == "v12" and bt.get(99) is None
assert bt.range_query(6, 17) == [(6, "v6"), (7, "v7"), (10, "v10"), (12, "v12"), (17, "v17")]
assert bt.delete(6) is True and bt.delete(6) is False
assert bt.delete(12) is True and bt.delete(5) is True
assert bt.range_query(1, 100) == [(7, "v7"), (10, "v10"), (17, "v17"), (20, "v20"), (30, "v30")]
print("PUBLIC_TESTS_OK")
''',
}


def compute_frontier_reward(
    *,
    pass_ratio: float,
    all_passed: bool,
    isolation_ok: bool,
    syntax_ok: bool,
    clean_explore: bool,
    truncated_final: bool,
) -> tuple[float, dict[str, float]]:
    """Compute outcome-dominated reward in [0.00, 1.55].

    Returns 0.0 whenever `pass_ratio <= 0.0` or `not syntax_ok` so failed drafts
    never receive format-only credit. Partial credit equals `pass_ratio` (halved
    on isolation mismatch), with `+0.50` on a full isolated solve, `+0.05` for
    clean Turn-1 exploration on a full solve, and `-0.05` on truncated partial drafts.
    """
    pr = max(0.0, min(1.0, float(pass_ratio)))
    if not isolation_ok:
        pr *= 0.5
    if pr <= 0.0 or not syntax_ok:
        return 0.0, {"pass_score": 0.0, "solve_bonus": 0.0, "explore_bonus": 0.0}

    solve_bonus = 0.50 if (all_passed and isolation_ok and syntax_ok) else 0.0
    explore_bonus = 0.05 if (all_passed and clean_explore) else 0.0
    trunc_pen = -0.05 if (truncated_final and not all_passed) else 0.0
    total = round(max(0.0, pr + solve_bonus + explore_bonus + trunc_pen), 4)
    return total, {
        "pass_score": round(pr, 4),
        "solve_bonus": solve_bonus,
        "explore_bonus": explore_bonus,
    }
