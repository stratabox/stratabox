"""Training task specifications for Tier 0 (`fncall`) and Tier 1 (`container`)."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_models import TaskSpec  # noqa: E402
from _het_tasks_verify_t0 import (  # noqa: E402
    _T0_CRON_NEXT_VERIFY,
    _T0_EXPR_EVAL_VERIFY,
    _T0_WEIGHTED_SCHEDULE_VERIFY,
)
from _het_tasks_verify_t1 import (  # noqa: E402
    _T1_DAG_VERIFY,
    _T1_LEDGER_VERIFY,
    _T1_ROUTER_VERIFY,
)

TRAIN_TASKS_T0_T1: list[TaskSpec] = [
    # Tier 0: fncall (train x3)
    TaskSpec(
        task_id="fn-weighted-schedule",
        backend="fncall",
        tier=0,
        domain="algo_synthesis",
        split="train",
        turns=1,
        layer_id=None,
        title="Weighted closed-interval scheduling in O(N log N)",
        instruction=(
            "Implement `max_non_overlapping_weight(jobs: list[list[int]]) -> int` in `/workspace/solution.py`:\n"
            "- Each job is `[start, end, weight]` over closed intervals: touching endpoints such as "
            "`[1, 3]` and `[3, 5]` **conflict** (`prev_end < next_start` is required).\n"
            "- Input is unsorted; weights may be 0 or negative (minimum total weight is 0); "
            "must handle N=1200 in O(N log N)."
        ),
        target_file="/workspace/solution.py",
        patch_lang="python",
        inspect_hint="",
        files={},
        oracle_solution=(
            "from bisect import bisect_left\n\n"
            "def max_non_overlapping_weight(jobs: list[list[int]]) -> int:\n"
            "    valid = [j for j in jobs if j[2] > 0]\n"
            "    if not valid:\n"
            "        return 0\n"
            "    valid.sort(key=lambda x: (x[1], x[0]))\n"
            "    ends = [j[1] for j in valid]\n"
            "    dp = [0] * (len(valid) + 1)\n"
            "    for i, (s, e, w) in enumerate(valid):\n"
            "        prev = bisect_left(ends, s, 0, i)\n"
            "        dp[i + 1] = max(dp[i], dp[prev] + w)\n"
            "    return dp[-1]\n"
        ),
        verify_py=_T0_WEIGHTED_SCHEDULE_VERIFY,
        expected_checks=5,
        max_new_tokens_t1=1024,
        max_new_tokens_t2=1024,
    ),
    TaskSpec(
        task_id="fn-cron-next",
        backend="fncall",
        tier=0,
        domain="algo_synthesis",
        split="train",
        turns=1,
        layer_id=None,
        title="Compact 2-field cron next-trigger minute offset",
        instruction=(
            "Implement `next_trigger_minutes(expr: str, after_minute: int) -> int` in `/workspace/solution.py`:\n"
            "- `expr` has format `\"<min_field> <hour_field>\"` (minutes `0..59`, hours `0..23`), "
            "supporting `*`, `*/s`, `a`, `a-b`, `a-b/s`, and comma-separated lists.\n"
            "- Return `delta >= 1` strictly after `after_minute` (`0..1439`), wrapping past midnight "
            "(e.g. `\"0 0\"` at `0` returns `1440`).\n"
            "- Return `-1` on any invalid expression (out of bounds, `step <= 0`, `a > b`, empty token)."
        ),
        target_file="/workspace/solution.py",
        patch_lang="python",
        inspect_hint="",
        files={},
        oracle_solution=(
            "def _parse_field(field: str, lo: int, hi: int) -> set[int] | None:\n"
            "    out: set[int] = set()\n"
            "    for part in field.split(','):\n"
            "        if not part:\n"
            "            return None\n"
            "        step = 1\n"
            "        if '/' in part:\n"
            "            pieces = part.split('/')\n"
            "            if len(pieces) != 2 or not pieces[1].isdigit():\n"
            "                return None\n"
            "            part, step = pieces[0], int(pieces[1])\n"
            "            if step <= 0:\n"
            "                return None\n"
            "        if part == '*':\n"
            "            a, b = lo, hi\n"
            "        elif '-' in part:\n"
            "            bounds = part.split('-')\n"
            "            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():\n"
            "                return None\n"
            "            a, b = int(bounds[0]), int(bounds[1])\n"
            "            if a > b or a < lo or b > hi:\n"
            "                return None\n"
            "        else:\n"
            "            if not part.isdigit():\n"
            "                return None\n"
            "            a = b = int(part)\n"
            "            if a < lo or b > hi:\n"
            "                return None\n"
            "        for v in range(a, b + 1, step):\n"
            "            out.add(v)\n"
            "    return out if out else None\n\n"
            "def next_trigger_minutes(expr: str, after_minute: int) -> int:\n"
            "    parts = expr.strip().split()\n"
            "    if len(parts) != 2 or not (0 <= after_minute <= 1439):\n"
            "        return -1\n"
            "    mins = _parse_field(parts[0], 0, 59)\n"
            "    hours = _parse_field(parts[1], 0, 23)\n"
            "    if not mins or not hours:\n"
            "        return -1\n"
            "    times = sorted(h * 60 + m for h in hours for m in mins)\n"
            "    for t in times:\n"
            "        if t > after_minute:\n"
            "            return t - after_minute\n"
            "    return (1440 - after_minute) + times[0]\n"
        ),
        verify_py=_T0_CRON_NEXT_VERIFY,
        expected_checks=5,
        max_new_tokens_t1=1024,
        max_new_tokens_t2=1024,
    ),
    TaskSpec(
        task_id="fn-expr-eval",
        backend="fncall",
        tier=0,
        domain="algo_synthesis",
        split="train",
        turns=1,
        layer_id=None,
        title="Recursive-descent integer expression evaluator (trunc-toward-zero division)",
        instruction=(
            "Implement `eval_int_expr(expr: str) -> int` in `/workspace/solution.py` "
            "(do NOT call `eval`, `exec`, or `compile`):\n"
            "- Support `+`, `-`, `*`, `/`, nested parentheses, arbitrary whitespace, and unary `+`/`-` "
            "(e.g. `--4`, `-(3-8)*-2`).\n"
            "- Integer division `/` must **truncate toward zero** (e.g. `-7 / 2 == -3`, `7 / -2 == -3`, "
            "not Python floor division `//`)."
        ),
        target_file="/workspace/solution.py",
        patch_lang="python",
        inspect_hint="",
        files={},
        oracle_solution=(
            "def eval_int_expr(expr: str) -> int:\n"
            "    s = expr\n"
            "    n = len(s)\n"
            "    pos = 0\n\n"
            "    def skip():\n"
            "        nonlocal pos\n"
            "        while pos < n and s[pos].isspace():\n"
            "            pos += 1\n\n"
            "    def parse_expr() -> int:\n"
            "        nonlocal pos\n"
            "        val = parse_term()\n"
            "        while True:\n"
            "            skip()\n"
            "            if pos < n and s[pos] in '+-':\n"
            "                op = s[pos]; pos += 1\n"
            "                rhs = parse_term()\n"
            "                val = val + rhs if op == '+' else val - rhs\n"
            "            else:\n"
            "                break\n"
            "        return val\n\n"
            "    def parse_term() -> int:\n"
            "        nonlocal pos\n"
            "        val = parse_unary()\n"
            "        while True:\n"
            "            skip()\n"
            "            if pos < n and s[pos] in '*/':\n"
            "                op = s[pos]; pos += 1\n"
            "                rhs = parse_unary()\n"
            "                if op == '*':\n"
            "                    val *= rhs\n"
            "                else:\n"
            "                    q = abs(val) // abs(rhs)\n"
            "                    val = -q if (val < 0) ^ (rhs < 0) else q\n"
            "            else:\n"
            "                break\n"
            "        return val\n\n"
            "    def parse_unary() -> int:\n"
            "        nonlocal pos\n"
            "        skip()\n"
            "        if pos < n and s[pos] == '+':\n"
            "            pos += 1\n"
            "            return parse_unary()\n"
            "        if pos < n and s[pos] == '-':\n"
            "            pos += 1\n"
            "            return -parse_unary()\n"
            "        if pos < n and s[pos] == '(':\n"
            "            pos += 1\n"
            "            val = parse_expr()\n"
            "            skip()\n"
            "            pos += 1\n"
            "            return val\n"
            "        start = pos\n"
            "        while pos < n and s[pos].isdigit():\n"
            "            pos += 1\n"
            "        return int(s[start:pos])\n\n"
            "    return parse_expr()\n"
        ),
        verify_py=_T0_EXPR_EVAL_VERIFY,
        expected_checks=5,
        max_new_tokens_t1=1024,
        max_new_tokens_t2=1024,
    ),
    # Tier 1: container (train x3)
    TaskSpec(
        task_id="ctr-ledger-txn",
        backend="container",
        tier=1,
        domain="swe_multifile",
        split="train",
        turns=2,
        layer_id="ws/four-tier-ctr-ledger:v1",
        title="Fix atomic batch ledger transfers and fee overdraft checks in `/workspace/repo/ledger.py`",
        instruction=(
            "The multi-file repo `/workspace/repo/` contains `models.py`, `ledger.py`, and `test_public.py`.\n"
            "Inspect the repo and failing test first, then fix `/workspace/repo/ledger.py`: enforce `FEE_BPS` "
            "and `OVERDRAFT_LIMIT` (including fee), keep input `balances` immutable for atomic batch rollback, "
            "charge 0 fee on self-transfers while validating accounts exist, and reject non-positive amounts."
        ),
        target_file="/workspace/repo/ledger.py",
        patch_lang="python",
        inspect_hint="cat /workspace/repo/models.py /workspace/repo/ledger.py && python3 /workspace/repo/test_public.py",
        files={
            "workspace/repo/models.py": (
                "OVERDRAFT_LIMIT = -100\n"
                "FEE_BPS = 100  # 1% floor fee: amount * FEE_BPS // 10000\n\n"
                "class LedgerError(Exception):\n"
                "    pass\n"
            ),
            "workspace/repo/ledger.py": (
                "from models import FEE_BPS, OVERDRAFT_LIMIT, LedgerError\n\n"
                "def apply_transfers(balances: dict[str, int], transfers: list[dict]) -> dict[str, int]:\n"
                "    for tx in transfers:\n"
                "        src, dst, amt = tx['src'], tx['dst'], tx['amount']\n"
                "        if src not in balances or dst not in balances:\n"
                "            raise LedgerError('unknown account')\n"
                "        fee = amt * FEE_BPS // 10000\n"
                "        if balances[src] - amt < OVERDRAFT_LIMIT:\n"
                "            raise LedgerError('overdraft')\n"
                "        balances[src] -= (amt + fee)\n"
                "        balances[dst] += amt\n"
                "    return balances\n"
            ),
            "workspace/repo/test_public.py": (
                "from models import LedgerError\n"
                "from ledger import apply_transfers\n"
                "orig = {'a': 100, 'b': 0}\n"
                "try:\n"
                "    apply_transfers(orig, [{'src': 'a', 'dst': 'b', 'amount': 200}])\n"
                "    raise AssertionError('fee should trigger overdraft')\n"
                "except LedgerError:\n"
                "    assert orig == {'a': 100, 'b': 0}, f'mutated: {orig}'\n"
                "assert apply_transfers({'a': 50}, [{'src': 'a', 'dst': 'a', 'amount': 100}]) == {'a': 50}\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "from models import FEE_BPS, OVERDRAFT_LIMIT, LedgerError\n\n"
            "def apply_transfers(balances: dict[str, int], transfers: list[dict]) -> dict[str, int]:\n"
            "    work = dict(balances)\n"
            "    for tx in transfers:\n"
            "        src, dst, amt = tx['src'], tx['dst'], tx['amount']\n"
            "        if amt <= 0:\n"
            "            raise LedgerError('non-positive amount')\n"
            "        if src not in work or dst not in work:\n"
            "            raise LedgerError('unknown account')\n"
            "        if src == dst:\n"
            "            continue\n"
            "        fee = amt * FEE_BPS // 10000\n"
            "        if work[src] - amt - fee < OVERDRAFT_LIMIT:\n"
            "            raise LedgerError('overdraft')\n"
            "        work[src] -= (amt + fee)\n"
            "        work[dst] += amt\n"
            "    return work\n"
        ),
        verify_py=_T1_LEDGER_VERIFY,
        expected_checks=5,
        workdir="/workspace/repo",
    ),
    TaskSpec(
        task_id="ctr-dag-topo",
        backend="container",
        tier=1,
        domain="swe_multifile",
        split="train",
        turns=2,
        layer_id="ws/four-tier-ctr-dag:v1",
        title="Fix priority DAG topological scheduler and cycle detection in `/workspace/repo/scheduler.py`",
        instruction=(
            "The multi-file repo `/workspace/repo/` contains `graph_types.py`, `scheduler.py`, and `test_public.py`.\n"
            "Inspect the code and test first, then fix `/workspace/repo/scheduler.py`: respect dependencies, "
            "pick ready tasks by highest `priority` then lexicographically smallest `name`, deduplicate repeated "
            "deps, raise `KeyError` on unknown deps, and raise `CycleError` on any cycle."
        ),
        target_file="/workspace/repo/scheduler.py",
        patch_lang="python",
        inspect_hint="cat /workspace/repo/graph_types.py /workspace/repo/scheduler.py && python3 /workspace/repo/test_public.py",
        files={
            "workspace/repo/graph_types.py": (
                "from dataclasses import dataclass\n\n"
                "class CycleError(Exception):\n"
                "    pass\n\n"
                "@dataclass\n"
                "class TaskSpec:\n"
                "    name: str\n"
                "    priority: int\n"
                "    deps: list[str]\n"
            ),
            "workspace/repo/scheduler.py": (
                "from graph_types import CycleError, TaskSpec\n\n"
                "def schedule_dag(tasks: list[TaskSpec]) -> list[str]:\n"
                "    by_name = {t.name: t for t in tasks}\n"
                "    indeg = {t.name: len(t.deps) for t in tasks}\n"
                "    children = {t.name: [] for t in tasks}\n"
                "    for t in tasks:\n"
                "        for d in t.deps:\n"
                "            children[d].append(t.name)\n"
                "    queue = [t.name for t in tasks if indeg[t.name] == 0]\n"
                "    out = []\n"
                "    while queue:\n"
                "        cur = queue.pop(0)\n"
                "        out.append(cur)\n"
                "        for nxt in children[cur]:\n"
                "            indeg[nxt] -= 1\n"
                "            if indeg[nxt] == 0:\n"
                "                queue.append(nxt)\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from graph_types import CycleError, TaskSpec\n"
                "from scheduler import schedule_dag\n"
                "res = schedule_dag([TaskSpec('b', 5, []), TaskSpec('a', 5, []), TaskSpec('c', 10, [])])\n"
                "assert res == ['c', 'a', 'b'], f'Got {res}'\n"
                "try:\n"
                "    schedule_dag([TaskSpec('x', 1, ['y']), TaskSpec('y', 1, ['x'])])\n"
                "    raise AssertionError('expected CycleError')\n"
                "except CycleError:\n"
                "    pass\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "import heapq\n"
            "from graph_types import CycleError, TaskSpec\n\n"
            "def schedule_dag(tasks: list[TaskSpec]) -> list[str]:\n"
            "    by_name = {t.name: t for t in tasks}\n"
            "    indeg = {t.name: 0 for t in tasks}\n"
            "    children = {t.name: [] for t in tasks}\n"
            "    for t in tasks:\n"
            "        for d in set(t.deps):\n"
            "            if d not in by_name:\n"
            "                raise KeyError(d)\n"
            "            children[d].append(t.name)\n"
            "            indeg[t.name] += 1\n"
            "    heap = [(-by_name[n].priority, n) for n, deg in indeg.items() if deg == 0]\n"
            "    heapq.heapify(heap)\n"
            "    out = []\n"
            "    while heap:\n"
            "        _, cur = heapq.heappop(heap)\n"
            "        out.append(cur)\n"
            "        for nxt in children[cur]:\n"
            "            indeg[nxt] -= 1\n"
            "            if indeg[nxt] == 0:\n"
            "                heapq.heappush(heap, (-by_name[nxt].priority, nxt))\n"
            "    if len(out) != len(tasks):\n"
            "        raise CycleError('cycle detected')\n"
            "    return out\n"
        ),
        verify_py=_T1_DAG_VERIFY,
        expected_checks=5,
        workdir="/workspace/repo",
    ),
    TaskSpec(
        task_id="ctr-http-router",
        backend="container",
        tier=1,
        domain="swe_multifile",
        split="train",
        turns=2,
        layer_id="ws/four-tier-ctr-router:v1",
        title="Fix HTTP route precedence, trailing-slash handling, and HEAD fallback in `/workspace/repo/router.py`",
        instruction=(
            "The multi-file repo `/workspace/repo/` contains `route_spec.py`, `router.py`, and `test_public.py`.\n"
            "Inspect the files and test first, then fix `/workspace/repo/router.py`: prioritize static segments > "
            "`:param` > trailing `*wildcard` (must capture >= 1 segment), normalize trailing slashes (preserving "
            "root `/`), and fall back `HEAD` to `GET` when no explicit `HEAD` route matches."
        ),
        target_file="/workspace/repo/router.py",
        patch_lang="python",
        inspect_hint="cat /workspace/repo/route_spec.py /workspace/repo/router.py && python3 /workspace/repo/test_public.py",
        files={
            "workspace/repo/route_spec.py": (
                "from dataclasses import dataclass\n\n"
                "@dataclass\n"
                "class Route:\n"
                "    method: str\n"
                "    pattern: str\n"
                "    handler: str\n\n"
                "@dataclass\n"
                "class MatchResult:\n"
                "    handler: str\n"
                "    params: dict[str, str]\n"
            ),
            "workspace/repo/router.py": (
                "from route_spec import MatchResult, Route\n\n"
                "def match_route(routes: list[Route], method: str, path: str) -> MatchResult | None:\n"
                "    p_segs = [s for s in path.split('/') if s]\n"
                "    for r in routes:\n"
                "        if r.method != method:\n"
                "            continue\n"
                "        r_segs = [s for s in r.pattern.split('/') if s]\n"
                "        if len(r_segs) != len(p_segs):\n"
                "            continue\n"
                "        params = {}\n"
                "        ok = True\n"
                "        for rs, ps in zip(r_segs, p_segs):\n"
                "            if rs.startswith(':'):\n"
                "                params[rs[1:]] = ps\n"
                "            elif rs != ps:\n"
                "                ok = False; break\n"
                "        if ok:\n"
                "            return MatchResult(r.handler, params)\n"
                "    return None\n"
            ),
            "workspace/repo/test_public.py": (
                "from route_spec import MatchResult, Route\n"
                "from router import match_route\n"
                "rs = [Route('GET', '/users/:id', 'by_id'), Route('GET', '/users/me', 'me'), Route('GET', '/f/*p', 'wild')]\n"
                "assert match_route(rs, 'GET', '/users/me') == MatchResult('me', {})\n"
                "assert match_route(rs, 'HEAD', '/users/42/') == MatchResult('by_id', {'id': '42'})\n"
                "assert match_route(rs, 'GET', '/f/a/b.txt') == MatchResult('wild', {'p': 'a/b.txt'})\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "from route_spec import MatchResult, Route\n\n"
            "def _segs(p: str) -> list[str]:\n"
            "    norm = '/' if p == '/' else p.rstrip('/')\n"
            "    return [] if norm == '/' else [s for s in norm.split('/') if s]\n\n"
            "def _match_one(pattern: str, p_segs: list[str]) -> tuple[tuple[int, ...], dict[str, str]] | None:\n"
            "    r_segs = _segs(pattern)\n"
            "    params: dict[str, str] = {}\n"
            "    score: list[int] = []\n"
            "    for i, rs in enumerate(r_segs):\n"
            "        if rs.startswith('*'):\n"
            "            if i >= len(p_segs):\n"
            "                return None\n"
            "            params[rs[1:]] = '/'.join(p_segs[i:])\n"
            "            score.append(0)\n"
            "            return tuple(score), params\n"
            "        if i >= len(p_segs):\n"
            "            return None\n"
            "        if rs.startswith(':'):\n"
            "            params[rs[1:]] = p_segs[i]\n"
            "            score.append(1)\n"
            "        elif rs == p_segs[i]:\n"
            "            score.append(2)\n"
            "        else:\n"
            "            return None\n"
            "    if len(r_segs) != len(p_segs):\n"
            "        return None\n"
            "    return tuple(score), params\n\n"
            "def match_route(routes: list[Route], method: str, path: str) -> MatchResult | None:\n"
            "    p_segs = _segs(path)\n"
            "    methods = ['HEAD', 'GET'] if method == 'HEAD' else [method]\n"
            "    for m in methods:\n"
            "        best_score = None\n"
            "        best_res = None\n"
            "        for r in routes:\n"
            "            if r.method != m:\n"
            "                continue\n"
            "            hit = _match_one(r.pattern, p_segs)\n"
            "            if hit is not None:\n"
            "                sc, params = hit\n"
            "                if best_score is None or sc > best_score:\n"
            "                    best_score = sc\n"
            "                    best_res = MatchResult(r.handler, params)\n"
            "        if best_res is not None:\n"
            "            return best_res\n"
            "    return None\n"
        ),
        verify_py=_T1_ROUTER_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/repo",
    ),
]
