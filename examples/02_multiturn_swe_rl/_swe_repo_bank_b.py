"""Holdout repository definitions and dry-run reference fixes for the SWE RL suite."""

from __future__ import annotations

from typing import Any

HOLDOUT_SWE_TASKS: list[dict[str, Any]] = [
    {
        "task_id": "holdout-ranges",
        "layer_id": "ws/swe-holdout-ranges:v1",
        "title": (
            "Fix the sorted integer range compaction bug in `/workspace/repo/app.py` "
            "(e.g. `[1, 2, 3, 5, 7, 8]` -> `'1-3,5,7-8'`; empty list -> `''`)."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def compact_ranges(nums: list[int]) -> str:\n"
                "    if not nums:\n"
                "        return ''\n"
                "    parts = []\n"
                "    s = e = nums[0]\n"
                "    for x in nums[1:]:\n"
                "        if x == e + 1:\n"
                "            e = x\n"
                "        else:\n"
                "            parts.append(f'{s}-{e}' if s != e else str(s))\n"
                "            s = e = x\n"
                "    return ','.join(parts)\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import compact_ranges\n"
                "assert compact_ranges([1, 2, 3, 5, 7, 8]) == '1-3,5,7-8'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "compact_ranges",
        "hidden_cases": [
            {"args": [[1, 2, 3, 5, 7, 8]], "expected": "1-3,5,7-8"},
            {"args": [[42]], "expected": "42"},
            {"args": [[]], "expected": ""},
            {"args": [[-2, -1, 0, 2]], "expected": "-2-0,2"},
        ],
    },
    {
        "task_id": "holdout-merge-intervals",
        "layer_id": "ws/swe-holdout-intervals:v1",
        "title": (
            "Fix the closed interval merger bug in `/workspace/repo/app.py`: sort intervals by "
            "start first, merge overlapping or touching `[a, b]` and `[b, c]` intervals, and "
            "return `[]` for empty input."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def merge_intervals(intervals: list[list[int]]) -> list[list[int]]:\n"
                "    if not intervals:\n"
                "        return []\n"
                "    out = [intervals[0]]\n"
                "    for s, e in intervals[1:]:\n"
                "        if s < out[-1][1]:\n"
                "            out[-1][1] = e\n"
                "        else:\n"
                "            out.append([s, e])\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import merge_intervals\n"
                "assert merge_intervals([[3, 5], [1, 4], [5, 6]]) == [[1, 6]]\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "merge_intervals",
        "hidden_cases": [
            {"args": [[[3, 5], [1, 4], [5, 6]]], "expected": [[1, 6]]},
            {"args": [[[1, 10], [2, 3]]], "expected": [[1, 10]]},
            {"args": [[[1, 2], [4, 5]]], "expected": [[1, 2], [4, 5]]},
            {"args": [[]], "expected": []},
        ],
    },
    {
        "task_id": "holdout-query-parse",
        "layer_id": "ws/swe-holdout-query:v1",
        "title": (
            "Fix the URL query parser bug in `/workspace/repo/app.py`: strip a leading `?`, "
            "ignore empty segments, aggregate repeated keys into a list preserving order, and "
            "treat keys without `=` as having value `''`."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def parse_query(qs: str) -> dict[str, list[str]]:\n"
                "    res = {}\n"
                "    for item in qs.split('&'):\n"
                "        k, v = item.split('=')\n"
                "        res[k] = [v]\n"
                "    return res\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import parse_query\n"
                "assert parse_query('?a=1&a=2&flag') == {'a': ['1', '2'], 'flag': ['']}\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "parse_query",
        "hidden_cases": [
            {"args": ["?a=1&a=2&flag"], "expected": {"a": ["1", "2"], "flag": [""]}},
            {"args": ["k=x=y&&m=1"], "expected": {"k": ["x=y"], "m": ["1"]}},
            {"args": [""], "expected": {}},
            {"args": ["?"], "expected": {}},
        ],
    },
    {
        "task_id": "holdout-token-bucket",
        "layer_id": "ws/swe-holdout-bucket:v1",
        "title": (
            "Fix the token bucket simulator bug in `/workspace/repo/app.py`: start full at "
            "`capacity`; for each `[t, cost]`, refill `(t - last_t) * rate` capped at `capacity`, "
            "and only accept & deduct `cost` when `tokens >= cost`."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def simulate_bucket(events: list[list[int]], capacity: int, rate: int) -> list[bool]:\n"
                "    tokens = capacity\n"
                "    last_t = 0\n"
                "    out = []\n"
                "    for t, cost in events:\n"
                "        tokens += (t - last_t) * rate\n"
                "        tokens -= cost\n"
                "        out.append(tokens >= 0)\n"
                "        last_t = t\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import simulate_bucket\n"
                "assert simulate_bucket([[0, 3], [0, 3], [1, 2]], 5, 1) == [True, False, True]\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "simulate_bucket",
        "hidden_cases": [
            {"args": [[[0, 3], [0, 3], [1, 2]], 5, 1], "expected": [True, False, True]},
            {"args": [[[0, 5], [10, 6]], 5, 2], "expected": [True, False]},
            {"args": [[[5, 4], [6, 3]], 5, 2], "expected": [True, True]},
            {"args": [[], 5, 1], "expected": []},
        ],
    },
]

# Host-side oracle solutions excluded from uploaded EROFS workspace layers; used only by
# `--mode dry-run` and `trl_sync_reward.py` self-tests.
REFERENCE_FIXES: dict[str, str] = {
    "swe-discount": (
        "def calc_final_price(amount: int, vip: bool) -> int:\n"
        "    price = amount\n"
        "    if price >= 100:\n"
        "        price -= 20\n"
        "    if vip:\n"
        "        price -= 10\n"
        "    return max(0, price)\n"
    ),
    "swe-slugify": (
        "import re\n\n"
        "def make_slug(title: str) -> str:\n"
        "    return re.sub(r'[^a-z0-9]+', '-', title.lower()).strip('-')\n"
    ),
    "swe-dotenv": (
        "def parse_dotenv(text: str) -> dict[str, str]:\n"
        "    res: dict[str, str] = {}\n"
        "    for line in text.splitlines():\n"
        "        s = line.strip()\n"
        "        if not s or s.startswith('#'):\n"
        "            continue\n"
        "        k, v = s.split('=', 1)\n"
        "        val = v.strip()\n"
        "        if len(val) >= 2 and val[0] == '\"' and val[-1] == '\"':\n"
        "            val = val[1:-1]\n"
        "        res[k.strip()] = val\n"
        "    return res\n"
    ),
    "swe-ratelimit": (
        "def allow_requests(timestamps: list[int], window: int, limit: int) -> list[bool]:\n"
        "    accepted: list[int] = []\n"
        "    out: list[bool] = []\n"
        "    for t in timestamps:\n"
        "        accepted = [x for x in accepted if x >= t - window]\n"
        "        ok = len(accepted) < limit\n"
        "        if ok:\n"
        "            accepted.append(t)\n"
        "        out.append(ok)\n"
        "    return out\n"
    ),
    "swe-temp-stats": (
        "def clean_sensor_avg(readings: list[float]) -> float | None:\n"
        "    valid = [x for x in readings if -50 <= x <= 150]\n"
        "    if not valid:\n"
        "        return None\n"
        "    return round(sum(valid) / len(valid), 1)\n"
    ),
    "swe-lru": (
        "def run_lru(ops: list[list], capacity: int) -> list[int]:\n"
        "    cache = {}\n"
        "    order = []\n"
        "    out = []\n"
        "    for op in ops:\n"
        "        if op[0] == 'put':\n"
        "            k, v = op[1], op[2]\n"
        "            if k in cache:\n"
        "                order.remove(k)\n"
        "            elif len(cache) >= capacity:\n"
        "                old = order.pop(0)\n"
        "                del cache[old]\n"
        "            cache[k] = v\n"
        "            order.append(k)\n"
        "        else:\n"
        "            k = op[1]\n"
        "            if k in cache:\n"
        "                order.remove(k)\n"
        "                order.append(k)\n"
        "                out.append(cache[k])\n"
        "            else:\n"
        "                out.append(-1)\n"
        "    return out\n"
    ),
    "swe-ipv4": (
        "def is_valid_ipv4(ip: str) -> bool:\n"
        "    parts = ip.split('.')\n"
        "    if len(parts) != 4:\n"
        "        return False\n"
        "    for p in parts:\n"
        "        if not p or not (p.isascii() and p.isdigit()):\n"
        "            return False\n"
        "        if len(p) > 1 and p[0] == '0':\n"
        "            return False\n"
        "        if not (0 <= int(p) <= 255):\n"
        "            return False\n"
        "    return True\n"
    ),
    "swe-ttl-kv": (
        "def eval_ttl_kv(ops: list[list]) -> list:\n"
        "    store = {}\n"
        "    out = []\n"
        "    for op in ops:\n"
        "        if op[0] == 'set':\n"
        "            _, k, v, now, ttl = op\n"
        "            store[k] = (v, now + ttl)\n"
        "        else:\n"
        "            _, k, now = op\n"
        "            if k in store and now < store[k][1]:\n"
        "                out.append(store[k][0])\n"
        "            else:\n"
        "                out.append(None)\n"
        "    return out\n"
    ),
    "swe-md-links": (
        "import re\n\n"
        "def extract_md_links(md: str) -> list[list[str]]:\n"
        "    return [list(m) for m in re.findall(r'(?<!!)\\[([^\\[\\]]+)\\]\\(([^()]+)\\)', md)]\n"
    ),
    "swe-log-batch": (
        "def batch_logs(lines: list[str], max_chars: int) -> list[str]:\n"
        "    if not lines:\n"
        "        return []\n"
        "    batches, cur = [], []\n"
        "    cur_len = 0\n"
        "    for ln in lines:\n"
        "        added = len(ln) if not cur else len(ln) + 1\n"
        "        if cur and cur_len + added > max_chars:\n"
        "            batches.append('\\n'.join(cur))\n"
        "            cur, cur_len = [ln], len(ln)\n"
        "        else:\n"
        "            cur.append(ln)\n"
        "            cur_len += added\n"
        "    if cur:\n"
        "        batches.append('\\n'.join(cur))\n"
        "    return batches\n"
    ),
    "holdout-ranges": (
        "def compact_ranges(nums: list[int]) -> str:\n"
        "    if not nums:\n"
        "        return ''\n"
        "    parts = []\n"
        "    s = e = nums[0]\n"
        "    for x in nums[1:]:\n"
        "        if x == e + 1:\n"
        "            e = x\n"
        "        else:\n"
        "            parts.append(f'{s}-{e}' if s != e else str(s))\n"
        "            s = e = x\n"
        "    parts.append(f'{s}-{e}' if s != e else str(s))\n"
        "    return ','.join(parts)\n"
    ),
    "holdout-merge-intervals": (
        "def merge_intervals(intervals: list[list[int]]) -> list[list[int]]:\n"
        "    if not intervals:\n"
        "        return []\n"
        "    ordered = sorted(intervals, key=lambda x: (x[0], x[1]))\n"
        "    out = [list(ordered[0])]\n"
        "    for s, e in ordered[1:]:\n"
        "        if s <= out[-1][1]:\n"
        "            out[-1][1] = max(out[-1][1], e)\n"
        "        else:\n"
        "            out.append([s, e])\n"
        "    return out\n"
    ),
    "holdout-query-parse": (
        "def parse_query(qs: str) -> dict[str, list[str]]:\n"
        "    res: dict[str, list[str]] = {}\n"
        "    cleaned = qs.lstrip('?')\n"
        "    if not cleaned:\n"
        "        return res\n"
        "    for item in cleaned.split('&'):\n"
        "        if not item:\n"
        "            continue\n"
        "        if '=' in item:\n"
        "            k, v = item.split('=', 1)\n"
        "        else:\n"
        "            k, v = item, ''\n"
        "        res.setdefault(k, []).append(v)\n"
        "    return res\n"
    ),
    "holdout-token-bucket": (
        "def simulate_bucket(events: list[list[int]], capacity: int, rate: int) -> list[bool]:\n"
        "    if not events:\n"
        "        return []\n"
        "    tokens = capacity\n"
        "    last_t = events[0][0]\n"
        "    out = []\n"
        "    for t, cost in events:\n"
        "        tokens = min(capacity, tokens + (t - last_t) * rate)\n"
        "        last_t = t\n"
        "        if tokens >= cost:\n"
        "            tokens -= cost\n"
        "            out.append(True)\n"
        "        else:\n"
        "            out.append(False)\n"
        "    return out\n"
    ),
}
