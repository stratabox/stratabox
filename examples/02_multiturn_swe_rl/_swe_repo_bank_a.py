"""Training repository definitions for the multi-turn SWE RL suite (10 tasks)."""

from __future__ import annotations

from typing import Any

TRAIN_SWE_TASKS: list[dict[str, Any]] = [
    {
        "task_id": "swe-discount",
        "layer_id": "ws/swe-discount:v1",
        "title": (
            "Fix the tiered discount bug in `/workspace/repo/app.py`: subtract 20 when "
            "`amount >= 100`, subtract another 10 for VIPs, and clamp the final price to >= 0."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def calc_final_price(amount: int, vip: bool) -> int:\n"
                "    price = amount\n"
                "    if price > 100:\n"
                "        price -= 20\n"
                "    if vip:\n"
                "        price -= 10\n"
                "    return price\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import calc_final_price\n"
                "assert calc_final_price(100, False) == 80, f'Got {calc_final_price(100, False)}'\n"
                "assert calc_final_price(5, True) == 0, f'Got {calc_final_price(5, True)}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "calc_final_price",
        "hidden_cases": [
            {"args": [100, False], "expected": 80},
            {"args": [100, True], "expected": 70},
            {"args": [5, True], "expected": 0},
            {"args": [99, False], "expected": 99},
        ],
    },
    {
        "task_id": "swe-slugify",
        "layer_id": "ws/swe-slugify:v1",
        "title": (
            "Fix the URL slug generator bug in `/workspace/repo/app.py`: lowercase text, "
            "replace non-alphanumeric runs with a single `'-'`, and strip leading/trailing `'-'`."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def make_slug(title: str) -> str:\n"
                "    return ''.join(ch if ch.isalnum() else '-' for ch in title.lower())\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import make_slug\n"
                "assert make_slug('  Hello,   RL World!! ') == 'hello-rl-world'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "make_slug",
        "hidden_cases": [
            {"args": ["  Hello,   RL World!! "], "expected": "hello-rl-world"},
            {"args": ["---StrataBox___RL 2026---"], "expected": "stratabox-rl-2026"},
            {"args": ["!!!"], "expected": ""},
            {"args": ["Go2Rust"], "expected": "go2rust"},
        ],
    },
    {
        "task_id": "swe-dotenv",
        "layer_id": "ws/swe-dotenv:v1",
        "title": (
            "Fix the `.env` parser bug in `/workspace/repo/app.py`: ignore blank lines and `#` "
            "comments, split on the first `=` so values may contain `=`, trim whitespace, and "
            "strip matching outer double quotes around values."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def parse_dotenv(text: str) -> dict[str, str]:\n"
                "    res = {}\n"
                "    for line in text.splitlines():\n"
                "        if not line.strip() or line.strip().startswith('#'):\n"
                "            continue\n"
                "        k, v = line.split('=')\n"
                "        res[k.strip()] = v.strip()\n"
                "    return res\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import parse_dotenv\n"
                "assert parse_dotenv('# c\\nDSN = \"host=127.0.0.1;p=5432\"') == {'DSN': 'host=127.0.0.1;p=5432'}\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "parse_dotenv",
        "hidden_cases": [
            {"args": ['# c\nDSN = "host=db;p=1"\nK=v'], "expected": {"DSN": "host=db;p=1", "K": "v"}},
            {"args": ["\n # x\nA = 1=2=3 "], "expected": {"A": "1=2=3"}},
            {"args": ['EMPTY=""'], "expected": {"EMPTY": ""}},
            {"args": [""], "expected": {}},
        ],
    },
    {
        "task_id": "swe-ratelimit",
        "layer_id": "ws/swe-ratelimit:v1",
        "title": (
            "Fix the sliding-window rate limiter bug in `/workspace/repo/app.py`: allow a request "
            "at timestamp `t` only if fewer than `limit` previously accepted requests fall in the "
            "closed interval `[t - window, t]`; rejected requests must NOT be added to the window."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def allow_requests(timestamps: list[int], window: int, limit: int) -> list[bool]:\n"
                "    accepted, out = [], []\n"
                "    for t in timestamps:\n"
                "        accepted = [x for x in accepted if x > t - window]\n"
                "        ok = len(accepted) < limit\n"
                "        accepted.append(t)\n"
                "        out.append(ok)\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import allow_requests\n"
                "assert allow_requests([1, 5, 12], 10, 1) == [True, False, True]\n"
                "assert allow_requests([1, 11], 10, 1) == [True, False]\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "allow_requests",
        "hidden_cases": [
            {"args": [[1, 5, 12], 10, 1], "expected": [True, False, True]},
            {"args": [[1, 11], 10, 1], "expected": [True, False]},
            {"args": [[1, 2, 12], 10, 2], "expected": [True, True, True]},
            {"args": [[], 5, 2], "expected": []},
        ],
    },
    {
        "task_id": "swe-temp-stats",
        "layer_id": "ws/swe-temp-stats:v1",
        "title": (
            "Fix the sensor average filter bug in `/workspace/repo/app.py`: keep readings in the "
            "closed interval `[-50, 150]`, return `round(mean, 1)`, or `None` if no valid readings."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def clean_sensor_avg(readings: list[float]) -> float | None:\n"
                "    valid = [x for x in readings if -50 < x < 150]\n"
                "    return round(sum(valid) / len(valid), 1)\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import clean_sensor_avg\n"
                "assert clean_sensor_avg([-50, 150]) == 50.0\n"
                "assert clean_sensor_avg([999]) is None\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "clean_sensor_avg",
        "hidden_cases": [
            {"args": [[-50, 150]], "expected": 50.0},
            {"args": [[999, -100]], "expected": None},
            {"args": [[20.12, 20.24, 500]], "expected": 20.2},
            {"args": [[]], "expected": None},
        ],
    },
    {
        "task_id": "swe-lru",
        "layer_id": "ws/swe-lru:v1",
        "title": (
            "Fix the LRU cache simulator bug in `/workspace/repo/app.py`: both `get` hits and "
            "`put` updates on an existing key must refresh recency; return a list of all `get` "
            "results (`-1` on cache miss)."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def run_lru(ops: list[list], capacity: int) -> list[int]:\n"
                "    cache = {}\n"
                "    order = []\n"
                "    out = []\n"
                "    for op in ops:\n"
                "        if op[0] == 'put':\n"
                "            k, v = op[1], op[2]\n"
                "            if k not in cache and len(cache) >= capacity:\n"
                "                old = order.pop(0)\n"
                "                del cache[old]\n"
                "            cache[k] = v\n"
                "            if k not in order:\n"
                "                order.append(k)\n"
                "        else:\n"
                "            k = op[1]\n"
                "            out.append(cache.get(k, -1))\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import run_lru\n"
                "ops = [['put', 1, 10], ['put', 2, 20], ['get', 1], ['put', 3, 30], ['get', 2], ['get', 1]]\n"
                "assert run_lru(ops, 2) == [10, -1, 10], f'Got {run_lru(ops, 2)}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "run_lru",
        "hidden_cases": [
            {
                "args": [[["put", 1, 10], ["put", 2, 20], ["get", 1], ["put", 3, 30], ["get", 2], ["get", 1]], 2],
                "expected": [10, -1, 10],
            },
            {
                "args": [[["put", 1, 1], ["put", 2, 2], ["put", 1, 100], ["put", 3, 3], ["get", 1], ["get", 2]], 2],
                "expected": [100, -1],
            },
            {"args": [[["get", 99]], 1], "expected": [-1]},
            {"args": [[["put", 5, 50], ["get", 5]], 1], "expected": [50]},
        ],
    },
    {
        "task_id": "swe-ipv4",
        "layer_id": "ws/swe-ipv4:v1",
        "title": (
            "Fix the strict IPv4 validator bug in `/workspace/repo/app.py`: require 4 decimal "
            "octets in `0..255` with digits only, rejecting leading zeros (e.g. `'01'`), "
            "whitespace, or +/- signs (e.g. `'+1'`)."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def is_valid_ipv4(ip: str) -> bool:\n"
                "    parts = ip.split('.')\n"
                "    if len(parts) != 4:\n"
                "        return False\n"
                "    try:\n"
                "        return all(0 <= int(p) <= 255 for p in parts)\n"
                "    except ValueError:\n"
                "        return False\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import is_valid_ipv4\n"
                "assert is_valid_ipv4('192.168.01.1') is False\n"
                "assert is_valid_ipv4('192.168.0.1') is True\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "is_valid_ipv4",
        "hidden_cases": [
            {"args": ["192.168.0.1"], "expected": True},
            {"args": ["192.168.01.1"], "expected": False},
            {"args": ["+1.2.3.4"], "expected": False},
            {"args": ["256.0.0.1"], "expected": False},
        ],
    },
    {
        "task_id": "swe-ttl-kv",
        "layer_id": "ws/swe-ttl-kv:v1",
        "title": (
            "Fix the in-memory TTL KV store bug in `/workspace/repo/app.py`: `['set', k, v, now, ttl]` "
            "expires at `now + ttl`; a `get` at `t >= expire_at` is expired and returns `None`."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def eval_ttl_kv(ops: list[list]) -> list:\n"
                "    store = {}\n"
                "    out = []\n"
                "    for op in ops:\n"
                "        if op[0] == 'set':\n"
                "            _, k, v, now, ttl = op\n"
                "            store[k] = (v, ttl)\n"
                "        else:\n"
                "            _, k, now = op\n"
                "            if k in store and now <= store[k][1]:\n"
                "                out.append(store[k][0])\n"
                "            else:\n"
                "                out.append(None)\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import eval_ttl_kv\n"
                "ops = [['set', 'a', '1', 100, 10], ['get', 'a', 109], ['get', 'a', 110]]\n"
                "assert eval_ttl_kv(ops) == ['1', None], f'Got {eval_ttl_kv(ops)}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "eval_ttl_kv",
        "hidden_cases": [
            {"args": [[["set", "a", "x", 100, 10], ["get", "a", 109], ["get", "a", 110]]], "expected": ["x", None]},
            {"args": [[["set", "k", 42, 50, 5], ["set", "k", 99, 53, 10], ["get", "k", 60]]], "expected": [99]},
            {"args": [[["get", "missing", 1]]], "expected": [None]},
            {"args": [[["set", "z", "ok", 0, 1], ["get", "z", 0], ["get", "z", 1]]], "expected": ["ok", None]},
        ],
    },
    {
        "task_id": "swe-md-links",
        "layer_id": "ws/swe-md-links:v1",
        "title": (
            "Fix the Markdown inline link extractor bug in `/workspace/repo/app.py`: extract "
            "`[text](url)` as `[[text, url], ...]`, exclude images `![alt](src)`, and avoid "
            "greedy matching across multiple links on the same line."
        ),
        "files": {
            "workspace/repo/app.py": (
                "import re\n"
                "def extract_md_links(md: str) -> list[list[str]]:\n"
                "    return [list(m) for m in re.findall(r'\\[(.*)\\]\\((.*)\\)', md)]\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import extract_md_links\n"
                "s = 'See [Docs](https://a.io) and ![logo](x.png) plus [Repo](https://b.io)'\n"
                "assert extract_md_links(s) == [['Docs', 'https://a.io'], ['Repo', 'https://b.io']], f'Got {extract_md_links(s)}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "extract_md_links",
        "hidden_cases": [
            {
                "args": ["See [Docs](https://a.io) and ![logo](x.png) plus [Repo](https://b.io)"],
                "expected": [["Docs", "https://a.io"], ["Repo", "https://b.io"]],
            },
            {"args": ["![only_img](a.png)"], "expected": []},
            {"args": ["[one](1)[two](2)"], "expected": [["one", "1"], ["two", "2"]]},
            {"args": ["plain text"], "expected": []},
        ],
    },
    {
        "task_id": "swe-log-batch",
        "layer_id": "ws/swe-log-batch:v1",
        "title": (
            "Fix the log batching bug in `/workspace/repo/app.py`: join lines with `'\\n'` so "
            "each joined batch has total length `<= max_chars` (the `'\\n'` separator counts as 1 char)."
        ),
        "files": {
            "workspace/repo/app.py": (
                "def batch_logs(lines: list[str], max_chars: int) -> list[str]:\n"
                "    if not lines:\n"
                "        return []\n"
                "    batches, cur = [], []\n"
                "    cur_len = 0\n"
                "    for ln in lines:\n"
                "        if cur and cur_len + len(ln) > max_chars:\n"
                "            batches.append('\\n'.join(cur))\n"
                "            cur, cur_len = [ln], len(ln)\n"
                "        else:\n"
                "            cur.append(ln)\n"
                "            cur_len += len(ln)\n"
                "    if cur:\n"
                "        batches.append('\\n'.join(cur))\n"
                "    return batches\n"
            ),
            "workspace/repo/test_public.py": (
                "from app import batch_logs\n"
                "assert batch_logs(['aaa', 'bbb', 'cc'], 6) == ['aaa', 'bbb\\ncc'], f'Got {batch_logs([\"aaa\", \"bbb\", \"cc\"], 6)}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        "func_name": "batch_logs",
        "hidden_cases": [
            {"args": [["aaa", "bbb", "cc"], 6], "expected": ["aaa", "bbb\ncc"]},
            {"args": [["aaa", "bbb"], 7], "expected": ["aaa\nbbb"]},
            {"args": [[], 10], "expected": []},
            {"args": [["a", "b", "c"], 3], "expected": ["a\nb", "c"]},
        ],
    },
]
