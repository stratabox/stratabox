#!/usr/bin/env python3
"""Package LiveCodeBench (v1..v6) into a 3-layer EROFS dataset for hf:// streaming.

Decomposes ``livecodebench/code_generation_lite`` (``test.jsonl`` through
``test6.jsonl``) into three composable OverlayFS tiers published via
``stratabox layer publish-dir`` in the 5-file contiguous EROFS layout:

1. ``lcb/base:ubuntu22`` (``--kind base``): minimal Ubuntu 22.04 rootfs with
   ``/.stratabox/bin/stratabox-agent``, ``/sbin/stratabox-agent``,
   ``/.stratabox/bin/sh``, and empty ``/opt/lcb`` and ``/testbed`` mountpoints.
2. ``lcb/tk:judge-py312-cpp20`` (``--kind toolkit``): shared competitive
   programming toolchain rooted under ``/opt/lcb`` containing Python 3.12
   (``numpy``, ``scipy``), a self-contained C++20 compiler wrapper
   (``/opt/lcb/bin/g++``), and ``/opt/lcb/runner.py`` supporting both
   ``stdin_stdout`` and ``functional`` ``Solution`` evaluation with per-test
   timeouts and ``resource`` memory limits.
3. ``lcb/ws:<question_id>`` (``--kind workspace``): per-problem decoded test
   suites and metadata under ``/testbed`` (``meta.json``, ``prompt.md``,
   ``starter.py``, ``solution.py``, ``tests_public.json``,
   ``tests_private.json``), keeping ``<out_remote_dir>/index.json`` compact.
"""

from __future__ import annotations

import argparse
import ast
import base64
import collections
import concurrent.futures
import dataclasses
import hashlib
import json
import os
import pathlib
import pickle
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import zlib
from typing import Any

if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

DEFAULT_DATASET = "livecodebench/code_generation_lite"
DEFAULT_RELEASE_FILES: tuple[tuple[str, str], ...] = (
    ("test.jsonl", "v1"),
    ("test2.jsonl", "v2"),
    ("test3.jsonl", "v3"),
    ("test4.jsonl", "v4"),
    ("test5.jsonl", "v5"),
    ("test6.jsonl", "v6"),
)
DEFAULT_BASE_IMAGE = "mirror.gcr.io/library/ubuntu:22.04"
FALLBACK_BASE_IMAGE = "ubuntu:22.04"
DEFAULT_BASE_LAYER = "lcb/base:ubuntu22"
DEFAULT_TOOLKIT_LAYER = "lcb/tk:judge-py312-cpp20"
DEFAULT_TEST_CMD = "/opt/lcb/bin/python3 -I /opt/lcb/runner.py --suite all --solution /testbed/solution.py"

HF_GITATTRIBUTES_RULES = (
    "*.blob filter=lfs diff=lfs merge=lfs -text",
    "*.erofs filter=lfs diff=lfs merge=lfs -text",
)


# ------------------------------------------------------------------------------
# Embedded In-Sandbox Judge Harness (/opt/lcb/runner.py)
# ------------------------------------------------------------------------------

LCB_RUNNER_SOURCE = r'''#!/opt/lcb/bin/python3
"""In-sandbox LiveCodeBench judge harness for stdin and functional problems."""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import pathlib
import resource
import subprocess
import sys
import tempfile
import time
from typing import Any

if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)


def _outputs_equal(actual: str, expected: str) -> bool:
    a_lines = [ln.rstrip() for ln in (actual or "").strip().splitlines()]
    e_lines = [ln.rstrip() for ln in (expected or "").strip().splitlines()]
    if a_lines == e_lines:
        return True
    a_toks = (actual or "").strip().split()
    e_toks = (expected or "").strip().split()
    if a_toks == e_toks:
        return True
    if len(a_toks) == len(e_toks) and a_toks:
        try:
            return all(
                math.isclose(float(x), float(y), rel_tol=1e-6, abs_tol=1e-6)
                for x, y in zip(a_toks, e_toks)
            )
        except ValueError:
            return False
    return False


def _json_values_equal(actual: Any, expected: Any) -> bool:
    if type(actual) is bool or type(expected) is bool:
        return actual is expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return math.isclose(float(actual), float(expected), rel_tol=1e-6, abs_tol=1e-6)
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _json_values_equal(x, y) for x, y in zip(actual, expected)
        )
    if isinstance(actual, dict) and isinstance(expected, dict):
        return set(actual.keys()) == set(expected.keys()) and all(
            _json_values_equal(actual[k], expected[k]) for k in expected
        )
    return actual == expected


FUNCTIONAL_DRIVER = r"""
import inspect, json, resource, sys
from collections import Counter, defaultdict, deque
import bisect, functools, heapq, itertools, math
from typing import *

if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

class ListNode:
    def __init__(self, val=0, next=None):
        self.val = val
        self.next = next

class TreeNode:
    def __init__(self, val=0, left=None, right=None):
        self.val = val
        self.left = left
        self.right = right

def _to_listnode(vals):
    if vals is None:
        return None
    dummy = ListNode(0)
    cur = dummy
    for v in vals:
        cur.next = ListNode(v)
        cur = cur.next
    return dummy.next

def _from_listnode(node):
    out = []
    seen = 0
    while node is not None and seen < 200000:
        out.append(node.val)
        node = node.next
        seen += 1
    return out

def _to_treenode(vals):
    if not vals:
        return None
    root = TreeNode(vals[0])
    q = deque([root])
    i = 1
    while q and i < len(vals):
        cur = q.popleft()
        if i < len(vals) and vals[i] is not None:
            cur.left = TreeNode(vals[i])
            q.append(cur.left)
        i += 1
        if i < len(vals) and vals[i] is not None:
            cur.right = TreeNode(vals[i])
            q.append(cur.right)
        i += 1
    return root

def _from_treenode(root):
    if root is None:
        return []
    out = []
    q = deque([root])
    while q:
        cur = q.popleft()
        if cur is None:
            out.append(None)
        else:
            out.append(cur.val)
            q.append(cur.left)
            q.append(cur.right)
    while out and out[-1] is None:
        out.pop()
    return out

def _adapt_arg(val, ann_str):
    if "ListNode" in ann_str and isinstance(val, list):
        if val and isinstance(val[0], list):
            return [_to_listnode(x) for x in val]
        return _to_listnode(val)
    if "TreeNode" in ann_str and isinstance(val, list):
        return _to_treenode(val)
    return val

def _serialize_ret(val, ret_ann_str=""):
    if val is None and ("ListNode" in ret_ann_str or "TreeNode" in ret_ann_str):
        return []
    if isinstance(val, ListNode):
        return _from_listnode(val)
    if isinstance(val, TreeNode):
        return _from_treenode(val)
    if isinstance(val, tuple):
        return list(val)
    return val

def _main():
    sol_path, fn_name, mem_bytes = sys.argv[1], sys.argv[2], int(sys.argv[3])
    if mem_bytes > 0:
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except Exception:
            pass
    raw_in = sys.stdin.read().strip()
    lines = [ln for ln in raw_in.splitlines() if ln.strip()]
    args = [json.loads(ln) for ln in lines] if lines else []
    ns = {
        "__name__": "__lcb_solution__",
        "ListNode": ListNode,
        "TreeNode": TreeNode,
    }
    with open(sol_path, "r", encoding="utf-8") as fh:
        src = fh.read()
    exec(compile(src, sol_path, "exec"), ns, ns)
    target = None
    if "Solution" in ns:
        inst = ns["Solution"]()
        target = getattr(inst, fn_name, None)
    if target is None:
        target = ns.get(fn_name)
    if target is None:
        raise RuntimeError(f"Callable '{fn_name}' not found in {sol_path}")
    ret_ann_str = ""
    try:
        sig = inspect.signature(target)
        ret_ann_str = str(sig.return_annotation)
        params = [
            p for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        adapted = [
            _adapt_arg(a, str(params[idx].annotation) if idx < len(params) else "")
            for idx, a in enumerate(args)
        ]
    except Exception:
        adapted = args
    res = target(*adapted)
    sys.stdout.write(json.dumps(_serialize_ret(res, ret_ann_str)))

if __name__ == "__main__":
    _main()
"""


def _set_child_limits(mem_bytes: int):
    def _apply() -> None:
        if mem_bytes > 0:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except Exception:
                pass
    return _apply


def verify_workspace(testbed: pathlib.Path) -> int:
    import numpy as np
    import scipy

    meta = json.loads((testbed / "meta.json").read_text(encoding="utf-8"))
    pub = json.loads((testbed / "tests_public.json").read_text(encoding="utf-8"))
    starter = (testbed / "starter.py").read_text(encoding="utf-8")
    ast.parse(starter)
    priv_path = testbed / "tests_private.json"
    priv_size = priv_path.stat().st_size if priv_path.is_file() else 0
    gpp_ver = subprocess.run(
        ["/opt/lcb/bin/g++", "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()[0]
    mode = f"fn:{meta['fn_name']}" if meta.get("fn_name") else "stdin"
    print(
        f"py{sys.version.split()[0]} np={np.__version__} sp={scipy.__version__} | "
        f"{gpp_ver.split()[0]} | {meta['question_id']} ({meta['platform']}/{meta['release']}/{mode}) "
        f"pub={len(pub)} priv={meta.get('private_test_count', 0)} ({priv_size}B)"
    )
    return 0


def grade_solution(
    testbed: pathlib.Path,
    solution_path: pathlib.Path,
    suite: str,
    timeout_s: float,
    memory_mb: int,
    lang: str,
) -> int:
    meta = json.loads((testbed / "meta.json").read_text(encoding="utf-8"))
    fn_name = meta.get("fn_name")
    tests: list[dict[str, Any]] = []
    if suite in ("public", "all"):
        tests.extend(json.loads((testbed / "tests_public.json").read_text(encoding="utf-8")))
    if suite in ("private", "all"):
        tests.extend(json.loads((testbed / "tests_private.json").read_text(encoding="utf-8")))

    if not tests:
        print(json.dumps({"question_id": meta.get("question_id"), "passed": 0, "total": 0, "status": "no_tests"}))
        return 1

    mem_bytes = memory_mb * 1024 * 1024
    effective_lang = lang
    if effective_lang == "auto":
        effective_lang = "cpp" if solution_path.suffix in (".cpp", ".cc", ".cxx") else "python"

    t0 = time.monotonic()
    passed = 0
    first_failure: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="lcb-run-") as tmpd:
        tmp_dir = pathlib.Path(tmpd)
        run_argv: list[str]
        apply_preexec = True

        if effective_lang == "cpp":
            bin_out = tmp_dir / "sol_bin"
            comp = subprocess.run(
                ["/opt/lcb/bin/g++", "-O2", "-std=c++20", "-pipe", str(solution_path), "-o", str(bin_out)],
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            if comp.returncode != 0:
                print(
                    json.dumps(
                        {
                            "question_id": meta.get("question_id"),
                            "passed": 0,
                            "total": len(tests),
                            "status": "compile_error",
                            "stderr": comp.stderr[:600],
                        }
                    )
                )
                return 1
            run_argv = [str(bin_out)]
        elif fn_name:
            drv_path = tmp_dir / "_driver.py"
            drv_path.write_text(FUNCTIONAL_DRIVER, encoding="utf-8")
            run_argv = ["/opt/lcb/bin/python3", "-I", str(drv_path), str(solution_path), str(fn_name), str(mem_bytes)]
            apply_preexec = False
        else:
            run_argv = ["/opt/lcb/bin/python3", "-I", str(solution_path)]

        for idx, tc in enumerate(tests):
            inp = str(tc.get("input", ""))
            exp_raw = str(tc.get("output", ""))
            tc_type = str(tc.get("testtype") or ("functional" if fn_name else "stdin"))
            try:
                proc = subprocess.run(
                    run_argv,
                    input=inp,
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    preexec_fn=_set_child_limits(mem_bytes) if apply_preexec else None,
                )
            except subprocess.TimeoutExpired:
                first_failure = {"index": idx, "reason": "timeout"}
                break

            if proc.returncode != 0:
                first_failure = {"index": idx, "reason": "runtime_error", "stderr": proc.stderr[:400]}
                break

            if tc_type == "functional" and fn_name and effective_lang == "python":
                try:
                    got_val = json.loads(proc.stdout)
                    exp_val = json.loads(exp_raw)
                    ok = _json_values_equal(got_val, exp_val)
                except Exception:
                    ok = _outputs_equal(proc.stdout, exp_raw)
            else:
                ok = _outputs_equal(proc.stdout, exp_raw)

            if ok:
                passed += 1
            else:
                first_failure = {"index": idx, "reason": "wrong_answer"}
                break

    verdict = {
        "question_id": meta.get("question_id"),
        "passed": passed,
        "total": len(tests),
        "status": "accepted" if passed == len(tests) else (first_failure or {}).get("reason", "failed"),
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        **({"first_failure": first_failure} if first_failure else {}),
    }
    print(json.dumps(verdict))
    return 0 if passed == len(tests) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="LiveCodeBench in-sandbox evaluation runner")
    p.add_argument("--testbed", default="/testbed")
    p.add_argument("--solution", default="/testbed/solution.py")
    p.add_argument("--suite", choices=("public", "private", "all"), default="all")
    p.add_argument("--lang", choices=("auto", "python", "cpp"), default="auto")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--memory-mb", type=int, default=4096)
    p.add_argument("--verify-workspace", action="store_true")
    args = p.parse_args()

    tb = pathlib.Path(args.testbed)
    if args.verify_workspace:
        return verify_workspace(tb)
    return grade_solution(tb, pathlib.Path(args.solution), args.suite, args.timeout, args.memory_mb, args.lang)


if __name__ == "__main__":
    sys.exit(main())
'''


# ------------------------------------------------------------------------------
# Data Models & EROFS Layout Helpers
# ------------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class LcbProblemPointer:
    question_id: str
    release: str
    jsonl_path: pathlib.Path
    byte_offset: int


@dataclasses.dataclass
class PublishedLayerMeta:
    layer_id: str
    kind: str
    slug: str
    blob_slug: str
    logical_bytes: int
    meta_size_bytes: int
    blob_size_bytes: int
    chunk_count: int
    sha256: str
    content_digest: str = ""

    @property
    def erofs_total_bytes(self) -> int:
        return self.meta_size_bytes + self.blob_size_bytes


def safe_layer_slug(layer_id: str) -> str:
    """Match ``stratabox_storage::fs_util::safe_layer_slug`` deterministic slugging."""
    chars = [
        ch if (ch.isascii() and (ch.isalnum() or ch in "-_.")) else "_"
        for ch in layer_id
    ]
    prefix = "".join(chars)[:48]
    digest = hashlib.sha256(layer_id.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


def dir_logical_size_bytes(root: pathlib.Path) -> int:
    """Sum logical byte lengths of regular files and symlinks without following links."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = pathlib.Path(dirpath)
        for name in filenames:
            try:
                st = (base / name).lstat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                total += st.st_size
        for dname in dirnames:
            try:
                st = (base / dname).lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                total += st.st_size
    return total


def ensure_writable_tree(root: pathlib.Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, _ in os.walk(root, followlinks=False):
        p = pathlib.Path(dirpath)
        try:
            mode = p.lstat().st_mode
            if stat.S_ISDIR(mode) and (mode & 0o200) == 0:
                os.chmod(p, (mode | 0o700) & 0o7777)
        except OSError:
            pass
        for d in dirnames:
            dp = p / d
            try:
                mode = dp.lstat().st_mode
                if stat.S_ISDIR(mode) and (mode & 0o200) == 0:
                    os.chmod(dp, (mode | 0o700) & 0o7777)
            except OSError:
                pass


def remove_tree_clean(root: pathlib.Path) -> None:
    if root.exists():
        ensure_writable_tree(root)
        shutil.rmtree(root, ignore_errors=True)


class PathTempGuard:
    def __init__(self, parent: pathlib.Path, prefix: str) -> None:
        parent.mkdir(parents=True, exist_ok=True)
        self.path = pathlib.Path(tempfile.mkdtemp(prefix=f".{prefix}-", dir=str(parent)))

    def cleanup(self) -> None:
        remove_tree_clean(self.path)


def run_cmd(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def verify_five_file_layout(out_remote_dir: pathlib.Path, layer_id: str) -> PublishedLayerMeta | None:
    """Validate the 5-file contiguous blob layout for ``layer_id`` if already present."""
    slug = safe_layer_slug(layer_id)
    layer_dir = out_remote_dir / "layers" / slug
    manifest_path = layer_dir / "layer_manifest.json"
    meta_path = layer_dir / "meta.erofs"
    id_path = layer_dir / "layer_id.txt"
    if not (manifest_path.is_file() and meta_path.is_file() and id_path.is_file()):
        return None

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    blob_id = str(manifest["blob_id"])
    blob_slug = safe_layer_slug(blob_id)
    blob_dir = out_remote_dir / "blobs" / blob_slug
    data_blob = blob_dir / "data.blob"
    blob_manifest_path = blob_dir / "blob_manifest.json"
    if not (data_blob.is_file() and blob_manifest_path.is_file()):
        return None

    leftover_chunks = list(blob_dir.glob("chunk_*.bin"))
    if leftover_chunks:
        raise RuntimeError(f"unexpected chunk files in contiguous export {blob_dir}: {leftover_chunks[:3]}")

    blob_manifest = json.loads(blob_manifest_path.read_text(encoding="utf-8"))
    meta_sha = hashlib.sha256(meta_path.read_bytes()).hexdigest()
    logical_est = sum(
        int(v.get("size_bytes", 0))
        for v in (manifest.get("entries") or {}).values()
        if v.get("is_file") or v.get("is_symlink")
    )
    return PublishedLayerMeta(
        layer_id=layer_id,
        kind=str(manifest.get("kind", "workspace")).lower(),
        slug=slug,
        blob_slug=blob_slug,
        logical_bytes=logical_est,
        meta_size_bytes=meta_path.stat().st_size,
        blob_size_bytes=data_blob.stat().st_size,
        chunk_count=len(blob_manifest.get("chunks", [])),
        sha256=meta_sha,
    )


def publish_directory_layer(
    stratabox_bin: pathlib.Path,
    source_dir: pathlib.Path,
    layer_id: str,
    kind: str,
    out_remote_dir: pathlib.Path,
    logical_bytes: int,
    content_digest: str = "",
) -> PublishedLayerMeta:
    """Invoke ``stratabox layer publish-dir`` and validate its 5-file contiguous output."""
    cmd = [
        str(stratabox_bin),
        "layer",
        "publish-dir",
        "--source",
        str(source_dir),
        "--layer-id",
        layer_id,
        "--kind",
        kind,
        "--out-remote-dir",
        str(out_remote_dir),
    ]
    res = run_cmd(cmd)
    summary = json.loads(res.stdout)
    slug = str(summary.get("slug") or safe_layer_slug(layer_id))
    blob_slug = str(summary.get("blob_slug") or safe_layer_slug(f"blob:{layer_id}"))

    layer_dir = out_remote_dir / "layers" / slug
    blob_dir = out_remote_dir / "blobs" / blob_slug
    required_files = (
        blob_dir / "data.blob",
        blob_dir / "blob_manifest.json",
        layer_dir / "meta.erofs",
        layer_dir / "layer_id.txt",
        layer_dir / "layer_manifest.json",
    )
    missing = [str(p) for p in required_files if not p.is_file()]
    if missing:
        raise RuntimeError(f"missing expected publish-dir artifact(s) for {layer_id}: {missing}")
    leftover_chunks = list(blob_dir.glob("chunk_*.bin"))
    if leftover_chunks:
        raise RuntimeError(f"unexpected chunk files in {blob_dir}: {leftover_chunks[:3]}")

    return PublishedLayerMeta(
        layer_id=layer_id,
        kind=kind,
        slug=slug,
        blob_slug=blob_slug,
        logical_bytes=logical_bytes,
        meta_size_bytes=int(summary["meta_size_bytes"]),
        blob_size_bytes=int(summary["blob_size_bytes"]),
        chunk_count=int(summary["chunk_count"]),
        sha256=str(summary["sha256"]),
        content_digest=content_digest,
    )


# ------------------------------------------------------------------------------
# LiveCodeBench Test Case Decoding & Starter Synthesis
# ------------------------------------------------------------------------------

def decode_lcb_test_cases(raw_value: Any) -> list[dict[str, str]]:
    """Decode LiveCodeBench public or private test cases from JSON or base64+zlib+pickle."""
    if raw_value is None:
        return []

    decoded_obj: Any = None
    if isinstance(raw_value, list):
        decoded_obj = raw_value
    elif isinstance(raw_value, (str, bytes)):
        s_val = raw_value.decode("utf-8", errors="replace") if isinstance(raw_value, bytes) else raw_value
        s_strip = s_val.strip()
        if not s_strip or s_strip == "null":
            return []
        if s_strip.startswith("["):
            try:
                decoded_obj = json.loads(s_strip)
            except Exception:
                decoded_obj = None
        if decoded_obj is None:
            raw_bytes = base64.b64decode(s_strip.encode("utf-8"))
            decomp = zlib.decompress(raw_bytes)
            try:
                unpickled = pickle.loads(decomp)
                if isinstance(unpickled, bytes):
                    unpickled = unpickled.decode("utf-8", errors="replace")
                if isinstance(unpickled, str):
                    decoded_obj = json.loads(unpickled)
                else:
                    decoded_obj = unpickled
            except Exception:
                decoded_obj = json.loads(decomp.decode("utf-8", errors="replace"))

    if not isinstance(decoded_obj, list):
        return []

    normalized: list[dict[str, str]] = []
    for item in decoded_obj:
        if isinstance(item, dict):
            inp = item.get("input", "")
            out = item.get("output", "")
            ttype = item.get("testtype") or "stdin"
        else:
            inp = getattr(item, "input", "")
            out = getattr(item, "output", "")
            ttype = getattr(item, "testtype", "stdin")
            if hasattr(ttype, "value"):
                ttype = ttype.value
        inp_s = inp if isinstance(inp, str) else json.dumps(inp)
        out_s = out if isinstance(out, str) else json.dumps(out)
        ttype_s = str(ttype or "stdin").lower()
        normalized.append({"input": inp_s, "output": out_s, "testtype": ttype_s})
    return normalized


def parse_lcb_metadata(raw_meta: Any) -> dict[str, Any]:
    if isinstance(raw_meta, dict):
        return raw_meta
    if isinstance(raw_meta, str):
        s = raw_meta.strip()
        if s and s != "null":
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
    return {}


def build_syntactically_valid_starter(starter_code: str, fn_name: str | None) -> str:
    """Produce a syntactically valid ``starter.py`` with standard typing imports."""
    preamble = (
        "from __future__ import annotations\n"
        "from typing import *\n"
        "from collections import Counter, defaultdict, deque\n"
        "import bisect, functools, heapq, itertools, math, sys\n\n"
    )
    cleaned = (starter_code or "").rstrip()
    if not cleaned:
        if fn_name:
            return preamble + f"class Solution:\n    def {fn_name}(self, *args, **kwargs):\n        pass\n"
        return preamble + "def solve() -> None:\n    pass\n\nif __name__ == '__main__':\n    solve()\n"

    candidate = preamble + cleaned + "\n"
    try:
        ast.parse(candidate)
        return candidate
    except SyntaxError:
        pass

    lines = cleaned.splitlines()
    last_nonempty = next((ln for ln in reversed(lines) if ln.strip()), "")
    indent_len = len(last_nonempty) - len(last_nonempty.lstrip(" "))
    body_indent = " " * (indent_len + 4 if last_nonempty.rstrip().endswith(":") else max(4, indent_len))
    candidate_with_pass = preamble + cleaned + f"\n{body_indent}pass\n"
    try:
        ast.parse(candidate_with_pass)
        return candidate_with_pass
    except SyntaxError:
        commented = "\n".join(f"# {ln}" for ln in lines)
        if fn_name:
            return preamble + commented + f"\n\nclass Solution:\n    def {fn_name}(self, *args, **kwargs):\n        pass\n"
        return preamble + commented + "\n\npass\n"


# ------------------------------------------------------------------------------
# Base, Toolkit, and Workspace Layer Builders
# ------------------------------------------------------------------------------

def pull_ubuntu_base_image(primary_ref: str, fallback_ref: str) -> str:
    for ref in (primary_ref, fallback_ref):
        if not ref:
            continue
        insp = run_cmd(["docker", "image", "inspect", ref], check=False)
        if insp.returncode == 0:
            return ref
        for attempt in range(3):
            res = run_cmd(["docker", "pull", "-q", ref], check=False)
            if res.returncode == 0:
                return ref
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"failed pulling base Ubuntu image ({primary_ref} / {fallback_ref})")


def build_lcb_base_layer(
    base_image: str,
    stratabox_bin: pathlib.Path,
    agent_bin: pathlib.Path,
    static_sh: pathlib.Path | None,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    base_layer_id: str,
    resume: bool,
) -> PublishedLayerMeta:
    """Build ``lcb/base:ubuntu22`` with ``stratabox-agent`` and empty ``/opt/lcb`` + ``/testbed``."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, base_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-lcb-base")
    cid = run_cmd(["docker", "create", base_image]).stdout.strip()
    try:
        proc_exp = subprocess.Popen(
            ["docker", "export", cid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(stage_dir.path)],
            stdin=proc_exp.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc_exp.stdout is not None:
            proc_exp.stdout.close()
        _, tar_err = proc_tar.communicate()
        exp_rc = proc_exp.wait()
        if exp_rc != 0 or proc_tar.returncode != 0:
            raise RuntimeError(f"docker export base failed: {tar_err.decode('utf-8', 'replace')}")

        for rel, mode in (
            ("opt/lcb", 0o755),
            ("testbed", 0o755),
            ("proc", 0o755),
            ("sys", 0o755),
            ("dev", 0o755),
            ("tmp", 0o1777),
            ("var/tmp", 0o1777),
            ("root", 0o700),
            ("workspace", 0o755),
            (".stratabox/bin", 0o755),
            ("sbin", 0o755),
        ):
            d = stage_dir.path / rel
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, mode)

        dst_agent = stage_dir.path / ".stratabox/bin/stratabox-agent"
        shutil.copy2(agent_bin, dst_agent)
        os.chmod(dst_agent, 0o555)

        sbin_agent = stage_dir.path / "sbin/stratabox-agent"
        if sbin_agent.exists() or sbin_agent.is_symlink():
            sbin_agent.unlink()
        shutil.copy2(agent_bin, sbin_agent)
        os.chmod(sbin_agent, 0o755)

        dst_sh = stage_dir.path / ".stratabox/bin/sh"
        sh_src = static_sh if (static_sh and static_sh.is_file()) else agent_bin
        shutil.copy2(sh_src, dst_sh)
        os.chmod(dst_sh, 0o555)

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        return publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=base_layer_id,
            kind="base",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cid], check=False)
        stage_dir.cleanup()


def build_lcb_toolkit_layer(
    base_image: str,
    toolkit_layer_id: str,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    resume: bool,
) -> PublishedLayerMeta:
    """Build a self-contained Python 3.12 + numpy/scipy + C++20 toolkit under ``/opt/lcb``."""
    if resume:
        existing = verify_five_file_layout(out_remote_dir, toolkit_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            return existing

    stage_dir = PathTempGuard(work_dir, "stage-lcb-tk")
    opt_lcb = stage_dir.path / "opt" / "lcb"
    opt_lcb.mkdir(parents=True, exist_ok=True)

    cname = f"sbx-lcb-tk-{os.getpid()}"
    run_cmd(["docker", "rm", "-f", cname], check=False)

    setup_script = textwrap.dedent(
        r"""
        set -euo pipefail
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends ca-certificates curl bzip2 xz-utils
        ARCH="$(uname -m)"
        if [ "${ARCH}" = "aarch64" ]; then
            MF_ARCH="aarch64"
            MM_ARCH="linux-aarch64"
            GXX_PKG="gxx_linux-aarch64"
        else
            MF_ARCH="x86_64"
            MM_ARCH="linux-64"
            GXX_PKG="gxx_linux-64"
        fi
        mkdir -p /opt/lcb/bin
        if curl -fsSL "https://micro.mamba.pm/api/micromamba/${MM_ARCH}/latest" | tar -xj -C /tmp bin/micromamba; then
            /tmp/bin/micromamba create -y -q -p /opt/lcb/conda -c conda-forge --override-channels \
                python=3.12 numpy scipy "${GXX_PKG}"
            /tmp/bin/micromamba clean -a -y -q || true
            rm -rf /tmp/bin /root/.mamba
        else
            curl -fsSL "https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-${MF_ARCH}.sh" \
                -o /tmp/miniforge.sh
            bash /tmp/miniforge.sh -b -p /opt/lcb/conda
            rm -f /tmp/miniforge.sh
            /opt/lcb/conda/bin/mamba install -y -q -c conda-forge python=3.12 numpy scipy "${GXX_PKG}"
            /opt/lcb/conda/bin/mamba clean -afy || true
        fi
        rm -rf /opt/lcb/conda/pkgs
        find /opt/lcb/conda -name '__pycache__' -type d -prune -exec rm -rf {} + || true
        if [ -d /opt/lcb/conda/lib/python3.12 ]; then
            find /opt/lcb/conda/lib/python3.12 -name '*.a' -type f -delete || true
        fi

        CXX_BIN="$(ls /opt/lcb/conda/bin/*-conda-linux-gnu-g++ | head -n 1)"
        cat > /opt/lcb/bin/python3 <<'PYEOF'
#!/bin/sh
exec /opt/lcb/conda/bin/python3.12 "$@"
PYEOF
        cat > /opt/lcb/bin/g++ <<CXXEOF
#!/bin/sh
exec "${CXX_BIN}" -Wl,-rpath,/opt/lcb/conda/lib -L/opt/lcb/conda/lib "\$@"
CXXEOF
        chmod 0755 /opt/lcb/bin/python3 /opt/lcb/bin/g++
        /opt/lcb/bin/python3 -c "import numpy, scipy; assert numpy.__version__ and scipy.__version__"
        printf '#include <iostream>\n#include <vector>\nint main(){std::vector<int> v{1,2,3}; std::cout<<v.size()<<"\\n"; return 0;}\n' > /tmp/t.cpp
        /opt/lcb/bin/g++ -O2 -std=c++20 /tmp/t.cpp -o /tmp/t_bin && [ "$(/tmp/t_bin)" = "3" ]
        """
    ).lstrip()

    try:
        run_cmd(
            [
                "docker",
                "run",
                "--name",
                cname,
                base_image,
                "/bin/bash",
                "-c",
                setup_script,
            ]
        )
        proc_cp = subprocess.Popen(
            ["docker", "cp", f"{cname}:/opt/lcb", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        proc_tar = subprocess.Popen(
            ["tar", "-xf", "-", "-C", str(stage_dir.path / "opt")],
            stdin=proc_cp.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc_cp.stdout is not None:
            proc_cp.stdout.close()
        _, tar_err = proc_tar.communicate()
        cp_rc = proc_cp.wait()
        if cp_rc != 0 or proc_tar.returncode != 0:
            raise RuntimeError(f"docker cp /opt/lcb failed: {tar_err.decode('utf-8', 'replace')}")

        runner_path = opt_lcb / "runner.py"
        runner_path.write_text(LCB_RUNNER_SOURCE, encoding="utf-8")
        os.chmod(runner_path, 0o755)

        lcb_judge_wrapper = opt_lcb / "bin" / "lcb-judge"
        lcb_judge_wrapper.write_text(
            "#!/bin/sh\nexec /opt/lcb/bin/python3 -I /opt/lcb/runner.py \"$@\"\n",
            encoding="utf-8",
        )
        os.chmod(lcb_judge_wrapper, 0o755)

        digest_hasher = hashlib.sha256()
        meta_dir = opt_lcb / "conda" / "conda-meta"
        if meta_dir.is_dir():
            for entry in sorted(meta_dir.glob("*.json")):
                digest_hasher.update(entry.name.encode("utf-8"))
        digest_hasher.update(LCB_RUNNER_SOURCE.encode("utf-8"))
        content_digest = digest_hasher.hexdigest()

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        return publish_directory_layer(
            stratabox_bin=stratabox_bin,
            source_dir=stage_dir.path,
            layer_id=toolkit_layer_id,
            kind="toolkit",
            out_remote_dir=out_remote_dir,
            logical_bytes=logical_bytes,
            content_digest=content_digest,
        )
    finally:
        run_cmd(["docker", "rm", "-f", cname], check=False)
        stage_dir.cleanup()


def download_and_index_lcb_jsonl(
    dataset: str,
    release_files: tuple[tuple[str, str], ...],
    raw_cache_dir: pathlib.Path,
    local_jsonl_dir: str | None,
    max_instances: int,
) -> list[LcbProblemPointer]:
    """Download ``test*.jsonl`` shards and index byte offsets per unique ``question_id``."""
    raw_cache_dir.mkdir(parents=True, exist_ok=True)
    resolved_files: list[tuple[pathlib.Path, str]] = []

    if local_jsonl_dir:
        base_d = pathlib.Path(local_jsonl_dir)
        for fname, rel_tag in release_files:
            cand = base_d / fname
            if cand.is_file():
                resolved_files.append((cand, rel_tag))
        if not resolved_files:
            raise FileNotFoundError(f"no release JSONL files found under {base_d}")
    else:
        from huggingface_hub import HfApi, hf_hub_download

        api = HfApi()
        repo_files = set(api.list_repo_files(repo_id=dataset, repo_type="dataset"))
        for fname, rel_tag in release_files:
            if fname not in repo_files:
                continue
            dl = hf_hub_download(
                repo_id=dataset,
                filename=fname,
                repo_type="dataset",
                local_dir=str(raw_cache_dir),
            )
            resolved_files.append((pathlib.Path(dl), rel_tag))
        if not resolved_files:
            raise RuntimeError(f"none of {[f for f, _ in release_files]} found in {dataset}")

    pointers: list[LcbProblemPointer] = []
    seen_qids: set[str] = set()

    for fpath, rel_tag in resolved_files:
        with fpath.open("rb") as fh:
            while True:
                offset = fh.tell()
                raw_line = fh.readline()
                if not raw_line:
                    break
                if not raw_line.strip():
                    continue
                # Extract question_id without decoding multi-MB private_test_cases in the index pass
                row = json.loads(raw_line.decode("utf-8"))
                qid = str(row.get("question_id") or "").strip()
                if not qid or qid in seen_qids:
                    continue
                seen_qids.add(qid)
                pointers.append(
                    LcbProblemPointer(
                        question_id=qid,
                        release=rel_tag,
                        jsonl_path=fpath,
                        byte_offset=offset,
                    )
                )
                if max_instances > 0 and len(pointers) >= max_instances:
                    return pointers

    return pointers


def build_lcb_workspace_layer(
    ptr: LcbProblemPointer,
    stratabox_bin: pathlib.Path,
    work_dir: pathlib.Path,
    out_remote_dir: pathlib.Path,
    ws_cache_dir: pathlib.Path,
    base_layer_id: str,
    toolkit_layer_id: str,
    base_logical_bytes: int,
    toolkit_logical_bytes: int,
    resume: bool,
) -> tuple[PublishedLayerMeta, dict[str, Any]]:
    """Decode a single LiveCodeBench problem at ``ptr`` and publish ``lcb/ws:<question_id>``."""
    ws_layer_id = f"lcb/ws:{ptr.question_id}"
    ws_slug = safe_layer_slug(ws_layer_id)
    cache_record_path = ws_cache_dir / f"{ws_slug}.json"

    if resume and cache_record_path.is_file():
        existing = verify_five_file_layout(out_remote_dir, ws_layer_id)
        if existing is not None and existing.logical_bytes > 0:
            cached_rec = json.loads(cache_record_path.read_text(encoding="utf-8"))
            cached_rec["logical_image_bytes"] = (
                base_logical_bytes + toolkit_logical_bytes + existing.logical_bytes
            )
            return existing, cached_rec

    with ptr.jsonl_path.open("rb") as fh:
        fh.seek(ptr.byte_offset)
        row = json.loads(fh.readline().decode("utf-8"))

    qid = str(row.get("question_id") or ptr.question_id).strip()
    title = str(row.get("question_title") or qid).strip()
    platform = str(row.get("platform") or "unknown").strip().lower()
    difficulty = str(row.get("difficulty") or "unknown").strip().lower()
    contest_id = str(row.get("contest_id") or "").strip()
    contest_date = str(row.get("contest_date") or "").strip()
    starter_code = str(row.get("starter_code") or "")
    prompt_md = str(row.get("question_content") or "")

    meta_dict = parse_lcb_metadata(row.get("metadata"))
    fn_name_raw = meta_dict.get("func_name") or meta_dict.get("fn_name")
    fn_name = str(fn_name_raw).strip() if fn_name_raw else None

    public_tests = decode_lcb_test_cases(row.get("public_test_cases"))
    private_tests = decode_lcb_test_cases(row.get("private_test_cases"))

    if not fn_name:
        for tc in public_tests[:1] + private_tests[:1]:
            if tc.get("testtype") == "functional" and starter_code:
                m = re.search(r"def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", starter_code)
                if m and m.group(1) != "__init__":
                    fn_name = m.group(1)
                    break

    starter_py = build_syntactically_valid_starter(starter_code, fn_name)
    meta_out = {
        "question_id": qid,
        "title": title,
        "platform": platform,
        "difficulty": difficulty,
        "contest_id": contest_id,
        "contest_date": contest_date,
        "release": ptr.release,
        "starter_code": starter_code,
        "fn_name": fn_name,
        "public_test_count": len(public_tests),
        "private_test_count": len(private_tests),
    }

    stage_dir = PathTempGuard(work_dir, f"stage-lcb-ws-{re.sub(r'[^a-zA-Z0-9_-]', '_', qid)[:24]}")
    try:
        tb_dir = stage_dir.path / "testbed"
        tb_dir.mkdir(parents=True, exist_ok=True)
        (tb_dir / "meta.json").write_text(json.dumps(meta_out, indent=2) + "\n", encoding="utf-8")
        (tb_dir / "prompt.md").write_text(prompt_md + "\n", encoding="utf-8")
        (tb_dir / "starter.py").write_text(starter_py, encoding="utf-8")
        (tb_dir / "solution.py").write_text(starter_py, encoding="utf-8")
        (tb_dir / "tests_public.json").write_text(
            json.dumps(public_tests, ensure_ascii=False),
            encoding="utf-8",
        )
        (tb_dir / "tests_private.json").write_text(
            json.dumps(private_tests, ensure_ascii=False),
            encoding="utf-8",
        )

        logical_bytes = dir_logical_size_bytes(stage_dir.path)
        if resume:
            existing = verify_five_file_layout(out_remote_dir, ws_layer_id)
            if existing is not None and existing.logical_bytes > 0:
                published = existing
            else:
                published = publish_directory_layer(
                    stratabox_bin=stratabox_bin,
                    source_dir=stage_dir.path,
                    layer_id=ws_layer_id,
                    kind="workspace",
                    out_remote_dir=out_remote_dir,
                    logical_bytes=logical_bytes,
                )
        else:
            published = publish_directory_layer(
                stratabox_bin=stratabox_bin,
                source_dir=stage_dir.path,
                layer_id=ws_layer_id,
                kind="workspace",
                out_remote_dir=out_remote_dir,
                logical_bytes=logical_bytes,
            )

        instance_record: dict[str, Any] = {
            "instance_id": qid,
            "question_id": qid,
            "title": title,
            "platform": platform,
            "difficulty": difficulty,
            "contest_id": contest_id,
            "contest_date": contest_date,
            "release": ptr.release,
            "fn_name": fn_name,
            "base_layer": base_layer_id,
            "toolkit_layer": toolkit_layer_id,
            "workspace_layer": ws_layer_id,
            "target_file": "solution.py",
            "test_cmd": DEFAULT_TEST_CMD,
            "public_test_count": len(public_tests),
            "private_test_count": len(private_tests),
            "logical_image_bytes": base_logical_bytes + toolkit_logical_bytes + published.logical_bytes,
        }
        ws_cache_dir.mkdir(parents=True, exist_ok=True)
        tmp_c = cache_record_path.with_suffix(".json.tmp")
        tmp_c.write_text(json.dumps(instance_record), encoding="utf-8")
        os.replace(tmp_c, cache_record_path)
        return published, instance_record
    finally:
        stage_dir.cleanup()


# ------------------------------------------------------------------------------
# Binary Discovery, Export Metadata, and Dataset Card Rendering
# ------------------------------------------------------------------------------

def _candidate_target_dirs() -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    env_td = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if env_td:
        dirs.append(pathlib.Path(env_td))
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    dirs.append(repo_root / "target")
    cwd_target = pathlib.Path.cwd() / "target"
    if cwd_target not in dirs:
        dirs.append(cwd_target)
    return dirs


def resolve_stratabox_binary(explicit: str | None) -> pathlib.Path:
    if explicit:
        found = shutil.which(explicit)
        cand = pathlib.Path(found) if found else pathlib.Path(explicit)
        if cand.is_file():
            return cand.resolve()
        raise FileNotFoundError(f"stratabox binary not found: {explicit}")

    for name in ("stratabox", "stratabox-daemon"):
        found = shutil.which(name)
        if found and pathlib.Path(found).is_file():
            return pathlib.Path(found).resolve()

    for tdir in _candidate_target_dirs():
        for profile in ("release", "debug"):
            for name in ("stratabox", "stratabox-daemon"):
                cand = tdir / profile / name
                if cand.is_file():
                    return cand.resolve()

    for sys_path in ("/usr/local/bin/stratabox", "/usr/bin/stratabox"):
        cand = pathlib.Path(sys_path)
        if cand.is_file():
            return cand.resolve()

    raise FileNotFoundError("unable to locate 'stratabox' binary; pass --stratabox-bin or add it to PATH")


def resolve_agent_binary(explicit: str | None) -> pathlib.Path:
    if explicit:
        found = shutil.which(explicit)
        cand = pathlib.Path(found) if found else pathlib.Path(explicit)
        if cand.is_file():
            return cand.resolve()
        raise FileNotFoundError(f"stratabox-agent binary not found: {explicit}")

    env_bin = os.environ.get("STRATABOX_AGENT_BIN", "").strip()
    if env_bin and pathlib.Path(env_bin).is_file():
        return pathlib.Path(env_bin).resolve()

    found_path = shutil.which("stratabox-agent")
    if found_path and pathlib.Path(found_path).is_file():
        return pathlib.Path(found_path).resolve()

    arch = os.uname().machine.lower()
    triples = (
        ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl")
        if arch in ("aarch64", "arm64")
        else ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl")
    )
    tdirs = _candidate_target_dirs()
    for tdir in tdirs:
        for triple in triples:
            for profile in ("release", "debug"):
                cand = tdir / triple / profile / "stratabox-agent"
                if cand.is_file():
                    return cand.resolve()
    for tdir in tdirs:
        for profile in ("release", "debug"):
            cand = tdir / profile / "stratabox-agent"
            if cand.is_file():
                return cand.resolve()
    for sys_path in ("/usr/local/bin/stratabox-agent", "/usr/bin/stratabox-agent"):
        cand = pathlib.Path(sys_path)
        if cand.is_file():
            return cand.resolve()

    raise FileNotFoundError("unable to locate 'stratabox-agent' binary; pass --agent-bin or set STRATABOX_AGENT_BIN")


def cleanup_extraneous_export_dirs(out_remote_dir: pathlib.Path) -> None:
    for name in ("archives", "block_snapshots"):
        cand = out_remote_dir / name
        if cand.is_dir():
            try:
                if not any(cand.iterdir()):
                    cand.rmdir()
            except OSError:
                pass


def write_hf_gitattributes(out_remote_dir: pathlib.Path) -> pathlib.Path:
    attr_path = out_remote_dir / ".gitattributes"
    existing_lines: list[str] = []
    if attr_path.is_file():
        existing_lines = [ln.rstrip() for ln in attr_path.read_text(encoding="utf-8").splitlines()]
    for rule in HF_GITATTRIBUTES_RULES:
        if rule not in existing_lines:
            existing_lines.append(rule)
    content = "\n".join(existing_lines).strip() + "\n"
    tmp_path = out_remote_dir / ".gitattributes.tmp"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, attr_path)
    return attr_path


def write_json_atomic(target_path: pathlib.Path, payload: dict[str, Any]) -> pathlib.Path:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.parent / f".{target_path.name}.tmp"
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, target_path)
    return target_path


def render_dataset_readme(index_payload: dict[str, Any]) -> str:
    dedup = index_payload["deduplication"]
    instances = index_payload["instances"]
    total_n = int(index_payload["instance_count"])
    agg_gib = int(dedup["aggregate_logical_image_bytes"]) / (1024 ** 3)
    erofs_gib = int(dedup["deduplicated_erofs_bytes"]) / (1024 ** 3)
    ratio = float(dedup["deduplication_ratio"])
    saved = float(dedup["bytes_saved_pct"])

    by_rel = collections.Counter(str(x["release"]) for x in instances)
    by_plat = collections.Counter(str(x["platform"]) for x in instances)
    by_diff = collections.Counter(str(x["difficulty"]) for x in instances)
    total_pub = sum(int(x["public_test_count"]) for x in instances)
    total_priv = sum(int(x["private_test_count"]) for x in instances)

    rel_rows = "\n".join(
        f"| `{rel}` | `{cnt}` |" for rel, cnt in sorted(by_rel.items())
    )
    plat_rows = "\n".join(
        f"| `{plat}` | `{cnt}` |" for plat, cnt in sorted(by_plat.items())
    )
    diff_rows = "\n".join(
        f"| `{diff}` | `{cnt}` |" for diff, cnt in sorted(by_diff.items())
    )

    return f"""---
license: mit
task_categories:
  - text-generation
  - reinforcement-learning
language:
  - en
tags:
  - stratabox
  - livecodebench
  - competitive-programming
  - erofs
  - code-execution
  - reinforcement-learning
pretty_name: StrataBox LiveCodeBench 3-Layer EROFS Sandboxes (v1..v6)
---

# StrataBox LiveCodeBench 3-Layer EROFS Dataset (`v1..v6`)

Pre-built, 256 KiB-chunked 3-layer **EROFS** sandbox environments for [`livecodebench/code_generation_lite`](https://huggingface.co/datasets/livecodebench/code_generation_lite) (`release_v1` through `release_v6`), designed for zero-conversion `hf://` HTTP Range on-demand paging in **StrataBox**.

## Architecture & Deduplication Summary

Instead of embedding ~4.5 GB of base64/zlib-compressed test cases into a monolithic metadata index or pulling multi-GB container images per rollout, every problem composes three read-only EROFS layers over `OverlayFS`:

1. **Base Layer (`{index_payload['base_layer']}`)**: Minimal Ubuntu 22.04 rootfs with static `stratabox-agent` (`1` shared layer).
2. **Toolkit Layer (`{index_payload['toolkit_layer']}`)**: Self-contained Python 3.12 (`numpy`, `scipy`) + C++20 (`g++`) judge toolchain and `/opt/lcb/runner.py` (`1` shared layer).
3. **Workspace Layers (`lcb/ws:<question_id>`)**: Per-problem decoded `tests_public.json`, `tests_private.json`, `meta.json`, `prompt.md`, `starter.py`, and `solution.py` under `/testbed` (`{dedup['unique_workspace_layers']}` layers).

| Metric | Value |
| :--- | ---: |
| **Total Problems (`v1..v6`)** | `{total_n}` |
| **Total Public / Private Test Cases** | `{total_pub}` / `{total_priv}` |
| **Unique Layers (`base` + `toolkit` + `workspace`)** | `1 + 1 + {dedup['unique_workspace_layers']} = {dedup['total_unique_layers']}` |
| **Aggregate Logical Rootfs Footprint** | `{agg_gib:.2f} GiB` |
| **Deduplicated Contiguous EROFS Size** | `{erofs_gib:.2f} GiB` |
| **Deduplication Ratio / Space Saved** | `{ratio:.2f}x` (`{saved:.2f}%` saved) |

## Breakdown by Release, Platform, and Difficulty

### By Release
| Release | Problems |
| :--- | ---: |
{rel_rows}

### By Platform
| Platform | Problems |
| :--- | ---: |
{plat_rows}

### By Difficulty
| Difficulty | Problems |
| :--- | ---: |
{diff_rows}

## Quickstart (`hf://` On-Demand Streaming)

```bash
STRATABOX_REMOTE_URI="hf://datasets/stratabox/livecodebench-erofs" \\
  ./target/release/stratabox cluster --listen 127.0.0.1:18080 --edges 1

STRATABOX_REMOTE_URI="hf://datasets/stratabox/livecodebench-erofs" \\
  python3 examples/livecodebench_boot_demo.py
```

Inside each sandbox, write candidate Python or C++20 code to `/testbed/solution.py` (or `/testbed/solution.cpp`) and invoke:

```bash
/opt/lcb/bin/python3 -I /opt/lcb/runner.py --suite all --solution /testbed/solution.py
```
"""


# ------------------------------------------------------------------------------
# CLI Entrypoint
# ------------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Package LiveCodeBench (v1..v6) into 3-layer contiguous EROFS layers."
    )
    parser.add_argument(
        "--out-remote-dir",
        required=True,
        help="Destination directory for contiguous EROFS blobs/, layers/, index.json, and README.md",
    )
    parser.add_argument(
        "--work-dir",
        default="/var/tmp/stratabox-lcb-work",
        help="Scratch directory on local disk for raw JSONL cache and temporary layer staging",
    )
    parser.add_argument("--stratabox-bin", default=None, help="Optional path to stratabox CLI binary")
    parser.add_argument("--agent-bin", default=None, help="Optional path to static musl stratabox-agent binary")
    parser.add_argument("--static-sh", default="/bin/busybox", help="Static shell binary staged at /.stratabox/bin/sh")
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument(
        "--local-jsonl-dir",
        default=None,
        help="Optional directory already containing test.jsonl..test6.jsonl",
    )
    parser.add_argument(
        "--max-instances",
        type=int,
        default=0,
        help="Maximum problems to package (0 packages all unique problems across v1..v6)",
    )
    parser.add_argument("--base-image", default=DEFAULT_BASE_IMAGE)
    parser.add_argument("--fallback-base-image", default=FALLBACK_BASE_IMAGE)
    parser.add_argument("--base-layer-id", default=DEFAULT_BASE_LAYER)
    parser.add_argument("--toolkit-layer-id", default=DEFAULT_TOOLKIT_LAYER)
    parser.add_argument("--publish-jobs", type=int, default=16, help="Parallel workspace publish-dir workers")
    parser.add_argument(
        "--readme-out",
        default=None,
        help="Output path for generated Hugging Face README.md (defaults to <out-remote-dir>/README.md)",
    )
    parser.add_argument(
        "--stats-out",
        default=None,
        help="Optional JSON path for build and deduplication summary statistics",
    )
    parser.add_argument(
        "--no-resume",
        action="store_true",
        help="Rebuild all layers even if valid 5-file EROFS outputs already exist",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    t_start = time.monotonic()

    out_remote_dir = pathlib.Path(args.out_remote_dir).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()
    out_remote_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    stratabox_bin = resolve_stratabox_binary(args.stratabox_bin)
    agent_bin = resolve_agent_binary(args.agent_bin)
    static_sh = pathlib.Path(args.static_sh) if args.static_sh else None
    resume = not args.no_resume

    print(f"[1/4] Indexing {args.dataset} (v1..v6) JSONL shards...", flush=True)
    pointers = download_and_index_lcb_jsonl(
        dataset=args.dataset,
        release_files=DEFAULT_RELEASE_FILES,
        raw_cache_dir=work_dir / "hf_raw",
        local_jsonl_dir=args.local_jsonl_dir,
        max_instances=args.max_instances,
    )
    if not pointers:
        raise RuntimeError(f"zero LiveCodeBench problems indexed from {args.dataset}")

    rel_counts = collections.Counter(p.release for p in pointers)
    print(f"      Indexed {len(pointers)} unique problems across releases {dict(sorted(rel_counts.items()))}", flush=True)

    print(f"[2/4] Preparing base image and publishing {args.base_layer_id} + {args.toolkit_layer_id}...", flush=True)
    ubuntu_ref = pull_ubuntu_base_image(args.base_image, args.fallback_base_image)
    base_meta = build_lcb_base_layer(
        base_image=ubuntu_ref,
        stratabox_bin=stratabox_bin,
        agent_bin=agent_bin,
        static_sh=static_sh,
        work_dir=work_dir,
        out_remote_dir=out_remote_dir,
        base_layer_id=args.base_layer_id,
        resume=resume,
    )
    toolkit_meta = build_lcb_toolkit_layer(
        base_image=ubuntu_ref,
        toolkit_layer_id=args.toolkit_layer_id,
        stratabox_bin=stratabox_bin,
        work_dir=work_dir,
        out_remote_dir=out_remote_dir,
        resume=resume,
    )
    print(
        f"      Base EROFS: {(base_meta.erofs_total_bytes / (1024 ** 2)):.1f} MiB | "
        f"Toolkit EROFS: {(toolkit_meta.erofs_total_bytes / (1024 ** 2)):.1f} MiB",
        flush=True,
    )

    print(
        f"[3/4] Decoding test suites and publishing {len(pointers)} workspace layers (workers={args.publish_jobs})...",
        flush=True,
    )
    ws_cache_dir = work_dir / "ws_meta_cache"
    workspace_catalog: dict[str, PublishedLayerMeta] = {}
    records_by_qid: dict[str, dict[str, Any]] = {}
    completed = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.publish_jobs)) as pool:
        fut_map = {
            pool.submit(
                build_lcb_workspace_layer,
                ptr,
                stratabox_bin,
                work_dir,
                out_remote_dir,
                ws_cache_dir,
                base_meta.layer_id,
                toolkit_meta.layer_id,
                base_meta.logical_bytes,
                toolkit_meta.logical_bytes,
                resume,
            ): ptr
            for ptr in pointers
        }
        for fut in concurrent.futures.as_completed(fut_map):
            ptr = fut_map[fut]
            ws_meta, rec = fut.result()
            workspace_catalog[ws_meta.layer_id] = ws_meta
            records_by_qid[ptr.question_id] = rec
            completed += 1
            if completed % 100 == 0 or completed == len(pointers):
                print(f"      Published {completed}/{len(pointers)} workspace layers...", flush=True)

    cleanup_extraneous_export_dirs(out_remote_dir)

    instance_records = [records_by_qid[p.question_id] for p in pointers]
    all_layers: dict[str, PublishedLayerMeta] = {
        base_meta.layer_id: base_meta,
        toolkit_meta.layer_id: toolkit_meta,
    }
    all_layers.update(workspace_catalog)

    aggregate_logical_bytes = sum(int(r["logical_image_bytes"]) for r in instance_records)
    dedup_erofs_bytes = sum(m.erofs_total_bytes for m in all_layers.values())
    dedup_ratio = (
        round(aggregate_logical_bytes / dedup_erofs_bytes, 4) if dedup_erofs_bytes > 0 else 0.0
    )
    saved_pct = (
        round((1.0 - (dedup_erofs_bytes / aggregate_logical_bytes)) * 100.0, 2)
        if aggregate_logical_bytes > 0
        else 0.0
    )

    layers_json = {
        lid: {
            "layer_id": m.layer_id,
            "kind": m.kind,
            "slug": m.slug,
            "blob_slug": m.blob_slug,
            "logical_bytes": m.logical_bytes,
            "meta_size_bytes": m.meta_size_bytes,
            "blob_size_bytes": m.blob_size_bytes,
            "chunk_count": m.chunk_count,
            "sha256": m.sha256,
            **({"content_digest": m.content_digest} if m.content_digest else {}),
        }
        for lid, m in sorted(all_layers.items())
    }

    platforms = sorted({str(r["platform"]) for r in instance_records})
    releases = sorted({str(r["release"]) for r in instance_records})

    index_payload: dict[str, Any] = {
        "schema_version": 1,
        "dataset": args.dataset,
        "releases": releases,
        "platforms": platforms,
        "base_layer": base_meta.layer_id,
        "toolkit_layer": toolkit_meta.layer_id,
        "instance_count": len(instance_records),
        "deduplication": {
            "total_instances": len(instance_records),
            "unique_base_layers": 1,
            "unique_toolkit_layers": 1,
            "unique_workspace_layers": len(workspace_catalog),
            "total_unique_layers": len(all_layers),
            "aggregate_logical_image_bytes": aggregate_logical_bytes,
            "deduplicated_erofs_bytes": dedup_erofs_bytes,
            "deduplication_ratio": dedup_ratio,
            "bytes_saved_pct": saved_pct,
        },
        "layers": layers_json,
        "instances": instance_records,
    }

    write_hf_gitattributes(out_remote_dir)
    index_path = write_json_atomic(out_remote_dir / "index.json", index_payload)
    index_size_mib = index_path.stat().st_size / (1024 ** 2)

    readme_path = pathlib.Path(args.readme_out) if args.readme_out else (out_remote_dir / "README.md")
    readme_tmp = readme_path.parent / f".{readme_path.name}.tmp"
    readme_path.parent.mkdir(parents=True, exist_ok=True)
    readme_tmp.write_text(render_dataset_readme(index_payload), encoding="utf-8")
    os.replace(readme_tmp, readme_path)

    elapsed = round(time.monotonic() - t_start, 2)
    if args.stats_out:
        stats_summary = {
            "dataset": args.dataset,
            "instance_count": len(instance_records),
            "releases": dict(sorted(rel_counts.items())),
            "platforms": dict(sorted(collections.Counter(str(r["platform"]) for r in instance_records).items())),
            "index_size_bytes": index_path.stat().st_size,
            "deduplication": index_payload["deduplication"],
            "elapsed_s": elapsed,
        }
        write_json_atomic(pathlib.Path(args.stats_out), stats_summary)

    print(
        f"[4/4] Completed {len(instance_records)} problems in {elapsed:.1f}s -> {index_path} ({index_size_mib:.2f} MiB)\n"
        f"      Unique layers: 1 base + 1 toolkit + {len(workspace_catalog)} workspaces = {len(all_layers)}\n"
        f"      Logical rootfs sum: {aggregate_logical_bytes / (1024 ** 3):.2f} GiB | "
        f"Deduplicated EROFS: {dedup_erofs_bytes / (1024 ** 3):.2f} GiB ({dedup_ratio:.2f}x, {saved_pct:.2f}% saved)",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
