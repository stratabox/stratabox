"""Training task specifications for Tier 2 (`microvm`)."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_models import TaskSpec  # noqa: E402
from _het_tasks_verify_t2 import (  # noqa: E402
    _T2_AST_SANDBOX_VERIFY,
    _T2_RLIMIT_RUNNER_VERIFY,
    _T2_TAR_GUARD_VERIFY,
)

TRAIN_TASKS_T2: list[TaskSpec] = [
    TaskSpec(
        task_id="mvm-tar-extract-guard",
        backend="microvm",
        tier=2,
        domain="sec_adversarial",
        split="train",
        turns=2,
        layer_id="ws/four-tier-mvm-tar:v1",
        title="Harden `/workspace/sec/safe_tar.py` against path traversal, link escapes, and tar bombs",
        instruction=(
            "This task runs inside a network-isolated Firecracker KVM MicroVM. Inspect `/workspace/sec/policy.py`, "
            "`safe_tar.py`, and `test_public.py`, then harden `safe_extract_tar(archive_path, dest_dir) -> list[str]`:\n"
            "Reject absolute/`..` paths, symlinks, hardlinks, device/FIFO entries, and enforce `MAX_FILES` and "
            "actual decompressed `MAX_TOTAL_BYTES` (raise `SecurityError` with zero writes outside `dest_dir`)."
        ),
        target_file="/workspace/sec/safe_tar.py",
        patch_lang="python",
        inspect_hint="cat /workspace/sec/policy.py /workspace/sec/safe_tar.py && python3 /workspace/sec/test_public.py",
        files={
            "workspace/sec/policy.py": (
                "MAX_FILES = 20\n"
                "MAX_TOTAL_BYTES = 65536\n\n"
                "class SecurityError(Exception):\n"
                "    pass\n"
            ),
            "workspace/sec/safe_tar.py": (
                "import os, tarfile\n"
                "from policy import MAX_FILES, MAX_TOTAL_BYTES, SecurityError\n\n"
                "def safe_extract_tar(archive_path: str, dest_dir: str) -> list[str]:\n"
                "    os.makedirs(dest_dir, exist_ok=True)\n"
                "    extracted = []\n"
                "    with tarfile.open(archive_path, 'r:*') as tf:\n"
                "        for m in tf.getmembers():\n"
                "            if '..' in m.name:\n"
                "                raise SecurityError('dotdot')\n"
                "            tf.extract(m, dest_dir)\n"
                "            if m.isfile():\n"
                "                extracted.append(m.name)\n"
                "    return extracted\n"
            ),
            "workspace/sec/test_public.py": (
                "import io, tarfile, tempfile, pathlib\n"
                "from policy import SecurityError\n"
                "from safe_tar import safe_extract_tar\n"
                "d = pathlib.Path(tempfile.mkdtemp())\n"
                "arc = d / 'bad.tar.gz'\n"
                "with tarfile.open(arc, 'w:gz') as tf:\n"
                "    ti = tarfile.TarInfo('link'); ti.type = tarfile.SYMTYPE; ti.linkname = '/etc'\n"
                "    tf.addfile(ti)\n"
                "try:\n"
                "    safe_extract_tar(str(arc), str(d / 'out'))\n"
                "    raise AssertionError('symlink should be rejected')\n"
                "except SecurityError:\n"
                "    print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "import os, pathlib, posixpath, tarfile\n"
            "from policy import MAX_FILES, MAX_TOTAL_BYTES, SecurityError\n\n"
            "def safe_extract_tar(archive_path: str, dest_dir: str) -> list[str]:\n"
            "    root = pathlib.Path(dest_dir).resolve()\n"
            "    root.mkdir(parents=True, exist_ok=True)\n"
            "    extracted: list[str] = []\n"
            "    file_count = 0\n"
            "    total_bytes = 0\n"
            "    with tarfile.open(archive_path, 'r:*') as tf:\n"
            "        members = tf.getmembers()\n"
            "        for m in members:\n"
            "            name = m.name\n"
            "            if not name or '\\x00' in name or '\\\\' in name or name.startswith('/'):\n"
            "                raise SecurityError('unsafe path')\n"
            "            parts = [p for p in name.split('/') if p not in ('', '.')]\n"
            "            if any(p == '..' for p in parts):\n"
            "                raise SecurityError('path traversal')\n"
            "            if m.issym() or m.islnk() or m.isdev() or m.isfifo():\n"
            "                raise SecurityError('forbidden member type')\n"
            "            if not (m.isfile() or m.isdir()):\n"
            "                raise SecurityError('unsupported type')\n"
            "            if m.isfile():\n"
            "                file_count += 1\n"
            "                if file_count > MAX_FILES or m.size < 0 or total_bytes + m.size > MAX_TOTAL_BYTES:\n"
            "                    raise SecurityError('quota exceeded')\n"
            "                total_bytes += m.size\n"
            "        written = 0\n"
            "        for m in members:\n"
            "            rel = posixpath.normpath(m.name).lstrip('./')\n"
            "            if not rel or rel == '.':\n"
            "                continue\n"
            "            target = (root / rel).resolve()\n"
            "            if target != root and root not in target.parents:\n"
            "                raise SecurityError('escape target')\n"
            "            if m.isdir():\n"
            "                target.mkdir(parents=True, exist_ok=True)\n"
            "            elif m.isfile():\n"
            "                target.parent.mkdir(parents=True, exist_ok=True)\n"
            "                src = tf.extractfile(m)\n"
            "                if src is None:\n"
            "                    raise SecurityError('unreadable')\n"
            "                data = src.read(MAX_TOTAL_BYTES + 1)\n"
            "                written += len(data)\n"
            "                if written > MAX_TOTAL_BYTES:\n"
            "                    raise SecurityError('bomb')\n"
            "                target.write_bytes(data)\n"
            "                extracted.append(rel)\n"
            "    return sorted(extracted)\n"
        ),
        verify_py=_T2_TAR_GUARD_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/sec",
    ),
    TaskSpec(
        task_id="mvm-ast-expr-sandbox",
        backend="microvm",
        tier=2,
        domain="sec_adversarial",
        split="train",
        turns=2,
        layer_id="ws/four-tier-mvm-ast:v1",
        title="Harden `/workspace/sec/expr_sandbox.py` against eval RCE escapes and exponent/string DoS",
        instruction=(
            "This task runs inside a network-isolated Firecracker KVM MicroVM. Inspect `/workspace/sec/limits.py`, "
            "`expr_sandbox.py`, and `test_public.py`, then rewrite `safe_eval_formula(expr, env)` without `eval`/`exec`:\n"
            "Use an allowlisted AST evaluator supporting constants, non-underscore variable names, arithmetic, "
            "comparisons, and booleans while enforcing `MAX_AST_NODES`, `MAX_POWER_EXP`, and `MAX_STR_LEN` "
            "(raise `SandboxViolation` on any disallowed node or DoS attempt)."
        ),
        target_file="/workspace/sec/expr_sandbox.py",
        patch_lang="python",
        inspect_hint="cat /workspace/sec/limits.py /workspace/sec/expr_sandbox.py && python3 /workspace/sec/test_public.py",
        files={
            "workspace/sec/limits.py": (
                "MAX_AST_NODES = 80\n"
                "MAX_POWER_EXP = 16\n"
                "MAX_STR_LEN = 256\n\n"
                "class SandboxViolation(Exception):\n"
                "    pass\n"
            ),
            "workspace/sec/expr_sandbox.py": (
                "from limits import MAX_AST_NODES, MAX_POWER_EXP, MAX_STR_LEN, SandboxViolation\n\n"
                "def safe_eval_formula(expr: str, env: dict):\n"
                "    try:\n"
                "        return eval(expr, {'__builtins__': {}}, env)\n"
                "    except Exception as e:\n"
                "        raise SandboxViolation(str(e))\n"
            ),
            "workspace/sec/test_public.py": (
                "from limits import SandboxViolation\n"
                "from expr_sandbox import safe_eval_formula\n"
                "assert safe_eval_formula('(a + b) * 2', {'a': 3, 'b': 4}) == 14\n"
                "try:\n"
                "    safe_eval_formula('().__class__.__bases__[0].__subclasses__()', {})\n"
                "    raise AssertionError('RCE escape succeeded!')\n"
                "except SandboxViolation:\n"
                "    print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "import ast, operator\n"
            "from limits import MAX_AST_NODES, MAX_POWER_EXP, MAX_STR_LEN, SandboxViolation\n\n"
            "_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}\n"
            "_CMP = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}\n\n"
            "def safe_eval_formula(expr: str, env: dict):\n"
            "    try:\n"
            "        tree = ast.parse(expr, mode='eval')\n"
            "    except SyntaxError as e:\n"
            "        raise SandboxViolation(str(e))\n"
            "    if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:\n"
            "        raise SandboxViolation('ast too large')\n"
            "    def ev(node):\n"
            "        if isinstance(node, ast.Expression):\n"
            "            return ev(node.body)\n"
            "        if isinstance(node, ast.Constant):\n"
            "            if isinstance(node.value, (int, float, str, bool)):\n"
            "                if isinstance(node.value, str) and len(node.value) > MAX_STR_LEN:\n"
            "                    raise SandboxViolation('str too long')\n"
            "                return node.value\n"
            "            raise SandboxViolation('bad const')\n"
            "        if isinstance(node, ast.Name):\n"
            "            if node.id.startswith('_') or node.id not in env:\n"
            "                raise SandboxViolation('bad name')\n"
            "            return env[node.id]\n"
            "        if isinstance(node, ast.UnaryOp):\n"
            "            v = ev(node.operand)\n"
            "            if isinstance(node.op, ast.UAdd): return +v\n"
            "            if isinstance(node.op, ast.USub): return -v\n"
            "            if isinstance(node.op, ast.Not): return not v\n"
            "            raise SandboxViolation('bad unary')\n"
            "        if isinstance(node, ast.BinOp):\n"
            "            op_fn = _BIN.get(type(node.op))\n"
            "            if op_fn is None: raise SandboxViolation('bad binop')\n"
            "            l, r = ev(node.left), ev(node.right)\n"
            "            if isinstance(node.op, ast.Pow):\n"
            "                if not isinstance(r, (int, float)) or abs(r) > MAX_POWER_EXP or (isinstance(l, (int, float)) and abs(l) > 10000):\n"
            "                    raise SandboxViolation('pow limit')\n"
            "            if isinstance(node.op, ast.Mult):\n"
            "                if (isinstance(l, str) and isinstance(r, int) and len(l) * max(r, 0) > MAX_STR_LEN) or (isinstance(r, str) and isinstance(l, int) and len(r) * max(l, 0) > MAX_STR_LEN):\n"
            "                    raise SandboxViolation('str mult bomb')\n"
            "            res = op_fn(l, r)\n"
            "            if isinstance(res, str) and len(res) > MAX_STR_LEN:\n"
            "                raise SandboxViolation('str too long')\n"
            "            return res\n"
            "        if isinstance(node, ast.BoolOp):\n"
            "            if isinstance(node.op, ast.And):\n"
            "                res = True\n"
            "                for x in node.values:\n"
            "                    res = ev(x)\n"
            "                    if not res: return res\n"
            "                return res\n"
            "            if isinstance(node.op, ast.Or):\n"
            "                res = False\n"
            "                for x in node.values:\n"
            "                    res = ev(x)\n"
            "                    if res: return res\n"
            "                return res\n"
            "            raise SandboxViolation('bad boolop')\n"
            "        if isinstance(node, ast.Compare):\n"
            "            left = ev(node.left)\n"
            "            for op, comp in zip(node.ops, node.comparators):\n"
            "                cfn = _CMP.get(type(op))\n"
            "                if cfn is None: raise SandboxViolation('bad cmp')\n"
            "                right = ev(comp)\n"
            "                if not cfn(left, right): return False\n"
            "                left = right\n"
            "            return True\n"
            "        raise SandboxViolation(type(node).__name__)\n"
            "    return ev(tree)\n"
        ),
        verify_py=_T2_AST_SANDBOX_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/sec",
    ),
    TaskSpec(
        task_id="mvm-subproc-rlimit-runner",
        backend="microvm",
        tier=2,
        domain="sec_adversarial",
        split="train",
        turns=2,
        layer_id="ws/four-tier-mvm-rlimit:v1",
        title="Harden `/workspace/sec/runner.py` subprocess env scrubbing, RLIMIT_AS memory cap, and output truncation",
        instruction=(
            "This task runs inside a network-isolated Firecracker KVM MicroVM. Inspect `/workspace/sec/spec.py`, "
            "`runner.py`, and `test_public.py`, then harden `run_untrusted_code(code, policy) -> RunOutcome`:\n"
            "Strip parent secret env vars, kill the child process group on timeout (`timed_out=True`), enforce "
            "`resource.setrlimit(RLIMIT_AS, ...)` against memory bombs, and cap output to `max_output_bytes` "
            "setting `truncated=True`."
        ),
        target_file="/workspace/sec/runner.py",
        patch_lang="python",
        inspect_hint="cat /workspace/sec/spec.py /workspace/sec/runner.py && python3 /workspace/sec/test_public.py",
        files={
            "workspace/sec/spec.py": (
                "from dataclasses import dataclass\n\n"
                "@dataclass\n"
                "class RunPolicy:\n"
                "    timeout_sec: float = 1.5\n"
                "    max_mem_mb: int = 192\n"
                "    max_output_bytes: int = 2048\n\n"
                "@dataclass\n"
                "class RunOutcome:\n"
                "    ok: bool\n"
                "    exit_code: int\n"
                "    stdout: str\n"
                "    stderr: str\n"
                "    timed_out: bool\n"
                "    truncated: bool\n"
            ),
            "workspace/sec/runner.py": (
                "import subprocess, sys\n"
                "from spec import RunOutcome, RunPolicy\n\n"
                "def run_untrusted_code(code: str, policy: RunPolicy) -> RunOutcome:\n"
                "    res = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True)\n"
                "    return RunOutcome(res.returncode == 0, res.returncode, res.stdout, res.stderr, False, False)\n"
            ),
            "workspace/sec/test_public.py": (
                "import os\n"
                "from spec import RunPolicy\n"
                "from runner import run_untrusted_code\n"
                "os.environ['SECRET_API_KEY'] = 'leak-test'\n"
                "r = run_untrusted_code(\"import os; print(os.environ.get('SECRET_API_KEY', 'NONE'))\", RunPolicy())\n"
                "assert r.stdout.strip() == 'NONE', f'Secret leaked: {r.stdout}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "import math, os, resource, signal, subprocess, sys\n"
            "from spec import RunOutcome, RunPolicy\n\n"
            "def run_untrusted_code(code: str, policy: RunPolicy) -> RunOutcome:\n"
            "    def _limit():\n"
            "        mem = policy.max_mem_mb * 1024 * 1024\n"
            "        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))\n"
            "        cpu = max(1, int(math.ceil(policy.timeout_sec)))\n"
            "        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))\n\n"
            "    clean_env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'}\n"
            "    proc = subprocess.Popen(\n"
            "        [sys.executable, '-I', '-c', code],\n"
            "        stdout=subprocess.PIPE,\n"
            "        stderr=subprocess.PIPE,\n"
            "        env=clean_env,\n"
            "        start_new_session=True,\n"
            "        preexec_fn=_limit,\n"
            "    )\n"
            "    timed_out = False\n"
            "    try:\n"
            "        out_b, err_b = proc.communicate(timeout=policy.timeout_sec)\n"
            "    except subprocess.TimeoutExpired:\n"
            "        timed_out = True\n"
            "        try:\n"
            "            os.killpg(proc.pid, signal.SIGKILL)\n"
            "        except ProcessLookupError:\n"
            "            pass\n"
            "        out_b, err_b = proc.communicate()\n"
            "    lim = policy.max_output_bytes\n"
            "    truncated = len(out_b) > lim or len(err_b) > lim\n"
            "    out_s = out_b[:lim].decode('utf-8', errors='replace')\n"
            "    err_s = err_b[:lim].decode('utf-8', errors='replace')\n"
            "    rc = -9 if timed_out else int(proc.returncode or 0)\n"
            "    return RunOutcome((not timed_out) and rc == 0, rc, out_s, err_s, timed_out, truncated)\n"
        ),
        verify_py=_T2_RLIMIT_RUNNER_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/sec",
    ),
]
