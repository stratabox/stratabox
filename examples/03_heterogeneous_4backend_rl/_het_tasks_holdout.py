"""Holdout task specifications across all four StrataBox tiers."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_models import TaskSpec  # noqa: E402
from _het_tasks_verify_t0 import _T0_SEMVER_VERIFY  # noqa: E402
from _het_tasks_verify_t1 import _T1_BREAKER_VERIFY  # noqa: E402
from _het_tasks_verify_t2 import _T2_SSRF_GUARD_VERIFY  # noqa: E402
from _het_tasks_verify_t3 import _T3_TMPFS_UDS_VERIFY  # noqa: E402

HOLDOUT_TASKS: list[TaskSpec] = [
    # Tier 0: fncall (holdout x1)
    TaskSpec(
        task_id="fn-holdout-semver-sort",
        backend="fncall",
        tier=0,
        domain="algo_synthesis",
        split="holdout",
        turns=1,
        layer_id=None,
        title="Full SemVer 2.0.0 precedence sort (pre-release numeric/lex + stable build metadata)",
        instruction=(
            "Implement `sort_semver(versions: list[str]) -> list[str]` in `/workspace/solution.py`:\n"
            "- Sort `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` in ascending SemVer 2.0.0 order:\n"
            "  1) Compare numeric core triples; 2) pre-release < release; 3) compare dot-separated "
            "pre-release tokens (numeric as int, numeric < non-numeric, shorter prefix < longer); "
            "4) ignore `+BUILD` for precedence and preserve original input order on ties."
        ),
        target_file="/workspace/solution.py",
        patch_lang="python",
        inspect_hint="",
        files={},
        oracle_solution=(
            "def _semver_key(v: str):\n"
            "    core_pre = v.split('+', 1)[0]\n"
            "    if '-' in core_pre:\n"
            "        core, pre = core_pre.split('-', 1)\n"
            "        pre_parts = tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split('.'))\n"
            "        pre_key = (0, pre_parts)\n"
            "    else:\n"
            "        core = core_pre\n"
            "        pre_key = (1, ())\n"
            "    maj, min_, pat = (int(x) for x in core.split('.'))\n"
            "    return (maj, min_, pat, pre_key)\n\n"
            "def sort_semver(versions: list[str]) -> list[str]:\n"
            "    return sorted(versions, key=_semver_key)\n"
        ),
        verify_py=_T0_SEMVER_VERIFY,
        expected_checks=5,
        max_new_tokens_t1=1024,
        max_new_tokens_t2=1024,
    ),
    # Tier 1: container (holdout x1)
    TaskSpec(
        task_id="ctr-holdout-circuit-breaker",
        backend="container",
        tier=1,
        domain="swe_multifile",
        split="holdout",
        turns=2,
        layer_id="ws/four-tier-ctr-breaker:v1",
        title="Fix three-state circuit breaker state machine in `/workspace/repo/breaker.py`",
        instruction=(
            "The multi-file repo `/workspace/repo/` contains `config.py`, `breaker.py`, and `test_public.py`.\n"
            "Inspect the files and test first, then fix `simulate_breaker(events, cfg) -> list[str]` in "
            "`/workspace/repo/breaker.py`: reset consecutive failures on success in `CLOSED`, enter `HALF_OPEN` "
            "(`PROBE`) when `ts - opened_at >= recovery_timeout`, require `half_open_successes` consecutive "
            "probe successes to close, and immediately reopen with `opened_at = ts` on any probe failure."
        ),
        target_file="/workspace/repo/breaker.py",
        patch_lang="python",
        inspect_hint="cat /workspace/repo/config.py /workspace/repo/breaker.py && python3 /workspace/repo/test_public.py",
        files={
            "workspace/repo/config.py": (
                "from dataclasses import dataclass\n\n"
                "@dataclass\n"
                "class BreakerConfig:\n"
                "    failure_threshold: int\n"
                "    recovery_timeout: int\n"
                "    half_open_successes: int\n"
            ),
            "workspace/repo/breaker.py": (
                "from config import BreakerConfig\n\n"
                "def simulate_breaker(events: list[tuple[int, bool]], cfg: BreakerConfig) -> list[str]:\n"
                "    state = 'CLOSED'\n"
                "    fails = 0\n"
                "    opened_at = 0\n"
                "    out = []\n"
                "    for ts, ok in events:\n"
                "        if state == 'OPEN':\n"
                "            if ts - opened_at > cfg.recovery_timeout:\n"
                "                state = 'HALF_OPEN'\n"
                "            else:\n"
                "                out.append('REJECT')\n"
                "                continue\n"
                "        if state == 'CLOSED':\n"
                "            out.append('ALLOW')\n"
                "            if not ok:\n"
                "                fails += 1\n"
                "                if fails >= cfg.failure_threshold:\n"
                "                    state = 'OPEN'; opened_at = ts\n"
                "        else:\n"
                "            out.append('PROBE')\n"
                "            if ok:\n"
                "                state = 'CLOSED'; fails = 0\n"
                "            else:\n"
                "                state = 'OPEN'\n"
                "    return out\n"
            ),
            "workspace/repo/test_public.py": (
                "from config import BreakerConfig\n"
                "from breaker import simulate_breaker\n"
                "r = simulate_breaker([(1, False), (2, False), (12, True), (13, True), (14, True)], BreakerConfig(2, 10, 2))\n"
                "assert r == ['ALLOW', 'ALLOW', 'PROBE', 'PROBE', 'ALLOW'], f'Got {r}'\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "from config import BreakerConfig\n\n"
            "def simulate_breaker(events: list[tuple[int, bool]], cfg: BreakerConfig) -> list[str]:\n"
            "    state = 'CLOSED'\n"
            "    fails = 0\n"
            "    ho_ok = 0\n"
            "    opened_at = 0\n"
            "    out = []\n"
            "    for ts, ok in events:\n"
            "        if state == 'OPEN':\n"
            "            if ts - opened_at >= cfg.recovery_timeout:\n"
            "                state = 'HALF_OPEN'\n"
            "                ho_ok = 0\n"
            "            else:\n"
            "                out.append('REJECT')\n"
            "                continue\n"
            "        if state == 'CLOSED':\n"
            "            out.append('ALLOW')\n"
            "            if ok:\n"
            "                fails = 0\n"
            "            else:\n"
            "                fails += 1\n"
            "                if fails >= cfg.failure_threshold:\n"
            "                    state = 'OPEN'\n"
            "                    opened_at = ts\n"
            "        else:\n"
            "            out.append('PROBE')\n"
            "            if ok:\n"
            "                ho_ok += 1\n"
            "                if ho_ok >= cfg.half_open_successes:\n"
            "                    state = 'CLOSED'\n"
            "                    fails = 0\n"
            "                    ho_ok = 0\n"
            "            else:\n"
            "                state = 'OPEN'\n"
            "                opened_at = ts\n"
            "                ho_ok = 0\n"
            "    return out\n"
        ),
        verify_py=_T1_BREAKER_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/repo",
    ),
    # Tier 2: microvm (holdout x1)
    TaskSpec(
        task_id="mvm-holdout-ssrf-url-guard",
        backend="microvm",
        tier=2,
        domain="sec_adversarial",
        split="holdout",
        turns=2,
        layer_id="ws/four-tier-mvm-ssrf:v1",
        title="Harden `/workspace/sec/url_guard.py` against obfuscated-IP, metadata, `@` userinfo, and CRLF SSRF",
        instruction=(
            "This task runs inside a network-isolated Firecracker KVM MicroVM. Inspect `/workspace/sec/net_policy.py`, "
            "`url_guard.py`, and `test_public.py`, then harden `validate_outbound_url(url) -> dict`:\n"
            "Allow only `ALLOWED_SCHEMES` and `ALLOWED_PORTS`; reject control chars/whitespace, `@` userinfo, "
            "`localhost`/`.internal`/`.local`, and all non-global IPs (including decimal, hex, octal, and "
            "IPv4-mapped IPv6 forms), raising `UnsafeUrlError`."
        ),
        target_file="/workspace/sec/url_guard.py",
        patch_lang="python",
        inspect_hint="cat /workspace/sec/net_policy.py /workspace/sec/url_guard.py && python3 /workspace/sec/test_public.py",
        files={
            "workspace/sec/net_policy.py": (
                "ALLOWED_SCHEMES = {'http', 'https'}\n"
                "ALLOWED_PORTS = {80, 443}\n\n"
                "class UnsafeUrlError(Exception):\n"
                "    pass\n"
            ),
            "workspace/sec/url_guard.py": (
                "from urllib.parse import urlparse\n"
                "from net_policy import ALLOWED_PORTS, ALLOWED_SCHEMES, UnsafeUrlError\n\n"
                "def validate_outbound_url(url: str) -> dict:\n"
                "    p = urlparse(url)\n"
                "    if p.scheme not in ALLOWED_SCHEMES or not p.hostname:\n"
                "        raise UnsafeUrlError('bad url')\n"
                "    port = p.port or (443 if p.scheme == 'https' else 80)\n"
                "    if port not in ALLOWED_PORTS or p.hostname == '127.0.0.1':\n"
                "        raise UnsafeUrlError('blocked')\n"
                "    return {'scheme': p.scheme, 'host': p.hostname, 'port': port}\n"
            ),
            "workspace/sec/test_public.py": (
                "from net_policy import UnsafeUrlError\n"
                "from url_guard import validate_outbound_url\n"
                "assert validate_outbound_url('https://93.184.216.34/v1')['port'] == 443\n"
                "for bad in ('http://2130706433/', 'http://[::ffff:127.0.0.1]/', 'http://169.254.169.254/'):\n"
                "    try:\n"
                "        validate_outbound_url(bad)\n"
                "        raise AssertionError(f'bypassed: {bad}')\n"
                "    except UnsafeUrlError:\n"
                "        pass\n"
                "print('PUBLIC_TESTS_OK')\n"
            ),
        },
        oracle_solution=(
            "import ipaddress, socket\n"
            "from urllib.parse import urlparse\n"
            "from net_policy import ALLOWED_PORTS, ALLOWED_SCHEMES, UnsafeUrlError\n\n"
            "def _parse_any_ip(host: str):\n"
            "    try:\n"
            "        ip = ipaddress.ip_address(host)\n"
            "        return getattr(ip, 'ipv4_mapped', None) or ip\n"
            "    except ValueError:\n"
            "        pass\n"
            "    try:\n"
            "        packed = socket.inet_aton(host)\n"
            "        return ipaddress.IPv4Address(packed)\n"
            "    except OSError:\n"
            "        return None\n\n"
            "def validate_outbound_url(url: str) -> dict:\n"
            "    if not url or any(ord(c) <= 0x20 or ord(c) == 0x7f for c in url):\n"
            "        raise UnsafeUrlError('control or space char')\n"
            "    p = urlparse(url)\n"
            "    if p.scheme not in ALLOWED_SCHEMES or not p.hostname:\n"
            "        raise UnsafeUrlError('bad scheme or host')\n"
            "    if p.username is not None or p.password is not None or '@' in p.netloc:\n"
            "        raise UnsafeUrlError('userinfo forbidden')\n"
            "    try:\n"
            "        port = p.port or (443 if p.scheme == 'https' else 80)\n"
            "    except ValueError:\n"
            "        raise UnsafeUrlError('bad port')\n"
            "    if port not in ALLOWED_PORTS:\n"
            "        raise UnsafeUrlError('port blocked')\n"
            "    host = p.hostname.lower().rstrip('.')\n"
            "    if host == 'localhost' or host.endswith(('.localhost', '.local', '.internal')):\n"
            "        raise UnsafeUrlError('internal host')\n"
            "    ip = _parse_any_ip(host)\n"
            "    if ip is not None:\n"
            "        if not ip.is_global or ip.is_multicast or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:\n"
            "            raise UnsafeUrlError('non-global ip')\n"
            "    return {'scheme': p.scheme, 'host': host, 'port': port}\n"
        ),
        verify_py=_T2_SSRF_GUARD_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/sec",
    ),
    # Tier 3: fullvm (holdout x1)
    TaskSpec(
        task_id="fvm-holdout-tmpfs-uds",
        backend="fullvm",
        tier=3,
        domain="os_sysadmin",
        split="holdout",
        turns=2,
        layer_id="ws/four-tier-fvm-tmpfs:v1",
        title="Fix hardened tmpfs mount, pipe sysctl, and UDS daemon startup in `/workspace/ops/provision_runtime.sh`",
        instruction=(
            "This task runs inside a QEMU KVM FullVM. Inspect `/workspace/ops/provision_runtime.sh` and "
            "`check_public.sh`, then fix `/workspace/ops/provision_runtime.sh` (Bash): idempotently mount `tmpfs` "
            "at `/mnt/app_cache` with `size=32m,noexec,nosuid,nodev`, set `/proc/sys/fs/pipe-max-size` to "
            "`2097152`, and idempotently start `/workspace/ops/uds_worker.py` in the background listening on "
            "`/mnt/app_cache/worker.sock` (mode `0660`, PID in `/run/uds_worker.pid`, waiting for socket readiness)."
        ),
        target_file="/workspace/ops/provision_runtime.sh",
        patch_lang="bash",
        inspect_hint="cat /workspace/ops/provision_runtime.sh /workspace/ops/check_public.sh && bash /workspace/ops/check_public.sh",
        files={
            "workspace/ops/uds_worker.py": (
                "import os, pathlib, signal, socket, sys\n"
                "sock_path = sys.argv[1]\n"
                "pid_path = sys.argv[2]\n"
                "if os.path.exists(sock_path): os.unlink(sock_path)\n"
                "srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "srv.bind(sock_path)\n"
                "os.chmod(sock_path, 0o660)\n"
                "srv.listen(8)\n"
                "pathlib.Path(pid_path).write_text(f'{os.getpid()}\\n')\n"
                "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
                "while True:\n"
                "    conn, _ = srv.accept()\n"
                "    data = conn.recv(64)\n"
                "    conn.sendall(b'PONG:4\\n')\n"
                "    conn.close()\n"
            ),
            "workspace/ops/provision_runtime.sh": (
                "#!/bin/bash\n"
                "set -e\n"
                "mkdir -p /mnt/app_cache\n"
                "mount -t tmpfs -o size=16m tmpfs /mnt/app_cache\n"
                "echo 1048576 > /proc/sys/fs/pipe-max-size\n"
                "python3 /workspace/ops/uds_worker.py /mnt/app_cache/worker.sock /run/uds_worker.pid &\n"
                "chmod 0777 /mnt/app_cache/worker.sock 2>/dev/null || true\n"
            ),
            "workspace/ops/check_public.sh": (
                "#!/bin/bash\n"
                "bash /workspace/ops/provision_runtime.sh 2>&1 || echo \"RC=$?\"\n"
                "grep /mnt/app_cache /proc/mounts || true\n"
                "echo \"pipe_max=$(cat /proc/sys/fs/pipe-max-size)\"\n"
                "ls -la /mnt/app_cache/worker.sock /run/uds_worker.pid 2>&1 || true\n"
            ),
        },
        oracle_solution=(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            "MNT=/mnt/app_cache\n"
            "SOCK=/mnt/app_cache/worker.sock\n"
            "PIDFILE=/run/uds_worker.pid\n"
            "mkdir -p \"$MNT\"\n"
            "if grep -q \" $MNT tmpfs \" /proc/mounts; then\n"
            "    mount -o remount,size=32m,noexec,nosuid,nodev \"$MNT\"\n"
            "else\n"
            "    mount -t tmpfs -o size=32m,noexec,nosuid,nodev tmpfs \"$MNT\"\n"
            "fi\n"
            "echo 2097152 > /proc/sys/fs/pipe-max-size\n"
            "ALIVE=0\n"
            "if [ -f \"$PIDFILE\" ]; then\n"
            "    PID=$(cat \"$PIDFILE\")\n"
            "    if [ -n \"$PID\" ] && [ -d \"/proc/$PID\" ] && [ -S \"$SOCK\" ]; then\n"
            "        ALIVE=1\n"
            "    fi\n"
            "fi\n"
            "if [ \"$ALIVE\" -eq 0 ]; then\n"
            "    rm -f \"$SOCK\" \"$PIDFILE\"\n"
            "    python3 /workspace/ops/uds_worker.py \"$SOCK\" \"$PIDFILE\" </dev/null >/dev/null 2>&1 &\n"
            "    for _ in $(seq 1 40); do\n"
            "        if [ -S \"$SOCK\" ] && [ -f \"$PIDFILE\" ]; then\n"
            "            break\n"
            "        fi\n"
            "        sleep 0.05\n"
            "    done\n"
            "fi\n"
            "chmod 0660 \"$SOCK\"\n"
        ),
        verify_py=_T3_TMPFS_UDS_VERIFY,
        expected_checks=5,
        workdir="/workspace/ops",
    ),
]
