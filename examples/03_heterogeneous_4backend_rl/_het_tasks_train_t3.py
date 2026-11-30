"""Training task specifications for Tier 3 (`fullvm`)."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_models import TaskSpec  # noqa: E402
from _het_tasks_verify_t3 import (  # noqa: E402
    _T3_DAEMON_CTL_VERIFY,
    _T3_LOGROTATE_VERIFY,
    _T3_SYSCTL_NET_VERIFY,
)

TRAIN_TASKS_T3: list[TaskSpec] = [
    TaskSpec(
        task_id="fvm-sysctl-net-remediate",
        backend="fullvm",
        tier=3,
        domain="os_sysadmin",
        split="train",
        turns=2,
        layer_id="ws/four-tier-fvm-sysctl:v1",
        title="Fix idempotent kernel sysctl, loopback alias, and `/etc/hosts` script `/workspace/ops/remediate_os.sh`",
        instruction=(
            "This task runs inside a QEMU KVM FullVM with a dedicated writable Linux kernel. Inspect "
            "`/workspace/ops/desired.conf`, `remediate_os.sh`, and `check_public.sh`, then fix "
            "`/workspace/ops/remediate_os.sh` (Bash): apply the three `/proc/sys/...` kernel parameters from "
            "`desired.conf`, idempotently assign `127.0.0.42/8` on `lo`, and idempotently replace `api.internal` "
            "in `/etc/hosts` without duplicating lines or breaking `localhost`."
        ),
        target_file="/workspace/ops/remediate_os.sh",
        patch_lang="bash",
        inspect_hint="cat /workspace/ops/desired.conf /workspace/ops/remediate_os.sh && bash /workspace/ops/check_public.sh",
        files={
            "workspace/ops/desired.conf": (
                "# Desired FullVM Linux Kernel & Network State\n"
                "SOMAXCONN=2048\n"
                "IP_LOCAL_PORT_RANGE=\"20000 60000\"\n"
                "VM_SWAPPINESS=10\n"
                "LO_ALIAS=127.0.0.42/8\n"
                "HOSTS_ENTRY=\"127.0.0.42 api.internal\"\n"
            ),
            "workspace/ops/remediate_os.sh": (
                "#!/bin/bash\n"
                "set -e\n"
                "echo 512 > /proc/sys/net/core/somaxconn\n"
                "echo \"20000 60000\" > /proc/sys/net/ipv4/local_port_range\n"
                "echo 60 > /proc/sys/vm/swappiness\n"
                "ip addr add 127.0.0.42/8 dev lo\n"
                "echo \"127.0.0.42 api.internal\" >> /etc/hosts\n"
            ),
            "workspace/ops/check_public.sh": (
                "#!/bin/bash\n"
                "bash /workspace/ops/remediate_os.sh 2>&1 || echo \"SCRIPT_FAILED rc=$?\"\n"
                "echo \"somaxconn=$(cat /proc/sys/net/core/somaxconn)\"\n"
                "echo \"port_range=$(cat /proc/sys/net/ipv4/ip_local_port_range)\"\n"
                "echo \"swappiness=$(cat /proc/sys/vm/swappiness)\"\n"
                "echo \"lo_ips=$(ip addr show dev lo | grep 127.0.0.42 || true)\"\n"
                "echo \"hosts_api=$(grep -c api.internal /etc/hosts || true)\"\n"
            ),
        },
        oracle_solution=(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            "echo 2048 > /proc/sys/net/core/somaxconn\n"
            "echo \"20000 60000\" > /proc/sys/net/ipv4/ip_local_port_range\n"
            "echo 10 > /proc/sys/vm/swappiness\n"
            "if ! ip addr show dev lo | grep -q '127.0.0.42/'; then\n"
            "    ip addr add 127.0.0.42/8 dev lo\n"
            "fi\n"
            "tmp_hosts=$(mktemp /tmp/hosts.XXXXXX 2>/dev/null || echo /tmp/hosts.tmp.$$)\n"
            "grep -v -E '(^|[[:space:]])api\\.internal([[:space:]]|$)' /etc/hosts > \"$tmp_hosts\" || true\n"
            "echo \"127.0.0.42 api.internal\" >> \"$tmp_hosts\"\n"
            "cp \"$tmp_hosts\" /etc/hosts\n"
            "rm -f \"$tmp_hosts\"\n"
        ),
        verify_py=_T3_SYSCTL_NET_VERIFY,
        expected_checks=5,
        workdir="/workspace/ops",
    ),
    TaskSpec(
        task_id="fvm-logrotate-sighup",
        backend="fullvm",
        tier=3,
        domain="os_sysadmin",
        split="train",
        turns=2,
        layer_id="ws/four-tier-fvm-logrotate:v1",
        title="Fix live-daemon log rotation, gzip retention, and SIGHUP reopen script `/workspace/ops/rotate_logs.sh`",
        instruction=(
            "This task runs inside a QEMU KVM FullVM. Inspect `/workspace/ops/rotate_logs.sh` and `check_public.sh`, "
            "then fix `/workspace/ops/rotate_logs.sh` (Bash): rotate `/var/log/app/service.log` only when size >= "
            "1024 bytes, retain at most 2 gzipped archives (`.1.gz`, `.2.gz`), create a fresh `0640` `service.log` "
            "with a new inode, and send `SIGHUP` to the live PID in `/run/app-logger.pid`."
        ),
        target_file="/workspace/ops/rotate_logs.sh",
        patch_lang="bash",
        inspect_hint="cat /workspace/ops/rotate_logs.sh /workspace/ops/check_public.sh && bash /workspace/ops/check_public.sh",
        files={
            "workspace/ops/logger_daemon.py": (
                "import os, pathlib, signal, sys, time\n"
                "log_path = sys.argv[1]\n"
                "pid_path = sys.argv[2]\n"
                "pathlib.Path(pid_path).write_text(f'{os.getpid()}\\n', encoding='utf-8')\n"
                "fh = open(log_path, 'a', encoding='utf-8', buffering=1)\n"
                "reopen = False\n"
                "running = True\n"
                "def _on_hup(signum, frame):\n"
                "    global reopen\n"
                "    reopen = True\n"
                "def _on_term(signum, frame):\n"
                "    global running\n"
                "    running = False\n"
                "signal.signal(signal.SIGHUP, _on_hup)\n"
                "signal.signal(signal.SIGTERM, _on_term)\n"
                "while running:\n"
                "    if reopen:\n"
                "        fh.close()\n"
                "        fh = open(log_path, 'a', encoding='utf-8', buffering=1)\n"
                "        reopen = False\n"
                "    fh.write('HEARTBEAT\\n')\n"
                "    fh.flush()\n"
                "    time.sleep(0.08)\n"
                "fh.close()\n"
            ),
            "workspace/ops/rotate_logs.sh": (
                "#!/bin/bash\n"
                "set -e\n"
                "LOG=/var/log/app/service.log\n"
                "PIDFILE=/run/app-logger.pid\n"
                "[ -f \"$LOG\" ] || exit 0\n"
                "cp \"$LOG\" \"${LOG}.1\"\n"
                "gzip -f \"${LOG}.1\"\n"
                "chmod 0644 \"$LOG\"\n"
                "if [ -f \"$PIDFILE\" ]; then\n"
                "    kill -TERM \"$(cat \"$PIDFILE\")\" 2>/dev/null || true\n"
                "fi\n"
            ),
            "workspace/ops/check_public.sh": (
                "#!/bin/bash\n"
                "mkdir -p /var/log/app && printf 'small\\n' > /var/log/app/service.log\n"
                "bash /workspace/ops/rotate_logs.sh\n"
                "ls -la /var/log/app\n"
                "echo 'HINT: small file (<1024B) should NOT rotate; rotated file needs new inode + 0640 + keep=2 + SIGHUP!'\n"
            ),
        },
        oracle_solution=(
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            "LOG=/var/log/app/service.log\n"
            "PIDFILE=/run/app-logger.pid\n"
            "[ -f \"$LOG\" ] || exit 0\n"
            "SIZE=$(wc -c < \"$LOG\")\n"
            "if [ \"$SIZE\" -lt 1024 ]; then\n"
            "    exit 0\n"
            "fi\n"
            "rm -f \"${LOG}.2.gz\" \"${LOG}.3.gz\"\n"
            "if [ -f \"${LOG}.1.gz\" ]; then\n"
            "    mv -f \"${LOG}.1.gz\" \"${LOG}.2.gz\"\n"
            "fi\n"
            "mv -f \"$LOG\" \"${LOG}.1\"\n"
            "gzip -f \"${LOG}.1\"\n"
            "touch \"$LOG\"\n"
            "chmod 0640 \"$LOG\"\n"
            "if [ -f \"$PIDFILE\" ]; then\n"
            "    PID=$(cat \"$PIDFILE\")\n"
            "    if [ -n \"$PID\" ] && [ -d \"/proc/$PID\" ]; then\n"
            "        kill -HUP \"$PID\"\n"
            "    fi\n"
            "fi\n"
        ),
        verify_py=_T3_LOGROTATE_VERIFY,
        expected_checks=5,
        workdir="/workspace/ops",
    ),
    TaskSpec(
        task_id="fvm-daemon-supervise",
        backend="fullvm",
        tier=3,
        domain="os_sysadmin",
        split="train",
        turns=2,
        layer_id="ws/four-tier-fvm-daemon:v1",
        title="Fix stale-PID recovery, readiness probe, and SIGHUP hot reload in `/workspace/ops/daemon_ctl.py`",
        instruction=(
            "This task runs inside a QEMU KVM FullVM. Inspect `/workspace/ops/daemon_ctl.py` and `check_public.py`, "
            "then fix `/workspace/ops/daemon_ctl.py` (`start|reload|status|stop`): recover stale PID files, start "
            "idempotently and wait until `http://127.0.0.1:<PORT>/health` returns 200, report `RUNNING <pid>` (rc=0) "
            "or `STOPPED` (rc!=0) in `status`, send `SIGHUP` on `reload` keeping the same PID, and gracefully "
            "`SIGTERM` + unlink `/run/healthd.pid` on `stop`."
        ),
        target_file="/workspace/ops/daemon_ctl.py",
        patch_lang="python",
        inspect_hint="cat /workspace/ops/daemon_ctl.py && python3 /workspace/ops/check_public.py",
        files={
            "workspace/ops/healthd.py": (
                "import http.server, pathlib, signal, sys\n"
                "CFG = pathlib.Path('/etc/healthd.conf')\n"
                "state = {'port': 18091, 'version': 'v1'}\n"
                "def load_cfg():\n"
                "    if CFG.exists():\n"
                "        for ln in CFG.read_text().splitlines():\n"
                "            if '=' in ln:\n"
                "                k, v = ln.split('=', 1)\n"
                "                if k.strip() == 'PORT': state['port'] = int(v.strip())\n"
                "                if k.strip() == 'VERSION': state['version'] = v.strip()\n"
                "load_cfg()\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        body = f\"OK:{state['version']}\".encode()\n"
                "        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)\n"
                "    def log_message(self, *a): pass\n"
                "srv = http.server.HTTPServer(('127.0.0.1', state['port']), H)\n"
                "signal.signal(signal.SIGHUP, lambda *a: load_cfg())\n"
                "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
                "srv.serve_forever(poll_interval=0.05)\n"
            ),
            "workspace/ops/daemon_ctl.py": (
                "import os, pathlib, signal, subprocess, sys\n"
                "PID_FILE = pathlib.Path('/run/healthd.pid')\n"
                "CFG_FILE = pathlib.Path('/etc/healthd.conf')\n\n"
                "def main():\n"
                "    cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                "    if cmd == 'start':\n"
                "        if PID_FILE.exists():\n"
                "            return\n"
                "        p = subprocess.Popen(['python3', '/workspace/ops/healthd.py'])\n"
                "        PID_FILE.write_text(str(p.pid))\n"
                "    elif cmd == 'status':\n"
                "        print('RUNNING' if PID_FILE.exists() else 'STOPPED')\n"
                "    elif cmd == 'reload':\n"
                "        if PID_FILE.exists():\n"
                "            os.kill(int(PID_FILE.read_text()), signal.SIGTERM)\n"
                "    elif cmd == 'stop':\n"
                "        if PID_FILE.exists():\n"
                "            os.kill(int(PID_FILE.read_text()), signal.SIGTERM)\n\n"
                "if __name__ == '__main__':\n"
                "    main()\n"
            ),
            "workspace/ops/check_public.py": (
                "import pathlib, subprocess\n"
                "pathlib.Path('/etc/healthd.conf').write_text('PORT=18091\\nVERSION=v1\\n')\n"
                "pathlib.Path('/run/healthd.pid').write_text('999999\\n')\n"
                "r = subprocess.run(['python3', '/workspace/ops/daemon_ctl.py', 'start'], capture_output=True, text=True)\n"
                "pid_now = pathlib.Path('/run/healthd.pid').read_text().strip()\n"
                "print(f'after_start_with_stale_pid: rc={r.returncode} pid_file={pid_now} (should NOT stay 999999!)')\n"
            ),
        },
        oracle_solution=(
            "import os, pathlib, signal, subprocess, sys, time, urllib.request\n"
            "PID_FILE = pathlib.Path('/run/healthd.pid')\n"
            "CFG_FILE = pathlib.Path('/etc/healthd.conf')\n\n"
            "def _read_port() -> int:\n"
            "    if CFG_FILE.exists():\n"
            "        for ln in CFG_FILE.read_text().splitlines():\n"
            "            if ln.startswith('PORT='):\n"
            "                return int(ln.split('=', 1)[1].strip())\n"
            "    return 18091\n\n"
            "def _live_pid() -> int | None:\n"
            "    if not PID_FILE.exists():\n"
            "        return None\n"
            "    raw = PID_FILE.read_text().strip()\n"
            "    if not raw.isdigit():\n"
            "        return None\n"
            "    pid = int(raw)\n"
            "    return pid if pathlib.Path(f'/proc/{pid}').exists() else None\n\n"
            "def _health_ok(port: int) -> bool:\n"
            "    try:\n"
            "        with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=0.5) as r:\n"
            "            return r.status == 200\n"
            "    except Exception:\n"
            "        return False\n\n"
            "def main():\n"
            "    cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
            "    port = _read_port()\n"
            "    if cmd == 'start':\n"
            "        pid = _live_pid()\n"
            "        if pid is not None:\n"
            "            return\n"
            "        PID_FILE.unlink(missing_ok=True)\n"
            "        p = subprocess.Popen(\n"
            "            ['python3', '/workspace/ops/healthd.py'],\n"
            "            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,\n"
            "            start_new_session=True,\n"
            "        )\n"
            "        PID_FILE.write_text(f'{p.pid}\\n')\n"
            "        for _ in range(40):\n"
            "            if _health_ok(port):\n"
            "                return\n"
            "            time.sleep(0.05)\n"
            "        sys.exit(1)\n"
            "    elif cmd == 'status':\n"
            "        pid = _live_pid()\n"
            "        if pid is not None and _health_ok(port):\n"
            "            print(f'RUNNING {pid}')\n"
            "            sys.exit(0)\n"
            "        print('STOPPED')\n"
            "        sys.exit(1)\n"
            "    elif cmd == 'reload':\n"
            "        pid = _live_pid()\n"
            "        if pid is None:\n"
            "            sys.exit(1)\n"
            "        os.kill(pid, signal.SIGHUP)\n"
            "    elif cmd == 'stop':\n"
            "        pid = _live_pid()\n"
            "        if pid is not None:\n"
            "            try:\n"
            "                os.kill(pid, signal.SIGTERM)\n"
            "            except ProcessLookupError:\n"
            "                pass\n"
            "            for _ in range(40):\n"
            "                if not pathlib.Path(f'/proc/{pid}').exists():\n"
            "                    break\n"
            "                time.sleep(0.05)\n"
            "        PID_FILE.unlink(missing_ok=True)\n\n"
            "if __name__ == '__main__':\n"
            "    main()\n"
        ),
        verify_py=_T3_DAEMON_CTL_VERIFY,
        expected_checks=5,
        max_new_tokens_t2=1024,
        workdir="/workspace/ops",
    ),
]
