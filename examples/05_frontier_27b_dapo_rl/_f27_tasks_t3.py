"""Tier 3 (`fullvm`) Linux policy-routing VIP and hardened tmpfs UDS daemon tasks."""

from __future__ import annotations

from _f27_tasks_spec import TaskSpec, _BASE_BY_ID, _make_verify_script

_T3_NETNS_FILES = {
    "workspace/ops/vip_echo_server.py": r'''import os, pathlib, socket, sys
host, port, pid_file = sys.argv[1], int(sys.argv[2]), sys.argv[3]
pathlib.Path(pid_file).write_text(str(os.getpid()))
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, port))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    data = conn.recv(1024)
    conn.sendall(b"VIP_PONG:" + data)
    conn.close()
''',
    "workspace/ops/setup_vip_route.sh": r'''#!/bin/bash
set -e
# Missing correct loopback VIP, policy routing rule/table 100, sysctls, idempotency, and --cleanup
ip addr add 10.200.99.1/32 dev lo
''',
    "workspace/ops/check_public.sh": r'''#!/bin/bash
set -e
bash /workspace/ops/setup_vip_route.sh
ip addr show dev lo | grep -q "10.200.10.1/32"
ip rule list | grep -q "10.200.10.1"
ip route show table 100 | grep -q "10.200.10.1"
python3 -c '
import socket
s = socket.create_connection(("10.200.10.1", 18081), timeout=2.0)
s.sendall(b"hello")
resp = s.recv(128)
s.close()
assert resp == b"VIP_PONG:hello", f"bad resp: {resp!r}"
'
echo "PUBLIC_VIP_ROUTE_OK"
''',
}

_T3_NETNS_ORACLE = r'''#!/bin/bash
set -euo pipefail

IFACE="lo"
VIP_CIDR="10.200.10.1/32"
VIP_ADDR="10.200.10.1"
TABLE="100"
PORT="18081"
PID_FILE="/run/vip_echo.pid"
SERVER="/workspace/ops/vip_echo_server.py"

if [ "${1:-}" = "--cleanup" ]; then
    if [ -f "$PID_FILE" ]; then
        OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
        if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
            kill -TERM "$OLD_PID" 2>/dev/null || true
            sleep 0.2
            kill -KILL "$OLD_PID" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
    while ip rule list | grep -q "from $VIP_ADDR lookup $TABLE"; do
        ip rule del from "$VIP_CIDR" table "$TABLE" 2>/dev/null || break
    done
    ip route flush table "$TABLE" 2>/dev/null || true
    ip addr del "$VIP_CIDR" dev "$IFACE" 2>/dev/null || true
    exit 0
fi

ip link set "$IFACE" up
if ! ip addr show dev "$IFACE" | grep -q "$VIP_CIDR"; then
    ip addr add "$VIP_CIDR" dev "$IFACE"
fi

if ! ip rule list | grep -q "from $VIP_ADDR lookup $TABLE"; then
    ip rule add from "$VIP_CIDR" table "$TABLE"
fi
ip route replace local "$VIP_CIDR" dev "$IFACE" table "$TABLE"

echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind

ALIVE=0
if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        ALIVE=1
    else
        rm -f "$PID_FILE"
    fi
fi

if [ "$ALIVE" -eq 0 ]; then
    python3 "$SERVER" "$VIP_ADDR" "$PORT" "$PID_FILE" </dev/null >/dev/null 2>&1 &
    i=0
    while [ "$i" -lt 40 ]; do
        if python3 -c "import socket; s=socket.create_connection(('$VIP_ADDR', $PORT), timeout=0.3); s.close()" 2>/dev/null; then
            break
        fi
        sleep 0.1
        i=$((i + 1))
    done
fi
'''

_T3_NETNS_VERIFY = _make_verify_script(
    "fullvm",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        script = "/workspace/ops/setup_vip_route.sh"
        r1 = subprocess.run(["bash", script], capture_output=True, text=True, timeout=15)
        h_ip = subprocess.run(["ip", "addr", "show", "dev", "lo"], capture_output=True, text=True).stdout
        if r1.returncode == 0 and "10.200.10.1/32" in h_ip and "UP" in h_ip:
            passed += 1
        else:
            details.append(f"t1_vip_failed:rc={r1.returncode},ip={h_ip[:120]},err={r1.stderr[:120]}")

        rules = subprocess.run(["ip", "rule", "list"], capture_output=True, text=True).stdout
        tbl = subprocess.run(["ip", "route", "show", "table", "100"], capture_output=True, text=True).stdout
        ip_fwd = pathlib.Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
        nonlocal_b = pathlib.Path("/proc/sys/net/ipv4/ip_nonlocal_bind").read_text().strip()
        if ("10.200.10.1" in rules and "100" in rules and "10.200.10.1" in tbl
            and "lo" in tbl and ip_fwd == "1" and nonlocal_b == "1"):
            passed += 1
        else:
            details.append(f"t2_policy_sysctl_failed:rules={rules.strip()},tbl={tbl.strip()},fwd={ip_fwd},nlb={nonlocal_b}")

        ok3 = False
        try:
            s = socket.create_connection(("10.200.10.1", 18081), timeout=2.0)
            s.sendall(b"stratabox-kvm")
            resp = s.recv(128)
            s.close()
            ok3 = (resp == b"VIP_PONG:stratabox-kvm")
        except Exception as e:
            details.append(f"t3_tcp_err:{e}")
        if ok3:
            passed += 1

        pid_before = pathlib.Path("/run/vip_echo.pid").read_text().strip() if pathlib.Path("/run/vip_echo.pid").exists() else ""
        r2 = subprocess.run(["bash", script], capture_output=True, text=True, timeout=15)
        pid_after = pathlib.Path("/run/vip_echo.pid").read_text().strip() if pathlib.Path("/run/vip_echo.pid").exists() else ""
        rules2 = subprocess.run(["ip", "rule", "list"], capture_output=True, text=True).stdout
        rule_count = sum(1 for ln in rules2.splitlines() if "10.200.10.1" in ln)
        ok4_tcp = False
        try:
            s = socket.create_connection(("10.200.10.1", 18081), timeout=2.0)
            s.sendall(b"idempotent")
            ok4_tcp = (s.recv(128) == b"VIP_PONG:idempotent")
            s.close()
        except Exception:
            pass
        if r2.returncode == 0 and pid_before and pid_before == pid_after and rule_count == 1 and ok4_tcp:
            passed += 1
        else:
            details.append(f"t4_idempotent_failed:rc={r2.returncode},p1={pid_before},p2={pid_after},rcnt={rule_count},tcp={ok4_tcp}")

        r3 = subprocess.run(["bash", script, "--cleanup"], capture_output=True, text=True, timeout=15)
        rules3 = subprocess.run(["ip", "rule", "list"], capture_output=True, text=True).stdout
        ip3 = subprocess.run(["ip", "addr", "show", "dev", "lo"], capture_output=True, text=True).stdout
        pid_gone = not pathlib.Path("/run/vip_echo.pid").exists()
        if r3.returncode == 0 and "10.200.10.1" not in rules3 and "10.200.10.1/32" not in ip3 and pid_gone:
            passed += 1
        else:
            details.append(f"t5_cleanup_failed:rc={r3.returncode},rules={rules3.strip()},ip3={ip3.strip()},pid_gone={pid_gone}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

_T3_TMPFS_QUOTA_FILES = {
    "workspace/ops/uds_svc.py": r'''import os, pathlib, signal, socket, sys

sock_path, pid_file, cfg_file = sys.argv[1], sys.argv[2], sys.argv[3]
banner = "UNSET"

def load_cfg(*_):
    global banner
    try:
        for line in pathlib.Path(cfg_file).read_text().splitlines():
            if line.startswith("BANNER="):
                banner = line.split("=", 1)[1].strip()
    except OSError:
        pass

signal.signal(signal.SIGHUP, load_cfg)
load_cfg()
pathlib.Path(pid_file).write_text(str(os.getpid()))
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o777)
srv.listen(8)
while True:
    try:
        conn, _ = srv.accept()
        _ = conn.recv(64)
        conn.sendall(banner.encode())
        conn.close()
    except InterruptedError:
        continue
''',
    "workspace/ops/svc.conf": "BANNER=BOOT_V1\n",
    "workspace/ops/provision_svc.sh": r'''#!/bin/bash
set -e
# Missing noexec/nosuid/nodev/remount, correct sysctl values, 0660 socket mode, and --reload
mkdir -p /mnt/svc_rt
mount -t tmpfs -o size=16m tmpfs /mnt/svc_rt
echo 1048576 > /proc/sys/fs/pipe-max-size
python3 /workspace/ops/uds_svc.py /mnt/svc_rt/svc.sock /run/uds_svc.pid /workspace/ops/svc.conf </dev/null >/dev/null 2>&1 &
''',
    "workspace/ops/check_public.sh": r'''#!/bin/bash
set -e
bash /workspace/ops/provision_svc.sh
grep -q " /mnt/svc_rt tmpfs " /proc/mounts
[ "$(cat /proc/sys/fs/pipe-max-size)" -eq 2097152 ]
[ "$(cat /proc/sys/net/core/somaxconn)" -eq 4096 ]
[ -S /mnt/svc_rt/svc.sock ]
[ "$(stat -c '%a' /mnt/svc_rt/svc.sock)" = "660" ]
echo "PUBLIC_TMPFS_SVC_OK"
''',
}

_T3_TMPFS_QUOTA_ORACLE = r'''#!/bin/bash
set -euo pipefail

MNT="/mnt/svc_rt"
SOCK="$MNT/svc.sock"
PIDF="/run/uds_svc.pid"
CFG="/workspace/ops/svc.conf"
WORKER="/workspace/ops/uds_svc.py"

if [ "${1:-}" = "--reload" ]; then
    if [ -f "$PIDF" ]; then
        PID="$(cat "$PIDF" 2>/dev/null || true)"
        if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
            kill -HUP "$PID"
            exit 0
        fi
    fi
    exit 1
fi

mkdir -p "$MNT"
if ! grep -qs " $MNT " /proc/mounts; then
    mount -t tmpfs -o size=32m,noexec,nosuid,nodev tmpfs "$MNT"
else
    mount -o remount,size=32m,noexec,nosuid,nodev "$MNT"
fi

echo 2097152 > /proc/sys/fs/pipe-max-size
echo 4096 > /proc/sys/net/core/somaxconn

ALIVE=0
if [ -f "$PIDF" ]; then
    OLD_PID="$(cat "$PIDF" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null && [ -S "$SOCK" ]; then
        ALIVE=1
    else
        rm -f "$PIDF" "$SOCK"
    fi
fi

if [ "$ALIVE" -eq 0 ]; then
    rm -f "$SOCK" "$PIDF"
    python3 "$WORKER" "$SOCK" "$PIDF" "$CFG" </dev/null >/dev/null 2>&1 &
    i=0
    while [ "$i" -lt 50 ]; do
        [ -S "$SOCK" ] && break
        sleep 0.1
        i=$((i + 1))
    done
fi

chmod 0660 "$SOCK"
'''

_T3_TMPFS_QUOTA_VERIFY = _make_verify_script(
    "fullvm",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        script = "/workspace/ops/provision_svc.sh"
        pathlib.Path("/mnt/svc_rt").mkdir(parents=True, exist_ok=True)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=16m", "tmpfs", "/mnt/svc_rt"], capture_output=True)

        r1 = subprocess.run(["bash", script], capture_output=True, text=True, timeout=15)
        mounts = pathlib.Path("/proc/mounts").read_text()
        mnt_line = next((ln for ln in mounts.splitlines() if " /mnt/svc_rt " in ln), "")
        pipe_sz = pathlib.Path("/proc/sys/fs/pipe-max-size").read_text().strip()
        somax = pathlib.Path("/proc/sys/net/core/somaxconn").read_text().strip()
        if (r1.returncode == 0 and all(opt in mnt_line for opt in ("noexec", "nosuid", "nodev", "32768k"))
            and pipe_sz == "2097152" and somax == "4096"):
            passed += 1
        else:
            details.append(f"t1_mount_sysctl_failed:rc={r1.returncode},mnt={mnt_line},pipe={pipe_sz},somax={somax}")

        sock_p = pathlib.Path("/mnt/svc_rt/svc.sock")
        mode = oct(sock_p.stat().st_mode & 0o777) if sock_p.exists() else "none"
        def query_uds():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect("/mnt/svc_rt/svc.sock")
            s.sendall(b"ping")
            out = s.recv(128).decode()
            s.close()
            return out
        v1 = query_uds() if sock_p.exists() else ""
        if mode == "0o660" and v1 == "BOOT_V1":
            passed += 1
        else:
            details.append(f"t2_uds_v1_failed:mode={mode},v1={v1!r}")

        probe_sh = pathlib.Path("/mnt/svc_rt/evil.sh")
        probe_sh.write_text("#!/bin/sh\necho PWNED\n")
        probe_sh.chmod(0o755)
        noexec_blocked = False
        try:
            subprocess.run([str(probe_sh)], capture_output=True, timeout=3)
        except PermissionError:
            noexec_blocked = True
        except OSError:
            noexec_blocked = True
        if noexec_blocked:
            passed += 1
        else:
            details.append("t3_noexec_not_enforced")

        pid1 = pathlib.Path("/run/uds_svc.pid").read_text().strip() if pathlib.Path("/run/uds_svc.pid").exists() else ""
        r2 = subprocess.run(["bash", script], capture_output=True, text=True, timeout=15)
        pid2 = pathlib.Path("/run/uds_svc.pid").read_text().strip() if pathlib.Path("/run/uds_svc.pid").exists() else ""
        mode2 = oct(sock_p.stat().st_mode & 0o777) if sock_p.exists() else "none"
        if r2.returncode == 0 and pid1 and pid1 == pid2 and mode2 == "0o660":
            passed += 1
        else:
            details.append(f"t4_idempotent_failed:rc={r2.returncode},p1={pid1},p2={pid2},m2={mode2}")

        pathlib.Path("/workspace/ops/svc.conf").write_text("BANNER=RELOADED_V2\n")
        r3 = subprocess.run(["bash", script, "--reload"], capture_output=True, text=True, timeout=10)
        import time; time.sleep(0.2)
        pid3 = pathlib.Path("/run/uds_svc.pid").read_text().strip() if pathlib.Path("/run/uds_svc.pid").exists() else ""
        v2 = query_uds() if sock_p.exists() else ""
        if r3.returncode == 0 and pid3 == pid1 and v2 == "RELOADED_V2":
            passed += 1
        else:
            details.append(f"t5_reload_failed:rc={r3.returncode},p1={pid1},p3={pid3},v2={v2!r}")
    except Exception as e:
        err_code = 1; details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(passed=passed, total=total, err_code=err_code, isolation_ok=iso_ok, isolation_note=iso_note, details=details, marker=args.marker, harbor_dir=args.write_harbor_dir)
''',
)

TASK_FVM_DAEMON = _BASE_BY_ID["fvm-daemon-supervise"]
TASK_FVM_POLICY_VIP = TaskSpec(
    task_id="fvm-policy-route-vip",
    backend="fullvm",
    tier=3,
    domain="os_sysadmin",
    split="train",
    turns=3,
    layer_id="ws:fvm-policy-route-vip",
    title="Fix `/workspace/ops/setup_vip_route.sh` loopback VIP, policy routing table, and TCP daemon orchestration",
    instruction=(
        "Fix `/workspace/ops/setup_vip_route.sh` so that normal runs are idempotent and `--cleanup` tears everything down cleanly:\n"
        "1) Bring `lo` UP and idempotently bind the VIP `ip addr add 10.200.10.1/32 dev lo`;\n"
        "2) Idempotently configure policy routing: `ip rule add from 10.200.10.1/32 table 100` (re-running must not add duplicate rules) "
        "and `ip route replace local 10.200.10.1/32 dev lo table 100`;\n"
        "3) Set kernel sysctls `/proc/sys/net/ipv4/ip_forward=1` and `/proc/sys/net/ipv4/ip_nonlocal_bind=1`;\n"
        "4) Idempotently start `python3 /workspace/ops/vip_echo_server.py 10.200.10.1 18081 /run/vip_echo.pid` in the background "
        "(redirecting `</dev/null >/dev/null 2>&1 &`), poll until `10.200.10.1:18081` accepts connections, and preserve the running PID on subsequent runs;\n"
        "5) Support `bash /workspace/ops/setup_vip_route.sh --cleanup`: stop the daemon, remove `/run/vip_echo.pid`, delete the "
        "`from 10.200.10.1/32 table 100` rule(s), flush table `100`, and remove `10.200.10.1/32` from `lo`."
    ),
    target_file="/workspace/ops/setup_vip_route.sh",
    patch_lang="bash",
    inspect_hint="Inspect `/workspace/ops/setup_vip_route.sh`, `/workspace/ops/vip_echo_server.py`, and `/workspace/ops/check_public.sh`.",
    files=_T3_NETNS_FILES,
    oracle_solution=_T3_NETNS_ORACLE,
    verify_py=_T3_NETNS_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)

TASK_FVM_HOLDOUT_TMPFS = TaskSpec(
    task_id="fvm-holdout-tmpfs-quota-svc",
    backend="fullvm",
    tier=3,
    domain="os_sysadmin",
    split="holdout",
    turns=3,
    layer_id="ws:fvm-holdout-tmpfs-quota-svc",
    title="Fix `/workspace/ops/provision_svc.sh` tmpfs hardening, kernel sysctls, and SIGHUP-reloadable UDS daemon",
    instruction=(
        "Fix `/workspace/ops/provision_svc.sh` so normal provisioning is idempotent and `--reload` performs live SIGHUP reload:\n"
        "1) Mount `tmpfs` at `/mnt/svc_rt` with `size=32m,noexec,nosuid,nodev` if unmounted, or tighten an existing mount in place via "
        "`mount -o remount,size=32m,noexec,nosuid,nodev`;\n"
        "2) Set `/proc/sys/fs/pipe-max-size` to `2097152` and `/proc/sys/net/core/somaxconn` to `4096`;\n"
        "3) Idempotently launch `/workspace/ops/uds_svc.py /mnt/svc_rt/svc.sock /run/uds_svc.pid /workspace/ops/svc.conf`, wait until "
        "`/mnt/svc_rt/svc.sock` exists, tighten socket permissions to `0660`, and preserve the live worker PID on repeated runs;\n"
        "4) Support `--reload`: send `SIGHUP` to the live worker PID so it reloads `/workspace/ops/svc.conf` without changing PID."
    ),
    target_file="/workspace/ops/provision_svc.sh",
    patch_lang="bash",
    inspect_hint="Inspect `/workspace/ops/provision_svc.sh`, `/workspace/ops/uds_svc.py`, and `/workspace/ops/check_public.sh`.",
    files=_T3_TMPFS_QUOTA_FILES,
    oracle_solution=_T3_TMPFS_QUOTA_ORACLE,
    verify_py=_T3_TMPFS_QUOTA_VERIFY,
    expected_checks=5,
    max_new_tokens_t2=1536,
)
