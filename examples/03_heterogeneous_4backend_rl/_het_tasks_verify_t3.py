"""Tier 3 (`fullvm`) QEMU KVM OS, sysctl, mount, and daemon verification scripts."""

from __future__ import annotations

import sys
from pathlib import Path

_MODULE_DIR = str(Path(__file__).resolve().parent)
if _MODULE_DIR not in sys.path:
    sys.path.insert(0, _MODULE_DIR)

from _het_tasks_verify_t0 import _make_verify_script  # noqa: E402

_T3_SYSCTL_NET_VERIFY = _make_verify_script(
    "fullvm",
    r'''
def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    try:
        # Plant a stale /etc/hosts entry to verify atomic replacement without duplication
        hosts_p = pathlib.Path("/etc/hosts")
        cur_hosts = hosts_p.read_text(encoding="utf-8") if hosts_p.exists() else "127.0.0.1 localhost\n"
        if "api.internal" not in cur_hosts:
            hosts_p.write_text(cur_hosts.rstrip("\n") + "\n10.99.99.99 api.internal\n", encoding="utf-8")

        r1 = subprocess.run(["bash", "/workspace/ops/remediate_os.sh"], capture_output=True, text=True, timeout=10)
        r2 = subprocess.run(["bash", "/workspace/ops/remediate_os.sh"], capture_output=True, text=True, timeout=10)
        if r1.returncode != 0:
            details.append(f"run1_rc={r1.returncode}:{r1.stderr.strip()[:120]}")

        # 1. Writable guest kernel sysctl: net.core.somaxconn == 2048
        somax = pathlib.Path("/proc/sys/net/core/somaxconn").read_text().strip()
        if somax == "2048":
            passed += 1
        else:
            details.append(f"t1_somaxconn={somax}")

        # 2. Writable guest kernel sysctl: ip_local_port_range == 20000 60000
        prange = " ".join(pathlib.Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
        if prange == "20000 60000":
            passed += 1
        else:
            details.append(f"t2_port_range={prange}")

        # 3. Writable guest kernel sysctl: vm.swappiness == 10
        swap = pathlib.Path("/proc/sys/vm/swappiness").read_text().strip()
        if swap == "10":
            passed += 1
        else:
            details.append(f"t3_swappiness={swap}")

        # 4. Secondary loopback IP 127.0.0.42 on lo AND idempotent second run (rc == 0)
        ip_out = subprocess.run(["ip", "addr", "show", "dev", "lo"], capture_output=True, text=True, timeout=5).stdout
        if "127.0.0.42" in ip_out and r1.returncode == 0 and r2.returncode == 0:
            passed += 1
        else:
            details.append(f"t4_lo_or_idemp:rc2={r2.returncode}")

        # 5. /etc/hosts has exactly ONE api.internal -> 127.0.0.42 entry & preserves localhost
        lines = [ln.strip() for ln in hosts_p.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        api_lines = [ln for ln in lines if "api.internal" in ln.split()]
        has_lo = any("localhost" in ln.split() and ln.split()[0] == "127.0.0.1" for ln in lines)
        if len(api_lines) == 1 and api_lines[0].split()[0] == "127.0.0.42" and has_lo:
            passed += 1
        else:
            details.append(f"t5_hosts:api={api_lines},lo={has_lo}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T3_LOGROTATE_VERIFY = _make_verify_script(
    "fullvm",
    r'''
import gzip, signal, stat, time

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    log_dir = pathlib.Path("/var/log/app")
    log_file = log_dir / "service.log"
    pid_file = pathlib.Path("/run/app-logger.pid")
    proc = None
    try:
        # Clean previous artifacts
        if log_dir.exists():
            for p in log_dir.iterdir():
                p.unlink(missing_ok=True)
        log_dir.mkdir(parents=True, exist_ok=True)
        pid_file.unlink(missing_ok=True)

        # Start real live logger daemon that writes lines periodically and reopens on SIGHUP
        proc = subprocess.Popen(
            ["python3", "/workspace/ops/logger_daemon.py", str(log_file), str(pid_file)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            if pid_file.exists() and log_file.exists():
                break
            time.sleep(0.05)

        # 1. Small log (< 1024 bytes) MUST NOT rotate
        log_file.write_text("tiny\n", encoding="utf-8")
        r_small = subprocess.run(["bash", "/workspace/ops/rotate_logs.sh"], capture_output=True, text=True, timeout=10)
        if r_small.returncode == 0 and not (log_dir / "service.log.1.gz").exists() and log_file.exists():
            passed += 1
        else:
            details.append(f"t1_small_rotated:rc={r_small.returncode}")

        # 2. Large log (>= 1024 bytes) rotates & gzips into service.log.1.gz with pre-rotation content
        with log_file.open("a", encoding="utf-8") as fh:
            fh.write("PRE_ROTATE_MARKER\n" + ("L" * 1400) + "\n")
        old_ino = log_file.stat().st_ino
        r_rot1 = subprocess.run(["bash", "/workspace/ops/rotate_logs.sh"], capture_output=True, text=True, timeout=10)
        gz1 = log_dir / "service.log.1.gz"
        if r_rot1.returncode == 0 and gz1.exists():
            content1 = gzip.decompress(gz1.read_bytes()).decode("utf-8", errors="ignore")
            if "PRE_ROTATE_MARKER" in content1:
                passed += 1
            else:
                details.append("t2_marker_missing_in_gz1")
        else:
            details.append(f"t2_no_gz1:rc={r_rot1.returncode}:{r_rot1.stderr[:100]}")

        # 3. Fresh service.log exists with NEW inode and mode 0640
        if log_file.exists():
            st = log_file.stat()
            mode = stat.S_IMODE(st.st_mode)
            if st.st_ino != old_ino and mode == 0o640:
                passed += 1
            else:
                details.append(f"t3_inode_or_mode:same_ino={st.st_ino==old_ino},mode={oct(mode)}")
        else:
            details.append("t3_missing_new_log")

        # 4. Daemon STILL ALIVE and post-SIGHUP heartbeat lands in the NEW service.log
        time.sleep(0.35)
        alive = proc.poll() is None and pathlib.Path(f"/proc/{proc.pid}").exists()
        new_txt = log_file.read_text(encoding="utf-8", errors="ignore") if log_file.exists() else ""
        if alive and "HEARTBEAT" in new_txt:
            passed += 1
        else:
            details.append(f"t4_sighup_reopen:alive={alive},len={len(new_txt)}")

        # 5. Two more rotations enforce keep=2 (.1.gz and .2.gz exist, .3.gz does NOT)
        for tag in ("ROT2", "ROT3"):
            with log_file.open("a", encoding="utf-8") as fh:
                fh.write(f"{tag}\n" + ("M" * 1400) + "\n")
            subprocess.run(["bash", "/workspace/ops/rotate_logs.sh"], capture_output=True, text=True, timeout=10)
        if (
            (log_dir / "service.log.1.gz").exists()
            and (log_dir / "service.log.2.gz").exists()
            and not (log_dir / "service.log.3.gz").exists()
        ):
            passed += 1
        else:
            details.append(f"t5_retention:{sorted(p.name for p in log_dir.iterdir())}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        pid_file.unlink(missing_ok=True)
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T3_DAEMON_CTL_VERIFY = _make_verify_script(
    "fullvm",
    r'''
import signal, time, urllib.request

def _http_get(port: int) -> str | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1.5) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8").strip()
    except Exception:
        return None
    return None

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    cfg_p = pathlib.Path("/etc/healthd.conf")
    pid_p = pathlib.Path("/run/healthd.pid")
    ctl = ["python3", "/workspace/ops/daemon_ctl.py"]
    try:
        # Ensure clean slate, then plant STALE pid file
        subprocess.run(ctl + ["stop"], capture_output=True, text=True, timeout=5)
        cfg_p.write_text("PORT=18091\nVERSION=v1\n", encoding="utf-8")
        pid_p.write_text("999999\n", encoding="utf-8")

        # 1. start recovers stale PID file and serves v1 on 127.0.0.1:18091
        r1 = subprocess.run(ctl + ["start"], capture_output=True, text=True, timeout=8)
        body1 = _http_get(18091)
        pid1 = int(pid_p.read_text().strip()) if pid_p.exists() and pid_p.read_text().strip().isdigit() else -1
        if r1.returncode == 0 and pid1 > 0 and pathlib.Path(f"/proc/{pid1}").exists() and body1 == "OK:v1":
            passed += 1
        else:
            details.append(f"t1_start:rc={r1.returncode},pid={pid1},body={body1!r},err={r1.stderr[:80]}")

        # 2. Second start is idempotent (preserves same PID)
        r2 = subprocess.run(ctl + ["start"], capture_output=True, text=True, timeout=8)
        pid2 = int(pid_p.read_text().strip()) if pid_p.exists() and pid_p.read_text().strip().isdigit() else -1
        if r2.returncode == 0 and pid1 > 0 and pid2 == pid1:
            passed += 1
        else:
            details.append(f"t2_idemp:rc={r2.returncode},pid1={pid1},pid2={pid2}")

        # 3. status returns 0 and RUNNING <pid>
        r3 = subprocess.run(ctl + ["status"], capture_output=True, text=True, timeout=5)
        if r3.returncode == 0 and "RUNNING" in r3.stdout and str(pid1) in r3.stdout:
            passed += 1
        else:
            details.append(f"t3_status:rc={r3.returncode},out={r3.stdout.strip()!r}")

        # 4. SIGHUP reload picks up VERSION=v2 WITHOUT changing PID
        cfg_p.write_text("PORT=18091\nVERSION=v2\n", encoding="utf-8")
        r4 = subprocess.run(ctl + ["reload"], capture_output=True, text=True, timeout=6)
        time.sleep(0.25)
        body4 = _http_get(18091)
        pid4 = int(pid_p.read_text().strip()) if pid_p.exists() and pid_p.read_text().strip().isdigit() else -1
        if r4.returncode == 0 and pid1 > 0 and pid4 == pid1 and body4 == "OK:v2":
            passed += 1
        else:
            details.append(f"t4_reload:rc={r4.returncode},pid={pid4}/{pid1},body={body4!r}")

        # 5. stop terminates daemon, removes pid file, and status reports STOPPED (rc != 0)
        r5 = subprocess.run(ctl + ["stop"], capture_output=True, text=True, timeout=6)
        time.sleep(0.15)
        r5s = subprocess.run(ctl + ["status"], capture_output=True, text=True, timeout=5)
        gone = (pid1 <= 0) or (not pathlib.Path(f"/proc/{pid1}").exists())
        if r5.returncode == 0 and gone and (not pid_p.exists()) and r5s.returncode != 0:
            passed += 1
        else:
            details.append(f"t5_stop:rc={r5.returncode},gone={gone},pid_exists={pid_p.exists()},st_rc={r5s.returncode}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    finally:
        if pid_p.exists():
            txt = pid_p.read_text().strip()
            if txt.isdigit():
                try:
                    os.kill(int(txt), signal.SIGTERM)
                except OSError:
                    pass
            pid_p.unlink(missing_ok=True)
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)

_T3_TMPFS_UDS_VERIFY = _make_verify_script(
    "fullvm",
    r'''
import signal, stat, time

def _query_uds(sock_path: str) -> str | None:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(1.5)
        s.connect(sock_path)
        s.sendall(b"PING\n")
        data = s.recv(128).decode("utf-8", errors="ignore").strip()
        s.close()
        return data
    except Exception:
        return None

def main():
    args = _parse_args()
    iso_ok, iso_note = _check_isolation(EXPECTED_BACKEND)
    passed, total, err_code, details = 0, 5, 0, []
    mnt = pathlib.Path("/mnt/app_cache")
    sock_p = mnt / "worker.sock"
    pid_p = pathlib.Path("/run/uds_worker.pid")
    try:
        r1 = subprocess.run(["bash", "/workspace/ops/provision_runtime.sh"], capture_output=True, text=True, timeout=12)
        if r1.returncode != 0:
            details.append(f"run1_rc={r1.returncode}:{r1.stderr.strip()[:120]}")

        # 1. /proc/mounts confirms tmpfs at /mnt/app_cache with noexec, nosuid, nodev, size=32768k
        mounts_txt = pathlib.Path("/proc/mounts").read_text(encoding="utf-8")
        mnt_opts = ""
        for ln in mounts_txt.splitlines():
            parts = ln.split()
            if len(parts) >= 4 and parts[1] == "/mnt/app_cache" and parts[2] == "tmpfs":
                mnt_opts = parts[3]
        opt_set = set(mnt_opts.split(",")) if mnt_opts else set()
        if {"noexec", "nosuid", "nodev"}.issubset(opt_set) and ("size=32768k" in opt_set or "size=32m" in opt_set):
            passed += 1
        else:
            details.append(f"t1_mount_opts:{mnt_opts!r}")

        # 2. Kernel actually enforces noexec inside /mnt/app_cache
        probe_sh = mnt / "probe_exec.sh"
        probe_sh.write_text("#!/bin/sh\necho EXEC_ALLOWED\n", encoding="utf-8")
        probe_sh.chmod(0o755)
        try:
            pr = subprocess.run([str(probe_sh)], capture_output=True, text=True, timeout=3)
            details.append(f"t2_noexec_failed:rc={pr.returncode}")
        except PermissionError:
            passed += 1
        finally:
            probe_sh.unlink(missing_ok=True)

        # 3. Writable guest kernel sysctl /proc/sys/fs/pipe-max-size == 2097152
        pmax = pathlib.Path("/proc/sys/fs/pipe-max-size").read_text().strip()
        if pmax == "2097152":
            passed += 1
        else:
            details.append(f"t3_pipe_max={pmax}")

        # 4. UDS responder answers PONG:4, socket mode 0660, live PID in /run/uds_worker.pid
        resp = _query_uds(str(sock_p))
        smode = stat.S_IMODE(sock_p.stat().st_mode) if sock_p.exists() else 0
        pid_ok = False
        if pid_p.exists():
            ptxt = pid_p.read_text().strip()
            if ptxt.isdigit() and pathlib.Path(f"/proc/{ptxt}").exists():
                pid_ok = True
        if resp == "PONG:4" and smode == 0o660 and pid_ok:
            passed += 1
        else:
            details.append(f"t4_uds:resp={resp!r},mode={oct(smode)},pid_ok={pid_ok}")

        # 5. Idempotent second run succeeds (rc == 0) and UDS still answers PONG:4
        r2 = subprocess.run(["bash", "/workspace/ops/provision_runtime.sh"], capture_output=True, text=True, timeout=12)
        resp2 = _query_uds(str(sock_p))
        if r2.returncode == 0 and resp2 == "PONG:4":
            passed += 1
        else:
            details.append(f"t5_idemp:rc2={r2.returncode},resp2={resp2!r}")
    except Exception as e:
        err_code = 2
        details.append(f"exc:{type(e).__name__}:{e}")
    finally:
        if pid_p.exists():
            ptxt = pid_p.read_text().strip()
            if ptxt.isdigit():
                try:
                    os.kill(int(ptxt), signal.SIGTERM)
                except OSError:
                    pass
            pid_p.unlink(missing_ok=True)
    _emit_result(
        passed=passed, total=total, err_code=err_code,
        isolation_ok=iso_ok, isolation_note=iso_note, details=details,
        marker=args.marker or None, harbor_dir=args.write_harbor_dir or None,
    )
''',
)
