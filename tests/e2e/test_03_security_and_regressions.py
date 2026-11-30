"""End-to-end red-team security boundary checks and long-horizon RL production regression tests."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import uuid

import pytest

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from _helpers import (  # noqa: E402
    LiveClusterHarness,
    cleanup_orphan_stratabox_cgroups,
    stale_control_with_full_tight_edge,
    wait_ready_json,
)
from stratabox import (  # noqa: E402
    SandboxGroup,
    SandboxState,
    StrataBoxClient,
    StrataBoxContainerRunArgs,
    TimeoutError,
    extract_edge_id,
    parse_sandbox_id,
)


def test_07_red_team_security_checks(cluster_harness: LiveClusterHarness) -> None:
    async def _run() -> None:
        async with StrataBoxClient(endpoint=cluster_harness.endpoint, token=cluster_harness.root_token) as client:
            async with await client.run_container(
                StrataBoxContainerRunArgs(
                    memory_limit_mb=512,
                    cpu_cores_limit=2,
                    network_rules={"pypi": True, "npm": False},
                )
            ) as sbx:
                # 1. Internal `aether`/`chronus` sockets and logs hidden from tenant namespace.
                scan = await sbx.run_shell(
                    "find / -maxdepth 3 \\( -name '*aether*' -o -name '*chronus*' \\) 2>/dev/null | "
                    "grep -v '/.stratabox/bin/stratabox-agent' || true; "
                    "grep -iE 'aether|chronus' /proc/net/unix || echo NO_UNIX_LEAK"
                )
                assert scan.ok
                assert "aether.sock" not in scan.stdout
                assert "aether.log" not in scan.stdout
                assert "NO_UNIX_LEAK" in scan.stdout

                # 2. `/bin/bash` tampering cannot hijack `chronus`, file APIs, or read-only `/.stratabox`.
                tamper = await sbx.run_shell(
                    "rm -f /bin/bash && printf '#!/bin/sh\\necho PWNED_BASH\\nexit 99\\n' > /bin/bash && "
                    "chmod +x /bin/bash && "
                    "(echo x > /.stratabox/bin/stratabox-agent 2>/dev/null && echo AGENT_WRITABLE || echo AGENT_RO)"
                )
                assert tamper.ok
                assert "AGENT_RO" in tamper.stdout

                after_tamper = await sbx.run_shell("echo PLATFORM_SHELL_INTACT")
                assert after_tamper.ok, f"chronus hijacked: {after_tamper.stdout} / {after_tamper.stderr}"
                assert after_tamper.stdout.strip() == "PLATFORM_SHELL_INTACT"
                await sbx.write_file("/tmp/post_bash_tamper.txt", "file_api_ok")
                assert await sbx.read_text("/tmp/post_bash_tamper.txt") == "file_api_ok"

                # 3. `XFS_IOC_SWAPEXT` (`0x586d`), mount/namespace/bpf escape syscalls, and `mknod` return `EPERM`.
                seccomp_probe = await sbx.run_shell(
                    """python3 - <<'PY'
import ctypes, errno, os
libc = ctypes.CDLL("libc.so.6", use_errno=True)
syscall = libc.syscall
syscall.restype = ctypes.c_long

fd = os.open("/tmp", os.O_RDONLY)
for cmd in (0x586d, 0xc0c0586d):
    ctypes.set_errno(0)
    rc = syscall(ctypes.c_long(16), ctypes.c_long(fd), ctypes.c_ulong(cmd), ctypes.c_ulong(0))
    assert rc == -1 and ctypes.get_errno() == errno.EPERM, (cmd, rc, ctypes.get_errno())
os.close(fd)

# SYS_mount=165, SYS_umount2=166, SYS_pivot_root=155, SYS_unshare=272, SYS_bpf=321, SYS_pidfd_getfd=438
for nr in (165, 166, 155, 272, 321, 438):
    ctypes.set_errno(0)
    rc = syscall(ctypes.c_long(nr), 0, 0, 0, 0, 0)
    assert rc == -1 and ctypes.get_errno() == errno.EPERM, (nr, rc, ctypes.get_errno())

try:
    os.mknod("/dev/probe_host_blk", 0o600 | 0o060000, os.makedev(259, 0))
    raise AssertionError("mknod S_IFBLK unexpectedly succeeded")
except PermissionError as e:
    assert e.errno == errno.EPERM

print("SECCOMP_REDTEAM_OK")
PY"""
                )
                assert seccomp_probe.ok, seccomp_probe.stderr
                assert "SECCOMP_REDTEAM_OK" in seccomp_probe.stdout

                # 4. Sensitive `/proc` and `/sys/firmware` paths masked.
                proc_mask = await sbx.run_shell(
                    "wc -c < /proc/kpagecgroup && wc -c < /proc/kcore && wc -c < /proc/kallsyms && "
                    "(echo c > /proc/sysrq-trigger 2>/dev/null && echo SYSRQ_OPEN || echo SYSRQ_MASKED) && "
                    "ls -A /sys/firmware | wc -l"
                )
                assert proc_mask.ok
                assert [ln.strip() for ln in proc_mask.stdout.splitlines()] == [
                    "0",
                    "0",
                    "0",
                    "SYSRQ_MASKED",
                    "0",
                ]

                # 5a. Runaway stdout capped at `max_output_bytes` (`truncated=True`) and cleanly timed out.
                yes_capped = await sbx.run_shell(
                    "yes STRATABOX_FLOOD | head -c 262144",
                    max_output_bytes=4096,
                    timeout=5.0,
                )
                assert yes_capped.ok
                assert yes_capped.truncated is True
                assert len(yes_capped.stdout) == 4096

                with pytest.raises(TimeoutError):
                    await sbx.run_shell("yes INFINITE_FLOOD", max_output_bytes=8192, timeout=0.3)

                # 6. Hot-updating `network_rules` revokes allowed endpoints mid-session.
                net_probe_py = f"""python3 - <<'PY'
import socket, struct

gw_ip = None
with open("/proc/net/route") as f:
    next(f)
    for line in f:
        fields = line.strip().split()
        if len(fields) >= 3 and fields[1] == "00000000":
            gw_ip = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
            break
assert gw_ip is not None, "no default veth route"

def probe(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((gw_ip, port))
        banner = s.recv(64).decode().strip()
        s.close()
        return f"OPEN:{{banner}}"
    except OSError:
        s.close()
        return "BLOCKED"

print("GW=" + gw_ip)
print("PYPI=" + probe({cluster_harness.pypi_port}))
print("NPM=" + probe({cluster_harness.npm_port}))
PY"""
                stage1 = await sbx.run_shell(net_probe_py)
                assert stage1.ok, stage1.stderr
                assert "PYPI=OPEN:PYPI_E2E_BANNER" in stage1.stdout
                assert "NPM=BLOCKED" in stage1.stdout

                await sbx.update_network_rules({"pypi": False, "npm": False})

                stage2 = await sbx.run_shell(net_probe_py)
                assert stage2.ok, stage2.stderr
                assert "PYPI=BLOCKED" in stage2.stdout
                assert "NPM=BLOCKED" in stage2.stdout

            # 5b. Fork bomb containment (`pids.max`) and atomic `cgroup.kill` teardown.
            neighbor = await client.run_container(
                StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1)
            )
            bomb_sbx = await client.run_container(
                StrataBoxContainerRunArgs(
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                    env={"STRATABOX_PIDS_MAX": "96"},
                )
            )
            try:
                bomb_res = await bomb_sbx.run_shell(
                    "sh -c ':(){ :|:& };: ; sleep 0.2' 2>&1 || true",
                    background=True,
                )
                assert bomb_res.exit_code == 0
                await asyncio.sleep(0.25)

                nb_chk = await neighbor.run_shell("echo NEIGHBOR_IMMUNE_TO_FORK_BOMB")
                assert nb_chk.ok and nb_chk.stdout.strip() == "NEIGHBOR_IMMUNE_TO_FORK_BOMB"

                stopped = await bomb_sbx.stop()
                assert stopped.state == SandboxState.STOPPED
            finally:
                await neighbor.stop()

    asyncio.run(_run())


def test_rl_production_regressions(cluster_harness: LiveClusterHarness) -> None:
    """Verify private mount-namespace cleanup on `SIGKILL`, `pause_all` reclamation accounting, and group `503` retry."""
    cgroup_root = Path("/sys/fs/cgroup")
    cgroups_before = set(cgroup_root.glob("stratabox-*")) if cgroup_root.is_dir() else set()

    sigkill_root = Path(f"/var/tmp/stratabox-sigkill-e2e-{uuid.uuid4().hex[:12]}")
    tmp_wd = sigkill_root / "work_dir"
    ready_file = sigkill_root / "cluster.ready.json"
    tmp_wd.mkdir(parents=True, exist_ok=True)

    cluster_proc: subprocess.Popen[bytes] | None = None
    spawned_cgroups: set[Path] = set()
    try:
        log_path = sigkill_root / "sigkill_cluster.log"
        with open(log_path, "wb") as log_f:
            cluster_proc = subprocess.Popen(
                [
                    str(cluster_harness.daemon_bin),
                    "cluster",
                    "--listen",
                    "127.0.0.1:0",
                    "--edges",
                    "2",
                    "--work-dir",
                    str(tmp_wd),
                    "--agent-bin",
                    str(cluster_harness.agent_bin),
                    "--ready-file",
                    str(ready_file),
                ],
                stdout=log_f,
                stderr=subprocess.STDOUT,
            )

        manifest = wait_ready_json(ready_file, cluster_proc, timeout_s=45.0)
        if cgroup_root.is_dir():
            spawned_cgroups = set(cgroup_root.glob("stratabox-*")) - cgroups_before

        async def _populate_before_sigkill() -> None:
            async with StrataBoxClient(
                endpoint=manifest["endpoint"],
                token=manifest["root_token"],
            ) as sig_client:
                grp = await sig_client.run_container_group(
                    StrataBoxContainerRunArgs(memory_limit_mb=256, cpu_cores_limit=1),
                    count=3,
                )
                assert isinstance(grp, SandboxGroup) and len(grp) == 3
                outs = await asyncio.gather(
                    *[
                        s.run_shell("echo LIVE_BEFORE_SIGKILL > /workspace/dirty.txt && cat /workspace/dirty.txt")
                        for s in grp
                    ]
                )
                assert all(o.ok and o.stdout.strip() == "LIVE_BEFORE_SIGKILL" for o in outs)

        asyncio.run(_populate_before_sigkill())
        if cgroup_root.is_dir():
            spawned_cgroups |= set(cgroup_root.glob("stratabox-*")) - cgroups_before

        os.kill(cluster_proc.pid, signal.SIGKILL)
        cluster_proc.wait(timeout=15.0)

        mounts_after = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore")
        assert str(tmp_wd) not in mounts_after, f"orphan mount leaked under {tmp_wd} after SIGKILL"
        cache_file = Path(f"/var/tmp/stratabox-bootstrap-base-cache-{cluster_proc.pid}.erofs")
        assert not cache_file.exists(), f"leaked bootstrap cache {cache_file}"

        shutil.rmtree(tmp_wd)
        assert not tmp_wd.exists()
    finally:
        if cluster_proc is not None and cluster_proc.poll() is None:
            os.kill(cluster_proc.pid, signal.SIGKILL)
            cluster_proc.wait(timeout=5.0)
        cleanup_orphan_stratabox_cgroups(spawned_cgroups)
        shutil.rmtree(sigkill_root, ignore_errors=True)

    async def _run_pause_metrics_and_group_503_burst() -> None:
        stratabox_parts = parse_sandbox_id("stratabox-edge-01-ctr-0123456789abcdef0123456789abcdef")
        assert stratabox_parts.edge_id == "edge-01"
        assert extract_edge_id("stratabox-edge-02-uvm-abcdef0123456789") == "edge-02"

        async with StrataBoxClient(
            endpoint=cluster_harness.endpoint,
            token=cluster_harness.root_token,
            max_retries=5,
            retry_base_delay=0.05,
            retry_max_delay=1.0,
        ) as client:
            grp_args = StrataBoxContainerRunArgs(
                memory_limit_mb=512,
                cpu_cores_limit=1,
                task_id="e2e-rl-pause-metrics",
            )
            async with await client.run_container_group(grp_args, count=4) as group:
                assert len(group) == 4

                await asyncio.gather(
                    *[
                        sbx.run_shell(
                            "cat /etc/passwd > /dev/null && "
                            "python3 -c 'x = bytearray(16*1024*1024); assert len(x) == 16777216'"
                        )
                        for sbx in group
                    ]
                )
                await asyncio.gather(
                    *[
                        sbx.run_shell(
                            "cat /etc/hosts > /dev/null && "
                            "python3 -c 'import time\n"
                            "x = bytearray(16*1024*1024)\n"
                            "x[::4096] = b\"R\" * (len(x) // 4096)\n"
                            "open(\"/tmp/alloc_ready\", \"w\").write(str(len(x)))\n"
                            "time.sleep(60)'",
                            background=True,
                        )
                        for sbx in group
                    ]
                )
                for sbx in group:
                    for _ in range(50):
                        chk = await sbx.run_shell("cat /tmp/alloc_ready 2>/dev/null || true")
                        if chk.stdout.strip() == "16777216":
                            break
                        await asyncio.sleep(0.03)
                    else:
                        raise AssertionError(f"container {sbx.id} did not finish 16 MiB touch")

                pause_results = await group.pause_all()
                assert len(pause_results) == 4
                for res in pause_results:
                    assert res.state == SandboxState.PAUSED
                    assert res.reclaimed_bytes == res.cgroup_reclaimed_bytes
                    assert 0 <= res.reclaimed_bytes < 64 * 1024 * 1024, (
                        f"expected per-container reclaimed_bytes < 64 MiB, got {res.reclaimed_bytes}"
                    )
                    assert res.advised_vma_bytes > res.cgroup_reclaimed_bytes, (
                        f"expected advised_vma_bytes ({res.advised_vma_bytes}) > "
                        f"cgroup_reclaimed_bytes ({res.cgroup_reclaimed_bytes})"
                    )

                resumed_results = await group.resume_all()
                assert len(resumed_results) == 4
                assert all(r.state == SandboxState.RUNNING for r in resumed_results)

            assert all(s.state == SandboxState.STOPPED for s in group)

            occupant = await client.run_container(
                StrataBoxContainerRunArgs(
                    memory_limit_mb=256,
                    cpu_cores_limit=1,
                    hardware_tags=["tight-only"],
                )
            )
            assert occupant.edge_id == "edge-tight"

            async def _release_occupant_shortly() -> None:
                await asyncio.sleep(0.12)
                await occupant.stop()

            rel_task = asyncio.create_task(_release_occupant_shortly())
            try:
                async with await client.run_container_group(
                    StrataBoxContainerRunArgs(
                        memory_limit_mb=256,
                        cpu_cores_limit=1,
                        hardware_tags=["tight-only"],
                    ),
                    count=1,
                ) as recovered_tight:
                    assert len(recovered_tight) == 1
                    assert recovered_tight[0].edge_id == "edge-tight"
                    chk = await recovered_tight[0].run_shell("echo RECOVERED_FROM_503")
                    assert chk.ok and chk.stdout.strip() == "RECOVERED_FROM_503"
            finally:
                await rel_task

            async with stale_control_with_full_tight_edge(cluster_harness, "rl_group_503") as stale_ep:
                async with StrataBoxClient(
                    endpoint=stale_ep,
                    token=cluster_harness.root_token,
                    max_retries=4,
                    retry_base_delay=0.04,
                ) as burst_client:
                    burst_specs = [
                        StrataBoxContainerRunArgs(
                            memory_limit_mb=256,
                            cpu_cores_limit=1,
                            task_id=f"rl-burst-{idx}",
                        )
                        for idx in range(8)
                    ]
                    async with await burst_client.run_container_group(
                        burst_specs, concurrency=8
                    ) as burst_group:
                        assert len(burst_group) == 8
                        assert [s.info.task_id for s in burst_group] == [
                            f"rl-burst-{idx}" for idx in range(8)
                        ]
                        placed = {s.edge_id for s in burst_group}
                        assert "edge-tight" not in placed
                        assert placed.issubset({"edge-01", "edge-02"})
                        assert any(s.info.placement_retries >= 1 for s in burst_group)

    asyncio.run(_run_pause_metrics_and_group_503_burst())
