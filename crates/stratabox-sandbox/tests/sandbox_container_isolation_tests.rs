//! Container namespace isolation (`pivot_root`, masked `/proc` and `/sys`, hidden `aether`
//! control socket, protected `/.stratabox/bin` shells), Linux capability / `NoNewPrivs` /
//! seccomp-BPF (`XFS_IOC_SWAPEXT`, `pidfd_getfd`, `mount`, `bpf`) enforcement, and cgroup v2
//! `pids.max` fork-bomb containment tests.

mod common;

use common::{rpc_exec, TestRuntimeGuard};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, FileReadRequest, FileWriteRequest,
};
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse, FileOpRequest,
    FileOpResponse,
};
use stratabox_sandbox::{SandboxRuntime, SandboxSpawnSpec};

#[tokio::test]
async fn container_isolation_pivot_root_masked_proc_hidden_socket_and_bash_tampering() {
    let guard = TestRuntimeGuard::new(256, false);
    let id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs, runtime_dir) = guard.prepare_bare_rootfs(&id);

    // Stage a writable `/bin` inside `merged_dir` so untrusted code inside the sandbox
    // can overwrite `/bin/bash` while `/.stratabox/bin/{stratabox-agent,bash,sh}` stays read-only.
    let merged_bin = rootfs.merged_dir.join("bin");
    fs::create_dir_all(&merged_bin).unwrap();
    fs::write(merged_bin.join("bash"), b"#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
    fs::set_permissions(merged_bin.join("bash"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("/usr/bin/busybox", merged_bin.join("sh")).unwrap();
    for applet in [
        "cat", "ls", "grep", "find", "id", "hostname", "uname", "head", "wc", "chmod",
    ] {
        let _ = std::os::unix::fs::symlink("/usr/bin/busybox", merged_bin.join(applet));
    }

    // Place a marker in `host_runtime_dir` on the host to verify `pivot_root` hides it.
    fs::write(runtime_dir.join("host_secret.txt"), b"TOP_SECRET_ANSWER").unwrap();

    let spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: runtime_dir.clone(),
            },
            &rootfs,
        )
        .await
        .expect("spawn container");

    let ep = &spawned.aether_endpoint;

    // Verify UTS hostname, PID namespace isolation, and `pivot_root` detaching host FS.
    let check = rpc_exec(
        &guard.runtime,
        &id,
        ep,
        "hostname; ls -d /opt/stratabox 2>/dev/null || echo NO_HOST_OPT; cat /proc/1/comm 2>/dev/null || echo PID1_OK",
    )
    .await;
    assert_eq!(check.exit_code, 0, "stderr: {}", check.stderr);
    assert!(
        check.stdout.contains("NO_HOST_OPT"),
        "host /opt/stratabox leaked: {}",
        check.stdout
    );
    assert!(
        !check.stdout.contains("systemd"),
        "host PID 1 leaked into sandbox PIDns: {}",
        check.stdout
    );

    // Verify no `aether` sockets or logs appear inside the sandbox FS or `/proc/net/unix`.
    let sock_scan = rpc_exec(
        &guard.runtime,
        &id,
        ep,
        "find / -maxdepth 3 -name '*aether*' -o -name '*host_secret*' 2>/dev/null; grep -i aether /proc/net/unix || echo CLEAN_UNIX_TABLE",
    )
    .await;
    assert_eq!(sock_scan.exit_code, 0);
    assert!(
        !sock_scan.stdout.contains("aether.sock")
            && !sock_scan.stdout.contains("aether.log")
            && !sock_scan.stdout.contains("host_secret"),
        "platform socket/log leaked inside sandbox: {}",
        sock_scan.stdout
    );
    assert!(sock_scan.stdout.contains("CLEAN_UNIX_TABLE"));

    // Verify hazardous `/proc` and `/sys` paths are masked.
    let mask_check = rpc_exec(
        &guard.runtime,
        &id,
        ep,
        "wc -c < /proc/kpagecgroup && wc -c < /proc/kcore && wc -c < /proc/kallsyms && \
         (echo c > /proc/sysrq-trigger 2>/dev/null && echo SYSRQ_WRITABLE || echo SYSRQ_BLOCKED) && \
         ls -A /sys/firmware | wc -l",
    )
    .await;
    assert_eq!(mask_check.exit_code, 0, "stderr: {}", mask_check.stderr);
    let lines: Vec<&str> = mask_check.stdout.lines().map(str::trim).collect();
    assert_eq!(lines, vec!["0", "0", "0", "SYSRQ_BLOCKED", "0"]);

    // Replace `/bin/bash` and verify `/.stratabox/bin/{stratabox-agent,bash,sh}` remain read-only.
    let tamper = rpc_exec(
        &guard.runtime,
        &id,
        ep,
        "rm -f /bin/bash && printf '#!/bin/sh\\necho HIJACKED_BASH\\nexit 99\\n' > /bin/bash && chmod +x /bin/bash && \
         (echo pwn > /.stratabox/bin/stratabox-agent 2>/dev/null && echo AGENT_WRITABLE || echo AGENT_READONLY) && \
         (echo pwn > /.stratabox/bin/bash 2>/dev/null && echo BASH_WRITABLE || echo BASH_READONLY) && \
         (echo pwn > /.stratabox/bin/sh 2>/dev/null && echo SH_WRITABLE || echo SH_READONLY)",
    )
    .await;
    assert_eq!(tamper.exit_code, 0, "stderr: {}", tamper.stderr);
    assert!(tamper.stdout.contains("AGENT_READONLY"));
    assert!(tamper.stdout.contains("BASH_READONLY"));
    assert!(tamper.stdout.contains("SH_READONLY"));

    // Subsequent `Exec` runs the protected shell rather than the replaced `/bin/bash`.
    let post_tamper_exec = rpc_exec(&guard.runtime, &id, ep, "echo PROTECTED_SHELL_OK").await;
    assert_eq!(post_tamper_exec.exit_code, 0);
    assert_eq!(post_tamper_exec.stdout.trim(), "PROTECTED_SHELL_OK");

    // Verify `aether` `FileOp` channel stays functional.
    let mut stream = guard.runtime.connect_aether(&id, ep).await.unwrap();
    write_rpc_request(
        &mut stream,
        2,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Write(FileWriteRequest::from_bytes("/workspace/ok.txt", b"safe")),
        },
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut stream).await.unwrap().unwrap();

    write_rpc_request(
        &mut stream,
        3,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: "/workspace/ok.txt".into(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await
    .unwrap();
    match read_rpc_response(&mut stream)
        .await
        .unwrap()
        .unwrap()
        .response
    {
        AetherRpcResponse::FileOp(FileOpResponse::Read(r)) => {
            assert_eq!(r.decode_bytes().unwrap(), b"safe");
        }
        other => panic!("unexpected {other:?}"),
    }
    drop(stream);

    guard.runtime.stop(&id).await.unwrap();
    assert!(!guard.runtime.is_alive(&id).await.unwrap());
    assert!(!guard.cgroup_parent.join(id.as_str()).exists());
}

#[tokio::test]
async fn container_capabilities_no_new_privs_and_seccomp_xfs_ioc_swapext_eperm() {
    let guard = TestRuntimeGuard::new(256, false);
    let id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs, runtime_dir) = guard.prepare_bare_rootfs(&id);

    let spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: runtime_dir,
            },
            &rootfs,
        )
        .await
        .expect("spawn container");

    // Invoke raw syscalls inside the container via `libc.so.6` to verify dropped capabilities,
    // `NoNewPrivs == 1`, `Seccomp == 2`, `XFS_IOC_SWAPEXT` blocking, benign `FIONREAD`, and
    // denied mount/bpf/pidfd_getfd syscalls.
    let py_probe = r#"python3 - <<'PY'
import ctypes, os, errno, stat

status = {}
with open("/proc/self/status") as f:
    for line in f:
        if ":" in line:
            k, v = line.split(":", 1)
            status[k.strip()] = v.strip()

assert status["NoNewPrivs"] == "1", f"NoNewPrivs={status.get('NoNewPrivs')}"
assert status["Seccomp"] == "2", f"Seccomp={status.get('Seccomp')}"

cap_eff = int(status["CapEff"], 16)
cap_bnd = int(status["CapBnd"], 16)
for cap_bit in (12, 16, 17, 19, 21, 22, 25, 27, 30, 32, 33, 37, 38, 39):
    assert (cap_eff & (1 << cap_bit)) == 0, f"cap {cap_bit} still in CapEff"
    assert (cap_bnd & (1 << cap_bit)) == 0, f"cap {cap_bit} still in CapBnd"

for path, mode, dev in (
    ("/dev/probe_host_blk", 0o600 | stat.S_IFBLK, os.makedev(259, 3)),
    ("/dev/probe_host_chr", 0o600 | stat.S_IFCHR, os.makedev(1, 3)),
):
    try:
        os.mknod(path, mode, dev)
        raise AssertionError(f"mknod({path}) unexpectedly succeeded")
    except OSError as e:
        assert e.errno == errno.EPERM, f"expected EPERM on mknod({path}), got {e}"

os.mkfifo("/tmp/benign_fifo")
os.unlink("/tmp/benign_fifo")

libc = ctypes.CDLL("libc.so.6", use_errno=True)
syscall = libc.syscall
syscall.restype = ctypes.c_long

SYS_ioctl = 16
SYS_pivot_root = 155
SYS_mount = 165
SYS_umount2 = 166
SYS_swapon = 167
SYS_reboot = 169
SYS_unshare = 272
SYS_process_vm_readv = 310
SYS_process_vm_writev = 311
SYS_bpf = 321
SYS_fsopen = 430
SYS_pidfd_open = 434
SYS_pidfd_getfd = 438

fd = os.open("/tmp", os.O_RDONLY)

ctypes.set_errno(0)
rc = syscall(
    ctypes.c_long(SYS_ioctl),
    ctypes.c_long(fd),
    ctypes.c_ulong(0x586d),
    ctypes.c_ulong(0),
)
assert rc == -1 and ctypes.get_errno() == errno.EPERM, (rc, ctypes.get_errno())

ctypes.set_errno(0)
rc2 = syscall(
    ctypes.c_long(SYS_ioctl),
    ctypes.c_long(fd),
    ctypes.c_ulong(0xc0c0586d),
    ctypes.c_ulong(0),
)
assert rc2 == -1 and ctypes.get_errno() == errno.EPERM, (rc2, ctypes.get_errno())
os.close(fd)

r_fd, w_fd = os.pipe()
os.write(w_fd, b"abc")
avail = ctypes.c_int(0)
rc_ok = syscall(
    ctypes.c_long(SYS_ioctl),
    ctypes.c_long(r_fd),
    ctypes.c_ulong(0x541b),
    ctypes.byref(avail),
)
assert rc_ok == 0 and avail.value == 3, (rc_ok, avail.value)
os.close(r_fd); os.close(w_fd)

for nr in (
    SYS_mount,
    SYS_umount2,
    SYS_pivot_root,
    SYS_swapon,
    SYS_reboot,
    SYS_bpf,
    SYS_unshare,
    SYS_fsopen,
    SYS_pidfd_getfd,
    SYS_process_vm_readv,
    SYS_process_vm_writev,
):
    ctypes.set_errno(0)
    r = syscall(ctypes.c_long(nr), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0))
    assert r == -1 and ctypes.get_errno() == errno.EPERM, f"nr={nr} r={r} errno={ctypes.get_errno()}"

pfd = syscall(ctypes.c_long(SYS_pidfd_open), ctypes.c_long(2), ctypes.c_ulong(0))
if pfd >= 0:
    ctypes.set_errno(0)
    stolen = syscall(ctypes.c_long(SYS_pidfd_getfd), ctypes.c_long(pfd), ctypes.c_long(3), ctypes.c_ulong(0))
    os.close(pfd)
    assert stolen == -1 and ctypes.get_errno() == errno.EPERM, (stolen, ctypes.get_errno())

print("SECCOMP_AND_CAPS_VERIFIED")
PY"#;

    let res = rpc_exec(&guard.runtime, &id, &spawned.aether_endpoint, py_probe).await;
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert!(res.stdout.contains("SECCOMP_AND_CAPS_VERIFIED"));

    guard.runtime.stop(&id).await.unwrap();
}

#[tokio::test]
async fn cgroup_pids_max_fork_bomb_containment_and_atomic_kill() {
    let guard = TestRuntimeGuard::new(24, false);

    let bomb_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let neighbor_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (bomb_rootfs, bomb_rt) = guard.prepare_bare_rootfs(&bomb_id);
    let (neighbor_rootfs, neighbor_rt) = guard.prepare_bare_rootfs(&neighbor_id);

    let bomb_sbx = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: bomb_id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: bomb_rt,
            },
            &bomb_rootfs,
        )
        .await
        .unwrap();

    let neighbor_sbx = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: neighbor_id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: neighbor_rt,
            },
            &neighbor_rootfs,
        )
        .await
        .unwrap();

    let cgroup_path = bomb_sbx.cgroup_path.as_ref().unwrap().clone();
    assert_eq!(
        fs::read_to_string(cgroup_path.join("pids.max"))
            .unwrap()
            .trim(),
        "24"
    );

    let fork_cmd = r#"python3 - <<'PY'
import os, time, errno
pids = []
blocked = False
for _ in range(200):
    try:
        pid = os.fork()
        if pid == 0:
            time.sleep(10)
            os._exit(0)
        pids.append(pid)
    except BlockingIOError:
        blocked = True
        break
    except OSError as e:
        if e.errno == errno.EAGAIN:
            blocked = True
            break
print(f"SPAWNED={len(pids)} BLOCKED={blocked}")
PY"#;

    let bomb_res = rpc_exec(
        &guard.runtime,
        &bomb_id,
        &bomb_sbx.aether_endpoint,
        fork_cmd,
    )
    .await;
    assert_eq!(bomb_res.exit_code, 0, "stderr: {}", bomb_res.stderr);
    assert!(
        bomb_res.stdout.contains("BLOCKED=True"),
        "expected fork bomb to hit EAGAIN at pids.max=24, got: {}",
        bomb_res.stdout
    );

    // Co-located neighbor sandbox remains responsive while fork-bomb children sleep.
    let neighbor_res = rpc_exec(
        &guard.runtime,
        &neighbor_id,
        &neighbor_sbx.aether_endpoint,
        "echo neighbor_healthy",
    )
    .await;
    assert_eq!(neighbor_res.stdout.trim(), "neighbor_healthy");

    guard.runtime.stop(&bomb_id).await.unwrap();
    assert!(
        !cgroup_path.exists(),
        "cgroup leaf must be removed after stop()"
    );

    guard.runtime.stop(&neighbor_id).await.unwrap();
}
