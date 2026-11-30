//! Integration tests for containerized `FnCallPool` warm Python dispatch, PID/FS/net/LSM
//! isolation, NVIDIA GPU and MIG slice allocation, `spawn_blocking` spawner thread survival,
//! and broken slot self-healing.

mod common;

use common::{locate_test_responder_bin, TestRuntimeGuard};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::models::{FnCallInvokeRequest, GpuMode};
use stratabox_sandbox::{
    parse_nvidia_smi_list_output, probe_nvidia_gpu_inventory, GpuDeviceAllocator,
    GpuHardwareInventory, LinuxSandboxRuntime, SandboxRuntime, SandboxRuntimeConfig,
    STRATABOX_APPARMOR_PROFILE_NAME,
};
use tokio::net::TcpListener;
use uuid::Uuid;

struct FileCleanupGuard(PathBuf);

impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn containerized_fncall_warm_python_sub5ms_and_full_pid_fs_net_isolation() {
    let guard = TestRuntimeGuard::new_sec(false);
    let warmed = guard.runtime.prewarm_fncall_python().await.unwrap();
    assert_eq!(warmed, 2);

    // Stage a marker file in host `/root` and bind a TCP listener on host `127.0.0.1`
    // to verify `FnCall` containers cannot access host `/root` or host loopback.
    let host_root_marker = PathBuf::from(format!(
        "/root/.stratabox_fncall_host_marker_{}",
        Uuid::new_v4().simple()
    ));
    fs::write(&host_root_marker, b"HOST_ROOT_SECRET").unwrap();
    let _marker_guard = FileCleanupGuard(host_root_marker.clone());
    let marker_str = host_root_marker.to_string_lossy().to_string();

    let host_lo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_lo_port = host_lo_listener.local_addr().unwrap().port();

    // Measure warm Python round-trip dispatch latency (`< 5 ms`).
    let mut best_warm = Duration::from_secs(99);
    for i in 0..6 {
        let t0 = Instant::now();
        let resp = guard
            .runtime
            .invoke_fncall(&FnCallInvokeRequest {
                language: "python".into(),
                code: format!("print(21 * 2 + {i})"),
                files: BTreeMap::new(),
                files_b64: BTreeMap::new(),
                compile_cmd: None,
                run_cmd: None,
                stdin: None,
                use_warm_python: true,
                gpu_mode: GpuMode::None,
                timeout_ms: 5_000,
                max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
                project_id: None,
                task_id: None,
                env: BTreeMap::new(),
                return_workspace_files: false,
            })
            .await
            .unwrap();
        let dt = t0.elapsed();
        assert_eq!(resp.exit_code, 0, "stderr: {}", resp.stderr);
        assert_eq!(resp.stdout.trim(), (42 + i).to_string());
        assert!(resp.warm_hit, "expected warm_hit == true");
        if dt < best_warm {
            best_warm = dt;
        }
    }
    assert!(
        best_warm < Duration::from_millis(5),
        "expected containerized warm Python dispatch < 5ms, fastest was {best_warm:?}"
    );

    // Verify PID, mount/FS, network, AppArmor, Landlock, and Seccomp isolation inside
    // the persistent warm Python worker.
    let py_audit = format!(
        r#"
import os, socket, errno, ctypes

# (a) PID namespace isolation: only PID 1 (slot init) and warm python exist
pids = [int(x) for x in os.listdir("/proc") if x.isdigit()]
assert os.getpid() < 64, f"unexpected host pid {{os.getpid()}}"
assert len(pids) <= 5, f"host PIDs leaked into FnCall /proc: {{pids}}"
if os.path.exists("/proc/1/comm"):
    comm1 = open("/proc/1/comm").read().strip()
    assert "systemd" not in comm1, f"host systemd visible as PID 1: {{comm1}}"

# (b) Filesystem isolation: /etc/shadow, host /root marker, and host /opt/stratabox must not exist
assert not os.path.exists("/etc/shadow"), "/etc/shadow leaked into FnCall container"
assert not os.path.exists({marker_str:?}), "host /root marker leaked into FnCall container"
assert not os.path.exists("/opt/stratabox"), "host /opt/stratabox leaked into FnCall container"
assert os.getcwd() == "/workspace", f"unexpected cwd={{os.getcwd()}}"

# Masked /proc/kpagecgroup and /proc/kallsyms read 0 bytes
assert len(open("/proc/kpagecgroup", "rb").read()) == 0
assert len(open("/proc/kallsyms", "rb").read()) == 0

# System /usr and /etc are read-only via both VFS ro-bind and Landlock ABI v8
for ro_target in ("/usr/pwn.txt", "/etc/pwn.txt"):
    try:
        open(ro_target, "w").write("x")
        raise AssertionError(f"write to {{ro_target}} succeeded")
    except OSError as e:
        assert e.errno in (errno.EROFS, errno.EACCES, errno.EPERM), (ro_target, e)

# Scratch /workspace and /tmp are writable
open("/workspace/scratch.txt", "w").write("ok")
open("/tmp/tmp_scratch.txt", "w").write("ok")

# (c) Network isolation: isolated netns (only `lo`), cannot reach host 127.0.0.1:{host_lo_port},
#     and non-loopback connect4 is blocked by cgroup v2 eBPF with EPERM
ifaces = sorted(os.listdir("/sys/class/net")) if os.path.exists("/sys/class/net") else ["lo"]
s_lo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_lo.settimeout(0.5)
try:
    s_lo.connect(("127.0.0.1", {host_lo_port}))
    raise AssertionError("connected to host loopback listener from FnCall netns")
except OSError:
    pass
finally:
    s_lo.close()

s_ext = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s_ext.setblocking(False)
try:
    s_ext.connect(("10.254.254.1", 443))
    raise AssertionError("non-loopback connect succeeded in FnCall")
except OSError as e:
    assert e.errno == errno.EPERM, f"expected EPERM from FnCall cgroup eBPF, got {{e}}"
finally:
    s_ext.close()

# (d) AppArmor (`stratabox-sandbox`) and Seccomp (`Seccomp: 2`, `NoNewPrivs: 1`)
aa = open("/proc/self/attr/apparmor/current").read().strip()
assert aa.startswith("{STRATABOX_APPARMOR_PROFILE_NAME}"), f"unexpected AppArmor label: {{aa}}"

status_map = dict(
    line.split(":", 1) for line in open("/proc/self/status").read().splitlines() if ":" in line
)
assert status_map["NoNewPrivs"].strip() == "1"
assert status_map["Seccomp"].strip() == "2"

libc = ctypes.CDLL("libc.so.6", use_errno=True)
ctypes.set_errno(0)
rc = libc.syscall(ctypes.c_long(272), ctypes.c_long(0x00020000)) # SYS_unshare(CLONE_NEWNS)
assert rc == -1 and ctypes.get_errno() == errno.EPERM

print("WARM_PY_ISOLATION_VERIFIED:" + aa)
"#
    );

    let py_iso = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: py_audit,
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5_000,
            max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert_eq!(py_iso.exit_code, 0, "stderr: {}", py_iso.stderr);
    assert!(py_iso.warm_hit);
    assert!(py_iso
        .stdout
        .contains("WARM_PY_ISOLATION_VERIFIED:stratabox-sandbox"));

    // Verify compiled C (`use_warm_python = false`) runs inside the isolated container
    // and sees `/tmp` and `/workspace` scrubbed from the previous invocation.
    let c_code = format!(
        r#"
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

int main(void) {{
    if (access("/etc/shadow", F_OK) == 0) {{ printf("FAIL_SHADOW\n"); return 1; }}
    if (access({marker_str:?}, F_OK) == 0) {{ printf("FAIL_ROOT_MARKER\n"); return 1; }}
    if (access("/tmp/tmp_scratch.txt", F_OK) == 0) {{ printf("FAIL_TMP_LEAK\n"); return 1; }}
    FILE *aa = fopen("/proc/self/attr/apparmor/current", "r");
    char buf[128] = {{0}};
    if (aa) {{ fgets(buf, sizeof(buf), aa); fclose(aa); }}
    printf("C_CONTAINER_OK pid=%d aa=%s", (int)getpid(), buf);
    return 0;
}}
"#
    );
    let c_iso = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "c".into(),
            code: c_code,
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: false,
            gpu_mode: GpuMode::None,
            timeout_ms: 10_000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert_eq!(c_iso.exit_code, 0, "stderr: {}", c_iso.stderr);
    assert!(
        c_iso.stdout.contains("C_CONTAINER_OK") && c_iso.stdout.contains("stratabox-sandbox"),
        "unexpected C output: {}",
        c_iso.stdout
    );
    drop(host_lo_listener);
}

#[tokio::test]
async fn fncall_gpu_hardware_discovery_and_exclusive_mig_pool_concurrency() {
    let guard = TestRuntimeGuard::new_sec(false);
    let host_inv = probe_nvidia_gpu_inventory();
    assert_eq!(
        guard.runtime.fncall_pool().gpu_inventory().hardware_present,
        host_inv.hardware_present
    );

    // Verify `FnCall` reports actual hardware detection status rather than fake `"MIG-0"` strings.
    let env_probe = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "import os, json\nprint(json.dumps({\n 'cuda': os.environ.get('CUDA_VISIBLE_DEVICES'),\n 'det': os.environ.get('STRATABOX_GPU_HARDWARE_DETECTED'),\n 'mode': os.environ.get('STRATABOX_GPU_ALLOCATION_MODE'),\n}))".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::ExclusiveMig,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert_eq!(env_probe.exit_code, 0, "stderr: {}", env_probe.stderr);
    let parsed_env: serde_json::Value = serde_json::from_str(env_probe.stdout.trim()).unwrap();
    if !host_inv.hardware_present {
        assert_eq!(parsed_env["cuda"], "");
        assert_eq!(parsed_env["det"], "0");
        assert_eq!(parsed_env["mode"], "fallback-no-hardware");
    } else {
        assert_eq!(parsed_env["det"], "1");
        assert_ne!(parsed_env["cuda"], "MIG-0");
    }

    // Verify `nvidia-smi -L` parser and per-instance MIG UUID checkout pool concurrency.
    let sample_smi = "\
GPU 0: NVIDIA A100-SXM4-80GB (UUID: GPU-11111111-2222-3333-4444-555555555555)\n\
  MIG 1g.10gb     Device  0: (UUID: MIG-aaaaaaaa-bbbb-cccc-dddd-111111111111)\n\
  MIG 1g.10gb     Device  1: (UUID: MIG-aaaaaaaa-bbbb-cccc-dddd-222222222222)\n";
    let (gpus, migs) = parse_nvidia_smi_list_output(sample_smi);
    assert_eq!(gpus.len(), 1);
    assert_eq!(gpus[0].uuid, "GPU-11111111-2222-3333-4444-555555555555");
    assert_eq!(migs.len(), 2);

    let allocator = Arc::new(GpuDeviceAllocator::from_inventory(GpuHardwareInventory {
        hardware_present: true,
        gpus,
        mig_instances: migs,
        device_nodes: Vec::new(),
    }));

    let lease1 = allocator.acquire(GpuMode::ExclusiveMig).await.unwrap();
    let lease2 = allocator.acquire(GpuMode::ExclusiveMig).await.unwrap();
    assert!(lease1.hardware_detected && lease2.hardware_detected);
    assert_eq!(lease1.allocation_mode, "exclusive-mig");
    let mut pair = BTreeSet::new();
    pair.insert(lease1.cuda_visible_devices.clone());
    pair.insert(lease2.cuda_visible_devices.clone());
    assert_eq!(
        pair,
        BTreeSet::from([
            "MIG-aaaaaaaa-bbbb-cccc-dddd-111111111111".to_string(),
            "MIG-aaaaaaaa-bbbb-cccc-dddd-222222222222".to_string(),
        ])
    );

    // A third concurrent `ExclusiveMig` request blocks until one MIG slice is released.
    let alloc_clone = Arc::clone(&allocator);
    let waiter = tokio::spawn(async move {
        alloc_clone
            .acquire(GpuMode::ExclusiveMig)
            .await
            .unwrap()
            .cuda_visible_devices
            .clone()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !waiter.is_finished(),
        "3rd ExclusiveMig lease should wait while both MIG slices are busy"
    );

    let released_uuid = lease1.cuda_visible_devices.clone();
    drop(lease1);
    let third_uuid = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(third_uuid, released_uuid);
    drop(lease2);
}

#[test]
fn fncall_runtime_init_in_spawn_blocking_survives_thread_reap_and_heals_broken_slot() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_keep_alive(Duration::from_millis(100))
        .enable_all()
        .build()
        .expect("build short-keepalive tokio runtime");

    rt.block_on(async {
        let _temp_dir = tempfile::tempdir().expect("tempdir");
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-pdeathsig-e2e-{}",
            Uuid::new_v4().simple()
        ));
        let responder = locate_test_responder_bin();
        let cg_clone = cgroup_parent.clone();

        // Construct `LinuxSandboxRuntime::new` inside a short-lived `spawn_blocking` thread
        // whose OS TID exits after keep-alive expiration.
        let init_res = tokio::task::spawn_blocking(move || {
            let caller_tid = unsafe { libc::syscall(libc::SYS_gettid) as u64 };
            let cfg = SandboxRuntimeConfig {
                edge_id: "edge-pdeathsig-e2e".into(),
                agent_binary_path: Some(responder),
                cgroup_parent: cg_clone,
                default_pids_max: 256,
                shm_size_mb: 32,
                enable_container_veth: false,
                fncall_pool_size: 2,
                warm_python_workers: 1,
                ..Default::default()
            };
            LinuxSandboxRuntime::new(cfg).map(|r| (caller_tid, r))
        })
        .await
        .expect("join spawn_blocking");

        let (blocking_tid, runtime) = match init_res {
            Ok(pair) => pair,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("Read-only file system")
                    || msg.contains("Operation not permitted")
                    || msg.contains("Permission denied")
                    || msg.contains("Function not implemented")
                {
                    eprintln!(
                        "skipping privileged container SYS_clone/cgroup check in restricted sandbox: {msg}"
                    );
                    return;
                }
                panic!("unexpected LinuxSandboxRuntime::new failure: {e}");
            }
        };

        let spawner_tid = runtime.fncall_pool().spawner_tid();
        let initial_pids = runtime.fncall_pool().idle_slot_pids();
        assert_eq!(initial_pids.len(), 2);
        assert_ne!(spawner_tid, blocking_tid);

        let warmed = runtime.prewarm_fncall_python().await.expect("prewarm python");
        assert_eq!(warmed, 1);

        // Wait until Tokio reaps the transient `spawn_blocking` creator thread.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while PathBuf::from(format!("/proc/self/task/{blocking_tid}")).exists()
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !PathBuf::from(format!("/proc/self/task/{blocking_tid}")).exists(),
            "expected transient spawn_blocking thread {blocking_tid} to exit"
        );
        assert!(
            PathBuf::from(format!("/proc/self/task/{spawner_tid}")).exists(),
            "expected pool-owned spawner thread {spawner_tid} to remain alive"
        );

        for i in 0..3 {
            let bash_resp = runtime
                .invoke_fncall(&FnCallInvokeRequest {
                    language: "bash".into(),
                    code: format!("echo E2E_BASH_OK_{i}"),
                    files: BTreeMap::new(),
                    files_b64: BTreeMap::new(),
                    compile_cmd: None,
                    run_cmd: None,
                    stdin: None,
                    use_warm_python: false,
                    gpu_mode: GpuMode::None,
                    timeout_ms: 5_000,
                    max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
                    project_id: None,
                    task_id: None,
                    env: BTreeMap::new(),
                    return_workspace_files: false,
                })
                .await
                .expect("bash FnCall after spawn_blocking thread exit");
            assert_eq!(bash_resp.exit_code, 0, "stderr: {}", bash_resp.stderr);
            assert_eq!(bash_resp.stdout.trim(), format!("E2E_BASH_OK_{i}"));
        }

        let py_resp = runtime
            .invoke_fncall(&FnCallInvokeRequest {
                language: "python".into(),
                code: "print('E2E_PY_OK')".into(),
                files: BTreeMap::new(),
                files_b64: BTreeMap::new(),
                compile_cmd: None,
                run_cmd: None,
                stdin: None,
                use_warm_python: true,
                gpu_mode: GpuMode::None,
                timeout_ms: 5_000,
                max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
                project_id: None,
                task_id: None,
                env: BTreeMap::new(),
                return_workspace_files: false,
            })
            .await
            .expect("python FnCall after spawn_blocking thread exit");
        assert_eq!(py_resp.exit_code, 0, "stderr: {}", py_resp.stderr);
        assert_eq!(py_resp.stdout.trim(), "E2E_PY_OK");

        // Kill warm container slot PID-1 processes (`SIGKILL`) and verify a `bash` invocation
        // rebuilds the broken slot, re-stages files, and succeeds on retry.
        for pid in runtime.fncall_pool().idle_slot_pids() {
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut files = BTreeMap::new();
        files.insert("cfg/hello.txt".into(), "HEALED_CONTAINER_TEXT".into());
        let mut files_b64 = BTreeMap::new();
        files_b64.insert("cfg/raw.bin".into(), B64.encode(b"HEALED_CONTAINER_B64"));

        let healed_resp = runtime
            .invoke_fncall(&FnCallInvokeRequest {
                language: "bash".into(),
                code: "set -eu\nprintf '%s+%s' \"$(cat cfg/hello.txt)\" \"$(cat cfg/raw.bin)\" > healed.out\ncat healed.out\n".into(),
                files,
                files_b64,
                compile_cmd: None,
                run_cmd: None,
                stdin: None,
                use_warm_python: false,
                gpu_mode: GpuMode::None,
                timeout_ms: 5_000,
                max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
                project_id: None,
                task_id: None,
                env: BTreeMap::new(),
                return_workspace_files: true,
            })
            .await
            .expect("broken container slot must self-heal on bash FnCall");
        assert_eq!(healed_resp.exit_code, 0, "stderr: {}", healed_resp.stderr);
        assert_eq!(
            healed_resp.stdout,
            "HEALED_CONTAINER_TEXT+HEALED_CONTAINER_B64"
        );
        assert_eq!(
            B64.decode(&healed_resp.output_files_b64["healed.out"])
                .unwrap(),
            b"HEALED_CONTAINER_TEXT+HEALED_CONTAINER_B64"
        );

        runtime.shutdown_blocking_cleanup();
        assert!(
            !PathBuf::from(format!("/proc/self/task/{spawner_tid}")).exists(),
            "spawner thread {spawner_tid} must exit on runtime shutdown"
        );
        let _ = fs::remove_dir(&cgroup_parent);
    });
}
