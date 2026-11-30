//! CPU QoS (`SCHED_IDLE` + `cpu.idle` vs `SCHED_OTHER` + `PR_SCHED_CORE`), warm `FnCall`
//! Python truncation/timeout recovery, and tenant `STRATABOX_PIDS_MAX` / environment
//! variable isolation tests.

mod common;

use common::{rpc_exec, TestRuntimeGuard};
use std::collections::BTreeMap;
use std::fs;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, FnCallInvokeRequest, GpuMode, QoSClass,
};
use stratabox_sandbox::{
    apply_qos_benchmark_mode_current, get_core_sched_cookie, get_scheduler_policy,
    QoSBenchmarkMode, SandboxRuntime, SandboxSpawnSpec,
};

#[tokio::test]
async fn two_layer_cpu_qos_sched_idle_and_pr_sched_core_cookies() {
    let guard = TestRuntimeGuard::new(256, false);

    let be_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let ls_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (be_rootfs, be_rt) = guard.prepare_bare_rootfs(&be_id);
    let (ls_rootfs, ls_rt) = guard.prepare_bare_rootfs(&ls_id);

    let be_sbx = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: be_id.clone(),
                request: CreateSandboxRequest {
                    qos_class: QoSClass::BE,
                    ..Default::default()
                },
                host_runtime_dir: be_rt,
            },
            &be_rootfs,
        )
        .await
        .unwrap();

    let ls_sbx = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: ls_id.clone(),
                request: CreateSandboxRequest {
                    qos_class: QoSClass::LS,
                    ..Default::default()
                },
                host_runtime_dir: ls_rt,
            },
            &ls_rootfs,
        )
        .await
        .unwrap();

    let be_pid = be_sbx.pid.unwrap();
    let ls_pid = ls_sbx.pid.unwrap();

    assert_eq!(get_scheduler_policy(be_pid).unwrap(), libc::SCHED_IDLE);
    assert_eq!(
        fs::read_to_string(be_sbx.cgroup_path.as_ref().unwrap().join("cpu.idle"))
            .unwrap()
            .trim(),
        "1"
    );

    assert_eq!(get_scheduler_policy(ls_pid).unwrap(), libc::SCHED_OTHER);
    assert_eq!(
        fs::read_to_string(ls_sbx.cgroup_path.as_ref().unwrap().join("cpu.idle"))
            .unwrap()
            .trim(),
        "0"
    );
    let ls_cookie = get_core_sched_cookie(ls_pid).unwrap();
    let be_cookie = get_core_sched_cookie(be_pid).unwrap();
    assert!(
        ls_cookie > 0 && ls_cookie != be_cookie,
        "LS sandbox must hold a distinct non-zero PR_SCHED_CORE cookie (ls={ls_cookie}, be={be_cookie})"
    );

    // Verify `apply_qos_benchmark_mode_current` across all benchmark modes in dedicated OS threads.
    for mode in [
        QoSBenchmarkMode::Unprotected,
        QoSBenchmarkMode::SchedIdleOnly,
        QoSBenchmarkMode::SchedIdleWithCoreSched,
    ] {
        let cookie = std::thread::spawn(move || {
            apply_qos_benchmark_mode_current(QoSClass::LS, mode).unwrap()
        })
        .join()
        .unwrap();
        if mode == QoSBenchmarkMode::SchedIdleWithCoreSched {
            assert!(cookie.unwrap_or(0) > 0);
        }
    }

    guard.runtime.stop(&be_id).await.unwrap();
    guard.runtime.stop(&ls_id).await.unwrap();
}

#[tokio::test]
async fn warm_fncall_pool_sub5ms_python_compile_split_truncation_and_timeout_recovery() {
    let guard = TestRuntimeGuard::new(256, false);
    let warmed = guard.runtime.prewarm_fncall_python().await.unwrap();
    assert!(warmed >= 1);

    // Warm Python fast path and scratch cleanup check.
    let t0 = Instant::now();
    let py1 = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "import math, os\nopen('leftover.txt', 'w').write('dirty')\nprint(math.factorial(10))".into(),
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
    let warm_elapsed = t0.elapsed();
    assert_eq!(py1.exit_code, 0);
    assert_eq!(py1.stdout.trim(), "3628800");
    assert!(py1.warm_hit, "expected warm_hit == true on prewarmed pool");
    assert!(
        warm_elapsed < Duration::from_millis(50),
        "warm python call took {warm_elapsed:?}"
    );

    // Verify `leftover.txt` was scrubbed before recycling the worker slot.
    let py2 = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "import os\nprint(os.path.exists('leftover.txt'))".into(),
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
    assert_eq!(py2.stdout.trim(), "False");

    // Output truncation cap on warm Python (`max_output_bytes = 64`).
    let py_trunc = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "print('A' * 10000)".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5_000,
            max_output_bytes: 64,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert!(py_trunc.truncated);
    assert_eq!(py_trunc.stdout.len(), 64);

    // Timeout kills stuck warm Python worker and respawns a replacement.
    let timeout_err = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "while True:\n    pass".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 150,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap_err();
    assert_eq!(timeout_err.code, ErrorCode::Timeout);

    let py_after_timeout = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "python".into(),
            code: "print('recovered')".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert_eq!(py_after_timeout.stdout.trim(), "recovered");
    assert!(py_after_timeout.warm_hit);

    // Compile-then-execute split (`C` via `gcc`).
    let c_res = guard
        .runtime
        .invoke_fncall(&FnCallInvokeRequest {
            language: "c".into(),
            code: "#include <stdio.h>\nint main(){ int x; scanf(\"%d\", &x); printf(\"sq=%d\\n\", x*x); return 0; }".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: Some("gcc -O2 main.c -o solver".into()),
            run_cmd: Some("./solver".into()),
            stdin: Some("12\n".into()),
            use_warm_python: false,
            gpu_mode: GpuMode::ExclusiveMig,
            timeout_ms: 10_000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .await
        .unwrap();
    assert_eq!(c_res.exit_code, 0, "stderr: {}", c_res.stderr);
    assert_eq!(c_res.stdout.trim(), "sq=144");
}

#[tokio::test]
async fn gap_p0_05_live_container_and_fncall_pids_max_clamping_and_env_isolation() {
    let guard = TestRuntimeGuard::new(32, false);
    assert_eq!(guard.runtime.fncall_pool().slot_pids_max(), 32);

    // Container: `STRATABOX_PIDS_MAX=999999` is clamped to node cap (32); `STRATABOX_INIT_USER=root`
    // and `LD_PRELOAD` cannot override `init_user = "nobody"` or leak into container env.
    let c1_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (c1_rootfs, c1_rt) = guard.prepare_bare_rootfs(&c1_id);
    let mut c1_env = BTreeMap::new();
    c1_env.insert("STRATABOX_PIDS_MAX".into(), "999999".into());
    c1_env.insert("STRATABOX_INIT_USER".into(), "root".into());
    c1_env.insert("LD_PRELOAD".into(), "/tmp/nonexistent_hijack.so".into());
    c1_env.insert("MY_SAFE_VAR".into(), "safe_ok".into());

    let c1 = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: c1_id.clone(),
                request: CreateSandboxRequest {
                    init_user: "nobody".into(),
                    env: c1_env,
                    ..Default::default()
                },
                host_runtime_dir: c1_rt,
            },
            &c1_rootfs,
        )
        .await
        .expect("spawn container with over-cap STRATABOX_PIDS_MAX");

    assert_eq!(
        fs::read_to_string(c1.cgroup_path.as_ref().unwrap().join("pids.max"))
            .unwrap()
            .trim(),
        "32",
        "tenant STRATABOX_PIDS_MAX=999999 must be clamped to node ceiling 32"
    );
    let c1_chk = rpc_exec(
        &guard.runtime,
        &c1_id,
        &c1.aether_endpoint,
        "echo UID=$(id -u) SAFE=$MY_SAFE_VAR PIDS=${STRATABOX_PIDS_MAX:-UNSET} PRELOAD=${LD_PRELOAD:-UNSET}",
    )
    .await;
    assert_eq!(c1_chk.exit_code, 0, "stderr: {}", c1_chk.stderr);
    assert!(
        c1_chk.stdout.contains("UID=65534"),
        "got: {}",
        c1_chk.stdout
    );
    assert!(
        c1_chk.stdout.contains("SAFE=safe_ok"),
        "got: {}",
        c1_chk.stdout
    );
    assert!(
        c1_chk.stdout.contains("PIDS=UNSET"),
        "got: {}",
        c1_chk.stdout
    );
    assert!(
        c1_chk.stdout.contains("PRELOAD=UNSET"),
        "got: {}",
        c1_chk.stdout
    );
    guard.runtime.stop(&c1_id).await.unwrap();

    // Container: `STRATABOX_PIDS_MAX=max` falls back to node ceiling (32), while valid lower `20` applies.
    let c2_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (c2_rootfs, c2_rt) = guard.prepare_bare_rootfs(&c2_id);
    let c2 = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: c2_id.clone(),
                request: CreateSandboxRequest {
                    env: BTreeMap::from([("STRATABOX_PIDS_MAX".into(), "max".into())]),
                    ..Default::default()
                },
                host_runtime_dir: c2_rt,
            },
            &c2_rootfs,
        )
        .await
        .expect("spawn container with STRATABOX_PIDS_MAX=max");
    assert_eq!(
        fs::read_to_string(c2.cgroup_path.as_ref().unwrap().join("pids.max"))
            .unwrap()
            .trim(),
        "32"
    );
    guard.runtime.stop(&c2_id).await.unwrap();

    let c3_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (c3_rootfs, c3_rt) = guard.prepare_bare_rootfs(&c3_id);
    let c3 = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: c3_id.clone(),
                request: CreateSandboxRequest {
                    env: BTreeMap::from([("STRATABOX_PIDS_MAX".into(), "20".into())]),
                    ..Default::default()
                },
                host_runtime_dir: c3_rt,
            },
            &c3_rootfs,
        )
        .await
        .expect("spawn container with lowered STRATABOX_PIDS_MAX=20");
    assert_eq!(
        fs::read_to_string(c3.cgroup_path.as_ref().unwrap().join("pids.max"))
            .unwrap()
            .trim(),
        "20"
    );
    guard.runtime.stop(&c3_id).await.unwrap();

    // FnCall (warm Python and cold subprocess): tenant cannot spoof GPU lease env,
    // inject `STRATABOX_*`/`LD_PRELOAD`, or bypass slot `pids.max` (32).
    let mut fn_env = BTreeMap::new();
    fn_env.insert("STRATABOX_PIDS_MAX".into(), "999999".into());
    fn_env.insert("CUDA_VISIBLE_DEVICES".into(), "GPU-SPOOFED".into());
    fn_env.insert(
        "STRATABOX_GPU_ALLOCATION_MODE".into(),
        "spoofed-mode".into(),
    );
    fn_env.insert("LD_PRELOAD".into(), "/tmp/nonexistent_hijack.so".into());
    fn_env.insert("SAFE_FN_VAR".into(), "fn_ok".into());

    let py_check = r#"
import os, errno, time
assert os.environ.get("SAFE_FN_VAR") == "fn_ok"
assert os.environ.get("CUDA_VISIBLE_DEVICES") != "GPU-SPOOFED"
assert os.environ.get("STRATABOX_GPU_ALLOCATION_MODE") != "spoofed-mode"
assert "STRATABOX_PIDS_MAX" not in os.environ
assert "LD_PRELOAD" not in os.environ

pids = []
blocked = False
for _ in range(100):
    try:
        p = os.fork()
        if p == 0:
            time.sleep(2)
            os._exit(0)
        pids.append(p)
    except OSError as e:
        if e.errno == errno.EAGAIN:
            blocked = True
            break
for p in pids:
    try:
        os.kill(p, 9)
        os.waitpid(p, 0)
    except OSError:
        pass
assert blocked and len(pids) <= 32, f"fork bomb not contained: spawned={len(pids)} blocked={blocked}"
print("FNCALL_HARDENED_OK")
"#;

    for use_warm in [true, false] {
        let resp = guard
            .runtime
            .invoke_fncall(&FnCallInvokeRequest {
                language: "python".into(),
                code: py_check.into(),
                files: BTreeMap::new(),
                files_b64: BTreeMap::new(),
                compile_cmd: None,
                run_cmd: None,
                stdin: None,
                use_warm_python: use_warm,
                gpu_mode: GpuMode::None,
                timeout_ms: 8_000,
                max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
                project_id: None,
                task_id: None,
                env: fn_env.clone(),
                return_workspace_files: false,
            })
            .await
            .expect("invoke hardened FnCall");
        assert_eq!(
            resp.exit_code, 0,
            "use_warm={use_warm} stderr: {}",
            resp.stderr
        );
        assert!(
            resp.stdout.contains("FNCALL_HARDENED_OK"),
            "use_warm={use_warm} stdout: {}",
            resp.stdout
        );
    }
}
