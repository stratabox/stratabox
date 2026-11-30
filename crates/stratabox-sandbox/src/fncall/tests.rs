//! Unit and kernel-mechanism regression tests for `FnCallPool` spawner lifecycle and slot recovery.

use super::*;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::error::{ApiResult, ErrorCode};
use stratabox_proto::models::{FnCallInvokeRequest, GpuMode};

fn thread_task_exists(tid: u64) -> bool {
    PathBuf::from(format!("/proc/self/task/{tid}")).exists()
}

fn pid_is_alive_non_zombie(pid: u32) -> bool {
    if unsafe { libc::kill(pid as i32, 0) } != 0 {
        return false;
    }
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(rparen) = stat.rfind(')') {
            let state = stat[rparen + 1..].trim_start().chars().next();
            if state == Some('Z') || state == Some('X') {
                return false;
            }
        }
    }
    true
}

fn wait_until_pid_dead_or_zombie(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if !pid_is_alive_non_zombie(pid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("expected slot pid {pid} to exit after SIGKILL");
}

fn make_fncall_req(language: &str, code: &str, use_warm_python: bool) -> FnCallInvokeRequest {
    FnCallInvokeRequest {
        language: language.to_string(),
        code: code.to_string(),
        files: BTreeMap::new(),
        files_b64: BTreeMap::new(),
        compile_cmd: None,
        run_cmd: None,
        stdin: None,
        use_warm_python,
        gpu_mode: GpuMode::None,
        timeout_ms: 5_000,
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
        project_id: None,
        task_id: None,
        env: BTreeMap::new(),
        return_workspace_files: false,
    }
}

#[test]
fn spawner_thread_immune_to_transient_spawn_blocking_thread_exit() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_keep_alive(Duration::from_millis(100))
        .enable_all()
        .build()
        .expect("build custom short-keepalive tokio runtime");

    rt.block_on(async {
        let (blocking_tid, pool) =
            tokio::task::spawn_blocking(|| -> ApiResult<(u64, FnCallPool)> {
                let caller_tid = unsafe { libc::syscall(libc::SYS_gettid) as u64 };
                let pool = FnCallPool::new_unprivileged_for_test(2, "edge-pdeathsig-unit", None)?;
                Ok((caller_tid, pool))
            })
            .await
            .expect("join spawn_blocking")
            .expect("init FnCallPool inside spawn_blocking");

        let spawner_tid = pool.spawner_tid();
        let initial_pids = pool.idle_slot_pids();
        assert_eq!(initial_pids.len(), 2);
        assert_ne!(
            spawner_tid, blocking_tid,
            "spawner must run on its own persistent OS thread, not the caller spawn_blocking thread"
        );
        assert!(
            thread_task_exists(spawner_tid),
            "spawner OS thread {spawner_tid} must remain alive while FnCallPool is active"
        );

        let warmed = pool.prewarm_python(1).await.expect("prewarm python");
        assert_eq!(warmed, 1);

        tokio::time::sleep(Duration::from_millis(250)).await;
        let reap_deadline = Instant::now() + Duration::from_secs(2);
        while thread_task_exists(blocking_tid) && Instant::now() < reap_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !thread_task_exists(blocking_tid),
            "transient spawn_blocking thread {blocking_tid} should have exited after keep_alive"
        );

        assert!(thread_task_exists(spawner_tid));
        for &pid in &initial_pids {
            assert!(
                pid_is_alive_non_zombie(pid),
                "slot PID-1 {pid} was prematurely killed when spawn_blocking thread exited"
            );
        }

        for round in 0..4 {
            let bash_req =
                make_fncall_req("bash", &format!("printf 'BASH_SURVIVED_{round}\\n'"), false);
            let bash_resp = pool
                .invoke(&bash_req)
                .await
                .expect("bash invoke after reap");
            assert_eq!(bash_resp.exit_code, 0, "stderr: {}", bash_resp.stderr);
            assert_eq!(bash_resp.stdout.trim(), format!("BASH_SURVIVED_{round}"));
        }

        let py_warm_req = make_fncall_req("python", "print('PY_WARM_SURVIVED')", true);
        let py_warm_resp = pool
            .invoke(&py_warm_req)
            .await
            .expect("warm python invoke after reap");
        assert_eq!(py_warm_resp.exit_code, 0, "stderr: {}", py_warm_resp.stderr);
        assert_eq!(py_warm_resp.stdout.trim(), "PY_WARM_SURVIVED");
        assert!(py_warm_resp.warm_hit);

        let py_cold_req = make_fncall_req("python", "print('PY_COLD_SURVIVED')", false);
        let py_cold_resp = pool
            .invoke(&py_cold_req)
            .await
            .expect("cold python invoke after reap");
        assert_eq!(py_cold_resp.exit_code, 0, "stderr: {}", py_cold_resp.stderr);
        assert_eq!(py_cold_resp.stdout.trim(), "PY_COLD_SURVIVED");
        assert!(!py_cold_resp.warm_hit);

        pool.shutdown();
        let join_deadline = Instant::now() + Duration::from_secs(1);
        while thread_task_exists(spawner_tid) && Instant::now() < join_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !thread_task_exists(spawner_tid),
            "spawner thread {spawner_tid} must exit on FnCallPool::shutdown()"
        );
        for &pid in &initial_pids {
            assert!(
                !pid_is_alive_non_zombie(pid),
                "slot PID-1 {pid} must be terminated on FnCallPool::shutdown()"
            );
        }
    });
}

#[tokio::test]
async fn general_containerized_path_rebuilds_broken_slot_restages_files_and_retries_once() {
    let pool = FnCallPool::new_unprivileged_for_test(1, "edge-self-heal-unit", None)
        .expect("init 1-slot FnCallPool");
    let old_pid = pool.idle_slot_pids()[0];

    unsafe {
        libc::kill(-(old_pid as i32), libc::SIGKILL);
        libc::kill(old_pid as i32, libc::SIGKILL);
    }
    wait_until_pid_dead_or_zombie(old_pid);

    let mut files = BTreeMap::new();
    files.insert("sub/staged.txt".into(), "STAGED_TEXT_OK".into());
    let mut files_b64 = BTreeMap::new();
    files_b64.insert("bin/blob.dat".into(), B64.encode(b"STAGED_B64_OK"));
    let mut env = BTreeMap::new();
    env.insert("TENANT_FLAG".into(), "ENV_OK".into());

    let req = FnCallInvokeRequest {
        language: "bash".into(),
        code: concat!(
            "set -eu\n",
            "t1=$(cat sub/staged.txt)\n",
            "t2=$(cat bin/blob.dat)\n",
            "mkdir -p out\n",
            "printf '%s|%s|%s' \"$t1\" \"$t2\" \"$TENANT_FLAG\" > out/summary.txt\n",
            "cat out/summary.txt\n",
        )
        .into(),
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
        env,
        return_workspace_files: true,
    };

    let resp = pool
        .invoke(&req)
        .await
        .expect("bash FnCall must self-heal broken slot and succeed on single retry");
    assert_eq!(resp.exit_code, 0, "stderr: {}", resp.stderr);
    assert_eq!(resp.stdout, "STAGED_TEXT_OK|STAGED_B64_OK|ENV_OK");
    let out_summary = B64
        .decode(
            resp.output_files_b64
                .get("out/summary.txt")
                .expect("returned workspace output file"),
        )
        .unwrap();
    assert_eq!(out_summary, b"STAGED_TEXT_OK|STAGED_B64_OK|ENV_OK");

    let rebuilt_pid = pool.idle_slot_pids()[0];
    assert_ne!(
        rebuilt_pid, old_pid,
        "slot must have been rebuilt with a fresh PID"
    );
    assert!(pid_is_alive_non_zombie(rebuilt_pid));

    unsafe {
        libc::kill(-(rebuilt_pid as i32), libc::SIGKILL);
        libc::kill(rebuilt_pid as i32, libc::SIGKILL);
    }
    wait_until_pid_dead_or_zombie(rebuilt_pid);

    let mut comp_files = BTreeMap::new();
    comp_files.insert("src.in".into(), "COMPILE_AND_RUN_RETRY_OK\n".into());
    let comp_req = FnCallInvokeRequest {
        language: "c".into(),
        code: "// unused main.c placeholder\n".into(),
        files: comp_files,
        files_b64: BTreeMap::new(),
        compile_cmd: Some(
            "tr 'a-z' 'A-Z' < src.in > built.artifact && chmod 644 built.artifact".into(),
        ),
        run_cmd: Some("cat built.artifact".into()),
        stdin: None,
        use_warm_python: false,
        gpu_mode: GpuMode::None,
        timeout_ms: 5_000,
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
        project_id: None,
        task_id: None,
        env: BTreeMap::new(),
        return_workspace_files: false,
    };

    let comp_resp = pool
        .invoke(&comp_req)
        .await
        .expect("compile_cmd + run_cmd must rebuild broken slot and succeed");
    assert_eq!(comp_resp.exit_code, 0, "stderr: {}", comp_resp.stderr);
    assert_eq!(comp_resp.stdout.trim(), "COMPILE_AND_RUN_RETRY_OK");
}

#[tokio::test]
async fn mid_flight_slot_death_retries_once_and_genuine_timeout_never_retries() {
    let pool = Arc::new(
        FnCallPool::new_unprivileged_for_test(1, "edge-midflight-timeout", None)
            .expect("init 1-slot FnCallPool"),
    );

    let victim_pid = pool.idle_slot_pids()[0];
    let pool_bg = Arc::clone(&pool);
    let invoke_task = tokio::spawn(async move {
        let mut files = BTreeMap::new();
        files.insert("msg.txt".into(), "MIDFLIGHT_RECOVERED".into());
        let req = FnCallInvokeRequest {
            language: "bash".into(),
            code: "sleep 0.15\ncat msg.txt\n".into(),
            files,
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
        };
        pool_bg.invoke(&req).await
    });

    tokio::time::sleep(Duration::from_millis(40)).await;
    unsafe {
        libc::kill(-(victim_pid as i32), libc::SIGKILL);
        libc::kill(victim_pid as i32, libc::SIGKILL);
    }

    let mid_resp = invoke_task
        .await
        .expect("join invoke task")
        .expect("mid-flight slot death must rebuild and succeed on single retry");
    assert_eq!(mid_resp.exit_code, 0, "stderr: {}", mid_resp.stderr);
    assert_eq!(mid_resp.stdout.trim(), "MIDFLIGHT_RECOVERED");

    let healthy_pid = pool.idle_slot_pids()[0];
    assert_ne!(
        healthy_pid, victim_pid,
        "mid-flight slot death must have rebuilt onto a fresh slot PID"
    );
    let mut timeout_req = make_fncall_req("bash", "sleep 5", false);
    timeout_req.timeout_ms = 80;
    let t0 = Instant::now();
    let timeout_err = pool
        .invoke(&timeout_req)
        .await
        .expect_err("sleep 5 with 80ms timeout must fail with Timeout");
    assert_eq!(timeout_err.code, ErrorCode::Timeout);
    assert!(
        t0.elapsed() < Duration::from_millis(1_000),
        "timeout took {:?}; must not mask or retry genuine timeouts",
        t0.elapsed()
    );
    assert_eq!(
        pool.idle_slot_pids(),
        vec![healthy_pid],
        "genuine user timeout must preserve the healthy container slot"
    );

    let after_resp = pool
        .invoke(&make_fncall_req("bash", "echo AFTER_TIMEOUT_OK", false))
        .await
        .expect("healthy slot must serve subsequent requests after user timeout");
    assert_eq!(after_resp.exit_code, 0);
    assert_eq!(after_resp.stdout.trim(), "AFTER_TIMEOUT_OK");
}

#[test]
fn partial_pool_init_failure_joins_spawner_thread_without_deadlock_or_leaks() {
    let probe = (AtomicU64::new(0), AtomicU64::new(0));
    let err = match FnCallPool::new_unprivileged_with_probe_for_test(
        3,
        "edge-partial-fail",
        Some(1),
        Some(&probe),
    ) {
        Ok(_) => panic!("expected injected slot 1 failure"),
        Err(e) => e,
    };
    assert!(
        err.message
            .contains("injected test spawn failure at slot 1"),
        "unexpected error: {err}"
    );
    let spawner_tid = probe.0.load(Ordering::Acquire);
    let slot0_pid = probe.1.load(Ordering::Acquire) as u32;
    assert!(spawner_tid > 0, "spawner thread must have started");
    assert!(
        slot0_pid > 1,
        "slot 0 must have spawned before slot 1 failed"
    );
    assert!(
        !thread_task_exists(spawner_tid),
        "failed FnCallPool::new must join its spawner thread {spawner_tid} without leaking threads"
    );
    assert!(
        !pid_is_alive_non_zombie(slot0_pid),
        "failed FnCallPool::new must tear down already-spawned slot 0 ({slot0_pid})"
    );
}
