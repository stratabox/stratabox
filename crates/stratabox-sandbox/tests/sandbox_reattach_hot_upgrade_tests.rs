//! Real Linux kernel `Container` hot-upgrade & re-attach integration tests:
//! 1. Verifies stateful container PID-1 reaper has no `PR_SET_PDEATHSIG(SIGKILL)` binding to the
//!    spawning OS thread (survives transient thread exit).
//! 2. Verifies `LinuxSandboxRuntime::set_preserve_sandboxes_on_drop(true)` + `Drop` leaves both
//!    a `Running` container (with a live background process inside its PID namespace) and a
//!    `Paused` container (`cgroup.freeze = 1`) alive on the host, and that a brand-new
//!    `LinuxSandboxRuntime` re-attaches both seamlessly (`reattach_sandbox`) without unfreezing
//!    the paused container.

mod common;

use common::{locate_test_responder_bin, rpc_exec};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, SandboxState};
use stratabox_proto::traits::{
    MountedRootfs, SandboxReattachSpec, SandboxRuntime, SandboxSpawnSpec,
};
use stratabox_sandbox::container::process_is_alive;
use stratabox_sandbox::{LinuxSandboxRuntime, SandboxRuntimeConfig};
use uuid::Uuid;

fn setup_busybox_rootfs(base_dir: &Path, id: &SandboxId) -> (MountedRootfs, PathBuf) {
    let root = base_dir.join(id.as_str());
    let merged_dir = root.join("merged");
    let upper_dir = root.join("upper");
    let work_dir = root.join("work");
    let runtime_dir = root.join("rt");
    for d in [&merged_dir, &upper_dir, &work_dir, &runtime_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let merged_bin = merged_dir.join("bin");
    fs::create_dir_all(&merged_bin).unwrap();
    fs::write(merged_bin.join("bash"), b"#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
    fs::set_permissions(merged_bin.join("bash"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("/usr/bin/busybox", merged_bin.join("sh")).unwrap();
    for applet in ["cat", "ls", "grep", "ps", "sleep", "kill", "echo"] {
        let _ = std::os::unix::fs::symlink("/usr/bin/busybox", merged_bin.join(applet));
    }
    (
        MountedRootfs {
            sandbox_id: id.clone(),
            merged_dir,
            upper_dir,
            work_dir,
            lower_dirs: Vec::new(),
            pmem_layer_files: Vec::new(),
            pmem_layer_blobs: Vec::new(),
            writable_block_dev: None,
            docker_block_dev: None,
        },
        runtime_dir,
    )
}

#[tokio::test]
async fn real_linux_container_survives_spawning_thread_death_and_hot_upgrade_reattach() {
    let temp = tempfile::tempdir().unwrap();
    let cgroup_parent = PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-hotreload-{}",
        Uuid::new_v4().simple()
    ));
    if let Err(err) = fs::create_dir_all(&cgroup_parent) {
        eprintln!(
            "skipping real kernel container hot-reload test (/sys/fs/cgroup not writable: {err})"
        );
        return;
    }
    let _ = fs::remove_dir(&cgroup_parent);

    let running_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let paused_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (running_rf, running_rt_dir) = setup_busybox_rootfs(temp.path(), &running_id);
    let (paused_rf, paused_rt_dir) = setup_busybox_rootfs(temp.path(), &paused_id);

    let agent_bin = locate_test_responder_bin();
    let rt_cfg = SandboxRuntimeConfig {
        edge_id: "edge01".into(),
        agent_binary_path: Some(agent_bin),
        cgroup_parent: cgroup_parent.clone(),
        default_pids_max: 256,
        shm_size_mb: 32,
        enable_container_veth: false,
        fncall_pool_size: 1,
        warm_python_workers: 0,
        ..Default::default()
    };

    // Spawn inside a dedicated short-lived OS thread + single-threaded Tokio runtime that exits
    // completely after dropping `runtime1`. Under legacy `PR_SET_PDEATHSIG(SIGKILL)`, exiting this
    // thread would immediately `SIGKILL` both containers.
    let cfg_t1 = rt_cfg.clone();
    let run_id_t1 = running_id.clone();
    let pause_id_t1 = paused_id.clone();
    let run_rf_t1 = running_rf.clone();
    let pause_rf_t1 = paused_rf.clone();
    let run_dir_t1 = running_rt_dir.clone();
    let pause_dir_t1 = paused_rt_dir.clone();

    let (running_spawned, paused_spawned) = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let runtime1 = LinuxSandboxRuntime::new(cfg_t1).expect("init runtime1");

            let s_run = runtime1
                .spawn(
                    &SandboxSpawnSpec {
                        sandbox_id: run_id_t1.clone(),
                        request: CreateSandboxRequest::default(),
                        host_runtime_dir: run_dir_t1,
                    },
                    &run_rf_t1,
                )
                .await
                .expect("spawn running container");

            // Start a background daemon process + file inside `running_id`.
            let start_bg = rpc_exec(
                &runtime1,
                &run_id_t1,
                &s_run.aether_endpoint,
                "sleep 300 </dev/null >/dev/null 2>&1 & echo $! > /tmp/bg.pid && cat /tmp/bg.pid",
            )
            .await;
            assert_eq!(start_bg.exit_code, 0, "stderr: {}", start_bg.stderr);
            assert!(!start_bg.stdout.trim().is_empty());

            let s_pause = runtime1
                .spawn(
                    &SandboxSpawnSpec {
                        sandbox_id: pause_id_t1.clone(),
                        request: CreateSandboxRequest::default(),
                        host_runtime_dir: pause_dir_t1,
                    },
                    &pause_rf_t1,
                )
                .await
                .expect("spawn paused container");

            let wr_pause = rpc_exec(
                &runtime1,
                &pause_id_t1,
                &s_pause.aether_endpoint,
                "echo frozen-ok > /tmp/frozen.txt",
            )
            .await;
            assert_eq!(wr_pause.exit_code, 0);

            runtime1
                .pause(&pause_id_t1)
                .await
                .expect("freeze paused container");

            // Arm shim-style hot upgrade preservation and drop `runtime1` + exit spawning OS thread.
            runtime1.set_preserve_sandboxes_on_drop(true);
            drop(runtime1);
            (s_run, s_pause)
        })
    })
    .join()
    .expect("spawner OS thread panicked");

    let run_pid = running_spawned.pid.expect("running pid");
    let pause_pid = paused_spawned.pid.expect("paused pid");
    let pause_cg = paused_spawned.cgroup_path.clone().expect("paused cgroup");

    // Both container PID-1 reapers must still be alive after `runtime1` dropped and its OS thread exited.
    assert!(
        process_is_alive(run_pid),
        "running container PID {run_pid} died when spawning thread / runtime1 exited!"
    );
    assert!(
        process_is_alive(pause_pid),
        "paused container PID {pause_pid} died when spawning thread / runtime1 exited!"
    );
    assert_eq!(
        fs::read_to_string(pause_cg.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "1",
        "paused container must remain frozen across runtime1 drop"
    );

    // Boot a brand-new `runtime2` on the same `cgroup_parent` and re-attach both sandboxes.
    let runtime2 = LinuxSandboxRuntime::new(rt_cfg).expect("init runtime2");

    runtime2
        .reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: running_id.clone(),
            request: CreateSandboxRequest::default(),
            state: SandboxState::Running,
            pid: Some(run_pid),
            aether_endpoint: running_spawned.aether_endpoint.clone(),
            cgroup_path: running_spawned.cgroup_path.clone(),
            rootfs: Some(running_rf.clone()),
            host_runtime_dir: running_rt_dir.clone(),
            restore_mode: None,
            allocated_gpus: Vec::new(),
        })
        .await
        .expect("reattach running container");

    runtime2
        .reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: paused_id.clone(),
            request: CreateSandboxRequest::default(),
            state: SandboxState::Paused,
            pid: Some(pause_pid),
            aether_endpoint: paused_spawned.aether_endpoint.clone(),
            cgroup_path: paused_spawned.cgroup_path.clone(),
            rootfs: Some(paused_rf.clone()),
            host_runtime_dir: paused_rt_dir.clone(),
            restore_mode: None,
            allocated_gpus: Vec::new(),
        })
        .await
        .expect("reattach paused container");

    // Verify `paused_id` was not unfrozen during `reattach_sandbox`.
    assert_eq!(
        fs::read_to_string(pause_cg.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "1",
        "reattach_sandbox must NOT unfreeze a Paused container"
    );

    // Verify `running_id`'s pre-restart background `sleep 300` process is still alive inside the container.
    let check_bg = rpc_exec(
        &runtime2,
        &running_id,
        &running_spawned.aether_endpoint,
        "BG_PID=$(cat /tmp/bg.pid) && kill -0 \"$BG_PID\" && echo BG_STILL_ALIVE",
    )
    .await;
    assert_eq!(check_bg.exit_code, 0, "stderr: {}", check_bg.stderr);
    assert_eq!(check_bg.stdout.trim(), "BG_STILL_ALIVE");

    // Resume `paused_id` on `runtime2` and verify its state.
    runtime2
        .resume(&paused_id)
        .await
        .expect("resume reattached paused container");
    assert_eq!(
        fs::read_to_string(pause_cg.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "0"
    );
    let check_frozen = rpc_exec(
        &runtime2,
        &paused_id,
        &paused_spawned.aether_endpoint,
        "cat /tmp/frozen.txt",
    )
    .await;
    assert_eq!(check_frozen.exit_code, 0);
    assert_eq!(check_frozen.stdout.trim(), "frozen-ok");

    // Deterministically stop both containers on `runtime2` and verify PIDs and cgroups are reaped.
    runtime2.stop(&running_id).await.expect("stop running_id");
    runtime2.stop(&paused_id).await.expect("stop paused_id");
    assert!(!process_is_alive(run_pid));
    assert!(!process_is_alive(pause_pid));
    assert!(!pause_cg.exists());

    drop(runtime2);
    let _ = fs::remove_dir(&cgroup_parent);
}
