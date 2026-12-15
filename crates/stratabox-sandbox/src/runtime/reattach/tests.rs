use super::*;
use crate::cgroup::CgroupManager;
use crate::fncall::FnCallPool;
use crate::SandboxRuntimeConfig;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::CreateSandboxRequest;

fn build_unprivileged_linux_runtime_for_test(cgroup_parent: PathBuf) -> LinuxSandboxRuntime {
    let cfg = SandboxRuntimeConfig {
        edge_id: "edge-reattach-unit".into(),
        cgroup_parent: cgroup_parent.clone(),
        enable_container_veth: false,
        ..Default::default()
    };
    let fncall_pool =
        Arc::new(FnCallPool::new_unprivileged_for_test(1, "edge-reattach-unit", None).unwrap());
    LinuxSandboxRuntime {
        config: cfg,
        cgroup_mgr: CgroupManager::new_noop_for_test(cgroup_parent),
        gpu_allocator: Arc::new(crate::fncall::GpuDeviceAllocator::from_inventory(
            crate::fncall::probe_nvidia_gpu_inventory(),
        )),
        fncall_pool,
        snapshot_store_dir: std::env::temp_dir()
            .join(format!("sbx-reattach-snaps-{}", Uuid::new_v4().simple())),
        ephemeral_snapshot_store: true,
        remote_snapshot_store: RwLock::new(None),
        materializing_snapshots: Arc::new(DashMap::new()),
        vm_image_allowlist_override: RwLock::new(None),
        preserve_sandboxes_on_drop: AtomicBool::new(false),
        uffd_telemetry: Arc::new(crate::uffd::UffdTelemetryAggregator::new()),
        sandboxes: DashMap::new(),
    }
}

#[tokio::test]
async fn linux_runtime_reattach_preserves_on_drop_and_validates_cgroup_freeze_and_pid() {
    let temp = tempfile::tempdir().unwrap();
    let cg_parent = temp.path().join("cgroups");
    fs::create_dir_all(&cg_parent).unwrap();

    let run_id = SandboxId::generate("edge-reattach-unit", BackendKind::Container).unwrap();
    let pause_id = SandboxId::generate("edge-reattach-unit", BackendKind::Container).unwrap();

    // Spawn two real OS processes (`sleep 60`) in their own sessions to act as live container PID-1s.
    let mut run_child = unsafe {
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            })
            .spawn()
            .expect("spawn sleep for running container")
    };
    let mut pause_child = unsafe {
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            })
            .spawn()
            .expect("spawn sleep for paused container")
    };
    let run_pid = run_child.id();
    let pause_pid = pause_child.id();

    let run_cg = cg_parent.join(run_id.as_str());
    let pause_cg = cg_parent.join(pause_id.as_str());
    fs::create_dir_all(&run_cg).unwrap();
    fs::create_dir_all(&pause_cg).unwrap();
    fs::write(run_cg.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
    fs::write(run_cg.join("cgroup.freeze"), "0\n").unwrap();
    fs::write(pause_cg.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
    fs::write(pause_cg.join("cgroup.freeze"), "1\n").unwrap();

    let short_sock = tempfile::Builder::new()
        .prefix("sbx-rt-")
        .tempdir_in("/tmp")
        .unwrap();
    let run_sock = short_sock.path().join("run.sock");
    let pause_sock = short_sock.path().join("pause.sock");
    let _l1 = std::os::unix::net::UnixListener::bind(&run_sock).unwrap();
    let _l2 = std::os::unix::net::UnixListener::bind(&pause_sock).unwrap();

    let run_rt_dir = temp.path().join("rt_run");
    let pause_rt_dir = temp.path().join("rt_pause");
    fs::create_dir_all(&run_rt_dir).unwrap();
    fs::create_dir_all(&pause_rt_dir).unwrap();

    // Runtime 1 reattaches both, sets `preserve_sandboxes_on_drop(true)`, and drops.
    {
        let rt1 = build_unprivileged_linux_runtime_for_test(cg_parent.clone());
        rt1.reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: run_id.clone(),
            request: CreateSandboxRequest::default(),
            state: SandboxState::Running,
            pid: Some(run_pid),
            aether_endpoint: AetherEndpoint::UnixSocket {
                path: run_sock.clone(),
            },
            cgroup_path: Some(run_cg.clone()),
            rootfs: None,
            host_runtime_dir: run_rt_dir.clone(),
            restore_mode: None,
            allocated_gpus: Vec::new(),
        })
        .await
        .expect("rt1 reattach running");

        rt1.reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: pause_id.clone(),
            request: CreateSandboxRequest::default(),
            state: SandboxState::Paused,
            pid: Some(pause_pid),
            aether_endpoint: AetherEndpoint::UnixSocket {
                path: pause_sock.clone(),
            },
            cgroup_path: Some(pause_cg.clone()),
            rootfs: None,
            host_runtime_dir: pause_rt_dir.clone(),
            restore_mode: Some("file".into()),
            allocated_gpus: Vec::new(),
        })
        .await
        .expect("rt1 reattach paused");

        rt1.set_preserve_sandboxes_on_drop(true);
        assert!(rt1.preserve_sandboxes_on_drop());
    } // `rt1` drops here.

    // Both child processes and cgroup.freeze=1 must be untouched after `rt1` drops.
    assert!(process_is_alive(run_pid));
    assert!(process_is_alive(pause_pid));
    assert_eq!(
        fs::read_to_string(pause_cg.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "1"
    );
    assert!(run_sock.exists());

    // Runtime 2 boots, reattaches both, verifies unfrozen/dead rejection, then stops cleanly.
    let rt2 = build_unprivileged_linux_runtime_for_test(cg_parent.clone());
    rt2.reattach_sandbox(&SandboxReattachSpec {
        sandbox_id: run_id.clone(),
        request: CreateSandboxRequest::default(),
        state: SandboxState::Running,
        pid: Some(run_pid),
        aether_endpoint: AetherEndpoint::UnixSocket {
            path: run_sock.clone(),
        },
        cgroup_path: Some(run_cg.clone()),
        rootfs: None,
        host_runtime_dir: run_rt_dir.clone(),
        restore_mode: None,
        allocated_gpus: Vec::new(),
    })
    .await
    .expect("rt2 reattach running");
    assert!(rt2.is_alive(&run_id).await.unwrap());

    rt2.reattach_sandbox(&SandboxReattachSpec {
        sandbox_id: pause_id.clone(),
        request: CreateSandboxRequest::default(),
        state: SandboxState::Paused,
        pid: Some(pause_pid),
        aether_endpoint: AetherEndpoint::UnixSocket {
            path: pause_sock.clone(),
        },
        cgroup_path: Some(pause_cg.clone()),
        rootfs: None,
        host_runtime_dir: pause_rt_dir.clone(),
        restore_mode: Some("file".into()),
        allocated_gpus: Vec::new(),
    })
    .await
    .expect("rt2 reattach paused");
    assert_eq!(
        rt2.sandbox_restore_mode(&pause_id).await.as_deref(),
        Some("file")
    );

    // Verify dead PID is rejected by `reattach_sandbox`.
    let dead_id = SandboxId::generate("edge-reattach-unit", BackendKind::Container).unwrap();
    let dead_cg = cg_parent.join(dead_id.as_str());
    fs::create_dir_all(&dead_cg).unwrap();
    fs::write(dead_cg.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    let err = rt2
        .reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: dead_id,
            request: CreateSandboxRequest::default(),
            state: SandboxState::Running,
            pid: Some(999_999_999),
            aether_endpoint: AetherEndpoint::UnixSocket { path: run_sock },
            cgroup_path: Some(dead_cg),
            rootfs: None,
            host_runtime_dir: run_rt_dir,
            restore_mode: None,
            allocated_gpus: Vec::new(),
        })
        .await
        .expect_err("dead cgroup/PID must fail reattach");
    assert!(err.message.contains("populated=0") || err.message.contains("dead"));

    // Explicit `stop` on `rt2` kills both processes.
    let _ = rt2.stop(&run_id).await;
    let _ = rt2.stop(&pause_id).await;
    let _ = run_child.kill();
    let _ = run_child.wait();
    let _ = pause_child.kill();
    let _ = pause_child.wait();
    assert!(!process_is_alive(run_pid));
    assert!(!process_is_alive(pause_pid));
}

#[tokio::test]
async fn linux_runtime_reattach_vm_restores_fc_vsock_uds_tap_and_fc_snap_liveness() {
    use stratabox_proto::rpc::{
        read_rpc_request, write_rpc_response, AetherRpcRequest, AetherRpcResponse,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let temp = tempfile::tempdir().unwrap();
    let cg_parent = temp.path().join("cg_vm");
    fs::create_dir_all(&cg_parent).unwrap();
    let short_sock = tempfile::Builder::new()
        .prefix("sbx-fc-re-")
        .tempdir_in("/tmp")
        .unwrap();

    // Spawn a mock Firecracker `vsock.sock` UDS multiplexer speaking `CONNECT 5500\n -> OK 5500\n` + Aether Ping.
    let vsock_uds = short_sock.path().join("vsock_gen2.sock");
    let fc_listener = tokio::net::UnixListener::bind(&vsock_uds).unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = fc_listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_ok() && line.starts_with("CONNECT ") {
                let mut stream = reader.into_inner();
                let _ = stream.write_all(b"OK 5500\n").await;
                if let Ok(Some(frame)) = read_rpc_request(&mut stream).await {
                    if matches!(frame.request, AetherRpcRequest::Ping) {
                        let _ = write_rpc_response(
                            &mut stream,
                            frame.request_id,
                            AetherRpcResponse::Pong {
                                pid: 42,
                                active_sessions: 0,
                            },
                        )
                        .await;
                    }
                }
            }
        }
    });

    let mut vmm_child = unsafe {
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            })
            .spawn()
            .unwrap()
    };
    let vmm_pid = vmm_child.id();

    let running_vm_id = SandboxId::generate("edge-reattach-unit", BackendKind::MicroVm).unwrap();
    let paused_vm_id = SandboxId::generate("edge-reattach-unit", BackendKind::MicroVm).unwrap();
    let dead_paused_vm_id =
        SandboxId::generate("edge-reattach-unit", BackendKind::MicroVm).unwrap();

    let run_vm_dir = temp.path().join("vm_run_rt");
    let paused_vm_dir = temp.path().join("vm_paused_rt");
    let dead_vm_dir = temp.path().join("vm_dead_rt");
    for d in [&run_vm_dir, &paused_vm_dir, &dead_vm_dir] {
        fs::create_dir_all(d).unwrap();
    }
    write_linux_runtime_meta_best_effort(
        &run_vm_dir,
        &PersistedLinuxRuntimeMeta {
            tap: Some(PersistedTapMeta {
                host_ifname: "dt_test0".into(),
                host_ip: Ipv4Addr::new(10, 233, 0, 1),
                guest_ip: Ipv4Addr::new(10, 233, 0, 2),
                guest_mac: "06:00:0a:e9:00:02".into(),
                nft_table: "stratabox_vm_dt_test0".into(),
            }),
            fc_vsock_uds_path: Some(vsock_uds.clone()),
            ..Default::default()
        },
    );
    fs::write(paused_vm_dir.join("fc.snap.1"), b"fc-vmstate").unwrap();

    let rt = build_unprivileged_linux_runtime_for_test(cg_parent.clone());
    rt.reattach_sandbox(&SandboxReattachSpec {
        sandbox_id: running_vm_id.clone(),
        request: CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        },
        state: SandboxState::Running,
        pid: Some(vmm_pid),
        aether_endpoint: AetherEndpoint::Vsock { cid: 3, port: 5500 },
        cgroup_path: None,
        rootfs: None,
        host_runtime_dir: run_vm_dir,
        restore_mode: Some("uffd".into()),
        allocated_gpus: Vec::new(),
    })
    .await
    .expect("reattach running MicroVm");

    assert_eq!(
        rt.vm_tap_link(&running_vm_id).map(|t| t.host_ifname),
        Some("dt_test0".to_string())
    );
    assert_eq!(rt.sandbox_pid(&running_vm_id).await, Some(vmm_pid));
    let mut aether_stream = rt
        .connect_aether(&running_vm_id, &AetherEndpoint::Vsock { cid: 3, port: 5500 })
        .await
        .expect("connect_aether must use fc_vsock_uds_path");
    stratabox_proto::rpc::write_rpc_request(&mut aether_stream, 7, AetherRpcRequest::Ping)
        .await
        .unwrap();
    let pong = stratabox_proto::rpc::read_rpc_response(&mut aether_stream)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        pong.response,
        AetherRpcResponse::Pong { pid: 42, .. }
    ));

    rt.reattach_sandbox(&SandboxReattachSpec {
        sandbox_id: paused_vm_id.clone(),
        request: CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        },
        state: SandboxState::Paused,
        pid: None,
        aether_endpoint: AetherEndpoint::Vsock { cid: 3, port: 5500 },
        cgroup_path: None,
        rootfs: None,
        host_runtime_dir: paused_vm_dir,
        restore_mode: Some("file".into()),
        allocated_gpus: Vec::new(),
    })
    .await
    .expect("reattach paused MicroVm with fc.snap.1");
    assert!(rt.is_alive(&paused_vm_id).await.unwrap());

    assert!(
        rt.reattach_sandbox(&SandboxReattachSpec {
            sandbox_id: dead_paused_vm_id,
            request: CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                ..Default::default()
            },
            state: SandboxState::Paused,
            pid: None,
            aether_endpoint: AetherEndpoint::Vsock { cid: 3, port: 5500 },
            cgroup_path: None,
            rootfs: None,
            host_runtime_dir: dead_vm_dir,
            restore_mode: None,
            allocated_gpus: Vec::new(),
        })
        .await
        .is_err(),
        "paused MicroVm without snapshot state files must fail reattach"
    );

    let _ = vmm_child.kill();
    let _ = vmm_child.wait();
}
