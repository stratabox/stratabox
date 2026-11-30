//! Firecracker `MicroVm` and QEMU/KVM `FullVm` boot, `vsock` RPC, snapshot pause/resume,
//! multi-layer EROFS (`toolkit > workspace > base`) + writable OverlayFS + `/var/lib/docker`
//! ext4 drive attachment, partial `/usr` container fallback, and `init_dirs` tests.

mod common;

use common::{build_erofs_image, build_ext4_image, rpc_exec, TestRuntimeGuard};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest};
use stratabox_sandbox::{
    AetherEndpoint, LinuxSandboxRuntime, SandboxRuntime, SandboxRuntimeConfig, SandboxSpawnSpec,
};
use uuid::Uuid;

#[tokio::test]
async fn real_firecracker_microvm_boot_vsock_and_snapshot_pause_resume() {
    let guard = TestRuntimeGuard::new(256, false);
    assert!(
        guard
            .runtime
            .supported_backends()
            .contains(&BackendKind::MicroVm),
        "Firecracker MicroVm backend must be supported on this KVM host"
    );
    assert!(guard.runtime.hardware_tags().contains(&"kvm".to_string()));

    let uvm_id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (uvm_rootfs, uvm_rt) = guard.prepare_bare_rootfs(&uvm_id);

    let uvm = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: uvm_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: uvm_rt,
            },
            &uvm_rootfs,
        )
        .await
        .expect("boot Firecracker MicroVm");

    assert!(matches!(uvm.aether_endpoint, AetherEndpoint::Vsock { .. }));
    let original_fc_pid = uvm.pid.unwrap();
    let comm = fs::read_to_string(format!("/proc/{original_fc_pid}/comm")).unwrap_or_default();
    assert!(
        comm.trim().contains("firecracker"),
        "expected MicroVm hypervisor process to be firecracker, got '{comm}'"
    );

    let guest_exec = rpc_exec(
        &guard.runtime,
        &uvm_id,
        &uvm.aether_endpoint,
        "echo FC_GUEST_UNAME=$(uname -s)-$(uname -r) && echo FC_SNAPSHOT_OK_77 > /tmp/fc_mem.txt && cat /tmp/fc_mem.txt",
    )
    .await;
    assert_eq!(guest_exec.exit_code, 0, "stderr: {}", guest_exec.stderr);
    assert!(guest_exec.stdout.contains("FC_GUEST_UNAME=Linux-"));
    assert!(guest_exec.stdout.contains("FC_SNAPSHOT_OK_77"));

    // Pause snapshots guest memory and terminates the original Firecracker process.
    let fc_pause = guard
        .runtime
        .pause(&uvm_id)
        .await
        .expect("Firecracker snapshot pause");
    assert!(fc_pause.reclaimed_bytes > 0);
    assert!(
        !Path::new(&format!("/proc/{original_fc_pid}")).exists(),
        "original Firecracker process {original_fc_pid} must be terminated on pause()"
    );
    assert!(guard.runtime.is_alive(&uvm_id).await.unwrap());

    // Resume spawns a fresh Firecracker process and loads the snapshot.
    let fc_resume = guard
        .runtime
        .resume(&uvm_id)
        .await
        .expect("Firecracker snapshot resume");
    assert!(fc_resume.prefetched_bytes > 0);

    let after_restore = rpc_exec(
        &guard.runtime,
        &uvm_id,
        &uvm.aether_endpoint,
        "cat /tmp/fc_mem.txt",
    )
    .await;
    assert_eq!(after_restore.exit_code, 0);
    assert_eq!(after_restore.stdout.trim(), "FC_SNAPSHOT_OK_77");

    guard.runtime.stop(&uvm_id).await.unwrap();
    assert!(!guard.runtime.is_alive(&uvm_id).await.unwrap());
}

#[tokio::test]
async fn real_qemu_kvm_fullvm_boot_vsock_virtio_gpu_and_qmp_snapshot_pause_resume() {
    let guard = TestRuntimeGuard::new(256, false);
    assert!(guard
        .runtime
        .supported_backends()
        .contains(&BackendKind::FullVm));
    assert!(guard.runtime.hardware_tags().contains(&"kvm".to_string()));

    let fvm_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (fvm_rootfs, fvm_rt) = guard.prepare_bare_rootfs(&fvm_id);
    let fvm = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: fvm_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::FullVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: fvm_rt,
            },
            &fvm_rootfs,
        )
        .await
        .expect("boot QEMU/KVM FullVm");

    assert!(matches!(fvm.aether_endpoint, AetherEndpoint::Vsock { .. }));
    let orig_qemu_pid = fvm.pid.unwrap();
    let cmdline = fs::read_to_string(format!("/proc/{orig_qemu_pid}/cmdline")).unwrap_or_default();
    assert!(cmdline.contains("qemu-system-x86_64"));
    assert!(cmdline.contains("virtio-gpu-pci"));
    assert!(cmdline.contains("free-page-reporting=on"));

    let fvm_exec = rpc_exec(
        &guard.runtime,
        &fvm_id,
        &fvm.aether_endpoint,
        "echo QEMU_GUEST_KERNEL=$(uname -r) && echo QEMU_SNAP_99 > /tmp/qemu_mem.txt && cat /tmp/qemu_mem.txt",
    )
    .await;
    assert_eq!(fvm_exec.exit_code, 0, "stderr: {}", fvm_exec.stderr);
    assert!(fvm_exec.stdout.contains("QEMU_GUEST_KERNEL=7.0.0"));
    assert!(fvm_exec.stdout.contains("QEMU_SNAP_99"));

    // QMP snapshot pause stops vCPUs, migrates VM state to disk, and terminates QEMU.
    let vm_pause = guard
        .runtime
        .pause(&fvm_id)
        .await
        .expect("QMP pause FullVm");
    assert!(vm_pause.reclaimed_bytes > 0);
    assert!(!Path::new(&format!("/proc/{orig_qemu_pid}")).exists());
    assert!(guard.runtime.is_alive(&fvm_id).await.unwrap());

    // QMP snapshot resume spawns fresh QEMU `-incoming defer` and restores snapshot.
    let vm_resume = guard
        .runtime
        .resume(&fvm_id)
        .await
        .expect("QMP resume FullVm");
    assert!(vm_resume.prefetched_bytes > 0);

    let after_restore = rpc_exec(
        &guard.runtime,
        &fvm_id,
        &fvm.aether_endpoint,
        "cat /tmp/qemu_mem.txt",
    )
    .await;
    assert_eq!(after_restore.exit_code, 0);
    assert_eq!(after_restore.stdout.trim(), "QEMU_SNAP_99");

    guard.runtime.stop(&fvm_id).await.unwrap();
    assert!(!guard.runtime.is_alive(&fvm_id).await.unwrap());
}

#[tokio::test]
async fn container_partial_usr_fallback_init_user_and_vm_erofs_overlay_docker_drives() {
    let guard = TestRuntimeGuard::new(256, false);

    // Container with `<merged>/usr/local` present (without `/usr/lib`) and `init_user = "nobody"`:
    // verifies `/usr/lib` and `/usr/bin` fallback-bind cleanly and `id -u` == `65534`.
    let ctr_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (ctr_rootfs, ctr_rt) = guard.prepare_bare_rootfs(&ctr_id);
    fs::create_dir_all(ctr_rootfs.merged_dir.join("usr/local/bin")).unwrap();
    fs::write(
        ctr_rootfs.merged_dir.join("usr/local/bin/marker.txt"),
        b"USR_LOCAL_OK",
    )
    .unwrap();

    let ctr = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: ctr_id.clone(),
                request: CreateSandboxRequest {
                    init_user: "nobody".into(),
                    ..Default::default()
                },
                host_runtime_dir: ctr_rt,
            },
            &ctr_rootfs,
        )
        .await
        .expect("spawn partial-usr nobody container");

    let ctr_res = rpc_exec(
        &guard.runtime,
        &ctr_id,
        &ctr.aether_endpoint,
        "echo UID=$(id -u) && cat /usr/local/bin/marker.txt && python3 -c 'print(\"PY_OK\")'",
    )
    .await;
    assert_eq!(ctr_res.exit_code, 0, "stderr: {}", ctr_res.stderr);
    assert!(
        ctr_res.stdout.contains("UID=65534"),
        "got: {}",
        ctr_res.stdout
    );
    assert!(ctr_res.stdout.contains("USR_LOCAL_OK"));
    assert!(ctr_res.stdout.contains("PY_OK"));
    guard.runtime.stop(&ctr_id).await.unwrap();

    // Firecracker `MicroVm` and QEMU `FullVm` with `toolkit > workspace > base` EROFS layers,
    // writable `ext4` OverlayFS `rwdisk`, and dedicated `ext4` `/var/lib/docker` disk.
    let img_dir = guard.temp_dir.path().join("vm-layer-imgs");
    let base_src = img_dir.join("base_src");
    let ws_src = img_dir.join("ws_src");
    let tk_src = img_dir.join("tk_src");
    fs::create_dir_all(base_src.join("etc_base")).unwrap();
    fs::create_dir_all(base_src.join("workspace")).unwrap();
    fs::write(base_src.join("etc_base/os.txt"), b"BASE_V1\n").unwrap();
    fs::write(base_src.join("workspace/prio.txt"), b"from_base\n").unwrap();

    fs::create_dir_all(ws_src.join("workspace")).unwrap();
    fs::write(ws_src.join("workspace/repo.py"), b"print('REPO_V1')\n").unwrap();
    fs::write(ws_src.join("workspace/prio.txt"), b"from_workspace\n").unwrap();

    fs::create_dir_all(tk_src.join("opt/toolkit")).unwrap();
    fs::create_dir_all(tk_src.join("workspace")).unwrap();
    fs::write(
        tk_src.join("opt/toolkit/verify.sh"),
        b"#!/bin/sh\necho TK_VERIFY_OK\n",
    )
    .unwrap();
    fs::set_permissions(
        tk_src.join("opt/toolkit/verify.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(tk_src.join("workspace/prio.txt"), b"from_toolkit\n").unwrap();

    let base_erofs = img_dir.join("base.erofs");
    let ws_erofs = img_dir.join("ws.erofs");
    let tk_erofs = img_dir.join("tk.erofs");
    build_erofs_image(&base_src, &base_erofs);
    build_erofs_image(&ws_src, &ws_erofs);
    build_erofs_image(&tk_src, &tk_erofs);

    for backend in [BackendKind::MicroVm, BackendKind::FullVm] {
        let vm_id = SandboxId::generate("edge01", backend).unwrap();
        let (mut vm_rootfs, vm_rt) = guard.prepare_bare_rootfs(&vm_id);
        let rw_ext4 = img_dir.join(format!("rw-{}.ext4", backend.short_code()));
        let docker_ext4 = img_dir.join(format!("docker-{}.ext4", backend.short_code()));
        build_ext4_image(&rw_ext4, 32);
        build_ext4_image(&docker_ext4, 32);

        vm_rootfs.pmem_layer_files = vec![tk_erofs.clone(), ws_erofs.clone(), base_erofs.clone()];
        vm_rootfs.writable_block_dev = Some(rw_ext4);
        vm_rootfs.docker_block_dev = Some(docker_ext4);

        let spawned = guard
            .runtime
            .spawn(
                &SandboxSpawnSpec {
                    sandbox_id: vm_id.clone(),
                    request: CreateSandboxRequest {
                        backend,
                        memory_limit_mb: 256,
                        cpu_cores_limit: 2,
                        init_user: "nobody".into(),
                        enable_docker_disk: true,
                        ..Default::default()
                    },
                    host_runtime_dir: vm_rt,
                },
                &vm_rootfs,
            )
            .await
            .unwrap_or_else(|e| {
                panic!("spawn {backend:?} with EROFS+OverlayFS+docker failed: {e}")
            });

        let verify = rpc_exec(
            &guard.runtime,
            &vm_id,
            &spawned.aether_endpoint,
            "echo UID=$(id -u) && \
             cat /etc_base/os.txt && \
             cat /workspace/repo.py && \
             cat /workspace/prio.txt && \
             /opt/toolkit/verify.sh && \
             grep ' /var/lib/docker ext4 ' /proc/mounts >/dev/null && echo DOCKER_EXT4_OK",
        )
        .await;
        assert_eq!(verify.exit_code, 0, "{backend:?} stderr: {}", verify.stderr);
        assert!(
            verify.stdout.contains("UID=65534"),
            "{backend:?}: {}",
            verify.stdout
        );
        assert!(verify.stdout.contains("BASE_V1"));
        assert!(verify.stdout.contains("REPO_V1"));
        assert!(verify.stdout.contains("from_toolkit"));
        assert!(verify.stdout.contains("TK_VERIFY_OK"));
        assert!(verify.stdout.contains("DOCKER_EXT4_OK"));

        guard.runtime.stop(&vm_id).await.unwrap();
    }

    // Boot Container and 256 MiB MicroVm with the compiled `stratabox-agent` binary when built.
    let exe = std::env::current_exe().unwrap();
    let ws_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent());
    let real_agent_candidates = [
        exe.parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .map(|p| p.join("stratabox-agent")),
        ws_root.map(|w| w.join("target/x86_64-unknown-linux-musl/release/stratabox-agent")),
        ws_root.map(|w| w.join("target/x86_64-unknown-linux-musl/debug/stratabox-agent")),
        ws_root.map(|w| w.join("target/debug/stratabox-agent")),
    ];
    if let Some(real_agent) = real_agent_candidates
        .into_iter()
        .flatten()
        .find(|p| p.is_file())
    {
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-test-{}",
            Uuid::new_v4().simple()
        ));
        let rt_real = LinuxSandboxRuntime::new(SandboxRuntimeConfig {
            edge_id: "edge-real-agent".into(),
            agent_binary_path: Some(real_agent),
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max: 256,
            shm_size_mb: 32,
            enable_container_veth: false,
            ..Default::default()
        })
        .expect("init runtime with stratabox-agent");

        for backend in [BackendKind::Container, BackendKind::MicroVm] {
            let sid = SandboxId::generate("edge01", backend).unwrap();
            let (mut s_rootfs, s_rt) = guard.prepare_bare_rootfs(&sid);
            if backend == BackendKind::MicroVm {
                s_rootfs.pmem_layer_files =
                    vec![tk_erofs.clone(), ws_erofs.clone(), base_erofs.clone()];
            }
            let spawned = rt_real
                .spawn(
                    &SandboxSpawnSpec {
                        sandbox_id: sid.clone(),
                        request: CreateSandboxRequest {
                            backend,
                            memory_limit_mb: 256,
                            cpu_cores_limit: 2,
                            init_user: "nobody".into(),
                            ..Default::default()
                        },
                        host_runtime_dir: s_rt,
                    },
                    &s_rootfs,
                )
                .await
                .unwrap_or_else(|e| panic!("stratabox-agent {backend:?} 256MiB boot failed: {e}"));

            let out = rpc_exec(
                &rt_real,
                &sid,
                &spawned.aether_endpoint,
                "echo REAL_AGENT_UID=$(id -u)",
            )
            .await;
            assert_eq!(
                out.exit_code, 0,
                "stratabox-agent {backend:?} stderr: {}",
                out.stderr
            );
            assert!(
                out.stdout.contains("REAL_AGENT_UID=65534"),
                "stratabox-agent {backend:?} stdout: {}",
                out.stdout
            );
            rt_real.stop(&sid).await.unwrap();
        }
        drop(rt_real);
        let _ = fs::remove_dir(&cgroup_parent);
    }
}

#[tokio::test]
async fn init_dirs_exist_immediately_on_container_and_microvm_start_and_ignore_traversal() {
    let guard = TestRuntimeGuard::new(256, false);

    let requested_dirs = vec![
        "/logs/agent".to_string(),
        "/logs/verifier".to_string(),
        "/artifacts".to_string(),
        "../escape_root".to_string(),
        "/logs/../../etc/evil_dir".to_string(),
        "relative/ignored".to_string(),
    ];

    let ctr_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (ctr_rootfs, ctr_rt) = guard.prepare_bare_rootfs(&ctr_id);
    let ctr_spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: ctr_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    init_dirs: requested_dirs.clone(),
                    ..Default::default()
                },
                host_runtime_dir: ctr_rt,
            },
            &ctr_rootfs,
        )
        .await
        .expect("spawn container with init_dirs");

    let ctr_out = rpc_exec(
        &guard.runtime,
        &ctr_id,
        &ctr_spawned.aether_endpoint,
        "test -d /logs/agent && test -d /logs/verifier && test -d /artifacts && \
         test ! -e /etc/evil_dir && echo INIT_DIRS_CTR_OK",
    )
    .await;
    assert_eq!(ctr_out.exit_code, 0, "container stderr: {}", ctr_out.stderr);
    assert!(
        ctr_out.stdout.contains("INIT_DIRS_CTR_OK"),
        "stdout: {}",
        ctr_out.stdout
    );
    guard.runtime.stop(&ctr_id).await.unwrap();

    if !guard
        .runtime
        .supported_backends()
        .contains(&BackendKind::MicroVm)
    {
        return;
    }

    let vm_id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (vm_rootfs, vm_rt) = guard.prepare_bare_rootfs(&vm_id);
    let vm_spawned = guard
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: vm_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    init_dirs: requested_dirs,
                    ..Default::default()
                },
                host_runtime_dir: vm_rt,
            },
            &vm_rootfs,
        )
        .await
        .expect("spawn Firecracker MicroVm with init_dirs");

    let vm_out = rpc_exec(
        &guard.runtime,
        &vm_id,
        &vm_spawned.aether_endpoint,
        "test -d /logs/agent && test -d /logs/verifier && test -d /artifacts && \
         test ! -e /etc/evil_dir && echo INIT_DIRS_VM_OK",
    )
    .await;
    assert_eq!(vm_out.exit_code, 0, "microvm stderr: {}", vm_out.stderr);
    assert!(
        vm_out.stdout.contains("INIT_DIRS_VM_OK"),
        "stdout: {}",
        vm_out.stdout
    );
    guard.runtime.stop(&vm_id).await.unwrap();
}
