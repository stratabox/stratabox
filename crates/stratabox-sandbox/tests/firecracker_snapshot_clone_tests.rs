//! Live KVM integration tests for cross-sandbox reusable Firecracker snapshot templates
//! (`Full` + `Diff` child + paused capture) and isolated multi-clone forks (`clone_from_snapshot`).

mod common;

use common::{
    build_erofs_image, build_ext4_image, count_uffd_threads, host_has_kvm_and_jailer,
    mountinfo_contains, rpc_exec, FirecrackerHarness,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, CreateSnapshotRequest, SnapshotKind, SnapshotRestoreMode,
};
use stratabox_proto::traits::{SandboxRuntime, SandboxSpawnSpec};
use stratabox_sandbox::{
    inspect_process_jail_security, JailerMode, DEFAULT_JAILER_GID, DEFAULT_JAILER_UID,
};
use tokio::sync::Mutex;

static KVM_E2E_LOCK: Mutex<()> = Mutex::const_new(());

#[tokio::test]
async fn cross_sandbox_snapshot_templates_and_isolated_clones() {
    let _guard = KVM_E2E_LOCK.lock().await;
    if !host_has_kvm_and_jailer() {
        eprintln!("skipping snapshot clone test: KVM/firecracker/jailer/root unavailable");
        return;
    }

    let harness = FirecrackerHarness::new(JailerMode::Required, true, true);
    let layers_dir = harness.temp_dir.path().join("layers");
    let erofs_src = layers_dir.join("base_src");
    fs::create_dir_all(erofs_src.join("etc")).unwrap();
    fs::write(
        erofs_src.join("etc/tpl_base.txt"),
        "SHARED_BASE_EROFS_LAYER\n",
    )
    .unwrap();
    let base_erofs = layers_dir.join("base.erofs");
    build_erofs_image(&erofs_src, &base_erofs);

    let rw_disk_a = layers_dir.join("rw-a.ext4");
    build_ext4_image(&rw_disk_a, 24);

    // Boot MicroVM A with shared EROFS and writable ext4 disk.
    let id_a = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (mut rootfs_a, rt_a) = harness.prepare_bare_rootfs(&id_a);
    rootfs_a.pmem_layer_files = vec![base_erofs.clone()];
    rootfs_a.writable_block_dev = Some(rw_disk_a.clone());

    let vm_a = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id_a.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_a,
            },
            &rootfs_a,
        )
        .await
        .expect("spawn origin MicroVM A");

    let seed_a = rpc_exec(
        &harness.runtime,
        &id_a,
        &vm_a.aether_endpoint,
        "echo RAM_SEED_FULL_A > /tmp/seed.txt && \
         mkdir -p /root && echo DISK_SEED_FULL_A > /root/disk_seed.txt && \
         sync && cat /etc/tpl_base.txt",
    )
    .await;
    assert_eq!(seed_a.exit_code, 0, "stderr={}", seed_a.stderr);
    assert!(seed_a.stdout.contains("SHARED_BASE_EROFS_LAYER"));

    // Capture Full snapshot template (`keep_running: true`).
    let mut labels = BTreeMap::new();
    labels.insert("env".into(), "swe-bench".into());
    let snap_full = harness
        .runtime
        .create_snapshot(
            &id_a,
            &CreateSnapshotRequest {
                snapshot_id: Some("tpl-full-v1".into()),
                snapshot_kind: SnapshotKind::Full,
                keep_running: true,
                labels: labels.clone(),
            },
        )
        .await
        .expect("create Full snapshot template");
    assert_eq!(snap_full.snapshot_id, "tpl-full-v1");
    assert_eq!(snap_full.snapshot_kind, SnapshotKind::Full);
    assert_eq!(snap_full.parent_snapshot_id, None);
    assert_eq!(snap_full.mem_size_bytes, 256 * 1024 * 1024);
    assert_eq!(snap_full.labels, labels);
    assert!(
        harness.runtime.firecracker_pid(&id_a).await.is_some(),
        "origin VM A should remain running after keep_running=true snapshot"
    );

    // Mutate A's RAM and disk, then capture incremental Diff child template.
    let mut_a = rpc_exec(
        &harness.runtime,
        &id_a,
        &vm_a.aether_endpoint,
        "echo RAM_SEED_DIFF_A > /tmp/diff_seed.txt && \
         echo DISK_SEED_DIFF_A > /root/disk_diff.txt && sync",
    )
    .await;
    assert_eq!(mut_a.exit_code, 0, "stderr={}", mut_a.stderr);

    let snap_diff = harness
        .runtime
        .create_snapshot(
            &id_a,
            &CreateSnapshotRequest {
                snapshot_id: Some("tpl-diff-v2".into()),
                snapshot_kind: SnapshotKind::Diff,
                keep_running: true,
                labels: BTreeMap::new(),
            },
        )
        .await
        .expect("create Diff child snapshot template");
    assert_eq!(snap_diff.snapshot_id, "tpl-diff-v2");
    assert_eq!(snap_diff.snapshot_kind, SnapshotKind::Diff);
    assert_eq!(snap_diff.parent_snapshot_id.as_deref(), Some("tpl-full-v1"));
    assert!(
        snap_diff.dirty_bytes > 0 && snap_diff.dirty_bytes < snap_diff.mem_size_bytes,
        "expected sparse Diff template dirty_bytes ({}) < mem_size ({})",
        snap_diff.dirty_bytes,
        snap_diff.mem_size_bytes
    );

    // Snapshotting an already Paused VM keeps it Paused even when `keep_running = true`.
    harness.runtime.pause(&id_a).await.expect("pause VM A");
    assert!(harness.runtime.firecracker_pid(&id_a).await.is_none());
    let snap_paused = harness
        .runtime
        .create_snapshot(
            &id_a,
            &CreateSnapshotRequest {
                snapshot_id: Some("tpl-from-paused".into()),
                snapshot_kind: SnapshotKind::Full,
                keep_running: true,
                labels: BTreeMap::new(),
            },
        )
        .await
        .expect("create snapshot from already-Paused VM A");
    assert_eq!(snap_paused.snapshot_id, "tpl-from-paused");
    assert!(
        harness.runtime.firecracker_pid(&id_a).await.is_none(),
        "already-Paused VM A must remain Paused when keep_running=true"
    );
    assert!(harness.runtime.is_alive(&id_a).await.unwrap());

    // Resume A so A, B, and C run concurrently for isolation checks.
    harness.runtime.resume(&id_a).await.expect("resume VM A");

    let listed = harness
        .runtime
        .list_snapshots()
        .await
        .expect("list_snapshots");
    assert_eq!(listed.len(), 3);
    assert_eq!(
        harness
            .runtime
            .get_snapshot("tpl-diff-v2")
            .await
            .unwrap()
            .parent_snapshot_id
            .as_deref(),
        Some("tpl-full-v1")
    );

    // Clone MicroVM B and MicroVM C from `tpl-diff-v2` using UFFD lazy memory sharing.
    let id_b = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let id_c = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let rt_b = harness.temp_dir.path().join("clone_b_rt");
    let rt_c = harness.temp_dir.path().join("clone_c_rt");

    let vm_b = harness
        .runtime
        .clone_from_snapshot(
            &SandboxSpawnSpec {
                sandbox_id: id_b.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_b,
            },
            "tpl-diff-v2",
            SnapshotRestoreMode::Uffd,
        )
        .await
        .expect("clone MicroVM B from tpl-diff-v2 via UFFD");

    let vm_c = harness
        .runtime
        .clone_from_snapshot(
            &SandboxSpawnSpec {
                sandbox_id: id_c.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_c,
            },
            "tpl-diff-v2",
            SnapshotRestoreMode::Uffd,
        )
        .await
        .expect("clone MicroVM C from tpl-diff-v2 via UFFD");

    // Verify independent PIDs, jailed security, distinct TAPs, and UFFD fault servicing.
    let pid_a = harness.runtime.firecracker_pid(&id_a).await.unwrap();
    let pid_b = harness.runtime.firecracker_pid(&id_b).await.unwrap();
    let pid_c = harness.runtime.firecracker_pid(&id_c).await.unwrap();
    assert_ne!(pid_a, pid_b);
    assert_ne!(pid_b, pid_c);
    assert_ne!(pid_a, pid_c);

    for (label, sid, pid) in [("B", &id_b, pid_b), ("C", &id_c, pid_c)] {
        let jroot = harness
            .runtime
            .firecracker_jail_root_dir(sid)
            .await
            .unwrap();
        let sec = inspect_process_jail_security(pid).unwrap();
        assert!(
            sec.has_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID),
            "{label}: {sec:?}"
        );
        assert!(sec.has_zero_capabilities(), "{label}: {sec:?}");
        assert!(sec.all_threads_seccomp_filter, "{label}: {sec:?}");
        assert!(sec.is_chroot_isolated(&jroot), "{label}: {sec:?}");
        let um = harness.runtime.firecracker_uffd_metrics(sid).await.unwrap();
        assert!(
            um.connected && um.faults_served > 0 && um.errors == 0,
            "{label}: {um:?}"
        );
    }

    let tap_a = harness.runtime.vm_tap_link(&id_a).map(|t| t.host_ifname);
    let tap_b = harness.runtime.vm_tap_link(&id_b).map(|t| t.host_ifname);
    let tap_c = harness.runtime.vm_tap_link(&id_c).map(|t| t.host_ifname);
    assert!(tap_a.is_some() && tap_b.is_some() && tap_c.is_some());
    assert_ne!(tap_a, tap_b);
    assert_ne!(tap_b, tap_c);
    assert_ne!(tap_a, tap_c);

    // Verify clones B and C inherited A's pre-snapshot RAM and disk state.
    for (label, sid, ep) in [
        ("B", &id_b, &vm_b.aether_endpoint),
        ("C", &id_c, &vm_c.aether_endpoint),
    ] {
        let check = rpc_exec(
            &harness.runtime,
            sid,
            ep,
            "echo R1=$(cat /tmp/seed.txt) R2=$(cat /tmp/diff_seed.txt) \
             D1=$(cat /root/disk_seed.txt) D2=$(cat /root/disk_diff.txt) \
             E=$(cat /etc/tpl_base.txt)",
        )
        .await;
        assert_eq!(
            check.exit_code, 0,
            "clone {label} check failed: {}",
            check.stderr
        );
        assert!(
            check.stdout.contains("R1=RAM_SEED_FULL_A"),
            "{label}: {}",
            check.stdout
        );
        assert!(
            check.stdout.contains("R2=RAM_SEED_DIFF_A"),
            "{label}: {}",
            check.stdout
        );
        assert!(
            check.stdout.contains("D1=DISK_SEED_FULL_A"),
            "{label}: {}",
            check.stdout
        );
        assert!(
            check.stdout.contains("D2=DISK_SEED_DIFF_A"),
            "{label}: {}",
            check.stdout
        );
        assert!(
            check.stdout.contains("E=SHARED_BASE_EROFS_LAYER"),
            "{label}: {}",
            check.stdout
        );
    }

    // Mutate RAM (`/tmp/who`) and writable disk (`/root/who_disk.txt`) independently in A, B, C.
    let wa = rpc_exec(
        &harness.runtime,
        &id_a,
        &vm_a.aether_endpoint,
        "echo WHO_A > /tmp/who && echo DISK_A > /root/who_disk.txt && echo OVERWRITE_A > /root/disk_seed.txt",
    )
    .await;
    let wb = rpc_exec(
        &harness.runtime,
        &id_b,
        &vm_b.aether_endpoint,
        "echo WHO_B > /tmp/who && echo DISK_B > /root/who_disk.txt && echo OVERWRITE_B > /root/disk_seed.txt",
    )
    .await;
    let wc = rpc_exec(
        &harness.runtime,
        &id_c,
        &vm_c.aether_endpoint,
        "echo WHO_C > /tmp/who && echo DISK_C > /root/who_disk.txt && echo OVERWRITE_C > /root/disk_seed.txt",
    )
    .await;
    assert_eq!((wa.exit_code, wb.exit_code, wc.exit_code), (0, 0, 0));

    // Confirm RAM and disk isolation across A, B, and C.
    for (sid, ep, exp_who, exp_disk, exp_over) in [
        (
            &id_a,
            &vm_a.aether_endpoint,
            "WHO_A",
            "DISK_A",
            "OVERWRITE_A",
        ),
        (
            &id_b,
            &vm_b.aether_endpoint,
            "WHO_B",
            "DISK_B",
            "OVERWRITE_B",
        ),
        (
            &id_c,
            &vm_c.aether_endpoint,
            "WHO_C",
            "DISK_C",
            "OVERWRITE_C",
        ),
    ] {
        let verify = rpc_exec(
            &harness.runtime,
            sid,
            ep,
            "echo W=$(cat /tmp/who) D=$(cat /root/who_disk.txt) O=$(cat /root/disk_seed.txt)",
        )
        .await;
        assert_eq!(verify.exit_code, 0);
        assert_eq!(
            verify.stdout.trim(),
            format!("W={exp_who} D={exp_disk} O={exp_over}")
        );
    }

    let jdir_a = harness.runtime.firecracker_jail_dir(&id_a).await.unwrap();
    let jdir_b = harness.runtime.firecracker_jail_dir(&id_b).await.unwrap();
    let jdir_c = harness.runtime.firecracker_jail_dir(&id_c).await.unwrap();

    // Stop A, B, C and test snapshot parent-child deletion guard.
    harness.runtime.stop(&id_a).await.unwrap();
    harness.runtime.stop(&id_b).await.unwrap();
    harness.runtime.stop(&id_c).await.unwrap();

    let parent_del_err = harness
        .runtime
        .delete_snapshot("tpl-full-v1")
        .await
        .expect_err("deleting parent snapshot with active child must fail");
    assert_eq!(parent_del_err.code, ErrorCode::InvalidArgument);

    harness
        .runtime
        .delete_snapshot("tpl-diff-v2")
        .await
        .unwrap();
    harness
        .runtime
        .delete_snapshot("tpl-from-paused")
        .await
        .unwrap();
    harness
        .runtime
        .delete_snapshot("tpl-full-v1")
        .await
        .unwrap();
    assert!(harness.runtime.list_snapshots().await.unwrap().is_empty());

    // Verify clean teardown of processes, mounts, TAPs, jail dirs, and UFFD threads.
    for p in [pid_a, pid_b, pid_c] {
        assert!(!Path::new(&format!("/proc/{p}")).exists(), "pid {p} leaked");
    }
    for jd in [jdir_a, jdir_b, jdir_c] {
        assert!(!jd.exists(), "jail dir {} leaked", jd.display());
        assert!(!mountinfo_contains(&jd.to_string_lossy()));
    }
    for tap_name in [tap_a, tap_b, tap_c].into_iter().flatten() {
        assert!(
            !Path::new(&format!("/sys/class/net/{tap_name}")).exists(),
            "TAP {tap_name} leaked"
        );
    }
    assert_eq!(count_uffd_threads(), 0, "leaked stratabox-uffd thread");
    assert!(!mountinfo_contains(&harness.chroot_base.to_string_lossy()));
}
