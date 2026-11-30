//! Live KVM integration tests for jailed Firecracker security invariants, `pmem` DAX sharing,
//! incremental `Diff` snapshots, and `UffdServer` lazy demand-paging restore.

mod common;

use common::{
    build_erofs_image, build_ext4_image, count_uffd_threads, host_has_kvm_and_jailer,
    mountinfo_contains, rpc_exec, FirecrackerHarness,
};
use std::fs;
use std::path::Path;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, SnapshotRestoreMode};
use stratabox_proto::traits::{SandboxRuntime, SandboxSpawnSpec};
use stratabox_sandbox::reclaim::read_smaps_pmem_sharing;
use stratabox_sandbox::{
    inspect_process_jail_security, JailerMode, DEFAULT_JAILER_GID, DEFAULT_JAILER_UID,
};
use tokio::sync::Mutex;

/// Serialize leak-checking live KVM tests so `/proc/self/task` UFFD thread counts
/// and jail mount assertions do not race across tests in this binary.
static KVM_E2E_LOCK: Mutex<()> = Mutex::const_new(());

#[tokio::test]
async fn jailed_firecracker_microvm_security_pmem_dax_tap_owner_and_zero_leaks() {
    let _guard = KVM_E2E_LOCK.lock().await;
    if !host_has_kvm_and_jailer() {
        eprintln!("skipping jailed Firecracker test: KVM/firecracker/jailer/root unavailable");
        return;
    }

    let harness = FirecrackerHarness::new(JailerMode::Required, true, true);
    let layers_dir = harness.temp_dir.path().join("layers");
    let erofs_src = layers_dir.join("base_src");
    fs::create_dir_all(erofs_src.join("etc")).unwrap();
    fs::write(
        erofs_src.join("etc/jailed_dax_marker.txt"),
        "JAILED_DAX_VERIFIED_2026\n",
    )
    .unwrap();
    let base_erofs = layers_dir.join("base.erofs");
    build_erofs_image(&erofs_src, &base_erofs);

    let rw_disk = layers_dir.join("rw.ext4");
    build_ext4_image(&rw_disk, 24);

    let sid = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (mut rootfs, rt_dir) = harness.prepare_bare_rootfs(&sid);
    rootfs.pmem_layer_files = vec![base_erofs.clone()];
    rootfs.writable_block_dev = Some(rw_disk.clone());

    let spawned = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: sid.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_dir,
            },
            &rootfs,
        )
        .await
        .expect("spawn jailed Firecracker MicroVm");

    let pid = harness
        .runtime
        .firecracker_pid(&sid)
        .await
        .expect("running jailed Firecracker pid");
    assert_eq!(spawned.pid, Some(pid));

    let jail_root = harness
        .runtime
        .firecracker_jail_root_dir(&sid)
        .await
        .expect("active jail root dir");
    let jail_dir = harness
        .runtime
        .firecracker_jail_dir(&sid)
        .await
        .expect("active jail dir");
    assert!(jail_root.is_dir());

    // Inspect `/proc/<pid>` for jailer UID/GID, zero capabilities, seccomp, and chroot isolation.
    let sec = inspect_process_jail_security(pid).expect("inspect jailed Firecracker security");
    assert!(
        sec.has_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID),
        "expected Uid=Gid=65534, got {sec:?}"
    );
    assert!(sec.is_non_root(), "jailed process must be non-root");
    assert!(
        sec.has_zero_capabilities(),
        "expected CapEff=0, got {}",
        sec.cap_eff_hex
    );
    assert_eq!(sec.seccomp_mode, 2, "main thread must enforce Seccomp=2");
    assert!(
        sec.all_threads_seccomp_filter,
        "all jailed Firecracker threads must enforce Seccomp=2: {:?}",
        sec.threads
    );
    assert!(
        sec.isolated_mount_ns && sec.is_chroot_isolated(&jail_root),
        "expected pivot_root isolation at {}, got {sec:?}",
        jail_root.display()
    );

    // Verify host TAP device ownership matches jailed UID:GID (65534:65534).
    let tap = harness
        .runtime
        .vm_tap_link(&sid)
        .expect("MicroVm TAP link must be provisioned");
    let tap_ifname = tap.host_ifname.clone();
    let (tap_uid, tap_gid) = tap.owner_uid_gid().expect("read TAP owner/group");
    assert_eq!(tap_uid, Some(DEFAULT_JAILER_UID));
    assert_eq!(tap_gid, Some(DEFAULT_JAILER_GID));

    // Execute inside guest over vsock to verify DAX pmem EROFS mount, writable ext4 disk, and eth0.
    let res = rpc_exec(
        &harness.runtime,
        &sid,
        &spawned.aether_endpoint,
        "grep 'dax=always' /proc/mounts && \
         cat /etc/jailed_dax_marker.txt && \
         mkdir -p /root && echo DISK_WRITE_OK > /root/test.txt && \
         cat /root/test.txt && \
         ip -o -4 addr show eth0",
    )
    .await;
    assert_eq!(res.exit_code, 0, "guest exec failed: stderr={}", res.stderr);
    assert!(
        res.stdout.contains("dax=always"),
        "missing DAX mount: {}",
        res.stdout
    );
    assert!(res.stdout.contains("JAILED_DAX_VERIFIED_2026"));
    assert!(res.stdout.contains("DISK_WRITE_OK"));
    assert!(res.stdout.contains(&tap.guest_ip.to_string()));

    // Verify MAP_SHARED host page-cache inode sharing on `base.erofs` inside chroot.
    let smaps = read_smaps_pmem_sharing(pid, &base_erofs).expect("read_smaps_pmem_sharing");
    assert!(
        smaps.is_map_shared,
        "jailed Firecracker must map pmem base.erofs with MAP_SHARED: {smaps:?}"
    );

    // Stop sandbox and verify no leaked processes, TAPs, mounts, jail dirs, or UFFD threads.
    harness
        .runtime
        .stop(&sid)
        .await
        .expect("stop jailed MicroVm");
    assert!(!harness.runtime.is_alive(&sid).await.unwrap());
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "jailed Firecracker pid {pid} leaked after stop()"
    );
    assert!(
        !Path::new(&format!("/sys/class/net/{tap_ifname}")).exists(),
        "TAP {tap_ifname} leaked after stop()"
    );
    assert!(
        !jail_dir.exists(),
        "jail dir {} leaked after stop()",
        jail_dir.display()
    );
    assert!(
        !mountinfo_contains(&jail_dir.to_string_lossy()),
        "bind mount under {} leaked in /proc/self/mountinfo",
        jail_dir.display()
    );
    assert_eq!(count_uffd_threads(), 0, "leaked stratabox-uffd thread");
}

#[tokio::test]
async fn diff_snapshots_and_uffd_lazy_restore_jailed_and_unjailed() {
    let _guard = KVM_E2E_LOCK.lock().await;
    if !host_has_kvm_and_jailer() {
        eprintln!("skipping Diff+UFFD Firecracker test: KVM/firecracker/jailer/root unavailable");
        return;
    }

    for jail_mode in [JailerMode::Required, JailerMode::Disabled] {
        let jailed = jail_mode == JailerMode::Required;
        let harness = FirecrackerHarness::new(jail_mode, true, true);
        let sid = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
        let (rootfs, rt_dir) = harness.prepare_bare_rootfs(&sid);

        let spawned = harness
            .runtime
            .spawn(
                &SandboxSpawnSpec {
                    sandbox_id: sid.clone(),
                    request: CreateSandboxRequest {
                        backend: BackendKind::MicroVm,
                        memory_limit_mb: 256,
                        cpu_cores_limit: 2,
                        ..Default::default()
                    },
                    host_runtime_dir: rt_dir,
                },
                &rootfs,
            )
            .await
            .unwrap_or_else(|e| panic!("spawn MicroVm ({jail_mode}) failed: {e}"));

        let pid0 = harness.runtime.firecracker_pid(&sid).await.unwrap();
        let jail_dir0 = harness.runtime.firecracker_jail_dir(&sid).await;
        let tap_ifname = harness.runtime.vm_tap_link(&sid).map(|t| t.host_ifname);

        // Stage 1: Write pre-Full RAM state.
        let r1 = rpc_exec(
            &harness.runtime,
            &sid,
            &spawned.aether_endpoint,
            "echo PRE_FULL_STATE_101 > /tmp/stage1.txt && cat /tmp/stage1.txt",
        )
        .await;
        assert_eq!(r1.exit_code, 0, "stderr={}", r1.stderr);
        assert_eq!(r1.stdout.trim(), "PRE_FULL_STATE_101");

        // Pause #1 takes a Full snapshot, terminates Firecracker, and removes Gen-0 jail dir.
        let p1 = harness.runtime.pause(&sid).await.expect("Pause #1 (Full)");
        assert_eq!(p1.snapshot_kind.as_deref(), Some("full"));
        assert_eq!(p1.snapshot_bytes, 256 * 1024 * 1024);
        assert!(p1.reclaimed_bytes > 0);
        assert!(!Path::new(&format!("/proc/{pid0}")).exists());
        if let Some(ref jd0) = jail_dir0 {
            assert!(!jd0.exists(), "Gen-0 jail dir leaked after pause #1");
            assert!(!mountinfo_contains(&jd0.to_string_lossy()));
        }
        assert_eq!(count_uffd_threads(), 0);

        // Resume #1 uses UFFD lazy demand-paging in both jailed and unjailed modes.
        let res1 = harness
            .runtime
            .resume(&sid)
            .await
            .unwrap_or_else(|e| panic!("Resume #1 UFFD ({jail_mode}) failed: {e}"));
        assert_eq!(
            res1.restore_mode.as_deref(),
            Some("uffd"),
            "expected UFFD lazy restore in {jail_mode} mode, got {res1:?}"
        );
        assert!(
            res1.uffd_faults_served > 0,
            "expected UFFD page faults served in {jail_mode} mode: {res1:?}"
        );
        assert!(res1.prefetched_bytes > 0);

        let pid1 = harness.runtime.firecracker_pid(&sid).await.unwrap();
        assert_ne!(pid1, pid0);
        let jail_dir1 = harness.runtime.firecracker_jail_dir(&sid).await;
        if jailed {
            let jail_root1 = harness
                .runtime
                .firecracker_jail_root_dir(&sid)
                .await
                .unwrap();
            let sec1 = inspect_process_jail_security(pid1).unwrap();
            assert!(sec1.has_uid_gid(DEFAULT_JAILER_UID, DEFAULT_JAILER_GID));
            assert!(sec1.has_zero_capabilities());
            assert_eq!(sec1.seccomp_mode, 2);
            assert!(sec1.all_threads_seccomp_filter);
            assert!(sec1.isolated_mount_ns && sec1.is_chroot_isolated(&jail_root1));
        }

        // Verify lazy paging copied less than the full 256 MiB guest RAM.
        let m1 = harness
            .runtime
            .firecracker_uffd_metrics(&sid)
            .await
            .expect("UFFD metrics on Gen-1");
        assert!(m1.connected);
        assert_eq!(m1.errors, 0);
        assert!(
            m1.bytes_copied < 256 * 1024 * 1024,
            "expected lazy demand paging (< 256 MiB), copied {} bytes",
            m1.bytes_copied
        );
        eprintln!(
            "[UFFD-E2E {jail_mode}] Gen-1 resume: {}ms, faults={}, copied={} KiB / 262144 KiB",
            res1.duration_ms,
            m1.faults_served,
            m1.bytes_copied / 1024
        );

        // Mutate a small amount of RAM and verify pre-Full state survived.
        let r2 = rpc_exec(
            &harness.runtime,
            &sid,
            &spawned.aether_endpoint,
            "cat /tmp/stage1.txt && echo POST_DIFF_STATE_202 > /tmp/stage2.txt && cat /tmp/stage2.txt",
        )
        .await;
        assert_eq!(r2.exit_code, 0, "stderr={}", r2.stderr);
        assert!(r2.stdout.contains("PRE_FULL_STATE_101"));
        assert!(r2.stdout.contains("POST_DIFF_STATE_202"));

        // Pause #2 captures an incremental Diff snapshot (`dirty_bytes < snapshot_bytes`).
        let p2 = harness.runtime.pause(&sid).await.expect("Pause #2 (Diff)");
        assert_eq!(p2.snapshot_kind.as_deref(), Some("diff"));
        assert_eq!(p2.snapshot_bytes, 256 * 1024 * 1024);
        assert!(
            p2.dirty_bytes > 0 && p2.dirty_bytes < p2.snapshot_bytes,
            "expected sparse Diff dirty_bytes ({}) < snapshot_bytes ({})",
            p2.dirty_bytes,
            p2.snapshot_bytes
        );
        eprintln!(
            "[DIFF-E2E {jail_mode}] Pause #2 Diff: dirty={} KiB / {} KiB ({:.1}%)",
            p2.dirty_bytes / 1024,
            p2.snapshot_bytes / 1024,
            (p2.dirty_bytes as f64 / p2.snapshot_bytes as f64) * 100.0
        );
        assert!(!Path::new(&format!("/proc/{pid1}")).exists());
        if let Some(ref jd1) = jail_dir1 {
            assert!(!jd1.exists(), "Gen-1 jail dir leaked after pause #2");
        }
        assert_eq!(
            count_uffd_threads(),
            0,
            "Gen-1 UFFD thread leaked after pause #2"
        );

        // Resume #2 serves multi-layer DiffChain `[full, diff]` via UFFD without disk merge.
        let res2 = harness
            .runtime
            .resume_with_mode(&sid, SnapshotRestoreMode::Uffd)
            .await
            .unwrap_or_else(|e| panic!("Resume #2 DiffChain UFFD ({jail_mode}) failed: {e}"));
        assert_eq!(res2.restore_mode.as_deref(), Some("uffd"));
        assert!(res2.uffd_faults_served > 0);
        let pid2 = harness.runtime.firecracker_pid(&sid).await.unwrap();
        let jail_dir2 = harness.runtime.firecracker_jail_dir(&sid).await;

        let r3 = rpc_exec(
            &harness.runtime,
            &sid,
            &spawned.aether_endpoint,
            "echo S1=$(cat /tmp/stage1.txt) S2=$(cat /tmp/stage2.txt) && echo STAGE3_FILE_FALLBACK > /tmp/stage3.txt",
        )
        .await;
        assert_eq!(r3.exit_code, 0, "stderr={}", r3.stderr);
        assert!(r3.stdout.contains("S1=PRE_FULL_STATE_101"));
        assert!(r3.stdout.contains("S2=POST_DIFF_STATE_202"));

        let m2 = harness
            .runtime
            .firecracker_uffd_metrics(&sid)
            .await
            .unwrap();
        assert_eq!(m2.errors, 0);
        assert!(m2.diff_layer_hits > 0, "expected Diff layer hits: {m2:?}");
        assert!(m2.base_layer_hits > 0, "expected Base layer hits: {m2:?}");

        // Pause #3 followed by explicit `File` mode exercises sparse DiffChain compaction.
        let p3 = harness
            .runtime
            .pause(&sid)
            .await
            .expect("Pause #3 (Diff #2)");
        assert_eq!(p3.snapshot_kind.as_deref(), Some("diff"));
        let res3 = harness
            .runtime
            .resume_with_mode(&sid, SnapshotRestoreMode::File)
            .await
            .expect("Resume #3 via File compaction fallback");
        assert_eq!(res3.restore_mode.as_deref(), Some("file"));
        assert_eq!(res3.uffd_faults_served, 0);
        assert_eq!(count_uffd_threads(), 0);
        let pid3 = harness.runtime.firecracker_pid(&sid).await.unwrap();
        let jail_dir3 = harness.runtime.firecracker_jail_dir(&sid).await;

        let r4 = rpc_exec(
            &harness.runtime,
            &sid,
            &spawned.aether_endpoint,
            "echo S1=$(cat /tmp/stage1.txt) S2=$(cat /tmp/stage2.txt) S3=$(cat /tmp/stage3.txt)",
        )
        .await;
        assert_eq!(r4.exit_code, 0, "stderr={}", r4.stderr);
        assert!(r4.stdout.contains("S1=PRE_FULL_STATE_101"));
        assert!(r4.stdout.contains("S2=POST_DIFF_STATE_202"));
        assert!(r4.stdout.contains("S3=STAGE3_FILE_FALLBACK"));

        // Stop and verify clean teardown across all generations.
        harness.runtime.stop(&sid).await.unwrap();
        for p in [pid0, pid1, pid2, pid3] {
            assert!(!Path::new(&format!("/proc/{p}")).exists());
        }
        for jd in [jail_dir0, jail_dir1, jail_dir2, jail_dir3]
            .into_iter()
            .flatten()
        {
            assert!(!jd.exists(), "jail dir {} leaked", jd.display());
            assert!(!mountinfo_contains(&jd.to_string_lossy()));
        }
        if let Some(ref ifn) = tap_ifname {
            assert!(!Path::new(&format!("/sys/class/net/{ifn}")).exists());
        }
        assert_eq!(count_uffd_threads(), 0);
        assert!(!mountinfo_contains(&harness.chroot_base.to_string_lossy()));
    }
}
