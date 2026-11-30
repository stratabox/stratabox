//! KVM virtualization memory-sharing and reclamation integration tests:
//! 1. `virtio-pmem` + `-o dax` (`dax=always`) page-cache sharing across co-located Firecracker
//!    `MicroVm`s and QEMU `FullVm`s, plus `-o ro` fallback on `virtio-blk` block devices.
//! 2. In-guest Linux `DAMON` (`kdamonds` `paddr` `pageout`) + `virtio-balloon` Order-9 (`2 MiB`)
//!    free-page reporting reclaiming live host VMM `VmRSS` without pausing or killing the VM.

mod common;

use common::{build_erofs_image, build_ext4_image_from_dir, rpc_exec, TestRuntimeGuard};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest};
use stratabox_sandbox::reclaim::{
    configure_damon_sysfs, count_resident_file_bytes, parse_iomem_system_ram,
    read_smaps_pmem_sharing, read_vmm_vmrss_bytes, reclaim_cold_file_pages, DamonReclaimConfig,
    SystemRamRegion,
};
use stratabox_sandbox::{SandboxRuntime, SandboxSpawnSpec};

fn write_pseudo_random_blob(path: &Path, size_mb: usize) {
    let mut f = fs::File::create(path).unwrap();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut chunk = vec![0u8; 1024 * 1024];
    for _ in 0..size_mb {
        for slot in chunk.as_chunks_mut::<8>().0 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *slot = state.to_le_bytes();
        }
        f.write_all(&chunk).unwrap();
    }
    f.sync_all().unwrap();
}

struct LoopDevGuard(String);

impl LoopDevGuard {
    fn attach_ro(img: &Path) -> Self {
        let out = Command::new("losetup")
            .args(["--find", "--show", "--read-only"])
            .arg(img)
            .output()
            .expect("losetup --find --show");
        assert!(
            out.status.success(),
            "losetup failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
}

impl Drop for LoopDevGuard {
    fn drop(&mut self) {
        let _ = Command::new("losetup").args(["-d", &self.0]).status();
    }
}

#[tokio::test]
async fn virtio_pmem_dax_page_cache_sharing_across_colocated_microvm_and_fullvm() {
    let harness = TestRuntimeGuard::new_vm();
    let layers_dir = harness.temp_dir.path().join("dax_layers");
    let base_src = layers_dir.join("base_src");
    let tk_src = layers_dir.join("tk_src");
    fs::create_dir_all(base_src.join("models")).unwrap();
    fs::create_dir_all(tk_src.join("opt/tk")).unwrap();

    write_pseudo_random_blob(&base_src.join("models/weights_32m.bin"), 32);
    fs::write(tk_src.join("opt/tk/info.txt"), b"DAX_TOOLKIT_V2\n").unwrap();

    let base_erofs = layers_dir.join("base.erofs");
    let tk_erofs = layers_dir.join("tk.erofs");
    build_erofs_image(&base_src, &base_erofs);
    build_erofs_image(&tk_src, &tk_erofs);

    // Evict host page cache before booting co-located VMs.
    let _ = reclaim_cold_file_pages(&base_erofs);

    // Boot 2 Firecracker `MicroVm`s and 2 QEMU `FullVm`s concurrently sharing `[tk.erofs, base.erofs]`.
    let backends = [
        BackendKind::MicroVm,
        BackendKind::MicroVm,
        BackendKind::FullVm,
        BackendKind::FullVm,
    ];
    let mut running_vms = Vec::new();
    for (idx, backend) in backends.into_iter().enumerate() {
        let id = SandboxId::generate("edge01", backend).unwrap();
        let (mut rootfs, rt_dir) = harness.prepare_bare_rootfs(&id);
        let rw_img = layers_dir.join(format!("rw-{idx}.ext4"));
        build_ext4_image_from_dir(None, &rw_img, 24);
        rootfs.pmem_layer_files = vec![tk_erofs.clone(), base_erofs.clone()];
        rootfs.writable_block_dev = Some(rw_img);

        let spawned = harness
            .runtime
            .spawn(
                &SandboxSpawnSpec {
                    sandbox_id: id.clone(),
                    request: CreateSandboxRequest {
                        backend,
                        memory_limit_mb: 256,
                        cpu_cores_limit: 2,
                        ..Default::default()
                    },
                    host_runtime_dir: rt_dir,
                },
                &rootfs,
            )
            .await
            .unwrap_or_else(|e| panic!("spawn {backend:?} #{idx} failed: {e}"));
        running_vms.push((backend, id, spawned));
    }

    // Inside each guest, verify `/proc/mounts` has active `dax=always` on `/dev/pmem0` and
    // `/dev/pmem1`, read `/models/weights_32m.bin`, and confirm guest workload page-cache stays low.
    let mut checksums = Vec::new();
    for (backend, id, spawned) in &running_vms {
        let probe = rpc_exec(
            &harness.runtime,
            id,
            &spawned.aether_endpoint,
            "grep -E '^/dev/pmem[0-9]+ /.stratabox/layers/[0-9]+ erofs ' /proc/mounts && \
             echo TK=$(cat /opt/tk/info.txt) && \
             echo HASH=$(sha256sum /models/weights_32m.bin | awk '{print $1}') && \
             echo GUEST_FILE_CACHE=$(awk '/^file / {print $2}' /sys/fs/cgroup/stratabox.workload/memory.stat)",
        )
        .await;
        assert_eq!(probe.exit_code, 0, "{backend:?} stderr: {}", probe.stderr);
        assert!(
            probe.stdout.contains("/dev/pmem0")
                && probe.stdout.contains("/dev/pmem1")
                && probe.stdout.contains("dax=always"),
            "{backend:?} missing active DAX on EROFS pmem mounts:\n{}",
            probe.stdout
        );
        assert!(probe.stdout.contains("TK=DAX_TOOLKIT_V2"));

        let hash_line = probe
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("HASH="))
            .expect("HASH line");
        checksums.push(hash_line.trim().to_string());

        let guest_cache_bytes: u64 = probe
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("GUEST_FILE_CACHE="))
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(u64::MAX);
        assert!(
            guest_cache_bytes < 4 * 1024 * 1024,
            "{backend:?} duplicated 32 MiB DAX file into guest page cache ({guest_cache_bytes} bytes)"
        );
    }
    assert!(
        checksums.windows(2).all(|w| w[0] == w[1]),
        "checksum mismatch across DAX guests: {checksums:?}"
    );

    // Verify on the host via `/proc/<vmm_pid>/smaps` + `mincore` that all 4 VMs map `base.erofs`
    // with `MAP_SHARED` (`Shared_Clean >= 30 MiB`, `Private_Clean == 0`, `PSS ~= RSS / 4`).
    let host_resident = count_resident_file_bytes(&base_erofs).unwrap();
    assert!(
        host_resident >= 30 * 1024 * 1024,
        "expected >= 30 MiB resident in host page cache, got {host_resident}"
    );

    for (backend, _id, spawned) in &running_vms {
        let pid = spawned.pid.expect("VMM pid");
        let smaps = read_smaps_pmem_sharing(pid, &base_erofs).expect("read_smaps_pmem_sharing");
        eprintln!(
            "[DAX-SMAPS] {backend:?} pid={pid}: RSS={} KiB, PSS={} KiB, Shared_Clean={} KiB, Private_Clean={} KiB",
            smaps.rss_bytes / 1024,
            smaps.pss_bytes / 1024,
            smaps.shared_clean_bytes / 1024,
            smaps.private_clean_bytes / 1024,
        );
        assert!(
            smaps.is_map_shared,
            "{backend:?} (pid={pid}) did not map base.erofs with MAP_SHARED: {smaps:?}"
        );
        assert!(
            smaps.shared_clean_bytes >= 30 * 1024 * 1024,
            "{backend:?} (pid={pid}) expected >= 30 MiB Shared_Clean, got {smaps:?}"
        );
        assert_eq!(
            smaps.private_clean_bytes, 0,
            "{backend:?} (pid={pid}) had private page duplication: {smaps:?}"
        );
        assert_eq!(smaps.private_dirty_bytes, 0);
        assert!(
            smaps.pss_bytes <= smaps.rss_bytes / 3 + 1024 * 1024,
            "{backend:?} (pid={pid}) PSS ({}) not shared across 4 VMs (RSS={})",
            smaps.pss_bytes,
            smaps.rss_bytes
        );
    }

    // Verify snapshot `pause()` + `resume()` works cleanly on `virtio-pmem` DAX VMs.
    for (_backend, id, spawned) in &running_vms[..3] {
        harness.runtime.stop(id).await.unwrap();
        let _ = spawned;
    }
    let (_, last_id, last_spawned) = &running_vms[3];
    let pause_m = harness
        .runtime
        .pause(last_id)
        .await
        .expect("pause DAX FullVm");
    assert!(pause_m.reclaimed_bytes > 0);
    let resume_m = harness
        .runtime
        .resume(last_id)
        .await
        .expect("resume DAX FullVm");
    assert!(resume_m.prefetched_bytes > 0);
    let post_snap = rpc_exec(
        &harness.runtime,
        last_id,
        &last_spawned.aether_endpoint,
        "grep 'dax=always' /proc/mounts && cat /opt/tk/info.txt",
    )
    .await;
    assert_eq!(post_snap.exit_code, 0);
    assert!(post_snap.stdout.contains("DAX_TOOLKIT_V2"));
    harness.runtime.stop(last_id).await.unwrap();

    // Verify fallback to `-o ro` on `/dev/vda` when a layer is a loop block device (`/dev/loopN`).
    let unaligned_fb_erofs = layers_dir.join("fallback_blk.erofs");
    build_erofs_image(&tk_src, &unaligned_fb_erofs);
    let loop_guard = LoopDevGuard::attach_ro(&unaligned_fb_erofs);

    let fb_id = SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let (mut fb_rootfs, fb_rt) = harness.prepare_bare_rootfs(&fb_id);
    fb_rootfs.pmem_layer_files = vec![PathBuf::from(&loop_guard.0)];
    let fb_spawned = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: fb_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::FullVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: fb_rt,
            },
            &fb_rootfs,
        )
        .await
        .expect("spawn FullVm with loop block device fallback");
    let fb_check = rpc_exec(
        &harness.runtime,
        &fb_id,
        &fb_spawned.aether_endpoint,
        "grep '^/dev/vda /.stratabox/layers/0 erofs ro' /proc/mounts && cat /opt/tk/info.txt",
    )
    .await;
    assert_eq!(fb_check.exit_code, 0, "stderr: {}", fb_check.stderr);
    assert!(fb_check.stdout.contains("DAX_TOOLKIT_V2"));
    harness.runtime.stop(&fb_id).await.unwrap();
}

#[tokio::test]
async fn in_guest_damon_and_virtio_balloon_fpr_reclaims_live_vmm_rss_on_microvm_and_fullvm() {
    // Verify `/proc/iomem` `System RAM` parser and DAMON sysfs `kdamonds/0` `paddr` + `pageout` writer.
    let sample_iomem = "\
00000000-00000fff : Reserved
00001000-0009fbff : System RAM
00100000-0ffdffff : System RAM
  01000000-025fffff : Kernel code
100000000-17fffffff : System RAM
";
    let regions = parse_iomem_system_ram(sample_iomem);
    assert_eq!(
        regions,
        vec![
            SystemRamRegion {
                start: 0x0010_0000,
                end: 0x0ffe_0000
            },
            SystemRamRegion {
                start: 0x1_0000_0000,
                end: 0x1_8000_0000
            },
        ]
    );

    let mock_sysfs = tempfile::tempdir().unwrap();
    let kd0 = mock_sysfs.path().join("kdamonds/0");
    let ctx0 = kd0.join("contexts/0");
    let sch0 = ctx0.join("schemes/0");
    for d in [
        ctx0.join("monitoring_attrs/intervals"),
        ctx0.join("monitoring_attrs/nr_regions"),
        ctx0.join("targets/0/regions/0"),
        ctx0.join("targets/0/regions/1"),
        sch0.join("access_pattern/sz"),
        sch0.join("access_pattern/nr_accesses"),
        sch0.join("access_pattern/age"),
        sch0.join("quotas"),
    ] {
        fs::create_dir_all(&d).unwrap();
    }
    configure_damon_sysfs(mock_sysfs.path(), &regions, &DamonReclaimConfig::default())
        .expect("configure_damon_sysfs");
    assert_eq!(
        fs::read_to_string(ctx0.join("operations")).unwrap().trim(),
        "paddr"
    );
    assert_eq!(
        fs::read_to_string(sch0.join("action")).unwrap().trim(),
        "pageout"
    );
    assert_eq!(
        fs::read_to_string(ctx0.join("targets/0/regions/0/start"))
            .unwrap()
            .trim(),
        0x0010_0000u64.to_string()
    );
    assert_eq!(
        fs::read_to_string(ctx0.join("targets/0/regions/1/end"))
            .unwrap()
            .trim(),
        0x1_8000_0000u64.to_string()
    );
    assert_eq!(fs::read_to_string(kd0.join("state")).unwrap().trim(), "on");

    // Live reclamation check on both Firecracker `MicroVm` and QEMU `FullVm`:
    // reading an 80 MiB file from non-DAX ext4 inflates host VMM `VmRSS`, then in-guest
    // `stratabox-damon-reclaimd` + `virtio-balloon` Order-9 free-page reporting reclaims >= 45 MiB.
    let harness = TestRuntimeGuard::new_vm();
    let blob_src_dir = harness.temp_dir.path().join("cold_blob_src");
    fs::create_dir_all(&blob_src_dir).unwrap();
    write_pseudo_random_blob(&blob_src_dir.join("cold_dataset_80m.bin"), 80);

    for backend in [BackendKind::MicroVm, BackendKind::FullVm] {
        let id = SandboxId::generate("edge01", backend).unwrap();
        let (mut rootfs, rt_dir) = harness.prepare_bare_rootfs(&id);
        let rw_disk = harness
            .temp_dir
            .path()
            .join(format!("cold-disk-{}.ext4", backend.short_code()));
        build_ext4_image_from_dir(Some(&blob_src_dir), &rw_disk, 112);
        rootfs.writable_block_dev = Some(rw_disk);

        let spawned = harness
            .runtime
            .spawn(
                &SandboxSpawnSpec {
                    sandbox_id: id.clone(),
                    request: CreateSandboxRequest {
                        backend,
                        memory_limit_mb: 384,
                        cpu_cores_limit: 2,
                        ..Default::default()
                    },
                    host_runtime_dir: rt_dir,
                },
                &rootfs,
            )
            .await
            .unwrap_or_else(|e| panic!("spawn {backend:?} for DAMON+FPR test failed: {e}"));

        let vmm_pid = spawned.pid.expect("live VMM pid");
        let rss_baseline = read_vmm_vmrss_bytes(vmm_pid).expect("baseline VmRSS");

        let init_status = rpc_exec(
            &harness.runtime,
            &id,
            &spawned.aether_endpoint,
            "/.stratabox/bin/stratabox-damon-ctl status",
        )
        .await;
        assert_eq!(
            init_status.exit_code, 0,
            "{backend:?}: {}",
            init_status.stderr
        );
        assert!(
            init_status
                .stdout
                .contains("percpu_pagelist_high_fraction=8")
                && init_status.stdout.contains("virtio_balloon_bound=1"),
            "{backend:?} unexpected damon status:\n{}",
            init_status.stdout
        );

        let read_res = rpc_exec(
            &harness.runtime,
            &id,
            &spawned.aether_endpoint,
            "cat /mnt/rw/cold_dataset_80m.bin > /dev/null && awk '/^file / {print $2}' /sys/fs/cgroup/stratabox.workload/memory.stat",
        )
        .await;
        assert_eq!(read_res.exit_code, 0, "{backend:?}: {}", read_res.stderr);
        let rss_peak = read_vmm_vmrss_bytes(vmm_pid).expect("peak VmRSS");
        let rss_inflated = rss_peak.saturating_sub(rss_baseline);
        assert!(
            rss_inflated >= 50 * 1024 * 1024,
            "{backend:?} expected reading 80 MiB file to inflate host VmRSS by >= 50 MiB (baseline={} MiB, peak={} MiB)",
            rss_baseline / (1024 * 1024),
            rss_peak / (1024 * 1024)
        );

        // Poll `/proc/<vmm_pid>/status` while the VM stays live as DAMON and `virtio-balloon`
        // Order-9 free-page reporting return host RAM.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut rss_after = rss_peak;
        while Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(250)).await;
            rss_after = read_vmm_vmrss_bytes(vmm_pid).expect("live VmRSS");
            if rss_peak.saturating_sub(rss_after) >= 48 * 1024 * 1024 {
                break;
            }
        }

        let reclaimed_host_rss = rss_peak.saturating_sub(rss_after);
        let post_status = rpc_exec(
            &harness.runtime,
            &id,
            &spawned.aether_endpoint,
            "/.stratabox/bin/stratabox-damon-ctl status",
        )
        .await;
        eprintln!(
            "[DAMON-FPR] {backend:?} pid={vmm_pid}: baseline={} KiB -> peak={} KiB -> after={} KiB (reclaimed={} KiB)",
            rss_baseline / 1024,
            rss_peak / 1024,
            rss_after / 1024,
            reclaimed_host_rss / 1024,
        );
        assert!(
            reclaimed_host_rss >= 45 * 1024 * 1024,
            "{backend:?} expected >= 45 MiB live host VmRSS drop via DAMON + virtio-balloon FPR \
             (baseline={} MiB, peak={} MiB, after={} MiB, delta={} MiB, guest_status='{}')",
            rss_baseline / (1024 * 1024),
            rss_peak / (1024 * 1024),
            rss_after / (1024 * 1024),
            reclaimed_host_rss / (1024 * 1024),
            post_status.stdout.trim()
        );
        assert!(
            post_status.stdout.contains("reclaim_passes=")
                && !post_status.stdout.contains("reclaim_passes=0\n"),
            "{backend:?} expected >= 1 proactive guest reclaim pass:\n{}",
            post_status.stdout
        );

        assert!(Path::new(&format!("/proc/{vmm_pid}")).exists());
        assert!(harness.runtime.is_alive(&id).await.unwrap());
        let ping_exec = rpc_exec(
            &harness.runtime,
            &id,
            &spawned.aether_endpoint,
            "echo STILL_RUNNING_OK",
        )
        .await;
        assert_eq!(ping_exec.stdout.trim(), "STILL_RUNNING_OK");

        harness.runtime.stop(&id).await.unwrap();
    }
}
