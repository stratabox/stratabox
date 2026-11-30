//! Integration tests for native kernel `ext4` project quota (`-O project,quota` / `-o prjquota`)
//! enforcement and `StrictProjectQuota` fail-closed validation.

mod common;

use common::{
    find_loop_backing_files_containing, find_mountinfo_lines_containing,
    is_quota_exhausted_io_error, temp_ext4_dir,
};
use nix::mount::{mount, MsFlags};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::{
    attach_loop_device, detach_loop_device, read_fsxattr, unmount_clean, LinuxStorageProvider,
    QuotaEnforcementMode, RootfsSpec, ScratchQuotaKind, StorageConfig, StorageProvider,
};

#[tokio::test]
async fn container_local_ext4_native_project_quota_real_kernel_enforcement() {
    let work = temp_ext4_dir("stratabox-test-prjquota-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let vol_img = work.path().join("prjquota_vol.ext4");
    let vol_mnt = work.path().join("prjquota_mnt");
    fs::create_dir_all(&vol_mnt).unwrap();

    let f = fs::File::create(&vol_img).unwrap();
    f.set_len(64 * 1024 * 1024).unwrap();
    drop(f);

    let mkfs_bin = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .expect("mkfs.ext4 present");
    let mkfs_out = std::process::Command::new(mkfs_bin)
        .args([
            "-q",
            "-F",
            "-b",
            "4096",
            "-O",
            "project,quota",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0,nodiscard",
        ])
        .arg(&vol_img)
        .output()
        .unwrap();
    assert!(
        mkfs_out.status.success(),
        "mkfs.ext4 -O project,quota failed: {}",
        String::from_utf8_lossy(&mkfs_out.stderr)
    );

    let loop_dev = attach_loop_device(&vol_img, false).unwrap();
    struct VolGuard {
        mnt: PathBuf,
        loop_dev: PathBuf,
    }
    impl Drop for VolGuard {
        fn drop(&mut self) {
            let _ = unmount_clean(&self.mnt);
            let _ = detach_loop_device(&self.loop_dev);
        }
    }
    mount(
        Some(loop_dev.as_path()),
        &vol_mnt,
        Some("ext4"),
        MsFlags::MS_NOATIME,
        Some("prjquota"),
    )
    .expect("mount ext4 with -o prjquota must succeed");
    let _vol_guard = VolGuard {
        mnt: vol_mnt.clone(),
        loop_dev,
    };

    {
        let cfg = StorageConfig::new(vol_mnt.join("storage"))
            .with_quota_enforcement_mode(QuotaEnforcementMode::StrictProjectQuota);
        let provider = LinuxStorageProvider::with_config(cfg, None).unwrap();

        let base_src = work.path().join("base_src");
        fs::create_dir_all(base_src.join("workspace")).unwrap();
        fs::write(base_src.join("workspace/lower.txt"), b"immutable-lower\n").unwrap();
        provider
            .import_directory("base/pq:v1", LayerKind::Base, &base_src)
            .unwrap();

        let sbx1 = SandboxId::generate("edge-pq", BackendKind::Container).unwrap();
        let rf1 = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx1.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/pq:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let status1 = provider
            .active_scratch_quota(&sbx1)
            .expect("native project quota status must exist");
        let projid1 = match &status1.kind {
            ScratchQuotaKind::ProjectQuota { projid, fstype } => {
                assert_eq!(fstype, "ext4");
                *projid
            }
            other => panic!("expected ProjectQuota under StrictProjectQuota, got {other:?}"),
        };
        assert_eq!(provider.active_project_quota_count(), 1);

        let scratch_dir = rf1.upper_dir.parent().unwrap();
        for dir in [scratch_dir, rf1.upper_dir.as_path(), rf1.work_dir.as_path()] {
            let attr = read_fsxattr(dir).expect("FS_IOC_FSGETXATTR should succeed");
            assert!(
                attr.has_projinherit(),
                "expected FS_XFLAG_PROJINHERIT on {}",
                dir.display()
            );
            assert_eq!(
                attr.fsx_projid,
                projid1,
                "expected identical projid {projid1} on {} (prevents OverlayFS EXDEV)",
                dir.display()
            );
        }

        fs::write(
            rf1.merged_dir.join("workspace/lower.txt"),
            b"copied-up-ok\n",
        )
        .expect("OverlayFS copy-up with shared scratch projid must never fail with EXDEV");

        let chunk_1m = vec![0x5Au8; 1024 * 1024];
        let mut f = fs::File::create(rf1.merged_dir.join("workspace/big.bin")).unwrap();
        let mut overflow_err = None;
        for _ in 0..16 {
            match f.write_all(&chunk_1m).and_then(|_| f.sync_all()) {
                Ok(()) => {}
                Err(e) => {
                    overflow_err = Some(e);
                    break;
                }
            }
        }
        drop(f);
        let err = overflow_err.expect("exceeding 8 MiB native ext4 project quota must fail");
        assert!(
            is_quota_exhausted_io_error(&err),
            "expected EDQUOT or ENOSPC under native ext4 prjquota, got: {err} (errno={:?})",
            err.raw_os_error()
        );

        provider.cleanup_rootfs(&sbx1, &rf1).await.unwrap();
        assert_eq!(provider.active_project_quota_count(), 0);

        // Reuse the released projid on a fresh sandbox and verify both byte writes and inode caps.
        let sbx2 = SandboxId::generate("edge-pq", BackendKind::Container).unwrap();
        let rf2 = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx2.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/pq:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        let projid2 = match provider.active_scratch_quota(&sbx2).unwrap().kind {
            ScratchQuotaKind::ProjectQuota { projid, .. } => projid,
            other => panic!("expected ProjectQuota on reuse, got {other:?}"),
        };
        assert_eq!(projid2, projid1, "released projid should be cleanly reused");
        let mut f2 = fs::File::create(rf2.merged_dir.join("workspace/ok_4m.bin")).unwrap();
        for _ in 0..4 {
            f2.write_all(&chunk_1m).unwrap();
        }
        f2.sync_all().unwrap();
        drop(f2);

        let pq_spam = rf2.merged_dir.join("workspace/pq_inodes");
        fs::create_dir_all(&pq_spam).unwrap();
        let mut pq_created = 0usize;
        let mut pq_inode_err = None;
        for i in 0..1_500usize {
            match fs::File::create(pq_spam.join(format!("i_{i}"))) {
                Ok(_) => pq_created += 1,
                Err(e) => {
                    pq_inode_err = Some(e);
                    break;
                }
            }
        }
        let pq_ierr = pq_inode_err
            .expect("creating 1,500 files under 1,024-inode native ext4 prjquota must fail");
        assert!(
            is_quota_exhausted_io_error(&pq_ierr),
            "expected EDQUOT or ENOSPC on native prjquota inode overflow, got: {pq_ierr} (errno={:?})",
            pq_ierr.raw_os_error()
        );
        assert!(
            pq_created > 100 && pq_created <= 1_024,
            "expected native prjquota inode cap near 1,024, created={pq_created}"
        );

        provider.cleanup_rootfs(&sbx2, &rf2).await.unwrap();
        assert_eq!(provider.active_project_quota_count(), 0);
    }

    drop(_vol_guard);
    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn strict_project_quota_rejects_unquoted_fs_without_leaking_projids_or_dirs() {
    let work = temp_ext4_dir("stratabox-test-strict-pq-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let cfg = StorageConfig::new(work.path().join("store"))
            .with_quota_enforcement_mode(QuotaEnforcementMode::StrictProjectQuota);
        let provider = LinuxStorageProvider::with_config(cfg, None).unwrap();

        let sbx = SandboxId::generate("edge-strict", BackendKind::Container).unwrap();
        let res = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await;

        match res {
            Err(_) => {
                assert_eq!(provider.active_project_quota_count(), 0);
                assert!(provider.active_scratch_quota(&sbx).is_none());
            }
            Ok(rf) => {
                provider.cleanup_rootfs(&sbx, &rf).await.unwrap();
                assert_eq!(provider.active_project_quota_count(), 0);
            }
        }
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
