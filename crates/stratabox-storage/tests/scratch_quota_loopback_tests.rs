//! Integration tests for Container `LocalExt4` `scratch/{upper,work}` layout, loopback `ext4`
//! byte/inode hard quota enforcement, and abrupt `Drop` cleanup.

mod common;

use common::{
    find_loop_backing_files_containing, find_mountinfo_lines_containing,
    is_quota_exhausted_io_error, temp_ext4_dir,
};
use std::fs;
use std::io::Write as _;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind, PackDiffRequest};
use stratabox_storage::{
    LinuxStorageProvider, QuotaEnforcementMode, RootfsSpec, ScratchQuotaKind, StorageConfig,
    StorageProvider,
};

#[tokio::test]
async fn container_local_ext4_scratch_layout_pack_diff_and_cleanup() {
    let work = temp_ext4_dir("stratabox-test-scratch-layout-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let provider = LinuxStorageProvider::new(work.path().join("store")).unwrap();
        let ws_src = work.path().join("ws_src");
        fs::create_dir_all(ws_src.join("workspace")).unwrap();
        fs::write(ws_src.join("workspace/base.txt"), b"from-base\n").unwrap();
        fs::write(ws_src.join("workspace/delete_me.txt"), b"drop\n").unwrap();
        provider
            .import_directory("ws/layout:v1", LayerKind::Workspace, &ws_src)
            .unwrap();

        let sbx_unquoted = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rf_unquoted = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_unquoted.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/layout:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert!(provider.active_scratch_quota(&sbx_unquoted).is_none());
        assert_eq!(rf_unquoted.upper_dir.file_name().unwrap(), "upper");
        assert_eq!(rf_unquoted.work_dir.file_name().unwrap(), "work");
        assert_eq!(rf_unquoted.merged_dir.file_name().unwrap(), "merged");
        assert_eq!(
            rf_unquoted.upper_dir.parent().unwrap().file_name().unwrap(),
            "scratch"
        );
        assert_eq!(
            rf_unquoted.upper_dir.parent(),
            rf_unquoted.work_dir.parent(),
            "upper and work must share the same scratch/ parent directory"
        );
        assert_eq!(
            rf_unquoted.upper_dir.parent().unwrap().parent(),
            rf_unquoted.merged_dir.parent(),
            "scratch/ and merged/ must be siblings under sandboxes/<slug>"
        );

        fs::write(
            rf_unquoted.merged_dir.join("workspace/base.txt"),
            b"copied-up\n",
        )
        .unwrap();
        fs::write(rf_unquoted.merged_dir.join("workspace/added.txt"), b"new\n").unwrap();
        fs::remove_file(rf_unquoted.merged_dir.join("workspace/delete_me.txt")).unwrap();

        let packed = provider
            .pack_diff(
                &sbx_unquoted,
                &rf_unquoted.upper_dir,
                &PackDiffRequest {
                    layer_kind: LayerKind::Workspace,
                    layer_id: Some("ws/layout:v2".into()),
                    scrub_paths: vec![],
                    scrub_builder_uid: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(packed.layer_id, "ws/layout:v2");
        assert!(packed.size_bytes > 0);

        let sandbox_root = rf_unquoted.merged_dir.parent().unwrap().to_path_buf();
        provider
            .cleanup_rootfs(&sbx_unquoted, &rf_unquoted)
            .await
            .unwrap();
        assert!(!sandbox_root.exists());

        let sbx_quoted = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rf_quoted = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_quoted.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/layout:v1".into(), "ws/layout:v2".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            rf_quoted.upper_dir.parent().unwrap().file_name().unwrap(),
            "scratch"
        );
        assert_eq!(rf_quoted.upper_dir.parent(), rf_quoted.work_dir.parent());
        assert_eq!(
            fs::read_to_string(rf_quoted.merged_dir.join("workspace/base.txt")).unwrap(),
            "copied-up\n"
        );
        assert!(!rf_quoted
            .merged_dir
            .join("workspace/delete_me.txt")
            .exists());
        assert!(
            !rf_quoted.upper_dir.join("lost+found").exists(),
            "ext4 lost+found must stay outside scratch/upper"
        );

        fs::write(
            rf_quoted.merged_dir.join("workspace/v3.txt"),
            b"from-quoted\n",
        )
        .unwrap();
        let packed_v3 = provider
            .pack_diff(
                &sbx_quoted,
                &rf_quoted.upper_dir,
                &PackDiffRequest {
                    layer_kind: LayerKind::Workspace,
                    layer_id: Some("ws/layout:v3".into()),
                    scrub_paths: vec![],
                    scrub_builder_uid: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(packed_v3.layer_id, "ws/layout:v3");

        let quoted_root = rf_quoted.merged_dir.parent().unwrap().to_path_buf();
        provider
            .cleanup_rootfs(&sbx_quoted, &rf_quoted)
            .await
            .unwrap();
        assert!(!quoted_root.exists());
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn container_local_ext4_hard_quota_blocks_enospc_inodes_and_clean_teardown() {
    let work = temp_ext4_dir("stratabox-test-quota-loop-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let cfg = StorageConfig::new(work.path().join("store"))
            .with_quota_enforcement_mode(QuotaEnforcementMode::Auto)
            .with_default_scratch_quota_mb(Some(8));
        let provider = LinuxStorageProvider::with_config(cfg, None).unwrap();

        let base_src = work.path().join("base_src");
        fs::create_dir_all(base_src.join("workspace")).unwrap();
        fs::write(base_src.join("workspace/hello.txt"), b"hello-quota\n").unwrap();
        provider
            .import_directory("base/quota:v1", LayerKind::Base, &base_src)
            .unwrap();

        let sbx_bytes = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rf_bytes = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_bytes.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/quota:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let q_status = provider
            .active_scratch_quota(&sbx_bytes)
            .expect("quota status must be recorded");
        assert_eq!(q_status.limits.quota_mb, 8);
        assert_eq!(q_status.limits.inodes_hard, 1_024);

        let img_path = match &q_status.kind {
            ScratchQuotaKind::LoopbackExt4 { image_path, .. } => {
                assert!(image_path.exists());
                assert_eq!(image_path.file_name().unwrap(), "scratch.ext4");
                assert_eq!(fs::metadata(image_path).unwrap().len(), 8 * 1024 * 1024);
                Some(image_path.clone())
            }
            ScratchQuotaKind::ProjectQuota { .. } => None,
            ScratchQuotaKind::Unenforced => panic!("Auto mode must enforce hard quota"),
        };

        let chunk_1m = vec![0xA5u8; 1024 * 1024];
        let mut f = fs::File::create(rf_bytes.merged_dir.join("workspace/fill.bin")).unwrap();
        for _ in 0..2 {
            f.write_all(&chunk_1m).unwrap();
        }
        f.sync_all().unwrap();

        let mut hit_quota_err = None;
        for _ in 0..16 {
            match f.write_all(&chunk_1m).and_then(|_| f.sync_all()) {
                Ok(()) => {}
                Err(e) => {
                    hit_quota_err = Some(e);
                    break;
                }
            }
        }
        drop(f);
        let err = hit_quota_err.expect("writing >8 MiB into 8 MiB scratch quota must fail");
        assert!(
            is_quota_exhausted_io_error(&err),
            "expected ENOSPC or EDQUOT on quota overflow, got: {err} (errno={:?})",
            err.raw_os_error()
        );

        let sbx_bytes_root = rf_bytes.merged_dir.parent().unwrap().to_path_buf();
        provider
            .cleanup_rootfs(&sbx_bytes, &rf_bytes)
            .await
            .unwrap();
        assert!(!sbx_bytes_root.exists());
        if let Some(img) = img_path {
            assert!(
                !img.exists(),
                "scratch.ext4 must be removed on cleanup_rootfs"
            );
        }
        assert!(
            find_loop_backing_files_containing(&tag).is_empty(),
            "loop device leaked after cleanup_rootfs: {:?}",
            find_loop_backing_files_containing(&tag)
        );

        // Inode hard quota check (8 MiB -> 1,024 inodes).
        let sbx_inodes = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rf_inodes = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_inodes.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/quota:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let spam_dir = rf_inodes.merged_dir.join("workspace/inode_spam");
        fs::create_dir_all(&spam_dir).unwrap();
        let mut created = 0usize;
        let mut inode_err = None;
        for i in 0..1_500usize {
            match fs::File::create(spam_dir.join(format!("f_{i}"))) {
                Ok(_) => created += 1,
                Err(e) => {
                    inode_err = Some(e);
                    break;
                }
            }
        }
        let ierr = inode_err.expect("creating 1,500 files under 1,024 inode cap must fail");
        assert!(
            is_quota_exhausted_io_error(&ierr),
            "expected ENOSPC or EDQUOT on inode overflow, got: {ierr} (errno={:?})",
            ierr.raw_os_error()
        );
        assert!(
            created > 100 && created <= 1_024,
            "expected inode limit enforcement near 1,024, created={created}"
        );

        provider
            .cleanup_rootfs(&sbx_inodes, &rf_inodes)
            .await
            .unwrap();

        // Abrupt Drop hygiene check without calling `cleanup_rootfs`.
        let sbx_abrupt = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let _rf_abrupt = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_abrupt,
                backend: BackendKind::Container,
                base_layer: Some("base/quota:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(8),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
    }

    assert!(
        find_loop_backing_files_containing(&tag).is_empty(),
        "loop device leaked after abrupt Drop: {:?}",
        find_loop_backing_files_containing(&tag)
    );
    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "mounts leaked after abrupt Drop: {:?}",
        find_mountinfo_lines_containing(&tag)
    );
}
