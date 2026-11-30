//! Integration tests for scrubbed `pack_diff` layer creation, archive upload, modified-file
//! diffing, and safe layer deletion.

mod common;

use common::{find_loop_backing_files_containing, find_mountinfo_lines_containing, temp_ext4_dir};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::ffi::CString;
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, FileChangeKind, LayerKind, ModifiedFileEntry, PackDiffRequest, UploadLayerRequest,
};
use stratabox_storage::{LinuxStorageProvider, RootfsSpec, StorageProvider};

#[tokio::test]
async fn pack_diff_mandatory_scrubbing_whiteouts_and_immediate_remount() {
    let work = temp_ext4_dir("stratabox-test-packdiff-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let provider = LinuxStorageProvider::new(work.path().join("store")).unwrap();

        let ws1 = work.path().join("ws1");
        fs::create_dir_all(ws1.join("workspace")).unwrap();
        fs::write(ws1.join("workspace/app.py"), b"v = 1\n").unwrap();
        fs::write(ws1.join("workspace/obsolete.py"), b"remove_me\n").unwrap();
        provider
            .import_directory("ws/demo:v1", LayerKind::Workspace, &ws1)
            .unwrap();

        let sbx_builder = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let builder_rf = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_builder.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/demo:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        fs::write(builder_rf.merged_dir.join("workspace/app.py"), b"v = 2\n").unwrap();
        fs::remove_file(builder_rf.merged_dir.join("workspace/obsolete.py")).unwrap();
        fs::create_dir_all(builder_rf.merged_dir.join("usr/local/bin")).unwrap();
        fs::write(
            builder_rf.merged_dir.join("usr/local/bin/helper"),
            b"#!/bin/sh\necho ok\n",
        )
        .unwrap();

        // Seed exact scrub paths, glob targets, builder-UID files, and shell/git residual files.
        fs::create_dir_all(builder_rf.merged_dir.join("root")).unwrap();
        fs::write(
            builder_rf.merged_dir.join("root/.secret"),
            b"GOLD_ANSWER_42",
        )
        .unwrap();
        fs::create_dir_all(builder_rf.merged_dir.join("tmp/build_ans")).unwrap();
        fs::write(
            builder_rf.merged_dir.join("tmp/build_ans/solution.diff"),
            b"+answer",
        )
        .unwrap();

        fs::create_dir_all(builder_rf.merged_dir.join("workspace/tests")).unwrap();
        fs::write(
            builder_rf
                .merged_dir
                .join("workspace/tests/oracle.solution.py"),
            b"assert True",
        )
        .unwrap();
        fs::write(
            builder_rf.merged_dir.join("tmp/signing.key"),
            b"PRIVATE_KEY",
        )
        .unwrap();

        let builder_note = builder_rf.merged_dir.join("var_builder_only.txt");
        fs::write(&builder_note, b"builder internal credential").unwrap();
        let c_note = CString::new(builder_note.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::lchown(c_note.as_ptr(), 42424, 42424) }, 0);

        fs::write(
            builder_rf.merged_dir.join("root/.bash_history"),
            b"curl http://internal/secret\n",
        )
        .unwrap();
        fs::create_dir_all(builder_rf.merged_dir.join("home/builder")).unwrap();
        fs::write(
            builder_rf.merged_dir.join("home/builder/.ash_history"),
            b"export TOKEN=xyz\n",
        )
        .unwrap();
        fs::create_dir_all(builder_rf.merged_dir.join("workspace/.git/logs")).unwrap();
        fs::write(
            builder_rf.merged_dir.join("workspace/.git/logs/HEAD"),
            b"0000 1111 future commit answer\n",
        )
        .unwrap();
        fs::write(
            builder_rf.merged_dir.join("workspace/.git/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();

        let pack_resp = provider
            .pack_diff(
                &sbx_builder,
                &builder_rf.upper_dir,
                &PackDiffRequest {
                    layer_kind: LayerKind::Workspace,
                    layer_id: Some("ws/demo:v2-scrubbed".into()),
                    scrub_paths: vec![
                        "/root/.secret".into(),
                        "/tmp/build_ans".into(),
                        "**/*.solution.py".into(),
                        "/tmp/*.key".into(),
                    ],
                    scrub_builder_uid: Some(42424),
                },
            )
            .await
            .unwrap();

        assert_eq!(pack_resp.layer_id, "ws/demo:v2-scrubbed");
        assert_eq!(pack_resp.layer_kind, LayerKind::Workspace);
        assert!(pack_resp.size_bytes > 0);
        assert!(
            pack_resp.scrubbed_entries >= 8,
            "expected >=8 scrubbed entries, got {}",
            pack_resp.scrubbed_entries
        );
        assert!(provider.has_layer("ws/demo:v2-scrubbed"));

        let sbx_rollout = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rollout_rf = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_rollout.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/demo:v1".into(), "ws/demo:v2-scrubbed".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(rollout_rf.merged_dir.join("workspace/app.py")).unwrap(),
            "v = 2\n"
        );
        assert!(rollout_rf.merged_dir.join("usr/local/bin/helper").exists());
        assert!(
            rollout_rf.merged_dir.join("workspace/.git/HEAD").exists(),
            "legitimate .git/HEAD must stay intact"
        );
        assert!(
            !rollout_rf.merged_dir.join("workspace/obsolete.py").exists(),
            "deleted file whiteout must survive pack_diff -> EROFS"
        );

        for forbidden in [
            "root/.secret",
            "tmp/build_ans",
            "tmp/build_ans/solution.diff",
            "workspace/tests/oracle.solution.py",
            "tmp/signing.key",
            "var_builder_only.txt",
            "root/.bash_history",
            "home/builder/.ash_history",
            "workspace/.git/logs",
        ] {
            assert!(
                !rollout_rf.merged_dir.join(forbidden).exists(),
                "scrubbed entry still present in packed layer: {forbidden}"
            );
        }

        provider
            .cleanup_rootfs(&sbx_rollout, &rollout_rf)
            .await
            .unwrap();
        provider
            .cleanup_rootfs(&sbx_builder, &builder_rf)
            .await
            .unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn upload_layer_archive_delete_layer_and_list_modified_files() {
    let work = temp_ext4_dir("stratabox-upload-diff-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();

        let mut tar_raw = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_raw);
            for (rel, bytes) in [
                ("workspace/keep.txt", b"keep-v1\n".as_slice()),
                ("workspace/remove_me.txt", b"bye\n".as_slice()),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, rel, bytes).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_raw).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let upload_req = UploadLayerRequest::from_bytes(
            "ws/uploaded:v1",
            LayerKind::Workspace,
            &gz_bytes,
            false,
        );
        let info = provider.upload_layer_archive(&upload_req).await.unwrap();
        assert_eq!(info.layer_id, "ws/uploaded:v1");
        assert_eq!(info.kind, LayerKind::Workspace);
        assert!(info.size_bytes > 0);
        assert!(!info.sha256.is_empty());

        let dup_err = provider
            .upload_layer_archive(&upload_req)
            .await
            .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::AlreadyExists);

        assert_eq!(provider.list_layer_infos().len(), 1);
        assert_eq!(
            provider.get_layer_info("ws/uploaded:v1").unwrap().sha256,
            info.sha256
        );

        let sbx = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/uploaded:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.merged_dir.join("workspace/keep.txt")).unwrap(),
            "keep-v1\n"
        );

        fs::write(
            rootfs.merged_dir.join("workspace/keep.txt"),
            b"keep-v2-modified\n",
        )
        .unwrap();
        fs::write(rootfs.merged_dir.join("workspace/added.py"), b"print(1)\n").unwrap();
        fs::remove_file(rootfs.merged_dir.join("workspace/remove_me.txt")).unwrap();

        let modified = provider.list_modified_files(&rootfs).unwrap();
        assert_eq!(
            modified,
            vec![
                ModifiedFileEntry {
                    path: "/workspace/added.py".into(),
                    change: FileChangeKind::Added,
                    size_bytes: 9,
                },
                ModifiedFileEntry {
                    path: "/workspace/keep.txt".into(),
                    change: FileChangeKind::Modified,
                    size_bytes: 17,
                },
                ModifiedFileEntry {
                    path: "/workspace/remove_me.txt".into(),
                    change: FileChangeKind::Deleted,
                    size_bytes: 0,
                },
            ]
        );

        provider.cleanup_rootfs(&sbx, &rootfs).await.unwrap();

        assert!(provider.delete_layer("ws/uploaded:v1").await.unwrap());
        assert!(!provider.delete_layer("ws/uploaded:v1").await.unwrap());
        assert!(provider.get_layer_info("ws/uploaded:v1").is_none());
        assert_eq!(provider.active_erofs_mount_count(), 0);
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
