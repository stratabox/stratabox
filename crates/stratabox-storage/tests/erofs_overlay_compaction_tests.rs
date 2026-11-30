//! Integration tests for file-backed EROFS mounting, shared page-cache mount deduplication,
//! multi-layer OverlayFS priority/copy-up semantics, and offline base-layer compaction.

mod common;

use common::{build_tar_gz, find_mountinfo_lines_containing, temp_ext4_dir};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::{
    plan_compaction_groups, CompactionInputLayer, LinuxStorageProvider, RootfsSpec, ScratchBackend,
    StorageConfig, StorageProvider, COMPACTION_THRESHOLD_BYTES,
};

#[tokio::test]
async fn erofs_native_file_backed_mount_and_shared_page_cache_mounts() {
    let work = temp_ext4_dir("stratabox-test-erofs-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let provider = LinuxStorageProvider::new(work.path().join("store")).unwrap();

        let base_src = work.path().join("base_src");
        fs::create_dir_all(base_src.join("usr/bin")).unwrap();
        fs::write(base_src.join("usr/bin/hello"), b"#!/bin/sh\necho base\n").unwrap();
        fs::set_permissions(
            base_src.join("usr/bin/hello"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("hello", base_src.join("usr/bin/hi_link")).unwrap();

        let tk_src = work.path().join("tk_src");
        fs::create_dir_all(tk_src.join("opt/harness")).unwrap();
        fs::write(tk_src.join("opt/harness/version"), b"4.1.0\n").unwrap();

        provider
            .import_directory("base/ubuntu:26.04", LayerKind::Base, &base_src)
            .unwrap();
        provider
            .import_directory("tk/dsh:v4.1", LayerKind::Toolkit, &tk_src)
            .unwrap();

        let mut mounted = Vec::new();
        for _ in 0..8 {
            let sbx_id = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
            let rootfs = provider
                .prepare_rootfs(&RootfsSpec {
                    sandbox_id: sbx_id,
                    backend: BackendKind::Container,
                    base_layer: Some("base/ubuntu:26.04".into()),
                    workspace_layers: vec![],
                    toolkit_layers: vec!["tk/dsh:v4.1".into()],
                    scratch_quota_mb: Some(64),
                    enable_docker_disk: false,
                })
                .await
                .unwrap();
            mounted.push(rootfs);
        }

        // Verify only 2 EROFS kernel mounts exist across all 8 sandboxes.
        assert_eq!(provider.active_erofs_mount_count(), 2);
        let detailed = provider.detailed_stats();
        assert_eq!(detailed.layers_mounted, 2);
        assert!(
            detailed.l2_cache_hits >= 14,
            "expected >=14 shared mount cache hits across 8 sandboxes, got {}",
            detailed.l2_cache_hits
        );

        for r in &mounted {
            assert_eq!(r.lower_dirs, mounted[0].lower_dirs);
            assert_eq!(
                fs::read_to_string(r.merged_dir.join("opt/harness/version")).unwrap(),
                "4.1.0\n"
            );
            assert_eq!(
                fs::read_link(r.merged_dir.join("usr/bin/hi_link")).unwrap(),
                PathBuf::from("hello")
            );
        }

        // Verify `/proc/self/mountinfo` shows file-backed `.erofs` mounts without `/dev/loop`.
        let mnt_lines = find_mountinfo_lines_containing(&tag);
        let erofs_lines: Vec<&String> = mnt_lines
            .iter()
            .filter(|l| l.contains(" - erofs "))
            .collect();
        assert_eq!(
            erofs_lines.len(),
            2,
            "erofs mountinfo lines: {erofs_lines:?}"
        );
        for line in erofs_lines {
            assert!(
                !line.contains("/dev/loop"),
                "EROFS mount must be native file-backed (no /dev/loop), got: {line}"
            );
            assert!(
                line.contains(".erofs"),
                "expected file-backed .erofs source in mountinfo, got: {line}"
            );
        }

        for r in mounted {
            provider.cleanup_rootfs(&r.sandbox_id, &r).await.unwrap();
        }
    }

    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "stray mounts remained after Drop"
    );
}

#[tokio::test]
async fn composable_priority_append_copyup_and_tmpfs_scratch() {
    let work = temp_ext4_dir("stratabox-test-compose-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let config = StorageConfig::new(work.path().join("store")).with_scratch_backend(
            ScratchBackend::Tmpfs {
                default_size_mb: 64,
            },
        );
        let provider = LinuxStorageProvider::with_config(config, None).unwrap();

        let b_bot = work.path().join("b_bot");
        fs::create_dir_all(b_bot.join("shared_dir")).unwrap();
        fs::write(b_bot.join("priority.txt"), b"from_base_bottom").unwrap();
        fs::write(b_bot.join("shared_dir/base_bot.txt"), b"bb").unwrap();

        let b_top = work.path().join("b_top");
        fs::create_dir_all(b_top.join("shared_dir")).unwrap();
        fs::write(b_top.join("priority.txt"), b"from_base_top").unwrap();
        fs::write(b_top.join("shared_dir/base_top.txt"), b"bt").unwrap();

        provider
            .import_directory("base/part1", LayerKind::Base, &b_bot)
            .unwrap();
        provider
            .import_directory("base/part2", LayerKind::Base, &b_top)
            .unwrap();
        provider
            .register_composite_base(
                "base/composite:v1",
                vec!["base/part1".into(), "base/part2".into()],
            )
            .unwrap();

        let ws1_src = work.path().join("ws1_src");
        fs::create_dir_all(ws1_src.join("shared_dir")).unwrap();
        fs::write(ws1_src.join("priority.txt"), b"from_ws1").unwrap();
        fs::write(ws1_src.join("shared_dir/ws1.txt"), b"w1").unwrap();
        let ws1_tar = work.path().join("ws1.tar.gz");
        build_tar_gz(&ws1_src, &ws1_tar);
        provider
            .import_tarball("ws/repo:v1", LayerKind::Workspace, &ws1_tar)
            .unwrap();

        let ws2_dir = work.path().join("ws2_ro_dir");
        fs::create_dir_all(ws2_dir.join("shared_dir")).unwrap();
        fs::write(ws2_dir.join("priority.txt"), b"from_ws2").unwrap();
        fs::write(ws2_dir.join("shared_dir/ws2.txt"), b"w2").unwrap();
        provider
            .register_directory_layer("ws/patch:v2", LayerKind::Workspace, &ws2_dir)
            .unwrap();

        let tk1_src = work.path().join("tk1_src");
        fs::create_dir_all(tk1_src.join("opt/pytool")).unwrap();
        fs::create_dir_all(tk1_src.join("shared_dir")).unwrap();
        fs::write(tk1_src.join("priority.txt"), b"from_tk1").unwrap();
        fs::write(tk1_src.join("opt/pytool/runner.py"), b"print('tk1')\n").unwrap();
        fs::write(tk1_src.join("shared_dir/tk1.txt"), b"t1").unwrap();
        provider
            .import_directory("tk/pytool:v1", LayerKind::Toolkit, &tk1_src)
            .unwrap();

        let tk2_src = work.path().join("tk2_src");
        fs::create_dir_all(tk2_src.join("shared_dir")).unwrap();
        fs::write(tk2_src.join("priority.txt"), b"from_tk2").unwrap();
        fs::write(tk2_src.join("shared_dir/tk2.txt"), b"t2").unwrap();
        provider
            .import_directory("tk/linter:v1", LayerKind::Toolkit, &tk2_src)
            .unwrap();

        let sbx1 = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs1 = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx1.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/composite:v1".into()),
                workspace_layers: vec!["ws/repo:v1".into(), "ws/patch:v2".into()],
                toolkit_layers: vec!["tk/pytool:v1".into(), "tk/linter:v1".into()],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(rootfs1.merged_dir.join("priority.txt")).unwrap(),
            "from_tk2"
        );
        assert_eq!(rootfs1.lower_dirs.len(), 6);

        for expected in [
            "base_bot.txt",
            "base_top.txt",
            "ws1.txt",
            "ws2.txt",
            "tk1.txt",
            "tk2.txt",
        ] {
            assert!(
                rootfs1
                    .merged_dir
                    .join("shared_dir")
                    .join(expected)
                    .exists(),
                "missing merged entry {expected}"
            );
        }

        // Copy-up into `upper_dir` must leave the shared toolkit EROFS mount untouched.
        let pycache_dir = rootfs1.merged_dir.join("opt/pytool/__pycache__");
        fs::create_dir_all(&pycache_dir).unwrap();
        fs::write(
            pycache_dir.join("runner.cpython-314.pyc"),
            b"compiled-bytecode",
        )
        .unwrap();
        assert!(rootfs1
            .upper_dir
            .join("opt/pytool/__pycache__/runner.cpython-314.pyc")
            .exists());
        let shared_tk1_mnt = provider
            .ensure_layer_mounted_blocking("tk/pytool:v1")
            .unwrap();
        assert!(
            !shared_tk1_mnt.join("opt/pytool/__pycache__").exists(),
            "shared read-only toolkit mount must not be mutated by sandbox writes"
        );

        let tk1_v2_src = work.path().join("tk1_v2_src");
        fs::create_dir_all(tk1_v2_src.join("opt/pytool")).unwrap();
        fs::write(
            tk1_v2_src.join("opt/pytool/runner.py"),
            b"print('tk1_v2')\n",
        )
        .unwrap();
        provider
            .import_directory("tk/pytool:v2", LayerKind::Toolkit, &tk1_v2_src)
            .unwrap();

        let sbx2 = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs2 = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx2.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/composite:v1".into()),
                workspace_layers: vec!["ws/repo:v1".into()],
                toolkit_layers: vec!["tk/pytool:v2".into()],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        assert_eq!(
            fs::read_to_string(rootfs2.merged_dir.join("opt/pytool/runner.py")).unwrap(),
            "print('tk1_v2')\n"
        );
        assert!(!rootfs2.merged_dir.join("opt/pytool/__pycache__").exists());

        provider.cleanup_rootfs(&sbx1, &rootfs1).await.unwrap();
        provider.cleanup_rootfs(&sbx2, &rootfs2).await.unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn offline_compaction_3gib_plan_and_multi_run_whiteout_preservation() {
    let gib = 1024 * 1024 * 1024u64;
    assert_eq!(COMPACTION_THRESHOLD_BYTES, 3 * gib);
    let sizes = [
        1200 * 1024 * 1024,
        1500 * 1024 * 1024,
        1100 * 1024 * 1024,
        1800 * 1024 * 1024,
        4 * gib,
    ];
    let groups = plan_compaction_groups(&sizes, COMPACTION_THRESHOLD_BYTES);
    assert_eq!(groups, vec![0..2, 2..4, 4..5]);

    let work = temp_ext4_dir("stratabox-test-compact-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let provider = LinuxStorageProvider::new(work.path().join("store")).unwrap();

        let l0 = work.path().join("l0");
        fs::create_dir_all(l0.join("app/conf")).unwrap();
        fs::write(l0.join("keep_l0.txt"), b"keep0").unwrap();
        fs::write(l0.join("del_in_l1.txt"), b"should_vanish_same_run").unwrap();
        fs::write(l0.join("del_in_l3.txt"), b"should_vanish_across_runs").unwrap();
        fs::write(l0.join("app/conf/old.yaml"), b"legacy: true").unwrap();

        let l1 = work.path().join("l1");
        fs::create_dir_all(&l1).unwrap();
        fs::write(l1.join(".wh.del_in_l1.txt"), b"").unwrap();
        fs::write(l1.join("added_l1.txt"), b"from_l1").unwrap();
        let l1_tar = work.path().join("l1.tar.gz");
        build_tar_gz(&l1, &l1_tar);

        let l2 = work.path().join("l2");
        fs::create_dir_all(l2.join("app/conf")).unwrap();
        fs::write(l2.join("app/conf/.wh..wh..opq"), b"").unwrap();
        fs::write(l2.join("app/conf/new.yaml"), b"v2: true").unwrap();

        let l3 = work.path().join("l3");
        fs::create_dir_all(&l3).unwrap();
        let c_wh = CString::new(l3.join("del_in_l3.txt").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mknod(c_wh.as_ptr(), libc::S_IFCHR, 0) }, 0);
        fs::write(l3.join("reborn.txt"), b"alive_in_l3").unwrap();
        let l3_rec = provider
            .import_directory("raw/l3", LayerKind::Base, &l3)
            .unwrap();
        let l3_erofs_path = match l3_rec.backing {
            stratabox_storage::LayerBacking::ErofsSingle { image_path } => image_path,
            other => panic!("unexpected backing: {other:?}"),
        };

        let compacted = provider
            .compact_and_register_base(
                "base/compacted:test",
                &[
                    CompactionInputLayer::from_dir("oci/l0", &l0).with_size_bytes(600),
                    CompactionInputLayer::from_tarball("oci/l1", &l1_tar).with_size_bytes(300),
                    CompactionInputLayer::from_dir("oci/l2", &l2).with_size_bytes(600),
                    CompactionInputLayer::from_erofs("oci/l3", l3_erofs_path, None)
                        .with_size_bytes(300),
                ],
                Some(1_000),
            )
            .unwrap();

        assert_eq!(compacted.len(), 2);
        assert_eq!(compacted[0].merged_layer_ids, vec!["oci/l0", "oci/l1"]);
        assert_eq!(compacted[1].merged_layer_ids, vec!["oci/l2", "oci/l3"]);

        let sbx = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/compacted:test".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.merged_dir.join("keep_l0.txt")).unwrap(),
            "keep0"
        );
        assert_eq!(
            fs::read_to_string(rootfs.merged_dir.join("added_l1.txt")).unwrap(),
            "from_l1"
        );
        assert_eq!(
            fs::read_to_string(rootfs.merged_dir.join("reborn.txt")).unwrap(),
            "alive_in_l3"
        );
        assert_eq!(
            fs::read_to_string(rootfs.merged_dir.join("app/conf/new.yaml")).unwrap(),
            "v2: true"
        );

        assert!(!rootfs.merged_dir.join("del_in_l1.txt").exists());
        assert!(!rootfs.merged_dir.join("del_in_l3.txt").exists());
        assert!(!rootfs.merged_dir.join("app/conf/old.yaml").exists());

        provider.cleanup_rootfs(&sbx, &rootfs).await.unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
