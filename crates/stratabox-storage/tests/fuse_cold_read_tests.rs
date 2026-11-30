//! Integration tests for transparent `/dev/fuse` multi-device EROFS (`--blobdev`) cold kernel reads,
//! sub-file `pread`, unhydrated `execve`, and warm persistent L2 disk serving.

mod common;

use common::{find_mountinfo_lines_containing, temp_ext4_dir};
use std::fs;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::fs_util::safe_layer_slug;
use stratabox_storage::{
    ChunkedBackingStore, LinuxStorageProvider, RootfsSpec, StorageConfig, StorageProvider,
};

#[tokio::test]
async fn transparent_cold_kernel_read_overlayfs_erofs_without_hydrate_and_warm_l2() {
    let work = temp_ext4_dir("stratabox-test-fuse-ondemand-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let remote_dir = work.path().join("remote_store");
    let local_l2_dir = work.path().join("node_l2_cache");

    let img_src = work.path().join("src_tree");
    fs::create_dir_all(img_src.join("app")).unwrap();
    let hot_payload: Vec<u8> = (0usize..310_000)
        .map(|i| ((i.wrapping_mul(53).wrapping_add(19)) % 251 + 1) as u8)
        .collect();
    fs::write(img_src.join("app/hot_payload.bin"), &hot_payload).unwrap();
    fs::write(img_src.join("app/config.json"), br#"{"mode":"ondemand"}"#).unwrap();
    let script_path = img_src.join("app/run_probe.sh");
    fs::write(&script_path, b"#!/bin/sh\necho ondemand-exec-ok\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cold_2_expected = Vec::new();
    for idx in 0..5usize {
        let cold: Vec<u8> = (0usize..(512 * 1024))
            .map(|j| ((j.wrapping_mul(97).wrapping_add(idx * 313 + 7)) % 251 + 1) as u8)
            .collect();
        if idx == 2 {
            cold_2_expected = cold.clone();
        }
        fs::write(img_src.join(format!("app/cold_{idx}.bin")), &cold).unwrap();
    }

    let layer_id = "ws/ondemand-no-hydrate:v1";
    let blob_id: String;

    // Phase 1: Cold node - standard `std::fs::read` without prior `hydrate_file()`.
    {
        let store = Arc::new(ChunkedBackingStore::new(&remote_dir, &local_l2_dir).unwrap());
        let manifest = store
            .publish_layer(layer_id, LayerKind::Workspace, &img_src)
            .unwrap();
        blob_id = manifest.blob_id.clone();
        assert!(
            manifest.blob_total_bytes >= 2_800_000,
            "expected >=2.8 MiB blob, got {}",
            manifest.blob_total_bytes
        );

        let remote_blob_dir = remote_dir.join("blobs").join(safe_layer_slug(&blob_id));
        let total_remote_chunks = fs::read_dir(&remote_blob_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("chunk_"))
            .count();
        assert!(
            total_remote_chunks >= 11,
            "expected >=11 remote 256 KiB chunks, got {total_remote_chunks}"
        );

        store.metrics().reset();
        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_cold")),
            Some(Arc::clone(&store)),
        )
        .unwrap();

        let sbx = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec![layer_id.into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let mnt_lines = find_mountinfo_lines_containing(&tag);
        assert!(
            mnt_lines.iter().any(|l| l.contains(" - fuse.stratabox ")),
            "expected live fuse.stratabox mount in mountinfo: {mnt_lines:?}"
        );
        let erofs_lines: Vec<&String> = mnt_lines
            .iter()
            .filter(|l| l.contains(" - erofs "))
            .collect();
        assert_eq!(erofs_lines.len(), 1);
        assert!(!erofs_lines[0].contains("/dev/loop"));

        let mut dir_names: Vec<String> = fs::read_dir(rootfs.merged_dir.join("app"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        dir_names.sort();
        assert_eq!(dir_names.len(), 8);
        assert_eq!(
            fs::metadata(rootfs.merged_dir.join("app/hot_payload.bin"))
                .unwrap()
                .len(),
            310_000
        );
        assert_eq!(
            fs::metadata(rootfs.merged_dir.join("app/config.json"))
                .unwrap()
                .len(),
            19
        );
        assert_eq!(
            fs::metadata(rootfs.merged_dir.join("app/cold_4.bin"))
                .unwrap()
                .len(),
            512 * 1024
        );
        assert_eq!(
            provider.storage_stats().chunks_fetched,
            0,
            "stat() and readdir() on mounted EROFS/OverlayFS must fetch 0 remote data chunks"
        );

        let got_hot = fs::read(rootfs.merged_dir.join("app/hot_payload.bin"))
            .expect("cold kernel std::fs::read without hydrate_file must succeed");
        assert_eq!(got_hot.len(), hot_payload.len());
        assert_eq!(got_hot, hot_payload);

        let stats_after_hot = provider.storage_stats();
        assert!(
            (2..=3).contains(&stats_after_hot.chunks_fetched),
            "expected strictly 2..=3 chunks fetched for 310 KiB file, got {}",
            stats_after_hot.chunks_fetched
        );

        let l2_blob_dir = local_l2_dir.join("chunks").join(safe_layer_slug(&blob_id));
        let l2_files_after_hot = fs::read_dir(&l2_blob_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("chunk_"))
            .count();
        assert_eq!(
            l2_files_after_hot, stats_after_hot.chunks_fetched as usize,
            "untouched cold chunks must not be fetched into L2 cache"
        );

        let cold2_file = fs::File::open(rootfs.merged_dir.join("app/cold_2.bin")).unwrap();
        let mut slice_4k = vec![0u8; 4096];
        cold2_file.read_exact_at(&mut slice_4k, 400_000).unwrap();
        assert_eq!(&slice_4k[..], &cold_2_expected[400_000..404_096]);
        let stats_after_subread = provider.storage_stats();
        assert_eq!(
            stats_after_subread.chunks_fetched,
            stats_after_hot.chunks_fetched + 1,
            "4 KiB pread in second half of cold_2.bin must fetch strictly 1 chunk"
        );

        let exec_out = std::process::Command::new(rootfs.merged_dir.join("app/run_probe.sh"))
            .output()
            .expect("kernel execve on cold FUSE-backed EROFS/OverlayFS must succeed");
        assert!(exec_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&exec_out.stdout),
            "ondemand-exec-ok\n"
        );

        provider.cleanup_rootfs(&sbx, &rootfs).await.unwrap();
    }

    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "Phase 1 leaked mounts: {:?}",
        find_mountinfo_lines_containing(&tag)
    );

    // Phase 2: Warm persistent L2 cache - remove remote chunks to verify local L2 disk serving.
    {
        let l2_blob_dir = local_l2_dir.join("chunks").join(safe_layer_slug(&blob_id));
        let remote_blob_dir = remote_dir.join("blobs").join(safe_layer_slug(&blob_id));
        for ent in fs::read_dir(&l2_blob_dir).unwrap().flatten() {
            let fname = ent.file_name();
            if fname.to_string_lossy().starts_with("chunk_") {
                let _ = fs::remove_file(remote_blob_dir.join(&fname));
            }
        }

        let store_warm = Arc::new(ChunkedBackingStore::new(&remote_dir, &local_l2_dir).unwrap());
        store_warm.metrics().reset();
        let provider_warm = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_warm")),
            Some(Arc::clone(&store_warm)),
        )
        .unwrap();

        let sbx_warm = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs_warm = provider_warm
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_warm.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec![layer_id.into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let warm_bytes = fs::read(rootfs_warm.merged_dir.join("app/hot_payload.bin")).unwrap();
        assert_eq!(warm_bytes, hot_payload);

        let warm_stats = provider_warm.storage_stats();
        assert_eq!(
            warm_stats.chunks_fetched, 0,
            "warm kernel read backed by persistent node-local L2 cache must fetch 0 remote chunks"
        );
        assert_eq!(warm_stats.bytes_fetched_remote, 0);
        assert!(
            warm_stats.cache_hits >= 2,
            "expected persistent L2 cache hits >= 2, got {}",
            warm_stats.cache_hits
        );

        provider_warm
            .cleanup_rootfs(&sbx_warm, &rootfs_warm)
            .await
            .unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
