//! Integration tests for 256 KiB chunked backing store, metadata-only `stat()`, persistent L2
//! cache hits, concurrent burst provisioning, singleflight chunk deduplication, and `EagerTarGzBaseline`.

mod common;

use common::{find_mountinfo_lines_containing, temp_ext4_dir};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::{
    ChunkedBackingStore, EagerTarGzBaseline, LinuxStorageProvider, RootfsSpec, StorageConfig,
    StorageProvider, ON_DEMAND_CHUNK_BYTES,
};

#[tokio::test]
async fn three_fs_256kib_on_demand_chunks_l2_cache_and_eager_targz_comparison() {
    assert_eq!(ON_DEMAND_CHUNK_BYTES, 256 * 1024);
    let work = temp_ext4_dir("stratabox-test-3fs-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let remote_dir = work.path().join("remote_3fs");
        let local_l2_dir = work.path().join("node_l2_cache");
        let store = Arc::new(ChunkedBackingStore::new(&remote_dir, &local_l2_dir).unwrap());

        let img_src = work.path().join("img_src");
        fs::create_dir_all(img_src.join("pkg")).unwrap();
        let hot_payload: Vec<u8> = (0..300_000).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        fs::write(img_src.join("pkg/hot.bin"), &hot_payload).unwrap();
        for idx in 0..5usize {
            let cold_payload: Vec<u8> = (0usize..(512 * 1024))
                .map(|j| ((j.wrapping_mul(131).wrapping_add(idx * 997 + 17)) % 251) as u8)
                .collect();
            fs::write(img_src.join(format!("pkg/cold_{idx}.bin")), &cold_payload).unwrap();
        }

        let manifest = store
            .publish_layer("ws/swe-heavy:v1", LayerKind::Workspace, &img_src)
            .unwrap();
        assert!(manifest.blob_total_bytes >= 2_800_000);

        let config = StorageConfig::new(work.path().join("provider_root"));
        let provider = LinuxStorageProvider::with_config(config, Some(Arc::clone(&store))).unwrap();

        let sbx1 = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs1 = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx1.clone(),
                backend: BackendKind::Container,
                base_layer: None,
                workspace_layers: vec!["ws/swe-heavy:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let st_meta = store
            .stat_entry("ws/swe-heavy:v1", "/pkg/hot.bin")
            .unwrap()
            .unwrap();
        assert_eq!(st_meta.size_bytes, 300_000);
        let kernel_meta = fs::metadata(rootfs1.merged_dir.join("pkg/hot.bin")).unwrap();
        assert_eq!(kernel_meta.len(), 300_000);
        let kernel_cold_meta = fs::metadata(rootfs1.merged_dir.join("pkg/cold_3.bin")).unwrap();
        assert_eq!(kernel_cold_meta.len(), 512 * 1024);

        let after_stat = provider.detailed_stats();
        assert_eq!(
            after_stat.chunks_fetched, 0,
            "stat() must incur zero remote 256 KiB data chunk fetches"
        );
        assert_eq!(after_stat.metadata_prefetches, 1);
        assert!(
            after_stat.remote_bytes_read <= 32 * 1024,
            "metadata prefetch should be compact (<32 KiB), got {}",
            after_stat.remote_bytes_read
        );

        let read_via_store = store.read_file("ws/swe-heavy:v1", "/pkg/hot.bin").unwrap();
        assert_eq!(read_via_store, hot_payload);

        let read_via_kernel = fs::read(rootfs1.merged_dir.join("pkg/hot.bin")).unwrap();
        assert_eq!(read_via_kernel, hot_payload);

        let after_hot = provider.storage_stats();
        assert!(
            (2..=3).contains(&after_hot.chunks_fetched),
            "expected 2..=3 chunks fetched for 300 KiB file, got {}",
            after_hot.chunks_fetched
        );
        assert!(
            after_hot.bytes_fetched_remote < 820 * 1024,
            "untouched 2.5 MiB cold chunks must not be fetched, got {}",
            after_hot.bytes_fetched_remote
        );

        // Drop in-memory metadata caches and verify persistent on-disk L2 cache serves hot.bin.
        let prev_remote = after_hot.bytes_fetched_remote;
        let prev_chunks = after_hot.chunks_fetched;
        let prev_hits = after_hot.cache_hits;

        store.drop_in_memory_caches();
        let read_again = store.read_file("ws/swe-heavy:v1", "/pkg/hot.bin").unwrap();
        assert_eq!(read_again, hot_payload);

        let after_l2_hit = provider.storage_stats();
        assert_eq!(
            after_l2_hit.bytes_fetched_remote, prev_remote,
            "persistent L2 cache hit must fetch 0 remote bytes"
        );
        assert_eq!(after_l2_hit.chunks_fetched, prev_chunks);
        assert!(after_l2_hit.cache_hits > prev_hits);

        let reader = store.open_blob_reader(&manifest.blob_id).unwrap();
        let cross_off = (ON_DEMAND_CHUNK_BYTES - 64) as u64;
        let mut cross_buf = vec![0u8; 128];
        let n = reader.read_at(cross_off, &mut cross_buf).unwrap();
        assert_eq!(n, 128);

        let mut extra_rootfses = Vec::new();
        for _ in 0..5 {
            let sid = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
            let rf = provider
                .prepare_rootfs(&RootfsSpec {
                    sandbox_id: sid,
                    backend: BackendKind::Container,
                    base_layer: None,
                    workspace_layers: vec!["ws/swe-heavy:v1".into()],
                    toolkit_layers: vec![],
                    scratch_quota_mb: None,
                    enable_docker_disk: false,
                })
                .await
                .unwrap();
            assert_eq!(
                fs::read(rf.merged_dir.join("pkg/hot.bin")).unwrap(),
                hot_payload
            );
            extra_rootfses.push(rf);
        }
        let stratabox_final_stats = provider.storage_stats();

        let eager = EagerTarGzBaseline::new(remote_dir.join("archives")).unwrap();
        eager.publish_tar_gz("ws/swe-heavy:v1", &img_src).unwrap();
        let eager_sbx_dirs: Vec<PathBuf> = (0..6)
            .map(|i| work.path().join(format!("eager_sbx_{i}")))
            .collect();
        let eager_report = eager
            .pull_and_extract_to_sandboxes(
                "ws/swe-heavy:v1",
                &work.path().join("eager_cache"),
                &eager_sbx_dirs,
                true,
            )
            .unwrap();

        assert!(
            eager_report.local_bytes_written > stratabox_final_stats.bytes_written_local * 10,
            "expected >10x write reduction vs eager tar.gz: eager={} vs stratabox={}",
            eager_report.local_bytes_written,
            stratabox_final_stats.bytes_written_local
        );

        for rf in extra_rootfses {
            provider.cleanup_rootfs(&rf.sandbox_id, &rf).await.unwrap();
        }
        provider.cleanup_rootfs(&sbx1, &rootfs1).await.unwrap();
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_cold_ondemand_burst_prepare_stat_and_hydrate() {
    let work = temp_ext4_dir("stratabox-test-cold-burst-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let remote_dir = work.path().join("remote_3fs");
        let local_l2_dir = work.path().join("node_l2_cache");
        let store = Arc::new(ChunkedBackingStore::new(&remote_dir, &local_l2_dir).unwrap());

        let num_images = 4usize;
        let sandboxes_per_image = 8usize;
        let mut expected_hot_payloads = Vec::with_capacity(num_images);

        for img_idx in 0..num_images {
            let src = work.path().join(format!("cold_img_src_{img_idx}"));
            fs::create_dir_all(src.join("repo/sub")).unwrap();
            let hot: Vec<u8> = (0usize..310_000)
                .map(|b| ((b.wrapping_mul(73).wrapping_add(img_idx * 41 + 9)) % 251) as u8)
                .collect();
            fs::write(src.join("repo/sub/hot.bin"), &hot).unwrap();
            for cold_idx in 0..3usize {
                let cold: Vec<u8> = (0usize..(256 * 1024))
                    .map(|b| {
                        ((b.wrapping_mul(19)
                            .wrapping_add(img_idx * 101 + cold_idx * 37))
                            % 251) as u8
                    })
                    .collect();
                fs::write(src.join(format!("repo/cold_{cold_idx}.bin")), &cold).unwrap();
            }
            store
                .publish_layer(
                    format!("ws/burst-img:{img_idx}"),
                    LayerKind::Workspace,
                    &src,
                )
                .unwrap();
            expected_hot_payloads.push(hot);
        }

        let config = StorageConfig::new(work.path().join("provider_root"));
        let provider = LinuxStorageProvider::with_config(config, Some(Arc::clone(&store))).unwrap();

        let total_tasks = num_images * sandboxes_per_image;
        let barrier = Arc::new(tokio::sync::Barrier::new(total_tasks));
        let expected_arc = Arc::new(expected_hot_payloads);

        let mut handles = Vec::with_capacity(total_tasks);
        for img_idx in 0..num_images {
            for _sbx_slot in 0..sandboxes_per_image {
                let prov = provider.clone();
                let st = Arc::clone(&store);
                let bar = Arc::clone(&barrier);
                let exp = Arc::clone(&expected_arc);
                let layer_id = format!("ws/burst-img:{img_idx}");

                handles.push(tokio::spawn(async move {
                    bar.wait().await;

                    let sbx_id = SandboxId::generate("edge-burst", BackendKind::Container).unwrap();
                    let rootfs = prov
                        .prepare_rootfs(&RootfsSpec {
                            sandbox_id: sbx_id.clone(),
                            backend: BackendKind::Container,
                            base_layer: None,
                            workspace_layers: vec![layer_id.clone()],
                            toolkit_layers: vec![],
                            scratch_quota_mb: None,
                            enable_docker_disk: false,
                        })
                        .await
                        .expect("concurrent cold prepare_rootfs must never corrupt meta.erofs");

                    let hot_path = rootfs.merged_dir.join("repo/sub/hot.bin");
                    let cold_path = rootfs.merged_dir.join("repo/cold_2.bin");
                    let m_hot = fs::metadata(&hot_path)
                        .expect("kernel stat() on hot.bin must succeed without EUCLEAN");
                    let m_cold = fs::metadata(&cold_path)
                        .expect("kernel stat() on cold_2.bin must succeed without EUCLEAN");
                    assert_eq!(m_hot.len(), 310_000);
                    assert_eq!(m_cold.len(), 256 * 1024);

                    st.hydrate_file(&layer_id, "/repo/sub/hot.bin")
                        .expect("concurrent hydrate_file must succeed");
                    let kernel_bytes =
                        fs::read(&hot_path).expect("kernel read after hydrate_file must succeed");
                    assert_eq!(kernel_bytes, exp[img_idx]);

                    (sbx_id, rootfs)
                }));
            }
        }

        let mut mounted = Vec::with_capacity(total_tasks);
        for h in handles {
            mounted.push(h.await.unwrap());
        }

        assert_eq!(provider.active_erofs_mount_count(), num_images);
        let det = provider.detailed_stats();
        assert_eq!(det.layers_mounted, num_images as u64);
        assert_eq!(det.metadata_prefetches, num_images as u64);

        for (sbx_id, rf) in mounted {
            provider.cleanup_rootfs(&sbx_id, &rf).await.unwrap();
        }
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_cold_kernel_reads_without_hydrate_singleflight_dedup() {
    let work = temp_ext4_dir("stratabox-test-singleflight-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let remote_dir = work.path().join("remote_store");
        let local_l2_dir = work.path().join("node_l2_cache");
        let store = Arc::new(ChunkedBackingStore::new(&remote_dir, &local_l2_dir).unwrap());

        let src = work.path().join("sf_src");
        fs::create_dir_all(src.join("model")).unwrap();
        let shared_weights: Vec<u8> = (0usize..(512 * 1024))
            .map(|i| ((i.wrapping_mul(71).wrapping_add(13)) % 251 + 1) as u8)
            .collect();
        fs::write(src.join("model/shared_weights.bin"), &shared_weights).unwrap();
        for c in 0..4usize {
            let cold = vec![(c as u8) + 42; 512 * 1024];
            fs::write(src.join(format!("model/cold_{c}.bin")), &cold).unwrap();
        }

        store
            .publish_layer("ws/singleflight:v1", LayerKind::Workspace, &src)
            .unwrap();
        store.metrics().reset();

        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_root")),
            Some(Arc::clone(&store)),
        )
        .unwrap();

        let n_sandboxes = 16usize;
        let barrier = Arc::new(tokio::sync::Barrier::new(n_sandboxes));
        let expected = Arc::new(shared_weights);
        let mut handles = Vec::with_capacity(n_sandboxes);

        for _ in 0..n_sandboxes {
            let prov = provider.clone();
            let bar = Arc::clone(&barrier);
            let exp = Arc::clone(&expected);
            handles.push(tokio::spawn(async move {
                let sbx = SandboxId::generate("edge-sf", BackendKind::Container).unwrap();
                let rf = prov
                    .prepare_rootfs(&RootfsSpec {
                        sandbox_id: sbx.clone(),
                        backend: BackendKind::Container,
                        base_layer: None,
                        workspace_layers: vec!["ws/singleflight:v1".into()],
                        toolkit_layers: vec![],
                        scratch_quota_mb: None,
                        enable_docker_disk: false,
                    })
                    .await
                    .unwrap();

                bar.wait().await;
                let p = rf.merged_dir.join("model/shared_weights.bin");
                let data = tokio::task::spawn_blocking(move || fs::read(p))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data, *exp);
                (sbx, rf)
            }));
        }

        let mut sandboxes = Vec::with_capacity(n_sandboxes);
        for h in handles {
            sandboxes.push(h.await.unwrap());
        }

        let stats = provider.storage_stats();
        assert!(
            (2..=3).contains(&stats.chunks_fetched),
            "singleflight must deduplicate 16 concurrent cold kernel reads into 2..=3 chunk fetches, got {}",
            stats.chunks_fetched
        );

        for (sbx, rf) in sandboxes {
            provider.cleanup_rootfs(&sbx, &rf).await.unwrap();
        }
    }

    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
