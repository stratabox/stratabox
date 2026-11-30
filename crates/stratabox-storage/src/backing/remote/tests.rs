use super::{LocalDirBackend, RemoteChunkBackend};
use crate::backing::{ChunkedBackingStore, L2WatermarkConfig};
use crate::fs_util::{remove_any_entry, safe_layer_slug, writable_fallback_base_dir};
use crate::provider::{LinuxStorageProvider, StorageConfig};
use crate::stats::StorageMetrics;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_proto::traits::{RootfsSpec, StorageProvider};
use uuid::Uuid;

struct Ext4ScratchDir(PathBuf);

impl Ext4ScratchDir {
    fn new(prefix: &str) -> Self {
        let dir = writable_fallback_base_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("create test scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Ext4ScratchDir {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.0);
    }
}

fn sorted_child_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("dir entry").file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

#[test]
fn contiguous_publish_blob_file_and_chunks_emit_zero_chunk_files_and_roundtrip_pread() {
    let scratch = Ext4ScratchDir::new("stratabox-contig-blob-unit");
    let remote_dir = scratch.path().join("remote_contig");

    let backend_contig = LocalDirBackend::new(&remote_dir)
        .unwrap()
        .with_contiguous_blobs(true);
    assert!(backend_contig.contiguous_blobs());

    let total_len = ON_DEMAND_CHUNK_BYTES * 2 + 73_119;
    let payload: Vec<u8> = (0..total_len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) % 251) as u8)
        .collect();
    let src_blob = scratch.path().join("source.blob");
    fs::write(&src_blob, &payload).unwrap();

    let blob_id = "blob:swebench/ws:django__django-11099";
    let blob_slug = safe_layer_slug(blob_id);
    let manifest = backend_contig
        .publish_blob_file(&blob_slug, blob_id, &src_blob)
        .unwrap();

    assert_eq!(manifest.total_bytes, total_len as u64);
    assert_eq!(manifest.chunks.len(), 3);
    assert_eq!(
        sorted_child_names(&remote_dir.join("blobs").join(&blob_slug)),
        vec!["blob_manifest.json", "data.blob"]
    );
    assert_eq!(
        fs::metadata(remote_dir.join("blobs").join(&blob_slug).join("data.blob"))
            .unwrap()
            .len(),
        total_len as u64
    );

    let backend_default = LocalDirBackend::new(&remote_dir).unwrap();
    assert!(!backend_default.contiguous_blobs());

    for reader in [&backend_contig, &backend_default] {
        let c0 = reader
            .fetch_blob_chunk(&blob_slug, blob_id, 0, Some(ON_DEMAND_CHUNK_BYTES))
            .unwrap();
        let c1 = reader
            .fetch_blob_chunk(&blob_slug, blob_id, 1, Some(ON_DEMAND_CHUNK_BYTES))
            .unwrap();
        let c2 = reader
            .fetch_blob_chunk(&blob_slug, blob_id, 2, Some(73_119))
            .unwrap();
        assert_eq!(c0, &payload[..ON_DEMAND_CHUNK_BYTES]);
        assert_eq!(
            c1,
            &payload[ON_DEMAND_CHUNK_BYTES..ON_DEMAND_CHUNK_BYTES * 2]
        );
        assert_eq!(c2, &payload[ON_DEMAND_CHUNK_BYTES * 2..]);
    }

    // Verify `publish_blob_chunks` in contiguous mode and 0-byte `publish_blob_file`.
    let chunks_in = vec![vec![0x5au8; ON_DEMAND_CHUNK_BYTES], vec![0xa5u8; 4096]];
    let delta_slug = safe_layer_slug("snap_blob:delta-1");
    let delta_mf = backend_contig
        .publish_blob_chunks(&delta_slug, "snap_blob:delta-1", &chunks_in)
        .unwrap();
    assert_eq!(delta_mf.total_bytes, (ON_DEMAND_CHUNK_BYTES + 4096) as u64);
    assert_eq!(
        sorted_child_names(&remote_dir.join("blobs").join(&delta_slug)),
        vec!["blob_manifest.json", "data.blob"]
    );
    assert_eq!(
        backend_contig
            .fetch_blob_chunk(&delta_slug, "snap_blob:delta-1", 1, Some(4096))
            .unwrap(),
        chunks_in[1]
    );

    let empty_src = scratch.path().join("empty.blob");
    fs::write(&empty_src, []).unwrap();
    let empty_slug = safe_layer_slug("blob:inline-only");
    let empty_mf = backend_contig
        .publish_blob_file(&empty_slug, "blob:inline-only", &empty_src)
        .unwrap();
    assert_eq!(empty_mf.total_bytes, 0);
    assert!(empty_mf.chunks.is_empty());
    assert!(remote_dir
        .join("blobs")
        .join(&empty_slug)
        .join("data.blob")
        .is_file());

    // Verify contiguous reader also falls back to legacy `chunk_XXXXXX.bin` directories.
    let legacy_dir = scratch.path().join("remote_legacy");
    let legacy_writer = LocalDirBackend::new(&legacy_dir).unwrap();
    legacy_writer
        .publish_blob_file(&blob_slug, blob_id, &src_blob)
        .unwrap();
    let contig_reader_on_legacy = LocalDirBackend::new(&legacy_dir)
        .unwrap()
        .with_contiguous_blobs(true);
    assert_eq!(
        contig_reader_on_legacy
            .fetch_blob_chunk(&blob_slug, blob_id, 2, Some(73_119))
            .unwrap(),
        &payload[ON_DEMAND_CHUNK_BYTES * 2..]
    );
}

#[tokio::test]
async fn contiguous_layer_publish_five_file_layout_and_cold_provider_mount() {
    let scratch = Ext4ScratchDir::new("stratabox-contig-mount-e2e");
    let export_dir = scratch.path().join("hf_export");
    let build_l2 = scratch.path().join("build_l2");

    let small_src = scratch.path().join("small_src");
    fs::create_dir_all(small_src.join("etc")).unwrap();
    fs::write(small_src.join("etc/tiny.conf"), b"small=inline\n").unwrap();

    let large_src = scratch.path().join("large_src");
    fs::create_dir_all(large_src.join("testbed")).unwrap();
    let hot_bytes: Vec<u8> = (0usize..310_000)
        .map(|i| ((i.wrapping_mul(59).wrapping_add(3)) % 251 + 1) as u8)
        .collect();
    let cold_bytes: Vec<u8> = (0usize..(512 * 1024))
        .map(|i| ((i.wrapping_mul(17).wrapping_add(91)) % 251 + 1) as u8)
        .collect();
    fs::write(large_src.join("testbed/hot.py"), &hot_bytes).unwrap();
    fs::write(large_src.join("testbed/cold.pack"), &cold_bytes).unwrap();

    let publisher_backend = Arc::new(
        LocalDirBackend::new(&export_dir)
            .unwrap()
            .with_contiguous_blobs(true),
    );
    let publisher = ChunkedBackingStore::with_backend(
        publisher_backend,
        &build_l2,
        L2WatermarkConfig::default(),
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();

    let small_mf = publisher
        .publish_layer("swebench/ws:tiny-inline", LayerKind::Workspace, &small_src)
        .unwrap();
    let large_mf = publisher
        .publish_layer("swebench/ws:multi-chunk", LayerKind::Workspace, &large_src)
        .unwrap();
    publisher.shutdown_blocking_cleanup();

    for mf in [&small_mf, &large_mf] {
        let layer_slug = safe_layer_slug(&mf.layer_id);
        let blob_slug = safe_layer_slug(&mf.blob_id);
        assert_eq!(
            sorted_child_names(&export_dir.join("blobs").join(&blob_slug)),
            vec!["blob_manifest.json", "data.blob"]
        );
        assert_eq!(
            sorted_child_names(&export_dir.join("layers").join(&layer_slug)),
            vec!["layer_id.txt", "layer_manifest.json", "meta.erofs"]
        );
    }

    // Verify cold `ChunkedBackingStore::new` chunk fetch + `LinuxStorageProvider` mount.
    let cold_l2 = scratch.path().join("cold_l2");
    let reader_store = Arc::new(ChunkedBackingStore::new(&export_dir, &cold_l2).unwrap());
    let first_chunk = reader_store.fetch_chunk(&large_mf.blob_id, 0).unwrap();
    assert_eq!(first_chunk.len(), ON_DEMAND_CHUNK_BYTES);
    assert!(
        reader_store.stats().bytes_fetched_remote <= ON_DEMAND_CHUNK_BYTES as u64,
        "single-chunk fetch must not pull untouched chunks, got {}",
        reader_store.stats().bytes_fetched_remote
    );

    let cold_l2_mount = scratch.path().join("cold_l2_mount");
    let mount_store = Arc::new(ChunkedBackingStore::new(&export_dir, &cold_l2_mount).unwrap());
    let provider = LinuxStorageProvider::with_config(
        StorageConfig::new(scratch.path().join("provider_root")),
        Some(Arc::clone(&mount_store)),
    )
    .unwrap();

    let sbx = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
    match provider
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: sbx.clone(),
            backend: BackendKind::Container,
            base_layer: None,
            workspace_layers: vec![
                "swebench/ws:tiny-inline".into(),
                "swebench/ws:multi-chunk".into(),
            ],
            toolkit_layers: vec![],
            scratch_quota_mb: None,
            enable_docker_disk: false,
        })
        .await
    {
        Ok(rootfs) => {
            assert_eq!(
                fs::read(rootfs.merged_dir.join("etc/tiny.conf")).unwrap(),
                b"small=inline\n"
            );
            assert_eq!(
                fs::read(rootfs.merged_dir.join("testbed/hot.py")).unwrap(),
                hot_bytes
            );
            let stats = provider.storage_stats();
            assert!(
                stats.bytes_fetched_remote < 600 * 1024,
                "untouched cold.pack chunks should remain unfetched, got {}",
                stats.bytes_fetched_remote
            );
            provider.cleanup_rootfs(&sbx, &rootfs).await.unwrap();
        }
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("prepare_rootfs failed unexpectedly: {e:?}"),
    }
}
