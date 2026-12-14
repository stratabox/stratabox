//! End-to-end integration tests for `LinuxStorageProvider` with `OverlayBD` (`ZFile` + `LsmBlockIndex`
//! + WAL `ActiveRwLayer`) and `ManagedBlockDevice` (`ublk` with automatic `LoopFuse` fallback):
//! 1. `MicroVm` `prepare_rootfs` over an S3-backed `Base` EROFS pmem + `Workspace` OverlayBD
//!    `ZFile/LSM` disk + `Toolkit` EROFS pmem stack: `0` cold remote data fetches at `prepare_rootfs`,
//!    on-demand 256 KiB `ZFile` chunk fetch & L2 cache hit, `L2ChunkEvictor` `LayerPinGuard` protection,
//!    `OverlayBdSandboxSidecar` zero-cold-read sparse snapshot export, `O(dirty)` incremental
//!    `snapshot_vm_overlaybd` commit, cold-node second `MicroVm` boot from the committed layer, and
//!    deterministic `cleanup_rootfs`.
//! 2. `scratch_quota_mb` dirty-byte hard `ENOSPC` enforcement in `ActiveRwLayer` and blind-write
//!    zero-cold-fetch sidecar snapshot verification.
//! 3. Container (`Container` / `FnCall`) loop-free `EROFS + overlayfs` preservation alongside
//!    `quiesce_for_hot_upgrade` + `register_recovered_rootfs_with_layers` WAL / `ublk` recovery.

mod common;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use common::{find_loop_backing_files_containing, find_mountinfo_lines_containing, temp_ext4_dir};
use nix::mount::{mount, MsFlags};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::net::SocketAddr;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, LayerKind, OverlayBdSandboxSidecar, OVERLAYBD_SIDECAR_FILENAME,
};
use stratabox_storage::{
    unmount_clean, BlockTargetOps, ChunkedBackingStore, LinuxStorageProvider, RootfsSpec,
    S3BackendConfig, StorageConfig, StorageProvider, OVERLAYBD_BLOCK_SIZE,
};
use tokio::sync::oneshot;

const TEST_S3_ACCESS_KEY: &str = "AKIAOVERLAYBDTEST01";
const TEST_S3_SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYOVERLAYBDKEY";
const TEST_S3_REGION: &str = "us-east-1";

#[derive(Default)]
struct MiniS3State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    range_get_keys: Mutex<Vec<String>>,
}

struct MiniS3Server {
    addr: SocketAddr,
    state: Arc<MiniS3State>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread_handle: Option<std::thread::JoinHandle<()>>,
}

impl MiniS3Server {
    fn start() -> Self {
        let state = Arc::new(MiniS3State::default());
        let state_for_srv = Arc::clone(&state);
        let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel::<SocketAddr>(1);
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        let thread_handle = std::thread::Builder::new()
            .name("mini-s3-obd".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("build mini S3 runtime");
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .expect("bind 127.0.0.1:0");
                    let local_addr = listener.local_addr().unwrap();
                    addr_tx.send(local_addr).unwrap();

                    let app = Router::new()
                        .fallback(handle_mini_s3)
                        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
                        .with_state(state_for_srv);

                    axum::serve(listener, app)
                        .with_graceful_shutdown(async move {
                            let _ = shutdown_rx.await;
                        })
                        .await
                        .expect("serve mini S3");
                });
            })
            .expect("spawn mini S3 thread");

        let addr = addr_rx.recv().expect("recv mini S3 addr");
        Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            thread_handle: Some(thread_handle),
        }
    }

    fn s3_config(&self, bucket: &str, prefix: &str) -> S3BackendConfig {
        S3BackendConfig::new(format!("http://{}", self.addr), bucket)
            .with_prefix(prefix)
            .with_region(TEST_S3_REGION)
            .with_credentials(TEST_S3_ACCESS_KEY, TEST_S3_SECRET_KEY)
            .with_path_style(true)
    }

    fn clear_range_gets(&self) {
        self.state.range_get_keys.lock().clear();
    }

    fn range_get_count(&self) -> usize {
        self.state.range_get_keys.lock().len()
    }
}

impl Drop for MiniS3Server {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.thread_handle.take() {
            let _ = h.join();
        }
    }
}

async fn handle_mini_s3(
    State(st): State<Arc<MiniS3State>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth_ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 "));
    if !auth_ok {
        return (StatusCode::FORBIDDEN, "missing SigV4 authorization").into_response();
    }

    let key = uri.path().trim_start_matches('/').to_string();
    match method {
        Method::PUT => {
            st.objects.lock().insert(key, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::HEAD => {
            let objs = st.objects.lock();
            match objs.get(&key) {
                Some(data) => (
                    StatusCode::OK,
                    [("content-length", data.len().to_string())],
                    Vec::<u8>::new(),
                )
                    .into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        Method::GET => {
            let data = {
                let objs = st.objects.lock();
                match objs.get(&key) {
                    Some(d) => d.clone(),
                    None => return StatusCode::NOT_FOUND.into_response(),
                }
            };
            if let Some(range_hdr) = headers.get("range").and_then(|v| v.to_str().ok()) {
                if let Some(spec) = range_hdr.strip_prefix("bytes=") {
                    if let Some((s_str, e_str)) = spec.split_once('-') {
                        if let (Ok(start), Ok(end_incl)) =
                            (s_str.parse::<usize>(), e_str.parse::<usize>())
                        {
                            if data.is_empty() || start >= data.len() {
                                return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                            }
                            let end = end_incl.min(data.len() - 1);
                            st.range_get_keys.lock().push(key);
                            return (
                                StatusCode::PARTIAL_CONTENT,
                                [(
                                    "content-range",
                                    format!("bytes {start}-{end}/{}", data.len()),
                                )],
                                data[start..=end].to_vec(),
                            )
                                .into_response();
                        }
                    }
                }
            }
            (StatusCode::OK, data).into_response()
        }
        Method::DELETE => {
            st.objects.lock().remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn export_sparse_snapshot_from_sidecar(
    block_dev: &Path,
    sidecar: &OverlayBdSandboxSidecar,
    dst_path: &Path,
) {
    assert!(
        sidecar.has_remote_backing,
        "OverlayBD layer sidecar must mark has_remote_backing = true"
    );
    let src = File::open(block_dev).expect("open block_dev for sparse export");
    let dst = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(dst_path)
        .expect("create sparse snapshot output");
    dst.set_len(sidecar.virtual_size_bytes)
        .expect("set sparse virtual size");

    let mut buf = vec![0u8; 256 * 1024];
    for &(start, len) in &sidecar.dirty_ranges {
        let end = start.saturating_add(len).min(sidecar.virtual_size_bytes);
        let mut off = start;
        while off < end {
            let want = ((end - off) as usize).min(buf.len());
            src.read_exact_at(&mut buf[..want], off)
                .expect("read dirty interval from block device");
            if !buf[..want].iter().all(|&b| b == 0) {
                dst.write_all_at(&buf[..want], off)
                    .expect("write non-zero dirty span");
            }
            off += want as u64;
        }
    }
    dst.sync_all().unwrap();
}

#[tokio::test]
async fn microvm_overlaybd_s3_stack_ondemand_l2_pin_incremental_commit_and_sidecar_sparse_export() {
    let s3 = MiniS3Server::start();
    let work = temp_ext4_dir("stratabox-test-obd-provider-s3-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let base_src = work.path().join("base_erofs_src");
    fs::create_dir_all(base_src.join("etc")).unwrap();
    fs::write(base_src.join("etc/os-release"), b"ID=stratabox-uvm\n").unwrap();

    let tk_src = work.path().join("tk_erofs_src");
    fs::create_dir_all(tk_src.join("opt/toolkit")).unwrap();
    fs::write(tk_src.join("opt/toolkit/version"), b"cuda-12.6\n").unwrap();

    let hot_weights: Vec<u8> = (0usize..320_000)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) % 251 + 1) as u8)
        .collect();
    let patch_blob: Vec<u8> = (0usize..40_960)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(11)) % 251 + 1) as u8)
        .collect();

    // Node 1: Build and publish 64 MiB OverlayBD Workspace disk (`ZFile + LSM-Tree`) to S3.
    {
        let store1 = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("stratabox-obd", "cluster-a"),
                work.path().join("l2_node1"),
            )
            .unwrap(),
        );
        let provider1 = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node1")),
            Some(Arc::clone(&store1)),
        )
        .unwrap();

        let ws_src = work.path().join("ws_disk_src");
        fs::create_dir_all(ws_src.join("workspace")).unwrap();
        fs::create_dir_all(ws_src.join("cold_blobs")).unwrap();
        fs::write(ws_src.join("workspace/readme.txt"), b"obd-base-v1\n").unwrap();
        fs::write(ws_src.join("workspace/hot_weights.bin"), &hot_weights).unwrap();
        for idx in 0..5usize {
            // Pseudo-random incompressible 4 MiB cold files so untouched ZFile chunks remain distinct on S3.
            let cold_4mb: Vec<u8> = (0usize..(4 * 1024 * 1024))
                .map(|b| {
                    let mixed = b
                        .wrapping_mul(2_654_435_761)
                        .wrapping_add(idx.wrapping_mul(97_531));
                    ((mixed >> 16) ^ mixed) as u8
                })
                .collect();
            fs::write(
                ws_src.join(format!("cold_blobs/cold_{idx}.bin")),
                &cold_4mb,
            )
            .unwrap();
        }

        let obd_meta = provider1
            .import_overlaybd_from_dir("ws/obd-workspace:v1", LayerKind::Workspace, &ws_src, 64)
            .unwrap();
        assert_eq!(obd_meta.virtual_size_bytes, 64 * 1024 * 1024);
        assert!(obd_meta.lsm_index.data_block_count() > 0);
    }

    // Node 2 (cold L2): Compose `Base` EROFS pmem + `Workspace` OverlayBD ZFile/LSM + `Toolkit` EROFS pmem.
    {
        let store2 = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("stratabox-obd", "cluster-a"),
                work.path().join("l2_node2_cold"),
            )
            .unwrap(),
        );
        let provider2 = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node2")),
            Some(Arc::clone(&store2)),
        )
        .unwrap();

        provider2
            .import_directory("base/erofs-os:v1", LayerKind::Base, &base_src)
            .unwrap();
        provider2
            .import_directory("tk/erofs-cuda:v1", LayerKind::Toolkit, &tk_src)
            .unwrap();

        s3.clear_range_gets();
        provider2.metrics().reset();

        let reg_meta = provider2
            .register_overlaybd_layer("ws/obd-workspace:v1", LayerKind::Workspace)
            .unwrap();
        assert_eq!(reg_meta.virtual_size_bytes, 64 * 1024 * 1024);
        assert_eq!(
            provider2.storage_stats().chunks_fetched,
            0,
            "register_overlaybd_layer must prefetch only compact LSM/TOC metadata with 0 chunk fetches"
        );
        assert_eq!(s3.range_get_count(), 0);

        s3.clear_range_gets();
        provider2.metrics().reset();

        let sbx_vm1 = SandboxId::generate("edge-02", BackendKind::MicroVm).unwrap();
        let rf_vm1 = provider2
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm1.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("base/erofs-os:v1".into()),
                workspace_layers: vec!["ws/obd-workspace:v1".into()],
                toolkit_layers: vec!["tk/erofs-cuda:v1".into()],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        // 1. Verify 0 cold remote data chunk fetches at `prepare_rootfs` time.
        assert_eq!(
            provider2.storage_stats().chunks_fetched,
            0,
            "prepare_rootfs must perform 0 cold remote data chunk fetches"
        );
        assert_eq!(
            s3.range_get_count(),
            0,
            "prepare_rootfs must issue 0 S3 HTTP Range data fetches"
        );

        // 2. Verify Base + Toolkit EROFS pmem attachments and OverlayFS composition.
        assert_eq!(
            rf_vm1.pmem_layer_files.len(),
            2,
            "expected Toolkit + Base EROFS pmem files"
        );
        assert_eq!(
            fs::read_to_string(rf_vm1.merged_dir.join("etc/os-release")).unwrap(),
            "ID=stratabox-uvm\n"
        );
        assert_eq!(
            fs::read_to_string(rf_vm1.merged_dir.join("opt/toolkit/version")).unwrap(),
            "cuda-12.6\n"
        );

        // 3. Verify ManagedBlockDevice (`ublk` or `loop_fuse`) and L2ChunkEvictor LayerPinGuard.
        let managed1 = provider2
            .active_managed_block_device(&sbx_vm1)
            .expect("MicroVm must attach ManagedBlockDevice");
        assert!(matches!(managed1.backend_kind(), "ublk" | "loop_fuse"));
        let dev1 = rf_vm1
            .writable_block_dev
            .as_ref()
            .expect("writable_block_dev present");
        assert_eq!(dev1, managed1.device_path());
        assert!(fs::metadata(dev1).unwrap().file_type().is_block_device());
        assert!(provider2.layer_refcount("ws/obd-workspace:v1") > 0);
        assert!(
            provider2
                .l2_evictor()
                .is_blob_pinned("obd_zfile:ws/obd-workspace:v1"),
            "ZFile blob must be pinned in L2ChunkEvictor while MicroVm is mounted"
        );

        // 4. Mount `writable_block_dev` as `ext4`, read hot files, verify on-demand 256 KiB ZFile fetch & L2 hit.
        let vm1_mnt = work.path().join("vm1_obd_mnt");
        fs::create_dir_all(&vm1_mnt).unwrap();
        mount(
            Some(dev1.as_path()),
            &vm1_mnt,
            Some("ext4"),
            MsFlags::MS_NOATIME,
            None::<&str>,
        )
        .expect("mount OverlayBD ManagedBlockDevice as ext4");

        assert_eq!(
            fs::read_to_string(vm1_mnt.join("workspace/readme.txt")).unwrap(),
            "obd-base-v1\n"
        );
        assert_eq!(
            fs::read(vm1_mnt.join("workspace/hot_weights.bin")).unwrap(),
            hot_weights
        );

        let stats_after_first_read = provider2.storage_stats();
        let ranges_after_first_read = s3.range_get_count();
        assert!(
            stats_after_first_read.chunks_fetched > 0 && stats_after_first_read.chunks_fetched < 28,
            "expected on-demand fetch of only touched ZFile 256 KiB chunks (<28), got {}",
            stats_after_first_read.chunks_fetched
        );
        assert!(ranges_after_first_read > 0);

        // Second stack read over already-cached ZFile data extent must hit local L2 with 0 new S3 Range GETs.
        let vol1 = provider2.active_overlaybd_volume(&sbx_vm1).unwrap();
        let cached_data_ext = vol1
            .stack()
            .layers_bottom_to_top()
            .first()
            .and_then(|m| {
                m.lsm_index
                    .extents
                    .iter()
                    .find(|e| e.is_data() && e.lba > 64)
            })
            .copied()
            .expect("expected data extent above superblock");
        let mut first_ext_probe = vec![0u8; 4096];
        vol1.stack()
            .read_at(cached_data_ext.byte_offset(), &mut first_ext_probe)
            .unwrap();
        let stats_before_repeat = provider2.storage_stats();
        let ranges_before_repeat = s3.range_get_count();
        let mut repeat_ext_probe = vec![0u8; 4096];
        vol1.stack()
            .read_at(cached_data_ext.byte_offset(), &mut repeat_ext_probe)
            .unwrap();
        assert_eq!(first_ext_probe, repeat_ext_probe);
        let stats_after_cached_read = provider2.storage_stats();
        assert_eq!(
            stats_after_cached_read.chunks_fetched,
            stats_before_repeat.chunks_fetched,
            "repeat read of cached 256 KiB ZFile chunk must not re-fetch from S3"
        );
        assert!(
            stats_after_cached_read.cache_hits > stats_before_repeat.cache_hits,
            "repeat read of cached 256 KiB ZFile chunk must increment L2 cache_hits"
        );
        assert_eq!(s3.range_get_count(), ranges_before_repeat);

        // Write mutations to the CoW volume and unmount `ext4` to flush dirty buffers.
        fs::write(vm1_mnt.join("workspace/readme.txt"), b"mutated-by-uvm1\n").unwrap();
        fs::write(vm1_mnt.join("workspace/step1_patch.bin"), &patch_blob).unwrap();
        unmount_clean(&vm1_mnt).unwrap();

        // 5. Verify `<sandbox_root>/overlaybd_volume.json` (`OverlayBdSandboxSidecar`) zero-cold-read sparse export.
        let sandbox_root = rf_vm1.merged_dir.parent().unwrap();
        let sidecar_path = sandbox_root.join(OVERLAYBD_SIDECAR_FILENAME);
        assert!(
            sidecar_path.is_file(),
            "expected OverlayBdSandboxSidecar at {}",
            sidecar_path.display()
        );
        let sidecar: OverlayBdSandboxSidecar =
            serde_json::from_slice(&fs::read(&sidecar_path).unwrap()).unwrap();
        assert_eq!(sidecar.device_path, dev1.to_string_lossy());
        assert_eq!(sidecar.backend_kind, managed1.backend_kind());
        assert!(sidecar.has_remote_backing);
        assert!(!sidecar.dirty_ranges.is_empty());
        assert!(
            sidecar.dirty_bytes_total() < 4 * 1024 * 1024,
            "dirty_bytes_total should reflect only modified ext4 blocks, got {}",
            sidecar.dirty_bytes_total()
        );

        let chunks_before_sparse = provider2.storage_stats().chunks_fetched;
        let s3_before_sparse = s3.range_get_count();
        let sparse_snap_file = work.path().join("vm1_sparse_export.raw");
        export_sparse_snapshot_from_sidecar(dev1, &sidecar, &sparse_snap_file);
        assert_eq!(
            provider2.storage_stats().chunks_fetched,
            chunks_before_sparse,
            "OverlayBdSandboxSidecar sparse snapshot export must perform 0 cold remote chunk fetches"
        );
        assert_eq!(s3.range_get_count(), s3_before_sparse);
        let sparse_meta = fs::metadata(&sparse_snap_file).unwrap();
        assert_eq!(sparse_meta.len(), 64 * 1024 * 1024);
        assert!(
            sparse_meta.blocks() * 512 <= sidecar.dirty_bytes_total() + 128 * 1024,
            "exported snapshot must remain sparse on disk (allocated={} vs dirty={})",
            sparse_meta.blocks() * 512,
            sidecar.dirty_bytes_total()
        );

        // 6. Commit O(dirty) incremental OverlayBD layer (`ws/obd-workspace:v2`) with 0 cold remote reads.
        let chunks_before_commit = provider2.storage_stats().chunks_fetched;
        let s3_before_commit = s3.range_get_count();
        let committed_meta = provider2
            .snapshot_vm_overlaybd(&sbx_vm1, "ws/obd-workspace:v2", LayerKind::Workspace)
            .await
            .unwrap();
        assert_eq!(
            provider2.storage_stats().chunks_fetched,
            chunks_before_commit,
            "O(dirty) snapshot_vm_overlaybd commit must perform 0 cold remote reads"
        );
        assert_eq!(s3.range_get_count(), s3_before_commit);
        assert_eq!(
            committed_meta.parent_layers,
            vec!["ws/obd-workspace:v1".to_string()]
        );
        assert!(
            committed_meta.zfile_physical_bytes < 512 * 1024,
            "incremental ZFile delta must stay compact (<512 KiB), got {}",
            committed_meta.zfile_physical_bytes
        );

        // 7. Deterministic `cleanup_rootfs` unpins L2 chunks, detaches block device, and removes sandbox_root.
        provider2
            .cleanup_rootfs(&sbx_vm1, &rf_vm1)
            .await
            .unwrap();
        assert_eq!(provider2.layer_refcount("ws/obd-workspace:v1"), 0);
        assert!(
            !provider2
                .l2_evictor()
                .is_blob_pinned("obd_zfile:ws/obd-workspace:v1")
        );
        assert!(!sandbox_root.exists());
    }

    // Node 3 (brand-new cold L2): Auto-discover & boot second MicroVM from committed `ws/obd-workspace:v2`.
    {
        let store3 = Arc::new(
            ChunkedBackingStore::with_s3(
                s3.s3_config("stratabox-obd", "cluster-a"),
                work.path().join("l2_node3_cold"),
            )
            .unwrap(),
        );
        let provider3 = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node3")),
            Some(Arc::clone(&store3)),
        )
        .unwrap();

        provider3
            .import_directory("base/erofs-os:v1", LayerKind::Base, &base_src)
            .unwrap();
        provider3
            .import_directory("tk/erofs-cuda:v1", LayerKind::Toolkit, &tk_src)
            .unwrap();

        s3.clear_range_gets();
        provider3.metrics().reset();

        let sbx_vm2 = SandboxId::generate("edge-03", BackendKind::MicroVm).unwrap();
        let rf_vm2 = provider3
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm2.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("base/erofs-os:v1".into()),
                workspace_layers: vec!["ws/obd-workspace:v2".into()],
                toolkit_layers: vec!["tk/erofs-cuda:v1".into()],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            provider3.storage_stats().chunks_fetched,
            0,
            "second MicroVM cold prepare_rootfs over chained OverlayBD stack must fetch 0 data chunks"
        );
        assert_eq!(s3.range_get_count(), 0);
        assert!(
            provider3
                .l2_evictor()
                .is_blob_pinned("obd_zfile:ws/obd-workspace:v1"),
            "parent OverlayBD ZFile blob must also be pinned in L2ChunkEvictor"
        );
        assert!(
            provider3
                .l2_evictor()
                .is_blob_pinned("obd_zfile:ws/obd-workspace:v2"),
            "top OverlayBD ZFile blob must be pinned in L2ChunkEvictor"
        );

        let vm2_mnt = work.path().join("vm2_obd_mnt");
        fs::create_dir_all(&vm2_mnt).unwrap();
        mount(
            Some(rf_vm2.writable_block_dev.as_ref().unwrap().as_path()),
            &vm2_mnt,
            Some("ext4"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .expect("mount second MicroVM committed OverlayBD stack");

        assert_eq!(
            fs::read_to_string(vm2_mnt.join("workspace/readme.txt")).unwrap(),
            "mutated-by-uvm1\n"
        );
        assert_eq!(
            fs::read(vm2_mnt.join("workspace/step1_patch.bin")).unwrap(),
            patch_blob
        );
        assert_eq!(
            fs::read(vm2_mnt.join("workspace/hot_weights.bin")).unwrap(),
            hot_weights
        );
        unmount_clean(&vm2_mnt).unwrap();

        assert!(
            provider3.storage_stats().chunks_fetched < 32,
            "second MicroVM must skip 20 MiB of untouched cold parent chunks"
        );

        provider3
            .cleanup_rootfs(&sbx_vm2, &rf_vm2)
            .await
            .unwrap();
    }

    assert!(
        find_loop_backing_files_containing(&tag).is_empty(),
        "leaked loop devices: {:?}",
        find_loop_backing_files_containing(&tag)
    );
    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "leaked mounts: {:?}",
        find_mountinfo_lines_containing(&tag)
    );
}

#[tokio::test]
async fn microvm_overlaybd_dirty_byte_quota_enospc_and_blind_write_zero_cold_read_sidecar() {
    let work = temp_ext4_dir("stratabox-test-obd-quota-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let remote_dir = work.path().join("remote_store");

    // Seed a 64 MiB OverlayBD disk layer on remote store.
    {
        let store_seed =
            Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_seed")).unwrap());
        let provider_seed = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_seed")),
            Some(store_seed),
        )
        .unwrap();
        let raw_img = work.path().join("seed_64m.raw");
        let f = File::create(&raw_img).unwrap();
        f.set_len(64 * 1024 * 1024).unwrap();
        // Populate remote data chunks at interior offsets (including 16 MiB where the blind write
        // lands) away from start/end superblock offsets probed asynchronously by `systemd-udevd`.
        let pattern = vec![0x5Au8; 256 * 1024];
        for mb in [11u64, 13, 16, 19, 23, 29, 37, 43] {
            f.write_all_at(&pattern, mb * 1024 * 1024).unwrap();
        }
        provider_seed
            .import_overlaybd_disk_image("vm/raw-64m:v1", LayerKind::Workspace, &raw_img)
            .unwrap();
    }

    // Cold node with a strict 1 MiB (`scratch_quota_mb: Some(1)`) dirty-byte quota over 64 MiB virtual disk.
    {
        let store_cold =
            Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_cold")).unwrap());
        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_cold")),
            Some(store_cold),
        )
        .unwrap();
        provider
            .register_overlaybd_layer("vm/raw-64m:v1", LayerKind::Workspace)
            .unwrap();
        provider.metrics().reset();

        let sbx = SandboxId::generate("edge-q1", BackendKind::MicroVm).unwrap();
        let rf = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx.clone(),
                backend: BackendKind::MicroVm,
                base_layer: None,
                workspace_layers: vec!["vm/raw-64m:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(1),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        assert_eq!(provider.storage_stats().chunks_fetched, 0);

        let dev_path = rf.writable_block_dev.as_ref().unwrap();
        let blk_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev_path)
            .unwrap();

        // Blind 4 KiB-aligned 64 KiB write at offset 16 MiB must NOT read any cold remote chunks.
        // Keep `blk_file` open across sparse snapshot export just like a paused Firecracker/QEMU VM
        // so `IN_CLOSE_WRITE` does not trigger host `systemd-udevd` `blkid` probing sector 0.
        let blind_off = 16 * 1024 * 1024u64;
        let blind_payload = vec![0xC3u8; 64 * 1024];
        blk_file.write_all_at(&blind_payload, blind_off).unwrap();
        blk_file.sync_data().unwrap();

        assert_eq!(
            provider.storage_stats().chunks_fetched,
            0,
            "blind 4 KiB-aligned write must fetch 0 remote chunks"
        );

        let sandbox_root = rf.merged_dir.parent().unwrap();
        let sidecar: OverlayBdSandboxSidecar = serde_json::from_slice(
            &fs::read(sandbox_root.join(OVERLAYBD_SIDECAR_FILENAME)).unwrap(),
        )
        .unwrap();
        assert_eq!(sidecar.dirty_ranges, vec![(blind_off, 64 * 1024)]);

        let sparse_out = work.path().join("blind_sparse_snap.raw");
        export_sparse_snapshot_from_sidecar(dev_path, &sidecar, &sparse_out);
        drop(blk_file);
        assert_eq!(
            provider.storage_stats().chunks_fetched,
            0,
            "exporting sparse snapshot via OverlayBdSandboxSidecar after blind write must fetch 0 remote chunks"
        );
        let exported = File::open(&sparse_out).unwrap();
        let mut verify_buf = vec![0u8; 64 * 1024];
        exported.read_exact_at(&mut verify_buf, blind_off).unwrap();
        assert_eq!(verify_buf, blind_payload);

        // Exceeding the 1 MiB dirty-byte quota in ActiveRwLayer must return `libc::ENOSPC`.
        let vol = provider.active_overlaybd_volume(&sbx).unwrap();
        let chunk_256k = vec![0xA7u8; 256 * 1024];
        let mut hit_enospc = false;
        for step in 0..8u64 {
            let off = 20 * 1024 * 1024 + step * (256 * 1024);
            match BlockTargetOps::write_at(vol.as_ref(), off, &chunk_256k) {
                Ok(_) => {}
                Err(code) => {
                    assert_eq!(code, libc::ENOSPC, "expected ENOSPC on quota breach");
                    hit_enospc = true;
                    break;
                }
            }
        }
        assert!(
            hit_enospc,
            "writing >1 MiB of dirty blocks must trigger ENOSPC under scratch_quota_mb = Some(1)"
        );
        assert!(vol.dirty_data_bytes() <= 1024 * 1024);

        // Earlier committed dirty data at `blind_off` must remain intact after ENOSPC.
        let mut intact = vec![0u8; 64 * 1024];
        BlockTargetOps::read_at(vol.as_ref(), blind_off, &mut intact).unwrap();
        assert_eq!(intact, blind_payload);

        provider.cleanup_rootfs(&sbx, &rf).await.unwrap();
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}

#[tokio::test]
async fn microvm_overlaybd_hot_upgrade_quiesce_wal_recovery_and_container_loop_free_path() {
    let work = temp_ext4_dir("stratabox-test-obd-recover-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let root_dir = work.path().join("provider_root");
    let remote_dir = work.path().join("remote_store");

    let base_dir = work.path().join("base_src");
    fs::create_dir_all(base_dir.join("bin")).unwrap();
    fs::write(base_dir.join("bin/hello"), b"container-and-vm\n").unwrap();

    let vm_ws_dir = work.path().join("vm_ws_src");
    fs::create_dir_all(&vm_ws_dir).unwrap();
    fs::write(vm_ws_dir.join("seed.txt"), b"initial\n").unwrap();

    let sbx_vm = SandboxId::generate("edge-r1", BackendKind::MicroVm).unwrap();
    let persisted_rf;
    let marker_offset = 8 * OVERLAYBD_BLOCK_SIZE;
    let marker_block = vec![0xE5u8; OVERLAYBD_BLOCK_SIZE as usize];

    {
        let store1 =
            Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_dir")).unwrap());
        let provider1 = LinuxStorageProvider::with_config(
            StorageConfig::new(&root_dir),
            Some(store1),
        )
        .unwrap();

        provider1
            .import_directory("base/shared:v1", LayerKind::Base, &base_dir)
            .unwrap();
        provider1
            .import_overlaybd_from_dir("ws/recover:v1", LayerKind::Workspace, &vm_ws_dir, 32)
            .unwrap();

        // Container (`FnCall` / `Container`) must stay on the loop-free `EROFS + overlayfs` path.
        let sbx_ctr = SandboxId::generate("edge-r1", BackendKind::Container).unwrap();
        let rf_ctr = provider1
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_ctr.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/shared:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        assert!(
            rf_ctr.writable_block_dev.is_none(),
            "Container backend must remain on loop-free EROFS + overlayfs without block device"
        );
        assert!(provider1.active_managed_block_device(&sbx_ctr).is_none());
        assert_eq!(
            fs::read_to_string(rf_ctr.merged_dir.join("bin/hello")).unwrap(),
            "container-and-vm\n"
        );
        provider1.cleanup_rootfs(&sbx_ctr, &rf_ctr).await.unwrap();

        // Provision MicroVM, persist WAL-backed dirty block, and quiesce for hot upgrade.
        let rf_vm = provider1
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("base/shared:v1".into()),
                workspace_layers: vec!["ws/recover:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let vol1 = provider1.active_overlaybd_volume(&sbx_vm).unwrap();
        BlockTargetOps::write_at(vol1.as_ref(), marker_offset, &marker_block).unwrap();
        BlockTargetOps::flush(vol1.as_ref()).unwrap();

        provider1.quiesce_for_hot_upgrade().unwrap();
        persisted_rf = rf_vm;
        // Drop `provider1` while `preserve_sandboxes_on_drop` is active.
    }

    // Reopen `provider2` with `preserve_existing_mounts(true)` and recover `persisted_rf`.
    {
        let store2 =
            Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_dir")).unwrap());
        let provider2 = LinuxStorageProvider::with_config(
            StorageConfig::new(&root_dir).with_preserve_existing_mounts(true),
            Some(store2),
        )
        .unwrap();

        let layers = vec!["base/shared:v1".to_string(), "ws/recover:v1".to_string()];
        provider2.register_recovered_rootfs_with_layers(&persisted_rf, &layers);

        let vol2 = provider2
            .active_overlaybd_volume(&sbx_vm)
            .expect("ActiveRwLayer WAL must reopen during register_recovered_rootfs_with_layers");
        let mut recovered_blk = vec![0u8; OVERLAYBD_BLOCK_SIZE as usize];
        BlockTargetOps::read_at(vol2.as_ref(), marker_offset, &mut recovered_blk).unwrap();
        assert_eq!(
            recovered_blk, marker_block,
            "WAL-recovered ActiveRwLayer must preserve dirty block across daemon hot upgrade"
        );

        let snap_after_recover = provider2
            .snapshot_vm_overlaybd(&sbx_vm, "ws/recover:v2", LayerKind::Workspace)
            .await
            .unwrap();
        assert_eq!(
            snap_after_recover.parent_layers,
            vec!["ws/recover:v1".to_string()]
        );

        provider2
            .cleanup_rootfs(&sbx_vm, &persisted_rf)
            .await
            .unwrap();
        provider2.set_preserve_sandboxes_on_drop(false);
    }

    assert!(
        find_loop_backing_files_containing(&tag).is_empty(),
        "leaked loop devices after hot-upgrade recovery teardown: {:?}",
        find_loop_backing_files_containing(&tag)
    );
    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "leaked mounts after hot-upgrade recovery teardown: {:?}",
        find_mountinfo_lines_containing(&tag)
    );
}
