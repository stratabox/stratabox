//! Integration tests for `BlockIoMetrics`, `MeteredBlockTarget`, `ManagedBlockDevice` active
//! `ublk` / `loop_fuse` device gauges, and `LinuxStorageProvider::block_io_telemetry`.

mod common;

use common::{find_loop_backing_files_containing, find_mountinfo_lines_containing, temp_ext4_dir};
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::ApiError;
use stratabox_proto::id::SandboxId;
use stratabox_proto::metrics::DEFAULT_BLOCK_IO_LATENCY_BUCKETS;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::fuse_dev::FuseServer;
use stratabox_storage::ublk_dev::abi::{
    UblksrvIoDesc, UBLK_IO_OP_DISCARD, UBLK_IO_OP_FLUSH, UBLK_IO_OP_READ, UBLK_IO_OP_WRITE,
    UBLK_IO_OP_WRITE_ZEROES, UBLK_LOGICAL_BLOCK_SIZE, UBLK_SECTOR_SIZE,
};
use stratabox_storage::ublk_dev::uring::AlignedIoBuffer;
use stratabox_storage::ublk_dev::{
    execute_ublk_io_op, gc_stale_ublk_devices, probe_ublk_available, BlockBackendMode,
    ManagedBlockDevice, UblkBlockTarget,
};
use stratabox_storage::{
    ActiveRwLayer, BlockDeviceBackend, BlockIoMetrics, BlockTargetOps, ChunkedBackingStore,
    LinuxStorageProvider, MeteredBlockTarget, OverlayBdStack, OverlayBdVolume, RootfsSpec,
    StorageConfig, StorageProvider, OVERLAYBD_BLOCK_SIZE,
};

const PAGE_BYTES: usize = 4096;

fn is_sandbox_mount_restricted(err: &ApiError) -> bool {
    err.message.contains("ENOSYS") || err.message.contains("EPERM")
}

struct InMemoryTarget {
    total_bytes: u64,
    writable: bool,
    inject_eio: AtomicBool,
    blocks: RwLock<BTreeMap<u64, [u8; PAGE_BYTES]>>,
}

impl InMemoryTarget {
    fn new(total_bytes: u64, writable: bool) -> Self {
        Self {
            total_bytes,
            writable,
            inject_eio: AtomicBool::new(false),
            blocks: RwLock::new(BTreeMap::new()),
        }
    }

    fn set_inject_eio(&self, inject: bool) {
        self.inject_eio.store(inject, Ordering::Release);
    }
}

impl UblkBlockTarget for InMemoryTarget {
    fn size_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        if self.inject_eio.load(Ordering::Acquire) {
            return Err(libc::EIO);
        }
        if offset >= self.total_bytes || buf.is_empty() {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.total_bytes);
        let want = (end - offset) as usize;
        let guard = self.blocks.read();
        let mut cursor = 0usize;
        while cursor < want {
            let pos = offset + (cursor as u64);
            let lba = pos / (PAGE_BYTES as u64);
            let in_blk = (pos % (PAGE_BYTES as u64)) as usize;
            let take = (PAGE_BYTES - in_blk).min(want - cursor);
            if let Some(blk) = guard.get(&lba) {
                buf[cursor..cursor + take].copy_from_slice(&blk[in_blk..in_blk + take]);
            } else {
                buf[cursor..cursor + take].fill(0);
            }
            cursor += take;
        }
        Ok(want)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        if self.inject_eio.load(Ordering::Acquire) {
            return Err(libc::EIO);
        }
        if !self.writable {
            return Err(libc::EROFS);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.total_bytes {
            return Err(libc::ENOSPC);
        }
        let mut guard = self.blocks.write();
        let mut cursor = 0usize;
        while cursor < data.len() {
            let pos = offset + (cursor as u64);
            let lba = pos / (PAGE_BYTES as u64);
            let in_blk = (pos % (PAGE_BYTES as u64)) as usize;
            let take = (PAGE_BYTES - in_blk).min(data.len() - cursor);
            let entry = guard.entry(lba).or_insert([0u8; PAGE_BYTES]);
            entry[in_blk..in_blk + take].copy_from_slice(&data[cursor..cursor + take]);
            cursor += take;
        }
        Ok(data.len())
    }

    fn flush(&self) -> Result<(), i32> {
        if self.inject_eio.load(Ordering::Acquire) {
            return Err(libc::EIO);
        }
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        if self.inject_eio.load(Ordering::Acquire) {
            return Err(libc::EIO);
        }
        if !self.writable {
            return Err(libc::EROFS);
        }
        if offset.saturating_add(len) > self.total_bytes {
            return Err(libc::ENOSPC);
        }
        let first_lba = offset.div_ceil(PAGE_BYTES as u64);
        let end_lba = offset.saturating_add(len) / (PAGE_BYTES as u64);
        let mut guard = self.blocks.write();
        for lba in first_lba..end_lba {
            guard.remove(&lba);
        }
        Ok(())
    }
}

#[test]
fn ublk_dispatcher_metered_target_and_gauge_guards_track_ops_bytes_errors_and_histograms() {
    let disp_metrics = Arc::new(BlockIoMetrics::new());

    // Rejected attach on unaligned target leaves active device gauges untouched.
    let unaligned = Arc::new(InMemoryTarget::new(4097, true));
    assert!(ManagedBlockDevice::attach_with_metrics(
        BlockBackendMode::LoopFuseOnly,
        unaligned,
        None,
        Arc::clone(&disp_metrics),
    )
    .is_err());
    assert_eq!(disp_metrics.active_ublk_devices(), 0);
    assert_eq!(disp_metrics.active_loop_fuse_devices(), 0);

    // Exercise RAII device gauge guards across explicit release and Drop.
    {
        let ublk_g = disp_metrics.register_device(BlockDeviceBackend::Ublk);
        let lf_g = disp_metrics.register_device(BlockDeviceBackend::LoopFuse);
        assert_eq!(disp_metrics.active_ublk_devices(), 1);
        assert_eq!(disp_metrics.active_loop_fuse_devices(), 1);
        ublk_g.release();
        ublk_g.release();
        assert_eq!(disp_metrics.active_ublk_devices(), 0);
        assert_eq!(disp_metrics.active_loop_fuse_devices(), 1);
        drop(lf_g);
    }
    assert_eq!(disp_metrics.active_ublk_devices(), 0);
    assert_eq!(disp_metrics.active_loop_fuse_devices(), 0);

    let raw_rw = Arc::new(InMemoryTarget::new(64 * 1024, true));
    let metered_rw = MeteredBlockTarget::new(
        Arc::clone(&raw_rw) as Arc<dyn UblkBlockTarget>,
        Arc::clone(&disp_metrics),
    );
    let mut bounce = AlignedIoBuffer::new(2, 64 * 1024).unwrap();

    bounce.slot_slice_mut(0, 4096).unwrap().fill(0x7B);
    let write_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_WRITE),
        nr_sectors: (UBLK_LOGICAL_BLOCK_SIZE / UBLK_SECTOR_SIZE) as u32,
        start_sector: 8,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &write_iod, &mut bounce, 0),
        4096
    );

    let read_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_READ),
        nr_sectors: 8,
        start_sector: 8,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &read_iod, &mut bounce, 1),
        4096
    );
    assert!(bounce.slot_slice(1, 4096).unwrap().iter().all(|&b| b == 0x7B));

    let flush_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_FLUSH),
        nr_sectors: 0,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &flush_iod, &mut bounce, 0),
        0
    );

    let discard_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_DISCARD),
        nr_sectors: 8,
        start_sector: 8,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &discard_iod, &mut bounce, 0),
        0
    );

    let wz_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_WRITE_ZEROES),
        nr_sectors: 8,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(execute_ublk_io_op(&metered_rw, &wz_iod, &mut bounce, 0), 0);

    // Out-of-bounds write, injected EIO read, unknown opcode, and read-only target write.
    let oob_write_iod = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_WRITE),
        nr_sectors: 16,
        start_sector: 128,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &oob_write_iod, &mut bounce, 0),
        -libc::ENOSPC
    );

    raw_rw.set_inject_eio(true);
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &read_iod, &mut bounce, 1),
        -libc::EIO
    );
    raw_rw.set_inject_eio(false);

    let unknown_iod = UblksrvIoDesc {
        op_flags: 0xFE,
        nr_sectors: 8,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&metered_rw, &unknown_iod, &mut bounce, 0),
        -libc::EOPNOTSUPP
    );

    let metered_ro = MeteredBlockTarget::new(
        Arc::new(InMemoryTarget::new(64 * 1024, false)),
        Arc::clone(&disp_metrics),
    );
    assert_eq!(
        execute_ublk_io_op(&metered_ro, &write_iod, &mut bounce, 0),
        -libc::EROFS
    );

    let d_snap = disp_metrics.snapshot(0, 0);
    assert_eq!(d_snap.write_ops_total, 1);
    assert_eq!(d_snap.write_bytes_total, 4096);
    assert_eq!(d_snap.read_ops_total, 1);
    assert_eq!(d_snap.read_bytes_total, 4096);
    assert_eq!(d_snap.flush_ops_total, 1);
    assert_eq!(d_snap.discard_ops_total, 2);
    assert_eq!(d_snap.io_errors_total, 4);
    assert_eq!(d_snap.read_duration.count, 1);
    assert_eq!(d_snap.write_duration.count, 1);
    assert_eq!(
        d_snap.read_duration.buckets.len(),
        DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
    );
    assert_eq!(
        d_snap.write_duration.buckets.len(),
        DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
    );
}

#[test]
fn overlaybd_volume_metered_quota_errors_readonly_and_provider_default_telemetry() {
    let work = temp_ext4_dir("stratabox-test-obd-metered-");
    let remote_dir = work.path().join("remote_store");

    let store =
        Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_node")).unwrap());
    let provider = LinuxStorageProvider::with_config(
        StorageConfig::new(work.path().join("provider_node")),
        Some(Arc::clone(&store)),
    )
    .unwrap();

    // Initial provider telemetry carries 0 gauges/counters and 12 default block-I/O buckets.
    let t0 = StorageProvider::block_io_telemetry(&provider);
    assert_eq!(t0.active_ublk_devices, 0);
    assert_eq!(t0.active_loop_fuse_devices, 0);
    assert_eq!(t0.active_overlaybd_volumes, 0);
    assert_eq!(t0.overlaybd_dirty_bytes, 0);
    assert_eq!(t0.read_ops_total, 0);
    assert_eq!(t0.write_ops_total, 0);
    assert_eq!(t0.io_errors_total, 0);
    assert_eq!(
        t0.read_duration.buckets.len(),
        DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
    );
    assert_eq!(
        t0.write_duration.buckets.len(),
        DEFAULT_BLOCK_IO_LATENCY_BUCKETS.len()
    );

    // Import an OverlayBD disk layer and exercise writable + read-only OverlayBdVolume under MeteredBlockTarget.
    let raw_img = work.path().join("seed_16m.raw");
    let f = File::create(&raw_img).unwrap();
    f.set_len(16 * 1024 * 1024).unwrap();
    f.write_all_at(&vec![0x5Cu8; 16 * 1024], 4 * 1024 * 1024)
        .unwrap();
    provider
        .import_overlaybd_disk_image("vm/obd-16m:v1", LayerKind::Workspace, &raw_img)
        .unwrap();

    let stack = OverlayBdStack::open_from_store(
        &store,
        &["vm/obd-16m:v1".to_string()],
    )
    .unwrap();
    let rw = ActiveRwLayer::open_or_create(
        work.path().join("active_rw"),
        stack.virtual_size_bytes(),
        Some(16 * 1024),
        Arc::clone(provider.metrics()),
    )
    .unwrap();
    let vol = Arc::new(OverlayBdVolume::writable(stack, rw).unwrap());
    let metered = MeteredBlockTarget::new(
        Arc::clone(&vol) as Arc<dyn BlockTargetOps>,
        Arc::clone(provider.block_io_metrics()),
    );

    let mut base_read = vec![0u8; 8192];
    assert_eq!(metered.read_at(4 * 1024 * 1024, &mut base_read).unwrap(), 8192);
    assert!(base_read.iter().all(|&b| b == 0x5C));

    assert_eq!(
        metered.write_at(10 * 1024 * 1024, &[0xB4; 16 * 1024]).unwrap(),
        16 * 1024
    );
    metered.flush().unwrap();
    metered
        .discard(12 * 1024 * 1024, OVERLAYBD_BLOCK_SIZE)
        .unwrap();

    // Exceeding the 16 KiB dirty-byte quota returns ENOSPC and increments io_errors_total.
    assert_eq!(
        metered.write_at(14 * 1024 * 1024, &[0x11; 8192]),
        Err(libc::ENOSPC)
    );

    let dirty_bytes: u64 = vol
        .dirty_byte_ranges()
        .into_iter()
        .fold(0u64, |acc, (_, len)| acc.saturating_add(len));
    assert_eq!(dirty_bytes, 16 * 1024 + OVERLAYBD_BLOCK_SIZE);

    let snap = provider.block_io_metrics().snapshot(1, dirty_bytes);
    assert_eq!(snap.active_overlaybd_volumes, 1);
    assert_eq!(snap.overlaybd_dirty_bytes, 16 * 1024 + OVERLAYBD_BLOCK_SIZE);
    assert_eq!(snap.read_ops_total, 1);
    assert_eq!(snap.read_bytes_total, 8192);
    assert_eq!(snap.write_ops_total, 1);
    assert_eq!(snap.write_bytes_total, 16 * 1024);
    assert_eq!(snap.flush_ops_total, 1);
    assert_eq!(snap.discard_ops_total, 1);
    assert_eq!(snap.io_errors_total, 1);
    assert_eq!(snap.read_duration.count, 1);
    assert_eq!(snap.write_duration.count, 1);
}

#[tokio::test]
async fn kernel_managed_block_device_and_microvm_prepare_rootfs_telemetry_when_mount_permitted() {
    let _ = gc_stale_ublk_devices();
    let ublk_ready = probe_ublk_available();

    let work = temp_ext4_dir("stratabox-test-prov-blk-tel-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // 1. Live kernel ManagedBlockDevice gauges and I/O across LoopFuseOnly and Auto/ublk.
    let live_metrics = Arc::new(BlockIoMetrics::new());
    let fuse_srv = match FuseServer::mount(work.path().join("fuse_mnt"), true) {
        Ok(srv) => srv,
        Err(err) if is_sandbox_mount_restricted(&err) => return,
        Err(err) => panic!("FuseServer::mount failed unexpectedly: {err:?}"),
    };

    {
        let lf_target = Arc::new(InMemoryTarget::new(2 * 1024 * 1024, true));
        lf_target.write_at(131_072, &[0xE3; 8192]).unwrap();
        let lf_dev = ManagedBlockDevice::attach_with_metrics(
            BlockBackendMode::LoopFuseOnly,
            Arc::clone(&lf_target) as Arc<dyn UblkBlockTarget>,
            Some(Arc::clone(&fuse_srv)),
            Arc::clone(&live_metrics),
        )
        .unwrap();
        assert_eq!(lf_dev.backend_kind(), "loop_fuse");
        assert_eq!(live_metrics.active_loop_fuse_devices(), 1);
        assert_eq!(live_metrics.active_ublk_devices(), 0);

        {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(lf_dev.device_path())
                .unwrap();
            f.write_all_at(&[0x4D; 8192], 65_536).unwrap();
            f.sync_data().unwrap();
            let mut rbuf = [0u8; 8192];
            f.read_exact_at(&mut rbuf, 131_072).unwrap();
            assert!(rbuf.iter().all(|&b| b == 0xE3));
        }

        lf_dev.quiesce_for_hot_upgrade().unwrap();
        assert_eq!(live_metrics.active_loop_fuse_devices(), 0);
        lf_dev.detach().unwrap();
        assert_eq!(live_metrics.active_loop_fuse_devices(), 0);
        drop(lf_dev);
        assert_eq!(live_metrics.active_loop_fuse_devices(), 0);

        {
            let drop_dev = ManagedBlockDevice::attach_with_metrics(
                BlockBackendMode::Auto,
                Arc::new(InMemoryTarget::new(1024 * 1024, true)),
                Some(Arc::clone(&fuse_srv)),
                Arc::clone(&live_metrics),
            )
            .unwrap();
            if ublk_ready && drop_dev.backend_kind() == "ublk" {
                assert_eq!(live_metrics.active_ublk_devices(), 1);
                if let Some(dev_id) = drop_dev.ublk_dev_id() {
                    drop_dev.quiesce_for_hot_upgrade().unwrap();
                    assert_eq!(live_metrics.active_ublk_devices(), 0);
                    drop(drop_dev);
                    let rec_dev = ManagedBlockDevice::recover_ublk_with_metrics(
                        dev_id,
                        Arc::new(InMemoryTarget::new(1024 * 1024, true)),
                        Arc::clone(&live_metrics),
                    )
                    .unwrap();
                    assert_eq!(live_metrics.active_ublk_devices(), 1);
                    drop(rec_dev);
                }
            } else {
                assert_eq!(live_metrics.active_loop_fuse_devices(), 1);
            }
        }
        assert_eq!(live_metrics.active_ublk_devices(), 0);
        assert_eq!(live_metrics.active_loop_fuse_devices(), 0);

        let snap = live_metrics.snapshot(0, 0);
        assert!(snap.write_ops_total >= 1);
        assert!(snap.write_bytes_total >= 8192);
        assert!(snap.read_ops_total >= 1);
        assert!(snap.read_bytes_total >= 8192);
        assert!(snap.flush_ops_total >= 1);
        assert_eq!(snap.read_duration.count, snap.read_ops_total);
        assert_eq!(snap.write_duration.count, snap.write_ops_total);
        fuse_srv.shutdown();
    }

    // 2. End-to-end LinuxStorageProvider MicroVm prepare_rootfs + cleanup_rootfs verification.
    let remote_dir = work.path().join("remote_store");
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
        f.write_all_at(&vec![0xA5u8; 64 * 1024], 12 * 1024 * 1024)
            .unwrap();
        provider_seed
            .import_overlaybd_disk_image("vm/tel-64m:v1", LayerKind::Workspace, &raw_img)
            .unwrap();
    }

    {
        let store =
            Arc::new(ChunkedBackingStore::new(&remote_dir, work.path().join("l2_node")).unwrap());
        let provider = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node")),
            Some(store),
        )
        .unwrap();

        let base_dir = work.path().join("ctr_base");
        std::fs::create_dir_all(base_dir.join("etc")).unwrap();
        std::fs::write(base_dir.join("etc/hostname"), b"ctr\n").unwrap();
        provider
            .import_directory("base/ctr:v1", LayerKind::Base, &base_dir)
            .unwrap();
        provider
            .register_overlaybd_layer("vm/tel-64m:v1", LayerKind::Workspace)
            .unwrap();

        let sbx_ctr = SandboxId::generate("edge-t1", BackendKind::Container).unwrap();
        let rf_ctr = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_ctr.clone(),
                backend: BackendKind::Container,
                base_layer: Some("base/ctr:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(32),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        let t_ctr = provider.block_io_telemetry();
        assert_eq!(t_ctr.active_ublk_devices, 0);
        assert_eq!(t_ctr.active_loop_fuse_devices, 0);
        assert_eq!(t_ctr.active_overlaybd_volumes, 0);
        assert_eq!(t_ctr.overlaybd_dirty_bytes, 0);
        provider.cleanup_rootfs(&sbx_ctr, &rf_ctr).await.unwrap();

        let sbx_vm = SandboxId::generate("edge-t1", BackendKind::MicroVm).unwrap();
        let rf_vm = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm.clone(),
                backend: BackendKind::MicroVm,
                base_layer: None,
                workspace_layers: vec!["vm/tel-64m:v1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(1),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let managed = provider
            .active_managed_block_device(&sbx_vm)
            .expect("MicroVm must attach ManagedBlockDevice");
        let t_attached = StorageProvider::block_io_telemetry(&provider);
        assert_eq!(t_attached.active_overlaybd_volumes, 1);
        assert_eq!(t_attached.overlaybd_dirty_bytes, 0);
        if managed.backend_kind() == "ublk" {
            assert_eq!(t_attached.active_ublk_devices, 1);
            assert_eq!(t_attached.active_loop_fuse_devices, 0);
        } else {
            assert_eq!(t_attached.active_ublk_devices, 0);
            assert_eq!(t_attached.active_loop_fuse_devices, 1);
        }

        let before_direct = provider.block_io_telemetry();
        let high_offset = 16 * 1024 * 1024u64;
        let payload_64k = vec![0xD2u8; 64 * 1024];
        assert_eq!(
            managed
                .target()
                .write_at(high_offset, &payload_64k)
                .unwrap(),
            64 * 1024
        );
        let mut readback_64k = vec![0u8; 64 * 1024];
        assert_eq!(
            managed
                .target()
                .read_at(high_offset, &mut readback_64k)
                .unwrap(),
            64 * 1024
        );
        assert_eq!(readback_64k, payload_64k);
        managed.target().flush().unwrap();
        managed
            .target()
            .discard(24 * 1024 * 1024, OVERLAYBD_BLOCK_SIZE)
            .unwrap();

        let after_direct = provider.block_io_telemetry();
        assert_eq!(
            after_direct.write_ops_total - before_direct.write_ops_total,
            1
        );
        assert_eq!(
            after_direct.write_bytes_total - before_direct.write_bytes_total,
            64 * 1024
        );
        assert!(after_direct.read_ops_total - before_direct.read_ops_total >= 1);
        assert!(after_direct.read_bytes_total - before_direct.read_bytes_total >= 64 * 1024);
        assert_eq!(
            after_direct.flush_ops_total - before_direct.flush_ops_total,
            1
        );
        assert_eq!(
            after_direct.discard_ops_total - before_direct.discard_ops_total,
            1
        );
        assert_eq!(
            after_direct.overlaybd_dirty_bytes,
            64 * 1024 + OVERLAYBD_BLOCK_SIZE
        );

        assert_eq!(
            managed.target().write_at(64 * 1024 * 1024, &[1u8; 4096]),
            Err(libc::ENOSPC)
        );
        let big_chunk = vec![0xEEu8; 256 * 1024];
        let mut quota_failed = false;
        for step in 0..8u64 {
            if let Err(code) = managed
                .target()
                .write_at(32 * 1024 * 1024 + step * (256 * 1024), &big_chunk)
            {
                assert_eq!(code, libc::ENOSPC);
                quota_failed = true;
                break;
            }
        }
        assert!(quota_failed);

        let pre_cleanup = StorageProvider::block_io_telemetry(&provider);
        drop(managed);
        provider.cleanup_rootfs(&sbx_vm, &rf_vm).await.unwrap();

        let post_cleanup = StorageProvider::block_io_telemetry(&provider);
        assert_eq!(post_cleanup.active_ublk_devices, 0);
        assert_eq!(post_cleanup.active_loop_fuse_devices, 0);
        assert_eq!(post_cleanup.active_overlaybd_volumes, 0);
        assert_eq!(post_cleanup.overlaybd_dirty_bytes, 0);
        assert!(post_cleanup.read_ops_total >= pre_cleanup.read_ops_total);
        assert!(post_cleanup.write_ops_total >= pre_cleanup.write_ops_total);
        assert!(post_cleanup.flush_ops_total >= pre_cleanup.flush_ops_total);
        assert!(post_cleanup.discard_ops_total >= pre_cleanup.discard_ops_total);
        assert!(post_cleanup.io_errors_total >= pre_cleanup.io_errors_total);
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
