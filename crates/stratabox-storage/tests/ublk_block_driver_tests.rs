//! Integration and kernel ABI tests for `stratabox_storage::ublk_dev` (`ublk` `IORING_OP_URING_CMD`
//! driver, `SQE128`/`CQE32` `io_uring` ring, request opcode dispatcher, and `LoopFuse` fallback).

mod common;

use common::{find_loop_backing_files_containing, find_mountinfo_lines_containing, temp_ext4_dir};
use nix::mount::{mount, MsFlags};
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, FileTypeExt};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_storage::fuse_dev::FuseServer;
use stratabox_storage::ublk_dev::abi::{
    select_ublk_opcode, ublk_block_dev_path, ublk_char_dev_path, IoCqringOffsets, IoSqringOffsets,
    IoUringCqe32, IoUringParams, IoUringSqe128, UblkParamBasic, UblkParamDevt, UblkParamDiscard,
    UblkParams, UblksrvCtrlCmd, UblksrvCtrlDevInfo, UblksrvIoCmd, UblksrvIoDesc,
    IORING_OP_URING_CMD, UBLK_CMD_ADD_DEV, UBLK_IO_FETCH_REQ, UBLK_IO_OP_DISCARD, UBLK_IO_OP_FLUSH,
    UBLK_IO_OP_READ, UBLK_IO_OP_WRITE, UBLK_IO_OP_WRITE_ZEROES, UBLK_LOGICAL_BLOCK_SIZE,
    UBLK_PARAMS_V1_LEN, UBLK_SECTOR_SIZE, UBLK_U_CMD_ADD_DEV, UBLK_U_CMD_DEL_DEV,
    UBLK_U_CMD_END_USER_RECOVERY, UBLK_U_CMD_GET_DEV_INFO, UBLK_U_CMD_SET_PARAMS,
    UBLK_U_CMD_START_DEV, UBLK_U_CMD_START_USER_RECOVERY, UBLK_U_CMD_STOP_DEV,
    UBLK_U_IO_COMMIT_AND_FETCH_REQ, UBLK_U_IO_FETCH_REQ,
};
use stratabox_storage::ublk_dev::uring::{AlignedIoBuffer, Uring128};
use stratabox_storage::ublk_dev::{
    execute_ublk_io_op, gc_stale_ublk_devices, probe_ublk_available, BlockBackendMode,
    ManagedBlockDevice, UblkBlockTarget,
};
use stratabox_storage::unmount_clean;

const BLOCK_BYTES: usize = 4096;

/// Sparse 4 KiB-paged in-memory [`UblkBlockTarget`] supporting writable/read-only modes,
/// discard tombstones over pre-seeded backing data, flush telemetry, and dirty-byte quotas.
struct MemBlockTarget {
    total_bytes: u64,
    writable: bool,
    max_dirty_bytes: Option<u64>,
    base_blocks: BTreeMap<u64, [u8; BLOCK_BYTES]>,
    overlay: RwLock<BTreeMap<u64, Option<[u8; BLOCK_BYTES]>>>,
    flushes: AtomicUsize,
    discards: AtomicUsize,
}

impl MemBlockTarget {
    fn new(total_bytes: u64, writable: bool, max_dirty_bytes: Option<u64>) -> Self {
        Self {
            total_bytes,
            writable,
            max_dirty_bytes,
            base_blocks: BTreeMap::new(),
            overlay: RwLock::new(BTreeMap::new()),
            flushes: AtomicUsize::new(0),
            discards: AtomicUsize::new(0),
        }
    }

    fn with_seeded_block(mut self, lba: u64, fill: u8) -> Self {
        self.base_blocks.insert(lba, [fill; BLOCK_BYTES]);
        self
    }

    fn flush_count(&self) -> usize {
        self.flushes.load(Ordering::Acquire)
    }

    fn discard_count(&self) -> usize {
        self.discards.load(Ordering::Acquire)
    }

    fn read_block(&self, lba: u64, out: &mut [u8; BLOCK_BYTES]) {
        let guard = self.overlay.read();
        match guard.get(&lba) {
            Some(Some(data)) => out.copy_from_slice(data),
            Some(None) => out.fill(0),
            None => {
                if let Some(base) = self.base_blocks.get(&lba) {
                    out.copy_from_slice(base);
                } else {
                    out.fill(0);
                }
            }
        }
    }
}

impl UblkBlockTarget for MemBlockTarget {
    fn size_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        if offset >= self.total_bytes || buf.is_empty() {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.total_bytes);
        let want = (end - offset) as usize;
        let mut cursor = 0usize;
        let mut blk = [0u8; BLOCK_BYTES];

        while cursor < want {
            let pos = offset + (cursor as u64);
            let lba = pos / (BLOCK_BYTES as u64);
            let in_blk = (pos % (BLOCK_BYTES as u64)) as usize;
            let take = (BLOCK_BYTES - in_blk).min(want - cursor);
            self.read_block(lba, &mut blk);
            buf[cursor..cursor + take].copy_from_slice(&blk[in_blk..in_blk + take]);
            cursor += take;
        }
        Ok(want)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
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

        let mut cursor = 0usize;
        while cursor < data.len() {
            let pos = offset + (cursor as u64);
            let lba = pos / (BLOCK_BYTES as u64);
            let in_blk = (pos % (BLOCK_BYTES as u64)) as usize;
            let take = (BLOCK_BYTES - in_blk).min(data.len() - cursor);

            let mut existing = [0u8; BLOCK_BYTES];
            if in_blk != 0 || take != BLOCK_BYTES {
                self.read_block(lba, &mut existing);
            }
            existing[in_blk..in_blk + take].copy_from_slice(&data[cursor..cursor + take]);

            let mut guard = self.overlay.write();
            let is_new_dirty = !matches!(guard.get(&lba), Some(Some(_)));
            if is_new_dirty {
                if let Some(limit) = self.max_dirty_bytes {
                    let current_dirty_blocks =
                        guard.values().filter(|entry| entry.is_some()).count() as u64;
                    let projected = (current_dirty_blocks + 1) * (BLOCK_BYTES as u64);
                    if projected > limit {
                        return Err(libc::ENOSPC);
                    }
                }
            }
            guard.insert(lba, Some(existing));
            cursor += take;
        }
        Ok(data.len())
    }

    fn flush(&self) -> Result<(), i32> {
        self.flushes.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        if !self.writable {
            return Err(libc::EROFS);
        }
        if len == 0 {
            return Ok(());
        }
        let end = offset.saturating_add(len);
        if end > self.total_bytes {
            return Err(libc::ENOSPC);
        }
        let first_lba = offset.div_ceil(BLOCK_BYTES as u64);
        let end_lba = end / (BLOCK_BYTES as u64);
        let mut guard = self.overlay.write();
        for lba in first_lba..end_lba {
            guard.insert(lba, None);
        }
        self.discards.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

fn format_block_dev_ext4(dev_path: &Path) {
    let mkfs_bin = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .expect("mkfs.ext4 binary required on host");
    let out = Command::new(mkfs_bin)
        .args([
            "-q",
            "-F",
            "-b",
            "4096",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0,nodiscard",
        ])
        .arg(dev_path)
        .output()
        .expect("invoke mkfs.ext4");
    assert!(
        out.status.success(),
        "mkfs.ext4 failed on {}: {}",
        dev_path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn abi_layout_opcodes_and_struct_offsets_match_linux_uapi() {
    assert_eq!(IORING_OP_URING_CMD, 46);
    assert_eq!(std::mem::size_of::<IoSqringOffsets>(), 40);
    assert_eq!(std::mem::size_of::<IoCqringOffsets>(), 40);
    assert_eq!(std::mem::size_of::<IoUringParams>(), 120);
    assert_eq!(std::mem::size_of::<IoUringSqe128>(), 128);
    assert_eq!(std::mem::offset_of!(IoUringSqe128, cmd_op), 8);
    assert_eq!(std::mem::offset_of!(IoUringSqe128, cmd), 48);
    assert_eq!(std::mem::size_of::<IoUringCqe32>(), 32);

    assert_eq!(std::mem::size_of::<UblksrvCtrlCmd>(), 32);
    assert_eq!(std::mem::size_of::<UblksrvCtrlDevInfo>(), 64);
    assert_eq!(std::mem::size_of::<UblksrvIoDesc>(), 24);
    assert_eq!(std::mem::size_of::<UblksrvIoCmd>(), 16);
    assert_eq!(std::mem::size_of::<UblkParamBasic>(), 32);
    assert_eq!(std::mem::size_of::<UblkParamDiscard>(), 20);
    assert_eq!(std::mem::size_of::<UblkParamDevt>(), 16);
    assert_eq!(std::mem::size_of::<UblkParams>(), 152);
    assert_eq!(UBLK_PARAMS_V1_LEN, 80);

    assert_eq!(UBLK_U_CMD_GET_DEV_INFO, 0x8020_7502);
    assert_eq!(UBLK_U_CMD_ADD_DEV, 0xc020_7504);
    assert_eq!(UBLK_U_CMD_DEL_DEV, 0xc020_7505);
    assert_eq!(UBLK_U_CMD_START_DEV, 0xc020_7506);
    assert_eq!(UBLK_U_CMD_STOP_DEV, 0xc020_7507);
    assert_eq!(UBLK_U_CMD_SET_PARAMS, 0xc020_7508);
    assert_eq!(UBLK_U_CMD_START_USER_RECOVERY, 0xc020_7510);
    assert_eq!(UBLK_U_CMD_END_USER_RECOVERY, 0xc020_7511);
    assert_eq!(UBLK_U_IO_FETCH_REQ, 0xc010_7520);
    assert_eq!(UBLK_U_IO_COMMIT_AND_FETCH_REQ, 0xc010_7521);

    assert_eq!(
        select_ublk_opcode(true, UBLK_U_CMD_ADD_DEV, UBLK_CMD_ADD_DEV),
        UBLK_U_CMD_ADD_DEV
    );
    assert_eq!(
        select_ublk_opcode(false, UBLK_U_CMD_ADD_DEV, UBLK_CMD_ADD_DEV),
        UBLK_CMD_ADD_DEV
    );
    assert_eq!(
        select_ublk_opcode(true, UBLK_U_IO_FETCH_REQ, UBLK_IO_FETCH_REQ),
        UBLK_U_IO_FETCH_REQ
    );
    assert_eq!(
        select_ublk_opcode(false, UBLK_U_IO_FETCH_REQ, UBLK_IO_FETCH_REQ),
        UBLK_IO_FETCH_REQ
    );

    assert_eq!(ublk_char_dev_path(7), Path::new("/dev/ublkc7"));
    assert_eq!(ublk_block_dev_path(7), Path::new("/dev/ublkb7"));

    let iod = UblksrvIoDesc {
        op_flags: (1 << 13) | u32::from(UBLK_IO_OP_WRITE),
        nr_sectors: 8,
        start_sector: 16,
        addr: 0,
    };
    assert_eq!(iod.op(), UBLK_IO_OP_WRITE);
    assert_eq!(iod.flags(), 1 << 5);
}

#[test]
fn uring128_poll_wakeup_and_ublk_io_dispatcher_semantics() {
    assert!(AlignedIoBuffer::new(0, 4096).is_err());
    assert!(AlignedIoBuffer::new(4, 2048).is_err());

    let mut bounce = AlignedIoBuffer::new(4, 64 * 1024).unwrap();
    for slot in 0..4 {
        let addr = bounce.slot_addr(slot).unwrap();
        assert_eq!(addr % 4096, 0, "bounce slot {slot} must be 4 KiB-aligned");
        assert!(bounce.slot_slice(slot, 4096).unwrap().iter().all(|&b| b == 0));
    }

    // Exercise `Uring128` (`IORING_SETUP_SQE128 | IORING_SETUP_CQE32`) if permitted by host seccomp/sysctl.
    if let Ok(mut ring) = Uring128::new(8) {
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        assert!(raw_efd >= 0);
        let efd = unsafe { OwnedFd::from_raw_fd(raw_efd) };

        ring.push_poll_add(efd.as_raw_fd(), libc::POLLIN as u32, 0xABCD_1234)
            .unwrap();
        ring.submit().unwrap();
        assert!(ring.try_pop_cqe().is_none());

        let val: u64 = 1;
        let written = unsafe {
            libc::write(
                efd.as_raw_fd(),
                &val as *const u64 as *const libc::c_void,
                std::mem::size_of::<u64>(),
            )
        };
        assert_eq!(written, 8);

        ring.submit_and_wait(1).unwrap();
        let cqe = ring.try_pop_cqe().expect("expected POLL_ADD CQE32");
        assert_eq!(cqe.user_data, 0xABCD_1234);
        assert!(cqe.res >= 0);
    }

    // Verify `execute_ublk_io_op` across READ, WRITE (+ FUA), FLUSH, DISCARD, WRITE_ZEROES, EROFS, and ENOSPC.
    let target = MemBlockTarget::new(64 * 1024, true, Some(8 * 1024)).with_seeded_block(0, 0xAA);

    // 1. Read seeded LBA 0 (8 sectors = 4096 bytes) into bounce slot 1.
    let read_desc = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_READ),
        nr_sectors: (UBLK_LOGICAL_BLOCK_SIZE / UBLK_SECTOR_SIZE) as u32,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(execute_ublk_io_op(&target, &read_desc, &mut bounce, 1), 4096);
    assert!(bounce.slot_slice(1, 4096).unwrap().iter().all(|&b| b == 0xAA));

    // 2. Write 4096 bytes with FUA bit set (bit 13 in `op_flags`) to LBA 1 (start_sector = 8).
    bounce.slot_slice_mut(2, 4096).unwrap().fill(0x5C);
    let write_fua_desc = UblksrvIoDesc {
        op_flags: (1 << 13) | u32::from(UBLK_IO_OP_WRITE),
        nr_sectors: 8,
        start_sector: 8,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&target, &write_fua_desc, &mut bounce, 2),
        4096
    );
    assert_eq!(target.flush_count(), 1, "FUA write must flush target");

    // 3. Exceeding `max_dirty_bytes = 8192` (3rd distinct 4 KiB block) must return `-ENOSPC`.
    bounce.slot_slice_mut(0, 8192).unwrap().fill(0x33);
    let over_quota_desc = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_WRITE),
        nr_sectors: 16,
        start_sector: 16,
        addr: 0,
    };
    assert_eq!(
        execute_ublk_io_op(&target, &over_quota_desc, &mut bounce, 0),
        -libc::ENOSPC
    );

    // 4. Discard seeded LBA 0 and verify subsequent read returns all zeros (tombstone).
    let discard_desc = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_DISCARD),
        nr_sectors: 8,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(execute_ublk_io_op(&target, &discard_desc, &mut bounce, 0), 0);
    assert_eq!(target.discard_count(), 1);
    assert_eq!(execute_ublk_io_op(&target, &read_desc, &mut bounce, 1), 4096);
    assert!(
        bounce.slot_slice(1, 4096).unwrap().iter().all(|&b| b == 0),
        "discarded block must read back as zero"
    );

    // 5. Write-zeroes and explicit FLUSH.
    let wz_desc = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_WRITE_ZEROES),
        nr_sectors: 8,
        start_sector: 8,
        addr: 0,
    };
    assert_eq!(execute_ublk_io_op(&target, &wz_desc, &mut bounce, 0), 0);
    let flush_desc = UblksrvIoDesc {
        op_flags: u32::from(UBLK_IO_OP_FLUSH),
        nr_sectors: 0,
        start_sector: 0,
        addr: 0,
    };
    assert_eq!(execute_ublk_io_op(&target, &flush_desc, &mut bounce, 0), 0);
    assert_eq!(target.flush_count(), 2);

    // 6. Read-only target rejects writes and discards with `-EROFS`.
    let ro_target = MemBlockTarget::new(64 * 1024, false, None);
    assert_eq!(
        execute_ublk_io_op(&ro_target, &write_fua_desc, &mut bounce, 2),
        -libc::EROFS
    );
    assert_eq!(
        execute_ublk_io_op(&ro_target, &discard_desc, &mut bounce, 0),
        -libc::EROFS
    );
}

#[test]
fn probe_ublk_and_managed_block_device_raw_io_sync_readonly_and_enospc() {
    let ublk_ready = probe_ublk_available();
    let _ = gc_stale_ublk_devices();

    // Unaligned or zero-sized targets must be rejected upfront.
    let bad_target = Arc::new(MemBlockTarget::new(4097, true, None));
    assert!(ManagedBlockDevice::attach(BlockBackendMode::Auto, bad_target, None).is_err());

    if !ublk_ready {
        let t = Arc::new(MemBlockTarget::new(1024 * 1024, true, None));
        assert!(
            ManagedBlockDevice::attach(BlockBackendMode::UblkOnly, t, None).is_err(),
            "UblkOnly must fail cleanly without falling back when /dev/ublk-control is absent"
        );
    }

    let work = temp_ext4_dir("stratabox-test-ublk-raw-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    {
        let fuse_srv = FuseServer::mount(work.path().join("shared_fuse"), true).unwrap();

        // 1. Writable `Auto` attachment (uses `ublk` if available on host, else `loop_fuse`).
        let mem = Arc::new(
            MemBlockTarget::new(4 * 1024 * 1024, true, Some(512 * 1024))
                .with_seeded_block(3, 0xE7),
        );
        let dev = ManagedBlockDevice::attach(
            BlockBackendMode::Auto,
            Arc::clone(&mem) as Arc<dyn UblkBlockTarget>,
            Some(Arc::clone(&fuse_srv)),
        )
        .unwrap();

        if ublk_ready {
            assert_eq!(dev.backend_kind(), "ublk");
            assert!(dev.ublk_dev_id().is_some());
        } else {
            assert_eq!(dev.backend_kind(), "loop_fuse");
            assert!(dev.ublk_dev_id().is_none());
        }
        assert_eq!(dev.size_bytes(), 4 * 1024 * 1024);
        assert!(dev.is_writable());

        let meta = fs::metadata(dev.device_path()).unwrap();
        assert!(
            meta.file_type().is_block_device(),
            "expected block device at {}",
            dev.device_path().display()
        );

        let payload: Vec<u8> = (0usize..300_000)
            .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) % 251 + 1) as u8)
            .collect();

        {
            let mut blk_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(dev.device_path())
                .unwrap();

            // Verify pre-seeded LBA 3 (`offset = 12288`) reads back via kernel block layer.
            let mut seeded_buf = vec![0u8; 4096];
            blk_file.read_exact_at(&mut seeded_buf, 3 * 4096).unwrap();
            assert!(seeded_buf.iter().all(|&b| b == 0xE7));

            // Write 300 KiB across 256 KiB boundary starting at offset 65536.
            blk_file.seek(SeekFrom::Start(65_536)).unwrap();
            blk_file.write_all(&payload).unwrap();
            blk_file.sync_all().unwrap();
        }

        dev.sync().unwrap();
        assert!(mem.flush_count() >= 1);

        {
            let blk_file = OpenOptions::new().read(true).open(dev.device_path()).unwrap();
            let mut readback = vec![0u8; payload.len()];
            blk_file.read_exact_at(&mut readback, 65_536).unwrap();
            assert_eq!(readback, payload);
        }

        // Writing beyond the 512 KiB dirty-byte quota must surface a write/sync error.
        let big_over_quota = vec![0x99u8; 320 * 1024];
        let quota_res = (|| -> std::io::Result<()> {
            let mut blk_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(dev.device_path())?;
            blk_file.seek(SeekFrom::Start(1024 * 1024))?;
            blk_file.write_all(&big_over_quota)?;
            blk_file.sync_all()?;
            Ok(())
        })();
        assert!(
            quota_res.is_err(),
            "exceeding target dirty-byte quota must fail block write/sync"
        );

        // If live `ublk` is active on this host, also verify hot-upgrade quiesce + user recovery.
        let dev = if let Some(dev_id) = dev.ublk_dev_id() {
            dev.quiesce_for_hot_upgrade().unwrap();
            drop(dev);
            let recovered = ManagedBlockDevice::recover_ublk(
                dev_id,
                Arc::clone(&mem) as Arc<dyn UblkBlockTarget>,
            )
            .unwrap();
            let blk_file = OpenOptions::new()
                .read(true)
                .open(recovered.device_path())
                .unwrap();
            let mut readback = vec![0u8; payload.len()];
            blk_file.read_exact_at(&mut readback, 65_536).unwrap();
            assert_eq!(readback, payload);
            recovered
        } else {
            dev
        };
        dev.detach().unwrap();

        // 2. Read-only target attachment enforces kernel `RO` block protection.
        let ro_mem = Arc::new(
            MemBlockTarget::new(1024 * 1024, false, None).with_seeded_block(0, 0x42),
        );
        let ro_dev = ManagedBlockDevice::attach(
            BlockBackendMode::LoopFuseOnly,
            ro_mem,
            Some(Arc::clone(&fuse_srv)),
        )
        .unwrap();
        assert!(!ro_dev.is_writable());

        let mut head = [0u8; 64];
        OpenOptions::new()
            .read(true)
            .open(ro_dev.device_path())
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
        assert!(head.iter().all(|&b| b == 0x42));

        let ro_write = OpenOptions::new()
            .read(true)
            .write(true)
            .open(ro_dev.device_path())
            .and_then(|mut f| {
                f.write_all(&[1u8; 4096])?;
                f.sync_all()
            });
        assert!(ro_write.is_err(), "read-only ManagedBlockDevice must reject writes");
        ro_dev.detach().unwrap();

        fuse_srv.shutdown();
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

#[test]
fn managed_block_device_real_ext4_mount_persistence_and_drop_cleanup() {
    let work = temp_ext4_dir("stratabox-test-ublk-ext4-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let target = Arc::new(MemBlockTarget::new(64 * 1024 * 1024, true, None));
    let expected_blob: Vec<u8> = (0usize..128_000)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) % 253) as u8)
        .collect();

    let first_loop_name: Option<String>;
    {
        // Pass `fallback_fuse = None` to exercise private temporary `FuseServer` + RAII `Drop`.
        let dev = ManagedBlockDevice::attach(
            BlockBackendMode::Auto,
            Arc::clone(&target) as Arc<dyn UblkBlockTarget>,
            None,
        )
        .unwrap();
        first_loop_name = dev
            .device_path()
            .file_name()
            .map(|n| n.to_string_lossy().to_string());

        format_block_dev_ext4(dev.device_path());

        let mnt = work.path().join("ext4_rw_mnt");
        fs::create_dir_all(&mnt).unwrap();
        mount(
            Some(dev.device_path()),
            &mnt,
            Some("ext4"),
            MsFlags::MS_NOATIME,
            None::<&str>,
        )
        .expect("mount ManagedBlockDevice as ext4");

        fs::create_dir_all(mnt.join("app")).unwrap();
        fs::write(mnt.join("app/hello.txt"), b"ublk-managed-ext4-ok\n").unwrap();
        fs::write(mnt.join("app/weights.bin"), &expected_blob).unwrap();

        unmount_clean(&mnt).unwrap();
        dev.sync().unwrap();
        // Intentionally drop `dev` without calling `.detach()` to verify RAII `Drop` cleanup.
    }

    if let Some(loop_name) = &first_loop_name {
        if loop_name.starts_with("loop") {
            let backing_sysfs = format!("/sys/block/{loop_name}/loop/backing_file");
            assert!(
                !Path::new(&backing_sysfs).exists(),
                "RAII Drop must detach {loop_name} backing file"
            );
        }
    }

    // Re-attach over the same `target` and verify the `ext4` filesystem persisted cleanly.
    {
        let fuse_srv = FuseServer::mount(work.path().join("reattach_fuse"), true).unwrap();
        let dev2 = ManagedBlockDevice::attach(
            BlockBackendMode::LoopFuseOnly,
            Arc::clone(&target) as Arc<dyn UblkBlockTarget>,
            Some(Arc::clone(&fuse_srv)),
        )
        .unwrap();

        let ro_mnt = work.path().join("ext4_ro_mnt");
        fs::create_dir_all(&ro_mnt).unwrap();
        mount(
            Some(dev2.device_path()),
            &ro_mnt,
            Some("ext4"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(ro_mnt.join("app/hello.txt")).unwrap(),
            "ublk-managed-ext4-ok\n"
        );
        assert_eq!(fs::read(ro_mnt.join("app/weights.bin")).unwrap(), expected_blob);
        unmount_clean(&ro_mnt).unwrap();

        dev2.quiesce_for_hot_upgrade().unwrap();
        dev2.detach().unwrap();
        fuse_srv.shutdown();
    }

    assert!(
        find_loop_backing_files_containing(&tag).is_empty(),
        "leaked loop devices after ext4 test: {:?}",
        find_loop_backing_files_containing(&tag)
    );
    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "leaked mounts after ext4 test: {:?}",
        find_mountinfo_lines_containing(&tag)
    );
}
