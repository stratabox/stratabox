use super::*;
use crate::uffd::measure_sparse_mem_file;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use tempfile::TempDir;

/// Virtual multi-GiB block source that records every `(offset, len)` read and returns an I/O
/// error if any untouched cold LBA byte outside `allowed_ranges` is ever read.
struct ColdReadTrapSource {
    virtual_bytes: u64,
    allowed_ranges: Vec<(u64, u64)>,
    extents: BTreeMap<u64, Vec<u8>>,
    reads: Mutex<Vec<(u64, usize)>>,
    seek_calls: Mutex<usize>,
}

impl ColdReadTrapSource {
    fn new(virtual_bytes: u64, allowed_ranges: Vec<(u64, u64)>) -> Self {
        Self {
            virtual_bytes,
            allowed_ranges,
            extents: BTreeMap::new(),
            reads: Mutex::new(Vec::new()),
            seek_calls: Mutex::new(0),
        }
    }

    fn put_extent(&mut self, offset: u64, data: Vec<u8>) {
        self.extents.insert(offset, data);
    }

    fn recorded_reads(&self) -> Vec<(u64, usize)> {
        self.reads.lock().clone()
    }
}

impl BlockReadSource for ColdReadTrapSource {
    fn total_bytes(&self) -> io::Result<u64> {
        Ok(self.virtual_bytes)
    }

    fn next_data_extent(&self, _offset: u64, _total_bytes: u64) -> io::Result<SeekExtent> {
        *self.seek_calls.lock() += 1;
        // Emulate Linux `blkdev_llseek` / FUSE without `FUSE_LSEEK`, which reports the entire
        // virtual block device as a single data extent.
        Ok(SeekExtent::Unsupported)
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        self.reads.lock().push((offset, buf.len()));

        let allowed = self
            .allowed_ranges
            .iter()
            .any(|&(s, e)| offset >= s && end <= e);
        if !allowed {
            return Err(io::Error::other(format!(
                "unexpected cold LBA read at [{offset}, {end})"
            )));
        }

        buf.fill(0);
        for (&ext_off, data) in &self.extents {
            let ext_end = ext_off + data.len() as u64;
            let ov_start = offset.max(ext_off);
            let ov_end = end.min(ext_end);
            if ov_start < ov_end {
                let dst_idx = (ov_start - offset) as usize;
                let src_idx = (ov_start - ext_off) as usize;
                let count = (ov_end - ov_start) as usize;
                buf[dst_idx..dst_idx + count].copy_from_slice(&data[src_idx..src_idx + count]);
            }
        }
        Ok(buf.len())
    }
}

#[test]
fn dirty_ranges_on_8gib_virtual_source_perform_zero_cold_lba_reads() {
    const EIGHT_GIB: u64 = 8 * 1024 * 1024 * 1024;
    let off_a = 4 * 1024 * 1024; // 4 MiB
    let off_b = 5 * 1024 * 1024 * 1024 + 4096; // 5 GiB + 4 KiB
    let discard_off = 7 * 1024 * 1024 * 1024; // 7 GiB (zero-filled discard range)

    let mut src = ColdReadTrapSource::new(
        EIGHT_GIB,
        vec![
            (off_a, off_a + 8192),
            (off_b, off_b + 4096),
            (discard_off, discard_off + 256 * 1024),
        ],
    );
    src.put_extent(off_a, vec![0xA5; 4096]);
    src.put_extent(off_a + 4096, vec![0x5A; 4096]);
    src.put_extent(off_b, b"OVERLAYBD_DIRTY_BLOCK_5GIB".to_vec());
    // Also place a cold remote extent at 1 GiB that must never be touched.
    src.put_extent(1024 * 1024 * 1024, vec![0xEE; 65_536]);

    // Unsorted + overlapping dirty ranges plus an all-zero discarded 256 KiB span.
    let dirty_ranges = vec![
        (off_b, 4096),
        (off_a + 4096, 4096),
        (off_a, 6144),
        (discard_off, 256 * 1024),
        (EIGHT_GIB + 4096, 4096),
        (123_456, 0),
    ];

    let tmp = TempDir::new().unwrap();
    let dst_path = tmp.path().join("rwdisk.ext4");
    snapshot_source_to_sparse_file(
        &src,
        Path::new("/dev/ublkb0"),
        &dst_path,
        Some(&dirty_ranges),
    )
    .expect("snapshot 8 GiB virtual source using dirty ranges");

    assert_eq!(*src.seek_calls.lock(), 0);
    assert_eq!(
        src.recorded_reads(),
        vec![
            (off_a, 8192),
            (off_b, 4096),
            (discard_off, 256 * 1024),
        ]
    );

    let dst = File::open(&dst_path).unwrap();
    assert_eq!(dst.metadata().unwrap().len(), EIGHT_GIB);

    let mut verify_a = vec![0u8; 8192];
    dst.read_exact_at(&mut verify_a, off_a).unwrap();
    assert_eq!(&verify_a[..4096], &[0xA5; 4096]);
    assert_eq!(&verify_a[4096..], &[0x5A; 4096]);

    let mut verify_b = vec![0u8; 26];
    dst.read_exact_at(&mut verify_b, off_b).unwrap();
    assert_eq!(&verify_b, b"OVERLAYBD_DIRTY_BLOCK_5GIB");

    let mut verify_cold = vec![0u8; 64];
    dst.read_exact_at(&mut verify_cold, 1024 * 1024 * 1024)
        .unwrap();
    assert!(verify_cold.iter().all(|&b| b == 0));

    let sparse_stats = measure_sparse_mem_file(&dst_path).unwrap();
    assert!(
        sparse_stats.data_bytes <= 64 * 1024,
        "all-zero discard range and untouched 8 GiB space must remain sparse holes, got data_bytes={}",
        sparse_stats.data_bytes
    );
}

#[test]
fn empty_dirty_ranges_on_multi_gib_volume_issues_zero_reads() {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    let src = ColdReadTrapSource::new(FOUR_GIB, Vec::new());
    let tmp = TempDir::new().unwrap();
    let dst_path = tmp.path().join("clean-rwdisk.ext4");

    snapshot_source_to_sparse_file(&src, Path::new("/dev/ublkb1"), &dst_path, Some(&[]))
        .expect("clean lazy volume snapshot");

    assert!(src.recorded_reads().is_empty());
    assert_eq!(fs::metadata(&dst_path).unwrap().len(), FOUR_GIB);
    let stats = measure_sparse_mem_file(&dst_path).unwrap();
    assert_eq!(stats.data_bytes, 0);
}

#[test]
fn sidecar_discovery_skips_cold_data_on_real_4gib_file_and_seek_data_skips_holes() {
    const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
    let tmp = TempDir::new().unwrap();
    let sbx_root = tmp.path().join("mounts/sandboxes/sbx-uvm-01");
    fs::create_dir_all(&sbx_root).unwrap();

    let src_path = sbx_root.join("virtual_ublk.img");
    let src_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&src_path)
        .unwrap();
    src_file.set_len(FOUR_GIB).unwrap();

    let cold_offset = 1024 * 1024 * 1024; // 1 GiB
    let dirty_offset = 2 * 1024 * 1024 * 1024; // 2 GiB
    src_file
        .write_all_at(b"COLD_REMOTE_LAYER_PAYLOAD_UNTOUCHED", cold_offset)
        .unwrap();
    src_file
        .write_all_at(b"ACTIVE_RW_DIRTY_LAYER_PAYLOAD", dirty_offset)
        .unwrap();
    drop(src_file);

    // 1. With `overlaybd_volume.json` (`has_remote_backing = true`), cold 1 GiB data is never read.
    let sidecar = OverlayBdSandboxSidecar {
        device_path: src_path.to_string_lossy().into_owned(),
        backend_kind: "ublk".into(),
        ublk_dev_id: Some(7),
        virtual_size_bytes: FOUR_GIB,
        layer_id: Some("ws/lazy-s3:v1".into()),
        dirty_overlay_dir: None,
        has_remote_backing: true,
        dirty_ranges: vec![(dirty_offset, 4096)],
    };
    let sidecar_path = sbx_root.join(OVERLAYBD_SIDECAR_FILENAME);
    fs::write(&sidecar_path, serde_json::to_vec(&sidecar).unwrap()).unwrap();

    let dst_sidecar = tmp.path().join("tpl-sidecar.ext4");
    snapshot_disk_to_template(&src_path, &dst_sidecar).unwrap();
    let f_sc = File::open(&dst_sidecar).unwrap();
    assert_eq!(f_sc.metadata().unwrap().len(), FOUR_GIB);

    let mut cold_buf = [0u8; 35];
    f_sc.read_exact_at(&mut cold_buf, cold_offset).unwrap();
    assert_eq!(
        &cold_buf, &[0u8; 35],
        "cold remote payload must not be read when sidecar specifies dirty_ranges"
    );
    let mut dirty_buf = [0u8; 29];
    f_sc.read_exact_at(&mut dirty_buf, dirty_offset).unwrap();
    assert_eq!(&dirty_buf, b"ACTIVE_RW_DIRTY_LAYER_PAYLOAD");

    // Also verify discovery via in-memory registry and `sandboxes/` directory hint.
    fs::remove_file(&sidecar_path).unwrap();
    let external_sc_dir = tmp.path().join("mounts/sandboxes");
    let other_sbx = external_sc_dir.join("sbx-uvm-02");
    fs::create_dir_all(&other_sbx).unwrap();
    let moved_sc = other_sbx.join(OVERLAYBD_SIDECAR_FILENAME);
    fs::write(&moved_sc, serde_json::to_vec(&sidecar).unwrap()).unwrap();
    let found_hint =
        discover_overlaybd_sidecar(&src_path, std::slice::from_ref(&external_sc_dir)).unwrap();
    assert_eq!(found_hint, sidecar);

    register_overlaybd_sidecar_path(&src_path, moved_sc.clone());
    assert_eq!(discover_overlaybd_sidecar(&src_path, &[]).unwrap(), sidecar);
    unregister_overlaybd_sidecar_path(&src_path);
    fs::remove_file(&moved_sc).unwrap();

    // 2. Without sidecar (`dirty_ranges = None`), `SEEK_DATA`/`SEEK_HOLE` skips multi-GiB sparse
    //    holes while copying both allocated extents.
    let dst_seek = tmp.path().join("tpl-seek.ext4");
    snapshot_block_device_with_dirty_ranges(&src_path, &dst_seek, None).unwrap();
    let f_seek = File::open(&dst_seek).unwrap();
    assert_eq!(f_seek.metadata().unwrap().len(), FOUR_GIB);
    f_seek.read_exact_at(&mut cold_buf, cold_offset).unwrap();
    assert_eq!(&cold_buf, b"COLD_REMOTE_LAYER_PAYLOAD_UNTOUCHED");
    f_seek.read_exact_at(&mut dirty_buf, dirty_offset).unwrap();
    assert_eq!(&dirty_buf, b"ACTIVE_RW_DIRTY_LAYER_PAYLOAD");
}
