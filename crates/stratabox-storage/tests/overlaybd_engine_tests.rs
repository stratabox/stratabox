//! Integration tests for the OverlayBD storage format and CoW volume engine:
//! - `ZFile` v1 random-access compression, raw incompressible fallback, zero-frame elision,
//!   SHA-256 verification, 256 KiB coalesced remote chunk reads, and node-local L2 cache hits.
//! - Multi-layer 4 KiB `LsmBlockIndex` & `OverlayBdStack` top-down resolution, zero-chunk-fetch
//!   metadata prefetch, unaligned cross-extent span splitting, and `Discard` secret erasure.
//! - `ActiveRwLayer` WAL persistence, torn-tail crash recovery, `ENOSPC` dirty-byte quota,
//!   `fallocate` hole-punch discard reclamation, and `dirty_byte_ranges()` tracking.
//! - `OverlayBdVolume` `BlockTargetOps` + `FuseVirtualFile` compliance and `O(dirty_blocks)`
//!   incremental layer commit with L2 cache seeding and zero cold-disk scanning.

mod common;

use common::temp_ext4_dir;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_storage::fuse_dev::FuseVirtualFile;
use stratabox_storage::overlaybd::{
    import_raw_disk_to_overlaybd_store, ActiveRwLayer, BlockTargetOps, LsmBlockIndex,
    LsmExtentEntry, OverlayBdLayerMeta, OverlayBdStack, OverlayBdVolume, ZFileBuilder, ZFileReader,
    DEFAULT_ZFILE_FRAME_BYTES, OVERLAYBD_BLOCK_SIZE, ZFILE_FLAG_RAW, ZFILE_FLAG_ZERO,
    ZFILE_FLAG_ZSTD,
};
use stratabox_storage::{
    ChunkedBackingStore, L2WatermarkConfig, LocalDirBackend, StorageMetrics,
};

fn pseudo_random_incompressible(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xff) as u8);
    }
    out
}

#[test]
fn zfile_builder_flags_integrity_and_256k_coalesced_remote_l2_cache_hits() {
    let work = temp_ext4_dir("stratabox-obd-zfile-");
    let remote_dir = work.path().join("remote_s3_sim");
    let l2_writer = work.path().join("l2_writer");
    let l2_cold = work.path().join("l2_cold_reader");

    let frame_sz = DEFAULT_ZFILE_FRAME_BYTES as usize;
    let mut expected_logical = Vec::new();
    let mut builder = ZFileBuilder::new();

    // 48 logical frames (1.5 MiB logical) mixing compressible, zero, and incompressible frames
    // so compressed output spans multiple 256 KiB chunks.
    for idx in 0..48usize {
        let frame = match idx % 4 {
            0 => vec![0u8; frame_sz],
            1 => pseudo_random_incompressible(idx as u64 + 1, frame_sz),
            2 => format!("stratabox-overlaybd-frame-{idx:04}-")
                .into_bytes()
                .into_iter()
                .cycle()
                .take(frame_sz)
                .collect(),
            _ => pseudo_random_incompressible((idx as u64) * 97 + 11, frame_sz),
        };
        builder.append(&frame).unwrap();
        expected_logical.extend_from_slice(&frame);
    }

    let zfile_path = work.path().join("sample.zfile");
    let hdr = builder.finish_to_file(&zfile_path).unwrap();
    assert_eq!(hdr.logical_size_bytes, expected_logical.len() as u64);
    assert!(
        hdr.physical_size_bytes > (ON_DEMAND_CHUNK_BYTES as u64) * 2,
        "expected multi-chunk ZFile physical payload (>512 KiB), got {}",
        hdr.physical_size_bytes
    );

    let local_reader = ZFileReader::open_file(&zfile_path).unwrap();
    local_reader.verify_integrity().unwrap();
    let entries = local_reader.frame_entries().unwrap();
    assert_eq!(entries.len(), 48);
    assert!(entries.iter().any(|e| e.flags == ZFILE_FLAG_ZERO && e.stored_len == 0));
    assert!(entries.iter().any(|e| e.flags == ZFILE_FLAG_ZSTD));
    assert!(entries.iter().any(|e| e.flags == ZFILE_FLAG_RAW && e.stored_len == frame_sz as u32));

    let zfile_bytes = fs::read(&zfile_path).unwrap();
    let toc_bytes = zfile_bytes[..hdr.data_offset as usize].to_vec();

    // Publish to contiguous-blob remote backend (matching S3 HTTP Range layout).
    let writer_backend = Arc::new(LocalDirBackend::new(&remote_dir).unwrap().with_contiguous_blobs(true));
    let writer_store = ChunkedBackingStore::with_backend(
        writer_backend,
        &l2_writer,
        L2WatermarkConfig::default(),
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();
    writer_store
        .publish_raw_blob("zfile:multi-chunk", &zfile_path)
        .unwrap();

    // Open on a cold node L2 store pre-seeded only with compact TOC metadata.
    let cold_backend = Arc::new(LocalDirBackend::new(&remote_dir).unwrap().with_contiguous_blobs(true));
    let cold_metrics = Arc::new(StorageMetrics::new());
    let cold_store = ChunkedBackingStore::with_backend(
        cold_backend,
        &l2_cold,
        L2WatermarkConfig::default(),
        Arc::clone(&cold_metrics),
    )
    .unwrap();

    let remote_reader =
        ZFileReader::open_from_store_with_toc(&cold_store, "zfile:multi-chunk", &toc_bytes)
            .unwrap();
    assert_eq!(
        cold_store.stats().chunks_fetched,
        0,
        "opening ZFileReader with prefetched TOC must perform 0 remote chunk fetches"
    );

    // Read a zero-elided frame (frame 0): 0 physical bytes stored, 0 remote chunk fetches.
    let mut zero_probe = vec![0xffu8; 4096];
    assert_eq!(remote_reader.read_at(0, &mut zero_probe).unwrap(), 4096);
    assert!(zero_probe.iter().all(|&b| b == 0));
    assert_eq!(cold_store.stats().chunks_fetched, 0);

    // Read across frames 1 and 2 (both stored inside chunk 0 of the ZFile): coalesced into 1 chunk fetch.
    let read_off = frame_sz as u64;
    let mut span_buf = vec![0u8; frame_sz * 2];
    assert_eq!(
        remote_reader.read_at(read_off, &mut span_buf).unwrap(),
        span_buf.len()
    );
    assert_eq!(
        &span_buf[..],
        &expected_logical[frame_sz..frame_sz * 3],
        "coalesced raw + zstd frame decompression must match original bytes"
    );
    assert_eq!(
        cold_store.stats().chunks_fetched,
        1,
        "frames co-located inside one 256 KiB ZFile chunk must coalesce into 1 remote fetch"
    );

    // Subsequent 4 KiB subrange reads within the same 256 KiB chunk hit node-local L2 cache.
    let hits_before = cold_store.stats().cache_hits;
    let mut sub_4k = vec![0u8; 4096];
    let sub_off = (frame_sz * 3 + 4096) as u64;
    assert_eq!(remote_reader.read_at(sub_off, &mut sub_4k).unwrap(), 4096);
    assert_eq!(
        &sub_4k[..],
        &expected_logical[sub_off as usize..sub_off as usize + 4096]
    );
    assert_eq!(
        cold_store.stats().chunks_fetched,
        1,
        "warm 256 KiB L2 chunk hit must not re-fetch remote storage"
    );
    assert!(
        cold_store.stats().cache_hits > hits_before,
        "warm read must increment L2 cache_hits"
    );
}

#[test]
fn multi_layer_lsm_stack_override_unaligned_splitting_and_discard_secret_erasure() {
    let work = temp_ext4_dir("stratabox-obd-lsm-");
    let remote_dir = work.path().join("remote_lsm");
    let store_build = ChunkedBackingStore::new(&remote_dir, work.path().join("l2_build")).unwrap();

    let virtual_bytes = 16 * 1024 * 1024u64;
    let blk = OVERLAYBD_BLOCK_SIZE as usize;

    // Base layer: LBAs 0..4 baseline, LBAs 10..14 sensitive secret token, LBA 1000 far cold block.
    let base_raw = work.path().join("base.raw");
    {
        let f = fs::File::create(&base_raw).unwrap();
        f.set_len(virtual_bytes).unwrap();
        use std::os::unix::fs::FileExt;
        for lba in 0..4u64 {
            f.write_all_at(&vec![0xB0 + (lba as u8); blk], lba * OVERLAYBD_BLOCK_SIZE)
                .unwrap();
        }
        for lba in 10..14u64 {
            f.write_all_at(&vec![0x5E; blk], lba * OVERLAYBD_BLOCK_SIZE)
                .unwrap();
        }
        f.write_all_at(&vec![0xFA; blk], 1000 * OVERLAYBD_BLOCK_SIZE)
            .unwrap();
    }
    let base_meta =
        import_raw_disk_to_overlaybd_store(&store_build, "obd/base:v1", &base_raw).unwrap();
    assert_eq!(base_meta.lsm_index.data_block_count(), 9);

    // Layer 2 (mid): override LBAs 2..6 with 0xC2 and discard LBAs 11..13 (erasing middle of secret).
    let mid_meta: OverlayBdLayerMeta = {
        let base_stack =
            OverlayBdStack::open_from_store(&store_build, &["obd/base:v1".to_string()]).unwrap();
        let rw_mid = ActiveRwLayer::open_or_create(
            work.path().join("rw_mid"),
            virtual_bytes,
            None,
            Arc::new(StorageMetrics::new()),
        )
        .unwrap();
        let vol_mid = OverlayBdVolume::writable(base_stack, rw_mid).unwrap();
        vol_mid
            .write_at(2 * OVERLAYBD_BLOCK_SIZE, &vec![0xC2; blk * 4])
            .unwrap();
        vol_mid
            .discard(11 * OVERLAYBD_BLOCK_SIZE, 2 * OVERLAYBD_BLOCK_SIZE)
            .unwrap();
        vol_mid
            .commit_incremental_layer_to_store(&store_build, "obd/mid:v2")
            .unwrap()
    };
    assert_eq!(mid_meta.lsm_index.data_block_count(), 4);
    assert_eq!(mid_meta.lsm_index.discard_block_count(), 2);

    // Layer 3 (top): override LBA 5 with 0xD3 and LBA 12 (half of discarded range) with 0xE4.
    {
        let mid_stack =
            OverlayBdStack::open_from_store(&store_build, &["obd/mid:v2".to_string()]).unwrap();
        let rw_top = ActiveRwLayer::open_or_create(
            work.path().join("rw_top"),
            virtual_bytes,
            None,
            Arc::new(StorageMetrics::new()),
        )
        .unwrap();
        let vol_top = OverlayBdVolume::writable(mid_stack, rw_top).unwrap();
        vol_top
            .write_at(5 * OVERLAYBD_BLOCK_SIZE, &vec![0xD3; blk])
            .unwrap();
        vol_top
            .write_at(12 * OVERLAYBD_BLOCK_SIZE, &vec![0xE4; blk])
            .unwrap();
        vol_top
            .commit_incremental_layer_to_store(&store_build, "obd/top:v3")
            .unwrap();
    }

    // Cold node opens the 3-layer stack from top layer ID alone: verify 0 data chunk fetches at open.
    let store_cold =
        ChunkedBackingStore::new(&remote_dir, work.path().join("l2_cold_stack")).unwrap();
    store_cold.metrics().reset();

    let stack =
        OverlayBdStack::open_from_store(&store_cold, &["obd/top:v3".to_string()]).unwrap();
    assert_eq!(stack.layer_count(), 3);
    assert_eq!(
        stack.layer_ids_bottom_to_top(),
        vec!["obd/base:v1", "obd/mid:v2", "obd/top:v3"]
    );
    assert_eq!(
        store_cold.stats().chunks_fetched,
        0,
        "opening OverlayBdStack must prefetch only compact metadata with 0 remote data chunk fetches"
    );
    assert!(store_cold.detailed_stats().metadata_prefetches >= 3);

    // Reading ONLY discarded LBA 11 must return 0x00 without fetching base layer's data chunks.
    let mut discarded_blk = vec![0xffu8; blk];
    assert_eq!(
        stack
            .read_at(11 * OVERLAYBD_BLOCK_SIZE, &mut discarded_blk)
            .unwrap(),
        blk
    );
    assert!(
        discarded_blk.iter().all(|&b| b == 0),
        "Discard tombstone in mid layer must erase secret bytes from base layer"
    );
    assert_eq!(
        store_cold.stats().chunks_fetched,
        0,
        "reading a Discard tombstone must short-circuit without fetching lower-layer ZFile chunks"
    );

    // Unaligned read across LBAs 0..15 verifying multi-layer stitching and hole zero-filling.
    let mut full_15 = vec![0xaa; blk * 15];
    let unaligned_start = 700u64;
    let unaligned_len = blk * 15 - (unaligned_start as usize) - 333;
    let got = stack
        .read_at(unaligned_start, &mut full_15[..unaligned_len])
        .unwrap();
    assert_eq!(got, unaligned_len);

    // Reconstruct expected 15-block image and compare exact unaligned slice.
    let mut expected = vec![0u8; blk * 15];
    expected[0..blk].fill(0xB0);
    expected[blk..blk * 2].fill(0xB1);
    expected[blk * 2..blk * 5].fill(0xC2);
    expected[blk * 5..blk * 6].fill(0xD3);
    // LBAs 6..10 unmapped hole -> 0x00
    expected[blk * 10..blk * 11].fill(0x5E);
    // LBA 11 discarded in mid -> 0x00
    expected[blk * 12..blk * 13].fill(0xE4);
    expected[blk * 13..blk * 14].fill(0x5E);
    // LBA 14 unmapped hole -> 0x00

    assert_eq!(
        &full_15[..unaligned_len],
        &expected[unaligned_start as usize..unaligned_start as usize + unaligned_len]
    );

    // Also verify LsmBlockIndex rejects overlapping extents directly.
    let overlap_err = LsmBlockIndex::new(
        virtual_bytes,
        vec![
            LsmExtentEntry::data(4, 3, 0),
            LsmExtentEntry::discard(6, 2),
        ],
    );
    assert!(overlap_err.is_err());
}

#[test]
fn active_rw_wal_crash_recovery_torn_tail_and_dirty_byte_ranges() {
    let work = temp_ext4_dir("stratabox-obd-wal-");
    let remote_dir = work.path().join("remote_wal");
    let store = ChunkedBackingStore::new(&remote_dir, work.path().join("l2_wal")).unwrap();
    let virtual_bytes = 4 * 1024 * 1024u64;
    let blk = OVERLAYBD_BLOCK_SIZE as usize;

    // Seed base layer with secret pattern 0x77 across LBAs 0..10.
    let base_raw = work.path().join("wal_base.raw");
    {
        let mut bytes = vec![0u8; virtual_bytes as usize];
        bytes[..blk * 10].fill(0x77);
        fs::write(&base_raw, &bytes).unwrap();
    }
    import_raw_disk_to_overlaybd_store(&store, "obd/wal-base:v1", &base_raw).unwrap();

    let rw_dir = work.path().join("persistent_rw");
    let wal_path;
    {
        let stack =
            OverlayBdStack::open_from_store(&store, &["obd/wal-base:v1".to_string()]).unwrap();
        let rw = ActiveRwLayer::open_or_create(
            &rw_dir,
            virtual_bytes,
            None,
            Arc::new(StorageMetrics::new()),
        )
        .unwrap();
        wal_path = rw.wal_path().to_path_buf();
        let vol = OverlayBdVolume::writable(stack, rw).unwrap();

        // Write LBAs 1..4 with 0x11, partial CoW write inside LBA 4, then discard LBAs 2..4 and clean LBA 7.
        vol.write_at(OVERLAYBD_BLOCK_SIZE, &vec![0x11; blk * 3])
            .unwrap();
        vol.write_at(4 * OVERLAYBD_BLOCK_SIZE + 128, &[0x99; 256])
            .unwrap();
        vol.discard(2 * OVERLAYBD_BLOCK_SIZE, 2 * OVERLAYBD_BLOCK_SIZE)
            .unwrap();
        vol.discard(7 * OVERLAYBD_BLOCK_SIZE, OVERLAYBD_BLOCK_SIZE)
            .unwrap();
        vol.flush().unwrap();

        assert_eq!(
            vol.dirty_byte_ranges(),
            vec![
                (OVERLAYBD_BLOCK_SIZE, 4 * OVERLAYBD_BLOCK_SIZE),
                (7 * OVERLAYBD_BLOCK_SIZE, OVERLAYBD_BLOCK_SIZE),
            ]
        );
    }

    // Simulate power-loss / SIGKILL mid-append by writing a 19-byte torn record to active_index.wal.
    let valid_wal_len = fs::metadata(&wal_path).unwrap().len();
    {
        let mut wf = OpenOptions::new().append(true).open(&wal_path).unwrap();
        wf.write_all(&[0x01, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xdf, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
            .unwrap();
    }
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), valid_wal_len + 19);

    // Reopen ActiveRwLayer after simulated crash and verify state + torn WAL truncation.
    let stack_reopened =
        OverlayBdStack::open_from_store(&store, &["obd/wal-base:v1".to_string()]).unwrap();
    let rw_reopened = ActiveRwLayer::open_or_create(
        &rw_dir,
        virtual_bytes,
        None,
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&wal_path).unwrap().len(),
        valid_wal_len,
        "torn trailing WAL record must be truncated on reopen"
    );
    assert_eq!(rw_reopened.dirty_block_count(), 2);
    assert_eq!(rw_reopened.discard_block_count(), 3);

    let vol_reopened = OverlayBdVolume::writable(stack_reopened, rw_reopened).unwrap();
    assert_eq!(
        vol_reopened.dirty_byte_ranges(),
        vec![
            (OVERLAYBD_BLOCK_SIZE, 4 * OVERLAYBD_BLOCK_SIZE),
            (7 * OVERLAYBD_BLOCK_SIZE, OVERLAYBD_BLOCK_SIZE),
        ]
    );

    let mut check = vec![0u8; blk * 9];
    vol_reopened.read_at(0, &mut check).unwrap();
    assert!(check[0..blk].iter().all(|&b| b == 0x77));
    assert!(check[blk..blk * 2].iter().all(|&b| b == 0x11));
    assert!(
        check[blk * 2..blk * 4].iter().all(|&b| b == 0x00),
        "recovered WAL Discard tombstones on LBAs 2..4 must read back as 0x00"
    );
    assert!(check[blk * 4..blk * 4 + 128].iter().all(|&b| b == 0x77));
    assert!(check[blk * 4 + 128..blk * 4 + 384].iter().all(|&b| b == 0x99));
    assert!(check[blk * 4 + 384..blk * 5].iter().all(|&b| b == 0x77));
    assert!(check[blk * 5..blk * 7].iter().all(|&b| b == 0x77));
    assert!(
        check[blk * 7..blk * 8].iter().all(|&b| b == 0x00),
        "recovered WAL Discard tombstone on clean base LBA 7 must mask base secret"
    );
    assert!(check[blk * 8..blk * 9].iter().all(|&b| b == 0x77));
}

#[test]
fn active_rw_enospc_dirty_byte_quota_and_discard_hole_punch_reclamation() {
    let work = temp_ext4_dir("stratabox-obd-quota-");
    let blk = OVERLAYBD_BLOCK_SIZE as usize;
    let quota_bytes = 4 * OVERLAYBD_BLOCK_SIZE; // 16 KiB hard dirty limit (4 blocks)

    let rw = ActiveRwLayer::open_or_create(
        work.path().join("quota_rw"),
        8 * 1024 * 1024,
        Some(quota_bytes),
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();
    let vol = OverlayBdVolume::standalone_writable(Arc::clone(&rw)).unwrap();

    // Fill exact 16 KiB quota across LBAs 0..4.
    assert_eq!(vol.write_at(0, &vec![0xA1; blk * 4]).unwrap(), blk * 4);
    assert_eq!(vol.dirty_data_bytes(), quota_bytes);

    // 5th distinct block must fail with ENOSPC.
    let err = vol
        .write_at(4 * OVERLAYBD_BLOCK_SIZE, &vec![0xB2; blk])
        .unwrap_err();
    assert_eq!(err, libc::ENOSPC);
    assert_eq!(vol.dirty_data_bytes(), quota_bytes);

    // Multi-block write straddling dirty LBA 3 and clean LBA 4 must fail atomically with ENOSPC
    // without mutating LBA 3.
    let straddle_err = vol
        .write_at(3 * OVERLAYBD_BLOCK_SIZE, &vec![0xCC; blk * 2])
        .unwrap_err();
    assert_eq!(straddle_err, libc::ENOSPC);
    let mut lba3 = vec![0u8; blk];
    vol.read_at(3 * OVERLAYBD_BLOCK_SIZE, &mut lba3).unwrap();
    assert!(lba3.iter().all(|&b| b == 0xA1));

    // In-place overwrite of already-dirty LBA 1 must succeed at 100% quota.
    assert_eq!(
        vol.write_at(OVERLAYBD_BLOCK_SIZE, &vec![0xD4; blk]).unwrap(),
        blk
    );
    assert_eq!(vol.dirty_data_bytes(), quota_bytes);

    // Punch/discard LBAs 1..3 (8 KiB): reclaims 8 KiB of dirty quota and recycles slots.
    vol.discard(OVERLAYBD_BLOCK_SIZE, 2 * OVERLAYBD_BLOCK_SIZE)
        .unwrap();
    assert_eq!(vol.dirty_data_bytes(), 2 * OVERLAYBD_BLOCK_SIZE);

    let data_len_before_reuse = fs::metadata(rw.data_path()).unwrap().len();
    assert_eq!(
        vol.write_at(10 * OVERLAYBD_BLOCK_SIZE, &vec![0xE5; blk * 2])
            .unwrap(),
        blk * 2
    );
    assert_eq!(vol.dirty_data_bytes(), quota_bytes);
    let data_len_after_reuse = fs::metadata(rw.data_path()).unwrap().len();
    assert_eq!(
        data_len_after_reuse, data_len_before_reuse,
        "freed 4 KiB slots from discard must be recycled without growing active_data.bin"
    );
}

#[test]
fn volume_o_dirty_incremental_commit_zero_cold_scan_l2_seeding_and_fuse_trait() {
    let work = temp_ext4_dir("stratabox-obd-commit-");
    let remote_dir = work.path().join("remote_commit");
    let blk = OVERLAYBD_BLOCK_SIZE as usize;
    let virtual_bytes = 64 * 1024 * 1024u64; // 64 MiB virtual disk (16,384 blocks)

    // Node 1: publish a multi-chunk base image with cold compressible/random data far apart.
    {
        let store_pub =
            ChunkedBackingStore::new(&remote_dir, work.path().join("l2_pub")).unwrap();
        let base_raw = work.path().join("big_base.raw");
        let f = fs::File::create(&base_raw).unwrap();
        f.set_len(virtual_bytes).unwrap();
        use std::os::unix::fs::FileExt;
        // Write 1 MiB of incompressible data starting at LBA 0 and 1 MiB at LBA 12,000 (~48 MiB offset).
        let blob_a = pseudo_random_incompressible(101, 1024 * 1024);
        let blob_b = pseudo_random_incompressible(202, 1024 * 1024);
        f.write_all_at(&blob_a, 0).unwrap();
        f.write_all_at(&blob_b, 12_000 * OVERLAYBD_BLOCK_SIZE)
            .unwrap();

        let base_meta =
            import_raw_disk_to_overlaybd_store(&store_pub, "obd/vm-base:64m", &base_raw).unwrap();
        assert!(
            base_meta.zfile_physical_bytes > (ON_DEMAND_CHUNK_BYTES as u64) * 8,
            "base ZFile must span >8 remote 256 KiB chunks"
        );
    }

    // Node 2 (cold L2): attach writable OverlayBdVolume, dirty 3 blocks + discard 1 block,
    // and commit incremental layer with ZERO remote data chunk fetches.
    let store_node2 =
        ChunkedBackingStore::new(&remote_dir, work.path().join("l2_node2")).unwrap();
    store_node2.metrics().reset();

    let stack =
        OverlayBdStack::open_from_store(&store_node2, &["obd/vm-base:64m".to_string()]).unwrap();
    assert_eq!(store_node2.stats().chunks_fetched, 0);

    let rw = ActiveRwLayer::open_or_create(
        work.path().join("node2_rw"),
        virtual_bytes,
        Some(8 * 1024 * 1024),
        Arc::clone(store_node2.metrics()),
    )
    .unwrap();
    let vol = OverlayBdVolume::writable(stack, rw).unwrap();

    // Exercise FuseVirtualFile trait methods on OverlayBdVolume alongside BlockTargetOps.
    assert_eq!(FuseVirtualFile::size_bytes(&vol), virtual_bytes);
    assert!(FuseVirtualFile::is_writable(&vol));
    assert!(!FuseVirtualFile::direct_io(&vol));
    FuseVirtualFile::write_at(&vol, 500 * OVERLAYBD_BLOCK_SIZE, &vec![0x42; blk * 2]).unwrap();
    BlockTargetOps::write_at(&vol, 9000 * OVERLAYBD_BLOCK_SIZE, &vec![0x84; blk]).unwrap();
    BlockTargetOps::discard(&vol, 0, OVERLAYBD_BLOCK_SIZE).unwrap();
    FuseVirtualFile::sync(&vol).unwrap();

    assert_eq!(
        store_node2.stats().chunks_fetched,
        0,
        "aligned block overwrites and discard must incur 0 remote chunk fetches"
    );

    // Commit incremental layer: O(dirty_blocks) packaging without touching clean remote chunks.
    let delta_meta = vol
        .commit_incremental_layer_to_store(&store_node2, "obd/vm-delta:step1")
        .unwrap();
    assert_eq!(
        store_node2.stats().chunks_fetched,
        0,
        "O(dirty_blocks) incremental commit must scan 0 untouched remote chunks"
    );
    assert_eq!(delta_meta.parent_layers, vec!["obd/vm-base:64m"]);
    assert_eq!(delta_meta.zfile_logical_bytes, 3 * OVERLAYBD_BLOCK_SIZE);
    assert_eq!(delta_meta.lsm_index.data_block_count(), 3);
    assert_eq!(delta_meta.lsm_index.discard_block_count(), 1);

    // Reopen read-only volume from committed delta on the same node: dirty blocks must hit seeded L2 cache.
    let ro_stack =
        OverlayBdStack::open_from_store(&store_node2, &["obd/vm-delta:step1".to_string()])
            .unwrap();
    let ro_vol = OverlayBdVolume::read_only(ro_stack);
    assert!(!BlockTargetOps::is_writable(&ro_vol));
    assert_eq!(
        BlockTargetOps::write_at(&ro_vol, 0, &[1, 2, 3, 4]).unwrap_err(),
        libc::EROFS
    );
    assert_eq!(
        BlockTargetOps::discard(&ro_vol, 0, OVERLAYBD_BLOCK_SIZE).unwrap_err(),
        libc::EROFS
    );

    let hits_before = store_node2.stats().cache_hits;
    let mut delta_read = vec![0u8; blk * 2];
    FuseVirtualFile::read_at(&ro_vol, 500 * OVERLAYBD_BLOCK_SIZE, &mut delta_read).unwrap();
    assert!(delta_read.iter().all(|&b| b == 0x42));
    assert_eq!(
        store_node2.stats().chunks_fetched,
        0,
        "reading newly committed delta blocks on committing node must hit seeded L2 cache"
    );
    assert!(store_node2.stats().cache_hits > hits_before);

    // LBA 0 was discarded in delta: must read back as 0x00 with 0 remote fetches.
    let mut lba0 = vec![0xffu8; blk];
    BlockTargetOps::read_at(&ro_vol, 0, &mut lba0).unwrap();
    assert!(lba0.iter().all(|&b| b == 0));
    assert_eq!(store_node2.stats().chunks_fetched, 0);

    // Untouched cold base LBA 12,000 falls through to base ZFile and fetches 1 remote 256 KiB chunk on demand.
    let mut cold_base_blk = vec![0u8; blk];
    BlockTargetOps::read_at(&ro_vol, 12_000 * OVERLAYBD_BLOCK_SIZE, &mut cold_base_blk).unwrap();
    let expected_b = pseudo_random_incompressible(202, blk);
    assert_eq!(cold_base_blk, expected_b);
    assert_eq!(store_node2.stats().chunks_fetched, 1);
}

#[test]
fn concurrent_cow_threads_and_discard_only_incremental_layer_commit() {
    let work = temp_ext4_dir("stratabox-obd-mt-");
    let remote_dir = work.path().join("remote_mt");
    let store = ChunkedBackingStore::new(&remote_dir, work.path().join("l2_mt")).unwrap();
    let blk = OVERLAYBD_BLOCK_SIZE as usize;
    let virtual_bytes = 8 * 1024 * 1024u64;

    let base_raw = work.path().join("mt_base.raw");
    fs::write(&base_raw, vec![0x5A; 64 * blk]).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&base_raw)
        .unwrap()
        .set_len(virtual_bytes)
        .unwrap();
    import_raw_disk_to_overlaybd_store(&store, "obd/mt-base:v1", &base_raw).unwrap();

    // Multi-threaded stress across 8 threads writing/reading disjoint 8-block partitions.
    let stack = OverlayBdStack::open_from_store(&store, &["obd/mt-base:v1".to_string()]).unwrap();
    let rw = ActiveRwLayer::open_or_create(
        work.path().join("mt_rw"),
        virtual_bytes,
        None,
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();
    let vol = Arc::new(OverlayBdVolume::writable(stack, rw).unwrap());

    let mut handles = Vec::new();
    for tid in 0..8u64 {
        let v = Arc::clone(&vol);
        handles.push(std::thread::spawn(move || {
            let base_lba = 100 + tid * 8;
            let tag = (0x20 + tid) as u8;
            v.write_at(base_lba * OVERLAYBD_BLOCK_SIZE, &vec![tag; blk * 6])
                .unwrap();
            v.discard((base_lba + 4) * OVERLAYBD_BLOCK_SIZE, 2 * OVERLAYBD_BLOCK_SIZE)
                .unwrap();
            let mut verify = vec![0u8; blk * 6];
            v.read_at(base_lba * OVERLAYBD_BLOCK_SIZE, &mut verify)
                .unwrap();
            assert!(verify[..blk * 4].iter().all(|&b| b == tag));
            assert!(verify[blk * 4..blk * 6].iter().all(|&b| b == 0));
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    vol.flush().unwrap();

    // Commit a discard-only delta layer (0 Data extents, 4 Discard blocks masking base 0x5A).
    let stack2 = OverlayBdStack::open_from_store(&store, &["obd/mt-base:v1".to_string()]).unwrap();
    let rw_discard_only = ActiveRwLayer::open_or_create(
        work.path().join("discard_only_rw"),
        virtual_bytes,
        None,
        Arc::new(StorageMetrics::new()),
    )
    .unwrap();
    let vol_discard = OverlayBdVolume::writable(stack2, rw_discard_only).unwrap();
    vol_discard
        .discard(4 * OVERLAYBD_BLOCK_SIZE, 4 * OVERLAYBD_BLOCK_SIZE)
        .unwrap();
    let meta = vol_discard
        .commit_incremental_layer_to_store(&store, "obd/mt-tombstone-only:v2")
        .unwrap();
    assert_eq!(meta.zfile_logical_bytes, 0);
    assert_eq!(meta.lsm_index.data_block_count(), 0);
    assert_eq!(meta.lsm_index.discard_block_count(), 4);

    let verify_stack =
        OverlayBdStack::open_from_store(&store, &["obd/mt-tombstone-only:v2".to_string()])
            .unwrap();
    let mut probe = vec![0u8; blk * 10];
    verify_stack.read_at(0, &mut probe).unwrap();
    assert!(probe[0..blk * 4].iter().all(|&b| b == 0x5A));
    assert!(probe[blk * 4..blk * 8].iter().all(|&b| b == 0x00));
    assert!(probe[blk * 8..blk * 10].iter().all(|&b| b == 0x5A));
}
