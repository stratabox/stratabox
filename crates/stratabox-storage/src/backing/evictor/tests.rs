use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn write_fake_chunk(l2_dir: &Path, blob_slug: &str, chunk_idx: u32, size: usize) -> PathBuf {
    let dir = l2_dir.join("chunks").join(blob_slug);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("chunk_{chunk_idx:06}.bin"));
    fs::write(&path, vec![0xAB; size]).unwrap();
    path
}

#[test]
fn high_low_watermark_evicts_strict_lru_and_preserves_pinned_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let l2_dir = tmp.path().join("l2");
    fs::create_dir_all(l2_dir.join("chunks")).unwrap();

    // Cap = 10 chunks of 1000 bytes = 10,000 bytes.
    // High watermark (85%) = 8,500 bytes (crossed at 9th chunk = 9,000 bytes).
    // Low watermark (70%) = 7,000 bytes (evicts down to 7 chunks).
    let cfg = L2WatermarkConfig::new()
        .with_max_l2_bytes(Some(10_000))
        .with_watermarks(85, 70)
        .with_statvfs_watermark(false);

    let metrics = Arc::new(StorageMetrics::new());
    let evictor = Arc::new(L2ChunkEvictor::new(&l2_dir, cfg, Arc::clone(&metrics)));

    let pinned_layer = "ws/pinned-layer:v1";
    let pinned_slug = safe_layer_slug(&format!("blob:{pinned_layer}"));
    let cold_slug = safe_layer_slug("blob:ws/cold-layer:v1");

    // Pin `ws/pinned-layer:v1` (simulating active sandbox mount).
    let guard = evictor.pin_layer(pinned_layer);
    assert_eq!(evictor.layer_refcount(pinned_layer), 1);

    // Oldest chunks 0, 1 belong to the pinned layer (must never be evicted while guard lives).
    let p0 = write_fake_chunk(&l2_dir, &pinned_slug, 0, 1000);
    evictor.record_insert_and_maybe_evict(&pinned_slug, 0, 1000, None);
    let p1 = write_fake_chunk(&l2_dir, &pinned_slug, 1, 1000);
    evictor.record_insert_and_maybe_evict(&pinned_slug, 1, 1000, None);

    // Next insert cold chunks 0..=5 (total 2 + 6 = 8 chunks = 8,000 bytes <= 8,500 high watermark).
    let mut cold_paths = Vec::new();
    for idx in 0..6u32 {
        let cp = write_fake_chunk(&l2_dir, &cold_slug, idx, 1000);
        let rep = evictor.record_insert_and_maybe_evict(&cold_slug, idx, 1000, None);
        assert_eq!(rep.chunks_evicted, 0);
        cold_paths.push(cp);
    }

    // Touch cold chunk 0 via cache hit so cold chunk 1 & 2 become the oldest unpinned chunks.
    evictor.record_cache_hit(&cold_slug, 0);

    // Insert cold chunk 6 -> 9,000 bytes (> 8,500 high watermark).
    // Must evict 2 oldest unpinned chunks (cold 1 and cold 2) to reach 7,000 bytes (70% low watermark),
    // while preserving pinned p0, p1 and touched cold 0.
    let cp6 = write_fake_chunk(&l2_dir, &cold_slug, 6, 1000);
    let rep = evictor.record_insert_and_maybe_evict(&cold_slug, 6, 1000, None);
    assert_eq!(rep.chunks_evicted, 2);
    assert_eq!(rep.bytes_evicted, 2000);
    assert_eq!(rep.remaining_bytes, 7000);

    assert!(p0.exists(), "pinned chunk 0 must not be evicted");
    assert!(p1.exists(), "pinned chunk 1 must not be evicted");
    assert!(
        cold_paths[0].exists(),
        "cache-hit promoted cold chunk 0 must survive"
    );
    assert!(!cold_paths[1].exists(), "LRU cold chunk 1 must be evicted");
    assert!(!cold_paths[2].exists(), "LRU cold chunk 2 must be evicted");
    assert!(cp6.exists(), "newly fetched chunk 6 must survive");

    // Unpin layer (simulating cleanup_rootfs) and push past high watermark again:
    // now p0 and p1 are the oldest unpinned chunks in the entire cache and must be evicted first.
    drop(guard);
    assert_eq!(evictor.layer_refcount(pinned_layer), 0);

    let _cp7 = write_fake_chunk(&l2_dir, &cold_slug, 7, 1000);
    assert_eq!(
        evictor
            .record_insert_and_maybe_evict(&cold_slug, 7, 1000, None)
            .chunks_evicted,
        0,
        "8,000 bytes is between 70% and 85% hysteresis band; must not evict yet"
    );
    let _cp8 = write_fake_chunk(&l2_dir, &cold_slug, 8, 1000);
    let rep2 = evictor.record_insert_and_maybe_evict(&cold_slug, 8, 1000, None);
    assert_eq!(rep2.chunks_evicted, 2);
    assert!(!p0.exists(), "unpinned chunk 0 must now be evicted");
    assert!(!p1.exists(), "unpinned chunk 1 must now be evicted");

    let det = metrics.snapshot_detailed();
    assert_eq!(det.l2_chunks_evicted, 4);
    assert_eq!(det.l2_bytes_evicted, 4000);
}

#[test]
fn statvfs_watermark_probe_triggers_eviction_from_85_down_to_70_pct() {
    let tmp = tempfile::tempdir().unwrap();
    let l2_dir = tmp.path().join("l2");
    fs::create_dir_all(l2_dir.join("chunks")).unwrap();

    // Simulate a 10,000-byte disk where non-L2 base usage is 5,000 bytes and L2 chunks add on top.
    let simulated_used = Arc::new(AtomicU64::new(5000));
    let sim_ref = Arc::clone(&simulated_used);
    let probe: DiskSpaceProbe = Arc::new(move |dir: &Path| {
        let mut l2_sum = 0u64;
        if let Ok(rd) = fs::read_dir(dir) {
            for b in rd.flatten() {
                if let Ok(files) = fs::read_dir(b.path()) {
                    for f in files.flatten() {
                        l2_sum += f.metadata().map(|m| m.len()).unwrap_or(0);
                    }
                }
            }
        }
        let total = 10_000u64;
        let used = (sim_ref.load(Ordering::Relaxed) + l2_sum).min(total);
        let avail = total - used;
        Some(FilesystemUsage {
            total_bytes: total,
            available_bytes: avail,
            used_bytes: used,
            used_pct: (used as f64) * 100.0 / (total as f64),
        })
    });

    let cfg = L2WatermarkConfig::new()
        .with_max_l2_bytes(None)
        .with_watermarks(85, 70)
        .with_statvfs_watermark(true)
        .with_disk_probe(probe);

    let metrics = Arc::new(StorageMetrics::new());
    let evictor = L2ChunkEvictor::new(&l2_dir, cfg, metrics);
    let slug = safe_layer_slug("blob:fs-test");

    // Add 3 chunks of 1,000 bytes -> used = 5,000 + 3,000 = 8,000 (80% < 85%).
    for i in 0..3u32 {
        write_fake_chunk(&l2_dir, &slug, i, 1000);
        assert_eq!(
            evictor
                .record_insert_and_maybe_evict(&slug, i, 1000, None)
                .chunks_evicted,
            0
        );
    }

    // 4th chunk -> used = 5,000 + 4,000 = 9,000 (90% >= 85% high watermark).
    // Must evict 2 oldest chunks (0 and 1) so used drops to 5,000 + 2,000 = 7,000 (70% <= 70%).
    write_fake_chunk(&l2_dir, &slug, 3, 1000);
    let rep = evictor.record_insert_and_maybe_evict(&slug, 3, 1000, None);
    assert_eq!(rep.chunks_evicted, 2);
    assert_eq!(rep.remaining_bytes, 2000);

    // Also verify real `sample_filesystem_usage_statvfs` works on `/tmp`.
    let real_stat = sample_filesystem_usage_statvfs(tmp.path()).expect("statvfs must succeed");
    assert!(real_stat.total_bytes > 0);
    assert!((0.0..=100.0).contains(&real_stat.used_pct));
}

#[test]
fn startup_scan_recovers_existing_chunks_on_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let l2_dir = tmp.path().join("l2");
    let slug = safe_layer_slug("blob:restart-test");
    write_fake_chunk(&l2_dir, &slug, 0, 4096);
    write_fake_chunk(&l2_dir, &slug, 1, 8192);
    // Hidden temp file must be ignored by startup scan.
    fs::write(
        l2_dir
            .join("chunks")
            .join(&slug)
            .join(".chunk_000002.abc.tmp"),
        vec![0u8; 4096],
    )
    .unwrap();

    let evictor = L2ChunkEvictor::new(
        &l2_dir,
        L2WatermarkConfig::default().with_statvfs_watermark(false),
        Arc::new(StorageMetrics::new()),
    );
    let snap = evictor.snapshot();
    assert_eq!(snap.cached_chunks, 2);
    assert_eq!(snap.cached_bytes, 4096 + 8192);
}
