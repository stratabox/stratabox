//! Bench 1: On-demand 256 KiB chunked layer loading vs. eager full pull.

use super::{populate_synthetic_files, Bench1Metrics};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_proto::traits::{RootfsSpec, StorageProvider};
use stratabox_storage::{
    ChunkedBackingStore, EagerTarGzBaseline, LinuxStorageProvider, StorageConfig,
};

pub(crate) async fn run_bench1_ondemand(work_dir: &Path) -> Result<Bench1Metrics> {
    fs::create_dir_all(work_dir)?;
    let num_images = 4usize;
    let sandboxes_per_image = 4usize;
    let sandboxes_total = num_images * sandboxes_per_image;
    let files_per_image = 128usize;
    let touched_files_count = 10usize;

    let src_root = work_dir.join("sources");
    let remote_3fs = work_dir.join("remote_3fs");
    let remote_archives = work_dir.join("remote_archives");
    fs::create_dir_all(&src_root)?;

    let baseline = EagerTarGzBaseline::new(&remote_archives)
        .map_err(|e| anyhow::anyhow!("init EagerTarGzBaseline: {e}"))?;
    let setup_bs = ChunkedBackingStore::new(&remote_3fs, work_dir.join("setup_l2"))
        .map_err(|e| anyhow::anyhow!("init setup ChunkedBackingStore: {e}"))?;

    let mut image_ids = Vec::with_capacity(num_images);
    for img_idx in 0..num_images {
        let img_id = format!("base/eval-env-{img_idx:02}:v1");
        let img_dir = src_root.join(format!("img_{img_idx:02}"));
        populate_synthetic_files(
            &img_dir.join("opt/env"),
            files_per_image,
            ON_DEMAND_CHUNK_BYTES,
            img_idx as u64 + 100,
        )?;
        baseline
            .publish_tar_gz(&img_id, &img_dir)
            .map_err(|e| anyhow::anyhow!("publish_tar_gz: {e}"))?;
        setup_bs
            .publish_layer(&img_id, LayerKind::Base, &img_dir)
            .map_err(|e| anyhow::anyhow!("publish_layer: {e}"))?;
        image_ids.push(img_id);
    }
    setup_bs.cleanup_temp_ext4_cache();
    let _ = fs::remove_dir_all(&src_root);
    let _ = fs::remove_dir_all(work_dir.join("setup_l2"));

    let touched_paths: Vec<String> = (0..touched_files_count)
        .map(|i| format!("/opt/env/pkg_{:04}/mod_{:04}.bin", (i * 7) % 16, i * 9))
        .collect();
    let stat_probe_paths: Vec<String> = (0..32)
        .map(|i| format!("/opt/env/pkg_{:04}/mod_{:04}.bin", i % 16, i * 3))
        .collect();

    let eager_dir = work_dir.join("eager_run");
    fs::create_dir_all(&eager_dir)?;
    let t_eager = Instant::now();
    let mut eager_handles = Vec::with_capacity(num_images);
    for (idx, img_id) in image_ids.iter().cloned().enumerate() {
        let remote_arch = remote_archives.clone();
        let node_cache = eager_dir.join(format!("cache_{idx}"));
        let sbx_dirs: Vec<PathBuf> = (0..sandboxes_per_image)
            .map(|s| eager_dir.join(format!("sbx_{idx}_{s}")))
            .collect();
        let touched = touched_paths.clone();
        let stats_p = stat_probe_paths.clone();
        eager_handles.push(tokio::task::spawn_blocking(
            move || -> Result<(u64, u64)> {
                let b =
                    EagerTarGzBaseline::new(&remote_arch).map_err(|e| anyhow::anyhow!("{e}"))?;
                let rep = b
                    .pull_and_extract_to_sandboxes(&img_id, &node_cache, &sbx_dirs, true)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                for sbx in &sbx_dirs {
                    for sp in &stats_p {
                        let meta = fs::metadata(sbx.join(sp.trim_start_matches('/')))?;
                        assert_eq!(meta.len(), ON_DEMAND_CHUNK_BYTES as u64);
                    }
                    for tp in &touched {
                        let data = fs::read(sbx.join(tp.trim_start_matches('/')))?;
                        assert_eq!(data.len(), ON_DEMAND_CHUNK_BYTES);
                    }
                }
                Ok((rep.remote_bytes_read, rep.local_bytes_written))
            },
        ));
    }
    let mut eager_remote_bytes = 0u64;
    let mut eager_local_writes = 0u64;
    for h in eager_handles {
        let (r, w) = h.await??;
        eager_remote_bytes += r;
        eager_local_writes += w;
    }
    let eager_cold_ms = t_eager.elapsed().as_millis() as u64;
    let _ = fs::remove_dir_all(&eager_dir);

    let l2_dir = work_dir.join("node_l2_cache");
    let od_storage_root = work_dir.join("od_cold_storage");
    let bs_cold = Arc::new(
        ChunkedBackingStore::new(&remote_3fs, &l2_dir).map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    bs_cold.metrics().reset();

    for img_id in &image_ids {
        for sp in &stat_probe_paths {
            let entry = bs_cold
                .stat_entry(img_id, sp)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .context("expected file in manifest")?;
            assert_eq!(entry.size_bytes, ON_DEMAND_CHUNK_BYTES as u64);
        }
    }
    let stat_only_remote_chunks = bs_cold.stats().chunks_fetched;
    assert_eq!(
        stat_only_remote_chunks, 0,
        "metadata stat_entry must fetch 0 remote data chunks"
    );

    bs_cold.drop_in_memory_caches();
    let _ = fs::remove_dir_all(&l2_dir);
    let bs_cold = Arc::new(
        ChunkedBackingStore::new(&remote_3fs, &l2_dir).map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    let provider_cold = LinuxStorageProvider::with_config(
        StorageConfig::new(&od_storage_root),
        Some(Arc::clone(&bs_cold)),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let t_od_cold = Instant::now();
    run_ondemand_burst(
        &provider_cold,
        &image_ids,
        sandboxes_per_image,
        &stat_probe_paths,
        &touched_paths,
    )
    .await?;
    let ondemand_cold_ms = t_od_cold.elapsed().as_millis() as u64;
    let cold_stats = provider_cold.storage_stats();
    drop(provider_cold);
    bs_cold.cleanup_temp_ext4_cache();
    let _ = fs::remove_dir_all(&od_storage_root);

    let od_warm_storage_root = work_dir.join("od_warm_storage");
    let bs_warm = Arc::new(
        ChunkedBackingStore::new(&remote_3fs, &l2_dir).map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    bs_warm.metrics().reset();
    let provider_warm = LinuxStorageProvider::with_config(
        StorageConfig::new(&od_warm_storage_root),
        Some(Arc::clone(&bs_warm)),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let t_od_warm = Instant::now();
    run_ondemand_burst(
        &provider_warm,
        &image_ids,
        sandboxes_per_image,
        &stat_probe_paths,
        &touched_paths,
    )
    .await?;
    let ondemand_warm_l2_ms = t_od_warm.elapsed().as_millis() as u64;
    let warm_stats = provider_warm.storage_stats();
    drop(provider_warm);
    bs_warm.cleanup_temp_ext4_cache();
    let _ = fs::remove_dir_all(&od_warm_storage_root);

    let mb = 1024.0 * 1024.0;
    let image_logical_mb_each = (files_per_image * ON_DEMAND_CHUNK_BYTES) as f64 / mb;
    let corpus_logical_mb_total = image_logical_mb_each * (num_images as f64);
    let working_set_pct = (touched_files_count as f64 / files_per_image as f64) * 100.0;

    let eager_remote_mb = eager_remote_bytes as f64 / mb;
    let eager_local_write_mb = eager_local_writes as f64 / mb;
    let ondemand_remote_mb = cold_stats.bytes_fetched_remote as f64 / mb;
    let ondemand_local_write_mb = cold_stats.bytes_written_local as f64 / mb;

    let cold_speedup_x = eager_cold_ms as f64 / (ondemand_cold_ms.max(1) as f64);
    let warm_speedup_x = eager_cold_ms as f64 / (ondemand_warm_l2_ms.max(1) as f64);
    let remote_transfer_reduction_pct =
        (1.0 - (ondemand_remote_mb / eager_remote_mb.max(0.001))) * 100.0;
    let local_write_reduction_pct =
        (1.0 - (ondemand_local_write_mb / eager_local_write_mb.max(0.001))) * 100.0;

    Ok(Bench1Metrics {
        num_images,
        sandboxes_total,
        image_logical_mb_each,
        corpus_logical_mb_total,
        working_set_pct,
        stat_only_remote_chunks,
        eager_cold_ms,
        eager_remote_mb,
        eager_local_write_mb,
        ondemand_cold_ms,
        ondemand_remote_mb,
        ondemand_local_write_mb,
        ondemand_chunks_fetched: cold_stats.chunks_fetched,
        ondemand_l2_hits: cold_stats.cache_hits,
        ondemand_warm_l2_ms,
        ondemand_warm_remote_chunks: warm_stats.chunks_fetched,
        ondemand_warm_l2_hits: warm_stats.cache_hits,
        cold_speedup_x,
        warm_speedup_x,
        remote_transfer_reduction_pct,
        local_write_reduction_pct,
    })
}

async fn run_ondemand_burst(
    provider: &LinuxStorageProvider,
    image_ids: &[String],
    sandboxes_per_image: usize,
    stat_paths: &[String],
    touched_paths: &[String],
) -> Result<()> {
    let mut tasks = Vec::with_capacity(image_ids.len() * sandboxes_per_image);
    for img_id in image_ids {
        for _ in 0..sandboxes_per_image {
            let prov = provider.clone();
            let lid = img_id.clone();
            let sp_list = stat_paths.to_vec();
            let tp_list = touched_paths.to_vec();
            tasks.push(tokio::spawn(async move {
                let sbx_id = SandboxId::generate("edge01", BackendKind::Container)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let rootfs = prov
                    .prepare_rootfs(&RootfsSpec {
                        sandbox_id: sbx_id.clone(),
                        backend: BackendKind::Container,
                        base_layer: Some(lid),
                        workspace_layers: Vec::new(),
                        toolkit_layers: Vec::new(),
                        scratch_quota_mb: None,
                        enable_docker_disk: false,
                    })
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;

                let merged = rootfs.merged_dir.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    for sp in &sp_list {
                        let m = fs::metadata(merged.join(sp.trim_start_matches('/')))?;
                        assert_eq!(m.len(), ON_DEMAND_CHUNK_BYTES as u64);
                    }
                    for tp in &tp_list {
                        let bytes = fs::read(merged.join(tp.trim_start_matches('/')))?;
                        assert_eq!(bytes.len(), ON_DEMAND_CHUNK_BYTES);
                    }
                    Ok(())
                })
                .await??;

                prov.cleanup_rootfs(&sbx_id, &rootfs)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok::<(), anyhow::Error>(())
            }));
        }
    }
    for t in tasks {
        t.await??;
    }
    Ok(())
}
