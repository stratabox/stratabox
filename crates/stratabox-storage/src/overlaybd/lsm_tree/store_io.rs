//! Remote and L2 metadata prefetch, ZFile blob publication, and raw-disk-to-OverlayBD import.

use super::{LsmBlockIndex, LsmExtentEntry, OverlayBdLayerMeta, OVERLAYBD_BLOCK_SIZE};
use crate::backing::{BackingStoreCore, ChunkedBackingStore, ChunkedBlobManifest};
use crate::fs_util::{safe_layer_slug, with_keyed_lock};
use crate::overlaybd::zfile::ZFileBuilder;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

pub(crate) fn publish_zfile_blob_to_core(
    core: &Arc<BackingStoreCore>,
    zfile_blob_id: &str,
    zfile_bytes: &[u8],
    seed_local_l2: bool,
) -> ApiResult<ChunkedBlobManifest> {
    let blob_slug = safe_layer_slug(zfile_blob_id);
    let chunks: Vec<Vec<u8>> = if zfile_bytes.is_empty() {
        Vec::new()
    } else {
        zfile_bytes
            .chunks(ON_DEMAND_CHUNK_BYTES)
            .map(|s| s.to_vec())
            .collect()
    };

    if seed_local_l2 {
        let l2_dir = core.local_l2_dir.join("chunks").join(&blob_slug);
        fs::create_dir_all(&l2_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", l2_dir.display())))?;
        for (idx, slice) in chunks.iter().enumerate() {
            let fname = format!("chunk_{idx:06}.bin");
            let tmp = l2_dir.join(format!(".{fname}.{}.tmp", Uuid::new_v4().simple()));
            fs::write(&tmp, slice)
                .map_err(|e| ApiError::internal(format!("write L2 ZFile chunk: {e}")))?;
            fs::rename(&tmp, l2_dir.join(&fname))
                .map_err(|e| ApiError::internal(format!("rename L2 ZFile chunk: {e}")))?;
            core.evictor.record_insert_and_maybe_evict(
                &blob_slug,
                idx as u32,
                slice.len() as u64,
                None,
            );
        }
    }

    let manifest = core
        .remote
        .publish_blob_chunks(&blob_slug, zfile_blob_id, &chunks)?;
    core.blob_sizes
        .insert(zfile_blob_id.to_string(), manifest.total_bytes);
    core.blob_manifests
        .insert(zfile_blob_id.to_string(), manifest.clone());
    Ok(manifest)
}

pub(crate) fn persist_overlaybd_layer_to_core(
    core: &BackingStoreCore,
    meta: &OverlayBdLayerMeta,
    toc_bytes: &[u8],
) -> ApiResult<()> {
    let slug = safe_layer_slug(&meta.layer_id);
    let meta_json = serde_json::to_vec_pretty(meta)
        .map_err(|e| ApiError::internal(format!("serialize OverlayBdLayerMeta: {e}")))?;

    // Upload TOC before `layer_meta.json` so readers discovering `layer_meta.json` always find TOC present.
    core.remote
        .put_object(&format!("overlaybd_layers/{slug}/zfile_toc.bin"), toc_bytes)?;
    core.remote.put_object(
        &format!("overlaybd_layers/{slug}/layer_meta.json"),
        &meta_json,
    )?;

    let local_dir = core.local_l2_dir.join("overlaybd_layers").join(&slug);
    fs::create_dir_all(&local_dir)
        .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", local_dir.display())))?;
    write_atomic(&local_dir, "zfile_toc.bin", toc_bytes)?;
    write_atomic(&local_dir, "layer_meta.json", &meta_json)?;
    Ok(())
}

pub(crate) fn has_overlaybd_layer_in_core(core: &BackingStoreCore, layer_id: &str) -> bool {
    let slug = safe_layer_slug(layer_id);
    let local_dir = core.local_l2_dir.join("overlaybd_layers").join(&slug);
    if local_dir.join("layer_meta.json").exists() && local_dir.join("zfile_toc.bin").exists() {
        return true;
    }
    core.remote
        .head_object(&format!("overlaybd_layers/{slug}/layer_meta.json"))
        .ok()
        .flatten()
        .is_some()
}

pub(crate) fn prefetch_overlaybd_layer_from_core(
    core: &BackingStoreCore,
    layer_id: &str,
) -> ApiResult<(OverlayBdLayerMeta, Vec<u8>)> {
    let lock_key = format!("obd_layer_meta:{layer_id}");
    with_keyed_lock(&core.layer_locks, lock_key, || {
        let slug = safe_layer_slug(layer_id);
        let local_dir = core.local_l2_dir.join("overlaybd_layers").join(&slug);
        let local_meta = local_dir.join("layer_meta.json");
        let local_toc = local_dir.join("zfile_toc.bin");

        if local_meta.exists() && local_toc.exists() {
            let meta_bytes =
                fs::read(&local_meta).map_err(|e| ApiError::internal(e.to_string()))?;
            let toc_bytes = fs::read(&local_toc).map_err(|e| ApiError::internal(e.to_string()))?;
            let parsed: OverlayBdLayerMeta = serde_json::from_slice(&meta_bytes).map_err(|e| {
                ApiError::internal(format!("invalid local OverlayBdLayerMeta: {e}"))
            })?;
            core.blob_sizes
                .insert(parsed.zfile_blob_id.clone(), parsed.zfile_physical_bytes);
            core.metrics.record_l2_cache_hit(1);
            return Ok((parsed, toc_bytes));
        }

        let remote_meta_key = format!("overlaybd_layers/{slug}/layer_meta.json");
        let remote_toc_key = format!("overlaybd_layers/{slug}/zfile_toc.bin");
        let meta_bytes = core.remote.get_object(&remote_meta_key).map_err(|e| {
            ApiError::not_found(format!(
                "OverlayBD layer {layer_id:?} not found at {remote_meta_key}: {e}"
            ))
        })?;
        let toc_bytes = core.remote.get_object(&remote_toc_key).map_err(|e| {
            ApiError::not_found(format!(
                "OverlayBD ZFile TOC for {layer_id:?} not found at {remote_toc_key}: {e}"
            ))
        })?;
        let parsed: OverlayBdLayerMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| ApiError::internal(format!("invalid remote OverlayBdLayerMeta: {e}")))?;

        if fs::create_dir_all(&local_dir).is_ok() {
            let _ = write_atomic(&local_dir, "zfile_toc.bin", &toc_bytes);
            let _ = write_atomic(&local_dir, "layer_meta.json", &meta_bytes);
        }
        core.blob_sizes
            .insert(parsed.zfile_blob_id.clone(), parsed.zfile_physical_bytes);
        core.metrics
            .record_metadata_prefetch((meta_bytes.len() + toc_bytes.len()) as u64);
        Ok((parsed, toc_bytes))
    })
}

/// Returns `true` if `layer_id` is stored as an OverlayBD layer in local L2 or remote storage.
pub fn has_overlaybd_layer_in_store(store: &ChunkedBackingStore, layer_id: &str) -> bool {
    has_overlaybd_layer_in_core(store.core(), layer_id)
}

/// Prefetch compact [`OverlayBdLayerMeta`] without fetching any 256 KiB data chunks.
pub fn load_overlaybd_layer_from_store(
    store: &ChunkedBackingStore,
    layer_id: &str,
) -> ApiResult<OverlayBdLayerMeta> {
    let (meta, _) = prefetch_overlaybd_layer_from_core(store.core(), layer_id)?;
    Ok(meta)
}

/// Convert a raw 4 KiB-aligned disk image into a sparse `ZFile` + [`LsmBlockIndex`] base layer
/// in `store` (eliding zero-filled 4 KiB blocks so sparse `ext4` images remain compact).
pub fn import_raw_disk_to_overlaybd_store(
    store: &ChunkedBackingStore,
    layer_id: &str,
    raw_image_path: &Path,
) -> ApiResult<OverlayBdLayerMeta> {
    import_raw_disk_to_overlaybd_core(store.core(), layer_id, raw_image_path, false)
}

pub(crate) fn import_raw_disk_to_overlaybd_core(
    core: &Arc<BackingStoreCore>,
    layer_id: &str,
    raw_image_path: &Path,
    seed_local_l2: bool,
) -> ApiResult<OverlayBdLayerMeta> {
    let mut file = File::open(raw_image_path).map_err(|e| {
        ApiError::not_found(format!(
            "open raw disk image {}: {e}",
            raw_image_path.display()
        ))
    })?;
    let raw_len = file
        .metadata()
        .map_err(|e| ApiError::internal(e.to_string()))?
        .len();
    if raw_len == 0 {
        return Err(ApiError::invalid_argument(
            "raw disk image for OverlayBD import must not be empty",
        ));
    }
    let virtual_size_bytes = raw_len.div_ceil(OVERLAYBD_BLOCK_SIZE) * OVERLAYBD_BLOCK_SIZE;

    let mut zbuilder = ZFileBuilder::new();
    let mut extents: Vec<LsmExtentEntry> = Vec::new();
    let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
    let mut cur_lba = 0u64;
    let mut zfile_offset = 0u64;

    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = file.read(&mut buf[filled..]).map_err(|e| {
                ApiError::internal(format!("read {}: {e}", raw_image_path.display()))
            })?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let aligned =
            filled.div_ceil(OVERLAYBD_BLOCK_SIZE as usize) * (OVERLAYBD_BLOCK_SIZE as usize);
        if aligned > filled {
            buf[filled..aligned].fill(0);
        }

        let (blocks, _) = buf[..aligned].as_chunks::<{ OVERLAYBD_BLOCK_SIZE as usize }>();
        for blk in blocks {
            if !blk.iter().all(|&b| b == 0) {
                zbuilder.append(blk)?;
                extents.push(LsmExtentEntry::data(cur_lba, 1, zfile_offset));
                zfile_offset += OVERLAYBD_BLOCK_SIZE;
            }
            cur_lba += 1;
        }
    }

    let (zfile_bytes, zhdr, _) = zbuilder.finish_to_vec()?;
    let toc_bytes = zfile_bytes[..zhdr.data_offset as usize].to_vec();
    let zfile_blob_id = format!("obd_zfile:{layer_id}");
    publish_zfile_blob_to_core(core, &zfile_blob_id, &zfile_bytes, seed_local_l2)?;

    let lsm_index = LsmBlockIndex::new(virtual_size_bytes, extents)?;
    let meta = OverlayBdLayerMeta {
        layer_id: layer_id.to_string(),
        parent_layers: Vec::new(),
        zfile_blob_id,
        virtual_size_bytes,
        zfile_logical_bytes: zhdr.logical_size_bytes,
        zfile_physical_bytes: zhdr.physical_size_bytes,
        zfile_sha256: zhdr.sha256,
        lsm_index,
    };
    persist_overlaybd_layer_to_core(core, &meta, &toc_bytes)?;
    Ok(meta)
}

fn write_atomic(dir: &Path, filename: &str, data: &[u8]) -> ApiResult<()> {
    let tmp = dir.join(format!(".{filename}.tmp.{}", Uuid::new_v4().simple()));
    fs::write(&tmp, data)
        .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp.display())))?;
    fs::rename(&tmp, dir.join(filename)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::internal(format!("rename {filename}: {e}"))
    })
}
