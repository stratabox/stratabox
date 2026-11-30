//! Sparse 256 KiB chunk exporter (`SEEK_DATA`/`SEEK_HOLE`) and atomic background sparse-file
//! materializer preserving 4 KiB holes inside partially populated chunks.

use super::super::server::is_all_zero;
use super::super::sparse::SparseExtentMap;
use crate::common::proc_fs::sibling_temp_path;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    SnapshotChunkEntry, SnapshotDiskChunkManifest, SnapshotSparseExtent,
};
use stratabox_proto::traits::RemoteChunkFetcher;

/// Export a sparse memory or disk file into compacted non-zero 256 KiB chunks in `dst_blob`.
///
/// Returns `(logical_bytes, blob_bytes, sparse_extents, chunk_entries)`.
pub fn export_sparse_file_to_blob(
    src_path: &Path,
    dst_blob: &Path,
    chunk_size: usize,
) -> ApiResult<(
    u64,
    u64,
    Vec<SnapshotSparseExtent>,
    Vec<SnapshotChunkEntry>,
)> {
    let chunk_size = chunk_size.max(4096);
    let src_file = File::open(src_path).map_err(|e| {
        ApiError::internal(format!(
            "failed opening {} for chunk export: {e}",
            src_path.display()
        ))
    })?;
    let logical_bytes = src_file
        .metadata()
        .map_err(|e| ApiError::internal(e.to_string()))?
        .len();
    let extent_map =
        SparseExtentMap::from_file(src_path).map_err(|e| ApiError::internal(e.to_string()))?;
    let extents: Vec<SnapshotSparseExtent> = extent_map
        .extents()
        .iter()
        .map(|e| SnapshotSparseExtent {
            start: e.start,
            end: e.end,
        })
        .collect();

    if let Some(parent) = dst_blob.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| ApiError::internal(e.to_string()))?;
        }
    }

    let tmp_blob = sibling_temp_path(dst_blob, "blob");
    let mut out_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_blob)
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut chunks = Vec::new();
    let mut buf = vec![0u8; chunk_size];
    let mut blob_offset = 0u64;
    let mut cur_off = 0u64;

    let write_res: ApiResult<()> = (|| {
        while cur_off < logical_bytes {
            // Jump straight to the next non-hole extent so multi-GiB sparse holes cost O(1).
            let Some(next_data) = extent_map.next_extent_start_at_or_after(cur_off) else {
                break;
            };
            let chunk_index = next_data / (chunk_size as u64);
            let logical_offset = chunk_index * (chunk_size as u64);
            let want = ((logical_bytes - logical_offset) as usize).min(chunk_size);
            let slice = &mut buf[..want];
            slice.fill(0);

            let mut done = 0usize;
            while done < want {
                let n = src_file
                    .read_at(&mut slice[done..], logical_offset + done as u64)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if n == 0 {
                    break;
                }
                done += n;
            }

            if !is_all_zero(slice) {
                let sha256 = sha256_hex(slice);
                out_file
                    .write_all(slice)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                chunks.push(SnapshotChunkEntry {
                    chunk_index,
                    logical_offset,
                    blob_offset,
                    len: want as u32,
                    sha256,
                });
                blob_offset = blob_offset.saturating_add(want as u64);
            }

            cur_off = logical_offset.saturating_add(chunk_size as u64);
        }
        out_file
            .sync_all()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(())
    })();

    drop(out_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_blob);
        return Err(e);
    }
    fs::rename(&tmp_blob, dst_blob).map_err(|e| {
        let _ = fs::remove_file(&tmp_blob);
        ApiError::internal(e.to_string())
    })?;

    Ok((logical_bytes, blob_offset, extents, chunks))
}

/// Export an optional auxiliary disk (`rwdisk.ext4` / `dockerdisk.ext4`) into `artifact_name`.
pub fn export_disk_to_chunk_manifest(
    src_disk: &Path,
    export_dir: &Path,
    artifact_name: &str,
) -> ApiResult<SnapshotDiskChunkManifest> {
    let dst_blob = export_dir.join(artifact_name);
    let (logical_bytes, blob_bytes, extents, chunks) =
        export_sparse_file_to_blob(src_disk, &dst_blob, ON_DEMAND_CHUNK_BYTES)?;
    Ok(SnapshotDiskChunkManifest {
        artifact_name: artifact_name.to_string(),
        logical_bytes,
        blob_bytes,
        extents,
        chunks,
    })
}

/// Stream 256 KiB chunks from `fetcher` and atomically reconstruct a sparse file at `dst_path`,
/// preserving 4 KiB holes inside partially populated 256 KiB chunks.
#[allow(clippy::too_many_arguments)]
pub async fn materialize_sparse_file_from_chunks(
    snapshot_id: &str,
    artifact: &str,
    logical_bytes: u64,
    chunks: &[SnapshotChunkEntry],
    file_mode: u32,
    verify_sha256: bool,
    fetcher: Arc<dyn RemoteChunkFetcher>,
    dst_path: &Path,
) -> ApiResult<()> {
    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
    }

    let tmp_path = sibling_temp_path(dst_path, "mat");
    let tmp_init = tmp_path.clone();
    let dst_file = tokio::task::spawn_blocking(move || -> ApiResult<File> {
        let f = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_init)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        f.set_len(logical_bytes)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(f)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    let dst_file = Arc::new(dst_file);

    let res: ApiResult<()> = async {
        for chunk in chunks {
            let data = fetcher
                .fetch_range(
                    snapshot_id,
                    artifact,
                    chunk.blob_offset,
                    u64::from(chunk.len),
                )
                .await?;
            if data.len() != chunk.len as usize {
                return Err(ApiError::internal(format!(
                    "short remote chunk read for '{snapshot_id}'/{artifact} chunk {}: expected {}, got {}",
                    chunk.chunk_index,
                    chunk.len,
                    data.len()
                )));
            }
            if verify_sha256 {
                let got_sha = sha256_hex(&data);
                if got_sha != chunk.sha256 {
                    return Err(ApiError::internal(format!(
                        "SHA-256 mismatch on '{snapshot_id}'/{artifact} chunk {}: expected {}, got {got_sha}",
                        chunk.chunk_index, chunk.sha256
                    )));
                }
            }

            let f_clone = Arc::clone(&dst_file);
            let base_off = chunk.logical_offset;
            tokio::task::spawn_blocking(move || -> ApiResult<()> {
                write_sparse_4k_subpages(&f_clone, base_off, &data)
                    .map_err(|e| ApiError::internal(e.to_string()))
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??;
        }

        let f_sync = Arc::clone(&dst_file);
        let tmp_fin = tmp_path.clone();
        let dst_fin = dst_path.to_path_buf();
        tokio::task::spawn_blocking(move || -> ApiResult<()> {
            f_sync
                .sync_all()
                .map_err(|e| ApiError::internal(e.to_string()))?;
            let _ = fs::set_permissions(&tmp_fin, fs::Permissions::from_mode(file_mode));
            fs::rename(&tmp_fin, &dst_fin).map_err(|e| ApiError::internal(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
        Ok(())
    }
    .await;

    drop(dst_file);
    if res.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
    res
}

fn write_sparse_4k_subpages(file: &File, base_off: u64, data: &[u8]) -> io::Result<()> {
    const SUBPAGE: usize = 4096;
    let mut i = 0usize;
    while i < data.len() {
        let end = (i + SUBPAGE).min(data.len());
        if !is_all_zero(&data[i..end]) {
            // Coalesce contiguous non-zero 4 KiB pages into a single `write_all_at`.
            let run_start = i;
            let mut run_end = end;
            while run_end < data.len() {
                let next_end = (run_end + SUBPAGE).min(data.len());
                if is_all_zero(&data[run_end..next_end]) {
                    break;
                }
                run_end = next_end;
            }
            file.write_all_at(&data[run_start..run_end], base_off + run_start as u64)?;
            i = run_end;
        } else {
            i = end;
        }
    }
    Ok(())
}
