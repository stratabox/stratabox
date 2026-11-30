//! Streaming 4 KiB block indexer and multi-device EROFS `--blobdev` file-span mapper.
//!
//! Avoids loading multi-GiB `tmp_data.blob` or large source files into memory whole (`fs::read`),
//! streaming both blob indexing and source-file verification through fixed 256 KiB buffers.

use super::core::{read_full_or_eof, FileChunkSpan, LayerEntryMeta};
use crate::fs_util::sanitize_relative_path;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};

pub(super) type Block4kIndex = HashMap<[u8; 32], Vec<u64>>;

/// Stream `blob_path` in 256 KiB buffers and index the SHA-256 of every 4096-byte aligned block.
pub(super) fn index_4k_blocks_file(blob_path: &Path) -> ApiResult<(u64, Block4kIndex)> {
    let mut file = File::open(blob_path).map_err(|e| {
        ApiError::internal(format!(
            "open blob for 4K indexing {}: {e}",
            blob_path.display()
        ))
    })?;
    let total_len = file
        .metadata()
        .map_err(|e| ApiError::internal(e.to_string()))?
        .len();

    let mut map: HashMap<[u8; 32], Vec<u64>> = HashMap::new();
    let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
    let mut base_off = 0u64;

    loop {
        let n = read_full_or_eof(&mut file, &mut buf)?;
        if n < 4096 {
            break;
        }
        let mut off = 0usize;
        while off + 4096 <= n {
            let mut h = Sha256::new();
            h.update(&buf[off..off + 4096]);
            let digest: [u8; 32] = h.finalize().into();
            map.entry(digest).or_default().push(base_off + (off as u64));
            off += 4096;
        }
        if n < buf.len() {
            break;
        }
        base_off += n as u64;
    }

    Ok((total_len, map))
}

/// Build the compact per-entry metadata map for `source_dir`, streaming file slices in 256 KiB
/// chunks and verifying candidate spans via `pread` (`read_exact_at`) on `blob_path`.
pub(super) fn build_layer_entry_map(
    source_dir: &Path,
    blob_path: &Path,
    blob_len: u64,
    block_index: &HashMap<[u8; 32], Vec<u64>>,
) -> ApiResult<BTreeMap<String, LayerEntryMeta>> {
    let blob_file = File::open(blob_path).map_err(|e| {
        ApiError::internal(format!(
            "open blob for span verification {}: {e}",
            blob_path.display()
        ))
    })?;

    let mut entries = BTreeMap::new();
    let mut slice_buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
    let mut verify_buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];

    for entry in walkdir::WalkDir::new(source_dir).follow_links(false) {
        let ent = entry.map_err(|e| ApiError::internal(e.to_string()))?;
        let path = ent.path();
        let rel = path
            .strip_prefix(source_dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        let meta = fs::symlink_metadata(path)
            .map_err(|e| ApiError::internal(format!("lstat {}: {e}", path.display())))?;
        let ft = meta.file_type();

        let symlink_target = if ft.is_symlink() {
            Some(
                fs::read_link(path)
                    .map_err(|e| ApiError::internal(e.to_string()))?
                    .to_string_lossy()
                    .to_string(),
            )
        } else {
            None
        };

        let mut inline_bytes_hex = None;
        let mut spans = Vec::new();
        let file_len = meta.len();

        if ft.is_file() && file_len > 0 {
            let mut src_file = File::open(path)
                .map_err(|e| ApiError::internal(format!("open {}: {e}", path.display())))?;
            let mut file_off = 0u64;
            let mut all_mapped = true;

            while file_off < file_len {
                let want = ((file_len - file_off).min(ON_DEMAND_CHUNK_BYTES as u64)) as usize;
                let n = read_full_or_eof(&mut src_file, &mut slice_buf[..want])?;
                if n == 0 {
                    break;
                }

                let padded_len = n.div_ceil(4096) * 4096;
                if padded_len > n {
                    slice_buf[n..padded_len].fill(0);
                }

                let mut h = Sha256::new();
                h.update(&slice_buf[..4096]);
                let first_digest: [u8; 32] = h.finalize().into();

                let found_off = block_index.get(&first_digest).and_then(|cands| {
                    cands.iter().copied().find(|&cand| {
                        cand.saturating_add(padded_len as u64) <= blob_len
                            && blob_file
                                .read_exact_at(&mut verify_buf[..padded_len], cand)
                                .is_ok()
                            && verify_buf[..padded_len] == slice_buf[..padded_len]
                    })
                });

                if let Some(blob_off) = found_off {
                    spans.push(FileChunkSpan {
                        file_offset: file_off,
                        length: n as u64,
                        blob_offset: blob_off,
                        padded_length: padded_len as u64,
                    });
                } else {
                    all_mapped = false;
                    break;
                }
                file_off += n as u64;
            }

            if !all_mapped && file_len <= 8192 {
                spans.clear();
                let small_bytes = fs::read(path)
                    .map_err(|e| ApiError::internal(format!("read {}: {e}", path.display())))?;
                inline_bytes_hex = Some(hex::encode(&small_bytes));
            }
        }

        entries.insert(
            rel.clone(),
            LayerEntryMeta {
                rel_path: rel,
                is_dir: ft.is_dir(),
                is_file: ft.is_file(),
                is_symlink: ft.is_symlink(),
                symlink_target,
                size_bytes: if ft.is_file() { file_len } else { 0 },
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                inline_bytes_hex,
                spans,
            },
        );
    }

    Ok(entries)
}

pub(super) fn collect_needed_blob_chunks(
    entry: &LayerEntryMeta,
    req_start: u64,
    req_end: u64,
) -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    for span in &entry.spans {
        let s_start = span.file_offset;
        let s_end = span.file_offset + span.length;
        let ov_start = req_start.max(s_start);
        let ov_end = req_end.min(s_end);
        if ov_start >= ov_end {
            continue;
        }
        let rel_start = (ov_start - s_start) / 4096 * 4096;
        let rel_end = ((ov_end - s_start).div_ceil(4096) * 4096).min(span.padded_length);
        let b_start = span.blob_offset + rel_start;
        let b_end = span.blob_offset + rel_end;
        if b_start < b_end {
            let c0 = (b_start / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
            let c1 = ((b_end - 1) / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
            for c in c0..=c1 {
                set.insert(c);
            }
        }
    }
    set
}

pub(super) fn normalize_lookup_key(path: &str) -> ApiResult<String> {
    let rel = sanitize_relative_path(path)?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}
