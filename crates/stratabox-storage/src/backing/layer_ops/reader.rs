//! On-demand 256 KiB chunk hydration, sub-range file reads, and [`ChunkedBlobReader`].

use crate::backing::core::ChunkedBlobManifest;
use crate::backing::indexer::{collect_needed_blob_chunks, normalize_lookup_key};
use crate::backing::ChunkedBackingStore;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};

impl ChunkedBackingStore {
    /// Pre-warm the 256 KiB chunk(s) backing `path` (or byte sub-range) into node-local L2 cache.
    pub fn hydrate_file_range(
        &self,
        layer_id: &str,
        path: &str,
        offset: u64,
        len: Option<u64>,
    ) -> ApiResult<usize> {
        let prepared = self.prefetch_metadata(layer_id)?;
        let norm = normalize_lookup_key(path)?;
        let entry = prepared.manifest.entries.get(&norm).ok_or_else(|| {
            ApiError::not_found(format!("path {path:?} not found in layer {layer_id:?}"))
        })?;
        if !entry.is_file || entry.size_bytes == 0 || entry.inline_bytes_hex.is_some() {
            return Ok(0);
        }

        let req_end = len
            .map(|l| offset.saturating_add(l).min(entry.size_bytes))
            .unwrap_or(entry.size_bytes);
        if offset >= req_end {
            return Ok(0);
        }

        let needed_chunks = collect_needed_blob_chunks(entry, offset, req_end);
        for &chunk_idx in &needed_chunks {
            let _ = self
                .core
                .fetch_chunk(&prepared.manifest.blob_id, chunk_idx)?;
        }

        Ok(needed_chunks.len())
    }

    /// Pre-warm all 256 KiB chunks belonging to `path` into persistent node-local L2 cache.
    pub fn hydrate_file(&self, layer_id: &str, path: &str) -> ApiResult<usize> {
        self.hydrate_file_range(layer_id, path, 0, None)
    }

    /// Pre-warm all 256 KiB chunks of `layer_id` into persistent node-local L2 cache.
    pub fn hydrate_all(&self, layer_id: &str) -> ApiResult<usize> {
        let prepared = self.prefetch_metadata(layer_id)?;
        if prepared.manifest.blob_total_bytes == 0 {
            return Ok(0);
        }
        let num_chunks = prepared
            .manifest
            .blob_total_bytes
            .div_ceil(ON_DEMAND_CHUNK_BYTES as u64) as u32;
        for chunk_idx in 0..num_chunks {
            let _ = self
                .core
                .fetch_chunk(&prepared.manifest.blob_id, chunk_idx)?;
        }
        Ok(num_chunks as usize)
    }

    /// Read `[offset .. offset + len)` of `path` inside `layer_id`, fetching only the touched
    /// 256 KiB chunk(s) on demand into persistent node-local L2 cache.
    pub fn read_file_range(
        &self,
        layer_id: &str,
        path: &str,
        offset: u64,
        len: Option<usize>,
    ) -> ApiResult<Vec<u8>> {
        let prepared = self.prefetch_metadata(layer_id)?;
        let norm = normalize_lookup_key(path)?;
        let entry = prepared.manifest.entries.get(&norm).ok_or_else(|| {
            ApiError::not_found(format!("path {path:?} not found in layer {layer_id:?}"))
        })?;
        if !entry.is_file {
            return Err(ApiError::invalid_argument(format!(
                "path {path:?} in layer {layer_id:?} is not a regular file"
            )));
        }
        if offset >= entry.size_bytes {
            return Ok(Vec::new());
        }
        let target_end = len
            .map(|l| offset.saturating_add(l as u64).min(entry.size_bytes))
            .unwrap_or(entry.size_bytes);
        let want_len = (target_end - offset) as usize;

        if let Some(hex_inline) = &entry.inline_bytes_hex {
            let raw = hex::decode(hex_inline)
                .map_err(|e| ApiError::internal(format!("decode inline hex: {e}")))?;
            return Ok(raw[offset as usize..target_end as usize].to_vec());
        }

        let mut out = vec![0u8; want_len];
        for span in &entry.spans {
            let span_start = span.file_offset;
            let span_end = span.file_offset + span.length;
            let ov_start = offset.max(span_start);
            let ov_end = target_end.min(span_end);
            if ov_start >= ov_end {
                continue;
            }

            let rel_in_span = ov_start - span_start;
            let copy_len = ov_end - ov_start;
            let blob_read_start = span.blob_offset + rel_in_span;
            let blob_read_end = blob_read_start + copy_len;

            let first_chunk = (blob_read_start / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
            let last_chunk = ((blob_read_end - 1) / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;

            for chunk_idx in first_chunk..=last_chunk {
                let chunk_start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
                let chunk_end = (chunk_start + (ON_DEMAND_CHUNK_BYTES as u64))
                    .min(prepared.manifest.blob_total_bytes);
                let c_ov_start = blob_read_start.max(chunk_start);
                let c_ov_end = blob_read_end.min(chunk_end);
                if c_ov_start < c_ov_end {
                    let in_chunk_off = (c_ov_start - chunk_start) as usize;
                    let slice_len = (c_ov_end - c_ov_start) as usize;
                    let dst_off = (ov_start + (c_ov_start - blob_read_start) - offset) as usize;
                    self.core.read_chunk_subrange(
                        &prepared.manifest.blob_id,
                        chunk_idx,
                        in_chunk_off,
                        &mut out[dst_off..dst_off + slice_len],
                    )?;
                }
            }
        }

        Ok(out)
    }

    /// Read an entire file from `layer_id` on demand via the 256 KiB chunked L2 cache.
    pub fn read_file(&self, layer_id: &str, path: &str) -> ApiResult<Vec<u8>> {
        self.read_file_range(layer_id, path, 0, None)
    }

    /// Open a random-access 256 KiB chunked virtual block reader for `blob_id`.
    pub fn open_blob_reader(&self, blob_id: &str) -> ApiResult<ChunkedBlobReader> {
        let manifest = self.core.load_blob_manifest(blob_id)?;
        Ok(ChunkedBlobReader {
            store: self.clone(),
            manifest,
        })
    }
}

/// Random-access virtual block/file reader fetching 256 KiB chunks on demand.
pub struct ChunkedBlobReader {
    store: ChunkedBackingStore,
    manifest: ChunkedBlobManifest,
}

impl ChunkedBlobReader {
    pub fn total_bytes(&self) -> u64 {
        self.manifest.total_bytes
    }

    pub fn num_chunks(&self) -> usize {
        self.manifest.chunks.len()
    }

    /// Read bytes at `[offset .. offset + buf.len())`, fetching only intersecting 256 KiB chunks.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> ApiResult<usize> {
        if offset >= self.manifest.total_bytes || buf.is_empty() {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.manifest.total_bytes);
        let total_to_read = (end - offset) as usize;

        let first_chunk = (offset / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;
        let last_chunk = ((end - 1) / (ON_DEMAND_CHUNK_BYTES as u64)) as u32;

        let mut written = 0usize;
        for chunk_idx in first_chunk..=last_chunk {
            let chunk_start = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
            let chunk_end =
                (chunk_start + (ON_DEMAND_CHUNK_BYTES as u64)).min(self.manifest.total_bytes);
            let ov_start = offset.max(chunk_start);
            let ov_end = end.min(chunk_end);
            if ov_start < ov_end {
                let in_chunk_off = (ov_start - chunk_start) as usize;
                let slice_len = (ov_end - ov_start) as usize;
                let got = self.store.core.read_chunk_subrange(
                    &self.manifest.blob_id,
                    chunk_idx,
                    in_chunk_off,
                    &mut buf[written..written + slice_len],
                )?;
                written += got;
            }
        }

        debug_assert_eq!(written, total_to_read);
        Ok(written)
    }
}
