//! Random-access `ZFileReader` supporting local files, memory buffers, and 256 KiB coalesced
//! remote chunk fetching over `BackingStoreCore`.

use super::codec::{
    decode_toc_bytes, ZFileFrameEntry, ZFileHeader, ZFILE_FLAG_RAW, ZFILE_FLAG_ZERO,
    ZFILE_FLAG_ZSTD, ZFILE_HEADER_BYTES,
};
use crate::backing::{BackingStoreCore, ChunkedBackingStore};
use parking_lot::Mutex;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult};

const MAX_COALESCED_PHYS_READ: u64 = (ON_DEMAND_CHUNK_BYTES as u64) * 2;

struct ParsedZFileIndex {
    header: ZFileHeader,
    entries: Vec<ZFileFrameEntry>,
}

enum ZFileBacking {
    LocalFile {
        file: Arc<File>,
        file_len: u64,
    },
    InMemory(Arc<[u8]>),
    ChunkedStore {
        core: Arc<BackingStoreCore>,
        blob_id: String,
    },
}

/// Random-access `ZFile` v1 reader supporting node-local files, memory buffers, and lazy 256 KiB
/// coalesced remote fetching via [`ChunkedBackingStore`].
pub struct ZFileReader {
    backing: ZFileBacking,
    index: Mutex<Option<Arc<ParsedZFileIndex>>>,
}

impl ZFileReader {
    /// Open a local `ZFile` v1 file on disk, reading only its front header and jump table.
    pub fn open_file(path: &Path) -> ApiResult<Self> {
        let file = File::open(path)
            .map_err(|e| ApiError::not_found(format!("open ZFile {}: {e}", path.display())))?;
        let file_len = file
            .metadata()
            .map_err(|e| ApiError::internal(e.to_string()))?
            .len();
        let reader = Self {
            backing: ZFileBacking::LocalFile {
                file: Arc::new(file),
                file_len,
            },
            index: Mutex::new(None),
        };
        let _ = reader.ensure_index()?;
        Ok(reader)
    }

    /// Construct a `ZFileReader` over an in-memory `ZFile` v1 buffer.
    pub fn from_bytes(bytes: Vec<u8>) -> ApiResult<Self> {
        let (header, entries) = decode_toc_bytes(&bytes)?;
        if (bytes.len() as u64) < header.physical_size_bytes {
            return Err(ApiError::invalid_argument(
                "in-memory ZFile buffer shorter than header physical_size_bytes",
            ));
        }
        Ok(Self {
            backing: ZFileBacking::InMemory(Arc::from(bytes)),
            index: Mutex::new(Some(Arc::new(ParsedZFileIndex { header, entries }))),
        })
    }

    /// Open a lazy `ZFileReader` over `blob_id` in `store` (deferring chunk fetches until `read_at`).
    pub fn open_from_store(
        store: &ChunkedBackingStore,
        blob_id: impl Into<String>,
    ) -> ApiResult<Self> {
        Ok(Self::open_from_core(Arc::clone(store.core()), blob_id))
    }

    /// Open a `ZFileReader` over `blob_id` in `store` pre-seeded with prefetched TOC bytes (`0` chunk fetches).
    pub fn open_from_store_with_toc(
        store: &ChunkedBackingStore,
        blob_id: impl Into<String>,
        toc_bytes: &[u8],
    ) -> ApiResult<Self> {
        Self::open_from_core_with_toc(Arc::clone(store.core()), blob_id, toc_bytes)
    }

    pub(crate) fn open_from_core(core: Arc<BackingStoreCore>, blob_id: impl Into<String>) -> Self {
        Self {
            backing: ZFileBacking::ChunkedStore {
                core,
                blob_id: blob_id.into(),
            },
            index: Mutex::new(None),
        }
    }

    pub(crate) fn open_from_core_with_toc(
        core: Arc<BackingStoreCore>,
        blob_id: impl Into<String>,
        toc_bytes: &[u8],
    ) -> ApiResult<Self> {
        let (header, entries) = decode_toc_bytes(toc_bytes)?;
        let blob_id = blob_id.into();
        core.blob_sizes
            .insert(blob_id.clone(), header.physical_size_bytes);
        Ok(Self {
            backing: ZFileBacking::ChunkedStore { core, blob_id },
            index: Mutex::new(Some(Arc::new(ParsedZFileIndex { header, entries }))),
        })
    }

    pub fn header(&self) -> ApiResult<ZFileHeader> {
        Ok(self.ensure_index()?.header.clone())
    }

    pub fn frame_entries(&self) -> ApiResult<Vec<ZFileFrameEntry>> {
        Ok(self.ensure_index()?.entries.clone())
    }

    pub fn logical_size_bytes(&self) -> ApiResult<u64> {
        Ok(self.ensure_index()?.header.logical_size_bytes)
    }

    /// Verify end-to-end SHA-256 integrity of the `ZFile` jump table and compressed frame stream.
    pub fn verify_integrity(&self) -> ApiResult<()> {
        let idx = self.ensure_index()?;
        let body_len = (idx.header.physical_size_bytes - ZFILE_HEADER_BYTES as u64) as usize;
        let mut body = vec![0u8; body_len];
        self.read_physical_exact(ZFILE_HEADER_BYTES as u64, &mut body)?;
        let actual = sha256_hex(&body);
        if actual != idx.header.sha256 {
            return Err(ApiError::internal(format!(
                "ZFile SHA-256 mismatch: expected {}, got {actual}",
                idx.header.sha256
            )));
        }
        Ok(())
    }

    /// Read uncompressed logical subrange `[logical_offset .. logical_offset + dst.len())`,
    /// coalescing underlying 256 KiB chunk reads and decompressing touched frames on demand.
    pub fn read_at(&self, logical_offset: u64, dst: &mut [u8]) -> ApiResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let idx = self.ensure_index()?;
        if logical_offset >= idx.header.logical_size_bytes {
            return Ok(0);
        }

        let end = logical_offset
            .saturating_add(dst.len() as u64)
            .min(idx.header.logical_size_bytes);
        let total_want = (end - logical_offset) as usize;
        let frame_size = u64::from(idx.header.frame_size_bytes);
        let first_frame = (logical_offset / frame_size) as usize;
        let last_frame = ((end - 1) / frame_size) as usize;

        let mut phys_buf = Vec::new();
        let mut decomp_buf = Vec::new();
        let mut f_idx = first_frame;

        while f_idx <= last_frame {
            let first_entry = idx.entries[f_idx];
            if first_entry.flags == ZFILE_FLAG_ZERO {
                let f_start = (f_idx as u64) * frame_size;
                let f_len = (idx.header.logical_size_bytes - f_start).min(frame_size);
                let ov_start = logical_offset.max(f_start);
                let ov_end = end.min(f_start + f_len);
                let out_off = (ov_start - logical_offset) as usize;
                let copy_len = (ov_end - ov_start) as usize;
                dst[out_off..out_off + copy_len].fill(0);
                f_idx += 1;
                continue;
            }

            let run_phys_start = first_entry.physical_offset;
            let mut run_phys_end = run_phys_start + u64::from(first_entry.stored_len);
            let mut batch_end = f_idx;
            while batch_end < last_frame {
                let next_entry = idx.entries[batch_end + 1];
                if next_entry.flags == ZFILE_FLAG_ZERO || next_entry.physical_offset != run_phys_end
                {
                    break;
                }
                let candidate_end = run_phys_end + u64::from(next_entry.stored_len);
                if candidate_end - run_phys_start > MAX_COALESCED_PHYS_READ {
                    break;
                }
                run_phys_end = candidate_end;
                batch_end += 1;
            }

            let phys_len = (run_phys_end - run_phys_start) as usize;
            phys_buf.resize(phys_len, 0);
            self.read_physical_exact(run_phys_start, &mut phys_buf)?;

            for (cur_f, &cur_entry) in idx.entries[f_idx..=batch_end]
                .iter()
                .enumerate()
                .map(|(off, e)| (f_idx + off, e))
            {
                let rel_phys = (cur_entry.physical_offset - run_phys_start) as usize;
                let frame_stored = &phys_buf[rel_phys..rel_phys + cur_entry.stored_len as usize];
                let f_start = (cur_f as u64) * frame_size;
                let f_uncomp_len =
                    (idx.header.logical_size_bytes - f_start).min(frame_size) as usize;
                let ov_start = logical_offset.max(f_start);
                let ov_end = end.min(f_start + f_uncomp_len as u64);
                let in_frame_off = (ov_start - f_start) as usize;
                let copy_len = (ov_end - ov_start) as usize;
                let out_off = (ov_start - logical_offset) as usize;

                match cur_entry.flags {
                    ZFILE_FLAG_RAW => {
                        if frame_stored.len() != f_uncomp_len {
                            return Err(ApiError::internal("corrupt raw ZFile frame length"));
                        }
                        dst[out_off..out_off + copy_len]
                            .copy_from_slice(&frame_stored[in_frame_off..in_frame_off + copy_len]);
                    }
                    ZFILE_FLAG_ZSTD => {
                        decomp_buf.resize(f_uncomp_len, 0);
                        let got = zstd::bulk::decompress_to_buffer(frame_stored, &mut decomp_buf)
                            .map_err(|e| {
                            ApiError::internal(format!(
                                "ZFile zstd decompress frame {cur_f} failed: {e}"
                            ))
                        })?;
                        if got != f_uncomp_len {
                            return Err(ApiError::internal(format!(
                                "ZFile frame {cur_f} uncompressed size mismatch: expected {f_uncomp_len}, got {got}"
                            )));
                        }
                        dst[out_off..out_off + copy_len]
                            .copy_from_slice(&decomp_buf[in_frame_off..in_frame_off + copy_len]);
                    }
                    other => {
                        return Err(ApiError::internal(format!(
                            "unexpected ZFile frame flag {other}"
                        )));
                    }
                }
            }

            f_idx = batch_end + 1;
        }

        Ok(total_want)
    }

    fn ensure_index(&self) -> ApiResult<Arc<ParsedZFileIndex>> {
        let mut guard = self.index.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }

        let mut hdr_buf = [0u8; ZFILE_HEADER_BYTES];
        self.read_physical_exact(0, &mut hdr_buf)?;
        let header = ZFileHeader::decode(&hdr_buf)?;
        if let ZFileBacking::ChunkedStore { core, blob_id } = &self.backing {
            core.blob_sizes
                .insert(blob_id.clone(), header.physical_size_bytes);
        }

        let toc_len = header.data_offset as usize;
        let mut toc_buf = vec![0u8; toc_len];
        toc_buf[..ZFILE_HEADER_BYTES].copy_from_slice(&hdr_buf);
        if toc_len > ZFILE_HEADER_BYTES {
            self.read_physical_exact(
                ZFILE_HEADER_BYTES as u64,
                &mut toc_buf[ZFILE_HEADER_BYTES..],
            )?;
        }
        let (parsed_header, entries) = decode_toc_bytes(&toc_buf)?;
        let arc = Arc::new(ParsedZFileIndex {
            header: parsed_header,
            entries,
        });
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    fn read_physical_exact(&self, phys_offset: u64, dst: &mut [u8]) -> ApiResult<()> {
        if dst.is_empty() {
            return Ok(());
        }
        match &self.backing {
            ZFileBacking::LocalFile { file, file_len } => {
                if phys_offset.saturating_add(dst.len() as u64) > *file_len {
                    return Err(ApiError::internal("ZFile physical read out of bounds"));
                }
                file.read_exact_at(dst, phys_offset)
                    .map_err(|e| ApiError::internal(format!("pread local ZFile: {e}")))
            }
            ZFileBacking::InMemory(bytes) => {
                let end = phys_offset.saturating_add(dst.len() as u64) as usize;
                if end > bytes.len() {
                    return Err(ApiError::internal("in-memory ZFile read out of bounds"));
                }
                dst.copy_from_slice(&bytes[phys_offset as usize..end]);
                Ok(())
            }
            ZFileBacking::ChunkedStore { core, blob_id } => {
                let phys_end = phys_offset + (dst.len() as u64);
                let chunk_sz = ON_DEMAND_CHUNK_BYTES as u64;
                let first_chunk = (phys_offset / chunk_sz) as u32;
                let last_chunk = ((phys_end - 1) / chunk_sz) as u32;
                let mut cursor = 0usize;

                for chunk_idx in first_chunk..=last_chunk {
                    let c_start = u64::from(chunk_idx) * chunk_sz;
                    let c_end = c_start + chunk_sz;
                    let ov_start = phys_offset.max(c_start);
                    let ov_end = phys_end.min(c_end);
                    let in_chunk_off = (ov_start - c_start) as usize;
                    let slice_len = (ov_end - ov_start) as usize;
                    let got = core.read_chunk_subrange(
                        blob_id,
                        chunk_idx,
                        in_chunk_off,
                        &mut dst[cursor..cursor + slice_len],
                    )?;
                    if got != slice_len {
                        return Err(ApiError::internal(format!(
                            "truncated ZFile chunk {chunk_idx} in {blob_id:?}: expected {slice_len}, got {got}"
                        )));
                    }
                    cursor += slice_len;
                }
                Ok(())
            }
        }
    }
}
