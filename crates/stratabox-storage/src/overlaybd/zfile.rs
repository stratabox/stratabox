//! Random-access `zstd`-compressed `ZFile` v1 container format (`ZFileBuilder`, `ZFileReader`,
//! `ZFileHeader`) with 32 KiB logical frames, raw incompressible fallback, zero-frame elision,
//! and 256 KiB coalesced remote chunk fetching over `BackingStoreCore`.

mod codec;
mod reader;

pub use codec::{
    decode_toc_bytes, encode_toc_bytes, ZFileFrameEntry, ZFileHeader, DEFAULT_ZFILE_FRAME_BYTES,
    DEFAULT_ZFILE_ZSTD_LEVEL, ZFILE_FLAG_RAW, ZFILE_FLAG_ZERO, ZFILE_FLAG_ZSTD, ZFILE_HEADER_BYTES,
    ZFILE_MAGIC, ZFILE_VERSION,
};
pub use reader::ZFileReader;

use codec::{MAX_FRAME_BYTES, MIN_FRAME_BYTES};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::crypto::{sha256_bytes, sha256_hex};
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Streaming builder producing a random-access `ZFile` v1 artifact.
pub struct ZFileBuilder {
    frame_size_bytes: u32,
    zstd_level: i32,
    current_frame: Vec<u8>,
    frames_payload: Vec<u8>,
    rel_entries: Vec<(u64, u32, u8)>,
    logical_bytes: u64,
}

impl Default for ZFileBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ZFileBuilder {
    /// Create a `ZFileBuilder` with default 32 KiB frames and `zstd` compression level 3.
    pub fn new() -> Self {
        Self {
            frame_size_bytes: DEFAULT_ZFILE_FRAME_BYTES,
            zstd_level: DEFAULT_ZFILE_ZSTD_LEVEL,
            current_frame: Vec::with_capacity(DEFAULT_ZFILE_FRAME_BYTES as usize),
            frames_payload: Vec::new(),
            rel_entries: Vec::new(),
            logical_bytes: 0,
        }
    }

    /// Create a `ZFileBuilder` with explicit 4 KiB-aligned `frame_size_bytes` (`4 KiB..=128 KiB`) and `zstd_level`.
    pub fn with_options(frame_size_bytes: u32, zstd_level: i32) -> ApiResult<Self> {
        if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&frame_size_bytes)
            || !frame_size_bytes.is_multiple_of(4096)
        {
            return Err(ApiError::invalid_argument(format!(
                "ZFile frame_size_bytes must be a 4 KiB multiple in {MIN_FRAME_BYTES}..={MAX_FRAME_BYTES}, got {frame_size_bytes}"
            )));
        }
        Ok(Self {
            frame_size_bytes,
            zstd_level,
            current_frame: Vec::with_capacity(frame_size_bytes as usize),
            frames_payload: Vec::new(),
            rel_entries: Vec::new(),
            logical_bytes: 0,
        })
    }

    /// Total uncompressed logical bytes appended so far.
    pub const fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    /// Append logical uncompressed bytes into the `ZFile` stream.
    pub fn append(&mut self, mut data: &[u8]) -> ApiResult<()> {
        let cap = self.frame_size_bytes as usize;
        while !data.is_empty() {
            let avail = cap - self.current_frame.len();
            let take = avail.min(data.len());
            self.current_frame.extend_from_slice(&data[..take]);
            self.logical_bytes += take as u64;
            data = &data[take..];
            if self.current_frame.len() == cap {
                self.flush_current_frame()?;
            }
        }
        Ok(())
    }

    fn flush_current_frame(&mut self) -> ApiResult<()> {
        if self.current_frame.is_empty() {
            return Ok(());
        }
        let rel_offset = self.frames_payload.len() as u64;
        if self.current_frame.iter().all(|&b| b == 0) {
            self.rel_entries.push((rel_offset, 0, ZFILE_FLAG_ZERO));
            self.current_frame.clear();
            return Ok(());
        }

        let compressed = zstd::bulk::compress(&self.current_frame, self.zstd_level)
            .map_err(|e| ApiError::internal(format!("zstd frame compress failed: {e}")))?;
        if compressed.len() < self.current_frame.len() {
            let stored = compressed.len() as u32;
            self.frames_payload.extend_from_slice(&compressed);
            self.rel_entries.push((rel_offset, stored, ZFILE_FLAG_ZSTD));
        } else {
            let stored = self.current_frame.len() as u32;
            self.frames_payload.extend_from_slice(&self.current_frame);
            self.rel_entries.push((rel_offset, stored, ZFILE_FLAG_RAW));
        }
        self.current_frame.clear();
        Ok(())
    }

    /// Finalize the `ZFile` v1 artifact in memory, returning `(bytes, header, jump_table)`.
    pub fn finish_to_vec(mut self) -> ApiResult<(Vec<u8>, ZFileHeader, Vec<ZFileFrameEntry>)> {
        self.flush_current_frame()?;

        let frame_count = self.rel_entries.len() as u32;
        let jump_table_offset = ZFILE_HEADER_BYTES as u64;
        let jump_table_bytes = u64::from(frame_count) * 8;
        let data_offset = jump_table_offset + jump_table_bytes;
        let physical_size_bytes = data_offset + (self.frames_payload.len() as u64);

        let mut out = Vec::with_capacity(physical_size_bytes as usize);
        out.resize(ZFILE_HEADER_BYTES, 0);

        let mut entries = Vec::with_capacity(self.rel_entries.len());
        for (rel_off, stored_len, flags) in self.rel_entries {
            let entry = ZFileFrameEntry {
                physical_offset: data_offset + rel_off,
                stored_len,
                flags,
            };
            out.extend_from_slice(&entry.encode()?.to_le_bytes());
            entries.push(entry);
        }
        out.extend_from_slice(&self.frames_payload);

        let body = &out[ZFILE_HEADER_BYTES..];
        let raw_digest = sha256_bytes(body);
        let sha256 = sha256_hex(body);

        let header = ZFileHeader {
            version: ZFILE_VERSION,
            flags: 0,
            frame_size_bytes: self.frame_size_bytes,
            frame_count,
            logical_size_bytes: self.logical_bytes,
            jump_table_offset,
            jump_table_bytes,
            data_offset,
            physical_size_bytes,
            sha256,
        };
        out[..ZFILE_HEADER_BYTES].copy_from_slice(&header.encode_with_raw_digest(&raw_digest));
        Ok((out, header, entries))
    }

    /// Finalize and atomically write the `ZFile` v1 artifact to `dst_path`.
    pub fn finish_to_file(self, dst_path: &Path) -> ApiResult<ZFileHeader> {
        let (bytes, header, _) = self.finish_to_vec()?;
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;
        }
        let tmp_path = dst_path.with_extension(format!("zfile.tmp.{}", Uuid::new_v4().simple()));
        fs::write(&tmp_path, &bytes)
            .map_err(|e| ApiError::internal(format!("write {}: {e}", tmp_path.display())))?;
        fs::rename(&tmp_path, dst_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ApiError::internal(format!(
                "rename {} -> {}: {e}",
                tmp_path.display(),
                dst_path.display()
            ))
        })?;
        Ok(header)
    }

    /// Compress an entire raw file `src_path` into a `ZFile` v1 artifact at `dst_path`.
    pub fn build_from_file(src_path: &Path, dst_path: &Path) -> ApiResult<ZFileHeader> {
        let mut src = File::open(src_path).map_err(|e| {
            ApiError::not_found(format!("open ZFile source {}: {e}", src_path.display()))
        })?;
        let mut builder = Self::new();
        let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| ApiError::internal(format!("read {}: {e}", src_path.display())))?;
            if n == 0 {
                break;
            }
            builder.append(&buf[..n])?;
        }
        builder.finish_to_file(dst_path)
    }
}
