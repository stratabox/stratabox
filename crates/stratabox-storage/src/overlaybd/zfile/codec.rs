//! On-disk `ZFile` v1 header, packed 64-bit jump-table frame entry, and TOC binary codecs.

use serde::{Deserialize, Serialize};
use stratabox_proto::error::{ApiError, ApiResult};

/// 8-byte file magic identifying a StrataBox OverlayBD `ZFile` v1 artifact.
pub const ZFILE_MAGIC: [u8; 8] = *b"SBXZFL01";

/// Binary format version for `ZFile` v1.
pub const ZFILE_VERSION: u32 = 1;

/// Fixed byte size of the on-disk [`ZFileHeader`].
pub const ZFILE_HEADER_BYTES: usize = 96;

/// Default uncompressed logical frame size (32 KiB = eight 4 KiB blocks).
pub const DEFAULT_ZFILE_FRAME_BYTES: u32 = 32 * 1024;

/// Default `zstd` compression level balancing throughput and compression ratio.
pub const DEFAULT_ZFILE_ZSTD_LEVEL: i32 = 3;

/// Frame encoding flag: payload is compressed with `zstd`.
pub const ZFILE_FLAG_ZSTD: u8 = 0;

/// Frame encoding flag: payload was incompressible and is stored as raw uncompressed bytes.
pub const ZFILE_FLAG_RAW: u8 = 1;

/// Frame encoding flag: frame consists exclusively of zero bytes (`stored_len == 0`).
pub const ZFILE_FLAG_ZERO: u8 = 2;

pub(super) const MIN_FRAME_BYTES: u32 = 4096;
pub(super) const MAX_FRAME_BYTES: u32 = 128 * 1024;
const OFFSET_BITS: u32 = 44;
const LEN_BITS: u32 = 18;
const MAX_PHYSICAL_OFFSET: u64 = (1u64 << OFFSET_BITS) - 1;
const MAX_STORED_LEN: u32 = (1u32 << LEN_BITS) - 1;

/// Fixed 96-byte header stored at offset `0` of every `ZFile` v1 artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZFileHeader {
    pub version: u32,
    pub flags: u32,
    pub frame_size_bytes: u32,
    pub frame_count: u32,
    pub logical_size_bytes: u64,
    pub jump_table_offset: u64,
    pub jump_table_bytes: u64,
    pub data_offset: u64,
    pub physical_size_bytes: u64,
    /// Lowercase hex SHA-256 digest of `[ZFILE_HEADER_BYTES .. physical_size_bytes)`.
    pub sha256: String,
}

impl ZFileHeader {
    /// Encode this header into its 96-byte little-endian on-disk layout.
    pub fn encode_with_raw_digest(&self, raw_digest: &[u8; 32]) -> [u8; ZFILE_HEADER_BYTES] {
        let mut out = [0u8; ZFILE_HEADER_BYTES];
        out[0..8].copy_from_slice(&ZFILE_MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..20].copy_from_slice(&self.frame_size_bytes.to_le_bytes());
        out[20..24].copy_from_slice(&self.frame_count.to_le_bytes());
        out[24..32].copy_from_slice(&self.logical_size_bytes.to_le_bytes());
        out[32..40].copy_from_slice(&self.jump_table_offset.to_le_bytes());
        out[40..48].copy_from_slice(&self.jump_table_bytes.to_le_bytes());
        out[48..56].copy_from_slice(&self.data_offset.to_le_bytes());
        out[56..64].copy_from_slice(&self.physical_size_bytes.to_le_bytes());
        out[64..96].copy_from_slice(raw_digest);
        out
    }

    /// Decode and validate a 96-byte `ZFile` v1 header.
    pub fn decode(raw: &[u8]) -> ApiResult<Self> {
        if raw.len() < ZFILE_HEADER_BYTES {
            return Err(ApiError::invalid_argument(format!(
                "truncated ZFile header: expected {ZFILE_HEADER_BYTES} bytes, got {}",
                raw.len()
            )));
        }
        if raw[0..8] != ZFILE_MAGIC {
            return Err(ApiError::invalid_argument("invalid ZFile magic header"));
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != ZFILE_VERSION {
            return Err(ApiError::invalid_argument(format!(
                "unsupported ZFile version {version}, expected {ZFILE_VERSION}"
            )));
        }
        let flags = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let frame_size_bytes = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if !(MIN_FRAME_BYTES..=MAX_FRAME_BYTES).contains(&frame_size_bytes)
            || !frame_size_bytes.is_multiple_of(4096)
        {
            return Err(ApiError::invalid_argument(format!(
                "invalid ZFile frame_size_bytes {frame_size_bytes}"
            )));
        }
        let frame_count = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        let logical_size_bytes = u64::from_le_bytes(raw[24..32].try_into().unwrap());
        let jump_table_offset = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let jump_table_bytes = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        let data_offset = u64::from_le_bytes(raw[48..56].try_into().unwrap());
        let physical_size_bytes = u64::from_le_bytes(raw[56..64].try_into().unwrap());

        let expected_frames = if logical_size_bytes == 0 {
            0
        } else {
            logical_size_bytes.div_ceil(u64::from(frame_size_bytes))
        };
        if u64::from(frame_count) != expected_frames {
            return Err(ApiError::invalid_argument(format!(
                "ZFile frame_count {frame_count} mismatches logical_size_bytes {logical_size_bytes}"
            )));
        }
        let expected_jt_bytes = u64::from(frame_count) * 8;
        if jump_table_offset != ZFILE_HEADER_BYTES as u64
            || jump_table_bytes != expected_jt_bytes
            || data_offset != jump_table_offset + jump_table_bytes
            || physical_size_bytes < data_offset
        {
            return Err(ApiError::invalid_argument(
                "inconsistent ZFile header offset layout",
            ));
        }

        let sha256 = hex::encode(&raw[64..96]);
        Ok(Self {
            version,
            flags,
            frame_size_bytes,
            frame_count,
            logical_size_bytes,
            jump_table_offset,
            jump_table_bytes,
            data_offset,
            physical_size_bytes,
            sha256,
        })
    }
}

/// Jump-table descriptor mapping one logical frame (`frame_idx`) to its physical `ZFile` span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZFileFrameEntry {
    pub physical_offset: u64,
    pub stored_len: u32,
    pub flags: u8,
}

impl ZFileFrameEntry {
    pub fn encode(self) -> ApiResult<u64> {
        if self.physical_offset > MAX_PHYSICAL_OFFSET {
            return Err(ApiError::invalid_argument(format!(
                "ZFile physical offset {} exceeds 44-bit limit",
                self.physical_offset
            )));
        }
        if self.stored_len > MAX_STORED_LEN {
            return Err(ApiError::invalid_argument(format!(
                "ZFile frame stored_len {} exceeds 18-bit limit",
                self.stored_len
            )));
        }
        if self.flags > ZFILE_FLAG_ZERO {
            return Err(ApiError::invalid_argument(format!(
                "invalid ZFile frame flag {}",
                self.flags
            )));
        }
        Ok((self.physical_offset & MAX_PHYSICAL_OFFSET)
            | (u64::from(self.stored_len) << OFFSET_BITS)
            | (u64::from(self.flags) << (OFFSET_BITS + LEN_BITS)))
    }

    pub const fn decode(packed: u64) -> Self {
        let physical_offset = packed & MAX_PHYSICAL_OFFSET;
        let stored_len = ((packed >> OFFSET_BITS) as u32) & MAX_STORED_LEN;
        let flags = ((packed >> (OFFSET_BITS + LEN_BITS)) & 0x3) as u8;
        Self {
            physical_offset,
            stored_len,
            flags,
        }
    }
}

/// Encode the compact `ZFile` table-of-contents (`[96B Header + Jump Table]`) into bytes.
pub fn encode_toc_bytes(header: &ZFileHeader, entries: &[ZFileFrameEntry]) -> ApiResult<Vec<u8>> {
    let raw_sha_vec = hex::decode(&header.sha256)
        .map_err(|e| ApiError::invalid_argument(format!("invalid ZFile sha256 hex: {e}")))?;
    let raw_sha: [u8; 32] = raw_sha_vec
        .try_into()
        .map_err(|_| ApiError::invalid_argument("ZFile sha256 must decode to 32 bytes"))?;
    let mut out = Vec::with_capacity(ZFILE_HEADER_BYTES + entries.len() * 8);
    out.extend_from_slice(&header.encode_with_raw_digest(&raw_sha));
    for entry in entries {
        out.extend_from_slice(&entry.encode()?.to_le_bytes());
    }
    Ok(out)
}

/// Decode a compact `ZFile` table-of-contents (`[96B Header + Jump Table]`).
pub fn decode_toc_bytes(toc: &[u8]) -> ApiResult<(ZFileHeader, Vec<ZFileFrameEntry>)> {
    let header = ZFileHeader::decode(toc)?;
    let total_toc = header.data_offset as usize;
    if toc.len() < total_toc {
        return Err(ApiError::invalid_argument(format!(
            "truncated ZFile TOC: expected {total_toc} bytes, got {}",
            toc.len()
        )));
    }
    let mut entries = Vec::with_capacity(header.frame_count as usize);
    let mut pos = ZFILE_HEADER_BYTES;
    for _ in 0..header.frame_count {
        let packed = u64::from_le_bytes(toc[pos..pos + 8].try_into().unwrap());
        let entry = ZFileFrameEntry::decode(packed);
        if entry.physical_offset + u64::from(entry.stored_len) > header.physical_size_bytes {
            return Err(ApiError::invalid_argument(
                "ZFile jump-table entry exceeds physical_size_bytes",
            ));
        }
        entries.push(entry);
        pos += 8;
    }
    Ok((header, entries))
}
