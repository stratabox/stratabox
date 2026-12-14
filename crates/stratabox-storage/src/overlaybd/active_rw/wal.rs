//! Append-only binary Write-Ahead Log (`active_index.wal`) codec and crash-safe replay for
//! [`super::ActiveRwLayer`].

use super::ActiveBlockState;
use crate::overlaybd::lsm_tree::OVERLAYBD_BLOCK_SIZE;
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::os::unix::fs::FileExt;
use stratabox_proto::crypto::sha256_bytes;
use stratabox_proto::error::{ApiError, ApiResult};

pub(super) const WAL_MAGIC: [u8; 8] = *b"SBXAWAL1";
pub(super) const WAL_VERSION: u32 = 1;
pub(super) const WAL_HEADER_BYTES: usize = 32;
pub(super) const WAL_RECORD_BYTES: usize = 32;

const OP_MAP_DATA: u8 = 1;
const OP_DISCARD: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalRecord {
    MapData {
        lba: u64,
        block_count: u32,
        slot_offset: u64,
    },
    Discard {
        lba: u64,
        block_count: u32,
    },
}

impl WalRecord {
    pub(super) fn encode(self) -> [u8; WAL_RECORD_BYTES] {
        let mut out = [0u8; WAL_RECORD_BYTES];
        match self {
            Self::MapData {
                lba,
                block_count,
                slot_offset,
            } => {
                out[0] = OP_MAP_DATA;
                out[4..8].copy_from_slice(&block_count.to_le_bytes());
                out[8..16].copy_from_slice(&lba.to_le_bytes());
                out[16..24].copy_from_slice(&slot_offset.to_le_bytes());
            }
            Self::Discard { lba, block_count } => {
                out[0] = OP_DISCARD;
                out[4..8].copy_from_slice(&block_count.to_le_bytes());
                out[8..16].copy_from_slice(&lba.to_le_bytes());
            }
        }
        let tag = short_sha256_tag(&out[0..24]);
        out[24..32].copy_from_slice(&tag);
        out
    }

    pub(super) fn decode(raw: &[u8; WAL_RECORD_BYTES]) -> Option<Self> {
        let expected_tag = short_sha256_tag(&raw[0..24]);
        if raw[24..32] != expected_tag {
            return None;
        }
        let op = raw[0];
        let block_count = u32::from_le_bytes(raw[4..8].try_into().ok()?);
        if block_count == 0 {
            return None;
        }
        let lba = u64::from_le_bytes(raw[8..16].try_into().ok()?);
        let slot_offset = u64::from_le_bytes(raw[16..24].try_into().ok()?);
        match op {
            OP_MAP_DATA => {
                if !slot_offset.is_multiple_of(OVERLAYBD_BLOCK_SIZE) {
                    return None;
                }
                Some(Self::MapData {
                    lba,
                    block_count,
                    slot_offset,
                })
            }
            OP_DISCARD => Some(Self::Discard { lba, block_count }),
            _ => None,
        }
    }
}

pub(super) fn encode_wal_header(virtual_size_bytes: u64) -> [u8; WAL_HEADER_BYTES] {
    let mut out = [0u8; WAL_HEADER_BYTES];
    out[0..8].copy_from_slice(&WAL_MAGIC);
    out[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
    out[12..16].copy_from_slice(&(OVERLAYBD_BLOCK_SIZE as u32).to_le_bytes());
    out[16..24].copy_from_slice(&virtual_size_bytes.to_le_bytes());
    let tag = short_sha256_tag(&out[0..24]);
    out[24..32].copy_from_slice(&tag);
    out
}

pub(super) fn decode_wal_header(raw: &[u8; WAL_HEADER_BYTES]) -> ApiResult<u64> {
    if raw[0..8] != WAL_MAGIC {
        return Err(ApiError::invalid_argument("invalid ActiveRwLayer WAL magic"));
    }
    let expected_tag = short_sha256_tag(&raw[0..24]);
    if raw[24..32] != expected_tag {
        return Err(ApiError::internal("corrupt ActiveRwLayer WAL header checksum"));
    }
    let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    if version != WAL_VERSION {
        return Err(ApiError::invalid_argument(format!(
            "unsupported ActiveRwLayer WAL version {version}"
        )));
    }
    let block_size = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    if u64::from(block_size) != OVERLAYBD_BLOCK_SIZE {
        return Err(ApiError::invalid_argument(format!(
            "unexpected ActiveRwLayer WAL block size {block_size}"
        )));
    }
    Ok(u64::from_le_bytes(raw[16..24].try_into().unwrap()))
}

pub(super) struct ReplayedWalState {
    pub(super) blocks: BTreeMap<u64, ActiveBlockState>,
    pub(super) dirty_data_bytes: u64,
    pub(super) next_slot_offset: u64,
    pub(super) free_slots: Vec<u64>,
    pub(super) wal_offset: u64,
}

pub(super) fn replay_or_init_wal(
    wal_file: &File,
    data_file: &File,
    virtual_size_bytes: u64,
) -> ApiResult<ReplayedWalState> {
    let wal_len = wal_file
        .metadata()
        .map_err(|e| ApiError::internal(format!("stat WAL: {e}")))?
        .len();
    let data_len = data_file
        .metadata()
        .map_err(|e| ApiError::internal(format!("stat active_data.bin: {e}")))?
        .len();

    if wal_len == 0 {
        let hdr = encode_wal_header(virtual_size_bytes);
        wal_file
            .write_all_at(&hdr, 0)
            .map_err(|e| ApiError::internal(format!("write WAL header: {e}")))?;
        wal_file
            .sync_data()
            .map_err(|e| ApiError::internal(format!("sync WAL header: {e}")))?;
        return Ok(ReplayedWalState {
            blocks: BTreeMap::new(),
            dirty_data_bytes: 0,
            next_slot_offset: 0,
            free_slots: Vec::new(),
            wal_offset: WAL_HEADER_BYTES as u64,
        });
    }

    if wal_len < WAL_HEADER_BYTES as u64 {
        return Err(ApiError::internal(format!(
            "truncated ActiveRwLayer WAL header ({wal_len} bytes)"
        )));
    }

    let mut hdr_buf = [0u8; WAL_HEADER_BYTES];
    wal_file
        .read_exact_at(&mut hdr_buf, 0)
        .map_err(|e| ApiError::internal(format!("read WAL header: {e}")))?;
    let recorded_virtual = decode_wal_header(&hdr_buf)?;
    if virtual_size_bytes < recorded_virtual {
        return Err(ApiError::invalid_argument(format!(
            "reopened ActiveRwLayer virtual_size_bytes {virtual_size_bytes} is smaller than WAL virtual_size_bytes {recorded_virtual}"
        )));
    }

    let total_blocks = virtual_size_bytes / OVERLAYBD_BLOCK_SIZE;
    let mut blocks: BTreeMap<u64, ActiveBlockState> = BTreeMap::new();
    let mut valid_offset = WAL_HEADER_BYTES as u64;
    let mut rec_buf = [0u8; WAL_RECORD_BYTES];

    while valid_offset + (WAL_RECORD_BYTES as u64) <= wal_len {
        if wal_file.read_exact_at(&mut rec_buf, valid_offset).is_err() {
            break;
        }
        let Some(rec) = WalRecord::decode(&rec_buf) else {
            break;
        };
        match rec {
            WalRecord::MapData {
                lba,
                block_count,
                slot_offset,
            } => {
                let end_lba = lba.saturating_add(u64::from(block_count));
                let end_slot =
                    slot_offset.saturating_add(u64::from(block_count) * OVERLAYBD_BLOCK_SIZE);
                if end_lba > total_blocks || end_slot > data_len {
                    break;
                }
                for idx in 0..u64::from(block_count) {
                    blocks.insert(
                        lba + idx,
                        ActiveBlockState::Data(slot_offset + idx * OVERLAYBD_BLOCK_SIZE),
                    );
                }
            }
            WalRecord::Discard { lba, block_count } => {
                let end_lba = lba.saturating_add(u64::from(block_count));
                if end_lba > total_blocks {
                    break;
                }
                for idx in 0..u64::from(block_count) {
                    blocks.insert(lba + idx, ActiveBlockState::Discard);
                }
            }
        }
        valid_offset += WAL_RECORD_BYTES as u64;
    }

    if valid_offset < wal_len {
        wal_file
            .set_len(valid_offset)
            .map_err(|e| ApiError::internal(format!("truncate torn WAL tail: {e}")))?;
    }

    let mut live_slots = HashSet::new();
    let mut max_slot_end = 0u64;
    for state in blocks.values() {
        if let ActiveBlockState::Data(slot) = *state {
            live_slots.insert(slot);
            max_slot_end = max_slot_end.max(slot + OVERLAYBD_BLOCK_SIZE);
        }
    }

    let mut free_slots = Vec::new();
    let mut probe = 0u64;
    while probe < max_slot_end {
        if !live_slots.contains(&probe) {
            free_slots.push(probe);
        }
        probe += OVERLAYBD_BLOCK_SIZE;
    }

    Ok(ReplayedWalState {
        blocks,
        dirty_data_bytes: (live_slots.len() as u64) * OVERLAYBD_BLOCK_SIZE,
        next_slot_offset: max_slot_end,
        free_slots,
        wal_offset: valid_offset,
    })
}

fn short_sha256_tag(bytes: &[u8]) -> [u8; 8] {
    let full = sha256_bytes(bytes);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&full[0..8]);
    tag
}
