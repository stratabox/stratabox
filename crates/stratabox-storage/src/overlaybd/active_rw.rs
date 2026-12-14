//! Crash-safe persistent writable OverlayBD top layer (`ActiveRwLayer`) backed by
//! `<dir>/active_data.bin` and append-only `<dir>/active_index.wal`.

mod io;
mod wal;

use crate::overlaybd::lsm_tree::OVERLAYBD_BLOCK_SIZE;
use crate::stats::StorageMetrics;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use wal::replay_or_init_wal;

/// File storing dirty 4 KiB physical block slots inside an [`ActiveRwLayer`] directory.
pub const ACTIVE_DATA_FILENAME: &str = "active_data.bin";

/// Append-only Write-Ahead Log tracking LBA-to-slot mappings and `Discard` tombstones.
pub const ACTIVE_WAL_FILENAME: &str = "active_index.wal";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveBlockState {
    Data(u64),
    Discard,
}

pub(super) struct ActiveMutableState {
    pub(super) blocks: BTreeMap<u64, ActiveBlockState>,
    pub(super) dirty_data_bytes: u64,
    pub(super) next_slot_offset: u64,
    pub(super) free_slots: Vec<u64>,
    pub(super) wal_offset: u64,
}

/// Crash-recoverable persistent writable top layer enforcing optional physical dirty-byte quotas
/// and `fallocate(FALLOC_FL_PUNCH_HOLE)` discard tombstones.
pub struct ActiveRwLayer {
    dir: PathBuf,
    data_path: PathBuf,
    wal_path: PathBuf,
    pub(super) data_file: File,
    pub(super) wal_file: File,
    pub(super) virtual_size_bytes: u64,
    pub(super) max_dirty_bytes: Option<u64>,
    pub(super) state: RwLock<ActiveMutableState>,
    pub(super) metrics: Arc<StorageMetrics>,
}

impl ActiveRwLayer {
    /// Open or create a persistent `ActiveRwLayer` under `dir`, replaying `active_index.wal` to
    /// recover dirty 4 KiB mappings and discard tombstones across restarts or hot upgrades.
    pub fn open_or_create(
        dir: impl Into<PathBuf>,
        virtual_size_bytes: u64,
        max_dirty_bytes: Option<u64>,
        metrics: Arc<StorageMetrics>,
    ) -> ApiResult<Arc<Self>> {
        if virtual_size_bytes == 0 || !virtual_size_bytes.is_multiple_of(OVERLAYBD_BLOCK_SIZE) {
            return Err(ApiError::invalid_argument(format!(
                "ActiveRwLayer virtual_size_bytes must be non-zero and 4 KiB aligned, got {virtual_size_bytes}"
            )));
        }
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| {
            ApiError::internal(format!("mkdir ActiveRwLayer {}: {e}", dir.display()))
        })?;

        let data_path = dir.join(ACTIVE_DATA_FILENAME);
        let wal_path = dir.join(ACTIVE_WAL_FILENAME);
        let data_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&data_path)
            .map_err(|e| ApiError::internal(format!("open {}: {e}", data_path.display())))?;
        let wal_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&wal_path)
            .map_err(|e| ApiError::internal(format!("open {}: {e}", wal_path.display())))?;

        let recovered = replay_or_init_wal(&wal_file, &data_file, virtual_size_bytes)?;

        Ok(Arc::new(Self {
            dir,
            data_path,
            wal_path,
            data_file,
            wal_file,
            virtual_size_bytes,
            max_dirty_bytes,
            state: RwLock::new(ActiveMutableState {
                blocks: recovered.blocks,
                dirty_data_bytes: recovered.dirty_data_bytes,
                next_slot_offset: recovered.next_slot_offset,
                free_slots: recovered.free_slots,
                wal_offset: recovered.wal_offset,
            }),
            metrics,
        }))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn data_path(&self) -> &Path {
        &self.data_path
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }

    pub const fn virtual_size_bytes(&self) -> u64 {
        self.virtual_size_bytes
    }

    pub const fn max_dirty_bytes(&self) -> Option<u64> {
        self.max_dirty_bytes
    }

    /// Current physical dirty data byte footprint counted against `max_dirty_bytes`.
    pub fn dirty_data_bytes(&self) -> u64 {
        self.state.read().dirty_data_bytes
    }

    /// Count of 4 KiB LBAs currently holding modified `Data` blocks.
    pub fn dirty_block_count(&self) -> usize {
        self.state
            .read()
            .blocks
            .values()
            .filter(|s| matches!(s, ActiveBlockState::Data(_)))
            .count()
    }

    /// Count of 4 KiB LBAs currently holding `Discard` tombstones.
    pub fn discard_block_count(&self) -> usize {
        self.state
            .read()
            .blocks
            .values()
            .filter(|s| matches!(s, ActiveBlockState::Discard))
            .count()
    }

    /// Sorted, merged `(byte_offset, byte_len)` intervals modified in this layer (`Data` or `Discard`).
    pub fn dirty_byte_ranges(&self) -> Vec<(u64, u64)> {
        let guard = self.state.read();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &lba in guard.blocks.keys() {
            let off = lba * OVERLAYBD_BLOCK_SIZE;
            if let Some(last) = ranges.last_mut() {
                if last.0 + last.1 == off {
                    last.1 += OVERLAYBD_BLOCK_SIZE;
                    continue;
                }
            }
            ranges.push((off, OVERLAYBD_BLOCK_SIZE));
        }
        ranges
    }

    /// Flush both `active_data.bin` and `active_index.wal` to stable storage.
    pub fn flush(&self) -> Result<(), i32> {
        self.data_file
            .sync_data()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        self.wal_file
            .sync_data()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))
    }

    pub(crate) fn snapshot_modified_blocks(&self) -> Vec<(u64, ActiveBlockState)> {
        self.state
            .read()
            .blocks
            .iter()
            .map(|(&lba, &st)| (lba, st))
            .collect()
    }

    pub(crate) fn read_slot_exact(&self, slot_offset: u64, dst: &mut [u8]) -> ApiResult<()> {
        self.data_file
            .read_exact_at(dst, slot_offset)
            .map_err(|e| ApiError::internal(format!("pread ActiveRwLayer slot {slot_offset}: {e}")))
    }
}
