//! Sparse extent indexing (`SEEK_DATA` / `SEEK_HOLE`) and sparse memory file telemetry.

use super::abi::{SEEK_DATA, SEEK_HOLE};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Half-open non-hole byte range `[start, end)` in a sparse snapshot memory file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparseExtent {
    pub start: u64,
    pub end: u64,
}

impl SparseExtent {
    #[inline]
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// Sorted, non-overlapping index of all non-hole `SEEK_DATA` extents in a sparse file.
///
/// Enables `O(log N)` dirty-page lookup for multi-layer incremental Firecracker `Diff` snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SparseExtentMap {
    file_len: u64,
    extents: Vec<SparseExtent>,
}

impl SparseExtentMap {
    /// Scan all non-hole `[start, end)` extents of `path` using Linux `SEEK_DATA` / `SEEK_HOLE`,
    /// falling back safely to a single `[0, file_len)` extent on filesystems without sparse seek.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        Self::from_fd(file.as_raw_fd(), file_len)
    }

    /// Scan all non-hole extents from an already-open file descriptor, preserving its current
    /// `lseek(2)` file offset on return.
    pub fn from_fd(fd: RawFd, file_len: u64) -> io::Result<Self> {
        if file_len == 0 {
            return Ok(Self {
                file_len: 0,
                extents: Vec::new(),
            });
        }

        let orig_pos = unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) };
        let res = Self::scan_fd_extents(fd, file_len);
        if orig_pos >= 0 {
            unsafe {
                let _ = libc::lseek(fd, orig_pos, libc::SEEK_SET);
            }
        }
        res
    }

    fn scan_fd_extents(fd: RawFd, file_len: u64) -> io::Result<Self> {
        let mut extents: Vec<SparseExtent> = Vec::new();
        let mut off: u64 = 0;

        while off < file_len {
            let data_start = unsafe { libc::lseek(fd, off as libc::off_t, SEEK_DATA) };
            if data_start < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => break,
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) => {
                        return Ok(Self {
                            file_len,
                            extents: vec![SparseExtent {
                                start: 0,
                                end: file_len,
                            }],
                        });
                    }
                    _ => return Err(err),
                }
            }
            let data_start = data_start as u64;
            if data_start >= file_len {
                break;
            }

            let hole_start = unsafe { libc::lseek(fd, data_start as libc::off_t, SEEK_HOLE) };
            let data_end = if hole_start < 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::ENXIO) => file_len,
                    Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) => {
                        return Ok(Self {
                            file_len,
                            extents: vec![SparseExtent {
                                start: 0,
                                end: file_len,
                            }],
                        });
                    }
                    _ => return Err(err),
                }
            } else {
                (hole_start as u64).min(file_len)
            };

            if data_end <= data_start {
                break;
            }

            if let Some(last) = extents.last_mut() {
                if last.end == data_start {
                    last.end = data_end;
                } else {
                    extents.push(SparseExtent {
                        start: data_start,
                        end: data_end,
                    });
                }
            } else {
                extents.push(SparseExtent {
                    start: data_start,
                    end: data_end,
                });
            }
            off = data_end;
        }

        Ok(Self { file_len, extents })
    }

    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    pub fn extents(&self) -> &[SparseExtent] {
        &self.extents
    }

    pub fn extent_count(&self) -> usize {
        self.extents.len()
    }

    pub fn data_bytes(&self) -> u64 {
        self.extents.iter().map(SparseExtent::len).sum()
    }

    /// `O(log N)` check whether `offset` falls inside a non-hole data extent.
    #[inline]
    pub fn contains_offset(&self, offset: u64) -> bool {
        self.find_extent_containing(offset).is_some()
    }

    /// `O(log N)` lookup returning the [`SparseExtent`] containing `offset`, if any.
    #[inline]
    pub fn find_extent_containing(&self, offset: u64) -> Option<SparseExtent> {
        let idx = self.extents.partition_point(|e| e.end <= offset);
        self.extents
            .get(idx)
            .copied()
            .filter(|e| offset >= e.start && offset < e.end)
    }

    /// `O(log N)` lookup returning the earliest data byte `>= offset`, if any.
    #[inline]
    pub fn next_extent_start_at_or_after(&self, offset: u64) -> Option<u64> {
        let idx = self.extents.partition_point(|e| e.end <= offset);
        self.extents.get(idx).map(|e| e.start.max(offset))
    }
}

/// Disk-space and extent telemetry for a sparse Firecracker memory file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SparseMemStats {
    pub logical_bytes: u64,
    pub data_bytes: u64,
    pub allocated_blocks_bytes: u64,
    pub extent_count: usize,
}

/// Measure logical size, `SEEK_DATA` data bytes, actual 512B-block allocation, and extent count.
pub fn measure_sparse_mem_file(path: &Path) -> io::Result<SparseMemStats> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    let logical_bytes = meta.len();
    let allocated_blocks_bytes = meta.blocks().saturating_mul(512);
    let map = SparseExtentMap::from_fd(file.as_raw_fd(), logical_bytes)?;
    Ok(SparseMemStats {
        logical_bytes,
        data_bytes: map.data_bytes(),
        allocated_blocks_bytes,
        extent_count: map.extent_count(),
    })
}
