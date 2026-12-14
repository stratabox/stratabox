//! Read, CoW write, quota enforcement, and `fallocate` hole-punch discard operations on
//! [`super::ActiveRwLayer`].

use super::wal::{WalRecord, WAL_RECORD_BYTES};
use super::{ActiveBlockState, ActiveRwLayer};
use crate::overlaybd::lsm_tree::OVERLAYBD_BLOCK_SIZE;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

#[derive(Clone, Copy)]
enum SpanPlan {
    Data { slot: u64, off: usize, len: usize },
    Zero { off: usize, len: usize },
    Lower { byte_off: u64, off: usize, len: usize },
}

impl ActiveRwLayer {
    /// Standalone read resolving unmapped holes to zero bytes.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        self.read_at_with_fallback(offset, buf, |_off, dst| {
            dst.fill(0);
            Ok(())
        })
    }

    pub(crate) fn read_at_with_fallback<F>(
        &self,
        offset: u64,
        buf: &mut [u8],
        read_lower: F,
    ) -> Result<usize, i32>
    where
        F: Fn(u64, &mut [u8]) -> Result<(), i32>,
    {
        if buf.is_empty() || offset >= self.virtual_size_bytes {
            return Ok(0);
        }
        let end = offset
            .saturating_add(buf.len() as u64)
            .min(self.virtual_size_bytes);
        let want = (end - offset) as usize;

        let plans: Vec<SpanPlan> = {
            let guard = self.state.read();
            let first_lba = offset / OVERLAYBD_BLOCK_SIZE;
            let last_lba = (end - 1) / OVERLAYBD_BLOCK_SIZE;
            let mut out: Vec<SpanPlan> = Vec::new();

            for lba in first_lba..=last_lba {
                let blk_start = lba * OVERLAYBD_BLOCK_SIZE;
                let blk_end = blk_start + OVERLAYBD_BLOCK_SIZE;
                let ov_start = offset.max(blk_start);
                let ov_end = end.min(blk_end);
                let in_blk = (ov_start - blk_start) as usize;
                let rel_off = (ov_start - offset) as usize;
                let len = (ov_end - ov_start) as usize;

                match guard.blocks.get(&lba).copied() {
                    Some(ActiveBlockState::Data(slot)) => {
                        let phys = slot + (in_blk as u64);
                        if let Some(SpanPlan::Data {
                            slot: p_slot,
                            len: p_len,
                            ..
                        }) = out.last_mut()
                        {
                            if *p_slot + (*p_len as u64) == phys {
                                *p_len += len;
                                continue;
                            }
                        }
                        out.push(SpanPlan::Data {
                            slot: phys,
                            off: rel_off,
                            len,
                        });
                    }
                    Some(ActiveBlockState::Discard) => {
                        if let Some(SpanPlan::Zero { len: p_len, .. }) = out.last_mut() {
                            *p_len += len;
                        } else {
                            out.push(SpanPlan::Zero { off: rel_off, len });
                        }
                    }
                    None => {
                        if let Some(SpanPlan::Lower {
                            byte_off: p_byte,
                            len: p_len,
                            ..
                        }) = out.last_mut()
                        {
                            if *p_byte + (*p_len as u64) == ov_start {
                                *p_len += len;
                                continue;
                            }
                        }
                        out.push(SpanPlan::Lower {
                            byte_off: ov_start,
                            off: rel_off,
                            len,
                        });
                    }
                }
            }
            out
        };

        for plan in plans {
            match plan {
                SpanPlan::Data { slot, off, len } => {
                    self.data_file
                        .read_exact_at(&mut buf[off..off + len], slot)
                        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                }
                SpanPlan::Zero { off, len } => {
                    buf[off..off + len].fill(0);
                }
                SpanPlan::Lower { byte_off, off, len } => {
                    read_lower(byte_off, &mut buf[off..off + len])?;
                }
            }
        }
        Ok(want)
    }

    /// Standalone write zero-filling untouched bytes on partial 4 KiB block writes.
    pub fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize, i32> {
        self.write_at_with_fallback(offset, data, |_blk_off, dst| {
            dst.fill(0);
            Ok(())
        })
    }

    pub(crate) fn write_at_with_fallback<F>(
        &self,
        offset: u64,
        data: &[u8],
        read_lower_block: F,
    ) -> Result<usize, i32>
    where
        F: Fn(u64, &mut [u8]) -> Result<(), i32>,
    {
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.virtual_size_bytes {
            return Err(libc::ENOSPC);
        }

        let first_lba = offset / OVERLAYBD_BLOCK_SIZE;
        let last_lba = (end - 1) / OVERLAYBD_BLOCK_SIZE;

        // Pre-fetch at most two partial boundary blocks outside the write lock when unmapped.
        let (prefetched_first, prefetched_last) = {
            let guard = self.state.read();
            let pf = (!offset.is_multiple_of(OVERLAYBD_BLOCK_SIZE)
                && !guard.blocks.contains_key(&first_lba))
            .then_some(first_lba);
            let pl = (!end.is_multiple_of(OVERLAYBD_BLOCK_SIZE)
                && (last_lba != first_lba || pf.is_none())
                && !guard.blocks.contains_key(&last_lba))
            .then_some(last_lba);
            (pf, pl)
        };

        let first_base = if let Some(lba) = prefetched_first {
            let mut blk = [0u8; OVERLAYBD_BLOCK_SIZE as usize];
            read_lower_block(lba * OVERLAYBD_BLOCK_SIZE, &mut blk)?;
            Some((lba, blk))
        } else {
            None
        };
        let last_base = if let Some(lba) = prefetched_last {
            let mut blk = [0u8; OVERLAYBD_BLOCK_SIZE as usize];
            read_lower_block(lba * OVERLAYBD_BLOCK_SIZE, &mut blk)?;
            Some((lba, blk))
        } else {
            None
        };

        let mut st = self.state.write();
        let mut new_blocks = 0u64;
        for lba in first_lba..=last_lba {
            if !matches!(st.blocks.get(&lba), Some(ActiveBlockState::Data(_))) {
                new_blocks += 1;
            }
        }
        let projected_dirty = st
            .dirty_data_bytes
            .saturating_add(new_blocks * OVERLAYBD_BLOCK_SIZE);
        if let Some(limit) = self.max_dirty_bytes {
            if new_blocks > 0 && projected_dirty > limit {
                return Err(libc::ENOSPC);
            }
        }

        let mut new_mappings: Vec<(u64, u64)> = Vec::with_capacity(new_blocks as usize);
        let mut cursor = 0usize;

        for lba in first_lba..=last_lba {
            let blk_start = lba * OVERLAYBD_BLOCK_SIZE;
            let blk_end = blk_start + OVERLAYBD_BLOCK_SIZE;
            let ov_start = offset.max(blk_start);
            let ov_end = end.min(blk_end);
            let in_blk = (ov_start - blk_start) as usize;
            let slice_len = (ov_end - ov_start) as usize;
            let src = &data[cursor..cursor + slice_len];
            cursor += slice_len;

            match st.blocks.get(&lba).copied() {
                Some(ActiveBlockState::Data(existing_slot)) => {
                    self.data_file
                        .write_all_at(src, existing_slot + (in_blk as u64))
                        .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                }
                prev_state => {
                    let slot_off = if let Some(reused) = st.free_slots.pop() {
                        reused
                    } else {
                        let s = st.next_slot_offset;
                        st.next_slot_offset += OVERLAYBD_BLOCK_SIZE;
                        s
                    };

                    if in_blk == 0 && slice_len == OVERLAYBD_BLOCK_SIZE as usize {
                        self.data_file
                            .write_all_at(src, slot_off)
                            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                    } else {
                        let mut full = [0u8; OVERLAYBD_BLOCK_SIZE as usize];
                        if prev_state.is_none() {
                            if let Some((flba, ref b)) = first_base {
                                if flba == lba {
                                    full.copy_from_slice(b);
                                }
                            }
                            if let Some((llba, ref b)) = last_base {
                                if llba == lba {
                                    full.copy_from_slice(b);
                                }
                            }
                        }
                        full[in_blk..in_blk + slice_len].copy_from_slice(src);
                        self.data_file
                            .write_all_at(&full, slot_off)
                            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
                    }
                    new_mappings.push((lba, slot_off));
                }
            }
        }

        if !new_mappings.is_empty() {
            let wal_bytes = coalesce_map_records(&new_mappings);
            let wal_off = st.wal_offset;
            self.wal_file
                .write_all_at(&wal_bytes, wal_off)
                .map_err(|e| {
                    let _ = self.wal_file.set_len(wal_off);
                    e.raw_os_error().unwrap_or(libc::EIO)
                })?;
            st.wal_offset += wal_bytes.len() as u64;
            for (lba, slot_off) in new_mappings {
                st.blocks.insert(lba, ActiveBlockState::Data(slot_off));
            }
            st.dirty_data_bytes = projected_dirty;
        }
        drop(st);

        self.metrics.record_local_write(data.len() as u64);
        Ok(data.len())
    }

    /// Punch sparse holes in `active_data.bin` and persist `Discard` tombstones in `active_index.wal`.
    pub fn discard(&self, offset: u64, len: u64) -> Result<(), i32> {
        self.discard_with_fallback(offset, len, |_blk_off, dst| {
            dst.fill(0);
            Ok(())
        })
    }

    pub(crate) fn discard_with_fallback<F>(
        &self,
        offset: u64,
        len: u64,
        read_lower_block: F,
    ) -> Result<(), i32>
    where
        F: Fn(u64, &mut [u8]) -> Result<(), i32>,
    {
        if len == 0 {
            return Ok(());
        }
        let Some(end) = offset.checked_add(len) else {
            return Err(libc::EINVAL);
        };
        if end > self.virtual_size_bytes {
            return Err(libc::EINVAL);
        }

        if offset / OVERLAYBD_BLOCK_SIZE == (end - 1) / OVERLAYBD_BLOCK_SIZE
            && (!offset.is_multiple_of(OVERLAYBD_BLOCK_SIZE)
                || !end.is_multiple_of(OVERLAYBD_BLOCK_SIZE))
        {
            let zeros = vec![0u8; len as usize];
            self.write_at_with_fallback(offset, &zeros, &read_lower_block)?;
            return Ok(());
        }

        let aligned_start = offset.div_ceil(OVERLAYBD_BLOCK_SIZE) * OVERLAYBD_BLOCK_SIZE;
        let aligned_end = (end / OVERLAYBD_BLOCK_SIZE) * OVERLAYBD_BLOCK_SIZE;

        if offset < aligned_start {
            let head_zeros = vec![0u8; (aligned_start - offset) as usize];
            self.write_at_with_fallback(offset, &head_zeros, &read_lower_block)?;
        }
        if aligned_end < end {
            let tail_zeros = vec![0u8; (end - aligned_end) as usize];
            self.write_at_with_fallback(aligned_end, &tail_zeros, &read_lower_block)?;
        }

        if aligned_start < aligned_end {
            let mut cur_lba = aligned_start / OVERLAYBD_BLOCK_SIZE;
            let mut rem_blocks = (aligned_end - aligned_start) / OVERLAYBD_BLOCK_SIZE;
            let mut st = self.state.write();

            while rem_blocks > 0 {
                let chunk_blocks = rem_blocks.min(u64::from(u32::MAX)) as u32;
                let rec = WalRecord::Discard {
                    lba: cur_lba,
                    block_count: chunk_blocks,
                }
                .encode();
                let wal_off = st.wal_offset;
                self.wal_file.write_all_at(&rec, wal_off).map_err(|e| {
                    let _ = self.wal_file.set_len(wal_off);
                    e.raw_os_error().unwrap_or(libc::EIO)
                })?;
                st.wal_offset += WAL_RECORD_BYTES as u64;

                for lba in cur_lba..cur_lba + u64::from(chunk_blocks) {
                    if let Some(ActiveBlockState::Data(freed_slot)) =
                        st.blocks.insert(lba, ActiveBlockState::Discard)
                    {
                        // SAFETY: `self.data_file` owns a valid writable descriptor; punching a 4 KiB
                        // sparse hole with `FALLOC_FL_KEEP_SIZE` is best-effort across host filesystems.
                        unsafe {
                            let _ = libc::fallocate(
                                self.data_file.as_raw_fd(),
                                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                                freed_slot as libc::off_t,
                                OVERLAYBD_BLOCK_SIZE as libc::off_t,
                            );
                        }
                        st.dirty_data_bytes =
                            st.dirty_data_bytes.saturating_sub(OVERLAYBD_BLOCK_SIZE);
                        st.free_slots.push(freed_slot);
                    }
                }
                cur_lba += u64::from(chunk_blocks);
                rem_blocks -= u64::from(chunk_blocks);
            }
        }
        Ok(())
    }
}

fn coalesce_map_records(mappings: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mappings.len() * WAL_RECORD_BYTES);
    let mut idx = 0usize;
    while idx < mappings.len() {
        let (start_lba, start_slot) = mappings[idx];
        let mut count = 1u32;
        while idx + (count as usize) < mappings.len() && count < u32::MAX {
            let (next_lba, next_slot) = mappings[idx + (count as usize)];
            if next_lba == start_lba + u64::from(count)
                && next_slot == start_slot + u64::from(count) * OVERLAYBD_BLOCK_SIZE
            {
                count += 1;
            } else {
                break;
            }
        }
        out.extend_from_slice(
            &WalRecord::MapData {
                lba: start_lba,
                block_count: count,
                slot_offset: start_slot,
            }
            .encode(),
        );
        idx += count as usize;
    }
    out
}
