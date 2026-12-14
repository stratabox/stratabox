//! Dirty-range-aware and `SEEK_DATA`/`SEEK_HOLE` sparse block-device snapshot export.
//!
//! When a VM writable block device (`/dev/ublkbN` or `/dev/loopN`) is backed by a lazy remote
//! OverlayBD layer stack, reading `0..total_bytes` would fetch every untouched remote chunk.
//! Discovering [`OverlayBdSandboxSidecar`] (`overlaybd_volume.json`) restricts reads to the
//! active top layer's modified `[offset, len)` ranges while leaving untouched LBAs as sparse holes.

use crate::common::proc_fs::sibling_temp_path;
use crate::uffd::clone_file_cow_sparse;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{OverlayBdSandboxSidecar, OVERLAYBD_SIDECAR_FILENAME};

const SNAPSHOT_IO_CHUNK_BYTES: usize = 256 * 1024;

fn sidecar_registry() -> &'static RwLock<BTreeMap<PathBuf, PathBuf>> {
    static REGISTRY: OnceLock<RwLock<BTreeMap<PathBuf, PathBuf>>> = OnceLock::new();
    REGISTRY.get_or_init(|| RwLock::new(BTreeMap::new()))
}

/// Register an explicit host path to `overlaybd_volume.json` for `src_dev`.
#[allow(dead_code)]
pub fn register_overlaybd_sidecar_path(src_dev: &Path, sidecar_path: PathBuf) {
    let mut reg = sidecar_registry().write();
    reg.insert(src_dev.to_path_buf(), sidecar_path.clone());
    if let Ok(canon) = fs::canonicalize(src_dev) {
        reg.insert(canon, sidecar_path);
    }
}

/// Remove any registered `overlaybd_volume.json` path mapping for `src_dev`.
#[allow(dead_code)]
pub fn unregister_overlaybd_sidecar_path(src_dev: &Path) {
    let mut reg = sidecar_registry().write();
    reg.remove(src_dev);
    if let Ok(canon) = fs::canonicalize(src_dev) {
        reg.remove(&canon);
    }
}

pub(crate) fn snapshot_disk_to_template(src: &Path, dst: &Path) -> ApiResult<()> {
    snapshot_disk_to_template_with_hints(src, dst, &[])
}

pub(crate) fn snapshot_disk_to_template_with_hints(
    src: &Path,
    dst: &Path,
    sidecar_search_dirs: &[PathBuf],
) -> ApiResult<()> {
    let meta = fs::metadata(src).map_err(|e| {
        ApiError::internal(format!(
            "failed statting writable disk {}: {e}",
            src.display()
        ))
    })?;

    if meta.file_type().is_file() {
        if let Some(sidecar) =
            discover_overlaybd_sidecar(src, sidecar_search_dirs).filter(|s| s.has_remote_backing)
        {
            snapshot_block_device_with_dirty_ranges(src, dst, Some(&sidecar.dirty_ranges))?;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o444));
            return Ok(());
        }
        clone_file_cow_sparse(src, dst).map_err(|e| {
            ApiError::internal(format!(
                "failed copying writable disk {} -> {}: {e}",
                src.display(),
                dst.display()
            ))
        })?;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o444));
        return Ok(());
    }

    if meta.file_type().is_block_device() {
        if sidecar_search_dirs.is_empty() {
            snapshot_block_device_sparse(src, dst)?;
        } else {
            snapshot_block_device_sparse_with_hints(src, dst, sidecar_search_dirs)?;
        }
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o444));
        return Ok(());
    }

    Err(ApiError::internal(format!(
        "unsupported writable disk file type at {}",
        src.display()
    )))
}

/// Snapshot `src_dev` into a sparse template image `dst_file_path`, automatically consulting
/// [`OverlayBdSandboxSidecar`] (`overlaybd_volume.json`) when `src_dev` is backed by a lazy
/// remote OverlayBD stack, and otherwise skipping holes via `SEEK_DATA`/`SEEK_HOLE`.
pub fn snapshot_block_device_sparse(src_dev: &Path, dst_file_path: &Path) -> ApiResult<()> {
    snapshot_block_device_sparse_with_hints(src_dev, dst_file_path, &[])
}

pub fn snapshot_block_device_sparse_with_hints(
    src_dev: &Path,
    dst_file_path: &Path,
    sidecar_search_dirs: &[PathBuf],
) -> ApiResult<()> {
    let sidecar = discover_overlaybd_sidecar(src_dev, sidecar_search_dirs);
    let dirty_ranges = sidecar
        .as_ref()
        .filter(|s| s.has_remote_backing)
        .map(|s| s.dirty_ranges.as_slice());
    snapshot_block_device_with_dirty_ranges(src_dev, dst_file_path, dirty_ranges)
}

/// Snapshot `src_dev` into a sparse regular file at `dst_file_path`.
///
/// When `dirty_ranges` is `Some(ranges)`, only those `[byte_offset, byte_len)` spans are read from
/// `src_dev`; untouched cold LBA regions receive zero `read_at` calls. When `dirty_ranges` is
/// `None`, sparse holes are skipped via `lseek(SEEK_DATA)` / `lseek(SEEK_HOLE)` with zero-block
/// suppression on 256 KiB chunks.
pub fn snapshot_block_device_with_dirty_ranges(
    src_dev: &Path,
    dst_file_path: &Path,
    dirty_ranges: Option<&[(u64, u64)]>,
) -> ApiResult<()> {
    let src = File::open(src_dev).map_err(|e| {
        ApiError::internal(format!(
            "failed opening block device {} for snapshot: {e}",
            src_dev.display()
        ))
    })?;
    snapshot_source_to_sparse_file(&src, src_dev, dst_file_path, dirty_ranges)
}

/// Discover an [`OverlayBdSandboxSidecar`] matching `src_dev` across the in-memory registry,
/// environment overrides, adjacent files, sandbox runtime hint directories, `/sys/block/loop*`,
/// and active `/proc/self/mountinfo` sandbox roots.
pub fn discover_overlaybd_sidecar(
    src_dev: &Path,
    sidecar_search_dirs: &[PathBuf],
) -> Option<OverlayBdSandboxSidecar> {
    let canon_src = fs::canonicalize(src_dev).ok();

    {
        let reg = sidecar_registry().read();
        let registered = reg
            .get(src_dev)
            .or_else(|| canon_src.as_ref().and_then(|c| reg.get(c)))
            .cloned();
        drop(reg);
        if let Some(path) = registered {
            if let Some(sc) = load_matching_sidecar(&path, src_dev, canon_src.as_deref(), true) {
                return Some(sc);
            }
        }
    }

    if let Ok(env_path) = std::env::var("STRATABOX_OVERLAYBD_SIDECAR_PATH") {
        let p = PathBuf::from(env_path.trim());
        if !p.as_os_str().is_empty() {
            if let Some(sc) = load_matching_sidecar(&p, src_dev, canon_src.as_deref(), false) {
                return Some(sc);
            }
        }
    }

    if let Ok(env_dir) = std::env::var("STRATABOX_OVERLAYBD_SIDECAR_DIR") {
        let dir = PathBuf::from(env_dir.trim());
        if !dir.as_os_str().is_empty() {
            if let Some(sc) = probe_dir_for_sidecar(&dir, src_dev, canon_src.as_deref()) {
                return Some(sc);
            }
        }
    }

    if let Some(name) = src_dev.file_name().and_then(|n| n.to_str()) {
        let parent = src_dev.parent().unwrap_or_else(|| Path::new("."));
        let companion = parent.join(format!("{name}.{OVERLAYBD_SIDECAR_FILENAME}"));
        if let Some(sc) = load_matching_sidecar(&companion, src_dev, canon_src.as_deref(), true) {
            return Some(sc);
        }
        if parent != Path::new("/dev") {
            let sibling = parent.join(OVERLAYBD_SIDECAR_FILENAME);
            if let Some(sc) = load_matching_sidecar(&sibling, src_dev, canon_src.as_deref(), false)
            {
                return Some(sc);
            }
        }
    }

    for dir in sidecar_search_dirs {
        if let Some(sc) = probe_dir_for_sidecar(dir, src_dev, canon_src.as_deref()) {
            return Some(sc);
        }
    }

    for dev in [Some(src_dev), canon_src.as_deref()].into_iter().flatten() {
        if let Some(name) = dev.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("loop") {
                let sys_backing = PathBuf::from(format!("/sys/block/{name}/loop/backing_file"));
                if let Ok(raw) = fs::read_to_string(sys_backing) {
                    let backing = PathBuf::from(raw.trim());
                    for anc in backing.ancestors().skip(1).take(4) {
                        if let Some(sc) = probe_dir_for_sidecar(anc, src_dev, canon_src.as_deref())
                        {
                            return Some(sc);
                        }
                    }
                }
            }
        }
    }

    if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
        for sbx_root in sandbox_roots_from_mountinfo(&mountinfo) {
            let cand = sbx_root.join(OVERLAYBD_SIDECAR_FILENAME);
            if let Some(sc) = load_matching_sidecar(&cand, src_dev, canon_src.as_deref(), false) {
                return Some(sc);
            }
        }
    }

    None
}

fn probe_dir_for_sidecar(
    dir: &Path,
    src_dev: &Path,
    canon_src: Option<&Path>,
) -> Option<OverlayBdSandboxSidecar> {
    let direct = dir.join(OVERLAYBD_SIDECAR_FILENAME);
    if let Some(sc) = load_matching_sidecar(&direct, src_dev, canon_src, false) {
        return Some(sc);
    }
    if let Some(dev_name) = src_dev.file_name().and_then(|n| n.to_str()) {
        let named = dir.join(format!("{dev_name}.{OVERLAYBD_SIDECAR_FILENAME}"));
        if let Some(sc) = load_matching_sidecar(&named, src_dev, canon_src, true) {
            return Some(sc);
        }
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("sandboxes") {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let cand = entry.path().join(OVERLAYBD_SIDECAR_FILENAME);
                if let Some(sc) = load_matching_sidecar(&cand, src_dev, canon_src, false) {
                    return Some(sc);
                }
            }
        }
    }
    None
}

fn load_matching_sidecar(
    sidecar_path: &Path,
    src_dev: &Path,
    canon_src: Option<&Path>,
    allow_empty_device: bool,
) -> Option<OverlayBdSandboxSidecar> {
    let bytes = fs::read(sidecar_path).ok()?;
    let sidecar: OverlayBdSandboxSidecar = serde_json::from_slice(&bytes).ok()?;
    if sidecar.device_path.is_empty() {
        return allow_empty_device.then_some(sidecar);
    }
    let sc_path = Path::new(&sidecar.device_path);
    if sc_path == src_dev || canon_src.is_some_and(|c| c == sc_path) {
        return Some(sidecar);
    }
    if let Ok(canon_sc) = fs::canonicalize(sc_path) {
        if canon_sc == src_dev || canon_src.is_some_and(|c| c == canon_sc) {
            return Some(sidecar);
        }
    }
    None
}

fn sandbox_roots_from_mountinfo(mountinfo: &str) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for line in mountinfo.lines() {
        let mut fields = line.split_whitespace();
        let Some(mount_point) = fields.nth(4) else {
            continue;
        };
        if let Some(prefix) = mount_point.strip_suffix("/merged") {
            if !prefix.is_empty() {
                roots.push(PathBuf::from(prefix));
            }
        }
    }
    roots
}

pub(crate) fn normalize_dirty_ranges(ranges: &[(u64, u64)], total_bytes: u64) -> Vec<(u64, u64)> {
    let mut intervals: Vec<(u64, u64)> = ranges
        .iter()
        .filter_map(|&(off, len)| {
            if len == 0 || off >= total_bytes {
                return None;
            }
            let end = off.saturating_add(len).min(total_bytes);
            (end > off).then_some((off, end))
        })
        .collect();
    intervals.sort_unstable_by_key(|&(start, _)| start);

    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

enum SeekExtent {
    Data { start: u64, end: u64 },
    Eof,
    Unsupported,
}

trait BlockReadSource {
    fn total_bytes(&self) -> io::Result<u64>;
    fn next_data_extent(&self, offset: u64, total_bytes: u64) -> io::Result<SeekExtent>;
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
}

impl BlockReadSource for File {
    fn total_bytes(&self) -> io::Result<u64> {
        let end_off = unsafe { libc::lseek(self.as_raw_fd(), 0, libc::SEEK_END) };
        if end_off <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "lseek(SEEK_END)={end_off}: {}",
                    io::Error::last_os_error()
                ),
            ));
        }
        Ok(end_off as u64)
    }

    fn next_data_extent(&self, offset: u64, total_bytes: u64) -> io::Result<SeekExtent> {
        let fd = self.as_raw_fd();
        let data_off = unsafe { libc::lseek(fd, offset as libc::off_t, libc::SEEK_DATA) };
        if data_off < 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENXIO) => Ok(SeekExtent::Eof),
                Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::ESPIPE) => {
                    Ok(SeekExtent::Unsupported)
                }
                _ => Err(err),
            };
        }
        let start = (data_off as u64).max(offset);
        if start >= total_bytes {
            return Ok(SeekExtent::Eof);
        }
        let hole_off = unsafe { libc::lseek(fd, start as libc::off_t, libc::SEEK_HOLE) };
        let end = if hole_off > start as libc::off_t {
            (hole_off as u64).min(total_bytes)
        } else {
            total_bytes
        };
        Ok(SeekExtent::Data { start, end })
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        FileExt::read_at(self, buf, offset)
    }
}

fn snapshot_source_to_sparse_file<S: BlockReadSource>(
    src: &S,
    src_label: &Path,
    dst_file_path: &Path,
    dirty_ranges: Option<&[(u64, u64)]>,
) -> ApiResult<()> {
    if let Some(parent) = dst_file_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!("failed creating {}: {e}", parent.display()))
            })?;
        }
    }

    let total_bytes = src.total_bytes().map_err(|e| {
        ApiError::internal(format!(
            "failed querying size of block device {}: {e}",
            src_label.display()
        ))
    })?;

    let tmp_dst = sibling_temp_path(dst_file_path, "blk");
    let copy_res: io::Result<()> = (|| {
        let dst = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_dst)?;
        dst.set_len(total_bytes)?;

        if let Some(ranges) = dirty_ranges {
            let merged = normalize_dirty_ranges(ranges, total_bytes);
            if !merged.is_empty() {
                let mut buf = vec![0u8; SNAPSHOT_IO_CHUNK_BYTES];
                for (start, end) in merged {
                    copy_nonzero_chunks(src, &dst, start, end, &mut buf)?;
                }
            }
        } else {
            let mut buf = vec![0u8; SNAPSHOT_IO_CHUNK_BYTES];
            let mut off = 0u64;
            while off < total_bytes {
                match src.next_data_extent(off, total_bytes)? {
                    SeekExtent::Eof => break,
                    SeekExtent::Unsupported => {
                        copy_nonzero_chunks(src, &dst, off, total_bytes, &mut buf)?;
                        break;
                    }
                    SeekExtent::Data { start, end } => {
                        copy_nonzero_chunks(src, &dst, start, end, &mut buf)?;
                        off = end;
                    }
                }
            }
        }

        drop(dst);
        fs::rename(&tmp_dst, dst_file_path)?;
        Ok(())
    })();

    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp_dst);
        return Err(ApiError::internal(format!(
            "failed snapshotting block device {} -> {}: {e}",
            src_label.display(),
            dst_file_path.display()
        )));
    }

    Ok(())
}

fn copy_nonzero_chunks<S: BlockReadSource>(
    src: &S,
    dst: &File,
    start: u64,
    end: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut off = start;
    while off < end {
        let want = ((end - off) as usize).min(buf.len());
        let n = src.read_at(&mut buf[..want], off)?;
        if n == 0 {
            break;
        }
        if !is_all_zero(&buf[..n]) {
            dst.write_all_at(&buf[..n], off)?;
        }
        off += n as u64;
    }
    Ok(())
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<16>();
    chunks.iter().all(|&chunk| u128::from_ne_bytes(chunk) == 0) && rem.iter().all(|&b| b == 0)
}

#[cfg(test)]
#[path = "disk_sparse_tests.rs"]
mod tests;
