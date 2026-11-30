//! `/dev/fuse` worker loop dispatching kernel opcodes and writing vectored replies.

use super::abi::*;
use super::FuseSharedState;
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub(super) fn fuse_worker_loop(state: Arc<FuseSharedState>) {
    let fd = state.fuse_fd.as_raw_fd();
    let mut req_buf = vec![0u8; FUSE_REQ_BUF_CAP];
    let mut read_scratch = vec![0u8; FUSE_MAX_IO_BYTES as usize];

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break;
        }

        // SAFETY: `fd` is an open `/dev/fuse` descriptor kept alive in `FuseSharedState`;
        // `req_buf` is valid writable memory for `req_buf.len()` bytes.
        let n = unsafe { libc::read(fd, req_buf.as_mut_ptr() as *mut libc::c_void, req_buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err == libc::EINTR || err == libc::ENOENT {
                // EINTR: signal; ENOENT: kernel interrupted a queued request before read.
                continue;
            }
            // ENODEV / ECONNABORTED / EBADF: FUSE connection unmounted or aborted.
            break;
        }

        let n = n as usize;
        if n < std::mem::size_of::<FuseInHeader>() {
            break;
        }

        // SAFETY: `n >= size_of::<FuseInHeader>()` and `FuseInHeader` is a POD `#[repr(C)]` struct.
        let ih: FuseInHeader =
            unsafe { std::ptr::read_unaligned(req_buf.as_ptr() as *const FuseInHeader) };
        let body_off = std::mem::size_of::<FuseInHeader>() + (ih.total_extlen as usize) * 8;
        if body_off > n {
            reply_error(fd, ih.unique, libc::EIO);
            continue;
        }
        let body = &req_buf[body_off..n];

        match ih.opcode {
            FUSE_INIT => {
                if body.len() < std::mem::size_of::<FuseInitInPrefix>() {
                    reply_error(fd, ih.unique, libc::EPROTO);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseInitInPrefix>()`.
                let init_in: FuseInitInPrefix =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseInitInPrefix) };
                if init_in.major != FUSE_KERNEL_VERSION {
                    reply_error(fd, ih.unique, libc::EPROTO);
                    continue;
                }
                let negotiated_minor = init_in.minor.min(FUSE_MAX_MINOR_SUPPORTED);
                let init_out = FuseInitOut {
                    major: FUSE_KERNEL_VERSION,
                    minor: negotiated_minor,
                    // Disable VFS readahead on virtual backing files so untouched cold chunks stay unfetched.
                    max_readahead: 0,
                    flags: FUSE_ASYNC_READ
                        | FUSE_BIG_WRITES
                        | FUSE_MAX_PAGES
                        | FUSE_PARALLEL_DIROPS
                        | FUSE_ASYNC_DIO,
                    max_background: 64,
                    congestion_threshold: 48,
                    max_write: FUSE_MAX_IO_BYTES,
                    time_gran: 1,
                    max_pages: FUSE_MAX_IO_PAGES,
                    ..FuseInitOut::default()
                };
                reply_struct(fd, ih.unique, &init_out);
            }

            FUSE_LOOKUP => {
                if ih.nodeid != FUSE_ROOT_ID {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                }
                let name_end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                let Ok(name) = std::str::from_utf8(&body[..name_end]) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let Some(ino_ref) = state.by_name.get(name) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let ino = *ino_ref;
                drop(ino_ref);

                let Some(ent) = state.by_ino.get(&ino) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let writable = ent.handler.is_writable();
                let size = ent.handler.size_bytes();
                drop(ent);

                let ttl = if writable { 1 } else { 3600 };
                let entry_out = FuseEntryOut {
                    nodeid: ino,
                    generation: 1,
                    entry_valid: if writable { 60 } else { 3600 },
                    attr_valid: ttl,
                    entry_valid_nsec: 0,
                    attr_valid_nsec: 0,
                    attr: make_file_attr(ino, size, writable),
                };
                reply_struct(fd, ih.unique, &entry_out);
            }

            FUSE_GETATTR => {
                if ih.nodeid == FUSE_ROOT_ID {
                    let out = FuseAttrOut {
                        attr_valid: 1,
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr: make_root_dir_attr(),
                    };
                    reply_struct(fd, ih.unique, &out);
                } else if let Some(ent) = state.by_ino.get(&ih.nodeid) {
                    let writable = ent.handler.is_writable();
                    let size = ent.handler.size_bytes();
                    drop(ent);
                    let out = FuseAttrOut {
                        attr_valid: if writable { 1 } else { 3600 },
                        attr_valid_nsec: 0,
                        dummy: 0,
                        attr: make_file_attr(ih.nodeid, size, writable),
                    };
                    reply_struct(fd, ih.unique, &out);
                } else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                }
            }

            FUSE_SETATTR => {
                if body.len() < std::mem::size_of::<FuseSetAttrIn>() {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseSetAttrIn>()`.
                let sattr: FuseSetAttrIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseSetAttrIn) };
                let Some(ent) = state.by_ino.get(&ih.nodeid) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let writable = ent.handler.is_writable();
                let size = ent.handler.size_bytes();
                drop(ent);

                if !writable {
                    reply_error(fd, ih.unique, libc::EROFS);
                    continue;
                }
                if (sattr.valid & FATTR_SIZE) != 0 && sattr.size != size {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                let out = FuseAttrOut {
                    attr_valid: 1,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: make_file_attr(ih.nodeid, size, true),
                };
                reply_struct(fd, ih.unique, &out);
            }

            FUSE_OPEN => {
                if body.len() < std::mem::size_of::<FuseOpenIn>() {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseOpenIn>()`.
                let open_in: FuseOpenIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseOpenIn) };
                let Some(ent) = state.by_ino.get(&ih.nodeid) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let writable = ent.handler.is_writable();
                let dio = ent.handler.direct_io();
                drop(ent);

                let acc = (open_in.flags as i32) & libc::O_ACCMODE;
                if !writable && (acc == libc::O_WRONLY || acc == libc::O_RDWR) {
                    reply_error(fd, ih.unique, libc::EROFS);
                    continue;
                }
                let out = FuseOpenOut {
                    fh: ih.nodeid,
                    open_flags: if dio { FOPEN_DIRECT_IO } else { 0 },
                    backing_id: 0,
                };
                reply_struct(fd, ih.unique, &out);
            }

            FUSE_OPENDIR => {
                if ih.nodeid != FUSE_ROOT_ID {
                    reply_error(fd, ih.unique, libc::ENOTDIR);
                    continue;
                }
                let out = FuseOpenOut {
                    fh: FUSE_ROOT_ID,
                    open_flags: 0,
                    backing_id: 0,
                };
                reply_struct(fd, ih.unique, &out);
            }

            FUSE_READ => {
                if body.len() < std::mem::size_of::<FuseReadIn>() {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseReadIn>()`.
                let rin: FuseReadIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseReadIn) };
                let Some(ent) = state.by_ino.get(&ih.nodeid) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let handler = Arc::clone(&ent.handler);
                drop(ent);

                let file_size = handler.size_bytes();
                if rin.offset >= file_size || rin.size == 0 {
                    reply_bytes(fd, ih.unique, &[]);
                    continue;
                }
                let want = (rin.size as u64)
                    .min(file_size - rin.offset)
                    .min(read_scratch.len() as u64) as usize;

                match handler.read_at(rin.offset, &mut read_scratch[..want]) {
                    Ok(got) => reply_bytes(fd, ih.unique, &read_scratch[..got]),
                    Err(errno) => reply_error(fd, ih.unique, errno),
                }
            }

            FUSE_READDIR => {
                if ih.nodeid != FUSE_ROOT_ID || body.len() < std::mem::size_of::<FuseReadIn>() {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseReadIn>()`.
                let rin: FuseReadIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseReadIn) };
                let mut entries: Vec<(u64, u32, String)> = vec![
                    (FUSE_ROOT_ID, libc::DT_DIR as u32, ".".to_string()),
                    (FUSE_ROOT_ID, libc::DT_DIR as u32, "..".to_string()),
                ];
                let mut dyn_files: Vec<(u64, String)> = state
                    .by_ino
                    .iter()
                    .map(|r| (*r.key(), r.value().name.clone()))
                    .collect();
                dyn_files.sort_by_key(|(ino, _)| *ino);
                for (ino, name) in dyn_files {
                    entries.push((ino, libc::DT_REG as u32, name));
                }

                let start_idx = rin.offset as usize;
                let max_bytes = (rin.size as usize).min(read_scratch.len());
                let mut cursor = 0usize;
                for (idx, (ino, typ, name)) in entries.iter().enumerate().skip(start_idx) {
                    let name_bytes = name.as_bytes();
                    let raw_len = std::mem::size_of::<FuseDirentHeader>() + name_bytes.len();
                    let aligned_len = (raw_len + 7) & !7;
                    if cursor + aligned_len > max_bytes {
                        break;
                    }
                    let hdr = FuseDirentHeader {
                        ino: *ino,
                        off: (idx + 1) as u64,
                        namelen: name_bytes.len() as u32,
                        typ: *typ,
                    };
                    // SAFETY: `cursor + aligned_len <= max_bytes <= read_scratch.len()`.
                    unsafe {
                        std::ptr::write_unaligned(
                            read_scratch.as_mut_ptr().add(cursor) as *mut FuseDirentHeader,
                            hdr,
                        );
                    }
                    let name_dst = cursor + std::mem::size_of::<FuseDirentHeader>();
                    read_scratch[name_dst..name_dst + name_bytes.len()].copy_from_slice(name_bytes);
                    read_scratch[name_dst + name_bytes.len()..cursor + aligned_len].fill(0);
                    cursor += aligned_len;
                }
                reply_bytes(fd, ih.unique, &read_scratch[..cursor]);
            }

            FUSE_WRITE => {
                let hdr_sz = std::mem::size_of::<FuseWriteIn>();
                if body.len() < hdr_sz {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len() >= hdr_sz`.
                let win: FuseWriteIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseWriteIn) };
                let end_off = hdr_sz.saturating_add(win.size as usize);
                if body.len() < end_off {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                let Some(ent) = state.by_ino.get(&ih.nodeid) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let handler = Arc::clone(&ent.handler);
                drop(ent);

                if !handler.is_writable() {
                    reply_error(fd, ih.unique, libc::EROFS);
                    continue;
                }
                let payload = &body[hdr_sz..end_off];
                match handler.write_at(win.offset, payload) {
                    Ok(written) => {
                        let out = FuseWriteOut {
                            size: written as u32,
                            padding: 0,
                        };
                        reply_struct(fd, ih.unique, &out);
                    }
                    Err(errno) => reply_error(fd, ih.unique, errno),
                }
            }

            FUSE_FSYNC => {
                if let Some(ent) = state.by_ino.get(&ih.nodeid) {
                    let handler = Arc::clone(&ent.handler);
                    drop(ent);
                    match handler.sync() {
                        Ok(()) => reply_bytes(fd, ih.unique, &[]),
                        Err(errno) => reply_error(fd, ih.unique, errno),
                    }
                } else {
                    reply_bytes(fd, ih.unique, &[]);
                }
            }

            FUSE_FALLOCATE => {
                if body.len() < std::mem::size_of::<FuseFallocateIn>() {
                    reply_error(fd, ih.unique, libc::EINVAL);
                    continue;
                }
                // SAFETY: `body.len()` checked against `size_of::<FuseFallocateIn>()`.
                let fin: FuseFallocateIn =
                    unsafe { std::ptr::read_unaligned(body.as_ptr() as *const FuseFallocateIn) };
                let Some(ent) = state.by_ino.get(&ih.nodeid) else {
                    reply_error(fd, ih.unique, libc::ENOENT);
                    continue;
                };
                let writable = ent.handler.is_writable();
                let size = ent.handler.size_bytes();
                drop(ent);

                if !writable {
                    reply_error(fd, ih.unique, libc::EROFS);
                } else if fin.mode == 0 && fin.offset.saturating_add(fin.length) <= size {
                    reply_bytes(fd, ih.unique, &[]);
                } else {
                    // Reject punch-hole/zero-range offload with EOPNOTSUPP so `/dev/loop` writes
                    // explicit zeros over non-zero base chunks.
                    reply_error(fd, ih.unique, libc::EOPNOTSUPP);
                }
            }

            FUSE_STATFS => {
                let st = FuseKstatfs {
                    blocks: 1 << 26,
                    bfree: 1 << 25,
                    bavail: 1 << 25,
                    files: 1 << 20,
                    ffree: 1 << 19,
                    bsize: 4096,
                    namelen: 255,
                    frsize: 4096,
                    padding: 0,
                    spare: [0; 6],
                };
                reply_struct(fd, ih.unique, &st);
            }

            FUSE_FLUSH | FUSE_RELEASE | FUSE_RELEASEDIR | FUSE_FSYNCDIR => {
                reply_bytes(fd, ih.unique, &[]);
            }

            FUSE_FORGET | FUSE_BATCH_FORGET | FUSE_INTERRUPT => {
                // FUSE protocol specifies no reply for FORGET / BATCH_FORGET / INTERRUPT.
            }

            FUSE_DESTROY => {
                reply_bytes(fd, ih.unique, &[]);
                break;
            }

            _ => {
                reply_error(fd, ih.unique, libc::ENOSYS);
            }
        }
    }
}

#[inline]
fn make_root_dir_attr() -> FuseAttr {
    FuseAttr {
        ino: FUSE_ROOT_ID,
        size: 4096,
        blocks: 8,
        atime: 1_700_000_000,
        mtime: 1_700_000_000,
        ctime: 1_700_000_000,
        mode: libc::S_IFDIR | 0o755,
        nlink: 2,
        blksize: 4096,
        ..FuseAttr::default()
    }
}

#[inline]
fn make_file_attr(ino: u64, size: u64, writable: bool) -> FuseAttr {
    let perm = if writable { 0o644 } else { 0o444 };
    FuseAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: 1_700_000_000,
        mtime: 1_700_000_000,
        ctime: 1_700_000_000,
        mode: libc::S_IFREG | perm,
        nlink: 1,
        blksize: 4096,
        ..FuseAttr::default()
    }
}

#[inline]
fn write_all_fuse_fd(fd: i32, mut buf: &[u8]) {
    while !buf.is_empty() {
        // SAFETY: `fd` is an open `/dev/fuse` fd and `buf` is valid for `buf.len()` bytes.
        let rc = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if rc > 0 {
            buf = &buf[rc as usize..];
        } else if rc == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            break;
        }
    }
}

#[inline]
fn reply_error(fd: i32, unique: u64, errno_pos: i32) {
    let err = if errno_pos > 0 { -errno_pos } else { errno_pos };
    let oh = FuseOutHeader {
        len: std::mem::size_of::<FuseOutHeader>() as u32,
        error: err,
        unique,
    };
    // SAFETY: `FuseOutHeader` is a padding-free `#[repr(C)]` struct of size 16.
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            &oh as *const FuseOutHeader as *const u8,
            std::mem::size_of::<FuseOutHeader>(),
        )
    };
    write_all_fuse_fd(fd, hdr_bytes);
}

#[inline]
fn reply_struct<T: Copy>(fd: i32, unique: u64, val: &T) {
    // SAFETY: Caller passes initialized `#[repr(C)]` FUSE output structs without uninitialized padding.
    let bytes = unsafe {
        std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>())
    };
    reply_bytes(fd, unique, bytes);
}

#[inline]
fn reply_bytes(fd: i32, unique: u64, payload: &[u8]) {
    let oh = FuseOutHeader {
        len: (std::mem::size_of::<FuseOutHeader>() + payload.len()) as u32,
        error: 0,
        unique,
    };
    // SAFETY: `FuseOutHeader` is a padding-free `#[repr(C)]` struct of size 16.
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            &oh as *const FuseOutHeader as *const u8,
            std::mem::size_of::<FuseOutHeader>(),
        )
    };
    if payload.is_empty() {
        write_all_fuse_fd(fd, hdr_bytes);
        return;
    }
    loop {
        let iov = [
            libc::iovec {
                iov_base: hdr_bytes.as_ptr() as *mut libc::c_void,
                iov_len: hdr_bytes.len(),
            },
            libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            },
        ];
        // SAFETY: Both `iov` slices remain valid for the duration of `writev`.
        let rc = unsafe { libc::writev(fd, iov.as_ptr(), 2) };
        if rc >= 0 {
            let written = rc as usize;
            let total = hdr_bytes.len() + payload.len();
            if written < total {
                let mut combined = Vec::with_capacity(total - written);
                if written < hdr_bytes.len() {
                    combined.extend_from_slice(&hdr_bytes[written..]);
                    combined.extend_from_slice(payload);
                } else {
                    combined.extend_from_slice(&payload[written - hdr_bytes.len()..]);
                }
                write_all_fuse_fd(fd, &combined);
            }
            break;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            continue;
        }
        break;
    }
}
