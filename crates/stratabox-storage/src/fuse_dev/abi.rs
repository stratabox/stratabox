//! Linux `/dev/fuse` (`<linux/fuse.h>`, protocol major 7) opcodes, flags, and `#[repr(C)]` wire types.

pub(super) const FUSE_KERNEL_VERSION: u32 = 7;
pub(super) const FUSE_MAX_MINOR_SUPPORTED: u32 = 36;
pub(super) const FUSE_ROOT_ID: u64 = 1;

// FUSE opcodes (`<linux/fuse.h>`)
pub(super) const FUSE_LOOKUP: u32 = 1;
pub(super) const FUSE_FORGET: u32 = 2;
pub(super) const FUSE_GETATTR: u32 = 3;
pub(super) const FUSE_SETATTR: u32 = 4;
pub(super) const FUSE_OPEN: u32 = 14;
pub(super) const FUSE_READ: u32 = 15;
pub(super) const FUSE_WRITE: u32 = 16;
pub(super) const FUSE_STATFS: u32 = 17;
pub(super) const FUSE_RELEASE: u32 = 18;
pub(super) const FUSE_FSYNC: u32 = 20;
pub(super) const FUSE_FLUSH: u32 = 25;
pub(super) const FUSE_INIT: u32 = 26;
pub(super) const FUSE_OPENDIR: u32 = 27;
pub(super) const FUSE_READDIR: u32 = 28;
pub(super) const FUSE_RELEASEDIR: u32 = 29;
pub(super) const FUSE_FSYNCDIR: u32 = 30;
pub(super) const FUSE_INTERRUPT: u32 = 36;
pub(super) const FUSE_DESTROY: u32 = 38;
pub(super) const FUSE_BATCH_FORGET: u32 = 42;
pub(super) const FUSE_FALLOCATE: u32 = 43;

// FUSE INIT & OPEN flags
pub(super) const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub(super) const FUSE_ASYNC_READ: u32 = 1 << 0;
pub(super) const FUSE_BIG_WRITES: u32 = 1 << 5;
pub(super) const FUSE_ASYNC_DIO: u32 = 1 << 15;
pub(super) const FUSE_PARALLEL_DIROPS: u32 = 1 << 18;
pub(super) const FUSE_MAX_PAGES: u32 = 1 << 22;

pub(super) const FATTR_SIZE: u32 = 1 << 3;

/// Maximum I/O payload negotiated per FUSE read/write request (`64 * 4 KiB = 256 KiB`).
pub(super) const FUSE_MAX_IO_PAGES: u16 = 64;
pub(super) const FUSE_MAX_IO_BYTES: u32 = (FUSE_MAX_IO_PAGES as u32) * 4096;
/// Per-worker request buffer (`256 KiB + 16 KiB` headroom for headers).
pub(super) const FUSE_REQ_BUF_CAP: usize = (FUSE_MAX_IO_BYTES as usize) + 16 * 1024;
pub(super) const DEFAULT_FUSE_WORKERS: usize = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseInHeader {
    pub(super) len: u32,
    pub(super) opcode: u32,
    pub(super) unique: u64,
    pub(super) nodeid: u64,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) pid: u32,
    pub(super) total_extlen: u16,
    pub(super) padding: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseOutHeader {
    pub(super) len: u32,
    pub(super) error: i32,
    pub(super) unique: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseAttr {
    pub(super) ino: u64,
    pub(super) size: u64,
    pub(super) blocks: u64,
    pub(super) atime: u64,
    pub(super) mtime: u64,
    pub(super) ctime: u64,
    pub(super) atimensec: u32,
    pub(super) mtimensec: u32,
    pub(super) ctimensec: u32,
    pub(super) mode: u32,
    pub(super) nlink: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) rdev: u32,
    pub(super) blksize: u32,
    pub(super) flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseEntryOut {
    pub(super) nodeid: u64,
    pub(super) generation: u64,
    pub(super) entry_valid: u64,
    pub(super) attr_valid: u64,
    pub(super) entry_valid_nsec: u32,
    pub(super) attr_valid_nsec: u32,
    pub(super) attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseAttrOut {
    pub(super) attr_valid: u64,
    pub(super) attr_valid_nsec: u32,
    pub(super) dummy: u32,
    pub(super) attr: FuseAttr,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseInitInPrefix {
    pub(super) major: u32,
    pub(super) minor: u32,
    pub(super) max_readahead: u32,
    pub(super) flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseInitOut {
    pub(super) major: u32,
    pub(super) minor: u32,
    pub(super) max_readahead: u32,
    pub(super) flags: u32,
    pub(super) max_background: u16,
    pub(super) congestion_threshold: u16,
    pub(super) max_write: u32,
    pub(super) time_gran: u32,
    pub(super) max_pages: u16,
    pub(super) map_alignment: u16,
    pub(super) flags2: u32,
    pub(super) max_stack_depth: u32,
    pub(super) request_timeout: u16,
    pub(super) unused: [u16; 11],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseOpenIn {
    pub(super) flags: u32,
    pub(super) open_flags: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseOpenOut {
    pub(super) fh: u64,
    pub(super) open_flags: u32,
    pub(super) backing_id: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseReadIn {
    pub(super) fh: u64,
    pub(super) offset: u64,
    pub(super) size: u32,
    pub(super) read_flags: u32,
    pub(super) lock_owner: u64,
    pub(super) flags: u32,
    pub(super) padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseWriteIn {
    pub(super) fh: u64,
    pub(super) offset: u64,
    pub(super) size: u32,
    pub(super) write_flags: u32,
    pub(super) lock_owner: u64,
    pub(super) flags: u32,
    pub(super) padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseWriteOut {
    pub(super) size: u32,
    pub(super) padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseSetAttrIn {
    pub(super) valid: u32,
    pub(super) padding: u32,
    pub(super) fh: u64,
    pub(super) size: u64,
    pub(super) lock_owner: u64,
    pub(super) atime: u64,
    pub(super) mtime: u64,
    pub(super) ctime: u64,
    pub(super) atimensec: u32,
    pub(super) mtimensec: u32,
    pub(super) ctimensec: u32,
    pub(super) mode: u32,
    pub(super) unused4: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) unused5: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseFallocateIn {
    pub(super) fh: u64,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) mode: u32,
    pub(super) padding: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseKstatfs {
    pub(super) blocks: u64,
    pub(super) bfree: u64,
    pub(super) bavail: u64,
    pub(super) files: u64,
    pub(super) ffree: u64,
    pub(super) bsize: u32,
    pub(super) namelen: u32,
    pub(super) frsize: u32,
    pub(super) padding: u32,
    pub(super) spare: [u32; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FuseDirentHeader {
    pub(super) ino: u64,
    pub(super) off: u64,
    pub(super) namelen: u32,
    pub(super) typ: u32,
}

// Compile-time ABI layout verification against `/usr/include/linux/fuse.h`.
const _: () = {
    assert!(std::mem::size_of::<FuseInHeader>() == 40);
    assert!(std::mem::size_of::<FuseOutHeader>() == 16);
    assert!(std::mem::size_of::<FuseAttr>() == 88);
    assert!(std::mem::size_of::<FuseEntryOut>() == 128);
    assert!(std::mem::size_of::<FuseAttrOut>() == 104);
    assert!(std::mem::size_of::<FuseInitOut>() == 64);
    assert!(std::mem::size_of::<FuseOpenIn>() == 8);
    assert!(std::mem::size_of::<FuseOpenOut>() == 16);
    assert!(std::mem::size_of::<FuseReadIn>() == 40);
    assert!(std::mem::size_of::<FuseWriteIn>() == 40);
    assert!(std::mem::size_of::<FuseWriteOut>() == 8);
    assert!(std::mem::size_of::<FuseSetAttrIn>() == 88);
    assert!(std::mem::size_of::<FuseFallocateIn>() == 32);
    assert!(std::mem::size_of::<FuseKstatfs>() == 80);
    assert!(std::mem::size_of::<FuseDirentHeader>() == 24);
};
