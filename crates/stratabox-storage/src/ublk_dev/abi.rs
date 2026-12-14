//! Linux `<linux/io_uring.h>` (`SQE128` / `CQE32`) and `<linux/ublk_cmd.h>` kernel ABI definitions.
//!
//! All structures use `#[repr(C)]` with compile-time layout assertions verified against the Linux
//! UAPI headers using `libc` primitives only.

use std::path::PathBuf;

pub use libc::{SYS_io_uring_enter, SYS_io_uring_setup};

// ---------------------------------------------------------------------------
// `<asm-generic/ioctl.h>` encoding helpers
// ---------------------------------------------------------------------------

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;

const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u32, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
}

const fn ior<T>(ty: u8, nr: u32) -> u32 {
    ioc(IOC_READ, ty, nr, std::mem::size_of::<T>())
}

const fn iowr<T>(ty: u8, nr: u32) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

// ---------------------------------------------------------------------------
// `<linux/io_uring.h>` constants and structures
// ---------------------------------------------------------------------------

pub const IORING_SETUP_IOPOLL: u32 = 1 << 0;
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;

pub const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;

pub const IORING_OFF_SQ_RING: libc::off_t = 0;
pub const IORING_OFF_CQ_RING: libc::off_t = 0x0800_0000;
pub const IORING_OFF_SQES: libc::off_t = 0x1000_0000;

pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_SQ_NEED_WAKEUP: u32 = 1 << 0;
pub const IORING_CQE_F_SKIP: u32 = 1 << 5;

pub const IORING_OP_POLL_ADD: u8 = 6;
pub const IORING_OP_URING_CMD: u8 = 46;
pub const IORING_OP_URING_CMD128: u8 = 65;

/// `<linux/io_uring.h>` `struct io_sqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoSqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub array: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `<linux/io_uring.h>` `struct io_cqring_offsets` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoCqringOffsets {
    pub head: u32,
    pub tail: u32,
    pub ring_mask: u32,
    pub ring_entries: u32,
    pub overflow: u32,
    pub cqes: u32,
    pub flags: u32,
    pub resv1: u32,
    pub user_addr: u64,
}

/// `<linux/io_uring.h>` `struct io_uring_params` (120 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringParams {
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub features: u32,
    pub wq_fd: u32,
    pub resv: [u32; 3],
    pub sq_off: IoSqringOffsets,
    pub cq_off: IoCqringOffsets,
}

/// 128-byte submission queue entry used when `IORING_SETUP_SQE128` is enabled.
///
/// The inline `cmd` region starts at byte offset 48 and provides 80 bytes for
/// `IORING_OP_URING_CMD` payloads (`UblksrvCtrlCmd` or `UblksrvIoCmd`).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct IoUringSqe128 {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub cmd_op: u32,
    pub pad1: u32,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub cmd: [u8; 80],
}

impl Default for IoUringSqe128 {
    fn default() -> Self {
        // SAFETY: `IoUringSqe128` is a plain `#[repr(C)]` integer/byte array POD struct.
        unsafe { std::mem::zeroed() }
    }
}

/// 32-byte completion queue entry used when `IORING_SETUP_CQE32` is enabled.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct IoUringCqe32 {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
    pub big_cqe: [u64; 2],
}

// ---------------------------------------------------------------------------
// `<linux/ublk_cmd.h>` paths, constants, and structures
// ---------------------------------------------------------------------------

pub const UBLK_CONTROL_PATH: &str = "/dev/ublk-control";
pub const UBLK_SECTOR_SHIFT: u32 = 9;
pub const UBLK_SECTOR_SIZE: u64 = 1 << UBLK_SECTOR_SHIFT;
pub const UBLK_LOGICAL_BLOCK_SHIFT: u8 = 12;
pub const UBLK_LOGICAL_BLOCK_SIZE: u64 = 1 << UBLK_LOGICAL_BLOCK_SHIFT;
pub const UBLK_OPT_IO_SHIFT: u8 = 18;
pub const UBLK_DEFAULT_MAX_IO_BYTES: u32 = 256 * 1024;
pub const UBLK_DEFAULT_QUEUE_DEPTH: u16 = 64;
pub const UBLK_MAX_QUEUE_DEPTH: u16 = 4096;

pub const UBLKSRV_CMD_BUF_OFFSET: libc::off_t = 0;
pub const UBLKSRV_IO_BUF_OFFSET: libc::off_t = 0x8000_0000;

/// Format `/dev/ublkc{dev_id}` character control/queue path.
pub fn ublk_char_dev_path(dev_id: u32) -> PathBuf {
    PathBuf::from(format!("/dev/ublkc{dev_id}"))
}

/// Format `/dev/ublkb{dev_id}` kernel block device path.
pub fn ublk_block_dev_path(dev_id: u32) -> PathBuf {
    PathBuf::from(format!("/dev/ublkb{dev_id}"))
}

// Legacy admin opcodes (Linux 6.0+)
pub const UBLK_CMD_GET_QUEUE_AFFINITY: u32 = 0x01;
pub const UBLK_CMD_GET_DEV_INFO: u32 = 0x02;
pub const UBLK_CMD_ADD_DEV: u32 = 0x04;
pub const UBLK_CMD_DEL_DEV: u32 = 0x05;
pub const UBLK_CMD_START_DEV: u32 = 0x06;
pub const UBLK_CMD_STOP_DEV: u32 = 0x07;
pub const UBLK_CMD_SET_PARAMS: u32 = 0x08;
pub const UBLK_CMD_GET_PARAMS: u32 = 0x09;
pub const UBLK_CMD_START_USER_RECOVERY: u32 = 0x10;
pub const UBLK_CMD_END_USER_RECOVERY: u32 = 0x11;
pub const UBLK_CMD_GET_DEV_INFO2: u32 = 0x12;

// Ioctl-encoded admin opcodes (`UBLK_F_CMD_IOCTL_ENCODE`, Linux 6.3+)
pub const UBLK_U_CMD_GET_QUEUE_AFFINITY: u32 =
    ior::<UblksrvCtrlCmd>(b'u', UBLK_CMD_GET_QUEUE_AFFINITY);
pub const UBLK_U_CMD_GET_DEV_INFO: u32 = ior::<UblksrvCtrlCmd>(b'u', UBLK_CMD_GET_DEV_INFO);
pub const UBLK_U_CMD_ADD_DEV: u32 = iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_ADD_DEV);
pub const UBLK_U_CMD_DEL_DEV: u32 = iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_DEL_DEV);
pub const UBLK_U_CMD_START_DEV: u32 = iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_START_DEV);
pub const UBLK_U_CMD_STOP_DEV: u32 = iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_STOP_DEV);
pub const UBLK_U_CMD_SET_PARAMS: u32 = iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_SET_PARAMS);
pub const UBLK_U_CMD_GET_PARAMS: u32 = ior::<UblksrvCtrlCmd>(b'u', UBLK_CMD_GET_PARAMS);
pub const UBLK_U_CMD_START_USER_RECOVERY: u32 =
    iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_START_USER_RECOVERY);
pub const UBLK_U_CMD_END_USER_RECOVERY: u32 =
    iowr::<UblksrvCtrlCmd>(b'u', UBLK_CMD_END_USER_RECOVERY);
pub const UBLK_U_CMD_GET_DEV_INFO2: u32 = ior::<UblksrvCtrlCmd>(b'u', UBLK_CMD_GET_DEV_INFO2);
pub const UBLK_U_CMD_GET_FEATURES: u32 = ior::<UblksrvCtrlCmd>(b'u', 0x13);
pub const UBLK_U_CMD_QUIESCE_DEV: u32 = iowr::<UblksrvCtrlCmd>(b'u', 0x16);

// Legacy and ioctl-encoded queue I/O opcodes
pub const UBLK_IO_FETCH_REQ: u32 = 0x20;
pub const UBLK_IO_COMMIT_AND_FETCH_REQ: u32 = 0x21;
pub const UBLK_IO_NEED_GET_DATA: u32 = 0x22;

pub const UBLK_U_IO_FETCH_REQ: u32 = iowr::<UblksrvIoCmd>(b'u', UBLK_IO_FETCH_REQ);
pub const UBLK_U_IO_COMMIT_AND_FETCH_REQ: u32 =
    iowr::<UblksrvIoCmd>(b'u', UBLK_IO_COMMIT_AND_FETCH_REQ);
pub const UBLK_U_IO_NEED_GET_DATA: u32 = iowr::<UblksrvIoCmd>(b'u', UBLK_IO_NEED_GET_DATA);

// Queue CQE completion statuses
pub const UBLK_IO_RES_OK: i32 = 0;
pub const UBLK_IO_RES_NEED_GET_DATA: i32 = 1;
pub const UBLK_IO_RES_ABORT: i32 = -libc::ENODEV;

// Block request opcodes in `UblksrvIoDesc::op_flags & 0xff`
pub const UBLK_IO_OP_READ: u8 = 0;
pub const UBLK_IO_OP_WRITE: u8 = 1;
pub const UBLK_IO_OP_FLUSH: u8 = 2;
pub const UBLK_IO_OP_DISCARD: u8 = 3;
pub const UBLK_IO_OP_WRITE_SAME: u8 = 4;
pub const UBLK_IO_OP_WRITE_ZEROES: u8 = 5;

// Device capability flags
pub const UBLK_F_SUPPORT_ZERO_COPY: u64 = 1 << 0;
pub const UBLK_F_URING_CMD_COMP_IN_TASK: u64 = 1 << 1;
pub const UBLK_F_NEED_GET_DATA: u64 = 1 << 2;
pub const UBLK_F_USER_RECOVERY: u64 = 1 << 3;
pub const UBLK_F_USER_RECOVERY_REISSUE: u64 = 1 << 4;
pub const UBLK_F_UNPRIVILEGED_DEV: u64 = 1 << 5;
pub const UBLK_F_CMD_IOCTL_ENCODE: u64 = 1 << 6;
pub const UBLK_F_USER_COPY: u64 = 1 << 7;
pub const UBLK_F_QUIESCE: u64 = 1 << 12;
pub const UBLK_F_NO_AUTO_PART_SCAN: u64 = 1 << 18;

// Device lifecycle states (`UblksrvCtrlDevInfo::state`)
pub const UBLK_S_DEV_DEAD: u16 = 0;
pub const UBLK_S_DEV_LIVE: u16 = 1;
pub const UBLK_S_DEV_QUIESCED: u16 = 2;
pub const UBLK_S_DEV_FAIL_IO: u16 = 3;

// `UblkParamBasic::attrs` and `UblkParams::types` flags
pub const UBLK_ATTR_READ_ONLY: u32 = 1 << 0;
pub const UBLK_ATTR_ROTATIONAL: u32 = 1 << 1;
pub const UBLK_ATTR_VOLATILE_CACHE: u32 = 1 << 2;
pub const UBLK_ATTR_FUA: u32 = 1 << 3;

pub const UBLK_PARAM_TYPE_BASIC: u32 = 1 << 0;
pub const UBLK_PARAM_TYPE_DISCARD: u32 = 1 << 1;
pub const UBLK_PARAM_TYPE_DEVT: u32 = 1 << 2;
pub const UBLK_PARAM_TYPE_ZONED: u32 = 1 << 3;
pub const UBLK_PARAM_TYPE_DMA_ALIGN: u32 = 1 << 4;
pub const UBLK_PARAM_TYPE_SEGMENT: u32 = 1 << 5;
pub const UBLK_PARAM_TYPE_INTEGRITY: u32 = 1 << 6;

/// Compatible `ublk_params` prefix length covering `len`, `types`, `basic`, `discard`, and `devt`
/// (80 bytes, accepted by all Linux 6.0+ `ublk_drv` kernels).
pub const UBLK_PARAMS_V1_LEN: usize = 80;

/// Select ioctl-encoded or legacy opcode based on negotiated `UBLK_F_CMD_IOCTL_ENCODE`.
#[inline]
pub const fn select_ublk_opcode(ioctl_encode: bool, ioctl_op: u32, legacy_op: u32) -> u32 {
    if ioctl_encode {
        ioctl_op
    } else {
        legacy_op
    }
}

/// `<linux/ublk_cmd.h>` `struct ublksrv_ctrl_cmd` (32 bytes, placed in `IoUringSqe128::cmd`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblksrvCtrlCmd {
    pub dev_id: u32,
    pub queue_id: u16,
    pub len: u16,
    pub addr: u64,
    pub data: [u64; 1],
    pub dev_path_len: u16,
    pub pad: u16,
    pub reserved: u32,
}

/// `<linux/ublk_cmd.h>` `struct ublksrv_ctrl_dev_info` (64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblksrvCtrlDevInfo {
    pub nr_hw_queues: u16,
    pub queue_depth: u16,
    pub state: u16,
    pub pad0: u16,
    pub max_io_buf_bytes: u32,
    pub dev_id: u32,
    pub ublksrv_pid: i32,
    pub pad1: u32,
    pub flags: u64,
    pub ublksrv_flags: u64,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub reserved1: u64,
    pub reserved2: u64,
}

/// `<linux/ublk_cmd.h>` `struct ublksrv_io_desc` (24 bytes, `PROT_READ` mmap from `/dev/ublkcN`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblksrvIoDesc {
    pub op_flags: u32,
    pub nr_sectors: u32,
    pub start_sector: u64,
    pub addr: u64,
}

impl UblksrvIoDesc {
    #[inline]
    pub const fn op(&self) -> u8 {
        (self.op_flags & 0xff) as u8
    }

    #[inline]
    pub const fn flags(&self) -> u32 {
        self.op_flags >> 8
    }
}

/// `<linux/ublk_cmd.h>` `struct ublksrv_io_cmd` (16 bytes, placed in `IoUringSqe128::cmd`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblksrvIoCmd {
    pub q_id: u16,
    pub tag: u16,
    pub result: i32,
    pub addr: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamBasic {
    pub attrs: u32,
    pub logical_bs_shift: u8,
    pub physical_bs_shift: u8,
    pub io_opt_shift: u8,
    pub io_min_shift: u8,
    pub max_sectors: u32,
    pub chunk_sectors: u32,
    pub dev_sectors: u64,
    pub virt_boundary_mask: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamDiscard {
    pub discard_alignment: u32,
    pub discard_granularity: u32,
    pub max_discard_sectors: u32,
    pub max_write_zeroes_sectors: u32,
    pub max_discard_segments: u16,
    pub reserved0: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamDevt {
    pub char_major: u32,
    pub char_minor: u32,
    pub disk_major: u32,
    pub disk_minor: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamZoned {
    pub max_open_zones: u32,
    pub max_active_zones: u32,
    pub max_zone_append_sectors: u32,
    pub reserved: [u8; 20],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamDmaAlign {
    pub alignment: u32,
    pub pad: [u8; 4],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamSegment {
    pub seg_boundary_mask: u64,
    pub max_segment_size: u32,
    pub max_segments: u16,
    pub pad: [u8; 2],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParamIntegrity {
    pub flags: u32,
    pub max_integrity_segments: u16,
    pub interval_exp: u8,
    pub metadata_size: u8,
    pub pi_offset: u8,
    pub csum_type: u8,
    pub tag_size: u8,
    pub pad: [u8; 5],
}

/// `<linux/ublk_cmd.h>` `struct ublk_params` (152 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UblkParams {
    pub len: u32,
    pub types: u32,
    pub basic: UblkParamBasic,
    pub discard: UblkParamDiscard,
    pub devt: UblkParamDevt,
    pub zoned: UblkParamZoned,
    pub dma: UblkParamDmaAlign,
    pub seg: UblkParamSegment,
    pub integrity: UblkParamIntegrity,
}

const _: () = {
    assert!(std::mem::size_of::<IoSqringOffsets>() == 40);
    assert!(std::mem::size_of::<IoCqringOffsets>() == 40);
    assert!(std::mem::size_of::<IoUringParams>() == 120);
    assert!(std::mem::size_of::<IoUringSqe128>() == 128);
    assert!(std::mem::offset_of!(IoUringSqe128, cmd_op) == 8);
    assert!(std::mem::offset_of!(IoUringSqe128, cmd) == 48);
    assert!(std::mem::size_of::<IoUringCqe32>() == 32);

    assert!(std::mem::size_of::<UblksrvCtrlCmd>() == 32);
    assert!(std::mem::size_of::<UblksrvCtrlDevInfo>() == 64);
    assert!(std::mem::size_of::<UblksrvIoDesc>() == 24);
    assert!(std::mem::size_of::<UblksrvIoCmd>() == 16);
    assert!(std::mem::size_of::<UblkParamBasic>() == 32);
    assert!(std::mem::size_of::<UblkParamDiscard>() == 20);
    assert!(std::mem::size_of::<UblkParamDevt>() == 16);
    assert!(std::mem::size_of::<UblkParamZoned>() == 32);
    assert!(std::mem::size_of::<UblkParamDmaAlign>() == 8);
    assert!(std::mem::size_of::<UblkParamSegment>() == 16);
    assert!(std::mem::size_of::<UblkParamIntegrity>() == 16);
    assert!(std::mem::size_of::<UblkParams>() == 152);
    assert!(std::mem::offset_of!(UblkParams, zoned) == 76);

    assert!(UBLK_U_CMD_GET_QUEUE_AFFINITY == 0x8020_7501);
    assert!(UBLK_U_CMD_GET_DEV_INFO == 0x8020_7502);
    assert!(UBLK_U_CMD_ADD_DEV == 0xc020_7504);
    assert!(UBLK_U_CMD_DEL_DEV == 0xc020_7505);
    assert!(UBLK_U_CMD_START_DEV == 0xc020_7506);
    assert!(UBLK_U_CMD_STOP_DEV == 0xc020_7507);
    assert!(UBLK_U_CMD_SET_PARAMS == 0xc020_7508);
    assert!(UBLK_U_CMD_GET_PARAMS == 0x8020_7509);
    assert!(UBLK_U_CMD_START_USER_RECOVERY == 0xc020_7510);
    assert!(UBLK_U_CMD_END_USER_RECOVERY == 0xc020_7511);
    assert!(UBLK_U_IO_FETCH_REQ == 0xc010_7520);
    assert!(UBLK_U_IO_COMMIT_AND_FETCH_REQ == 0xc010_7521);
    assert!(UBLK_U_IO_NEED_GET_DATA == 0xc010_7522);
};
