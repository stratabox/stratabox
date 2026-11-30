//! Native Linux XFS (`pquota`) and ext4/f2fs (`prjquota`) project quota enforcement
//! via `FS_IOC_FSGETXATTR` / `FS_IOC_FSSETXATTR` and `quotactl` / `quotactl_fd`.

use super::loopback::resolve_backing_mount;
use super::{ActiveScratchQuota, ActiveScratchQuotaInner, ProjectIdPool, ScratchQuotaLimits};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;
use stratabox_proto::error::ApiError;

// Linux `<linux/fs.h>` `fsxattr` ioctl ABI
const FS_XFLAG_PROJINHERIT: u32 = 0x0000_0200;
/// `_IOR('X', 31, struct fsxattr)` (`sizeof(struct fsxattr) == 28`).
const FS_IOC_FSGETXATTR: libc::Ioctl = 0x801c_581f_u32 as libc::Ioctl;
/// `_IOW('X', 32, struct fsxattr)` (`sizeof(struct fsxattr) == 28`).
const FS_IOC_FSSETXATTR: libc::Ioctl = 0x401c_5820_u32 as libc::Ioctl;

/// Linux `struct fsxattr` (`<linux/fs.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsXattr {
    pub fsx_xflags: u32,
    pub fsx_extsize: u32,
    pub fsx_nextents: u32,
    pub fsx_projid: u32,
    pub fsx_cowextsize: u32,
    pub fsx_pad: [u8; 8],
}

impl FsXattr {
    /// Returns `true` if `FS_XFLAG_PROJINHERIT` is set on this inode.
    pub fn has_projinherit(&self) -> bool {
        (self.fsx_xflags & FS_XFLAG_PROJINHERIT) != 0
    }
}

// Linux `<linux/quota.h>` and `<linux/dqblk_xfs.h>` `quotactl(2)` ABI
pub(super) const PRJQUOTA: u32 = 2;
#[cfg(test)]
pub(super) const Q_GETQUOTA: u32 = 0x0080_0007;
pub(super) const Q_SETQUOTA: u32 = 0x0080_0008;
const QIF_BLIMITS: u32 = 1 << 0;
const QIF_ILIMITS: u32 = 1 << 2;

const XQM_CMD_BASE: u32 = (b'X' as u32) << 8;
#[cfg(test)]
pub(super) const Q_XGETQUOTA: u32 = XQM_CMD_BASE + 3;
pub(super) const Q_XSETQLIM: u32 = XQM_CMD_BASE + 4;
pub(super) const Q_XGETQSTATV: u32 = XQM_CMD_BASE + 8;

const FS_DQUOT_VERSION: i8 = 1;
const FS_PROJ_QUOTA: i8 = 1 << 1;
const FS_DQ_ISOFT: u16 = 1 << 0;
const FS_DQ_IHARD: u16 = 1 << 1;
const FS_DQ_BSOFT: u16 = 1 << 2;
const FS_DQ_BHARD: u16 = 1 << 3;

const FS_QSTATV_VERSION1: i8 = 1;
const FS_QUOTA_PDQ_ENFD: u16 = 1 << 5;

#[inline]
pub(super) const fn qcmd(cmd: u32, qtype: u32) -> libc::c_int {
    ((cmd << 8) | (qtype & 0x00ff)) as libc::c_int
}

/// Linux `struct if_dqblk` (`<linux/quota.h>`): block limits are in 1 KiB (`QIF_DQBLKSIZE`) units.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct IfDqblk {
    dqb_bhardlimit: u64,
    dqb_bsoftlimit: u64,
    dqb_curspace: u64,
    dqb_ihardlimit: u64,
    dqb_isoftlimit: u64,
    dqb_curinodes: u64,
    dqb_btime: u64,
    dqb_itime: u64,
    dqb_valid: u32,
}

/// Linux `struct fs_disk_quota` (`<linux/dqblk_xfs.h>`): block limits are in 512-byte BBs.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FsDiskQuota {
    d_version: i8,
    d_flags: i8,
    d_fieldmask: u16,
    d_id: u32,
    d_blk_hardlimit: u64,
    d_blk_softlimit: u64,
    d_ino_hardlimit: u64,
    d_ino_softlimit: u64,
    d_bcount: u64,
    d_icount: u64,
    d_itimer: i32,
    d_btimer: i32,
    d_iwarns: u16,
    d_bwarns: u16,
    d_itimer_hi: i8,
    d_btimer_hi: i8,
    d_rtbtimer_hi: i8,
    d_padding2: i8,
    d_rtb_hardlimit: u64,
    d_rtb_softlimit: u64,
    d_rtbcount: u64,
    d_rtbtimer: i32,
    d_rtbwarns: u16,
    d_padding3: i16,
    d_padding4: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FsQfileStatV {
    qfs_ino: u64,
    qfs_nblks: u64,
    qfs_nextents: u32,
    qfs_pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct FsQuotaStatV {
    qs_version: i8,
    qs_pad1: u8,
    qs_flags: u16,
    qs_incoredqs: u32,
    qs_uquota: FsQfileStatV,
    qs_gquota: FsQfileStatV,
    qs_pquota: FsQfileStatV,
    qs_btimelimit: i32,
    qs_itimelimit: i32,
    qs_rtbtimelimit: i32,
    qs_bwarnlimit: u16,
    qs_iwarnlimit: u16,
    qs_rtbwarnlimit: u16,
    qs_pad3: u16,
    qs_pad4: u32,
    qs_pad2: [u64; 7],
}

const _: () = {
    assert!(std::mem::size_of::<FsXattr>() == 28);
    assert!(std::mem::size_of::<IfDqblk>() == 72);
    assert!(std::mem::size_of::<FsDiskQuota>() == 112);
    assert!(std::mem::size_of::<FsQfileStatV>() == 24);
    assert!(std::mem::size_of::<FsQuotaStatV>() == 160);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NativeQuotaFsKind {
    Xfs,
    VfsGeneric,
}

pub(super) enum NativeQuotaError {
    Unsupported(String),
    Fatal(ApiError),
}

struct ProjIdRollbackGuard {
    pool: Arc<ProjectIdPool>,
    projid: Option<u32>,
}

impl ProjIdRollbackGuard {
    fn new(pool: Arc<ProjectIdPool>, projid: u32) -> Self {
        Self {
            pool,
            projid: Some(projid),
        }
    }

    fn disarm(&mut self) -> u32 {
        self.projid.take().expect("projid present")
    }
}

impl Drop for ProjIdRollbackGuard {
    fn drop(&mut self) {
        if let Some(id) = self.projid.take() {
            self.pool.release(id);
        }
    }
}

/// Read Linux `FsXattr` (`FS_IOC_FSGETXATTR`) for a directory or regular file.
pub fn read_fsxattr(path: &Path) -> io::Result<FsXattr> {
    let fd = open_path_for_fsxattr(path)?;
    get_fsxattr_fd(fd.as_raw_fd())
}

fn open_path_for_fsxattr(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_path` is NUL-terminated; returned fd is checked `< 0` before `OwnedFd::from_raw_fd`.
    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn get_fsxattr_fd(fd: libc::c_int) -> io::Result<FsXattr> {
    let mut attr = FsXattr::default();
    // SAFETY: `attr` matches `<linux/fs.h>` `struct fsxattr` (28 bytes) and outlives `ioctl`.
    let rc = unsafe { libc::ioctl(fd, FS_IOC_FSGETXATTR, &mut attr) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(attr)
}

fn set_fsxattr_fd(fd: libc::c_int, attr: &FsXattr) -> io::Result<()> {
    // SAFETY: `attr` matches `<linux/fs.h>` `struct fsxattr` (28 bytes) and outlives `ioctl`.
    let rc = unsafe { libc::ioctl(fd, FS_IOC_FSSETXATTR, attr) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns `true` if a `quotactl` or `FS_IOC_FS*XATTR` OS errno indicates the backing filesystem
/// does not support or has not enabled project quotas.
pub(crate) fn is_project_quota_unsupported_errno(errno: i32) -> bool {
    matches!(
        errno,
        libc::ENOSYS
            | libc::ENOPKG
            | libc::EOPNOTSUPP
            | libc::EINVAL
            | libc::ESRCH
            | libc::ENOTTY
            | libc::ENOTBLK
            | libc::ENODEV
            | libc::ENOENT
    )
}

pub(super) fn try_apply_native_project_quota(
    sandbox_root: &Path,
    scratch_dir: &Path,
    limits: ScratchQuotaLimits,
    pool: &Arc<ProjectIdPool>,
) -> Result<ActiveScratchQuota, NativeQuotaError> {
    let resolved = resolve_backing_mount(scratch_dir).map_err(|e| {
        NativeQuotaError::Unsupported(format!(
            "unable to resolve backing mount for {}: {e}",
            scratch_dir.display()
        ))
    })?;

    let fs_kind = match resolved.fstype.as_str() {
        "xfs" => NativeQuotaFsKind::Xfs,
        "ext4" | "f2fs" => NativeQuotaFsKind::VfsGeneric,
        other => {
            return Err(NativeQuotaError::Unsupported(format!(
                "filesystem type {other:?} does not support native disk project quotas"
            )));
        }
    };

    // Anchor directory that outlives `sandbox_root` so `quotactl_fd` fallback can still clear
    // quota limits after `sandbox_root` has been unlinked.
    let anchor_dir = sandbox_root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolved.mount_point.clone());

    let dir_fd = open_path_for_fsxattr(scratch_dir).map_err(|e| {
        NativeQuotaError::Fatal(ApiError::internal(format!(
            "open {} for project quota failed: {e}",
            scratch_dir.display()
        )))
    })?;

    let orig_attr = get_fsxattr_fd(dir_fd.as_raw_fd()).map_err(|e| {
        if e.raw_os_error()
            .is_some_and(is_project_quota_unsupported_errno)
        {
            NativeQuotaError::Unsupported(format!(
                "FS_IOC_FSGETXATTR unsupported on {} ({}): {e}",
                scratch_dir.display(),
                resolved.fstype
            ))
        } else {
            NativeQuotaError::Fatal(ApiError::internal(format!(
                "FS_IOC_FSGETXATTR failed on {}: {e}",
                scratch_dir.display()
            )))
        }
    })?;

    // For XFS, verify that project quota enforcement (not merely `pqnoenforce` accounting) is active.
    if fs_kind == NativeQuotaFsKind::Xfs {
        match check_xfs_project_quota_enforced(&resolved.mount_source, dir_fd.as_raw_fd()) {
            Ok(true) => {}
            Ok(false) => {
                return Err(NativeQuotaError::Unsupported(format!(
                    "XFS mount {} ({}) does not have project quota enforcement enabled",
                    resolved.mount_point.display(),
                    resolved.mount_source
                )));
            }
            Err(e)
                if e.raw_os_error()
                    .is_some_and(is_project_quota_unsupported_errno) =>
            {
                return Err(NativeQuotaError::Unsupported(format!(
                    "XFS Q_XGETQSTATV unsupported on {}: {e}",
                    resolved.mount_source
                )));
            }
            Err(e) => {
                return Err(NativeQuotaError::Fatal(ApiError::internal(format!(
                    "XFS Q_XGETQSTATV failed on {}: {e}",
                    resolved.mount_source
                ))));
            }
        }
    }

    let projid = pool.allocate().map_err(NativeQuotaError::Fatal)?;
    let mut guard = ProjIdRollbackGuard::new(Arc::clone(pool), projid);

    let mut new_attr = orig_attr;
    new_attr.fsx_xflags |= FS_XFLAG_PROJINHERIT;
    new_attr.fsx_projid = projid;

    if let Err(e) = set_fsxattr_fd(dir_fd.as_raw_fd(), &new_attr) {
        return Err(
            if e.raw_os_error()
                .is_some_and(is_project_quota_unsupported_errno)
            {
                NativeQuotaError::Unsupported(format!(
                    "FS_IOC_FSSETXATTR(PROJINHERIT, projid={projid}) unsupported on {}: {e}",
                    scratch_dir.display()
                ))
            } else {
                NativeQuotaError::Fatal(ApiError::internal(format!(
                    "FS_IOC_FSSETXATTR(PROJINHERIT, projid={projid}) failed on {}: {e}",
                    scratch_dir.display()
                )))
            },
        );
    }

    if let Err(e) = set_native_project_quota(
        &resolved.mount_source,
        fs_kind,
        dir_fd.as_raw_fd(),
        projid,
        limits.blocks_1k_hard,
        limits.blocks_512b_hard,
        limits.inodes_hard,
    ) {
        let _ = set_fsxattr_fd(dir_fd.as_raw_fd(), &orig_attr);
        return Err(
            if e.raw_os_error()
                .is_some_and(is_project_quota_unsupported_errno)
            {
                NativeQuotaError::Unsupported(format!(
                    "quotactl PRJQUOTA unavailable on {} ({}): {e}",
                    resolved.mount_source, resolved.fstype
                ))
            } else {
                NativeQuotaError::Fatal(ApiError::internal(format!(
                    "quotactl PRJQUOTA failed on {} ({}) for projid={projid}: {e}",
                    resolved.mount_source, resolved.fstype
                )))
            },
        );
    }

    let projid = guard.disarm();
    Ok(ActiveScratchQuota::new(
        ActiveScratchQuotaInner::ProjectQuota {
            projid,
            fs_device: resolved.mount_source,
            fstype: resolved.fstype,
            fs_kind,
            anchor_dir,
            limits,
            pool: Arc::clone(pool),
        },
    ))
}

fn check_xfs_project_quota_enforced(fs_device: &str, dir_fd: libc::c_int) -> io::Result<bool> {
    let mut statv = FsQuotaStatV {
        qs_version: FS_QSTATV_VERSION1,
        ..Default::default()
    };
    let cmd = qcmd(Q_XGETQSTATV, PRJQUOTA);
    quotactl_with_fd_fallback(
        cmd,
        fs_device,
        dir_fd,
        0,
        (&mut statv as *mut FsQuotaStatV).cast::<libc::c_char>(),
    )?;
    Ok((statv.qs_flags & FS_QUOTA_PDQ_ENFD) != 0)
}

fn set_native_project_quota(
    fs_device: &str,
    fs_kind: NativeQuotaFsKind,
    dir_fd: libc::c_int,
    projid: u32,
    blocks_1k_hard: u64,
    blocks_512b_hard: u64,
    inodes_hard: u64,
) -> io::Result<()> {
    match fs_kind {
        NativeQuotaFsKind::Xfs => {
            let mut dq = FsDiskQuota {
                d_version: FS_DQUOT_VERSION,
                d_flags: FS_PROJ_QUOTA,
                d_fieldmask: FS_DQ_BHARD | FS_DQ_BSOFT | FS_DQ_IHARD | FS_DQ_ISOFT,
                d_id: projid,
                d_blk_hardlimit: blocks_512b_hard,
                d_blk_softlimit: 0,
                d_ino_hardlimit: inodes_hard,
                d_ino_softlimit: 0,
                ..Default::default()
            };
            let cmd = qcmd(Q_XSETQLIM, PRJQUOTA);
            quotactl_with_fd_fallback(
                cmd,
                fs_device,
                dir_fd,
                projid,
                (&mut dq as *mut FsDiskQuota).cast::<libc::c_char>(),
            )
        }
        NativeQuotaFsKind::VfsGeneric => {
            let mut dq = IfDqblk {
                dqb_bhardlimit: blocks_1k_hard,
                dqb_bsoftlimit: 0,
                dqb_ihardlimit: inodes_hard,
                dqb_isoftlimit: 0,
                dqb_valid: QIF_BLIMITS | QIF_ILIMITS,
                ..Default::default()
            };
            let cmd = qcmd(Q_SETQUOTA, PRJQUOTA);
            quotactl_with_fd_fallback(
                cmd,
                fs_device,
                dir_fd,
                projid,
                (&mut dq as *mut IfDqblk).cast::<libc::c_char>(),
            )
        }
    }
}

pub(super) fn clear_native_project_quota(
    fs_device: &str,
    fs_kind: NativeQuotaFsKind,
    anchor_dir: &Path,
    projid: u32,
) -> io::Result<()> {
    let anchor_fd = open_path_for_fsxattr(anchor_dir).ok();
    let raw_fd = anchor_fd.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
    set_native_project_quota(fs_device, fs_kind, raw_fd, projid, 0, 0, 0)
}

/// Invoke `libc::quotactl`, falling back to `SYS_quotactl_fd` when the block device path from
/// `/proc/self/mountinfo` is unreachable inside a mount/chroot namespace.
fn quotactl_with_fd_fallback(
    cmd: libc::c_int,
    fs_device: &str,
    dir_fd: libc::c_int,
    projid: u32,
    addr: *mut libc::c_char,
) -> io::Result<()> {
    let mut primary_err: Option<io::Error> = None;

    if !fs_device.is_empty() && fs_device.starts_with('/') {
        if let Ok(c_dev) = CString::new(fs_device) {
            // SAFETY: `c_dev` is NUL-terminated; `addr` points to a valid caller-owned quota struct.
            let rc = unsafe { libc::quotactl(cmd, c_dev.as_ptr(), projid as libc::c_int, addr) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            let can_try_fd = matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTBLK | libc::ENODEV | libc::EACCES)
            );
            if !can_try_fd || dir_fd < 0 {
                return Err(err);
            }
            primary_err = Some(err);
        }
    }

    if dir_fd >= 0 {
        // SAFETY: `SYS_quotactl_fd` operates on open `dir_fd` with caller-owned `addr`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_quotactl_fd,
                dir_fd as libc::c_uint,
                cmd as libc::c_uint,
                projid as libc::c_int,
                addr,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        return Err(io::Error::last_os_error());
    }

    Err(primary_err.unwrap_or_else(|| io::Error::from_raw_os_error(libc::ENODEV)))
}
