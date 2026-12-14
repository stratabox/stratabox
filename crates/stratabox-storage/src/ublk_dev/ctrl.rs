//! `/dev/ublk-control` `IORING_OP_URING_CMD` admin client, capability probing, node creation, and orphan GC.

use super::abi::{
    select_ublk_opcode, ublk_block_dev_path, UblkParams, UblksrvCtrlCmd, UblksrvCtrlDevInfo,
    UBLK_CMD_ADD_DEV, UBLK_CMD_DEL_DEV, UBLK_CMD_GET_DEV_INFO, UBLK_CMD_GET_PARAMS,
    UBLK_CMD_SET_PARAMS, UBLK_CMD_STOP_DEV, UBLK_CONTROL_PATH, UBLK_F_CMD_IOCTL_ENCODE,
    UBLK_F_USER_RECOVERY, UBLK_F_USER_RECOVERY_REISSUE, UBLK_PARAMS_V1_LEN,
    UBLK_PARAM_TYPE_BASIC, UBLK_PARAM_TYPE_DEVT, UBLK_S_DEV_LIVE, UBLK_S_DEV_QUIESCED,
    UBLK_U_CMD_ADD_DEV, UBLK_U_CMD_DEL_DEV, UBLK_U_CMD_GET_DEV_INFO, UBLK_U_CMD_GET_PARAMS,
    UBLK_U_CMD_SET_PARAMS, UBLK_U_CMD_STOP_DEV,
};
use super::uring::Uring128;
use crate::fs_util::path_to_cstring;
use std::collections::BTreeSet;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};

/// Check whether `/dev/ublk-control` and `SQE128 | CQE32` `io_uring` rings are usable on this host.
///
/// Never panics when `ublk_drv` is unloaded, missing in `/dev`, or restricted by privileges/seccomp.
pub fn probe_ublk_available() -> bool {
    // SAFETY: static NUL-terminated path; fd is closed immediately if open succeeds.
    let raw_fd =
        unsafe { libc::open(c"/dev/ublk-control".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd >= 0` is a valid open descriptor.
    let _ctrl_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Uring128::new(2).is_ok()
}

pub(super) struct UblkCtrlClient {
    ctrl_fd: OwnedFd,
    ring: Uring128,
}

impl UblkCtrlClient {
    pub(super) fn open() -> ApiResult<Self> {
        let c_path = path_to_cstring(Path::new(UBLK_CONTROL_PATH))?;
        // SAFETY: `c_path` is NUL-terminated; return value checked `< 0`.
        let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(ApiError::internal(format!(
                "open({UBLK_CONTROL_PATH}) failed: {err}"
            )));
        }
        // SAFETY: `raw_fd >= 0` is owned exclusively here.
        let ctrl_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let ring = Uring128::new(4)?;
        Ok(Self { ctrl_fd, ring })
    }

    fn exec(&mut self, cmd_op: u32, cmd: &UblksrvCtrlCmd) -> Result<i32, i32> {
        self.ring
            .submit_ctrl_cmd_sync(self.ctrl_fd.as_raw_fd(), cmd_op, cmd)
    }

    pub(super) fn add_dev(
        &mut self,
        base_info: UblksrvCtrlDevInfo,
    ) -> ApiResult<(UblksrvCtrlDevInfo, bool)> {
        let recovery_flags = UBLK_F_USER_RECOVERY | UBLK_F_USER_RECOVERY_REISSUE;
        let attempts: [(u32, u64, bool); 4] = [
            (
                UBLK_U_CMD_ADD_DEV,
                recovery_flags | UBLK_F_CMD_IOCTL_ENCODE,
                true,
            ),
            (
                UBLK_U_CMD_ADD_DEV,
                UBLK_F_USER_RECOVERY | UBLK_F_CMD_IOCTL_ENCODE,
                true,
            ),
            (UBLK_CMD_ADD_DEV, recovery_flags, false),
            (UBLK_CMD_ADD_DEV, UBLK_F_USER_RECOVERY, false),
        ];

        let mut last_errno = libc::EINVAL;
        for (op, flags, ioctl_enc) in attempts {
            let mut info = base_info;
            info.flags = flags;
            let cmd = UblksrvCtrlCmd {
                dev_id: u32::MAX,
                queue_id: u16::MAX,
                len: std::mem::size_of::<UblksrvCtrlDevInfo>() as u16,
                addr: &mut info as *mut UblksrvCtrlDevInfo as usize as u64,
                ..UblksrvCtrlCmd::default()
            };
            match self.exec(op, &cmd) {
                Ok(_) => return Ok((info, ioctl_enc)),
                Err(errno @ (libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP)) => {
                    last_errno = errno;
                }
                Err(errno) => {
                    return Err(ApiError::internal(format!(
                        "ublk ADD_DEV failed: errno {errno}"
                    )));
                }
            }
        }
        Err(ApiError::internal(format!(
            "ublk ADD_DEV unsupported by kernel: errno {last_errno}"
        )))
    }

    pub(super) fn set_params(
        &mut self,
        dev_id: u32,
        ioctl_enc: bool,
        params: &UblkParams,
    ) -> ApiResult<()> {
        let op = select_ublk_opcode(ioctl_enc, UBLK_U_CMD_SET_PARAMS, UBLK_CMD_SET_PARAMS);
        let cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            len: (params.len as usize).min(std::mem::size_of::<UblkParams>()) as u16,
            addr: params as *const UblkParams as usize as u64,
            ..UblksrvCtrlCmd::default()
        };
        self.exec(op, &cmd)
            .map(|_| ())
            .map_err(|e| ApiError::internal(format!("ublk SET_PARAMS(dev={dev_id}) failed: errno {e}")))
    }

    pub(super) fn get_params(&mut self, dev_id: u32, ioctl_enc: bool) -> ApiResult<UblkParams> {
        let op = select_ublk_opcode(ioctl_enc, UBLK_U_CMD_GET_PARAMS, UBLK_CMD_GET_PARAMS);
        let mut params = UblkParams {
            len: UBLK_PARAMS_V1_LEN as u32,
            types: UBLK_PARAM_TYPE_BASIC | UBLK_PARAM_TYPE_DEVT,
            ..UblkParams::default()
        };
        let cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            len: UBLK_PARAMS_V1_LEN as u16,
            addr: &mut params as *mut UblkParams as usize as u64,
            ..UblksrvCtrlCmd::default()
        };
        self.exec(op, &cmd)
            .map(|_| params)
            .map_err(|e| ApiError::internal(format!("ublk GET_PARAMS(dev={dev_id}) failed: errno {e}")))
    }

    pub(super) fn get_dev_info(&mut self, dev_id: u32) -> ApiResult<(UblksrvCtrlDevInfo, bool)> {
        for (op, fallback_enc) in [
            (UBLK_U_CMD_GET_DEV_INFO, true),
            (UBLK_CMD_GET_DEV_INFO, false),
        ] {
            let mut info = UblksrvCtrlDevInfo::default();
            let cmd = UblksrvCtrlCmd {
                dev_id,
                queue_id: u16::MAX,
                len: std::mem::size_of::<UblksrvCtrlDevInfo>() as u16,
                addr: &mut info as *mut UblksrvCtrlDevInfo as usize as u64,
                ..UblksrvCtrlCmd::default()
            };
            match self.exec(op, &cmd) {
                Ok(_) => {
                    let enc = (info.flags & UBLK_F_CMD_IOCTL_ENCODE) != 0 || fallback_enc;
                    return Ok((info, enc));
                }
                Err(libc::EINVAL | libc::ENOTTY | libc::EOPNOTSUPP) => {}
                Err(errno) => {
                    return Err(ApiError::internal(format!(
                        "ublk GET_DEV_INFO(dev={dev_id}) failed: errno {errno}"
                    )));
                }
            }
        }
        Err(ApiError::not_found(format!(
            "ublk device {dev_id} info unavailable"
        )))
    }

    pub(super) fn simple_dev_cmd(
        &mut self,
        dev_id: u32,
        ioctl_enc: bool,
        u_op: u32,
        legacy_op: u32,
        data0: u64,
        label: &str,
    ) -> ApiResult<()> {
        let op = select_ublk_opcode(ioctl_enc, u_op, legacy_op);
        let cmd = UblksrvCtrlCmd {
            dev_id,
            queue_id: u16::MAX,
            data: [data0],
            ..UblksrvCtrlCmd::default()
        };
        self.exec(op, &cmd)
            .map(|_| ())
            .map_err(|e| ApiError::internal(format!("ublk {label}(dev={dev_id}) failed: errno {e}")))
    }
}

/// Reclaim orphaned `/dev/ublkb*` devices whose userspace server process is dead and block node has no openers.
pub fn gc_stale_ublk_devices() -> usize {
    if !probe_ublk_available() {
        return 0;
    }
    let Ok(mut ctrl) = UblkCtrlClient::open() else {
        return 0;
    };

    let mut ids = BTreeSet::new();
    for (dir, prefix) in [("/sys/class/ublk-char", "ublkc"), ("/sys/block", "ublkb")] {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                if let Some(id_str) = ent.file_name().to_str().and_then(|s| s.strip_prefix(prefix)) {
                    if let Ok(id) = id_str.parse::<u32>() {
                        ids.insert(id);
                    }
                }
            }
        }
    }

    let mut reclaimed = 0usize;
    for dev_id in ids {
        let Ok((info, ioctl_enc)) = ctrl.get_dev_info(dev_id) else {
            continue;
        };
        let owner_alive = info.ublksrv_pid > 0 && pid_is_alive(info.ublksrv_pid);
        if (info.state == UBLK_S_DEV_LIVE || info.state == UBLK_S_DEV_QUIESCED) && owner_alive {
            continue;
        }
        let blk_path = ublk_block_dev_path(dev_id);
        if blk_path.exists() && is_block_device_busy(&blk_path) {
            continue;
        }
        let _ = ctrl.simple_dev_cmd(
            dev_id,
            ioctl_enc,
            UBLK_U_CMD_STOP_DEV,
            UBLK_CMD_STOP_DEV,
            0,
            "STOP_DEV",
        );
        if ctrl
            .simple_dev_cmd(
                dev_id,
                ioctl_enc,
                UBLK_U_CMD_DEL_DEV,
                UBLK_CMD_DEL_DEV,
                0,
                "DEL_DEV",
            )
            .is_ok()
        {
            reclaimed += 1;
        }
    }
    reclaimed
}

/// Stop and delete a specific kernel `ublk` device slot `/dev/ublkb{dev_id}`.
pub fn detach_ublk_device_by_id(dev_id: u32) -> ApiResult<()> {
    if !probe_ublk_available() {
        return Ok(());
    }
    let mut ctrl = UblkCtrlClient::open()?;
    let Ok((_, ioctl_enc)) = ctrl.get_dev_info(dev_id) else {
        return Ok(());
    };
    let _ = ctrl.simple_dev_cmd(
        dev_id,
        ioctl_enc,
        UBLK_U_CMD_STOP_DEV,
        UBLK_CMD_STOP_DEV,
        0,
        "STOP_DEV",
    );
    ctrl.simple_dev_cmd(
        dev_id,
        ioctl_enc,
        UBLK_U_CMD_DEL_DEV,
        UBLK_CMD_DEL_DEV,
        0,
        "DEL_DEV",
    )
}

/// Parse `/dev/ublkb<id>` and stop + delete the corresponding kernel `ublk` device slot.
pub fn detach_ublk_device_by_path(dev_path: &Path) -> ApiResult<()> {
    let Some(name) = dev_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let Some(id_str) = name.strip_prefix("ublkb") else {
        return Ok(());
    };
    let Ok(dev_id) = id_str.parse::<u32>() else {
        return Ok(());
    };
    detach_ublk_device_by_id(dev_id)
}

fn pid_is_alive(pid: i32) -> bool {
    // SAFETY: `kill(pid, 0)` performs an existence/permission check without delivering a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn is_block_device_busy(blk_path: &Path) -> bool {
    let Ok(c_path) = path_to_cstring(blk_path) else {
        return false;
    };
    // SAFETY: `O_EXCL` on a block device fails with `EBUSY` if mounted or claimed exclusively.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_EXCL | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        unsafe {
            let _ = libc::close(fd);
        }
        false
    } else {
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EBUSY)
    }
}

pub(super) fn open_ublk_char(path: &Path) -> ApiResult<OwnedFd> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is NUL-terminated; return value checked `< 0`.
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(ApiError::internal(format!(
            "open({}) failed: {err}",
            path.display()
        )));
    }
    // SAFETY: `raw_fd >= 0` is owned exclusively here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

pub(super) fn ensure_ublk_node(
    ctrl: &mut UblkCtrlClient,
    dev_id: u32,
    ioctl_enc: bool,
    path: &Path,
    is_block: bool,
) -> ApiResult<()> {
    for _ in 0..50 {
        if path.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Ok(params) = ctrl.get_params(dev_id, ioctl_enc) {
        let (major, minor, mode) = if is_block {
            (
                params.devt.disk_major,
                params.devt.disk_minor,
                libc::S_IFBLK | 0o660,
            )
        } else {
            (
                params.devt.char_major,
                params.devt.char_minor,
                libc::S_IFCHR | 0o600,
            )
        };
        if major > 0 {
            let c_path = path_to_cstring(path)?;
            // SAFETY: `c_path` is NUL-terminated; creates device node in containerized `/dev` lacking `udevd`.
            unsafe {
                let _ = libc::mknod(c_path.as_ptr(), mode, libc::makedev(major, minor));
            }
        }
    }
    if path.exists() {
        Ok(())
    } else {
        Err(ApiError::internal(format!(
            "ublk device node {} did not appear",
            path.display()
        )))
    }
}
