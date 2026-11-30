//! `SOCK_SEQPACKET` + `SCM_RIGHTS` control RPC protocol and container PID-1 event loop.

use super::plan::SlotBootstrapPlan;
use crate::common::ns_bootstrap::{close_fds_from_raw, dup2_checked_raw};
use crate::seccomp::prepare_apparmor_exec_transition_raw;
use std::io;

pub(super) const SLOT_OP_SPAWN_WARM_PY: u8 = 1;
pub(super) const SLOT_OP_SPAWN_CMD: u8 = 2;
pub(super) const SLOT_OP_KILL_PGID: u8 = 3;

pub(super) const MAX_INLINE_CMD_BYTES: usize = 3584;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SlotRpcHeader {
    pub(super) op: u8,
    pub(super) gpu_detected: u8,
    pub(super) cuda_len: u16,
    pub(super) mode_len: u16,
    pub(super) cmd_len: u16,
    pub(super) target_pgid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SlotRpcReply {
    pub(super) status: i32,
    pub(super) in_ns_pgid: i32,
}

#[repr(C, align(8))]
struct AlignedCmsgBuf([u8; 64]);

unsafe fn close_received_fds_raw(fds: &[libc::c_int]) {
    for &fd in fds {
        if fd >= 0 {
            let _ = libc::close(fd);
        }
    }
}

/// Container PID-1 event loop serving `SlotRpcHeader` requests over `ctrl_fd`.
///
/// # Safety
/// Must only be invoked inside the isolated slot process after descriptor relocation; uses raw
/// async-signal-safe syscalls and never returns.
pub(super) unsafe fn slot_pid1_event_loop(
    ctrl_fd: libc::c_int,
    plan: &SlotBootstrapPlan,
    in_pid_ns: bool,
) -> ! {
    let mut pkt_buf = [0u8; std::mem::size_of::<SlotRpcHeader>() + MAX_INLINE_CMD_BYTES + 256];
    let mut cmsg_space = AlignedCmsgBuf([0u8; 64]);

    loop {
        let mut st: libc::c_int = 0;
        while libc::wait4(-1, &mut st, libc::WNOHANG, std::ptr::null_mut()) > 0 {}

        let mut iov = libc::iovec {
            iov_base: pkt_buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: pkt_buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space.0.len();

        let n = libc::recvmsg(ctrl_fd, &mut msg, libc::MSG_CMSG_CLOEXEC);
        if n == 0 {
            if in_pid_ns {
                let _ = libc::kill(-1, libc::SIGKILL);
            }
            libc::_exit(0);
        }
        if n < 0 {
            let err = *libc::__errno_location();
            if err == libc::EINTR {
                continue;
            }
            if in_pid_ns {
                let _ = libc::kill(-1, libc::SIGKILL);
            }
            libc::_exit(0);
        }

        // Extract all `SCM_RIGHTS` descriptors immediately after `recvmsg` succeeds (`n > 0`) so
        // truncated headers, `MSG_CTRUNC`, or excess descriptors (`> 4`) do not leak FDs in PID-1.
        let mut recv_fds = [-1 as libc::c_int; 4];
        let mut fd_cnt = 0usize;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_ptr = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                let data_bytes =
                    ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = data_bytes / std::mem::size_of::<libc::c_int>();
                for i in 0..count {
                    let fd = std::ptr::read_unaligned(data_ptr.add(i));
                    if fd_cnt < recv_fds.len() {
                        recv_fds[fd_cnt] = fd;
                        fd_cnt += 1;
                    } else if fd >= 0 {
                        let _ = libc::close(fd);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0
            || (n as usize) < std::mem::size_of::<SlotRpcHeader>()
        {
            close_received_fds_raw(&recv_fds[..fd_cnt]);
            continue;
        }

        let hdr: SlotRpcHeader = std::ptr::read_unaligned(pkt_buf.as_ptr().cast::<SlotRpcHeader>());
        let payload = &pkt_buf[std::mem::size_of::<SlotRpcHeader>()..n as usize];

        let mut reply = SlotRpcReply::default();

        match hdr.op {
            SLOT_OP_SPAWN_WARM_PY => {
                if fd_cnt < 2 {
                    reply.status = libc::EINVAL;
                } else {
                    let req_rd = recv_fds[0];
                    let resp_wr = recv_fds[1];
                    let pid = libc::syscall(
                        libc::SYS_clone,
                        libc::SIGCHLD as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    );
                    if pid < 0 {
                        reply.status = *libc::__errno_location();
                    } else if pid == 0 {
                        if !in_pid_ns {
                            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                        }
                        let _ = libc::setpgid(0, 0);
                        let tmp_r = libc::fcntl(req_rd, libc::F_DUPFD_CLOEXEC, 16);
                        let tmp_w = libc::fcntl(resp_wr, libc::F_DUPFD_CLOEXEC, 16);
                        if tmp_r < 0
                            || tmp_w < 0
                            || dup2_checked_raw(tmp_r, 3, false) != 0
                            || dup2_checked_raw(tmp_w, 4, false) != 0
                        {
                            libc::_exit(126);
                        }
                        close_fds_from_raw(5);
                        let _ = libc::chdir(plan.runtime_workspace_dir.as_ptr());

                        if let Some(ref aa_cmd) = plan.apparmor_exec_cmd {
                            let _ = prepare_apparmor_exec_transition_raw(aa_cmd);
                        }

                        let py_argv_ptrs = [
                            plan.py_argv_storage[0].as_ptr(),
                            plan.py_argv_storage[1].as_ptr(),
                            plan.py_argv_storage[2].as_ptr(),
                            plan.py_argv_storage[3].as_ptr(),
                            plan.py_argv_storage[4].as_ptr(),
                            std::ptr::null(),
                        ];
                        let mut env_ptrs = [std::ptr::null::<libc::c_char>(); 24];
                        for (i, cs) in plan.base_env_storage.iter().take(23).enumerate() {
                            env_ptrs[i] = cs.as_ptr();
                        }
                        libc::execve(
                            plan.python3_path.as_ptr(),
                            py_argv_ptrs.as_ptr(),
                            env_ptrs.as_ptr(),
                        );
                        libc::_exit(127);
                    } else {
                        reply.status = 0;
                        reply.in_ns_pgid = pid as i32;
                    }
                }
            }
            SLOT_OP_SPAWN_CMD => {
                let cuda_len = hdr.cuda_len as usize;
                let mode_len = hdr.mode_len as usize;
                let cmd_len = hdr.cmd_len as usize;
                if fd_cnt < 4 || cuda_len + mode_len + cmd_len > payload.len() {
                    reply.status = libc::EINVAL;
                } else {
                    let in_rd = recv_fds[0];
                    let out_wr = recv_fds[1];
                    let err_wr = recv_fds[2];
                    let status_wr = recv_fds[3];

                    let shim_pid = libc::syscall(
                        libc::SYS_clone,
                        libc::SIGCHLD as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    );
                    if shim_pid < 0 {
                        reply.status = *libc::__errno_location();
                    } else if shim_pid == 0 {
                        if !in_pid_ns {
                            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                        }
                        // Reset `SIGCHLD` to `SIG_DFL` inside `shim` before `wait4`.
                        let mut dfl: libc::sigaction = std::mem::zeroed();
                        dfl.sa_sigaction = libc::SIG_DFL;
                        let _ = libc::sigaction(libc::SIGCHLD, &dfl, std::ptr::null_mut());

                        let _ = libc::setpgid(0, 0);
                        let t_in = libc::fcntl(in_rd, libc::F_DUPFD_CLOEXEC, 16);
                        let t_out = libc::fcntl(out_wr, libc::F_DUPFD_CLOEXEC, 16);
                        let t_err = libc::fcntl(err_wr, libc::F_DUPFD_CLOEXEC, 16);
                        let t_st = libc::fcntl(status_wr, libc::F_DUPFD_CLOEXEC, 16);
                        if t_in < 0
                            || t_out < 0
                            || t_err < 0
                            || t_st < 0
                            || dup2_checked_raw(t_in, 0, false) != 0
                            || dup2_checked_raw(t_out, 1, false) != 0
                            || dup2_checked_raw(t_err, 2, false) != 0
                            || dup2_checked_raw(t_st, 5, true) != 0
                        {
                            libc::_exit(126);
                        }
                        let _ = libc::close(3);
                        let _ = libc::close(4);
                        close_fds_from_raw(6);

                        let worker = libc::syscall(
                            libc::SYS_clone,
                            libc::SIGCHLD as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                            0 as libc::c_ulong,
                        );
                        if worker < 0 {
                            let code: i32 = -1;
                            let _ = libc::write(
                                5,
                                code.to_le_bytes().as_ptr().cast::<libc::c_void>(),
                                4,
                            );
                            let _ = libc::close(5);
                            libc::_exit(1);
                        }
                        if worker == 0 {
                            if !in_pid_ns {
                                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                            }
                            let _ = libc::close(5);
                            let _ = libc::chdir(plan.runtime_workspace_dir.as_ptr());

                            if let Some(ref aa_cmd) = plan.apparmor_exec_cmd {
                                let _ = prepare_apparmor_exec_transition_raw(aa_cmd);
                            }

                            let mut cuda_env = [0u8; 160];
                            let pfx_cuda = b"CUDA_VISIBLE_DEVICES=";
                            let c_take = cuda_len.min(cuda_env.len() - pfx_cuda.len() - 1);
                            cuda_env[..pfx_cuda.len()].copy_from_slice(pfx_cuda);
                            cuda_env[pfx_cuda.len()..pfx_cuda.len() + c_take]
                                .copy_from_slice(&payload[..c_take]);

                            let det_env: &[u8] = if hdr.gpu_detected != 0 {
                                b"STRATABOX_GPU_HARDWARE_DETECTED=1\0"
                            } else {
                                b"STRATABOX_GPU_HARDWARE_DETECTED=0\0"
                            };

                            let mut mode_env = [0u8; 96];
                            let pfx_mode = b"STRATABOX_GPU_ALLOCATION_MODE=";
                            let m_take = mode_len.min(mode_env.len() - pfx_mode.len() - 1);
                            mode_env[..pfx_mode.len()].copy_from_slice(pfx_mode);
                            mode_env[pfx_mode.len()..pfx_mode.len() + m_take]
                                .copy_from_slice(&payload[cuda_len..cuda_len + m_take]);

                            let mut cmd_cstr = [0u8; MAX_INLINE_CMD_BYTES + 1];
                            let k_take = cmd_len.min(MAX_INLINE_CMD_BYTES);
                            cmd_cstr[..k_take].copy_from_slice(
                                &payload[cuda_len + mode_len..cuda_len + mode_len + k_take],
                            );

                            let sh_argv = [
                                c"sh".as_ptr(),
                                c"-c".as_ptr(),
                                cmd_cstr.as_ptr().cast::<libc::c_char>(),
                                std::ptr::null(),
                            ];

                            let mut env_ptrs = [std::ptr::null::<libc::c_char>(); 24];
                            let mut ei = 0usize;
                            for cs in &plan.base_env_storage {
                                if ei < 20 {
                                    env_ptrs[ei] = cs.as_ptr();
                                    ei += 1;
                                }
                            }
                            env_ptrs[ei] = cuda_env.as_ptr().cast::<libc::c_char>();
                            env_ptrs[ei + 1] = det_env.as_ptr().cast::<libc::c_char>();
                            env_ptrs[ei + 2] = mode_env.as_ptr().cast::<libc::c_char>();

                            libc::execve(c"/bin/sh".as_ptr(), sh_argv.as_ptr(), env_ptrs.as_ptr());
                            libc::_exit(127);
                        }

                        // Close stdio pipes in `shim` so worker EOF propagates to the host.
                        let _ = libc::close(0);
                        let _ = libc::close(1);
                        let _ = libc::close(2);

                        let mut wst: libc::c_int = 0;
                        loop {
                            let r = libc::wait4(
                                worker as libc::pid_t,
                                &mut wst,
                                0,
                                std::ptr::null_mut(),
                            );
                            if r < 0 && *libc::__errno_location() == libc::EINTR {
                                continue;
                            }
                            break;
                        }
                        let exit_code = if libc::WIFEXITED(wst) {
                            libc::WEXITSTATUS(wst)
                        } else if libc::WIFSIGNALED(wst) {
                            128 + libc::WTERMSIG(wst)
                        } else {
                            -1
                        };
                        let _ = libc::write(
                            5,
                            exit_code.to_le_bytes().as_ptr().cast::<libc::c_void>(),
                            4,
                        );
                        let _ = libc::close(5);
                        let _ = libc::kill(0, libc::SIGKILL);
                        libc::_exit(0);
                    } else {
                        reply.status = 0;
                        reply.in_ns_pgid = shim_pid as i32;
                    }
                }
            }
            SLOT_OP_KILL_PGID => {
                if hdr.target_pgid > 1 {
                    let _ = libc::kill(-hdr.target_pgid, libc::SIGKILL);
                    let _ = libc::kill(hdr.target_pgid, libc::SIGKILL);
                }
                reply.status = 0;
                reply.in_ns_pgid = hdr.target_pgid;
            }
            _ => {
                reply.status = libc::EINVAL;
            }
        }

        close_received_fds_raw(&recv_fds[..fd_cnt]);

        let _ = libc::send(
            ctrl_fd,
            (&raw const reply).cast::<libc::c_void>(),
            std::mem::size_of::<SlotRpcReply>(),
            libc::MSG_NOSIGNAL,
        );
    }
}

pub(super) enum SlotRpcError {
    CtrlBroken(io::Error),
    RemoteStatus(io::Error),
}

impl SlotRpcError {
    pub(super) fn into_io_error(self) -> io::Error {
        match self {
            Self::CtrlBroken(e) | Self::RemoteStatus(e) => e,
        }
    }
}

pub(super) fn send_slot_rpc_blocking(
    ctrl_fd: i32,
    hdr: &SlotRpcHeader,
    payload: &[u8],
    fds: &[i32],
) -> Result<SlotRpcReply, SlotRpcError> {
    let mut buf = Vec::with_capacity(std::mem::size_of::<SlotRpcHeader>() + payload.len());
    // SAFETY: `SlotRpcHeader` is `#[repr(C)]` Copy without uninitialized padding read hazards here,
    // and `hdr` is valid for `size_of::<SlotRpcHeader>()` bytes.
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            (hdr as *const SlotRpcHeader).cast::<u8>(),
            std::mem::size_of::<SlotRpcHeader>(),
        )
    };
    buf.extend_from_slice(hdr_bytes);
    buf.extend_from_slice(payload);

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };

    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    // SAFETY: `libc::msghdr` is a plain C struct safe to zero-initialize.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        assert!(fds.len() <= 4);
        let data_len = std::mem::size_of_val(fds);
        // SAFETY: `cmsg_buf` is 8-byte aligned and sized for up to 4 `c_int` descriptors.
        let space = unsafe { libc::CMSG_SPACE(data_len as u32) } as usize;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = space;
        // SAFETY: `msg_control` points to `cmsg_buf` with capacity >= `CMSG_SPACE(4 * sizeof(int))`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(data_len as u32) as usize;
            let dst = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
            for (i, &fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), fd);
            }
        }
    }

    loop {
        // SAFETY: `msg` references live stack/heap buffers across the `sendmsg` call.
        let sent = unsafe { libc::sendmsg(ctrl_fd, &msg, libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(SlotRpcError::CtrlBroken(err));
    }

    let mut reply = SlotRpcReply::default();
    let got = loop {
        // SAFETY: `reply` is a valid mutable `#[repr(C)]` struct buffer.
        let rc = unsafe {
            libc::recv(
                ctrl_fd,
                (&raw mut reply).cast::<libc::c_void>(),
                std::mem::size_of::<SlotRpcReply>(),
                0,
            )
        };
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if got != std::mem::size_of::<SlotRpcReply>() as isize {
        let detail = if got < 0 {
            format!(
                "FnCall container slot PID 1 control socket recv failed: {}",
                io::Error::last_os_error()
            )
        } else {
            "FnCall container slot PID 1 closed control socket".to_string()
        };
        return Err(SlotRpcError::CtrlBroken(io::Error::new(
            io::ErrorKind::BrokenPipe,
            detail,
        )));
    }
    if reply.status != 0 {
        return Err(SlotRpcError::RemoteStatus(io::Error::from_raw_os_error(
            reply.status,
        )));
    }
    Ok(reply)
}
