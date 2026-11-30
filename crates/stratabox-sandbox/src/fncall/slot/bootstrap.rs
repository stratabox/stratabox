//! Post-`clone` namespace, mount/`pivot_root`, capability, Landlock, and Seccomp bootstrap.

use super::pid1::slot_pid1_event_loop;
use super::plan::SlotBootstrapPlan;
use crate::common::ns_bootstrap::{
    close_fds_from_raw, dup2_checked_raw, ensure_dir_raw, fail_child_raw, mask_proc_sys_paths_raw,
    mkdir_two_level_raw, setup_sandbox_dev_raw, touch_file_raw,
};
use crate::network::bring_up_loopback_raw;
use crate::seccomp::{
    drop_dangerous_capabilities_raw, install_landlock_ruleset_raw, install_seccomp_filter_raw,
};

const SLOT_RLIMIT_NOFILE_SOFT: libc::rlim_t = 1024;
const SLOT_RLIMIT_NOFILE_HARD: libc::rlim_t = 4096;

extern "C" fn slot_sigchld_nop(_sig: libc::c_int) {}

/// Post-`SYS_clone` child entrypoint.
///
/// # Safety
/// Must run exclusively in the newly cloned child process before returning to Rust runtime code,
/// using only async-signal-safe raw libc syscalls and pre-allocated `SlotBootstrapPlan` buffers.
pub(super) unsafe fn slot_child_bootstrap_and_serve(
    plan: &SlotBootstrapPlan,
    sync_rd_in: libc::c_int,
    err_wr_in: libc::c_int,
    ctrl_sock_in: libc::c_int,
) -> ! {
    // Bind `pdeath_signal` to the creator OS thread (`sbx-fncall-spawner-*`) so a host daemon
    // crash terminates every slot PID-1 immediately.
    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

    // Relocate control/error/sync descriptors to FDs 3, 4, 5 and close everything >= 6.
    let hi_ctrl = libc::fcntl(ctrl_sock_in, libc::F_DUPFD_CLOEXEC, 32);
    let hi_err = libc::fcntl(err_wr_in, libc::F_DUPFD_CLOEXEC, 32);
    let hi_sync = libc::fcntl(sync_rd_in, libc::F_DUPFD_CLOEXEC, 32);
    if hi_ctrl < 0 || hi_err < 0 || hi_sync < 0 {
        fail_child_raw(err_wr_in, 1, *libc::__errno_location());
    }
    let dup_err_fd = dup2_checked_raw(hi_err, 4, true);
    if dup_err_fd != 0 {
        fail_child_raw(hi_err, 1, dup_err_fd);
    }
    let dup_ctrl = dup2_checked_raw(hi_ctrl, 3, true);
    if dup_ctrl != 0 {
        fail_child_raw(4, 1, dup_ctrl);
    }
    let dup_sync = dup2_checked_raw(hi_sync, 5, true);
    if dup_sync != 0 {
        fail_child_raw(4, 1, dup_sync);
    }
    close_fds_from_raw(6);

    // Wait for the host parent to attach this PID to its cgroup v2 leaf and eBPF firewall.
    let mut ready_byte = 0u8;
    loop {
        let r = libc::read(5, (&raw mut ready_byte).cast::<libc::c_void>(), 1);
        if r == 1 {
            break;
        }
        if r < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        fail_child_raw(4, 1, libc::EPIPE);
    }
    let _ = libc::close(5);

    if libc::unshare(libc::CLONE_NEWCGROUP) != 0 {
        fail_child_raw(4, 2, *libc::__errno_location());
    }
    if libc::setsid() < 0 {
        fail_child_raw(4, 3, *libc::__errno_location());
    }
    let _ = libc::sethostname(plan.hostname.as_ptr(), plan.hostname.as_bytes().len());

    // Isolate mount propagation before creating bind mounts or calling `pivot_root`.
    if libc::mount(
        std::ptr::null(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(4, 4, *libc::__errno_location());
    }

    if libc::mount(
        plan.rootfs_dir.as_ptr(),
        plan.rootfs_dir.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(4, 5, *libc::__errno_location());
    }

    for (src, dst) in &plan.ro_system_binds {
        ensure_dir_raw(dst.as_ptr(), 0o755);
        if libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        ) != 0
        {
            fail_child_raw(4, 6, *libc::__errno_location());
        }
        if libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        ) != 0
        {
            fail_child_raw(4, 6, *libc::__errno_location());
        }
    }

    // Populate a read-only synthetic `/etc` on `tmpfs` without host credential files.
    ensure_dir_raw(plan.etc_dir.as_ptr(), 0o755);
    if libc::mount(
        c"tmpfs".as_ptr(),
        plan.etc_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c"mode=0755,size=2048k".as_ptr().cast::<libc::c_void>(),
    ) != 0
    {
        fail_child_raw(4, 7, *libc::__errno_location());
    }
    for (src, dst) in &plan.etc_file_binds {
        if touch_file_raw(dst.as_ptr(), 0o644) == 0
            && libc::mount(
                src.as_ptr(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ) == 0
        {
            let _ = libc::mount(
                std::ptr::null(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV,
                std::ptr::null(),
            );
        }
    }
    for (src, dst) in &plan.etc_dir_binds {
        ensure_dir_raw(dst.as_ptr(), 0o755);
        if libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        ) == 0
        {
            let _ = libc::mount(
                std::ptr::null(),
                dst.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND
                    | libc::MS_REMOUNT
                    | libc::MS_RDONLY
                    | libc::MS_NOSUID
                    | libc::MS_NODEV,
                std::ptr::null(),
            );
        }
    }
    let _ = libc::mount(
        std::ptr::null(),
        plan.etc_dir.as_ptr(),
        std::ptr::null(),
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    );

    // Bind per-slot `/workspace` and `/tmp`, plus an isolated `tmpfs` `/root`.
    ensure_dir_raw(plan.workspace_dst.as_ptr(), 0o755);
    if libc::mount(
        plan.workspace_src.as_ptr(),
        plan.workspace_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(4, 8, *libc::__errno_location());
    }
    let _ = libc::mount(
        std::ptr::null(),
        plan.workspace_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    );

    ensure_dir_raw(plan.tmp_dst.as_ptr(), 0o1777);
    if libc::mount(
        plan.tmp_src.as_ptr(),
        plan.tmp_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(4, 8, *libc::__errno_location());
    }
    let _ = libc::mount(
        std::ptr::null(),
        plan.tmp_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    );

    if libc::mount(
        plan.ccache_src.as_ptr(),
        plan.ccache_dst.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND,
        std::ptr::null(),
    ) == 0
    {
        let _ = libc::mount(
            std::ptr::null(),
            plan.ccache_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        );
    }

    ensure_dir_raw(plan.root_dir.as_ptr(), 0o700);
    if libc::mount(
        c"tmpfs".as_ptr(),
        plan.root_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c"mode=0700,size=4096k".as_ptr().cast::<libc::c_void>(),
    ) != 0
    {
        fail_child_raw(4, 8, *libc::__errno_location());
    }

    ensure_dir_raw(plan.proc_dir.as_ptr(), 0o555);
    ensure_dir_raw(plan.sys_dir.as_ptr(), 0o555);

    let dev_err = setup_sandbox_dev_raw(
        &plan.dev_dir,
        c"mode=0755,size=16384k",
        &plan.dev_pts_dir,
        c"newinstance,ptmxmode=0666,mode=0620",
        &plan.dev_shm_dir,
        c"mode=1777,size=32m",
        &plan.dev_char_binds,
        &plan.dev_symlinks,
        false,
    );
    if dev_err != 0 {
        fail_child_raw(4, 9, dev_err);
    }

    // Create `/.stratabox/empty` used as the read-only bind source for `/proc` masking.
    mkdir_two_level_raw(plan.stratabox_dir.as_ptr(), 0o755);
    if libc::mount(
        c"tmpfs".as_ptr(),
        plan.stratabox_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        c"mode=0755,size=256k".as_ptr().cast::<libc::c_void>(),
    ) != 0
    {
        fail_child_raw(4, 10, *libc::__errno_location());
    }
    let touch_empty_err = touch_file_raw(plan.stratabox_empty_file.as_ptr(), 0o444);
    if touch_empty_err != 0 {
        fail_child_raw(4, 10, touch_empty_err);
    }
    let _ = libc::mount(
        std::ptr::null(),
        plan.stratabox_dir.as_ptr(),
        std::ptr::null(),
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    );

    // Detach the host root filesystem via `pivot_root(".", ".")` and `umount2(".", MNT_DETACH)`.
    if libc::chdir(plan.rootfs_dir.as_ptr()) != 0 {
        fail_child_raw(4, 11, *libc::__errno_location());
    }
    if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0 {
        fail_child_raw(4, 11, *libc::__errno_location());
    }
    if libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0 {
        fail_child_raw(4, 11, *libc::__errno_location());
    }
    if libc::chdir(c"/workspace".as_ptr()) != 0 {
        fail_child_raw(4, 11, *libc::__errno_location());
    }

    // Mount `/proc` for the new PID namespace, mount minimal read-only `/sys`, and mask sensitive paths.
    if libc::mount(
        c"proc".as_ptr(),
        c"/proc".as_ptr(),
        c"proc".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(4, 12, *libc::__errno_location());
    }
    if libc::mount(
        c"tmpfs".as_ptr(),
        c"/sys".as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        c"size=64k,mode=0555".as_ptr().cast::<libc::c_void>(),
    ) == 0
    {
        ensure_dir_raw(c"/sys/firmware".as_ptr(), 0o555);
        let _ = libc::mount(
            std::ptr::null(),
            c"/sys".as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            std::ptr::null(),
        );
    }

    mask_proc_sys_paths_raw(&plan.masked_paths);

    let lo_err = bring_up_loopback_raw();
    if lo_err != 0 {
        fail_child_raw(4, 13, lo_err);
    }

    let zero_rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim);

    let mut cur_nofile: libc::rlimit = std::mem::zeroed();
    if libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur_nofile) == 0 && cur_nofile.rlim_max > 0 {
        let hard = SLOT_RLIMIT_NOFILE_HARD.min(cur_nofile.rlim_max);
        let soft = SLOT_RLIMIT_NOFILE_SOFT.min(hard);
        let nofile_rlim = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_rlim);
    }

    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
    if devnull >= 0 {
        for target_fd in 0..=2 {
            let err = dup2_checked_raw(devnull, target_fd, false);
            if err != 0 {
                fail_child_raw(4, 13, err);
            }
        }
        if devnull > 4 {
            let _ = libc::close(devnull);
        }
    }

    let cap_err = drop_dangerous_capabilities_raw();
    if cap_err != 0 {
        fail_child_raw(4, 14, cap_err);
    }
    let ll_err = install_landlock_ruleset_raw(&plan.landlock_rules);
    if ll_err != 0 {
        fail_child_raw(4, 15, ll_err);
    }
    let sec_err = install_seccomp_filter_raw(&plan.seccomp_bpf);
    if sec_err != 0 {
        fail_child_raw(4, 16, sec_err);
    }

    // Install a non-restarting `SIGCHLD` handler so `recvmsg` wakes to reap exited children.
    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = slot_sigchld_nop as *const () as usize;
    sa.sa_flags = libc::SA_NOCLDSTOP;
    let _ = libc::sigemptyset(&mut sa.sa_mask);
    let _ = libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());

    // Close `err_wr` (FD 4) to signal bootstrap completion to the host parent.
    let _ = libc::close(4);
    close_fds_from_raw(4);

    slot_pid1_event_loop(3, plan, true);
}

#[cfg(test)]
pub(super) unsafe fn slot_child_unprivileged_bootstrap_and_serve(
    plan: &SlotBootstrapPlan,
    sync_rd_in: libc::c_int,
    err_wr_in: libc::c_int,
    ctrl_sock_in: libc::c_int,
) -> ! {
    // Preserve identical `PR_SET_PDEATHSIG(SIGKILL)` creator-TID binding for unprivileged tests.
    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

    let hi_ctrl = libc::fcntl(ctrl_sock_in, libc::F_DUPFD_CLOEXEC, 32);
    let hi_err = libc::fcntl(err_wr_in, libc::F_DUPFD_CLOEXEC, 32);
    let hi_sync = libc::fcntl(sync_rd_in, libc::F_DUPFD_CLOEXEC, 32);
    if hi_ctrl < 0 || hi_err < 0 || hi_sync < 0 {
        fail_child_raw(err_wr_in, 1, *libc::__errno_location());
    }
    let dup_err_fd = dup2_checked_raw(hi_err, 4, true);
    if dup_err_fd != 0 {
        fail_child_raw(hi_err, 1, dup_err_fd);
    }
    let dup_ctrl = dup2_checked_raw(hi_ctrl, 3, true);
    if dup_ctrl != 0 {
        fail_child_raw(4, 1, dup_ctrl);
    }
    let dup_sync = dup2_checked_raw(hi_sync, 5, true);
    if dup_sync != 0 {
        fail_child_raw(4, 1, dup_sync);
    }
    close_fds_from_raw(6);

    let mut ready_byte = 0u8;
    loop {
        let r = libc::read(5, (&raw mut ready_byte).cast::<libc::c_void>(), 1);
        if r == 1 {
            break;
        }
        if r < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        }
        fail_child_raw(4, 1, libc::EPIPE);
    }
    let _ = libc::close(5);

    if libc::setsid() < 0 {
        fail_child_raw(4, 3, *libc::__errno_location());
    }
    if libc::chdir(plan.runtime_workspace_dir.as_ptr()) != 0 {
        fail_child_raw(4, 11, *libc::__errno_location());
    }

    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
    if devnull >= 0 {
        for target_fd in 0..=2 {
            let err = dup2_checked_raw(devnull, target_fd, false);
            if err != 0 {
                fail_child_raw(4, 13, err);
            }
        }
        if devnull > 4 {
            let _ = libc::close(devnull);
        }
    }

    let mut sa: libc::sigaction = std::mem::zeroed();
    sa.sa_sigaction = slot_sigchld_nop as *const () as usize;
    sa.sa_flags = libc::SA_NOCLDSTOP;
    let _ = libc::sigemptyset(&mut sa.sa_mask);
    let _ = libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());

    let _ = libc::close(4);
    close_fds_from_raw(4);

    slot_pid1_event_loop(3, plan, false);
}
