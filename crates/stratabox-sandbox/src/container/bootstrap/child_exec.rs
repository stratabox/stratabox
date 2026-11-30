//! Async-signal-safe post-`clone` container namespace setup, PID-1 reaper, and PID-2 exec.

use super::{
    PreallocatedBootstrapPlan, STAGE_APPARMOR, STAGE_BIND_AGENT, STAGE_CAPS, STAGE_EXEC_AETHER,
    STAGE_FORK_AETHER, STAGE_LANDLOCK, STAGE_LOOPBACK, STAGE_MOUNT_PRIVATE, STAGE_MOUNT_PROC_SYS,
    STAGE_MOUNT_ROOT_BIND, STAGE_PIVOT_ROOT, STAGE_QOS, STAGE_SECCOMP, STAGE_SETSID,
    STAGE_SETUP_DEV, STAGE_UNSHARE_CGROUP, STAGE_WAIT_SYNC,
};
use crate::common::ns_bootstrap::{
    close_fds_from_raw, dup2_checked_raw, ensure_dir_raw, fail_child_raw, mask_proc_sys_paths_raw,
    setup_sandbox_dev_raw, touch_file_raw,
};
use crate::network::bring_up_loopback_raw;
use crate::qos::apply_qos_in_child_raw;
use crate::seccomp::{
    drop_dangerous_capabilities_raw, install_landlock_ruleset_raw, install_seccomp_filter_raw,
    prepare_apparmor_exec_transition_raw,
};

/// Async-signal-safe post-`clone` bootstrap executing inside the newly created
/// Mount, PID, UTS, IPC, and Net namespaces as PID 1.
///
/// # Safety
/// Must run only in the freshly cloned child before `execve` with zero heap allocations,
/// borrowing pre-allocated buffers from `plan`, `argv_ptrs`, and `envp_ptrs`.
pub(crate) unsafe fn child_bootstrap_and_exec(
    plan: &PreallocatedBootstrapPlan,
    argv_ptrs: &[*const libc::c_char],
    envp_ptrs: &[*const libc::c_char],
    sync_rd: libc::c_int,
    err_wr: libc::c_int,
    listen_fd: libc::c_int,
    log_fd: libc::c_int,
) -> ! {
    // Stateful container PID-1 reaper must not set `PR_SET_PDEATHSIG`: `stratabox-edge` uses a
    // `containerd-shim`-style decoupled model so live containers survive Tokio worker thread churn
    // and zero-downtime `EdgeDaemon` hot upgrades inside their own cgroup/mountns/pidns/netns.
    // Normal teardown uses deterministic `cgroup.kill = 1` + `SIGKILL` via `CgroupLeaf::kill_and_remove`.

    // Relocate our 4 control FDs to slots 1..5 and close all FDs >= 6 before waiting on
    // `sync_rd` so concurrently written host executables do not fail with `ETXTBSY`.
    let hi_listen = libc::fcntl(listen_fd, libc::F_DUPFD_CLOEXEC, 32);
    let hi_log = libc::fcntl(log_fd, libc::F_DUPFD_CLOEXEC, 32);
    let hi_err = libc::fcntl(err_wr, libc::F_DUPFD_CLOEXEC, 32);
    let hi_sync = libc::fcntl(sync_rd, libc::F_DUPFD_CLOEXEC, 32);
    if hi_listen < 0 || hi_log < 0 || hi_err < 0 || hi_sync < 0 {
        fail_child_raw(err_wr, STAGE_WAIT_SYNC, *libc::__errno_location());
    }
    for (src_fd, dst_fd, cloexec) in [
        (hi_log, 1, false),
        (hi_log, 2, false),
        (hi_listen, 3, false),
        (hi_err, 4, true),
        (hi_sync, 5, true),
    ] {
        let rc = dup2_checked_raw(src_fd, dst_fd, cloexec);
        if rc != 0 {
            fail_child_raw(hi_err, STAGE_WAIT_SYNC, rc);
        }
    }
    close_fds_from_raw(6);
    let sync_rd = 5;
    let err_wr = 4;

    // Wait for parent to attach cgroup leaf, eBPF firewall, and netns configuration.
    let mut sync_byte = 0u8;
    let n = libc::read(
        sync_rd,
        (&mut sync_byte as *mut u8).cast::<libc::c_void>(),
        1,
    );
    let _ = libc::close(sync_rd);
    if n != 1 {
        fail_child_raw(err_wr, STAGE_WAIT_SYNC, libc::EPIPE);
    }

    if libc::unshare(libc::CLONE_NEWCGROUP) != 0 {
        fail_child_raw(err_wr, STAGE_UNSHARE_CGROUP, *libc::__errno_location());
    }

    if libc::setsid() < 0 {
        fail_child_raw(err_wr, STAGE_SETSID, *libc::__errno_location());
    }
    let _ = libc::sethostname(plan.hostname.as_ptr(), plan.hostname.as_bytes().len());

    // Isolate mount propagation before creating any mounts.
    if libc::mount(
        std::ptr::null(),
        c"/".as_ptr(),
        std::ptr::null(),
        libc::MS_REC | libc::MS_PRIVATE,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(err_wr, STAGE_MOUNT_PRIVATE, *libc::__errno_location());
    }

    // Bind-mount `merged_dir` onto itself so `pivot_root(2)` sees a distinct mountpoint.
    if libc::mount(
        plan.merged_dir.as_ptr(),
        plan.merged_dir.as_ptr(),
        std::ptr::null(),
        libc::MS_BIND | libc::MS_REC,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(err_wr, STAGE_MOUNT_ROOT_BIND, *libc::__errno_location());
    }

    for (src, dst) in &plan.fallback_binds {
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

    if let Some((ref src, ref dst)) = plan.resolv_conf_bind {
        let _ = libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        );
    }

    ensure_dir_raw(plan.tmp_mount_dir.as_ptr(), 0o1777);
    let _ = libc::chmod(plan.tmp_mount_dir.as_ptr(), 0o1777);
    ensure_dir_raw(plan.root_mount_dir.as_ptr(), 0o700);
    ensure_dir_raw(plan.workspace_mount_dir.as_ptr(), 0o755);
    ensure_dir_raw(plan.proc_mount_dir.as_ptr(), 0o555);
    ensure_dir_raw(plan.sys_mount_dir.as_ptr(), 0o555);

    // Populate `<merged_dir>/dev` (`tmpfs` without `nodev` for char device binds).
    let dev_err = setup_sandbox_dev_raw(
        &plan.dev_dir,
        plan.dev_tmpfs_opts.as_c_str(),
        &plan.dev_pts_dir,
        plan.dev_pts_opts.as_c_str(),
        &plan.dev_shm_dir,
        plan.dev_shm_opts.as_c_str(),
        &plan.dev_char_binds,
        &plan.dev_symlinks,
        true,
    );
    if dev_err != 0 {
        fail_child_raw(err_wr, STAGE_SETUP_DEV, dev_err);
    }

    // Mount read-only `/.stratabox/bin/{stratabox-agent,bash,sh}` before `pivot_root`.
    ensure_dir_raw(plan.stratabox_dir.as_ptr(), 0o755);
    if libc::mount(
        c"tmpfs".as_ptr(),
        plan.stratabox_dir.as_ptr(),
        c"tmpfs".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV,
        plan.stratabox_tmpfs_opts.as_ptr().cast::<libc::c_void>(),
    ) != 0
    {
        fail_child_raw(err_wr, STAGE_BIND_AGENT, *libc::__errno_location());
    }
    let empty_err = touch_file_raw(plan.stratabox_empty_file.as_ptr(), 0o444);
    if empty_err != 0 {
        fail_child_raw(err_wr, STAGE_BIND_AGENT, empty_err);
    }
    ensure_dir_raw(plan.stratabox_bin_dir.as_ptr(), 0o755);
    for (host_src, dst_bin) in &plan.stratabox_ro_binaries {
        let bin_err = touch_file_raw(dst_bin.as_ptr(), 0o755);
        if bin_err != 0 {
            fail_child_raw(err_wr, STAGE_BIND_AGENT, bin_err);
        }
        if libc::mount(
            host_src.as_ptr(),
            dst_bin.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            fail_child_raw(err_wr, STAGE_BIND_AGENT, *libc::__errno_location());
        }
        if libc::mount(
            std::ptr::null(),
            dst_bin.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        ) != 0
        {
            fail_child_raw(err_wr, STAGE_BIND_AGENT, *libc::__errno_location());
        }
    }
    let _ = libc::mount(
        std::ptr::null(),
        plan.stratabox_dir.as_ptr(),
        std::ptr::null(),
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        std::ptr::null(),
    );

    if libc::chdir(plan.merged_dir.as_ptr()) != 0 {
        fail_child_raw(err_wr, STAGE_PIVOT_ROOT, *libc::__errno_location());
    }
    if libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) != 0 {
        fail_child_raw(err_wr, STAGE_PIVOT_ROOT, *libc::__errno_location());
    }
    if libc::umount2(c".".as_ptr(), libc::MNT_DETACH) != 0 {
        fail_child_raw(err_wr, STAGE_PIVOT_ROOT, *libc::__errno_location());
    }
    if libc::chdir(c"/".as_ptr()) != 0 {
        fail_child_raw(err_wr, STAGE_PIVOT_ROOT, *libc::__errno_location());
    }

    if libc::mount(
        c"proc".as_ptr(),
        c"/proc".as_ptr(),
        c"proc".as_ptr(),
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        std::ptr::null(),
    ) != 0
    {
        fail_child_raw(err_wr, STAGE_MOUNT_PROC_SYS, *libc::__errno_location());
    }

    if libc::mount(
        c"sysfs".as_ptr(),
        c"/sys".as_ptr(),
        c"sysfs".as_ptr(),
        libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        std::ptr::null(),
    ) != 0
        && libc::mount(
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

    // Bring up `lo` (`127.0.0.1`) inside sandbox `netns` before dropping `CAP_NET_ADMIN`.
    let lo_err = bring_up_loopback_raw();
    if lo_err != 0 {
        fail_child_raw(err_wr, STAGE_LOOPBACK, lo_err);
    }

    let zero_rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim);
    let nofile_rlim = libc::rlimit {
        rlim_cur: 65_536,
        rlim_max: 65_536,
    };
    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_rlim);
    let nproc_rlim = libc::rlimit {
        rlim_cur: plan.pids_rlimit,
        rlim_max: plan.pids_rlimit,
    };
    let _ = libc::setrlimit(libc::RLIMIT_NPROC, &nproc_rlim);

    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
    if devnull >= 0 {
        let _ = libc::dup2(devnull, 0);
        if devnull > 4 {
            let _ = libc::close(devnull);
        }
    }
    close_fds_from_raw(5);

    let qos_err = apply_qos_in_child_raw(plan.qos_class);
    if qos_err != 0 {
        fail_child_raw(4, STAGE_QOS, qos_err);
    }

    let cap_err = drop_dangerous_capabilities_raw();
    if cap_err != 0 {
        fail_child_raw(4, STAGE_CAPS, cap_err);
    }

    let ll_err = install_landlock_ruleset_raw(&plan.landlock_rules);
    if ll_err != 0 {
        fail_child_raw(4, STAGE_LANDLOCK, ll_err);
    }

    let sec_err = install_seccomp_filter_raw(&plan.seccomp_bpf);
    if sec_err != 0 {
        fail_child_raw(4, STAGE_SECCOMP, sec_err);
    }

    let aether_pid = libc::syscall(
        libc::SYS_clone,
        libc::SIGCHLD as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    );
    if aether_pid < 0 {
        fail_child_raw(4, STAGE_FORK_AETHER, *libc::__errno_location());
    }

    if aether_pid == 0 {
        if let Some(ref aa_cmd) = plan.apparmor_exec_cmd {
            let aa_err = prepare_apparmor_exec_transition_raw(aa_cmd);
            if aa_err != 0 {
                fail_child_raw(4, STAGE_APPARMOR, aa_err);
            }
        }

        libc::execve(
            plan.exec_path.as_ptr(),
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
        );
        fail_child_raw(4, STAGE_EXEC_AETHER, *libc::__errno_location());
    }

    // PID 1 reaper closes FD 3 (`aether` owns the listening socket) and FD 4 (error pipe).
    let _ = libc::close(3);
    let _ = libc::close(4);

    let mut status: libc::c_int = 0;
    loop {
        let reaped = libc::wait4(-1, &mut status, 0, std::ptr::null_mut());
        if reaped == aether_pid as libc::pid_t {
            let _ = libc::kill(-1, libc::SIGKILL);
            libc::_exit(0);
        }
        if reaped < 0 {
            let err = *libc::__errno_location();
            if err == libc::EINTR {
                continue;
            }
            break;
        }
    }
    libc::_exit(0);
}
