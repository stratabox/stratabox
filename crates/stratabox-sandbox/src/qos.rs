//! Two-layer QoS-aware CPU scheduling (`QoSClass::LS` vs `QoSClass::BE`):
//! 1. Scheduler policy separation: Best-Effort (`BE`) sandboxes run under Linux `SCHED_IDLE`
//!    (`sched_setscheduler` + cgroup v2 `cpu.idle = 1`) so they yield logical CPUs immediately
//!    when a Latency-Sensitive (`LS`) thread wakes up.
//! 2. SMT sibling isolation (Core Scheduling): `LS` sandboxes attach a Linux Core Scheduling
//!    cookie via `prctl(PR_SCHED_CORE, PR_SCHED_CORE_CREATE, ...)` (`PR_SCHED_CORE = 62`) so the
//!    kernel never co-schedules a `BE` hyperthread sibling on the same physical core as `LS`.

use crate::cgroup::CgroupLeaf;
use std::io;
use stratabox_proto::models::QoSClass;

/// `<linux/prctl.h>` Core Scheduling command & operations (Linux 5.14+ / 7.0).
pub const PR_SCHED_CORE: libc::c_int = 62;
pub const PR_SCHED_CORE_GET: libc::c_ulong = 0;
pub const PR_SCHED_CORE_CREATE: libc::c_ulong = 1;
pub const PR_SCHED_CORE_SHARE_TO: libc::c_ulong = 2;
pub const PR_SCHED_CORE_SHARE_FROM: libc::c_ulong = 3;

/// Scope (`pid_type`) passed as `arg4` to `prctl(PR_SCHED_CORE, ...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum CoreSchedScope {
    Thread = 0,
    ThreadGroup = 1,
    ProcessGroup = 2,
}

/// Evaluation modes for CPU QoS isolation benchmarks:
/// - `Unprotected`: Both `LS` and `BE` run under default `SCHED_OTHER` without core cookies.
/// - `SchedIdleOnly`: `BE` runs under `SCHED_IDLE`, `LS` under `SCHED_OTHER` (SMT contention remains).
/// - `SchedIdleWithCoreSched`: `BE` runs under `SCHED_IDLE` and `LS` attaches a `PR_SCHED_CORE` cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QoSBenchmarkMode {
    Unprotected,
    SchedIdleOnly,
    SchedIdleWithCoreSched,
}

/// Place `pid` (`0` = calling thread) into `SCHED_IDLE`.
pub fn set_sched_idle(pid: u32) -> io::Result<()> {
    let param = libc::sched_param { sched_priority: 0 };
    let rc = unsafe {
        libc::sched_setscheduler(pid as libc::pid_t, libc::SCHED_IDLE, &param as *const _)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Restore `pid` (`0` = calling thread) to standard `SCHED_OTHER` (`SCHED_NORMAL`).
pub fn set_sched_other(pid: u32) -> io::Result<()> {
    let param = libc::sched_param { sched_priority: 0 };
    let rc = unsafe {
        libc::sched_setscheduler(pid as libc::pid_t, libc::SCHED_OTHER, &param as *const _)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Query the Linux scheduler policy (`SCHED_OTHER = 0`, `SCHED_IDLE = 5`, etc.) of `pid`.
pub fn get_scheduler_policy(pid: u32) -> io::Result<i32> {
    let policy = unsafe { libc::sched_getscheduler(pid as libc::pid_t) };
    if policy < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(policy)
}

/// Create and attach a unique Linux Core Scheduling cookie to `pid` (`0` = calling process)
/// across `scope`, returning the assigned non-zero cookie.
pub fn create_core_sched_cookie(pid: u32, scope: CoreSchedScope) -> io::Result<u64> {
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_CREATE,
            pid as libc::c_ulong,
            scope as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    get_core_sched_cookie(pid)
}

/// Share the calling thread's Core Scheduling cookie to `target_pid` across `scope`.
pub fn share_core_sched_cookie_to(target_pid: u32, scope: CoreSchedScope) -> io::Result<()> {
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_SHARE_TO,
            target_pid as libc::c_ulong,
            scope as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read the 64-bit Linux Core Scheduling cookie currently attached to `pid` (`0` = self).
/// Returns `0` when no core-scheduling cookie is assigned.
pub fn get_core_sched_cookie(pid: u32) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let rc = unsafe {
        libc::prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_GET,
            pid as libc::c_ulong,
            CoreSchedScope::Thread as libc::c_ulong,
            &mut cookie as *mut u64 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cookie)
}

/// Async-signal-safe helper called inside a newly spawned sandbox leader right after `setsid()`:
/// - `QoSClass::BE`: sets `SCHED_IDLE`.
/// - `QoSClass::LS`: sets `SCHED_OTHER` and creates a `PR_SCHED_CORE` cookie on its process group.
///
/// Returns `0` on success (note: if a restricted host kernel lacks `CONFIG_SCHED_CORE`, `EINVAL`
/// or `ENODEV` on `PR_SCHED_CORE` degrades gracefully rather than aborting sandbox boot).
///
/// # Safety
/// Async-signal-safe raw `sched_setscheduler` / `prctl` helper intended for post-`clone` child setup.
pub(crate) unsafe fn apply_qos_in_child_raw(qos: QoSClass) -> i32 {
    let param = libc::sched_param { sched_priority: 0 };
    match qos {
        QoSClass::BE => {
            if libc::sched_setscheduler(0, libc::SCHED_IDLE, &param as *const _) != 0 {
                return *libc::__errno_location();
            }
            0
        }
        QoSClass::LS => {
            let _ = libc::sched_setscheduler(0, libc::SCHED_OTHER, &param as *const _);
            if libc::prctl(
                PR_SCHED_CORE,
                PR_SCHED_CORE_CREATE,
                0 as libc::c_ulong,
                CoreSchedScope::ProcessGroup as libc::c_ulong,
                0 as libc::c_ulong,
            ) != 0
            {
                let err = *libc::__errno_location();
                if err != libc::EINVAL && err != libc::ENODEV && err != libc::ENOSYS {
                    return err;
                }
            }
            0
        }
    }
}

/// Apply `QoSClass` from the host side onto `pid` and optional `cgroup_leaf`, returning
/// `Some(cookie)` when a `PR_SCHED_CORE` cookie is active for `QoSClass::LS`.
pub fn apply_qos_to_process(
    pid: u32,
    cgroup_leaf: Option<&CgroupLeaf>,
    qos: QoSClass,
) -> io::Result<Option<u64>> {
    if let Some(leaf) = cgroup_leaf {
        let idle = match qos {
            QoSClass::BE => "1",
            QoSClass::LS => "0",
        };
        let _ = std::fs::write(leaf.path().join("cpu.idle"), idle);
    }

    match qos {
        QoSClass::BE => {
            set_sched_idle(pid)?;
            Ok(None)
        }
        QoSClass::LS => {
            let _ = set_sched_other(pid);
            match create_core_sched_cookie(pid, CoreSchedScope::ProcessGroup) {
                Ok(cookie) => Ok(Some(cookie)),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::ENODEV | libc::ENOSYS)
                    ) =>
                {
                    Ok(None)
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Configure the calling thread or process group as an `LS` worker or `BE` background stressor
/// under the selected [`QoSBenchmarkMode`].
pub fn apply_qos_benchmark_mode_current(
    qos: QoSClass,
    mode: QoSBenchmarkMode,
) -> io::Result<Option<u64>> {
    match (qos, mode) {
        (_, QoSBenchmarkMode::Unprotected) => {
            set_sched_other(0)?;
            Ok(None)
        }
        (
            QoSClass::BE,
            QoSBenchmarkMode::SchedIdleOnly | QoSBenchmarkMode::SchedIdleWithCoreSched,
        ) => {
            set_sched_idle(0)?;
            Ok(None)
        }
        (QoSClass::LS, QoSBenchmarkMode::SchedIdleOnly) => {
            set_sched_other(0)?;
            Ok(None)
        }
        (QoSClass::LS, QoSBenchmarkMode::SchedIdleWithCoreSched) => {
            set_sched_other(0)?;
            let cookie = create_core_sched_cookie(0, CoreSchedScope::Thread)?;
            Ok(Some(cookie))
        }
    }
}
