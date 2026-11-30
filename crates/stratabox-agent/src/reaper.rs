//! Process reaper, file-descriptor `CLOEXEC` hygiene, and process-group tree teardown.
//!
//! When `aether` inherits a pre-bound socket via `--listen-fd`, `O_CLOEXEC` was cleared across
//! `execve`. It must immediately re-arm `FD_CLOEXEC` and enforce `close_range(..., CLOSE_RANGE_CLOEXEC)`
//! in `pre_exec` so untrusted child processes never inherit internal RPC sockets.
//! For PID-1 / subreaper zombie cleanup, `ChildTracker::spawn_command` serializes `cmd.spawn()`
//! and `managed_pids.insert(pid)` under `spawn_reap_lock` so a concurrent `SIGCHLD` reaper pass
//! cannot steal `waitpid` (`ECHILD`) from a short-lived child.

mod session_tree;
#[cfg(test)]
mod tests;

pub use session_tree::{kill_session_tree, kill_session_tree_async};

use parking_lot::Mutex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinHandle;

/// Linux `<linux/close_range.h>` flag (`CLOSE_RANGE_CLOEXEC = 1 << 2`): set `FD_CLOEXEC` on
/// matching descriptors at `execve` instead of closing them immediately (preserving Rust stdlib's
/// internal `CLOEXEC` errno pipe across `pre_exec` failures).
pub const CLOSE_RANGE_CLOEXEC_FLAG: u32 = 1 << 2;

/// Set `FD_CLOEXEC` on `fd` so subsequent `execve` calls never leak internal sockets.
pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_GETFD`/`F_SETFD` only inspects/updates kernel fd flags.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Clear `FD_CLOEXEC` on `fd` (used inside `pre_exec` for intentionally inherited FDs).
pub fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` updates descriptor flags on `fd` in the forked child.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Set `O_NONBLOCK` on `fd` so Tokio's `epoll` reactor can drive it asynchronously.
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` with `F_GETFL`/`F_SETFL` is safe for valid file descriptors.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Duplicate `fd` onto a descriptor number `>= min_fd` with `FD_CLOEXEC` set.
pub fn dup_fd_above_cloexec(fd: RawFd, min_fd: RawFd) -> io::Result<RawFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` atomically allocates the lowest unused FD >= `min_fd` with CLOEXEC.
    let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min_fd) };
    if new_fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(new_fd)
    }
}

/// Async-signal-safe helper invoked inside `CommandExt::pre_exec` before spawning untrusted
/// user commands: marks all FDs `>= 3` (except an optional `keep_fd`) as `FD_CLOEXEC`.
///
/// # Safety
/// Must only be called in a single-threaded post-`fork` `pre_exec` context.
pub unsafe fn mark_high_fds_cloexec_except(keep_fd: Option<RawFd>) -> io::Result<()> {
    match keep_fd {
        None => {
            let rc = libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                CLOSE_RANGE_CLOEXEC_FLAG,
            );
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Some(kfd) => {
            let k = kfd as u32;
            if k > 3 {
                let _ = libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    k - 1,
                    CLOSE_RANGE_CLOEXEC_FLAG,
                );
            }
            if k < u32::MAX {
                let _ = libc::syscall(
                    libc::SYS_close_range,
                    k + 1,
                    u32::MAX,
                    CLOSE_RANGE_CLOEXEC_FLAG,
                );
            }
            clear_cloexec(kfd)?;
        }
    }
    Ok(())
}

/// Enable `PR_SET_CHILD_SUBREAPER` on the current process so orphaned grandchildren reparent
/// here instead of escaping to host/container init.
pub fn enable_subreaper() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_CHILD_SUBREAPER, 1)` only modifies a process-local attribute.
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Mark the current daemon process non-dumpable (`PR_SET_DUMPABLE = 0`) so untrusted `uid=0`
/// processes lacking `CAP_SYS_PTRACE` cannot inspect `/proc/<pid>/fd/*` or duplicate internal
/// `aether`/`chronus` sockets via `pidfd_getfd`.
pub fn set_non_dumpable() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` only updates the current process's mm dumpable flag.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Parse `/proc/<pid>/stat` into `(pid, state, ppid, pgrp)`.
///
/// Uses `rfind(')')` so executable names containing spaces or parentheses (e.g. `(bad ) cmd)`)
/// never corrupt field indexing.
pub fn parse_proc_stat(stat_content: &str) -> Option<(i32, char, i32, i32)> {
    let open = stat_content.find('(')?;
    let close = stat_content.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid: i32 = stat_content[..open].trim().parse().ok()?;
    let rest = stat_content.get(close + 2..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid: i32 = fields.next()?.parse().ok()?;
    let pgrp: i32 = fields.next()?.parse().ok()?;
    Some((pid, state, ppid, pgrp))
}

#[derive(Debug, Clone, Copy)]
struct ProcEntry {
    pid: i32,
    state: char,
    ppid: i32,
    pgrp: i32,
}

fn snapshot_proc_table() -> Option<Vec<ProcEntry>> {
    let rd = std::fs::read_dir("/proc").ok()?;
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let stat_path = entry.path().join("stat");
        if let Ok(raw) = std::fs::read_to_string(stat_path) {
            if let Some((pid, state, ppid, pgrp)) = parse_proc_stat(&raw) {
                out.push(ProcEntry {
                    pid,
                    state,
                    ppid,
                    pgrp,
                });
            }
        }
    }
    Some(out)
}

#[derive(Default)]
struct ChildTrackerInner {
    /// Serializes `cmd.spawn() + managed_pids.insert(pid)` against `reap_orphan_zombies()` so
    /// PID-1 / subreaper `SIGCHLD` handling can never observe a newly spawned child in `'Z'` state
    /// before its `ManagedChildGuard` is registered.
    spawn_reap_lock: Mutex<()>,
    managed_pids: Mutex<HashSet<u32>>,
}

/// Tracks direct child PIDs currently awaited by `tokio::process::Child` so the `SIGCHLD`
/// orphan reaper never steals their exit status (`ECHILD`).
///
/// Dropping [`ManagedChildGuard`] unregisters the PID, making any remaining zombie eligible
/// for background reaping.
#[derive(Clone, Default)]
pub struct ChildTracker {
    inner: Arc<ChildTrackerInner>,
}

pub struct ManagedChildGuard {
    pid: u32,
    tracker: ChildTracker,
}

impl Drop for ManagedChildGuard {
    fn drop(&mut self) {
        self.tracker.inner.managed_pids.lock().remove(&self.pid);
    }
}

impl ChildTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an already-known direct child PID while awaiting it via Tokio.
    pub fn guard(&self, pid: u32) -> ManagedChildGuard {
        self.inner.managed_pids.lock().insert(pid);
        ManagedChildGuard {
            pid,
            tracker: self.clone(),
        }
    }

    /// Atomically spawn `cmd` and register its PID in `managed_pids` while holding
    /// `spawn_reap_lock`, eliminating the TOCTOU window where `reap_orphan_zombies()` could
    /// reap a fast-exiting child (`true`, `echo`) before `guard(pid)` ran.
    pub fn spawn_command(&self, cmd: &mut Command) -> io::Result<(Child, u32, ManagedChildGuard)> {
        let _reap_guard = self.inner.spawn_reap_lock.lock();
        let child = cmd.spawn()?;
        let pid = child
            .id()
            .ok_or_else(|| io::Error::other("spawned child process missing PID"))?;
        let managed_guard = self.guard(pid);
        Ok((child, pid, managed_guard))
    }

    /// Reap reparented orphan zombies (`ppid == self` and `state == 'Z'`) without touching
    /// direct children still tracked by `tokio::process::Child`.
    pub fn reap_orphan_zombies(&self) -> usize {
        let _reap_guard = self.inner.spawn_reap_lock.lock();
        let self_pid = std::process::id() as i32;
        let mut reaped = 0usize;

        if let Some(procs) = snapshot_proc_table() {
            let managed = self.inner.managed_pids.lock().clone();
            for p in procs {
                if p.ppid == self_pid && p.state == 'Z' && !managed.contains(&(p.pid as u32)) {
                    let mut status: libc::c_int = 0;
                    // SAFETY: `waitpid` with `WNOHANG` on a specific zombie child PID cannot block.
                    let rc = unsafe { libc::waitpid(p.pid, &mut status, libc::WNOHANG) };
                    if rc > 0 {
                        reaped += 1;
                    }
                }
            }
            return reaped;
        }

        // Fallback if `/proc` is unmounted: safe to `waitpid(-1, WNOHANG)` when no Tokio child is active.
        if self.inner.managed_pids.lock().is_empty() {
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: non-blocking wait on any zombie child.
                let rc = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
                if rc > 0 {
                    reaped += 1;
                } else {
                    break;
                }
            }
        }
        reaped
    }
}

/// Spawn a background `SIGCHLD` reaper task (optionally setting `PR_SET_CHILD_SUBREAPER`).
pub fn spawn_zombie_reaper(set_subreaper: bool, tracker: ChildTracker) -> io::Result<JoinHandle<()>> {
    if set_subreaper && std::process::id() != 1 {
        enable_subreaper()?;
    }
    let mut sigchld = signal(SignalKind::child())?;
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                maybe_sig = sigchld.recv() => {
                    if maybe_sig.is_none() {
                        break;
                    }
                    tracker.reap_orphan_zombies();
                }
                _ = ticker.tick() => {
                    tracker.reap_orphan_zombies();
                }
            }
        }
    });
    Ok(handle)
}

/// Kill a single process group (`kill(-pgid, SIGKILL)`) plus any `/proc` descendants that may
/// have escaped into a new session/pgid via `setsid()`. Returns the number of signaled processes.
pub fn kill_pgid_and_descendants(pgid: i32) -> usize {
    kill_session_tree(None, &[pgid])
}

/// Send `sig` (defaulting to `SIGKILL` when `sig <= 0`) to process group `-pgid` plus any `/proc`
/// descendants that may have escaped into a new session/pgid via `setsid()`.
/// Returns the number of signaled processes/process groups.
pub fn kill_pgid_and_descendants_signal(pgid: i32, sig: i32) -> usize {
    let effective_sig = if sig <= 0 { libc::SIGKILL } else { sig };
    if effective_sig == libc::SIGKILL {
        return kill_pgid_and_descendants(pgid);
    }

    let self_pid = std::process::id() as i32;
    // SAFETY: `getpgrp` has no preconditions and returns the caller's process group ID.
    let self_pgid = unsafe { libc::getpgrp() };
    if pgid <= 1 || pgid == self_pid || pgid == self_pgid {
        return 0;
    }

    let mut signaled_pids = HashSet::new();
    let mut signaled_pgids = HashSet::new();

    if let Some(procs) = snapshot_proc_table() {
        let mut children_map: HashMap<i32, Vec<i32>> = HashMap::new();
        let mut by_pid: HashMap<i32, ProcEntry> = HashMap::new();
        for p in &procs {
            children_map.entry(p.ppid).or_default().push(p.pid);
            by_pid.insert(p.pid, *p);
        }

        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        for p in &procs {
            if p.pid > 1 && p.pid != self_pid && p.pgrp == pgid && visited.insert(p.pid) {
                queue.push_back(p.pid);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(kids) = children_map.get(&curr) {
                for &k in kids {
                    if k > 1 && k != self_pid && visited.insert(k) {
                        queue.push_back(k);
                    }
                }
            }
        }

        for &pid in &visited {
            if let Some(info) = by_pid.get(&pid) {
                if info.pgrp > 1 && info.pgrp != self_pid && info.pgrp != self_pgid {
                    let rc = unsafe { libc::kill(-info.pgrp, effective_sig) };
                    if rc == 0 {
                        signaled_pgids.insert(info.pgrp);
                    }
                }
            }
            let rc = unsafe { libc::kill(pid, effective_sig) };
            if rc == 0 {
                signaled_pids.insert(pid);
            }
        }
    }

    let rc = unsafe { libc::kill(-pgid, effective_sig) };
    if rc == 0 {
        signaled_pgids.insert(pgid);
    }

    signaled_pids.len().max(signaled_pgids.len())
}
