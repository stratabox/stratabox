//! `/proc`-guided session process-tree and process-group `SIGKILL` teardown (`kill_session_tree` / `kill_session_tree_async`).

use super::{snapshot_proc_table, ProcEntry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

fn kill_session_tree_pass(
    self_pid: i32,
    self_pgid: i32,
    root_i32: Option<i32>,
    pgids: &[i32],
    signaled_pids: &mut HashSet<i32>,
    signaled_pgids: &mut HashSet<i32>,
) {
    if let Some(procs) = snapshot_proc_table() {
        let mut children_map: HashMap<i32, Vec<i32>> = HashMap::new();
        let mut by_pid: HashMap<i32, ProcEntry> = HashMap::new();
        for p in &procs {
            children_map.entry(p.ppid).or_default().push(p.pid);
            by_pid.insert(p.pid, *p);
        }

        let pgid_set: HashSet<i32> = pgids
            .iter()
            .copied()
            .filter(|&g| g > 1 && g != self_pgid)
            .collect();
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();

        if let Some(rpid) = root_i32 {
            if visited.insert(rpid) {
                queue.push_back(rpid);
            }
        }
        for p in &procs {
            if p.pid > 1 && p.pid != self_pid && pgid_set.contains(&p.pgrp) && visited.insert(p.pid)
            {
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

        // Kill all descendant process groups and descendant PIDs first (keeping `root_i32`
        // alive as subreaper anchor until after the second pass).
        for &pid in &visited {
            if Some(pid) == root_i32 {
                continue;
            }
            if let Some(info) = by_pid.get(&pid) {
                if info.pgrp > 1
                    && info.pgrp != self_pid
                    && info.pgrp != self_pgid
                    && Some(info.pgrp) != root_i32
                {
                    let rc = unsafe { libc::kill(-info.pgrp, libc::SIGKILL) };
                    if rc == 0 {
                        signaled_pgids.insert(info.pgrp);
                    }
                }
            }
            let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
            if rc == 0 {
                signaled_pids.insert(pid);
            }
        }
    }

    // Also signal all explicitly tracked non-root process groups directly (works without `/proc`).
    for &pgid in pgids {
        if pgid > 1 && pgid != self_pid && pgid != self_pgid && Some(pgid) != root_i32 {
            let rc = unsafe { libc::kill(-pgid, libc::SIGKILL) };
            if rc == 0 {
                signaled_pgids.insert(pgid);
            }
        }
    }
}

fn kill_session_leader(
    self_pgid: i32,
    root_i32: Option<i32>,
    signaled_pids: &mut HashSet<i32>,
    signaled_pgids: &mut HashSet<i32>,
) -> usize {
    if let Some(rpid) = root_i32 {
        if rpid != self_pgid && unsafe { libc::kill(-rpid, libc::SIGKILL) } == 0 {
            signaled_pgids.insert(rpid);
        }
        if unsafe { libc::kill(rpid, libc::SIGKILL) } == 0 {
            signaled_pids.insert(rpid);
        }
    }
    signaled_pids.len().max(signaled_pgids.len())
}

/// Deterministically terminate an entire session's process tree (synchronous variant):
/// 1. Walks `/proc` starting from `root_pid` (if any) and all `pgids`, collecting every member
///    and descendant process + process group.
/// 2. Sends `SIGKILL` to `-pgid` for every process group and `SIGKILL` to every PID.
/// 3. Repeats a second sweep to catch any mid-fork racing children.
pub fn kill_session_tree(root_pid: Option<u32>, pgids: &[i32]) -> usize {
    let self_pid = std::process::id() as i32;
    // SAFETY: `getpgrp` has no preconditions and returns the caller's process group ID.
    let self_pgid = unsafe { libc::getpgrp() };
    let root_i32 = root_pid
        .map(|p| p as i32)
        .filter(|&p| p > 1 && p != self_pid);

    let mut signaled_pids = HashSet::new();
    let mut signaled_pgids = HashSet::new();

    kill_session_tree_pass(
        self_pid,
        self_pgid,
        root_i32,
        pgids,
        &mut signaled_pids,
        &mut signaled_pgids,
    );
    if !signaled_pids.is_empty() || !signaled_pgids.is_empty() {
        std::thread::sleep(Duration::from_millis(5));
    }
    kill_session_tree_pass(
        self_pid,
        self_pgid,
        root_i32,
        pgids,
        &mut signaled_pids,
        &mut signaled_pgids,
    );

    kill_session_leader(self_pgid, root_i32, &mut signaled_pids, &mut signaled_pgids)
}

/// Async variant of [`kill_session_tree`] yielding via `tokio::time::sleep` between passes so
/// Tokio worker threads are never blocked during `CloseSession` / `Shutdown` sweeps.
pub async fn kill_session_tree_async(root_pid: Option<u32>, pgids: &[i32]) -> usize {
    let self_pid = std::process::id() as i32;
    // SAFETY: `getpgrp` has no preconditions and returns the caller's process group ID.
    let self_pgid = unsafe { libc::getpgrp() };
    let root_i32 = root_pid
        .map(|p| p as i32)
        .filter(|&p| p > 1 && p != self_pid);

    let mut signaled_pids = HashSet::new();
    let mut signaled_pgids = HashSet::new();

    kill_session_tree_pass(
        self_pid,
        self_pgid,
        root_i32,
        pgids,
        &mut signaled_pids,
        &mut signaled_pgids,
    );
    if !signaled_pids.is_empty() || !signaled_pgids.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    kill_session_tree_pass(
        self_pid,
        self_pgid,
        root_i32,
        pgids,
        &mut signaled_pids,
        &mut signaled_pgids,
    );

    kill_session_leader(self_pgid, root_i32, &mut signaled_pids, &mut signaled_pgids)
}
