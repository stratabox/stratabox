//! Shared RPC, process-lifecycle, user-namespace, and cgroup helpers for `stratabox-agent` tests.

#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;
use stratabox_proto::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::Child;

pub fn agent_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_stratabox-agent"))
}

/// RAII process guard ensuring test child daemons and their session trees are terminated on drop.
pub struct ChildProcessGuard {
    pub child: Child,
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.child.id() {
            stratabox_agent::kill_session_tree(Some(pid), &[pid as i32]);
        }
        let _ = self.child.start_kill();
    }
}

pub async fn rpc_call<S>(stream: &mut S, req_id: u64, req: AetherRpcRequest) -> AetherRpcResponse
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_rpc_request(stream, req_id, req)
        .await
        .expect("write_rpc_request");
    let frame = read_rpc_response(stream)
        .await
        .expect("read_rpc_response")
        .expect("unexpected EOF from aether");
    assert_eq!(frame.request_id, req_id);
    frame.response
}

pub fn pid_is_alive_non_zombie(pid: i32) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        return false;
    }
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some((_, state, _, _)) = stratabox_agent::reaper::parse_proc_stat(&stat) {
            return state != 'Z';
        }
    }
    true
}

pub async fn wait_for_pid_death(pid: i32, max_wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        if !pid_is_alive_non_zombie(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    !pid_is_alive_non_zombie(pid)
}

fn id_mapped_in_proc_map(map_path: &str, target_id: u32) -> bool {
    let Ok(raw) = std::fs::read_to_string(map_path) else {
        return true;
    };
    if raw.trim().is_empty() {
        return false;
    }
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(start_s), Some(_host_s), Some(len_s)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let (Ok(start), Ok(len)) = (start_s.parse::<u64>(), len_s.parse::<u64>()) {
            let tid = u64::from(target_id);
            if tid >= start && tid < start.saturating_add(len) {
                return true;
            }
        }
    }
    false
}

pub fn uid_gid_mapped_in_userns(uid: u32, gid: u32) -> bool {
    id_mapped_in_proc_map("/proc/self/uid_map", uid)
        && id_mapped_in_proc_map("/proc/self/gid_map", gid)
}

pub struct TempCgroupGuard {
    pub parent: PathBuf,
    pub leaf: PathBuf,
}

impl Drop for TempCgroupGuard {
    fn drop(&mut self) {
        let _ = std::fs::write(self.leaf.join("cgroup.kill"), "1");
        for _ in 0..30 {
            if std::fs::remove_dir(&self.leaf).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir(&self.parent);
    }
}
