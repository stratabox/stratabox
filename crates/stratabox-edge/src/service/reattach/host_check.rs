//! Host PID, cgroup freeze (`cgroup.events` / `cgroup.freeze`), and L7 capability token
//! recovery helpers for `recover_sandboxes()`.

use crate::state::PersistedSandboxState;
use std::collections::BTreeMap;
use stratabox_proto::{AetherEndpoint, BackendKind};

#[cfg(target_os = "linux")]
fn host_pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let stat_path = format!("/proc/{pid}/stat");
    match std::fs::read_to_string(stat_path) {
        Ok(stat) => !stat
            .rfind(')')
            .and_then(|idx| stat.get(idx + 2..))
            .is_some_and(|rest| rest.starts_with('Z') || rest.starts_with('X')),
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn host_pid_is_alive(pid: u32) -> bool {
    pid > 0
}

pub(super) fn verify_paused_sandbox_host_state(
    persisted: &PersistedSandboxState,
    endpoint: &AetherEndpoint,
) -> Result<(), String> {
    let is_mock_mem = matches!(endpoint, AetherEndpoint::MockInMemory { .. });

    if persisted.request.backend == BackendKind::Container && !is_mock_mem {
        if let Some(pid) = persisted.pid.filter(|&p| p > 0 && p != 10_000) {
            if !host_pid_is_alive(pid) {
                return Err(format!("paused container pid {pid} is no longer alive"));
            }
        }
    }

    if let Some(ref cg_path) = persisted.cgroup_path {
        if !cg_path.is_dir() {
            return Err(format!(
                "paused sandbox cgroup directory {} is missing",
                cg_path.display()
            ));
        }
        let events_path = cg_path.join("cgroup.events");
        if events_path.is_file() {
            let events = std::fs::read_to_string(&events_path).map_err(|e| {
                format!(
                    "failed reading cgroup.events {}: {e}",
                    events_path.display()
                )
            })?;
            let mut populated = None;
            let mut frozen = None;
            for line in events.lines() {
                let mut parts = line.split_whitespace();
                match (parts.next(), parts.next()) {
                    (Some("populated"), Some(v)) => populated = Some(v == "1"),
                    (Some("frozen"), Some(v)) => frozen = Some(v == "1"),
                    _ => {}
                }
            }
            if persisted.request.backend == BackendKind::Container && populated == Some(false) {
                return Err(format!(
                    "paused container cgroup {} has populated=0",
                    cg_path.display()
                ));
            }
            if persisted.request.backend == BackendKind::Container && frozen == Some(false) {
                let freeze_val = std::fs::read_to_string(cg_path.join("cgroup.freeze"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if freeze_val != "1" {
                    return Err(format!(
                        "paused container cgroup {} is not frozen (cgroup.freeze={freeze_val})",
                        cg_path.display()
                    ));
                }
            }
        } else if persisted.request.backend == BackendKind::Container
            && cg_path.join("cgroup.freeze").is_file()
        {
            let freeze_val = std::fs::read_to_string(cg_path.join("cgroup.freeze"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if freeze_val != "1" {
                return Err(format!(
                    "paused container cgroup {} has cgroup.freeze={freeze_val}",
                    cg_path.display()
                ));
            }
        }
    }

    Ok(())
}

pub(crate) fn extract_l7_capability_token(env: &BTreeMap<String, String>) -> Option<String> {
    if let Some(pypi) = env.get("PIP_INDEX_URL").or_else(|| env.get("UV_INDEX_URL")) {
        if let Some((_, after)) = pypi.split_once("/l7/") {
            if let Some((tok, _)) = after.split_once('/') {
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    if let Some(proxy) = env.get("HTTP_PROXY").or_else(|| env.get("http_proxy")) {
        if let Some((_, after)) = proxy.split_once("://sbx:") {
            if let Some((tok, _)) = after.split_once('@') {
                if !tok.is_empty() {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}

pub(super) fn extract_l7_gateway_port(env: &BTreeMap<String, String>) -> Option<u16> {
    let parse_authority_port = |authority: &str| -> Option<u16> {
        let trimmed = authority.trim().trim_end_matches('/');
        if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
            return (sa.port() > 0).then_some(sa.port());
        }
        let (_, port_str) = trimmed.rsplit_once(':')?;
        port_str.parse::<u16>().ok().filter(|&p| p > 0)
    };

    if let Some(proxy) = env.get("HTTP_PROXY").or_else(|| env.get("http_proxy")) {
        if let Some((_, after_at)) = proxy.rsplit_once('@') {
            let host_port = after_at.split('/').next().unwrap_or(after_at);
            if let Some(p) = parse_authority_port(host_port) {
                return Some(p);
            }
        }
    }
    if let Some(pypi) = env.get("PIP_INDEX_URL").or_else(|| env.get("UV_INDEX_URL")) {
        if let Some((_, rest)) = pypi.split_once("://") {
            let host_port = rest.split('/').next().unwrap_or(rest);
            if let Some(p) = parse_authority_port(host_port) {
                return Some(p);
            }
        }
    }
    None
}
