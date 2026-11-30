//! `MicroVm` & `FullVm` hot-upgrade re-attachment handles, TAP metadata, and paused snapshot checks.

use super::{reap_child_bounded, PersistedLinuxRuntimeMeta, LINUX_RUNTIME_META_FILE};
use crate::cgroup::CgroupLeaf;
use crate::container::process_is_alive;
use crate::firecracker::{FirecrackerSnapshotConfig, FIRECRACKER_GUEST_CID};
use crate::jailer::FirecrackerJailerConfig;
use crate::network::{
    reserve_point_to_point_subnet_for_ip, SandboxTapLink, ServiceEndpointRegistry,
};
use crate::runtime::ManagedSandbox;
use crate::vm::{reserve_guest_cid, GuestCidLease};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SandboxState};
use stratabox_proto::traits::{AetherEndpoint, SandboxReattachSpec};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::runtime) struct PersistedTapMeta {
    pub host_ifname: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
    pub guest_mac: String,
    pub nft_table: String,
}

impl From<&SandboxTapLink> for PersistedTapMeta {
    fn from(t: &SandboxTapLink) -> Self {
        Self {
            host_ifname: t.host_ifname.clone(),
            host_ip: t.host_ip,
            guest_ip: t.guest_ip,
            guest_mac: t.guest_mac.clone(),
            nft_table: t.nft_table.clone(),
        }
    }
}

impl From<PersistedTapMeta> for SandboxTapLink {
    fn from(m: PersistedTapMeta) -> Self {
        Self {
            host_ifname: m.host_ifname,
            host_ip: m.host_ip,
            guest_ip: m.guest_ip,
            guest_mac: m.guest_mac,
            nft_table: m.nft_table,
        }
    }
}

pub(in crate::runtime) fn has_paused_vm_snapshot_files(host_runtime_dir: &Path) -> bool {
    if host_runtime_dir.join("vm.state").is_file() {
        return true;
    }
    let Ok(rd) = fs::read_dir(host_runtime_dir) else {
        return false;
    };
    for item in rd.flatten() {
        let Ok(ft) = item.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = item.file_name();
        let s = name.to_string_lossy();
        if s.starts_with("fc.snap.") || s.starts_with("fc-vmstate-") || s.ends_with(".snap") {
            return true;
        }
    }
    false
}

/// Re-adopted `MicroVm` or `FullVm` process handle across an `EdgeDaemon` hot upgrade.
pub(crate) struct ReattachedVm {
    pub(in crate::runtime) pid: Option<u32>,
    pub(in crate::runtime) cgroup_leaf: CgroupLeaf,
    pub(in crate::runtime) tap: Option<SandboxTapLink>,
    pub(in crate::runtime) dns_servers: Vec<String>,
    pub(in crate::runtime) host_runtime_dir: PathBuf,
    pub(in crate::runtime) fc_vsock_uds_path: Option<PathBuf>,
    pub(in crate::runtime) restore_mode: Option<String>,
    pub(in crate::runtime) _cid_lease: Option<GuestCidLease>,
    pub(super) cleaned_up: AtomicBool,
}

impl ReattachedVm {
    pub(in crate::runtime) fn is_alive(&self) -> bool {
        if self.cleaned_up.load(Ordering::Acquire) {
            return false;
        }
        if let Some(pid) = self.pid.filter(|&p| p > 0) {
            if process_is_alive(pid) {
                return true;
            }
        }
        self.cgroup_leaf
            .list_pids()
            .is_ok_and(|pids| !pids.is_empty())
            || has_paused_vm_snapshot_files(&self.host_runtime_dir)
    }

    pub(in crate::runtime) fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        if let Some(ref tap) = self.tap {
            tap.update_network_rules(rules, custom_allowlist, registry, &self.dns_servers)
        } else {
            Ok(())
        }
    }

    pub(in crate::runtime) fn stop_and_cleanup(&self) -> ApiResult<()> {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(pid) = self.pid.filter(|&p| p > 0) {
            unsafe {
                let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        let res = self.cgroup_leaf.kill_and_remove(self.pid.map(|p| p as i32));
        if let Some(ref tap) = self.tap {
            tap.teardown();
        }
        let _ = fs::remove_file(self.host_runtime_dir.join(LINUX_RUNTIME_META_FILE));
        if let Some(pid) = self.pid.filter(|&p| p > 0) {
            reap_child_bounded(pid);
        }
        res
    }
}

impl Drop for ReattachedVm {
    fn drop(&mut self) {
        let _ = self.stop_and_cleanup();
    }
}

pub(super) fn reattach_vm_sandbox(
    spec_owned: &SandboxReattachSpec,
    cgroup_leaf: CgroupLeaf,
    meta: PersistedLinuxRuntimeMeta,
    dns_servers: Vec<String>,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
    firecracker_bin: &Path,
) -> ApiResult<ManagedSandbox> {
    if spec_owned.state == SandboxState::Running {
        let pid = spec_owned.pid.filter(|&p| p > 0).ok_or_else(|| {
            ApiError::sandbox_failed(format!(
                "running VM {} missing hypervisor pid",
                spec_owned.sandbox_id
            ))
        })?;
        if !process_is_alive(pid) {
            return Err(ApiError::sandbox_failed(format!(
                "VM {} hypervisor pid {pid} is dead",
                spec_owned.sandbox_id
            )));
        }
    } else if !has_paused_vm_snapshot_files(&spec_owned.host_runtime_dir) {
        return Err(ApiError::sandbox_failed(format!(
            "paused VM {} snapshot state missing in {}",
            spec_owned.sandbox_id,
            spec_owned.host_runtime_dir.display()
        )));
    }

    let tap: Option<SandboxTapLink> = meta.tap.map(SandboxTapLink::from);
    if let Some(ref t) = tap {
        reserve_point_to_point_subnet_for_ip(t.host_ip);
    }

    if spec_owned.request.backend == BackendKind::MicroVm {
        if let Some(fc_meta) = meta.fc_meta {
            let fc = fc_meta.reconstruct(
                spec_owned,
                cgroup_leaf,
                tap,
                dns_servers,
                jailer_cfg,
                snapshot_cfg,
                firecracker_bin,
            );
            return Ok(ManagedSandbox::Firecracker(fc));
        }
    } else if spec_owned.request.backend == BackendKind::FullVm {
        if let Some(qemu_meta) = meta.qemu_meta {
            let mv = qemu_meta.reconstruct(spec_owned, cgroup_leaf, tap, dns_servers);
            return Ok(ManagedSandbox::QemuVm(mv));
        }
    }

    let cid_lease = match spec_owned.aether_endpoint {
        AetherEndpoint::Vsock { cid, .. } if cid != FIRECRACKER_GUEST_CID => {
            Some(reserve_guest_cid(cid))
        }
        _ => None,
    };

    let rv = ReattachedVm {
        pid: spec_owned.pid,
        cgroup_leaf,
        tap,
        dns_servers,
        host_runtime_dir: spec_owned.host_runtime_dir.clone(),
        fc_vsock_uds_path: meta.fc_vsock_uds_path,
        restore_mode: spec_owned.restore_mode.clone(),
        _cid_lease: cid_lease,
        cleaned_up: AtomicBool::new(false),
    };
    Ok(ManagedSandbox::ReattachedVm(Arc::new(rv)))
}
