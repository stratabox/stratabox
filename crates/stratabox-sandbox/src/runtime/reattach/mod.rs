//! Zero-downtime sandbox re-attachment (`SandboxRuntime::reattach_sandbox`) for [`LinuxSandboxRuntime`].
//!
//! Re-adopts live (`Running`) and frozen (`Paused`) sandboxes after an `EdgeDaemon` hot upgrade
//! or process restart without disturbing in-sandbox processes or unfreezing paused cgroups.

mod vm;
mod vm_meta;
#[cfg(test)]
mod tests;

pub(in crate::runtime) use self::vm::{PersistedTapMeta, ReattachedVm};
pub(in crate::runtime) use self::vm_meta::{PersistedFirecrackerMeta, PersistedQemuMeta};

use self::vm::reattach_vm_sandbox;
use super::{LinuxSandboxRuntime, ManagedSandbox};
use crate::cgroup::CgroupLeaf;
use crate::container::process_is_alive;
use crate::fncall::GpuAllocationLease;
use crate::network::{
    reserve_point_to_point_subnet_for_ip, resolve_default_dns_servers, CgroupEbpfFirewall,
    SandboxVethLink, ServiceEndpointRegistry,
};
use crate::reclaim::{pause_container_cgroup, resume_container_cgroup, SavedProcessVmas};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, SandboxState};
use stratabox_proto::traits::{
    AetherEndpoint, MountedRootfs, PauseMetrics, ResumeMetrics, SandboxReattachSpec,
    SandboxRuntime, SandboxSpawnSpec,
};
use uuid::Uuid;

pub(super) const LINUX_RUNTIME_META_FILE: &str = "linux_runtime.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::runtime) struct PersistedVethMeta {
    pub host_ifname: String,
    pub host_ip: Ipv4Addr,
    pub guest_ip: Ipv4Addr,
}

impl From<&SandboxVethLink> for PersistedVethMeta {
    fn from(v: &SandboxVethLink) -> Self {
        Self {
            host_ifname: v.host_ifname.clone(),
            host_ip: v.host_ip,
            guest_ip: v.guest_ip,
        }
    }
}

impl From<PersistedVethMeta> for SandboxVethLink {
    fn from(m: PersistedVethMeta) -> Self {
        Self {
            host_ifname: m.host_ifname,
            host_ip: m.host_ip,
            guest_ip: m.guest_ip,
        }
    }
}

/// Host-side runtime link & mount metadata persisted alongside `state.json` inside
/// `host_runtime_dir` so a newly booted `LinuxSandboxRuntime` can tear down `veth`/`tap`
/// interfaces and forked overlay mounts cleanly when a re-attached sandbox later stops.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(in crate::runtime) struct PersistedLinuxRuntimeMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veth: Option<PersistedVethMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap: Option<PersistedTapMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_overlay_mount: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_rootfs_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fc_vsock_uds_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fc_meta: Option<PersistedFirecrackerMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_meta: Option<PersistedQemuMeta>,
}

pub(in crate::runtime) fn write_linux_runtime_meta_best_effort(
    host_runtime_dir: &Path,
    meta: &PersistedLinuxRuntimeMeta,
) {
    let Ok(bytes) = serde_json::to_vec(meta) else {
        return;
    };
    let _ = fs::create_dir_all(host_runtime_dir);
    let tmp = host_runtime_dir.join(format!(
        ".{LINUX_RUNTIME_META_FILE}.{}.tmp",
        Uuid::new_v4().simple()
    ));
    let dst = host_runtime_dir.join(LINUX_RUNTIME_META_FILE);
    let write_res: std::io::Result<()> = (|| {
        let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &dst)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn read_linux_runtime_meta(host_runtime_dir: &Path) -> PersistedLinuxRuntimeMeta {
    let path = host_runtime_dir.join(LINUX_RUNTIME_META_FILE);
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<PersistedLinuxRuntimeMeta>(&b).ok())
        .unwrap_or_default()
}

/// Live or paused `Container` sandbox re-adopted by [`LinuxSandboxRuntime::reattach_sandbox`].
pub(crate) struct ReattachedContainer {
    pub(in crate::runtime) pid: u32,
    pub(in crate::runtime) cgroup_leaf: CgroupLeaf,
    pub(in crate::runtime) ebpf_fw: CgroupEbpfFirewall,
    pub(in crate::runtime) aether_sock_path: PathBuf,
    pub(in crate::runtime) host_runtime_dir: PathBuf,
    pub(in crate::runtime) veth: Option<SandboxVethLink>,
    pub(in crate::runtime) dns_servers: Vec<String>,
    pub(in crate::runtime) paused_state: Mutex<Option<Vec<SavedProcessVmas>>>,
    pub(in crate::runtime) spec: SandboxSpawnSpec,
    pub(in crate::runtime) rootfs: MountedRootfs,
    pub(in crate::runtime) fork_overlay_mount: Option<PathBuf>,
    pub(in crate::runtime) fork_rootfs_dir: Option<PathBuf>,
    pub(in crate::runtime) last_snapshot_id: Mutex<Option<String>>,
    pub(in crate::runtime) restore_mode: Option<String>,
    pub(in crate::runtime) gpu_lease: Option<GpuAllocationLease>,
    cleaned_up: AtomicBool,
}

impl ReattachedContainer {
    pub(in crate::runtime) fn allocated_gpus(&self) -> Vec<String> {
        self.gpu_lease
            .as_ref()
            .map(|l| l.allocated_gpus.clone())
            .unwrap_or_default()
    }
    pub(in crate::runtime) fn is_alive(&self) -> bool {
        if self.cleaned_up.load(Ordering::Acquire) {
            return false;
        }
        process_is_alive(self.pid)
            || self
                .cgroup_leaf
                .list_pids()
                .is_ok_and(|pids| !pids.is_empty())
    }

    pub(in crate::runtime) fn pause(&self) -> ApiResult<PauseMetrics> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "reattached container pid {} is no longer alive",
                self.pid
            )));
        }
        let (metrics, saved) = pause_container_cgroup(&self.cgroup_leaf)?;
        *self.paused_state.lock() = Some(saved);
        Ok(metrics)
    }

    pub(in crate::runtime) fn resume(&self) -> ApiResult<ResumeMetrics> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "reattached container pid {} is no longer alive",
                self.pid
            )));
        }
        let saved = self.paused_state.lock().take().unwrap_or_default();
        resume_container_cgroup(&self.cgroup_leaf, &saved)
    }

    pub(in crate::runtime) fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "reattached container pid {} is no longer alive",
                self.pid
            )));
        }
        self.ebpf_fw
            .update_rules_with_dns(rules, custom_allowlist, registry, &self.dns_servers)
    }

    pub(in crate::runtime) fn stop_and_cleanup(&self) -> ApiResult<()> {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.ebpf_fw.detach();
        let res = self.cgroup_leaf.kill_and_remove(Some(self.pid as i32));
        if let Some(ref veth) = self.veth {
            veth.teardown();
        }
        if let Some(ref mp) = self.fork_overlay_mount {
            if let Ok(c_mp) = CString::new(mp.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::umount2(c_mp.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
        if let Some(ref dir) = self.fork_rootfs_dir {
            let _ = fs::remove_dir_all(dir);
        }
        let _ = fs::remove_file(&self.aether_sock_path);
        let _ = fs::remove_file(self.host_runtime_dir.join("aether.log"));
        let _ = fs::remove_file(self.host_runtime_dir.join("resolv.conf"));
        let _ = fs::remove_file(self.host_runtime_dir.join(LINUX_RUNTIME_META_FILE));
        reap_child_bounded(self.pid);
        res
    }
}

pub(super) fn reap_child_bounded(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
    loop {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if rc != 0 || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

impl Drop for ReattachedContainer {
    fn drop(&mut self) {
        let _ = self.stop_and_cleanup();
    }
}

fn verify_cgroup_populated_and_pause_state(
    cgroup_leaf: &CgroupLeaf,
    expected_paused: bool,
) -> ApiResult<()> {
    let cg_dir = cgroup_leaf.path();
    if !cg_dir.is_dir() {
        return Err(ApiError::sandbox_failed(format!(
            "sandbox cgroup directory {} no longer exists",
            cg_dir.display()
        )));
    }

    let events_path = cg_dir.join("cgroup.events");
    if events_path.is_file() {
        let events = fs::read_to_string(&events_path).map_err(|e| {
            ApiError::sandbox_failed(format!(
                "failed reading cgroup.events {}: {e}",
                events_path.display()
            ))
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
        if populated == Some(false) {
            return Err(ApiError::sandbox_failed(format!(
                "sandbox cgroup {} has populated=0 (all processes exited)",
                cg_dir.display()
            )));
        }
        if expected_paused && frozen == Some(false) {
            let freeze_flag = fs::read_to_string(cg_dir.join("cgroup.freeze"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if freeze_flag != "1" {
                return Err(ApiError::sandbox_failed(format!(
                    "paused sandbox cgroup {} is not frozen (cgroup.freeze={freeze_flag})",
                    cg_dir.display()
                )));
            }
        }
    } else if expected_paused && cg_dir.join("cgroup.freeze").is_file() && !cgroup_leaf.is_frozen()
    {
        return Err(ApiError::sandbox_failed(format!(
            "paused sandbox cgroup {} has cgroup.freeze != 1",
            cg_dir.display()
        )));
    }

    Ok(())
}

impl LinuxSandboxRuntime {
    pub(in crate::runtime) async fn reattach_sandbox_impl(
        &self,
        spec: &SandboxReattachSpec,
    ) -> ApiResult<()> {
        if self.sandboxes.contains_key(&spec.sandbox_id) {
            if !self.is_alive(&spec.sandbox_id).await? {
                self.sandboxes.remove(&spec.sandbox_id);
                return Err(ApiError::sandbox_failed(format!(
                    "existing sandbox {} is no longer alive",
                    spec.sandbox_id
                )));
            }
            return Ok(());
        }

        let spec_owned = spec.clone();
        let default_cg_parent = self.cgroup_mgr.parent_dir().to_path_buf();
        let service_registry = self.config.service_registry.clone();
        let gpu_allocator = Arc::clone(&self.gpu_allocator);
        let jailer_cfg = self.config.firecracker_jailer.clone();
        let snapshot_cfg = self.config.firecracker_snapshots.clone();
        let fc_bin = self.config.firecracker_binary_path.clone();

        let reattached = tokio::task::spawn_blocking(move || -> ApiResult<ManagedSandbox> {
            let cg_path = spec_owned
                .cgroup_path
                .clone()
                .unwrap_or_else(|| default_cg_parent.join(spec_owned.sandbox_id.as_str()));
            let cgroup_leaf = CgroupLeaf::from_path(&cg_path);
            let meta = read_linux_runtime_meta(&spec_owned.host_runtime_dir);
            let dns_servers = resolve_default_dns_servers(&spec_owned.request.dns_servers);

            match spec_owned.request.backend {
                BackendKind::Container => {
                    let is_paused = spec_owned.state == SandboxState::Paused;
                    verify_cgroup_populated_and_pause_state(&cgroup_leaf, is_paused)?;

                    let live_pid = match spec_owned.pid.filter(|&p| p > 0) {
                        Some(pid) if process_is_alive(pid) => pid,
                        Some(pid) => {
                            return Err(ApiError::sandbox_failed(format!(
                                "container {} reaper pid {pid} is dead",
                                spec_owned.sandbox_id
                            )));
                        }
                        None => cgroup_leaf
                            .list_pids()
                            .ok()
                            .and_then(|pids| pids.into_iter().find(|&p| process_is_alive(p)))
                            .ok_or_else(|| {
                                ApiError::sandbox_failed(format!(
                                    "container {} has no live PIDs in cgroup {}",
                                    spec_owned.sandbox_id,
                                    cg_path.display()
                                ))
                            })?,
                    };

                    let aether_sock_path = match &spec_owned.aether_endpoint {
                        AetherEndpoint::UnixSocket { path } => path.clone(),
                        other => {
                            return Err(ApiError::invalid_argument(format!(
                                "container {} cannot reattach non-UDS endpoint {other:?}",
                                spec_owned.sandbox_id
                            )));
                        }
                    };
                    if !aether_sock_path.exists() {
                        return Err(ApiError::sandbox_failed(format!(
                            "container {} aether UDS {} missing on disk",
                            spec_owned.sandbox_id,
                            aether_sock_path.display()
                        )));
                    }

                    let ebpf_fw = CgroupEbpfFirewall::attach_with_dns(
                        &cgroup_leaf,
                        &spec_owned.request.network_rules,
                        &spec_owned.request.custom_network_allowlist,
                        &service_registry,
                        &dns_servers,
                    )?;

                    let paused_state = if is_paused {
                        Some(Vec::new())
                    } else {
                        None
                    };

                    let rootfs = spec_owned.rootfs.clone().unwrap_or_else(|| MountedRootfs {
                        sandbox_id: spec_owned.sandbox_id.clone(),
                        merged_dir: spec_owned.host_runtime_dir.join("merged"),
                        upper_dir: spec_owned.host_runtime_dir.join("upper"),
                        work_dir: spec_owned.host_runtime_dir.join("work"),
                        lower_dirs: Vec::new(),
                        pmem_layer_files: Vec::new(),
                        pmem_layer_blobs: Vec::new(),
                        writable_block_dev: None,
                        docker_block_dev: None,
                    });

                    let veth: Option<SandboxVethLink> = meta.veth.map(SandboxVethLink::from);
                    if let Some(ref v) = veth {
                        reserve_point_to_point_subnet_for_ip(v.host_ip);
                    }
                    let gpu_lease = gpu_allocator.reserve_recovered_gpus(
                        spec_owned.request.gpu_mode,
                        &spec_owned.allocated_gpus,
                    );

                    let rc = ReattachedContainer {
                        pid: live_pid,
                        cgroup_leaf,
                        ebpf_fw,
                        aether_sock_path,
                        host_runtime_dir: spec_owned.host_runtime_dir.clone(),
                        veth,
                        dns_servers,
                        paused_state: Mutex::new(paused_state),
                        spec: SandboxSpawnSpec {
                            sandbox_id: spec_owned.sandbox_id.clone(),
                            request: spec_owned.request.clone(),
                            host_runtime_dir: spec_owned.host_runtime_dir.clone(),
                        },
                        rootfs,
                        fork_overlay_mount: meta.fork_overlay_mount,
                        fork_rootfs_dir: meta.fork_rootfs_dir,
                        last_snapshot_id: Mutex::new(spec_owned.request.from_snapshot_id.clone()),
                        restore_mode: spec_owned.restore_mode.clone(),
                        gpu_lease,
                        cleaned_up: AtomicBool::new(false),
                    };
                    Ok(ManagedSandbox::ReattachedContainer(Arc::new(rc)))
                }
                BackendKind::MicroVm | BackendKind::FullVm => reattach_vm_sandbox(
                    &spec_owned,
                    cgroup_leaf,
                    meta,
                    dns_servers,
                    &jailer_cfg,
                    &snapshot_cfg,
                    &fc_bin,
                ),
                BackendKind::FnCall => Err(ApiError::invalid_argument(
                    "stateless FnCall cannot be reattached",
                )),
            }
        })
        .await
        .map_err(|e| ApiError::internal(format!("reattach_sandbox task failed: {e}")))??;

        if let ManagedSandbox::Firecracker(ref fc) = reattached {
            fc.set_uffd_telemetry(Arc::clone(&self.uffd_telemetry));
        }
        self.sandboxes.insert(spec.sandbox_id.clone(), reattached);
        Ok(())
    }
}
