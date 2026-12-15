//! Persistent Firecracker (`MicroVm`) and QEMU (`FullVm`) runtime metadata so hot-reattached
//! VMs reconstruct full `ManagedSandbox::Firecracker` / `ManagedSandbox::QemuVm` instances
//! capable of `pause()`, `resume()`, `create_snapshot()`, and `fork_sandbox()`.

use super::{
    write_linux_runtime_meta_best_effort, PersistedLinuxRuntimeMeta, PersistedTapMeta,
};
use crate::cgroup::CgroupLeaf;
use crate::common::owner_lock::DirOwnerLock;
use crate::firecracker::{
    ActiveSnapshot, FirecrackerInstance, FirecrackerSnapshotConfig, RunningFc, StagedBackingFile,
};
use crate::jailer::{FirecrackerJailerConfig, JailedSandboxRoot};
use crate::network::SandboxTapLink;
use crate::runtime::{LinuxSandboxRuntime, ManagedQemuVm};
use crate::vm::{reserve_guest_cid, VmInstance};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use stratabox_proto::models::SandboxState;
use stratabox_proto::traits::{MountedRootfs, SandboxReattachSpec, SandboxSpawnSpec};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::runtime) struct PersistedFirecrackerMeta {
    #[serde(default)]
    pub project_id: Option<String>,
    pub vsock_port: u32,
    pub memory_limit_mb: u64,
    pub vcpus: u32,
    pub sock_dir: PathBuf,
    pub api_sock_path: PathBuf,
    pub vsock_uds_path: PathBuf,
    #[serde(default)]
    pub initrd_path: Option<PathBuf>,
    #[serde(default)]
    pub config_json_path: Option<PathBuf>,
    pub use_jailer: bool,
    #[serde(default)]
    pub active_jail_id: Option<String>,
    #[serde(default)]
    pub active_restore_mode: Option<String>,
    #[serde(default)]
    pub pmem_backings: Vec<StagedBackingFile>,
    #[serde(default)]
    pub pmem_layer_blobs: Vec<Option<PathBuf>>,
    #[serde(default)]
    pub ro_drive_backings: Vec<StagedBackingFile>,
    #[serde(default)]
    pub rw_disk_host_path: Option<PathBuf>,
    #[serde(default)]
    pub owns_rw_disk: bool,
    #[serde(default)]
    pub docker_disk_host_path: Option<PathBuf>,
    #[serde(default)]
    pub owns_docker_disk: bool,
    #[serde(default)]
    pub jail_gen: u64,
    #[serde(default)]
    pub snap_seq: u64,
    #[serde(default)]
    pub full_epoch_seq: u64,
    #[serde(default)]
    pub active_snapshot: Option<ActiveSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::runtime) struct PersistedQemuMeta {
    pub cid: u32,
    pub vsock_port: u32,
    pub qmp_sock_path: PathBuf,
    pub state_snapshot_path: PathBuf,
    pub initrd_path: PathBuf,
    #[serde(default)]
    pub disk_overlay_path: Option<PathBuf>,
    #[serde(default)]
    pub qemu_args_base: Vec<String>,
    pub rootfs: MountedRootfs,
    #[serde(default)]
    pub restore_mode: Option<String>,
}

impl PersistedFirecrackerMeta {
    pub(in crate::runtime) fn capture(fc: &FirecrackerInstance) -> Self {
        let (active_jail_id, active_restore_mode) = fc
            .running
            .try_lock()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|r| {
                    (
                        r.jail_root.as_ref().map(|j| j.jail_id().to_string()),
                        r.restore_mode.clone(),
                    )
                })
            })
            .unwrap_or((None, None));
        let active_snapshot = fc.snapshot.try_lock().ok().and_then(|s| s.clone());

        Self {
            project_id: fc.project_id.clone(),
            vsock_port: fc.vsock_port,
            memory_limit_mb: fc.memory_limit_mb,
            vcpus: fc.vcpus,
            sock_dir: fc.sock_dir.clone(),
            api_sock_path: fc.current_api_sock_path(),
            vsock_uds_path: fc.current_vsock_uds_path(),
            initrd_path: fc.initrd_path.clone(),
            config_json_path: fc.config_json_path.clone(),
            use_jailer: fc.use_jailer,
            active_jail_id,
            active_restore_mode,
            pmem_backings: fc.pmem_backings.clone(),
            pmem_layer_blobs: fc.pmem_layer_blobs.clone(),
            ro_drive_backings: fc.ro_drive_backings.clone(),
            rw_disk_host_path: fc.rw_disk_host_path.clone(),
            owns_rw_disk: fc.owns_rw_disk,
            docker_disk_host_path: fc.docker_disk_host_path.clone(),
            owns_docker_disk: fc.owns_docker_disk,
            jail_gen: fc.jail_gen.load(Ordering::Acquire),
            snap_seq: fc.snap_seq.load(Ordering::Acquire),
            full_epoch_seq: fc.full_epoch_seq.load(Ordering::Acquire),
            active_snapshot,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn reconstruct(
        self,
        spec: &SandboxReattachSpec,
        cgroup_leaf: CgroupLeaf,
        tap: Option<SandboxTapLink>,
        dns_servers: Vec<String>,
        jailer_cfg: &FirecrackerJailerConfig,
        snapshot_cfg: &FirecrackerSnapshotConfig,
        firecracker_bin: &Path,
    ) -> Arc<FirecrackerInstance> {
        let sock_dir_lock = if !self.use_jailer && self.sock_dir.is_dir() {
            DirOwnerLock::acquire_in(&self.sock_dir, "Firecracker workdir").ok()
        } else {
            None
        };

        let running_opt = if spec.state == SandboxState::Running {
            spec.pid.filter(|&p| p > 0).map(|pid| {
                let jail_root = if self.use_jailer {
                    self.active_jail_id
                        .as_deref()
                        .and_then(|jid| {
                            JailedSandboxRoot::reattach_existing(
                                jailer_cfg.clone(),
                                firecracker_bin,
                                jid,
                            )
                        })
                        .or_else(|| {
                            JailedSandboxRoot::reattach_existing(
                                jailer_cfg.clone(),
                                firecracker_bin,
                                spec.sandbox_id.uid(),
                            )
                        })
                } else {
                    None
                };
                RunningFc {
                    child: None,
                    pid,
                    uffd_server: None,
                    jail_root,
                    restore_mode: self
                        .active_restore_mode
                        .or_else(|| spec.restore_mode.clone()),
                }
            })
        } else {
            None
        };

        let project_id = self
            .project_id
            .filter(|s| !s.is_empty())
            .or_else(|| spec.request.project_id.clone().filter(|s| !s.is_empty()));

        Arc::new(FirecrackerInstance {
            sandbox_id: spec.sandbox_id.clone(),
            project_id,
            vsock_port: self.vsock_port,
            memory_limit_mb: self.memory_limit_mb,
            vcpus: self.vcpus,
            sock_dir: self.sock_dir,
            api_sock_path: RwLock::new(self.api_sock_path),
            vsock_uds_path: RwLock::new(self.vsock_uds_path),
            host_runtime_dir: spec.host_runtime_dir.clone(),
            initrd_path: self.initrd_path,
            config_json_path: self.config_json_path,
            cgroup_leaf,
            qos_class: spec.request.qos_class,
            tap,
            dns_servers,
            use_jailer: self.use_jailer,
            jailer_cfg: jailer_cfg.clone(),
            snapshot_cfg: snapshot_cfg.clone(),
            pmem_backings: self.pmem_backings,
            pmem_layer_blobs: self.pmem_layer_blobs,
            ro_drive_backings: self.ro_drive_backings,
            rw_disk_host_path: self.rw_disk_host_path,
            owns_rw_disk: self.owns_rw_disk,
            docker_disk_host_path: self.docker_disk_host_path,
            owns_docker_disk: self.owns_docker_disk,
            jail_gen: AtomicU64::new(self.jail_gen),
            snap_seq: AtomicU64::new(self.snap_seq),
            full_epoch_seq: AtomicU64::new(self.full_epoch_seq),
            lifecycle_lock: tokio::sync::Mutex::new(()),
            cleaned_up: AtomicBool::new(false),
            snapshot: tokio::sync::Mutex::new(self.active_snapshot),
            template_anchor: tokio::sync::Mutex::new(None),
            running: tokio::sync::Mutex::new(running_opt),
            uffd_telemetry: RwLock::new(None),
            _sock_dir_lock: sock_dir_lock,
        })
    }
}

impl PersistedQemuMeta {
    pub(in crate::runtime) fn capture(
        vm: &VmInstance,
        rootfs: &MountedRootfs,
        restore_mode: Option<&str>,
    ) -> Self {
        Self {
            cid: vm.cid,
            vsock_port: vm.vsock_port,
            qmp_sock_path: vm.qmp_sock_path.clone(),
            state_snapshot_path: vm.state_snapshot_path.clone(),
            initrd_path: vm.initrd_path.clone(),
            disk_overlay_path: vm.disk_overlay_path.clone(),
            qemu_args_base: vm.qemu_args_base.clone(),
            rootfs: rootfs.clone(),
            restore_mode: restore_mode.map(String::from),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn reconstruct(
        self,
        spec: &SandboxReattachSpec,
        cgroup_leaf: CgroupLeaf,
        tap: Option<SandboxTapLink>,
        dns_servers: Vec<String>,
    ) -> Arc<ManagedQemuVm> {
        let cid_lease = reserve_guest_cid(self.cid);
        let live_pid = (spec.state == SandboxState::Running)
            .then_some(spec.pid)
            .flatten()
            .filter(|&p| p > 0);
        let rootfs = spec.rootfs.clone().unwrap_or(self.rootfs);
        let vm_inst = VmInstance::from_reattached(
            spec.request.backend,
            self.cid,
            cid_lease,
            self.vsock_port,
            spec.host_runtime_dir.clone(),
            self.qmp_sock_path,
            self.state_snapshot_path,
            self.initrd_path,
            self.disk_overlay_path,
            self.qemu_args_base,
            cgroup_leaf,
            spec.request.qos_class,
            tap,
            dns_servers,
            live_pid,
        );
        Arc::new(ManagedQemuVm {
            instance: Arc::new(vm_inst),
            spec: SandboxSpawnSpec {
                sandbox_id: spec.sandbox_id.clone(),
                request: spec.request.clone(),
                host_runtime_dir: spec.host_runtime_dir.clone(),
            },
            rootfs,
            last_snapshot_id: Mutex::new(spec.request.from_snapshot_id.clone()),
            restore_mode: self.restore_mode.or_else(|| spec.restore_mode.clone()),
        })
    }
}

impl LinuxSandboxRuntime {
    pub(in crate::runtime) fn refresh_fc_runtime_meta(fc: &FirecrackerInstance) {
        let fc_meta = PersistedFirecrackerMeta::capture(fc);
        write_linux_runtime_meta_best_effort(
            &fc.host_runtime_dir,
            &PersistedLinuxRuntimeMeta {
                tap: fc.tap.as_ref().map(PersistedTapMeta::from),
                fc_vsock_uds_path: Some(fc_meta.vsock_uds_path.clone()),
                fc_meta: Some(fc_meta),
                ..Default::default()
            },
        );
    }

    pub(in crate::runtime) fn refresh_qemu_runtime_meta(
        vm: &VmInstance,
        rootfs: &MountedRootfs,
        restore_mode: Option<&str>,
    ) {
        let qemu_meta = PersistedQemuMeta::capture(vm, rootfs, restore_mode);
        write_linux_runtime_meta_best_effort(
            &vm.host_runtime_dir,
            &PersistedLinuxRuntimeMeta {
                tap: vm.tap.as_ref().map(PersistedTapMeta::from),
                qemu_meta: Some(qemu_meta),
                ..Default::default()
            },
        );
    }
}
