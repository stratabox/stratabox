//! Synchronous TAP/initramfs/jail/cgroup preparation for Firecracker cold-boot spawning.

use super::super::{FirecrackerSnapshotConfig, StagedBackingFile};
use super::staging::{stage_boot_media_and_write_config, StagedColdBootConfig};
use crate::cgroup::{CgroupLeafGuard, CgroupLimits, CgroupManager};
use crate::common::owner_lock::DirOwnerLock;
use crate::jailer::{FirecrackerJailerConfig, JailedSandboxRoot};
use crate::network::{
    resolve_default_dns_servers, SandboxTapLink, ServiceEndpointRegistry, TapLeaseGuard,
};
use crate::vm::build_vm_initrd_with_overlay_and_init_dirs;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec};

pub(super) struct PreparedColdBoot {
    pub(super) use_jailer: bool,
    pub(super) sock_dir: PathBuf,
    pub(super) sock_dir_lock: Option<DirOwnerLock>,
    pub(super) tap_guard: TapLeaseGuard,
    pub(super) cgroup_guard: CgroupLeafGuard,
    pub(super) dns_servers: Vec<String>,
    pub(super) guest_mem_mb: u64,
    pub(super) vcpus: u32,
    pub(super) initrd_path: PathBuf,
    pub(super) config_json_path: PathBuf,
    pub(super) fc_config_arg: PathBuf,
    pub(super) api_sock_path: PathBuf,
    pub(super) vsock_uds_path: PathBuf,
    pub(super) jail_root_opt: Option<JailedSandboxRoot>,
    pub(super) pmem_backings: Vec<StagedBackingFile>,
    pub(super) pmem_layer_blobs: Vec<Option<PathBuf>>,
    pub(super) ro_drive_backings: Vec<StagedBackingFile>,
    pub(super) rw_disk_host_path: Option<PathBuf>,
    pub(super) docker_disk_host_path: Option<PathBuf>,
    pub(super) serial_file: File,
    pub(super) log_file: File,
}

impl PreparedColdBoot {
    pub(super) fn abort_blocking(mut self) {
        if let Some(jail) = self.jail_root_opt.take() {
            jail.cleanup();
        }
        drop(self.cgroup_guard);
        drop(self.tap_guard);
        let _ = fs::remove_file(&self.initrd_path);
        let _ = fs::remove_file(&self.config_json_path);
        if !self.use_jailer && self.sock_dir.exists() {
            let _ = fs::remove_dir_all(&self.sock_dir);
        }
        drop(self.sock_dir_lock);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_cold_boot_blocking(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    firecracker_bin: &Path,
    kernel_path: &Path,
    agent_bin: &Path,
    boot_args_override: Option<&str>,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
) -> ApiResult<PreparedColdBoot> {
    if !Path::new("/dev/kvm").exists() {
        return Err(ApiError::resource_exhausted(
            "/dev/kvm is not available on this host",
        ));
    }
    if !firecracker_bin.is_file() {
        return Err(ApiError::internal(format!(
            "Firecracker binary {} not found",
            firecracker_bin.display()
        )));
    }
    if !kernel_path.is_file() {
        return Err(ApiError::internal(format!(
            "Firecracker guest kernel {} not found",
            kernel_path.display()
        )));
    }

    let use_jailer = jailer_cfg.should_use_jailer()?;
    let (tap_uid, tap_gid) = jailer_cfg.tap_owner()?;

    fs::create_dir_all(&spec.host_runtime_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating MicroVM host_runtime_dir {}: {e}",
            spec.host_runtime_dir.display()
        ))
    })?;

    let sock_dir = std::env::temp_dir().join(format!("stratabox-fc-{}", spec.sandbox_id.uid()));
    let sock_dir_lock = if !use_jailer {
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).map_err(|e| {
            ApiError::internal(format!("failed creating {}: {e}", sock_dir.display()))
        })?;
        match DirOwnerLock::acquire_in(&sock_dir, "Firecracker workdir") {
            Ok(lock) => Some(lock),
            Err(e) => {
                let _ = fs::remove_dir_all(&sock_dir);
                return Err(e);
            }
        }
    } else {
        None
    };

    let cleanup_sock_dir = || {
        if !use_jailer {
            let _ = fs::remove_dir_all(&sock_dir);
        }
    };

    let dns_servers = resolve_default_dns_servers(&spec.request.dns_servers);
    let tap = if Path::new("/dev/net/tun").exists() {
        match SandboxTapLink::setup_with_owner(
            &spec.request.network_rules,
            &spec.request.custom_network_allowlist,
            registry,
            &dns_servers,
            tap_uid,
            tap_gid,
        ) {
            Ok(t) => Some(t),
            Err(e) => {
                cleanup_sock_dir();
                return Err(e);
            }
        }
    } else {
        None
    };
    let tap_guard = TapLeaseGuard::new(tap);

    let initrd_bytes = match build_vm_initrd_with_overlay_and_init_dirs(
        agent_bin,
        kernel_path,
        &spec.request.env,
        tap_guard.as_ref(),
        &dns_servers,
        &spec.request.init_dirs,
    ) {
        Ok(b) => b,
        Err(e) => {
            cleanup_sock_dir();
            return Err(e);
        }
    };
    let initrd_path = spec.host_runtime_dir.join("fc-initramfs.cpio");
    if let Err(e) = fs::write(&initrd_path, &initrd_bytes) {
        cleanup_sock_dir();
        return Err(ApiError::internal(format!(
            "failed writing {}: {e}",
            initrd_path.display()
        )));
    }

    let guest_mem_mb = spec.request.memory_limit_mb.clamp(128, 16_384);
    let vcpus = spec.request.effective_cpu_cores_ceil().clamp(1, 32);
    let base_boot_args = crate::resolve_firecracker_base_boot_args_for_arch(
        stratabox_proto::elf::HostArch::current(),
        boot_args_override,
    );

    let mut jail_root_opt = if use_jailer {
        match JailedSandboxRoot::for_generation(
            jailer_cfg.clone(),
            firecracker_bin,
            spec.sandbox_id.uid(),
            0,
        ) {
            Ok(j) => Some(j),
            Err(e) => {
                let _ = fs::remove_file(&initrd_path);
                return Err(e);
            }
        }
    } else {
        None
    };

    let config_json_path = spec.host_runtime_dir.join("fc-config.json");
    let StagedColdBootConfig {
        fc_config_arg,
        api_sock_path,
        vsock_uds_path,
        pmem_backings,
        pmem_layer_blobs,
        ro_drive_backings,
        rw_disk_host_path,
        docker_disk_host_path,
    } = match stage_boot_media_and_write_config(
        spec,
        rootfs,
        kernel_path,
        &initrd_path,
        &config_json_path,
        &sock_dir,
        jail_root_opt.as_ref(),
        tap_guard.as_ref(),
        guest_mem_mb,
        vcpus,
        &base_boot_args,
        snapshot_cfg,
    ) {
        Ok(v) => v,
        Err(e) => {
            if let Some(j) = jail_root_opt.take() {
                j.cleanup();
            }
            cleanup_sock_dir();
            let _ = fs::remove_file(&initrd_path);
            let _ = fs::remove_file(&config_json_path);
            return Err(e);
        }
    };

    let leaf = match cgroup_mgr.create_leaf(
        spec.sandbox_id.as_str(),
        &CgroupLimits {
            memory_limit_mb: guest_mem_mb.saturating_add(256),
            cpu_cores_limit: vcpus,
            cpu_millicores: Some(spec.request.effective_cpu_millicores()),
            pids_max: 256,
            qos_class: spec.request.qos_class,
        },
    ) {
        Ok(l) => l,
        Err(e) => {
            if let Some(j) = jail_root_opt.take() {
                j.cleanup();
            }
            cleanup_sock_dir();
            let _ = fs::remove_file(&initrd_path);
            let _ = fs::remove_file(&config_json_path);
            return Err(e);
        }
    };
    let cgroup_guard = CgroupLeafGuard::new(leaf);

    let serial_file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(spec.host_runtime_dir.join("fc-serial.log"))
    {
        Ok(f) => f,
        Err(e) => {
            if let Some(j) = jail_root_opt.take() {
                j.cleanup();
            }
            cleanup_sock_dir();
            let _ = fs::remove_file(&initrd_path);
            let _ = fs::remove_file(&config_json_path);
            return Err(ApiError::internal(e.to_string()));
        }
    };
    let log_file = match OpenOptions::new()
        .create(true)
        .append(true)
        .open(spec.host_runtime_dir.join("firecracker.log"))
    {
        Ok(f) => f,
        Err(e) => {
            if let Some(j) = jail_root_opt.take() {
                j.cleanup();
            }
            cleanup_sock_dir();
            let _ = fs::remove_file(&initrd_path);
            let _ = fs::remove_file(&config_json_path);
            return Err(ApiError::internal(e.to_string()));
        }
    };

    Ok(PreparedColdBoot {
        use_jailer,
        sock_dir,
        sock_dir_lock,
        tap_guard,
        cgroup_guard,
        dns_servers,
        guest_mem_mb,
        vcpus,
        initrd_path,
        config_json_path,
        fc_config_arg,
        api_sock_path,
        vsock_uds_path,
        jail_root_opt,
        pmem_backings,
        pmem_layer_blobs,
        ro_drive_backings,
        rw_disk_host_path,
        docker_disk_host_path,
        serial_file,
        log_file,
    })
}
