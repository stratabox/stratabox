//! Host resource preparation and asynchronous KVM/QEMU `MicroVm` & `FullVm` spawn orchestration.

use super::super::disk::{
    inspect_and_prepare_fullvm_disk_with_allowlist, parse_vm_image_allowlist_dirs_from_env,
    DetectedVmDiskImage,
};
use super::super::initrd::{build_vm_initrd_with_overlay_and_init_dirs, prepare_pmem_layer_file};
use super::super::vsock::{allocate_guest_cid, ensure_host_vhost_vsock, GuestCidLease};
use super::super::DEFAULT_GUEST_VSOCK_PORT;
use super::qemu_args::{
    build_qemu_cli_args_for_arch, build_qemu_machine_arg, detect_qemu_arch, QemuCliInput,
    QemuLayerSpec,
};
use super::{wait_for_vsock_aether_ready, RunningQemu, VmInstance};
use crate::cgroup::{CgroupLeafGuard, CgroupLimits, CgroupManager};
use crate::network::{
    resolve_default_dns_servers, SandboxTapLink, ServiceEndpointRegistry, TapLeaseGuard,
};
use crate::qos::apply_qos_to_process;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use stratabox_proto::elf::HostArch;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::{AetherEndpoint, MountedRootfs, SandboxSpawnSpec, SpawnedSandbox};
use tokio::process::Command;

struct PreparedQemuBoot {
    cid_lease: GuestCidLease,
    qmp_sock_path: PathBuf,
    state_snapshot_path: PathBuf,
    initrd_path: PathBuf,
    disk_overlay_path: Option<PathBuf>,
    args: Vec<String>,
    tap_guard: TapLeaseGuard,
    cgroup_guard: CgroupLeafGuard,
    dns_servers: Vec<String>,
    log_file: File,
}

impl PreparedQemuBoot {
    fn abort_blocking(self) {
        drop(self.cgroup_guard);
        drop(self.tap_guard);
        let _ = fs::remove_file(&self.qmp_sock_path);
        let _ = fs::remove_file(&self.initrd_path);
        if let Some(ref ovl) = self.disk_overlay_path {
            let _ = fs::remove_file(ovl);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_qemu_boot_blocking(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    qemu_bin: &Path,
    kernel_path: &Path,
    agent_bin: &Path,
    vm_image_allowlist_dirs: &[PathBuf],
) -> ApiResult<PreparedQemuBoot> {
    if !Path::new("/dev/kvm").exists() {
        return Err(ApiError::resource_exhausted(
            "/dev/kvm is not available on this host",
        ));
    }
    if !qemu_bin.is_file() {
        return Err(ApiError::internal(format!(
            "QEMU binary {} not found",
            qemu_bin.display()
        )));
    }
    let arch = detect_qemu_arch(qemu_bin);
    let _ = build_qemu_machine_arg(arch, spec.request.backend, false)?;

    ensure_host_vhost_vsock();

    fs::create_dir_all(&spec.host_runtime_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating VM host_runtime_dir {}: {e}",
            spec.host_runtime_dir.display()
        ))
    })?;

    let detected_disk: Option<DetectedVmDiskImage> =
        inspect_and_prepare_fullvm_disk_with_allowlist(spec, rootfs, vm_image_allowlist_dirs)?;
    let direct_bios_boot =
        arch == HostArch::X86_64 && detected_disk.as_ref().is_some_and(|d| d.direct_bios_boot);

    if !direct_bios_boot && !kernel_path.is_file() {
        if let Some(ovl) = detected_disk
            .as_ref()
            .and_then(|d| d.overlay_created.as_ref())
        {
            let _ = fs::remove_file(ovl);
        }
        return Err(ApiError::internal(format!(
            "VM guest kernel {} not found",
            kernel_path.display()
        )));
    }

    let dns_servers = resolve_default_dns_servers(&spec.request.dns_servers);
    let tap = if Path::new("/dev/net/tun").exists() {
        match SandboxTapLink::setup(
            &spec.request.network_rules,
            &spec.request.custom_network_allowlist,
            registry,
            &dns_servers,
        ) {
            Ok(t) => Some(t),
            Err(e) => {
                if let Some(ovl) = detected_disk
                    .as_ref()
                    .and_then(|d| d.overlay_created.as_ref())
                {
                    let _ = fs::remove_file(ovl);
                }
                return Err(e);
            }
        }
    } else {
        None
    };
    let tap_guard = TapLeaseGuard::new(tap);

    let initrd_path = spec.host_runtime_dir.join("initramfs.cpio");
    if !direct_bios_boot {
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
                if let Some(ovl) = detected_disk
                    .as_ref()
                    .and_then(|d| d.overlay_created.as_ref())
                {
                    let _ = fs::remove_file(ovl);
                }
                return Err(e);
            }
        };
        if let Err(e) = fs::write(&initrd_path, &initrd_bytes) {
            if let Some(ovl) = detected_disk
                .as_ref()
                .and_then(|d| d.overlay_created.as_ref())
            {
                let _ = fs::remove_file(ovl);
            }
            return Err(ApiError::internal(format!(
                "failed writing initramfs {}: {e}",
                initrd_path.display()
            )));
        }
    }

    let guest_mem_mb = spec.request.memory_limit_mb.clamp(128, 16_384);
    let cgroup_mem_mb = guest_mem_mb.saturating_add(512);
    let vcpus = spec.request.effective_cpu_cores_ceil().clamp(1, 8);
    let leaf = match cgroup_mgr.create_leaf(
        spec.sandbox_id.as_str(),
        &CgroupLimits {
            memory_limit_mb: cgroup_mem_mb,
            cpu_cores_limit: vcpus,
            cpu_millicores: Some(spec.request.effective_cpu_millicores()),
            pids_max: 512,
            qos_class: spec.request.qos_class,
        },
    ) {
        Ok(l) => l,
        Err(e) => {
            let _ = fs::remove_file(&initrd_path);
            if let Some(ovl) = detected_disk
                .as_ref()
                .and_then(|d| d.overlay_created.as_ref())
            {
                let _ = fs::remove_file(ovl);
            }
            return Err(e);
        }
    };
    let cgroup_guard = CgroupLeafGuard::new(leaf);

    let cid_lease = allocate_guest_cid()?;
    let cid = cid_lease.cid();
    let qmp_sock_path = if spec.host_runtime_dir.as_os_str().len() < 75 {
        spec.host_runtime_dir.join("qmp.sock")
    } else {
        std::env::temp_dir().join(format!("stratabox-qmp-{}.sock", spec.sandbox_id.uid()))
    };
    let _ = fs::remove_file(&qmp_sock_path);
    let state_snapshot_path = spec.host_runtime_dir.join("vm.state");

    let mut ordered_layers = Vec::new();
    let mut aligned_pmem_layers = Vec::new();
    let mut pmem_blobs = Vec::new();
    let mut fallback_ro_layers = Vec::new();
    let mut fallback_blobs = Vec::new();
    if detected_disk.is_none() {
        for (idx, pmem_file) in rootfs.pmem_layer_files.iter().enumerate() {
            if !pmem_file.exists() {
                continue;
            }
            let blob_opt = rootfs.pmem_layer_blobs.get(idx).and_then(|b| b.as_ref());
            if let Some(blob_path) = blob_opt {
                if !blob_path.exists() {
                    let _ = fs::remove_file(&initrd_path);
                    return Err(ApiError::not_found(format!(
                        "EROFS companion blobdev missing: {}",
                        blob_path.display()
                    )));
                }
            }
            match prepare_pmem_layer_file(pmem_file) {
                Ok((aligned_path, aligned_size)) => {
                    ordered_layers.push(QemuLayerSpec::Pmem {
                        path: aligned_path.clone(),
                        aligned_size,
                        blob: blob_opt.cloned(),
                    });
                    aligned_pmem_layers.push((aligned_path, aligned_size));
                    pmem_blobs.push(blob_opt.cloned());
                }
                Err(_) => {
                    ordered_layers.push(QemuLayerSpec::VirtioBlk {
                        path: pmem_file.clone(),
                        blob: blob_opt.cloned(),
                    });
                    fallback_ro_layers.push(pmem_file.clone());
                    fallback_blobs.push(blob_opt.cloned());
                }
            }
        }
    }
    let mut layer_blobs = pmem_blobs;
    layer_blobs.extend(fallback_blobs);

    let cli_input = QemuCliInput {
        backend: spec.request.backend,
        vcpus,
        guest_mem_mb,
        cid,
        init_user: spec.request.init_user.clone(),
        serial_log_path: spec.host_runtime_dir.join("serial.log"),
        qmp_sock_path: qmp_sock_path.clone(),
        kernel_path: kernel_path.to_path_buf(),
        initrd_path: initrd_path.clone(),
        direct_bios_boot,
        detected_disk: detected_disk
            .as_ref()
            .map(|d| (d.drive_path.clone(), d.drive_format.to_string())),
        ordered_layers,
        aligned_pmem_layers,
        fallback_ro_layers,
        layer_blobs,
        writable_block_dev: rootfs
            .writable_block_dev
            .as_ref()
            .filter(|p| p.exists())
            .cloned(),
        docker_block_dev: rootfs
            .docker_block_dev
            .as_ref()
            .filter(|p| p.exists())
            .cloned(),
        tap_ifname_and_mac: tap_guard
            .as_ref()
            .map(|t| (t.host_ifname.clone(), t.guest_mac.clone())),
    };

    let args = match build_qemu_cli_args_for_arch(arch, &cli_input) {
        Ok(a) => a,
        Err(e) => {
            let _ = fs::remove_file(&initrd_path);
            if let Some(ovl) = detected_disk
                .as_ref()
                .and_then(|d| d.overlay_created.as_ref())
            {
                let _ = fs::remove_file(ovl);
            }
            return Err(e);
        }
    };

    let disk_overlay_path = detected_disk.and_then(|d| d.overlay_created);

    let log_file = match fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(spec.host_runtime_dir.join("qemu.log"))
    {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&initrd_path);
            if let Some(ref ovl) = disk_overlay_path {
                let _ = fs::remove_file(ovl);
            }
            return Err(ApiError::internal(e.to_string()));
        }
    };

    Ok(PreparedQemuBoot {
        cid_lease,
        qmp_sock_path,
        state_snapshot_path,
        initrd_path,
        disk_overlay_path,
        args,
        tap_guard,
        cgroup_guard,
        dns_servers,
        log_file,
    })
}

/// Boot a KVM `MicroVm` or `FullVm` via `qemu-system-x86_64` or `qemu-system-aarch64` (`-accel kvm`).
#[allow(clippy::too_many_arguments)]
pub async fn spawn_kvm_vm_sandbox(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    qemu_bin: &Path,
    kernel_path: &Path,
    agent_bin: &Path,
    default_boot_timeout_ms: u64,
) -> ApiResult<(SpawnedSandbox, VmInstance)> {
    let allowlist_dirs = parse_vm_image_allowlist_dirs_from_env();
    spawn_kvm_vm_sandbox_with_allowlist(
        spec,
        rootfs,
        cgroup_mgr,
        registry,
        qemu_bin,
        kernel_path,
        agent_bin,
        default_boot_timeout_ms,
        &allowlist_dirs,
    )
    .await
}

/// Same as [`spawn_kvm_vm_sandbox`], validating `FullVm` host disk images against an explicit
/// `vm_image_allowlist_dirs` slice.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_kvm_vm_sandbox_with_allowlist(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    qemu_bin: &Path,
    kernel_path: &Path,
    agent_bin: &Path,
    default_boot_timeout_ms: u64,
    vm_image_allowlist_dirs: &[PathBuf],
) -> ApiResult<(SpawnedSandbox, VmInstance)> {
    let spec_c = spec.clone();
    let rootfs_c = rootfs.clone();
    let cg_c = cgroup_mgr.clone();
    let reg_c = registry.clone();
    let qemu_c = qemu_bin.to_path_buf();
    let kernel_c = kernel_path.to_path_buf();
    let agent_c = agent_bin.to_path_buf();
    let allow_c = vm_image_allowlist_dirs.to_vec();

    let prep = tokio::task::spawn_blocking(move || {
        prepare_qemu_boot_blocking(
            &spec_c, &rootfs_c, &cg_c, &reg_c, &qemu_c, &kernel_c, &agent_c, &allow_c,
        )
    })
    .await
    .map_err(|e| ApiError::internal(format!("QEMU VM prep task panicked: {e}")))??;

    let log_file = match prep.log_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(ApiError::internal(e.to_string()));
        }
    };

    let mut cmd = Command::new(qemu_bin);
    cmd.args(&prep.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log_file))
        .kill_on_drop(false);
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(ApiError::internal(format!(
                "failed spawning {}: {e}",
                qemu_bin.display()
            )));
        }
    };

    let pid = child.id().unwrap_or(0);
    let _ = prep.cgroup_guard.leaf().attach_pid(pid);
    let _ = apply_qos_to_process(pid, Some(prep.cgroup_guard.leaf()), spec.request.qos_class);

    let boot_timeout = spec
        .request
        .create_timeout_ms
        .unwrap_or(default_boot_timeout_ms)
        .max(2_000);

    let cid = prep.cid_lease.cid();
    if let Err(e) =
        wait_for_vsock_aether_ready(&mut child, cid, DEFAULT_GUEST_VSOCK_PORT, boot_timeout).await
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
        let host_rt = spec.host_runtime_dir.clone();
        let (qemu_err, serial_err) = tokio::task::spawn_blocking(move || {
            let qemu_err = fs::read_to_string(host_rt.join("qemu.log")).unwrap_or_default();
            let serial_err = fs::read_to_string(host_rt.join("serial.log")).unwrap_or_default();
            prep.abort_blocking();
            (qemu_err, serial_err)
        })
        .await
        .unwrap_or_default();
        return Err(ApiError::sandbox_failed(format!(
            "{e} (qemu.log='{}', serial.log='{}')",
            qemu_err.trim(),
            serial_err.trim()
        )));
    }

    let leaf = prep.cgroup_guard.commit();
    let tap = prep.tap_guard.commit();
    let cgroup_path = leaf.path().to_path_buf();

    let endpoint = AetherEndpoint::Vsock {
        cid,
        port: DEFAULT_GUEST_VSOCK_PORT,
    };

    let spawned = SpawnedSandbox {
        sandbox_id: spec.sandbox_id.clone(),
        pid: Some(pid),
        aether_endpoint: endpoint,
        cgroup_path: Some(cgroup_path),
        rootfs: None,
    };

    let instance = VmInstance {
        backend: spec.request.backend,
        cid,
        _cid_lease: prep.cid_lease,
        vsock_port: DEFAULT_GUEST_VSOCK_PORT,
        host_runtime_dir: spec.host_runtime_dir.clone(),
        qmp_sock_path: prep.qmp_sock_path,
        state_snapshot_path: prep.state_snapshot_path,
        initrd_path: prep.initrd_path,
        disk_overlay_path: prep.disk_overlay_path,
        qemu_args_base: prep.args,
        cgroup_leaf: leaf,
        qos_class: spec.request.qos_class,
        tap,
        dns_servers: prep.dns_servers,
        lifecycle_lock: tokio::sync::Mutex::new(()),
        cleaned_up: AtomicBool::new(false),
        running: tokio::sync::Mutex::new(Some(RunningQemu {
            child: Some(child),
            pid,
        })),
    };

    Ok((spawned, instance))
}
