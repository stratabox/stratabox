//! Cold-boot Firecracker `MicroVm` spawn (`--api-sock <api.sock> --config-file <fc-config.json>`),
//! offloading synchronous TAP/initramfs/jail/cgroup preparation to `spawn_blocking` while keeping
//! `tokio::process::Command::spawn()` on persistent Tokio worker threads (`PR_SET_PDEATHSIG` safe).

mod prep;
mod staging;
pub(crate) mod staging_links;

pub use staging::build_firecracker_initramfs;

use self::prep::prepare_cold_boot_blocking;
use super::api::wait_for_fc_vsock_ready;
use super::{
    FirecrackerInstance, FirecrackerSnapshotConfig, RunningFc, FIRECRACKER_GUEST_CID,
};
use crate::cgroup::CgroupManager;
use crate::jailer::FirecrackerJailerConfig;
use crate::network::ServiceEndpointRegistry;
use crate::qos::apply_qos_to_process;
use crate::vm::DEFAULT_GUEST_VSOCK_PORT;
use parking_lot::RwLock;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::{AetherEndpoint, MountedRootfs, SandboxSpawnSpec, SpawnedSandbox};
use tokio::process::Command;

/// Spawn a Firecracker `MicroVm` (`BackendKind::MicroVm`) using single-shot
/// `--api-sock <api.sock> --config-file <fc-config.json>`, isolated inside Firecracker `jailer`
/// when enabled by [`FirecrackerJailerConfig`].
#[allow(clippy::too_many_arguments)]
pub async fn spawn_firecracker_microvm(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    firecracker_bin: &Path,
    kernel_path: &Path,
    agent_bin: &Path,
    boot_args_override: Option<&str>,
    default_boot_timeout_ms: u64,
    jailer_cfg: &FirecrackerJailerConfig,
    snapshot_cfg: &FirecrackerSnapshotConfig,
) -> ApiResult<(SpawnedSandbox, FirecrackerInstance)> {
    let spec_c = spec.clone();
    let rootfs_c = rootfs.clone();
    let cg_c = cgroup_mgr.clone();
    let reg_c = registry.clone();
    let fc_bin_c = firecracker_bin.to_path_buf();
    let kernel_c = kernel_path.to_path_buf();
    let agent_c = agent_bin.to_path_buf();
    let boot_args_c = boot_args_override.map(String::from);
    let jailer_c = jailer_cfg.clone();
    let snap_c = snapshot_cfg.clone();

    let prep = tokio::task::spawn_blocking(move || {
        prepare_cold_boot_blocking(
            &spec_c,
            &rootfs_c,
            &cg_c,
            &reg_c,
            &fc_bin_c,
            &kernel_c,
            &agent_c,
            boot_args_c.as_deref(),
            &jailer_c,
            &snap_c,
        )
    })
    .await
    .map_err(|e| ApiError::internal(format!("Firecracker cold-boot prep panicked: {e}")))??;

    let cmd_res = if let Some(ref jail) = prep.jail_root_opt {
        jail.build_jailer_command(
            firecracker_bin,
            &[
                "--api-sock".to_string(),
                "/api.sock".to_string(),
                "--config-file".to_string(),
                prep.fc_config_arg.to_string_lossy().into_owned(),
            ],
        )
    } else {
        let mut c = Command::new(firecracker_bin);
        c.current_dir(&prep.sock_dir).args([
            "--api-sock",
            &prep.api_sock_path.to_string_lossy(),
            "--config-file",
            &prep.fc_config_arg.to_string_lossy(),
        ]);
        Ok(c)
    };

    let mut cmd = match cmd_res {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(e);
        }
    };

    let serial_file = match prep.serial_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(ApiError::internal(e.to_string()));
        }
    };
    let log_file = match prep.log_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(ApiError::internal(e.to_string()));
        }
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(serial_file))
        .stderr(Stdio::from(log_file))
        .kill_on_drop(false);
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }

    // Spawn decoupled from `PR_SET_PDEATHSIG` so stateful MicroVMs survive `EdgeDaemon` hot upgrades.
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
            return Err(ApiError::internal(format!(
                "failed spawning firecracker: {e}"
            )));
        }
    };

    let spawned_pid = child.id().unwrap_or(0);
    let initial_pid = prep
        .jail_root_opt
        .as_ref()
        .map_or(spawned_pid, |j| j.resolve_jailed_pid(spawned_pid));
    let _ = prep.cgroup_guard.leaf().attach_pid(initial_pid);
    let _ = apply_qos_to_process(
        initial_pid,
        Some(prep.cgroup_guard.leaf()),
        spec.request.qos_class,
    );

    let boot_timeout = spec
        .request
        .create_timeout_ms
        .unwrap_or(default_boot_timeout_ms)
        .max(2_000);

    if let Err(e) = wait_for_fc_vsock_ready(
        &mut child,
        &prep.vsock_uds_path,
        DEFAULT_GUEST_VSOCK_PORT,
        boot_timeout,
    )
    .await
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
        let host_rt = spec.host_runtime_dir.clone();
        let (fc_err, serial_err) = tokio::task::spawn_blocking(move || {
            let fc_err = fs::read_to_string(host_rt.join("firecracker.log")).unwrap_or_default();
            let serial_err = fs::read_to_string(host_rt.join("fc-serial.log")).unwrap_or_default();
            prep.abort_blocking();
            (fc_err, serial_err)
        })
        .await
        .unwrap_or_default();
        return Err(ApiError::sandbox_failed(format!(
            "{e} (firecracker.log='{}', serial='{}')",
            fc_err.trim(),
            serial_err.trim()
        )));
    }

    let pid = prep
        .jail_root_opt
        .as_ref()
        .map_or(spawned_pid, |j| j.resolve_jailed_pid(spawned_pid));
    if pid != initial_pid {
        let _ = prep.cgroup_guard.leaf().attach_pid(pid);
        let _ = apply_qos_to_process(pid, Some(prep.cgroup_guard.leaf()), spec.request.qos_class);
    }

    let leaf = prep.cgroup_guard.commit();
    let tap = prep.tap_guard.commit();
    let cgroup_path = leaf.path().to_path_buf();

    let spawned = SpawnedSandbox {
        sandbox_id: spec.sandbox_id.clone(),
        pid: Some(pid),
        aether_endpoint: AetherEndpoint::Vsock {
            cid: FIRECRACKER_GUEST_CID,
            port: DEFAULT_GUEST_VSOCK_PORT,
        },
        cgroup_path: Some(cgroup_path),
        rootfs: None,
    };

    let instance = FirecrackerInstance {
        sandbox_id: spec.sandbox_id.clone(),
        project_id: spec.request.project_id.clone(),
        vsock_port: DEFAULT_GUEST_VSOCK_PORT,
        memory_limit_mb: prep.guest_mem_mb,
        vcpus: prep.vcpus,
        sock_dir: prep.sock_dir,
        api_sock_path: RwLock::new(prep.api_sock_path),
        vsock_uds_path: RwLock::new(prep.vsock_uds_path),
        host_runtime_dir: spec.host_runtime_dir.clone(),
        initrd_path: Some(prep.initrd_path),
        config_json_path: Some(prep.config_json_path),
        cgroup_leaf: leaf,
        qos_class: spec.request.qos_class,
        tap,
        dns_servers: prep.dns_servers,
        use_jailer: prep.use_jailer,
        jailer_cfg: jailer_cfg.clone(),
        snapshot_cfg: snapshot_cfg.clone(),
        pmem_backings: prep.pmem_backings,
        pmem_layer_blobs: prep.pmem_layer_blobs,
        ro_drive_backings: prep.ro_drive_backings,
        rw_disk_host_path: prep.rw_disk_host_path,
        owns_rw_disk: false,
        docker_disk_host_path: prep.docker_disk_host_path,
        owns_docker_disk: false,
        jail_gen: AtomicU64::new(0),
        snap_seq: AtomicU64::new(0),
        full_epoch_seq: AtomicU64::new(0),
        lifecycle_lock: tokio::sync::Mutex::new(()),
        cleaned_up: AtomicBool::new(false),
        snapshot: tokio::sync::Mutex::new(None),
        template_anchor: tokio::sync::Mutex::new(None),
        running: tokio::sync::Mutex::new(Some(RunningFc {
            child: Some(child),
            pid,
            uffd_server: None,
            jail_root: prep.jail_root_opt,
            restore_mode: None,
        })),
        uffd_telemetry: RwLock::new(None),
        _sock_dir_lock: prep.sock_dir_lock,
    };

    Ok((spawned, instance))
}
