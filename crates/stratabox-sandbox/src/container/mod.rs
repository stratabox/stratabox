//! Native Linux namespace and cgroup v2 Container sandbox backend.

mod bootstrap;
mod sanitize;

pub use crate::common::proc_fs::process_is_alive;
pub use crate::common::uds::{bind_unix_listener_any_path, connect_unix_stream_any_path};
#[cfg(test)]
pub(crate) use sanitize::prepare_rootfs_resolv_conf_target;
pub use sanitize::{
    clamp_sandbox_pids_max, create_init_dirs_in_rootfs, is_blocked_container_tenant_env_key,
    sanitize_container_tenant_env, sanitize_init_dir, sanitize_init_dirs, MIN_SAFE_PIDS_MAX,
};

use crate::cgroup::{CgroupLeaf, CgroupLeafGuard, CgroupLimits, CgroupManager};
use crate::common::aether_ready::wait_for_aether_ping_ready;
use crate::common::ns_bootstrap::read_bootstrap_err_pipe;
use crate::common::proc_fs::create_pipe_cloexec;
use crate::fncall::{GpuAllocationLease, GpuDeviceAllocator};
use crate::network::{
    render_resolv_conf, resolve_default_dns_servers, CgroupEbpfFirewall, SandboxVethLink,
    ServiceEndpointRegistry, VethLeaseGuard,
};
use crate::qos::apply_qos_to_process;
use crate::reclaim::{pause_container_cgroup, resume_container_cgroup, SavedProcessVmas};
use crate::seccomp::AppArmorProfileLease;
use bootstrap::{child_bootstrap_and_exec, stage_name, PreallocatedBootstrapPlan};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::GpuMode;
use stratabox_proto::traits::{
    AetherEndpoint, MountedRootfs, PauseMetrics, ResumeMetrics, SandboxSpawnSpec, SpawnedSandbox,
};

/// Tracked state of a live Container sandbox managed by `LinuxSandboxRuntime`.
pub struct ContainerInstance {
    pub(crate) pid: u32,
    pub(crate) cgroup_leaf: CgroupLeaf,
    pub(crate) ebpf_fw: CgroupEbpfFirewall,
    pub(crate) aether_sock_path: PathBuf,
    pub(crate) host_runtime_dir: PathBuf,
    pub(crate) veth: Option<SandboxVethLink>,
    pub(crate) dns_servers: Vec<String>,
    pub(crate) paused_state: Mutex<Option<Vec<SavedProcessVmas>>>,
    pub(crate) network_rules: Mutex<(BTreeMap<String, bool>, Vec<String>)>,
    pub(crate) allocated_gpus: Vec<String>,
    gpu_lease: Mutex<Option<GpuAllocationLease>>,
    cleaned_up: AtomicBool,
    _apparmor_lease: AppArmorProfileLease,
}

impl ContainerInstance {
    pub fn allocated_gpus(&self) -> Vec<String> {
        self.allocated_gpus.clone()
    }

    pub fn is_alive(&self) -> bool {
        !self.cleaned_up.load(Ordering::Acquire) && process_is_alive(self.pid)
    }

    pub fn pause(&self) -> ApiResult<PauseMetrics> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "container pid {} is no longer alive",
                self.pid
            )));
        }
        let (metrics, saved) = pause_container_cgroup(&self.cgroup_leaf)?;
        *self.paused_state.lock() = Some(saved);
        Ok(metrics)
    }

    pub fn resume(&self) -> ApiResult<ResumeMetrics> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "container pid {} is no longer alive",
                self.pid
            )));
        }
        let saved = self.paused_state.lock().take().unwrap_or_default();
        resume_container_cgroup(&self.cgroup_leaf, &saved)
    }

    pub fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        if !self.is_alive() {
            return Err(ApiError::sandbox_failed(format!(
                "container pid {} is no longer alive",
                self.pid
            )));
        }
        self.ebpf_fw
            .update_rules_with_dns(rules, custom_allowlist, registry, &self.dns_servers)?;
        *self.network_rules.lock() = (rules.clone(), custom_allowlist.to_vec());
        Ok(())
    }

    pub fn stop(&self) -> ApiResult<()> {
        self.cleanup_blocking()
    }

    fn cleanup_blocking(&self) -> ApiResult<()> {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.ebpf_fw.detach();
        let res = self.cgroup_leaf.kill_and_remove(Some(self.pid as i32));
        if let Some(veth) = &self.veth {
            veth.teardown();
        }
        let _ = fs::remove_file(&self.aether_sock_path);
        let _ = fs::remove_file(self.host_runtime_dir.join("aether.log"));
        let _ = fs::remove_file(self.host_runtime_dir.join("resolv.conf"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        loop {
            let mut status: libc::c_int = 0;
            let rc =
                unsafe { libc::waitpid(self.pid as libc::pid_t, &mut status, libc::WNOHANG) };
            if rc != 0 || std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // Release GPU/MIG slice lease immediately after terminating all container cgroup processes
        // so `stop()` deterministically frees hardware even if an `Arc<ContainerInstance>` clone lingers.
        let _ = self.gpu_lease.lock().take();
        res
    }
}

impl Drop for ContainerInstance {
    fn drop(&mut self) {
        let _ = self.cleanup_blocking();
    }
}

/// Spawn a fully isolated Linux 7.0 Container sandbox and wait until in-sandbox `aether`
/// responds to an initial RPC `Ping`.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_container_sandbox(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    cgroup_mgr: &CgroupManager,
    registry: &ServiceEndpointRegistry,
    agent_bin: &Path,
    default_pids_max: u32,
    shm_size_mb: u64,
    enable_veth: bool,
    gpu_allocator: Option<&GpuDeviceAllocator>,
) -> ApiResult<(SpawnedSandbox, ContainerInstance)> {
    let gpu_lease =
        if spec.request.gpu_mode != GpuMode::None {
            let alloc = gpu_allocator.ok_or_else(|| {
                ApiError::resource_exhausted(
                    "no NVIDIA GPU/MIG allocator configured on this runtime for GPU container",
                )
            })?;
            Some(alloc.try_acquire_for_sandbox(
                spec.request.gpu_mode,
                spec.request.effective_gpu_count(),
            )?)
        } else {
            None
        };

    let spec_owned = spec.clone();
    let rootfs_owned = rootfs.clone();
    let cgroup_mgr_owned = cgroup_mgr.clone();
    let agent_bin_owned = agent_bin.to_path_buf();

    // 1. Offload synchronous FS preparation, AppArmor lease acquisition, cgroup creation, and
    //    UDS bind to `spawn_blocking` so Tokio worker threads never stall on filesystem I/O.
    //    `gpu_lease` moves into and back out of the closure so early errors drop it immediately.
    let (
        plan,
        mut leaf_guard,
        listener,
        log_file,
        aether_sock_path,
        dns_servers,
        apparmor_lease,
        gpu_lease,
    ) = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        fs::create_dir_all(&spec_owned.host_runtime_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating host_runtime_dir {}: {e}",
                spec_owned.host_runtime_dir.display()
            ))
        })?;
        let _ = fs::set_permissions(
            &spec_owned.host_runtime_dir,
            fs::Permissions::from_mode(0o700),
        );

        let pids_max = clamp_sandbox_pids_max(&spec_owned.request.env, default_pids_max);
        let apparmor_lease = AppArmorProfileLease::acquire();
        let dns_servers = resolve_default_dns_servers(&spec_owned.request.dns_servers);
        let resolv_conf_host = spec_owned.host_runtime_dir.join("resolv.conf");
        fs::write(
            &resolv_conf_host,
            render_resolv_conf(&dns_servers).as_bytes(),
        )
        .map_err(|e| {
            ApiError::internal(format!(
                "failed writing container resolv.conf {}: {e}",
                resolv_conf_host.display()
            ))
        })?;
        let _ = fs::set_permissions(&resolv_conf_host, fs::Permissions::from_mode(0o644));

        let plan = PreallocatedBootstrapPlan::build(
            &spec_owned,
            &rootfs_owned,
            &agent_bin_owned,
            &resolv_conf_host,
            shm_size_mb,
            pids_max,
            &apparmor_lease,
            gpu_lease.as_ref(),
        )?;

        create_init_dirs_in_rootfs(&rootfs_owned.merged_dir, &spec_owned.request.init_dirs)?;

        let leaf = cgroup_mgr_owned.create_leaf(
            spec_owned.sandbox_id.as_str(),
            &CgroupLimits {
                memory_limit_mb: spec_owned.request.memory_limit_mb,
                cpu_cores_limit: spec_owned.request.effective_cpu_cores_ceil(),
                cpu_millicores: Some(spec_owned.request.effective_cpu_millicores()),
                pids_max,
                qos_class: spec_owned.request.qos_class,
            },
        )?;
        let leaf_guard = CgroupLeafGuard::new(leaf);

        let aether_sock_path = spec_owned.host_runtime_dir.join("aether.sock");
        let listener = bind_unix_listener_any_path(&aether_sock_path).map_err(|e| {
            ApiError::internal(format!(
                "failed binding host aether UDS {}: {e}",
                aether_sock_path.display()
            ))
        })?;

        let log_file = match OpenOptions::new()
            .create(true)
            .append(true)
            .open(spec_owned.host_runtime_dir.join("aether.log"))
        {
            Ok(f) => f,
            Err(e) => {
                drop(listener);
                let _ = fs::remove_file(&aether_sock_path);
                return Err(ApiError::internal(format!(
                    "failed opening host aether.log: {e}"
                )));
            }
        };

        Ok((
            plan,
            leaf_guard,
            listener,
            log_file,
            aether_sock_path,
            dns_servers,
            apparmor_lease,
            gpu_lease,
        ))
    })
    .await
    .map_err(|e| ApiError::internal(format!("container prep task failed: {e}")))??;

    // 2. Build raw exec pointer slices and invoke `SYS_clone` on the persistent Tokio worker
    //    thread (not inside `spawn_blocking`, because `PR_SET_PDEATHSIG` tracks the spawning OS thread).
    let (sync_rd, sync_wr) = create_pipe_cloexec()?;
    let (err_rd, err_wr) = create_pipe_cloexec()?;

    let (argv_ptrs, envp_ptrs) = plan.build_exec_ptr_vecs();
    let listen_raw_fd = listener.as_raw_fd();
    let log_raw_fd = log_file.as_raw_fd();
    let sync_rd_raw = sync_rd.as_raw_fd();
    let sync_wr_raw = sync_wr.as_raw_fd();
    let err_rd_raw = err_rd.as_raw_fd();
    let err_wr_raw = err_wr.as_raw_fd();

    let clone_flags = (libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWNET
        | libc::SIGCHLD) as libc::c_ulong;

    let child_pid_raw = unsafe {
        libc::syscall(
            libc::SYS_clone,
            clone_flags,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };

    if child_pid_raw < 0 {
        let os_err = io::Error::last_os_error();
        drop(argv_ptrs);
        drop(envp_ptrs);
        drop(plan);
        drop(listener);
        let _ = fs::remove_file(&aether_sock_path);
        return Err(ApiError::internal(format!(
            "SYS_clone(CLONE_NEW*) failed for {}: {os_err}",
            spec.sandbox_id
        )));
    }

    if child_pid_raw == 0 {
        unsafe {
            let _ = libc::close(sync_wr_raw);
            let _ = libc::close(err_rd_raw);
            child_bootstrap_and_exec(
                &plan,
                &argv_ptrs,
                &envp_ptrs,
                sync_rd_raw,
                err_wr_raw,
                listen_raw_fd,
                log_raw_fd,
            );
        }
    }

    drop(argv_ptrs);
    drop(envp_ptrs);
    drop(plan);
    let child_pid = child_pid_raw as u32;
    leaf_guard.set_known_pgid(child_pid as i32);
    drop(sync_rd);
    drop(err_wr);
    drop(listener);
    drop(log_file);

    // 3. Offload parent cgroup attach, eBPF load/attach, QoS, veth, and netns nftables to `spawn_blocking`.
    let net_rules_owned = spec.request.network_rules.clone();
    let allowlist_owned = spec.request.custom_network_allowlist.clone();
    let reg_owned = registry.clone();
    let dns_for_setup = dns_servers.clone();
    let qos_class = spec.request.qos_class;
    let aether_sock_for_err = aether_sock_path.clone();

    let (leaf, ebpf_fw, veth) = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        let setup_res: ApiResult<(CgroupEbpfFirewall, VethLeaseGuard)> = (|| {
            leaf_guard.leaf().attach_pid(child_pid)?;
            let ebpf_fw = CgroupEbpfFirewall::attach_with_dns(
                leaf_guard.leaf(),
                &net_rules_owned,
                &allowlist_owned,
                &reg_owned,
                &dns_for_setup,
            )?;
            let _ = apply_qos_to_process(child_pid, Some(leaf_guard.leaf()), qos_class);

            let veth_opt = if enable_veth {
                Some(SandboxVethLink::setup_for_pid(child_pid)?)
            } else {
                None
            };
            let veth_guard = VethLeaseGuard::new(veth_opt);

            Ok((ebpf_fw, veth_guard))
        })();

        let (ebpf_fw, veth_guard) = match setup_res {
            Ok(pair) => pair,
            Err(e) => {
                drop(sync_wr);
                let _ = fs::remove_file(&aether_sock_for_err);
                return Err(e);
            }
        };

        let go_byte = [1u8; 1];
        let _ = unsafe { libc::write(sync_wr.as_raw_fd(), go_byte.as_ptr().cast(), 1) };
        drop(sync_wr);

        Ok((leaf_guard.commit(), ebpf_fw, veth_guard.commit()))
    })
    .await
    .map_err(|e| ApiError::internal(format!("container parent setup task failed: {e}")))??;

    // 4. Construct `ContainerInstance` immediately so `Drop` guarantees full teardown if
    //    `read_bootstrap_err_pipe` or `wait_for_aether_uds_ready` fails or is cancelled.
    let cgroup_path = leaf.path().to_path_buf();
    let allocated_gpus = gpu_lease
        .as_ref()
        .map(|l| l.allocated_gpus.clone())
        .unwrap_or_default();
    let instance = ContainerInstance {
        pid: child_pid,
        cgroup_leaf: leaf,
        ebpf_fw,
        aether_sock_path: aether_sock_path.clone(),
        host_runtime_dir: spec.host_runtime_dir.clone(),
        veth,
        dns_servers,
        paused_state: Mutex::new(None),
        network_rules: Mutex::new((
            spec.request.network_rules.clone(),
            spec.request.custom_network_allowlist.clone(),
        )),
        allocated_gpus,
        gpu_lease: Mutex::new(gpu_lease),
        cleaned_up: AtomicBool::new(false),
        _apparmor_lease: apparmor_lease,
    };

    if let Some((stage, errno)) = read_bootstrap_err_pipe(err_rd).await? {
        let _ = instance.stop();
        return Err(ApiError::sandbox_failed(format!(
            "container bootstrap failed at stage {stage} ({}) with errno {errno} ({})",
            stage_name(stage),
            io::Error::from_raw_os_error(errno)
        )));
    }

    let timeout_ms = spec.request.create_timeout_ms.unwrap_or(15_000).max(500);
    if let Err(e) = wait_for_aether_uds_ready(&aether_sock_path, child_pid, timeout_ms).await {
        let log_tail =
            fs::read_to_string(spec.host_runtime_dir.join("aether.log")).unwrap_or_default();
        let _ = instance.stop();
        return Err(ApiError::sandbox_failed(format!(
            "{e} (aether.log: {})",
            log_tail.trim()
        )));
    }

    let spawned = SpawnedSandbox {
        sandbox_id: spec.sandbox_id.clone(),
        pid: Some(child_pid),
        aether_endpoint: AetherEndpoint::UnixSocket {
            path: aether_sock_path,
        },
        cgroup_path: Some(cgroup_path),
        rootfs: Some(rootfs.clone()),
    };

    Ok((spawned, instance))
}

async fn wait_for_aether_uds_ready(
    sock_path: &Path,
    child_pid: u32,
    timeout_ms: u64,
) -> ApiResult<()> {
    let desc = format!("container aether UDS {}", sock_path.display());
    wait_for_aether_ping_ready(
        timeout_ms,
        Duration::from_millis(10),
        Duration::from_millis(1_000),
        "not yet connected",
        &desc,
        |last_err| {
            if !process_is_alive(child_pid) {
                return Err(ApiError::sandbox_failed(format!(
                    "container init pid {child_pid} exited prematurely before aether became ready ({last_err})"
                )));
            }
            Ok(())
        },
        |_step_timeout| async move { Some(connect_unix_stream_any_path(sock_path).await) },
    )
    .await
}
