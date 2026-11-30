//! QEMU Machine Protocol (QMP) client, [`VmInstance`] lifecycle (`pause`, `resume`, `stop`,
//! idempotent `Drop`), and KVM/QEMU VM sandbox spawn (`spawn_kvm_vm_sandbox_with_allowlist`).

mod client;
mod qemu_args;
mod spawn;

pub(crate) use client::QmpClient;
pub use qemu_args::{
    build_qemu_cli_args_for_arch, build_qemu_machine_arg, default_qemu_binary_path,
    default_qemu_binary_path_for_arch, detect_qemu_arch, qemu_serial_console, QemuCliInput,
    QemuLayerSpec,
};
pub use spawn::{spawn_kvm_vm_sandbox, spawn_kvm_vm_sandbox_with_allowlist};

use super::vsock::{GuestCidLease, VsockStream};
use crate::cgroup::CgroupLeaf;
use crate::common::aether_ready::wait_for_aether_ping_ready;
use crate::common::proc_fs::read_proc_rss_bytes;
use crate::network::{render_nftables_ruleset, SandboxTapLink, ServiceEndpointRegistry};
use crate::qos::apply_qos_to_process;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{BackendKind, QoSClass};
use stratabox_proto::traits::{PauseMetrics, ResumeMetrics};
use tokio::process::{Child, Command};

pub(crate) struct RunningQemu {
    pub(crate) child: Option<Child>,
    pub(crate) pid: u32,
}

impl RunningQemu {
    fn shutdown_blocking(mut self) {
        if let Some(ref mut child) = self.child {
            let _ = child.start_kill();
        }
        if self.pid > 0 {
            unsafe {
                let _ = libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
            }
        }
        for _ in 0..25 {
            if let Some(ref mut child) = self.child {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
            } else if !crate::container::process_is_alive(self.pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Live state of a `MicroVm` or `FullVm` sandbox backed by QEMU/KVM (`qemu-system-x86_64` / `qemu-system-aarch64`).
pub struct VmInstance {
    pub backend: BackendKind,
    pub cid: u32,
    pub(crate) _cid_lease: GuestCidLease,
    pub vsock_port: u32,
    pub(crate) host_runtime_dir: PathBuf,
    pub(crate) qmp_sock_path: PathBuf,
    pub(crate) state_snapshot_path: PathBuf,
    pub(crate) initrd_path: PathBuf,
    pub(crate) disk_overlay_path: Option<PathBuf>,
    pub(crate) qemu_args_base: Vec<String>,
    pub(crate) cgroup_leaf: CgroupLeaf,
    pub(crate) qos_class: QoSClass,
    pub(crate) tap: Option<SandboxTapLink>,
    pub(crate) dns_servers: Vec<String>,
    lifecycle_lock: tokio::sync::Mutex<()>,
    cleaned_up: AtomicBool,
    running: tokio::sync::Mutex<Option<RunningQemu>>,
}

impl VmInstance {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_reattached(
        backend: BackendKind,
        cid: u32,
        cid_lease: GuestCidLease,
        vsock_port: u32,
        host_runtime_dir: PathBuf,
        qmp_sock_path: PathBuf,
        state_snapshot_path: PathBuf,
        initrd_path: PathBuf,
        disk_overlay_path: Option<PathBuf>,
        qemu_args_base: Vec<String>,
        cgroup_leaf: CgroupLeaf,
        qos_class: QoSClass,
        tap: Option<SandboxTapLink>,
        dns_servers: Vec<String>,
        live_pid: Option<u32>,
    ) -> Self {
        Self {
            backend,
            cid,
            _cid_lease: cid_lease,
            vsock_port,
            host_runtime_dir,
            qmp_sock_path,
            state_snapshot_path,
            initrd_path,
            disk_overlay_path,
            qemu_args_base,
            cgroup_leaf,
            qos_class,
            tap,
            dns_servers,
            lifecycle_lock: tokio::sync::Mutex::new(()),
            cleaned_up: AtomicBool::new(false),
            running: tokio::sync::Mutex::new(live_pid.map(|pid| RunningQemu { child: None, pid })),
        }
    }

    pub async fn is_alive(&self) -> bool {
        if self.cleaned_up.load(Ordering::Acquire) {
            return false;
        }
        let mut guard = self.running.lock().await;
        match guard.as_mut() {
            Some(q) => match q.child.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(None)),
                None => crate::container::process_is_alive(q.pid),
            },
            None => self.state_snapshot_path.is_file(),
        }
    }

    pub fn current_pid(&self) -> Option<u32> {
        self.running
            .try_lock()
            .ok()
            .and_then(|g| g.as_ref().map(|q| q.pid))
    }

    pub async fn current_pid_async(&self) -> Option<u32> {
        self.running.lock().await.as_ref().map(|q| q.pid)
    }

    /// Pause VM: stop vCPUs via QMP, migrate guest RAM and device state to disk, and terminate
    /// the QEMU process to release host RAM.
    pub async fn pause(&self) -> ApiResult<PauseMetrics> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let mut guard = self.running.lock().await;
        let Some(mut q) = guard.take() else {
            if self.state_snapshot_path.is_file() {
                return Ok(PauseMetrics::default());
            }
            return Err(ApiError::sandbox_failed("VM is not running"));
        };

        let cg_before = self.cgroup_leaf.memory_current().unwrap_or(0);
        let rss_before = read_proc_rss_bytes(q.pid);

        let _ = fs::remove_file(&self.state_snapshot_path);
        let uri = format!("file:{}", self.state_snapshot_path.display());
        let qemu_log_path = self.host_runtime_dir.join("qemu.log");

        let mig_res: ApiResult<()> = async {
            let mut qmp = QmpClient::connect_until_ready_with_log(
                q.child.as_mut(),
                &self.qmp_sock_path,
                Some(&qemu_log_path),
                Duration::from_secs(1),
            )
            .await?;
            qmp.execute("stop", None).await?;
            qmp.execute("migrate", Some(json!({ "uri": uri }))).await?;

            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let status = qmp.execute("query-migrate", None).await?;
                match status.get("status").and_then(|s| s.as_str()) {
                    Some("completed") => break,
                    Some("failed") | Some("cancelled") => {
                        return Err(ApiError::internal(format!(
                            "QMP VM snapshot migration failed: {status}"
                        )));
                    }
                    _ => {}
                }
                if Instant::now() >= deadline {
                    return Err(ApiError::timeout("QMP VM snapshot migration timed out"));
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }

            let _ = qmp.execute("quit", None).await;
            Ok(())
        }
        .await;

        if let Err(e) = mig_res {
            if let Some(ref mut child) = q.child {
                let _ = child.kill().await;
                let _ = child.wait().await;
            } else if q.pid > 0 {
                unsafe {
                    let _ = libc::kill(q.pid as libc::pid_t, libc::SIGKILL);
                }
            }
            return Err(e);
        }

        if let Some(ref mut child) = q.child {
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
            let _ = child.kill().await;
            let _ = child.wait().await;
        } else if q.pid > 0 {
            let wait_deadline = Instant::now() + Duration::from_secs(3);
            while crate::container::process_is_alive(q.pid) && Instant::now() < wait_deadline {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            unsafe {
                let _ = libc::kill(q.pid as libc::pid_t, libc::SIGKILL);
            }
        }
        let _ = fs::remove_file(&self.qmp_sock_path);

        let cg_after = self.cgroup_leaf.memory_current().unwrap_or(0);
        let reclaimed = cg_before.saturating_sub(cg_after).max(rss_before);

        Ok(PauseMetrics {
            reclaimed_bytes: reclaimed,
            cgroup_reclaimed_bytes: reclaimed,
            advised_vma_bytes: 0,
            ..Default::default()
        })
    }

    /// Resume VM: spawn a fresh QEMU (`-incoming defer`) process, restore the
    /// saved QMP snapshot, resume vCPUs (`cont`), and verify `AF_VSOCK` `aether` readiness.
    pub async fn resume(&self, qemu_bin: &Path) -> ApiResult<ResumeMetrics> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        let started = Instant::now();
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Ok(ResumeMetrics::default());
        }

        let snap_path = self.state_snapshot_path.clone();
        let qmp_sock = self.qmp_sock_path.clone();
        let host_rt = self.host_runtime_dir.clone();
        let (snap_bytes, log_file) =
            tokio::task::spawn_blocking(move || -> ApiResult<(u64, File)> {
                if !snap_path.is_file() {
                    return Err(ApiError::sandbox_failed(
                        "cannot resume VM: snapshot file missing",
                    ));
                }
                let snap_bytes = fs::metadata(&snap_path).map(|m| m.len()).unwrap_or(0);
                let _ = fs::remove_file(&qmp_sock);
                let log_file = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(host_rt.join("qemu.log"))
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                Ok((snap_bytes, log_file))
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??;

        let mut args = self.qemu_args_base.clone();
        args.push("-incoming".to_string());
        args.push("defer".to_string());

        let mut cmd = Command::new(qemu_bin);
        cmd.args(&args)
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
        // Spawn decoupled from `PR_SET_PDEATHSIG` so stateful FullVMs survive `EdgeDaemon` hot upgrades.
        let mut child = cmd
            .spawn()
            .map_err(|e| ApiError::internal(format!("failed spawning QEMU for resume: {e}")))?;

        let pid = child.id().unwrap_or(0);
        let _ = self.cgroup_leaf.attach_pid(pid);
        let _ = apply_qos_to_process(pid, Some(&self.cgroup_leaf), self.qos_class);

        let qemu_log_path = self.host_runtime_dir.join("qemu.log");
        let uri = format!("file:{}", self.state_snapshot_path.display());
        let restore_res: ApiResult<()> = async {
            let mut qmp = QmpClient::connect_until_ready_with_log(
                Some(&mut child),
                &self.qmp_sock_path,
                Some(&qemu_log_path),
                Duration::from_secs(5),
            )
            .await?;
            qmp.execute("migrate-incoming", Some(json!({ "uri": uri })))
                .await?;

            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                let st = qmp.execute("query-status", None).await?;
                let status_str = st.get("status").and_then(|s| s.as_str()).unwrap_or("");
                if status_str == "running" {
                    break;
                }
                if status_str == "paused" || status_str == "postmigrate" {
                    let _ = qmp.execute("cont", None).await?;
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(ApiError::timeout("QMP migrate-incoming timed out"));
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Ok(())
        }
        .await;

        if let Err(e) = restore_res {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(e);
        }

        if let Err(e) =
            wait_for_vsock_aether_ready(&mut child, self.cid, self.vsock_port, 10_000).await
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(e);
        }
        let _ = fs::remove_file(&self.state_snapshot_path);

        *guard = Some(RunningQemu {
            child: Some(child),
            pid,
        });
        Ok(ResumeMetrics {
            prefetched_bytes: snap_bytes,
            duration_ms: started.elapsed().as_millis() as u64,
            ..Default::default()
        })
    }

    /// Hot-update the host-side per-TAP `nftables` firewall for this VM (works even while Paused).
    pub fn update_network_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        if let Some(ref tap) = self.tap {
            tap.update_network_rules(rules, custom_allowlist, registry, &self.dns_servers)
        } else {
            let _ = render_nftables_ruleset(rules, custom_allowlist, registry)?;
            Ok(())
        }
    }

    pub async fn stop(&self) -> ApiResult<()> {
        let _lifecycle = self.lifecycle_lock.lock().await;
        if let Some(mut q) = self.running.lock().await.take() {
            if let Some(ref mut child) = q.child {
                let _ = child.kill().await;
                let _ = child.wait().await;
            } else if q.pid > 0 {
                unsafe {
                    let _ = libc::kill(q.pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return Ok(());
        }

        let tap = self.tap.clone();
        let cgroup_leaf = self.cgroup_leaf.clone();
        let qmp_sock = self.qmp_sock_path.clone();
        let snap_path = self.state_snapshot_path.clone();
        let initrd = self.initrd_path.clone();
        let ovl = self.disk_overlay_path.clone();

        let _ = tokio::task::spawn_blocking(move || {
            cleanup_vm_host_resources_raw(
                tap.as_ref(),
                &cgroup_leaf,
                &qmp_sock,
                &snap_path,
                &initrd,
                ovl.as_deref(),
            );
        })
        .await;
        Ok(())
    }

    pub fn stop_blocking_cleanup(&self) {
        if let Ok(mut g) = self.running.try_lock() {
            if let Some(q) = g.take() {
                q.shutdown_blocking();
            }
        }
        self.cleanup_host_resources_once();
    }

    /// Disarm `Drop` cleanup so the live QEMU VMM process, TAP device, cgroup, and paused
    /// snapshot state survive an `EdgeDaemon` hot upgrade.
    pub fn preserve_for_hot_upgrade(&self) {
        self.cleaned_up.store(true, Ordering::Release);
        if let Ok(mut g) = self.running.try_lock() {
            let _ = g.take();
        }
    }

    fn cleanup_host_resources_once(&self) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return;
        }
        cleanup_vm_host_resources_raw(
            self.tap.as_ref(),
            &self.cgroup_leaf,
            &self.qmp_sock_path,
            &self.state_snapshot_path,
            &self.initrd_path,
            self.disk_overlay_path.as_deref(),
        );
    }
}

fn cleanup_vm_host_resources_raw(
    tap: Option<&SandboxTapLink>,
    cgroup_leaf: &CgroupLeaf,
    qmp_sock_path: &Path,
    state_snapshot_path: &Path,
    initrd_path: &Path,
    disk_overlay_path: Option<&Path>,
) {
    if let Some(t) = tap {
        t.teardown();
    }
    let _ = cgroup_leaf.kill_and_remove(None);
    let _ = fs::remove_file(qmp_sock_path);
    let _ = fs::remove_file(state_snapshot_path);
    let _ = fs::remove_file(initrd_path);
    if let Some(ovl) = disk_overlay_path {
        let _ = fs::remove_file(ovl);
    }
}

impl Drop for VmInstance {
    fn drop(&mut self) {
        if self.cleaned_up.load(Ordering::Acquire) {
            return;
        }
        if let Some(q) = self.running.get_mut().take() {
            q.shutdown_blocking();
        }
        self.cleanup_host_resources_once();
    }
}

async fn wait_for_vsock_aether_ready(
    child: &mut Child,
    cid: u32,
    port: u32,
    timeout_ms: u64,
) -> ApiResult<()> {
    let timeout_prefix = format!("KVM guest AF_VSOCK {cid}:{port}");
    wait_for_aether_ping_ready(
        timeout_ms,
        Duration::from_millis(25),
        Duration::from_millis(1_500),
        "guest booting",
        &timeout_prefix,
        |_| {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(ApiError::sandbox_failed(format!(
                    "QEMU exited prematurely with status {status} before guest aether became ready"
                )));
            }
            Ok(())
        },
        |step_timeout| async move {
            match tokio::time::timeout(step_timeout, VsockStream::connect(cid, port)).await {
                Ok(res) => Some(res),
                Err(_) => Some(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "AF_VSOCK connect timed out",
                ))),
            }
        },
    )
    .await
}
