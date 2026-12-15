//! Generation-scoped Firecracker VMM process launch and `PUT /snapshot/load` restore.

use super::super::api::{fc_expect_2xx_with_child, wait_for_fc_vsock_ready};
use super::super::{FirecrackerInstance, RunningFc};
use crate::jailer::JailedSandboxRoot;
use crate::qos::apply_qos_to_process;
use crate::uffd::{DiffSnapshotChain, UffdBacking, UffdServer};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use tokio::process::Command;

struct PreparedSnapshotRestore {
    jail_root_opt: Option<JailedSandboxRoot>,
    api_host: PathBuf,
    vsock_host: PathBuf,
    fc_vsock_path: PathBuf,
    fc_snap_path: PathBuf,
    fc_mem_backend_path: PathBuf,
    uffd_server_opt: Option<UffdServer>,
    serial_file: File,
    log_file: File,
}

impl PreparedSnapshotRestore {
    fn abort_blocking(mut self) {
        if let Some(mut srv) = self.uffd_server_opt.take() {
            srv.shutdown();
        }
        if let Some(jail) = self.jail_root_opt.take() {
            jail.cleanup();
        }
    }
}

impl FirecrackerInstance {
    /// Spawn a fresh Firecracker VMM (jailed Gen-N or unjailed), stage layers/disks/snapshot,
    /// issue `PUT /snapshot/load` (`Uffd` or `File`), and verify in-guest `aether` `Ping`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn launch_and_load_snapshot(
        &self,
        firecracker_bin: &Path,
        snap_path: &Path,
        chain: &DiffSnapshotChain,
        use_uffd: bool,
        patch_unjailed_drives: bool,
        network_override_ifname: Option<&str>,
        ready_timeout_ms: u64,
    ) -> ApiResult<RunningFc> {
        self.launch_and_load_snapshot_with_backing(
            firecracker_bin,
            snap_path,
            chain,
            use_uffd,
            None,
            patch_unjailed_drives,
            network_override_ifname,
            ready_timeout_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn launch_and_load_snapshot_with_backing(
        &self,
        firecracker_bin: &Path,
        snap_path: &Path,
        chain: &DiffSnapshotChain,
        use_uffd: bool,
        uffd_backing_override: Option<UffdBacking>,
        patch_unjailed_drives: bool,
        network_override_ifname: Option<&str>,
        ready_timeout_ms: u64,
    ) -> ApiResult<RunningFc> {
        let next_gen = self.jail_gen.fetch_add(1, Ordering::Relaxed) + 1;

        let use_jailer = self.use_jailer;
        let jailer_cfg = self.jailer_cfg.clone();
        let fc_bin_c = firecracker_bin.to_path_buf();
        let sbx_uid = self.sandbox_id.uid().to_string();
        let sock_dir = self.sock_dir.clone();
        let host_rt = self.host_runtime_dir.clone();
        let pmem_backings = self.pmem_backings.clone();
        let ro_drive_backings = self.ro_drive_backings.clone();
        let rw_disk_host_path = self.rw_disk_host_path.clone();
        let docker_disk_host_path = self.docker_disk_host_path.clone();
        let snap_path_c = snap_path.to_path_buf();
        let chain_c = chain.clone();
        let uffd_override_c = uffd_backing_override.clone();
        let uffd_agg = self.uffd_telemetry.read().clone();

        let prep = tokio::task::spawn_blocking(move || -> ApiResult<PreparedSnapshotRestore> {
            let mut jail_root_opt = if use_jailer {
                let jail = JailedSandboxRoot::for_generation(
                    jailer_cfg.clone(),
                    &fc_bin_c,
                    &sbx_uid,
                    next_gen,
                )?;
                let stage_res: ApiResult<()> = (|| {
                    for pmem in &pmem_backings {
                        jail.stage_readonly_file(&pmem.host_path, &pmem.jail_rel)?;
                    }
                    for ro in &ro_drive_backings {
                        jail.stage_readonly_file(&ro.host_path, &ro.jail_rel)?;
                    }
                    if let Some(ref rw) = rw_disk_host_path {
                        jail.stage_writable_file(rw, "disks/rwdisk.ext4")?;
                    }
                    if let Some(ref dk) = docker_disk_host_path {
                        jail.stage_writable_file(dk, "disks/dockerdisk.ext4")?;
                    }
                    Ok(())
                })();
                if let Err(e) = stage_res {
                    jail.cleanup();
                    return Err(e);
                }
                Some(jail)
            } else {
                fs::create_dir_all(&sock_dir).map_err(|e| {
                    ApiError::internal(format!(
                        "failed creating sock_dir {}: {e}",
                        sock_dir.display()
                    ))
                })?;
                crate::firecracker::spawn::staging_links::stage_unjailed_instance_backings(
                    &sock_dir,
                    &pmem_backings,
                    &ro_drive_backings,
                    rw_disk_host_path.as_deref(),
                    docker_disk_host_path.as_deref(),
                )?;
                None
            };

            let sock_res: ApiResult<(
                PathBuf,
                PathBuf,
                PathBuf,
                PathBuf,
                PathBuf,
                Option<UffdServer>,
            )> = (|| {
                if let Some(ref jail) = jail_root_opt {
                    let api_host = jail.host_path_for("api.sock")?;
                    let vsock_host = jail.host_path_for("vsock.sock")?;
                    let fc_vsock = PathBuf::from("/vsock.sock");

                    if use_uffd {
                        let staged =
                            jail.stage_snapshot_for_load(&snap_path_c, None, "snap-load")?;
                        let (host_uffd_sock, jail_uffd_sock) =
                            jail.prepare_uffd_socket("uffd.sock")?;
                        let backing =
                            uffd_override_c.unwrap_or_else(|| chain_c.to_uffd_backing());
                        let mut srv = UffdServer::start(
                            &host_uffd_sock,
                            backing,
                            Some((jailer_cfg.uid, jailer_cfg.gid)),
                        )?;
                        if let Some(ref agg) = uffd_agg {
                            srv.attach_telemetry(agg);
                        }
                        Ok((
                            api_host,
                            vsock_host,
                            fc_vsock,
                            staged.snap.jail_path,
                            jail_uffd_sock,
                            Some(srv),
                        ))
                    } else {
                        let staged = jail.stage_snapshot_for_load(
                            &snap_path_c,
                            Some(&chain_c.base_mem),
                            "snap-load",
                        )?;
                        let mem_jail_path = staged
                            .mem
                            .as_ref()
                            .map(|m| m.jail_path.clone())
                            .ok_or_else(|| {
                                ApiError::internal("missing staged memory file for File load")
                            })?;
                        Ok((
                            api_host,
                            vsock_host,
                            fc_vsock,
                            staged.snap.jail_path,
                            mem_jail_path,
                            None,
                        ))
                    }
                } else {
                    let api_host = sock_dir.join("api.sock");
                    let vsock_host = sock_dir.join("vsock.sock");
                    let fc_vsock = PathBuf::from("vsock.sock");
                    let _ = fs::remove_file(&api_host);
                    let _ = fs::remove_file(&vsock_host);

                    if use_uffd {
                        let uffd_sock = sock_dir.join(format!("uffd-g{next_gen}.sock"));
                        let backing =
                            uffd_override_c.unwrap_or_else(|| chain_c.to_uffd_backing());
                        let mut srv = UffdServer::start(&uffd_sock, backing, None)?;
                        if let Some(ref agg) = uffd_agg {
                            srv.attach_telemetry(agg);
                        }
                        Ok((
                            api_host,
                            vsock_host,
                            fc_vsock,
                            snap_path_c,
                            uffd_sock,
                            Some(srv),
                        ))
                    } else {
                        Ok((
                            api_host,
                            vsock_host,
                            fc_vsock,
                            snap_path_c,
                            chain_c.base_mem,
                            None,
                        ))
                    }
                }
            })();

            let (
                api_host,
                vsock_host,
                fc_vsock_path,
                fc_snap_path,
                fc_mem_backend_path,
                mut uffd_server_opt,
            ) = match sock_res {
                Ok(v) => v,
                Err(e) => {
                    if let Some(jail) = jail_root_opt.take() {
                        jail.cleanup();
                    }
                    return Err(e);
                }
            };

            let serial_file = match OpenOptions::new()
                .create(true)
                .append(true)
                .open(host_rt.join("fc-serial.log"))
            {
                Ok(f) => f,
                Err(e) => {
                    if let Some(mut srv) = uffd_server_opt.take() {
                        srv.shutdown();
                    }
                    if let Some(jail) = jail_root_opt.take() {
                        jail.cleanup();
                    }
                    return Err(ApiError::internal(e.to_string()));
                }
            };
            let log_file = match OpenOptions::new()
                .create(true)
                .append(true)
                .open(host_rt.join("firecracker.log"))
            {
                Ok(f) => f,
                Err(e) => {
                    if let Some(mut srv) = uffd_server_opt.take() {
                        srv.shutdown();
                    }
                    if let Some(jail) = jail_root_opt.take() {
                        jail.cleanup();
                    }
                    return Err(ApiError::internal(e.to_string()));
                }
            };

            Ok(PreparedSnapshotRestore {
                jail_root_opt,
                api_host,
                vsock_host,
                fc_vsock_path,
                fc_snap_path,
                fc_mem_backend_path,
                uffd_server_opt,
                serial_file,
                log_file,
            })
        })
        .await
        .map_err(|e| ApiError::internal(format!("snapshot restore prep panicked: {e}")))??;

        let cmd_res = if let Some(ref jail) = prep.jail_root_opt {
            jail.build_jailer_command(
                firecracker_bin,
                &["--api-sock".to_string(), "/api.sock".to_string()],
            )
        } else {
            let mut c = Command::new(firecracker_bin);
            c.current_dir(&self.sock_dir)
                .args(["--api-sock", &prep.api_host.to_string_lossy()]);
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
                    "failed spawning firecracker for snapshot restore: {e}"
                )));
            }
        };

        let spawned_pid = child.id().unwrap_or(0);
        let initial_pid = prep
            .jail_root_opt
            .as_ref()
            .map_or(spawned_pid, |j| j.resolve_jailed_pid(spawned_pid));
        let _ = self.cgroup_leaf.attach_pid(initial_pid);
        let _ = apply_qos_to_process(initial_pid, Some(&self.cgroup_leaf), self.qos_class);

        let api_host = prep.api_host.clone();
        let vsock_host = prep.vsock_host.clone();
        let fc_snap_path = prep.fc_snap_path.clone();
        let fc_mem_backend_path = prep.fc_mem_backend_path.clone();
        let fc_vsock_path = prep.fc_vsock_path.clone();

        let load_and_ready: ApiResult<u32> = async {
            let snap_uses_rel_disks = !self.use_jailer
                && tokio::fs::read(&fc_snap_path)
                    .await
                    .map(|b| {
                        b.windows(b"disks/rwdisk.ext4".len())
                            .any(|w| w == b"disks/rwdisk.ext4")
                            || b.windows(b"disks/dockerdisk.ext4".len())
                                .any(|w| w == b"disks/dockerdisk.ext4")
                    })
                    .unwrap_or(false);
            let need_deferred_resume = patch_unjailed_drives
                && !self.use_jailer
                && !snap_uses_rel_disks
                && (self.rw_disk_host_path.is_some() || self.docker_disk_host_path.is_some());

            let mut load_body = json!({
                "snapshot_path": fc_snap_path,
                "mem_backend": {
                    "backend_type": if use_uffd { "Uffd" } else { "File" },
                    "backend_path": fc_mem_backend_path
                },
                "track_dirty_pages": self.snapshot_cfg.enable_diff_snapshots,
                "vsock_override": {
                    "uds_path": fc_vsock_path
                },
                "clock_realtime": true,
                "resume_vm": !need_deferred_resume
            });
            if let Some(ifname) = network_override_ifname {
                load_body["network_overrides"] = json!([{
                    "iface_id": "eth0",
                    "host_dev_name": ifname
                }]);
            }

            fc_expect_2xx_with_child(
                Some(&mut child),
                &api_host,
                Duration::from_secs(5),
                "PUT",
                "/snapshot/load",
                load_body,
            )
            .await?;

            if need_deferred_resume {
                if let Some(ref rw) = self.rw_disk_host_path {
                    fc_expect_2xx_with_child(
                        Some(&mut child),
                        &api_host,
                        Duration::from_secs(5),
                        "PATCH",
                        "/drives/rwdisk",
                        json!({
                            "drive_id": "rwdisk",
                            "path_on_host": rw
                        }),
                    )
                    .await?;
                }
                if let Some(ref dk) = self.docker_disk_host_path {
                    fc_expect_2xx_with_child(
                        Some(&mut child),
                        &api_host,
                        Duration::from_secs(5),
                        "PATCH",
                        "/drives/dockerdisk",
                        json!({
                            "drive_id": "dockerdisk",
                            "path_on_host": dk
                        }),
                    )
                    .await?;
                }
                fc_expect_2xx_with_child(
                    Some(&mut child),
                    &api_host,
                    Duration::from_secs(5),
                    "PATCH",
                    "/vm",
                    json!({ "state": "Resumed" }),
                )
                .await?;
            }

            wait_for_fc_vsock_ready(&mut child, &vsock_host, self.vsock_port, ready_timeout_ms)
                .await?;

            let final_pid = prep
                .jail_root_opt
                .as_ref()
                .map_or(spawned_pid, |j| j.resolve_jailed_pid(spawned_pid));
            if final_pid != initial_pid {
                let _ = self.cgroup_leaf.attach_pid(final_pid);
                let _ = apply_qos_to_process(final_pid, Some(&self.cgroup_leaf), self.qos_class);
            }
            Ok(final_pid)
        }
        .await;

        match load_and_ready {
            Ok(pid) => {
                *self.api_sock_path.write() = api_host;
                *self.vsock_uds_path.write() = vsock_host;
                Ok(RunningFc {
                    child: Some(child),
                    pid,
                    uffd_server: prep.uffd_server_opt,
                    jail_root: prep.jail_root_opt,
                    restore_mode: Some(if use_uffd { "uffd" } else { "file" }.to_string()),
                })
            }
            Err(e) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = tokio::task::spawn_blocking(move || prep.abort_blocking()).await;
                Err(e)
            }
        }
    }
}
