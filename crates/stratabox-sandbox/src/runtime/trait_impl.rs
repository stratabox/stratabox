//! `SandboxRuntime` trait implementation for [`LinuxSandboxRuntime`].

use super::reattach::{
    write_linux_runtime_meta_best_effort, PersistedLinuxRuntimeMeta, PersistedVethMeta,
};
use super::snapshots::materialize_remote_into_store;
use super::{LinuxSandboxRuntime, ManagedContainer, ManagedQemuVm, ManagedSandbox};
use crate::container::{connect_unix_stream_any_path, spawn_container_sandbox};
use crate::firecracker::{connect_firecracker_aether, spawn_firecracker_microvm};
use crate::vm::{connect_vsock_aether, spawn_kvm_vm_sandbox_with_allowlist};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSnapshotRequest, FnCallInvokeRequest, FnCallInvokeResponse,
    SnapshotChunkManifest, SnapshotInfo, SnapshotRestoreMode,
};
use stratabox_proto::traits::{
    AetherEndpoint, BoxedAetherStream, MountedRootfs, PauseMetrics, RemoteChunkFetcher,
    ResumeMetrics, SandboxReattachSpec, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
};

#[async_trait]
impl SandboxRuntime for LinuxSandboxRuntime {
    fn supported_backends(&self) -> Vec<BackendKind> {
        let mut out = vec![BackendKind::FnCall, BackendKind::Container];
        if self.firecracker_supported() {
            out.push(BackendKind::MicroVm);
        }
        if self.qemu_supported() {
            out.push(BackendKind::FullVm);
        }
        out
    }

    fn hardware_tags(&self) -> Vec<String> {
        let mut tags = vec!["cpu".to_string()];
        if self.firecracker_supported() || self.qemu_supported() {
            tags.push("kvm".to_string());
        }
        let gpu_inv = self.gpu_allocator.inventory();
        if gpu_inv.hardware_present {
            tags.push("gpu".to_string());
            if !gpu_inv.mig_instances.is_empty() {
                tags.push("mig".to_string());
            }
        }
        tags
    }

    fn sandbox_allocated_gpus(&self, sandbox_id: &SandboxId) -> Vec<String> {
        self.sandboxes
            .get(sandbox_id)
            .map(|entry| match entry.value() {
                ManagedSandbox::Container(c) => c.instance.allocated_gpus(),
                ManagedSandbox::ReattachedContainer(rc) => rc.allocated_gpus(),
                ManagedSandbox::Firecracker(_)
                | ManagedSandbox::QemuVm(_)
                | ManagedSandbox::ReattachedVm(_) => Vec::new(),
            })
            .unwrap_or_default()
    }

    async fn spawn(
        &self,
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
    ) -> ApiResult<SpawnedSandbox> {
        let agent_bin = self.resolve_agent_binary()?;
        match spec.request.backend {
            BackendKind::Container => {
                let (spawned, instance) = spawn_container_sandbox(
                    spec,
                    rootfs,
                    &self.cgroup_mgr,
                    &self.config.service_registry,
                    &agent_bin,
                    self.config.default_pids_max,
                    self.config.shm_size_mb,
                    self.config.enable_container_veth,
                    Some(&self.gpu_allocator),
                )
                .await?;
                write_linux_runtime_meta_best_effort(
                    &spec.host_runtime_dir,
                    &PersistedLinuxRuntimeMeta {
                        veth: instance.veth.as_ref().map(PersistedVethMeta::from),
                        ..Default::default()
                    },
                );
                self.sandboxes.insert(
                    spec.sandbox_id.clone(),
                    ManagedSandbox::Container(Arc::new(ManagedContainer {
                        instance: Arc::new(instance),
                        spec: spec.clone(),
                        rootfs: rootfs.clone(),
                        fork_overlay_mount: None,
                        fork_rootfs_dir: None,
                        last_snapshot_id: Mutex::new(None),
                        restore_mode: None,
                    })),
                );
                Ok(spawned)
            }
            BackendKind::MicroVm => {
                let fc_kernel = self.effective_firecracker_kernel();
                let (spawned, fc_inst) = spawn_firecracker_microvm(
                    spec,
                    rootfs,
                    &self.cgroup_mgr,
                    &self.config.service_registry,
                    &self.config.firecracker_binary_path,
                    &fc_kernel,
                    &agent_bin,
                    self.config.firecracker_boot_args.as_deref(),
                    self.config.vm_boot_timeout_ms,
                    &self.config.firecracker_jailer,
                    &self.config.firecracker_snapshots,
                )
                .await?;
                fc_inst.set_uffd_telemetry(Arc::clone(&self.uffd_telemetry));
                Self::refresh_fc_runtime_meta(&fc_inst);
                self.sandboxes.insert(
                    spec.sandbox_id.clone(),
                    ManagedSandbox::Firecracker(Arc::new(fc_inst)),
                );
                Ok(spawned)
            }
            BackendKind::FullVm => {
                let allowlist_dirs = self.effective_vm_image_allowlist_dirs();
                let (spawned, vm_inst) = spawn_kvm_vm_sandbox_with_allowlist(
                    spec,
                    rootfs,
                    &self.cgroup_mgr,
                    &self.config.service_registry,
                    &self.config.qemu_binary_path,
                    &self.config.vm_kernel_path,
                    &agent_bin,
                    self.config.vm_boot_timeout_ms,
                    &allowlist_dirs,
                )
                .await?;
                Self::refresh_qemu_runtime_meta(&vm_inst, rootfs, None);
                self.sandboxes.insert(
                    spec.sandbox_id.clone(),
                    ManagedSandbox::QemuVm(Arc::new(ManagedQemuVm {
                        instance: Arc::new(vm_inst),
                        spec: spec.clone(),
                        rootfs: rootfs.clone(),
                        last_snapshot_id: Mutex::new(None),
                        restore_mode: None,
                    })),
                );
                Ok(spawned)
            }
            BackendKind::FnCall => Err(ApiError::invalid_argument(
                "BackendKind::FnCall is stateless; invoke via SandboxRuntime::invoke_fncall",
            )),
        }
    }

    async fn connect_aether(
        &self,
        sandbox_id: &SandboxId,
        endpoint: &AetherEndpoint,
    ) -> ApiResult<BoxedAetherStream> {
        match endpoint {
            AetherEndpoint::UnixSocket { path } => {
                let s = connect_unix_stream_any_path(path).await.map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed connecting to aether UDS {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(Box::new(s))
            }
            AetherEndpoint::Vsock { cid, port } => {
                if let Some(vsock_path) =
                    self.sandboxes
                        .get(sandbox_id)
                        .and_then(|e| match e.value() {
                            ManagedSandbox::Firecracker(fc) => Some(fc.current_vsock_uds_path()),
                            ManagedSandbox::ReattachedVm(rv) => rv.fc_vsock_uds_path.clone(),
                            _ => None,
                        })
                {
                    return connect_firecracker_aether(&vsock_path, *port).await;
                }
                connect_vsock_aether(*cid, *port).await
            }
            AetherEndpoint::Tcp { addr } => {
                let s = tokio::net::TcpStream::connect(addr).await.map_err(|e| {
                    ApiError::sandbox_failed(format!("failed connecting to aether TCP {addr}: {e}"))
                })?;
                Ok(Box::new(s))
            }
            AetherEndpoint::MockInMemory { key } => Err(ApiError::internal(format!(
                "MockInMemory endpoint ({key}) is not valid on LinuxSandboxRuntime"
            ))),
        }
    }

    async fn is_alive(&self, sandbox_id: &SandboxId) -> ApiResult<bool> {
        let Some(entry) = self.sandboxes.get(sandbox_id).map(|e| e.value().clone()) else {
            return Ok(false);
        };

        match entry {
            ManagedSandbox::Container(c) => Ok(c.instance.is_alive()),
            ManagedSandbox::ReattachedContainer(rc) => Ok(rc.is_alive()),
            ManagedSandbox::Firecracker(fc) => Ok(fc.is_alive().await),
            ManagedSandbox::QemuVm(v) => Ok(v.instance.is_alive().await),
            ManagedSandbox::ReattachedVm(rv) => Ok(rv.is_alive()),
        }
    }

    async fn pause(&self, sandbox_id: &SandboxId) -> ApiResult<PauseMetrics> {
        let entry = self
            .sandboxes
            .get(sandbox_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;

        match entry {
            ManagedSandbox::Container(c) => {
                let inst = Arc::clone(&c.instance);
                tokio::task::spawn_blocking(move || inst.pause())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::ReattachedContainer(rc) => {
                tokio::task::spawn_blocking(move || rc.pause())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::Firecracker(fc) => {
                let metrics = fc.pause().await?;
                Self::refresh_fc_runtime_meta(&fc);
                Ok(metrics)
            }
            ManagedSandbox::QemuVm(v) => {
                let metrics = v.instance.pause().await?;
                Self::refresh_qemu_runtime_meta(
                    &v.instance,
                    &v.rootfs,
                    v.restore_mode.as_deref(),
                );
                Ok(metrics)
            }
            ManagedSandbox::ReattachedVm(_) => Err(ApiError::invalid_argument(
                "pause on reattached VM without live QMP/API handle is unsupported",
            )),
        }
    }

    async fn resume(&self, sandbox_id: &SandboxId) -> ApiResult<ResumeMetrics> {
        let entry = self
            .sandboxes
            .get(sandbox_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;

        match entry {
            ManagedSandbox::Container(c) => {
                let inst = Arc::clone(&c.instance);
                tokio::task::spawn_blocking(move || inst.resume())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::ReattachedContainer(rc) => {
                tokio::task::spawn_blocking(move || rc.resume())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::Firecracker(fc) => {
                let metrics = fc.resume(&self.config.firecracker_binary_path).await?;
                Self::refresh_fc_runtime_meta(&fc);
                Ok(metrics)
            }
            ManagedSandbox::QemuVm(v) => {
                let metrics = v.instance.resume(&self.config.qemu_binary_path).await?;
                Self::refresh_qemu_runtime_meta(
                    &v.instance,
                    &v.rootfs,
                    v.restore_mode.as_deref(),
                );
                Ok(metrics)
            }
            ManagedSandbox::ReattachedVm(_) => Err(ApiError::invalid_argument(
                "resume on reattached VM without full snapshot state is unsupported",
            )),
        }
    }

    async fn update_network_rules(
        &self,
        sandbox_id: &SandboxId,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
    ) -> ApiResult<()> {
        let entry = self
            .sandboxes
            .get(sandbox_id)
            .map(|e| e.value().clone())
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;

        let rules_owned = rules.clone();
        let allow_owned = custom_allowlist.to_vec();
        let reg = self.config.service_registry.clone();
        tokio::task::spawn_blocking(move || match entry {
            ManagedSandbox::Container(c) => {
                c.instance
                    .update_network_rules(&rules_owned, &allow_owned, &reg)
            }
            ManagedSandbox::ReattachedContainer(rc) => {
                rc.update_network_rules(&rules_owned, &allow_owned, &reg)
            }
            ManagedSandbox::Firecracker(fc) => {
                fc.update_network_rules(&rules_owned, &allow_owned, &reg)
            }
            ManagedSandbox::QemuVm(v) => {
                v.instance
                    .update_network_rules(&rules_owned, &allow_owned, &reg)
            }
            ManagedSandbox::ReattachedVm(rv) => {
                rv.update_network_rules(&rules_owned, &allow_owned, &reg)
            }
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    }

    async fn stop(&self, sandbox_id: &SandboxId) -> ApiResult<()> {
        let Some((_, entry)) = self.sandboxes.remove(sandbox_id) else {
            return Ok(());
        };
        match entry {
            ManagedSandbox::Container(c) => {
                tokio::task::spawn_blocking(move || c.stop_and_cleanup())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::ReattachedContainer(rc) => {
                tokio::task::spawn_blocking(move || rc.stop_and_cleanup())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ManagedSandbox::Firecracker(fc) => fc.stop().await,
            ManagedSandbox::QemuVm(v) => v.instance.stop().await,
            ManagedSandbox::ReattachedVm(rv) => {
                tokio::task::spawn_blocking(move || rv.stop_and_cleanup())
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
        }
    }

    fn shutdown_blocking_cleanup(&self) {
        LinuxSandboxRuntime::shutdown_blocking_cleanup(self);
    }

    async fn invoke_fncall(&self, req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        self.fncall_pool.invoke(req).await
    }

    fn fncall_pool_telemetry(&self) -> stratabox_proto::FnCallPoolTelemetry {
        self.fncall_pool.telemetry()
    }

    fn uffd_telemetry(&self) -> stratabox_proto::UffdTelemetry {
        self.uffd_telemetry.snapshot()
    }

    async fn create_snapshot(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        self.create_snapshot_impl(sandbox_id, req).await
    }

    async fn list_snapshots(&self) -> ApiResult<Vec<SnapshotInfo>> {
        self.list_snapshots_impl().await
    }

    async fn get_snapshot(&self, snapshot_id: &str) -> ApiResult<SnapshotInfo> {
        self.get_snapshot_impl(snapshot_id).await
    }

    async fn delete_snapshot(&self, snapshot_id: &str) -> ApiResult<()> {
        self.delete_snapshot_impl(snapshot_id).await
    }

    async fn clone_from_snapshot(
        &self,
        spec: &SandboxSpawnSpec,
        snapshot_id: &str,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<SpawnedSandbox> {
        self.clone_from_snapshot_impl(spec, snapshot_id, restore_mode)
            .await
    }

    async fn sandbox_restore_mode(&self, sandbox_id: &SandboxId) -> Option<String> {
        let entry = self.sandboxes.get(sandbox_id).map(|e| e.value().clone())?;
        match entry {
            ManagedSandbox::Firecracker(fc) => fc.current_restore_mode().await,
            ManagedSandbox::Container(c) => c.restore_mode.clone(),
            ManagedSandbox::ReattachedContainer(rc) => rc.restore_mode.clone(),
            ManagedSandbox::QemuVm(v) => v.restore_mode.clone(),
            ManagedSandbox::ReattachedVm(rv) => rv.restore_mode.clone(),
        }
    }

    async fn sandbox_pid(&self, sandbox_id: &SandboxId) -> Option<u32> {
        let entry = self.sandboxes.get(sandbox_id).map(|e| e.value().clone())?;
        match entry {
            ManagedSandbox::Container(c) => Some(c.instance.pid),
            ManagedSandbox::ReattachedContainer(rc) => Some(rc.pid),
            ManagedSandbox::Firecracker(fc) => fc.current_pid().await,
            ManagedSandbox::QemuVm(v) => v.instance.current_pid_async().await,
            ManagedSandbox::ReattachedVm(rv) => rv.pid,
        }
    }

    async fn export_snapshot_chunk_manifest(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotChunkManifest> {
        let (_dir, manifest) = self.ensure_exported_chunk_manifest(snapshot_id).await?;
        Ok(manifest)
    }

    async fn read_snapshot_artifact_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: Option<u64>,
    ) -> ApiResult<(u64, Vec<u8>)> {
        self.read_local_artifact_range_inner(snapshot_id, artifact, offset, len)
            .await
    }

    async fn clone_from_remote_chunks_uffd(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SpawnedSandbox> {
        self.clone_from_remote_manifest_uffd_inner(spec, manifest, chunk_fetcher)
            .await
    }

    async fn materialize_remote_snapshot(
        &self,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SnapshotInfo> {
        materialize_remote_into_store(&self.snapshot_store_dir, manifest, chunk_fetcher).await
    }

    fn set_preserve_sandboxes_on_drop(&self, preserve: bool) {
        LinuxSandboxRuntime::set_preserve_sandboxes_on_drop(self, preserve);
    }

    fn preserve_sandboxes_on_drop(&self) -> bool {
        LinuxSandboxRuntime::preserve_sandboxes_on_drop(self)
    }

    async fn reattach_sandbox(&self, spec: &SandboxReattachSpec) -> ApiResult<()> {
        self.reattach_sandbox_impl(spec).await
    }
}
