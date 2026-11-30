//! Legacy JSON `download_tar`, modified-file diffing (`diff_files`), and CoW upperdir layer
//! export (`pack_diff`).

use super::{is_mock_record, resolve_frozen_path, FileOpTarget, FILE_RPC_TIMEOUT};
use crate::service::frozen_fs::tar_unpack::unpack_targz_into_dir;
use crate::service::frozen_fs::{
    frozen_download_tar, MAX_FROZEN_TAR_COMPRESSED_BYTES, MAX_FROZEN_TAR_UNCOMPRESSED_BYTES,
};
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use std::path::PathBuf;
use std::sync::Arc;
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, BackendKind, DownloadTarRequest,
    DownloadTarResponse, FileOpRequest, FileOpResponse, ListModifiedFilesResponse, PackDiffRequest,
    PackDiffResponse, MAX_RPC_FRAME_BYTES,
};
use uuid::Uuid;

impl EdgeDaemon {
    pub async fn download_tar(
        &self,
        raw_id: &str,
        req: DownloadTarRequest,
    ) -> ApiResult<DownloadTarResponse> {
        self.download_tar_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn download_tar_with_outcome(
        &self,
        raw_id: &str,
        req: DownloadTarRequest,
    ) -> ApiResult<(DownloadTarResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                ..
            } => {
                let edge_id = self.inner.config.edge_id.clone();
                let merged = rootfs.merged_dir;
                let source_dir = resolve_frozen_path(&base_cwd, &req.source_dir);
                let resp =
                    tokio::task::spawn_blocking(move || frozen_download_tar(&merged, &source_dir))
                        .await
                        .map_err(|e| {
                            ApiError::internal(format!("frozen download_tar join error: {e}"))
                                .with_edge_id(&edge_id)
                        })?
                        .map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let rpc_req = AetherRpcRequest::DownloadTarRaw {
                    source_dir: req.source_dir,
                    max_uncompressed_bytes: Some(MAX_FROZEN_TAR_UNCOMPRESSED_BYTES),
                    max_compressed_bytes: Some(MAX_FROZEN_TAR_COMPRESSED_BYTES),
                };
                let (resp, gz_bytes) = self
                    .send_aether_rpc_binary_resp(
                        &record,
                        rpc_req,
                        MAX_RPC_FRAME_BYTES,
                        FILE_RPC_TIMEOUT,
                    )
                    .await?;
                match resp {
                    AetherRpcResponse::DownloadTarRaw {
                        file_count,
                        total_bytes,
                    } => Ok((
                        DownloadTarResponse::from_tar_bytes(&gz_bytes, file_count, total_bytes),
                        outcome,
                    )),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for DownloadTarRaw: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn diff_files(&self, raw_id: &str) -> ApiResult<ListModifiedFilesResponse> {
        let record = self.lookup_record(raw_id)?;
        if record.backend == BackendKind::Container {
            let (_active, _observed_state) = self.acquire_running_or_paused_op(&record).await?;
            let files = if let Some(rootfs) = record.rootfs() {
                let storage = Arc::clone(&self.inner.storage);
                tokio::task::spawn_blocking(move || storage.list_modified_files(&rootfs))
                    .await
                    .map_err(|e| {
                        ApiError::internal(format!("diff_files blocking task failed: {e}"))
                            .with_edge_id(&self.inner.config.edge_id)
                    })?
                    .map_err(|e| self.tag_err(e))?
            } else {
                Vec::new()
            };
            return Ok(ListModifiedFilesResponse { files });
        }

        if let Some(rootfs) = record.rootfs().filter(|_| is_mock_record(&record)) {
            let (_active, _state) = self.acquire_running_or_paused_op(&record).await?;
            let storage = Arc::clone(&self.inner.storage);
            let files = tokio::task::spawn_blocking(move || storage.list_modified_files(&rootfs))
                .await
                .map_err(|e| {
                    ApiError::internal(format!("diff_files blocking task failed: {e}"))
                        .with_edge_id(&self.inner.config.edge_id)
                })?
                .map_err(|e| self.tag_err(e))?;
            if !files.is_empty() {
                return Ok(ListModifiedFilesResponse { files });
            }
        }

        if matches!(record.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            let (_active, _outcome) = self.acquire_running_op(&record).await?;
            for candidate_upper in ["/.stratabox/upper", "/mnt/rw/upper"] {
                if let Ok(AetherRpcResponse::FileOp(FileOpResponse::ModifiedFiles(resp))) = self
                    .send_aether_rpc(
                        &record,
                        AetherRpcRequest::FileOp {
                            session_id: None,
                            req: FileOpRequest::ListModified {
                                upper_dir: candidate_upper.to_string(),
                            },
                        },
                        FILE_RPC_TIMEOUT,
                    )
                    .await
                {
                    if !resp.files.is_empty() || candidate_upper == "/mnt/rw/upper" {
                        return Ok(resp);
                    }
                }
            }
        }

        Ok(ListModifiedFilesResponse { files: Vec::new() })
    }

    pub async fn pack_diff(
        &self,
        raw_id: &str,
        req: PackDiffRequest,
    ) -> ApiResult<PackDiffResponse> {
        let record = self.lookup_record(raw_id)?;

        if record.backend == BackendKind::Container
            || (is_mock_record(&record) && record.rootfs().is_some())
        {
            let (_active, _state) = self.acquire_running_or_paused_op(&record).await?;
            let rootfs = record.rootfs().ok_or_else(|| {
                ApiError::invalid_argument(format!(
                    "pack_diff requires a host overlayfs rootfs on container '{}'",
                    record.sandbox_id
                ))
                .with_edge_id(&self.inner.config.edge_id)
            })?;
            let resp = self
                .inner
                .storage
                .pack_diff(&record.sandbox_id, &rootfs.upper_dir, &req)
                .await
                .map_err(|e| self.tag_err(e))?;
            self.inner
                .extra_cached_layers
                .write()
                .insert(resp.layer_id.clone());
            return Ok(resp);
        }

        if matches!(record.backend, BackendKind::MicroVm | BackendKind::FullVm) {
            let (_active, _outcome) = self.acquire_running_op(&record).await?;
            let rpc_req = AetherRpcRequest::DownloadTarRaw {
                source_dir: "/.stratabox/upper".to_string(),
                max_uncompressed_bytes: None,
                max_compressed_bytes: None,
            };
            let (tar_resp, gz_bytes) = self
                .send_aether_rpc_binary_resp(
                    &record,
                    rpc_req,
                    MAX_RPC_FRAME_BYTES,
                    FILE_RPC_TIMEOUT,
                )
                .await?;
            if !matches!(tar_resp, AetherRpcResponse::DownloadTarRaw { .. }) {
                return Err(ApiError::internal(format!(
                    "unexpected aether response for pack_diff DownloadTarRaw: {tar_resp:?}"
                ))
                .with_edge_id(&self.inner.config.edge_id));
            }

            let temp_dir = self
                .inner
                .config
                .runtime_base_dir
                .join(format!("pack-diff-{}", Uuid::new_v4().simple()));
            struct TempDirCleanup(PathBuf);
            impl Drop for TempDirCleanup {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            tokio::fs::create_dir_all(&temp_dir).await.map_err(|e| {
                ApiError::internal(format!(
                    "failed creating pack_diff staging dir {}: {e}",
                    temp_dir.display()
                ))
                .with_edge_id(&self.inner.config.edge_id)
            })?;
            let _cleanup = TempDirCleanup(temp_dir.clone());

            let unpack_dst = temp_dir.clone();
            let edge_id = self.inner.config.edge_id.clone();
            tokio::task::spawn_blocking(move || unpack_targz_into_dir(&gz_bytes, &unpack_dst))
                .await
                .map_err(|e| {
                    ApiError::internal(format!("pack_diff unpack join error: {e}"))
                        .with_edge_id(&edge_id)
                })?
                .map_err(|e| self.tag_err(e))?;

            let resp = self
                .inner
                .storage
                .pack_diff(&record.sandbox_id, &temp_dir, &req)
                .await
                .map_err(|e| self.tag_err(e))?;
            self.inner
                .extra_cached_layers
                .write()
                .insert(resp.layer_id.clone());
            return Ok(resp);
        }

        Err(ApiError::invalid_argument(format!(
            "pack_diff is not supported on backend '{}' for sandbox '{}'",
            record.backend, record.sandbox_id
        ))
        .with_edge_id(&self.inner.config.edge_id))
    }
}
