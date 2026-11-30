//! JSON-API sandbox file operations (`file_read`, `file_write`, `file_list`, `file_stat`,
//! `file_delete`, and `file_batch_write`) backed by `frozen_fs` or binary Aether RPC.

use super::{resolve_frozen_path, FileOpTarget, FILE_RPC_TIMEOUT};
use crate::service::frozen_fs::{
    frozen_file_batch_write, frozen_file_delete, frozen_file_list, frozen_file_read,
    frozen_file_stat, frozen_file_write, MAX_FROZEN_JSON_READ_BYTES,
};
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, BatchFileWriteRequest,
    BatchFileWriteResponse, FileDeleteRequest, FileDeleteResponse, FileListRequest,
    FileListResponse, FileOpRequest, FileOpResponse, FileReadRequest, FileReadResponse,
    FileStatRequest, FileStatResponse, FileWriteRequest, FileWriteResponse,
};

impl EdgeDaemon {
    pub async fn file_read(
        &self,
        raw_id: &str,
        req: FileReadRequest,
    ) -> ApiResult<FileReadResponse> {
        self.file_read_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_read_with_outcome(
        &self,
        raw_id: &str,
        mut req: FileReadRequest,
    ) -> ApiResult<(FileReadResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                ..
            } => {
                req.path = resolve_frozen_path(&base_cwd, &req.path);
                let resp =
                    frozen_file_read(&rootfs.merged_dir, req).map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let cap = req
                    .max_bytes
                    .unwrap_or(MAX_FROZEN_JSON_READ_BYTES)
                    .min(MAX_FROZEN_JSON_READ_BYTES);
                let rpc_req = AetherRpcRequest::FileReadRaw {
                    session_id: None,
                    path: req.path.clone(),
                    offset: req.offset,
                    max_bytes: Some(cap as u64),
                };
                let (resp, raw_bytes) = self
                    .send_aether_rpc_binary_resp(&record, rpc_req, cap, FILE_RPC_TIMEOUT)
                    .await?;
                match resp {
                    AetherRpcResponse::FileReadRaw {
                        path, truncated, ..
                    } => Ok((
                        FileReadResponse::from_bytes(path, &raw_bytes, truncated),
                        outcome,
                    )),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileReadRaw: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn file_write(
        &self,
        raw_id: &str,
        req: FileWriteRequest,
    ) -> ApiResult<FileWriteResponse> {
        self.file_write_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_write_with_outcome(
        &self,
        raw_id: &str,
        mut req: FileWriteRequest,
    ) -> ApiResult<(FileWriteResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                is_mock,
                ..
            } => {
                req.path = resolve_frozen_path(&base_cwd, &req.path);
                let resp = frozen_file_write(&rootfs, is_mock, req).map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let raw_bytes = req.decode_bytes().map_err(|e| {
                    ApiError::invalid_argument(format!(
                        "invalid base64 payload for '{}': {e}",
                        req.path
                    ))
                    .with_edge_id(&self.inner.config.edge_id)
                })?;
                let rpc_req = AetherRpcRequest::FileWriteRaw {
                    session_id: None,
                    path: req.path,
                    mode: req.mode,
                    create_dirs: req.create_dirs,
                    append: req.append,
                };
                let resp = self
                    .send_aether_rpc_binary_req(&record, rpc_req, &raw_bytes, FILE_RPC_TIMEOUT)
                    .await?;
                match resp {
                    AetherRpcResponse::FileOp(FileOpResponse::Write(w)) => Ok((w, outcome)),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileWriteRaw: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn file_list(
        &self,
        raw_id: &str,
        req: FileListRequest,
    ) -> ApiResult<FileListResponse> {
        self.file_list_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_list_with_outcome(
        &self,
        raw_id: &str,
        mut req: FileListRequest,
    ) -> ApiResult<(FileListResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                ..
            } => {
                req.path = resolve_frozen_path(&base_cwd, &req.path);
                let resp =
                    frozen_file_list(&rootfs.merged_dir, req).map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let resp = self
                    .send_aether_rpc(
                        &record,
                        AetherRpcRequest::FileOp {
                            session_id: None,
                            req: FileOpRequest::List(req),
                        },
                        FILE_RPC_TIMEOUT,
                    )
                    .await?;
                match resp {
                    AetherRpcResponse::FileOp(FileOpResponse::List(l)) => Ok((l, outcome)),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileList: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn file_stat(
        &self,
        raw_id: &str,
        req: FileStatRequest,
    ) -> ApiResult<FileStatResponse> {
        self.file_stat_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_stat_with_outcome(
        &self,
        raw_id: &str,
        mut req: FileStatRequest,
    ) -> ApiResult<(FileStatResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                ..
            } => {
                req.path = resolve_frozen_path(&base_cwd, &req.path);
                let resp =
                    frozen_file_stat(&rootfs.merged_dir, req).map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let resp = self
                    .send_aether_rpc(
                        &record,
                        AetherRpcRequest::FileOp {
                            session_id: None,
                            req: FileOpRequest::Stat(req),
                        },
                        FILE_RPC_TIMEOUT,
                    )
                    .await?;
                match resp {
                    AetherRpcResponse::FileOp(FileOpResponse::Stat(s)) => Ok((s, outcome)),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileStat: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn file_delete(
        &self,
        raw_id: &str,
        req: FileDeleteRequest,
    ) -> ApiResult<FileDeleteResponse> {
        self.file_delete_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_delete_with_outcome(
        &self,
        raw_id: &str,
        mut req: FileDeleteRequest,
    ) -> ApiResult<(FileDeleteResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                is_mock,
                ..
            } => {
                req.path = resolve_frozen_path(&base_cwd, &req.path);
                let resp =
                    frozen_file_delete(&rootfs, is_mock, req).map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let resp = self
                    .send_aether_rpc(
                        &record,
                        AetherRpcRequest::FileOp {
                            session_id: None,
                            req: FileOpRequest::Delete(req),
                        },
                        FILE_RPC_TIMEOUT,
                    )
                    .await?;
                match resp {
                    AetherRpcResponse::FileOp(FileOpResponse::Delete(d)) => Ok((d, outcome)),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileDelete: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    pub async fn file_batch_write(
        &self,
        raw_id: &str,
        req: BatchFileWriteRequest,
    ) -> ApiResult<BatchFileWriteResponse> {
        self.file_batch_write_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn file_batch_write_with_outcome(
        &self,
        raw_id: &str,
        mut req: BatchFileWriteRequest,
    ) -> ApiResult<(BatchFileWriteResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active: _active,
                is_mock,
                ..
            } => {
                for f in &mut req.files {
                    f.path = resolve_frozen_path(&base_cwd, &f.path);
                }
                req.dest_dir = match req.dest_dir {
                    Some(d) => Some(resolve_frozen_path(&base_cwd, &d)),
                    None if base_cwd.trim() != "/" && !base_cwd.trim().is_empty() => {
                        Some(resolve_frozen_path(&base_cwd, "."))
                    }
                    None => None,
                };
                let edge_id = self.inner.config.edge_id.clone();
                let resp = tokio::task::spawn_blocking(move || {
                    frozen_file_batch_write(&rootfs, is_mock, req)
                })
                .await
                .map_err(|e| {
                    ApiError::internal(format!("frozen batch_write join error: {e}"))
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
                let mut files_written = 0usize;
                let mut bytes_written = 0u64;
                let raw_tar_opt = req.decode_tar().map_err(|e| {
                    ApiError::invalid_argument(format!("invalid base64 tar payload: {e}"))
                        .with_edge_id(&self.inner.config.edge_id)
                })?;
                let dest_dir = req.dest_dir;
                for file_req in req.files {
                    let raw_bytes = file_req.decode_bytes().map_err(|e| {
                        ApiError::invalid_argument(format!(
                            "invalid base64 payload for '{}': {e}",
                            file_req.path
                        ))
                        .with_edge_id(&self.inner.config.edge_id)
                    })?;
                    let rpc_req = AetherRpcRequest::FileWriteRaw {
                        session_id: None,
                        path: file_req.path,
                        mode: file_req.mode,
                        create_dirs: file_req.create_dirs,
                        append: file_req.append,
                    };
                    let resp = self
                        .send_aether_rpc_binary_req(&record, rpc_req, &raw_bytes, FILE_RPC_TIMEOUT)
                        .await?;
                    match resp {
                        AetherRpcResponse::FileOp(FileOpResponse::Write(w)) => {
                            files_written += 1;
                            bytes_written = bytes_written.saturating_add(w.bytes_written);
                        }
                        other => {
                            return Err(ApiError::internal(format!(
                                "unexpected aether response for BatchFileWrite item: {other:?}"
                            ))
                            .with_edge_id(&self.inner.config.edge_id));
                        }
                    }
                }

                if let Some(raw_tar) = raw_tar_opt {
                    let resp = self
                        .send_aether_rpc_binary_req(
                            &record,
                            AetherRpcRequest::BatchWriteTarRaw {
                                session_id: None,
                                dest_dir,
                            },
                            &raw_tar,
                            FILE_RPC_TIMEOUT,
                        )
                        .await?;
                    match resp {
                        AetherRpcResponse::FileOp(FileOpResponse::BatchWrite(bw)) => {
                            files_written += bw.files_written;
                            bytes_written = bytes_written.saturating_add(bw.bytes_written);
                        }
                        other => {
                            return Err(ApiError::internal(format!(
                                "unexpected aether response for BatchWriteTarRaw: {other:?}"
                            ))
                            .with_edge_id(&self.inner.config.edge_id));
                        }
                    }
                }

                Ok((
                    BatchFileWriteResponse {
                        files_written,
                        bytes_written,
                    },
                    outcome,
                ))
            }
        }
    }
}
