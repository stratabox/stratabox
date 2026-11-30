//! Zero-Base64 `O(1)`-memory HTTP streaming handlers (`/files/raw` `GET`/`PUT` and
//! `/files/tar_stream`) over `frozen_fs` or Aether `[json_len][bin_len]` / `BIN_LEN_CHUNKED`.

use super::stream_body::build_aether_binary_body_stream;
use super::{resolve_frozen_path, FileOpTarget, FILE_RPC_TIMEOUT, RAW_STREAM_HEADER_TIMEOUT};
use crate::service::frozen_fs::{
    frozen_file_write_raw_stream, open_frozen_raw_read_stream, open_frozen_tar_stream,
};
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use axum::body::Body;
use futures::StreamExt;
use stratabox_proto::{
    abort_binary_chunks, finish_binary_chunks, read_rpc_response, read_rpc_response_header,
    write_binary_chunk, write_rpc_request, write_rpc_request_chunked_header, AetherRpcRequest,
    AetherRpcResponse, ApiError, ApiResult, FileOpResponse, FileWriteResponse, RawFileReadQuery,
    RawFileWriteQuery, RawTarStreamQuery, RpcFrameError, SandboxState, BIN_LEN_CHUNKED,
};

impl EdgeDaemon {
    /// `GET /v1/edge/sandboxes/{id}/files/raw`: stream raw file bytes with `O(1)` memory and zero Base64.
    pub async fn file_read_raw_stream(
        &self,
        raw_id: &str,
        mut query: RawFileReadQuery,
    ) -> ApiResult<(Body, Option<u64>, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active,
                ..
            } => {
                query.path = resolve_frozen_path(&base_cwd, &query.path);
                let (body, content_len) =
                    open_frozen_raw_read_stream(&rootfs.merged_dir, &query, active)
                        .map_err(|e| self.tag_err(e))?;
                Ok((body, content_len, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active,
                outcome,
            } => {
                let (pre_state, expected_gen) = record.state_with_gen();
                if pre_state == SandboxState::Failed {
                    return Err(self.failed_err(&record.sandbox_id));
                }
                if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
                    return Err(self.stopped_err(&record.sandbox_id));
                }

                let req_id = self.next_request_id();
                let rpc_req = AetherRpcRequest::FileReadRaw {
                    session_id: None,
                    path: query.path,
                    offset: query.offset,
                    max_bytes: query.max_bytes,
                };

                let hdr_res = tokio::time::timeout(RAW_STREAM_HEADER_TIMEOUT, async {
                    let mut stream = self
                        .open_aether_stream_checked(&record, expected_gen)
                        .await?;
                    write_rpc_request(&mut stream, req_id, rpc_req)
                        .await
                        .map_err(|e| {
                            ApiError::sandbox_failed(format!(
                                "failed sending FileReadRaw header: {e}"
                            ))
                        })?;
                    let resp_opt = read_rpc_response_header(&mut stream).await.map_err(|e| {
                        ApiError::sandbox_failed(format!(
                            "failed reading FileReadRaw response header: {e}"
                        ))
                    })?;
                    Ok::<_, ApiError>((stream, resp_opt))
                })
                .await;

                let (stream, resp_opt) = match hdr_res {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => return Err(self.tag_err(err)),
                    Err(_) => {
                        return Err(self
                            .handle_aether_timeout_failure(
                                &record,
                                expected_gen,
                                RAW_STREAM_HEADER_TIMEOUT,
                            )
                            .await);
                    }
                };

                let Some((frame, bin_len)) = resp_opt else {
                    return Err(self
                        .handle_aether_transport_failure(
                            &record,
                            expected_gen,
                            RpcFrameError::UnexpectedEof,
                        )
                        .await);
                };
                if frame.request_id != req_id {
                    return Err(ApiError::internal(format!(
                        "FileReadRaw response id mismatch: expected {req_id}, got {}",
                        frame.request_id
                    ))
                    .with_edge_id(&self.inner.config.edge_id));
                }

                match frame.response {
                    AetherRpcResponse::Error(err) => {
                        if bin_len == 0 {
                            Self::return_stream_if_still_valid(&record, expected_gen, stream);
                        }
                        Err(self.tag_err(err))
                    }
                    AetherRpcResponse::FileReadRaw { size_bytes, .. } => {
                        let content_len = if bin_len != BIN_LEN_CHUNKED {
                            Some(bin_len as u64)
                        } else if size_bytes > 0 {
                            Some(size_bytes)
                        } else {
                            None
                        };
                        let body = build_aether_binary_body_stream(
                            stream,
                            bin_len,
                            record,
                            expected_gen,
                            active,
                        );
                        Ok((body, content_len, outcome))
                    }
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileReadRaw: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    /// `PUT /v1/edge/sandboxes/{id}/files/raw`: stream raw HTTP body chunks directly into sandbox file.
    pub async fn file_write_raw_stream(
        &self,
        raw_id: &str,
        mut query: RawFileWriteQuery,
        body: Body,
    ) -> ApiResult<(FileWriteResponse, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active,
                is_mock,
                ..
            } => {
                query.path = resolve_frozen_path(&base_cwd, &query.path);
                let resp = frozen_file_write_raw_stream(*rootfs, is_mock, query, body, active)
                    .await
                    .map_err(|e| self.tag_err(e))?;
                Ok((resp, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active: _active,
                outcome,
            } => {
                let (pre_state, expected_gen) = record.state_with_gen();
                if pre_state == SandboxState::Failed {
                    return Err(self.failed_err(&record.sandbox_id));
                }
                if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
                    return Err(self.stopped_err(&record.sandbox_id));
                }

                let mut stream = self
                    .open_aether_stream_checked(&record, expected_gen)
                    .await?;
                let req_id = self.next_request_id();
                let rpc_req = AetherRpcRequest::FileWriteRaw {
                    session_id: None,
                    path: query.path.clone(),
                    mode: query.mode,
                    create_dirs: query.create_parents,
                    append: query.append,
                };

                if let Err(re) =
                    write_rpc_request_chunked_header(&mut stream, req_id, rpc_req).await
                {
                    return Err(self
                        .handle_aether_transport_failure(&record, expected_gen, re)
                        .await);
                }

                let mut data_stream = body.into_data_stream();
                while let Some(item) = data_stream.next().await {
                    match item {
                        Ok(chunk) => {
                            if !chunk.is_empty() {
                                record.touch_active();
                                if let Err(re) = write_binary_chunk(&mut stream, &chunk).await {
                                    return Err(self
                                        .handle_aether_transport_failure(&record, expected_gen, re)
                                        .await);
                                }
                            }
                        }
                        Err(body_err) => {
                            let msg = format!("HTTP body stream error: {body_err}");
                            let _ = abort_binary_chunks(&mut stream, &msg).await;
                            let _ = read_rpc_response(&mut stream).await;
                            return Err(ApiError::invalid_argument(msg)
                                .with_edge_id(&self.inner.config.edge_id));
                        }
                    }
                }

                if let Err(re) = finish_binary_chunks(&mut stream).await {
                    return Err(self
                        .handle_aether_transport_failure(&record, expected_gen, re)
                        .await);
                }

                let resp_opt =
                    match tokio::time::timeout(FILE_RPC_TIMEOUT, read_rpc_response(&mut stream))
                        .await
                    {
                        Ok(Ok(opt)) => opt,
                        Ok(Err(re)) => {
                            return Err(self
                                .handle_aether_transport_failure(&record, expected_gen, re)
                                .await);
                        }
                        Err(_) => {
                            return Err(self
                                .handle_aether_timeout_failure(
                                    &record,
                                    expected_gen,
                                    FILE_RPC_TIMEOUT,
                                )
                                .await);
                        }
                    };

                let Some(frame) = resp_opt else {
                    return Err(self
                        .handle_aether_transport_failure(
                            &record,
                            expected_gen,
                            RpcFrameError::UnexpectedEof,
                        )
                        .await);
                };
                Self::return_stream_if_still_valid(&record, expected_gen, stream);
                match frame.response {
                    AetherRpcResponse::FileOp(FileOpResponse::Write(w)) => Ok((w, outcome)),
                    AetherRpcResponse::Error(err) => Err(self.tag_err(err)),
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for FileWriteRaw stream: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }

    /// `GET /v1/edge/sandboxes/{id}/files/tar_stream`: stream raw `.tar.gz` bytes with `O(1)` memory.
    pub async fn download_tar_raw_stream(
        &self,
        raw_id: &str,
        mut query: RawTarStreamQuery,
    ) -> ApiResult<(Body, AutoResumeOutcome)> {
        match self.acquire_file_op_target(raw_id).await? {
            FileOpTarget::FrozenContainer {
                rootfs,
                base_cwd,
                active,
                ..
            } => {
                query.path = resolve_frozen_path(&base_cwd, &query.path);
                let body = open_frozen_tar_stream(&rootfs.merged_dir, &query.path, active)
                    .map_err(|e| self.tag_err(e))?;
                Ok((body, AutoResumeOutcome::default()))
            }
            FileOpTarget::RunningAether {
                record,
                active,
                outcome,
            } => {
                let (pre_state, expected_gen) = record.state_with_gen();
                if pre_state == SandboxState::Failed {
                    return Err(self.failed_err(&record.sandbox_id));
                }
                if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
                    return Err(self.stopped_err(&record.sandbox_id));
                }

                let req_id = self.next_request_id();
                let rpc_req = AetherRpcRequest::DownloadTarRaw {
                    source_dir: query.path,
                    max_uncompressed_bytes: None,
                    max_compressed_bytes: None,
                };

                let hdr_res = tokio::time::timeout(RAW_STREAM_HEADER_TIMEOUT, async {
                    let mut stream = self
                        .open_aether_stream_checked(&record, expected_gen)
                        .await?;
                    write_rpc_request(&mut stream, req_id, rpc_req)
                        .await
                        .map_err(|e| {
                            ApiError::sandbox_failed(format!(
                                "failed sending DownloadTarRaw header: {e}"
                            ))
                        })?;
                    let resp_opt = read_rpc_response_header(&mut stream).await.map_err(|e| {
                        ApiError::sandbox_failed(format!(
                            "failed reading DownloadTarRaw response header: {e}"
                        ))
                    })?;
                    Ok::<_, ApiError>((stream, resp_opt))
                })
                .await;

                let (stream, resp_opt) = match hdr_res {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(err)) => return Err(self.tag_err(err)),
                    Err(_) => {
                        return Err(self
                            .handle_aether_timeout_failure(
                                &record,
                                expected_gen,
                                RAW_STREAM_HEADER_TIMEOUT,
                            )
                            .await);
                    }
                };

                let Some((frame, bin_len)) = resp_opt else {
                    return Err(self
                        .handle_aether_transport_failure(
                            &record,
                            expected_gen,
                            RpcFrameError::UnexpectedEof,
                        )
                        .await);
                };
                if frame.request_id != req_id {
                    return Err(ApiError::internal(format!(
                        "DownloadTarRaw response id mismatch: expected {req_id}, got {}",
                        frame.request_id
                    ))
                    .with_edge_id(&self.inner.config.edge_id));
                }

                match frame.response {
                    AetherRpcResponse::Error(err) => {
                        if bin_len == 0 {
                            Self::return_stream_if_still_valid(&record, expected_gen, stream);
                        }
                        Err(self.tag_err(err))
                    }
                    AetherRpcResponse::DownloadTarRaw { .. } => {
                        let body = build_aether_binary_body_stream(
                            stream,
                            bin_len,
                            record,
                            expected_gen,
                            active,
                        );
                        Ok((body, outcome))
                    }
                    other => Err(ApiError::internal(format!(
                        "unexpected aether response for DownloadTarRaw: {other:?}"
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                }
            }
        }
    }
}
