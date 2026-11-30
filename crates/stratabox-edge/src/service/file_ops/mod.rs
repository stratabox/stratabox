//! Sandbox filesystem operations (`files/*`, `/files/raw`, `/files/tar_stream`, `download_tar`,
//! `diff_files`, and `pack_diff`).
//!
//! Two fast paths eliminate JSON/Base64 memory amplification and cgroup unfreeze latency:
//! 1. **Frozen Container Zero-Wake (`frozen_fs`)**: When `backend == Container` and `state == Paused`
//!    with a valid host `rootfs.merged_dir`, file/tar operations execute directly against `merged_dir`
//!    via Linux `SYS_openat2(..., RESOLVE_IN_ROOT)` in `< 1ms` with `auto_resumed == false`.
//! 2. **Binary Trailer & Multi-Chunk Streaming (`[json_len][bin_len]` / `BIN_LEN_CHUNKED`)**: When
//!    communicating with `aether` (`Running` containers and `MicroVm`/`FullVm` guests), file reads,
//!    file writes, and tar archives stream raw binary bytes with zero Base64 over `edge <-> aether`.

mod diff_pack;
mod json_ops;
mod raw_stream;
mod stream_body;

use super::{AutoResumeOutcome, EdgeDaemon};
use crate::state::{ActiveOpGuard, SandboxRecord};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    read_rpc_response, read_rpc_response_with_binary, write_rpc_request,
    write_rpc_request_with_binary, AetherEndpoint, AetherRpcRequest, AetherRpcResponse, ApiError,
    ApiResult, BackendKind, BoxedAetherStream, ErrorCode, MountedRootfs, RpcFrameError,
    SandboxState,
};

pub(super) const FILE_RPC_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const RAW_STREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) enum FileOpTarget {
    FrozenContainer {
        rootfs: Box<MountedRootfs>,
        base_cwd: String,
        active: ActiveOpGuard,
        is_mock: bool,
    },
    RunningAether {
        record: Arc<SandboxRecord>,
        active: ActiveOpGuard,
        outcome: AutoResumeOutcome,
    },
}

pub(super) fn is_mock_record(record: &SandboxRecord) -> bool {
    matches!(
        record.aether_endpoint(),
        Some(AetherEndpoint::MockInMemory { .. })
    )
}

pub(super) fn resolve_frozen_path(base_cwd: &str, raw_path: &str) -> String {
    if raw_path.is_empty() || raw_path.starts_with('/') || raw_path.contains('\0') {
        return raw_path.to_string();
    }
    let trimmed_base = base_cwd.trim();
    if trimmed_base.is_empty() || trimmed_base == "/" {
        return raw_path.to_string();
    }
    let clean_base = trimmed_base.trim_end_matches('/');
    let prefix = if clean_base.starts_with('/') {
        clean_base.to_string()
    } else {
        format!("/{clean_base}")
    };
    if raw_path == "." {
        prefix
    } else {
        format!("{prefix}/{raw_path}")
    }
}

impl EdgeDaemon {
    /// Route a filesystem operation either to zero-wake `frozen_fs` (when `Container` is `Paused`
    /// with a mounted host `merged_dir`) or to `aether` (when already `Running` or on VM backends).
    pub(super) async fn acquire_file_op_target(&self, raw_id: &str) -> ApiResult<FileOpTarget> {
        let record = self.lookup_record(raw_id)?;
        if record.backend == BackendKind::Container {
            let (active, observed_state) = self.acquire_running_or_paused_op(&record).await?;
            if observed_state == SandboxState::Paused {
                if let Some(rootfs) = record.rootfs().filter(|rf| rf.merged_dir.is_dir()) {
                    let is_mock = is_mock_record(&record);
                    let base_cwd = record
                        .request
                        .read()
                        .env
                        .get("STRATABOX_OCI_WORKDIR")
                        .cloned()
                        .unwrap_or_else(|| "/".to_string());
                    return Ok(FileOpTarget::FrozenContainer {
                        rootfs: Box::new(rootfs),
                        base_cwd,
                        active,
                        is_mock,
                    });
                }
                drop(active);
                let (running_active, outcome) = self.acquire_running_op(&record).await?;
                return Ok(FileOpTarget::RunningAether {
                    record,
                    active: running_active,
                    outcome,
                });
            }
            return Ok(FileOpTarget::RunningAether {
                record,
                active,
                outcome: AutoResumeOutcome::default(),
            });
        }

        let (active, outcome) = self.acquire_running_op(&record).await?;
        Ok(FileOpTarget::RunningAether {
            record,
            active,
            outcome,
        })
    }

    pub(super) async fn open_aether_stream_checked(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
    ) -> ApiResult<BoxedAetherStream> {
        if let Some(idle) = record.pop_idle_stream() {
            return Ok(idle);
        }
        let endpoint = record.aether_endpoint().ok_or_else(|| {
            ApiError::internal(format!(
                "missing aether_endpoint for sandbox '{}'",
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;
        match self
            .inner
            .runtime
            .connect_aether(&record.sandbox_id, &endpoint)
            .await
        {
            Ok(s) => Ok(s),
            Err(err) if err.code == ErrorCode::Timeout => {
                let alive = self
                    .inner
                    .runtime
                    .is_alive(&record.sandbox_id)
                    .await
                    .unwrap_or(false);
                if !alive {
                    let reason = "sandbox crashed during RPC connect timeout";
                    let transitioned = self
                        .transition_running_to_failed(record, expected_gen, reason)
                        .await;
                    return Err(self.post_disconnect_err(record, transitioned, reason));
                }
                Err(self.tag_err(err))
            }
            Err(err) => {
                let transitioned = self
                    .transition_running_to_failed(record, expected_gen, &err.message)
                    .await;
                Err(self.post_disconnect_err(record, transitioned, &err.message))
            }
        }
    }

    pub(super) async fn handle_aether_transport_failure(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
        rpc_err: RpcFrameError,
    ) -> ApiError {
        let reason = format!("aether RPC transport broken: {rpc_err}");
        let transitioned = self
            .transition_running_to_failed(record, expected_gen, &reason)
            .await;
        self.post_disconnect_err(record, transitioned, &reason)
    }

    pub(super) async fn handle_aether_timeout_failure(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
        timeout: Duration,
    ) -> ApiError {
        let alive = self
            .inner
            .runtime
            .is_alive(&record.sandbox_id)
            .await
            .unwrap_or(false);
        if !alive {
            let reason = "sandbox crashed during RPC timeout";
            let transitioned = self
                .transition_running_to_failed(record, expected_gen, reason)
                .await;
            return self.post_disconnect_err(record, transitioned, reason);
        }
        ApiError::timeout(format!(
            "aether RPC timed out after {} ms on sandbox '{}'",
            timeout.as_millis(),
            record.sandbox_id
        ))
        .with_edge_id(&self.inner.config.edge_id)
    }

    pub(super) fn return_stream_if_still_valid(
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
        stream: BoxedAetherStream,
    ) {
        let snap = record.runtime_state_snapshot();
        if snap.state == SandboxState::Running
            && !snap.pausing
            && snap.lifecycle_gen == expected_gen
        {
            record.push_idle_stream(stream);
        }
    }

    pub(super) async fn send_aether_rpc_binary_req(
        &self,
        record: &Arc<SandboxRecord>,
        request: AetherRpcRequest,
        binary: &[u8],
        rpc_timeout: Duration,
    ) -> ApiResult<AetherRpcResponse> {
        let (pre_state, expected_gen) = record.state_with_gen();
        if pre_state == SandboxState::Failed {
            return Err(self.failed_err(&record.sandbox_id));
        }
        if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
            return Err(self.stopped_err(&record.sandbox_id));
        }

        let req_id = self.next_request_id();
        let outcome = tokio::time::timeout(rpc_timeout, async {
            let mut stream = self
                .open_aether_stream_checked(record, expected_gen)
                .await?;
            write_rpc_request_with_binary(&mut stream, req_id, request, binary)
                .await
                .map_err(BinaryExchangeErr::Transport)?;
            let resp_opt = read_rpc_response(&mut stream)
                .await
                .map_err(BinaryExchangeErr::Transport)?;
            Ok::<_, BinaryExchangeErr>((stream, resp_opt))
        })
        .await;

        enum BinaryExchangeErr {
            Connect(ApiError),
            Transport(RpcFrameError),
        }
        impl From<ApiError> for BinaryExchangeErr {
            fn from(e: ApiError) -> Self {
                Self::Connect(e)
            }
        }

        let (stream, resp_opt) = match outcome {
            Ok(Ok(pair)) => pair,
            Ok(Err(BinaryExchangeErr::Connect(e))) => return Err(e),
            Ok(Err(BinaryExchangeErr::Transport(re))) => {
                return Err(self
                    .handle_aether_transport_failure(record, expected_gen, re)
                    .await);
            }
            Err(_) => {
                return Err(self
                    .handle_aether_timeout_failure(record, expected_gen, rpc_timeout)
                    .await);
            }
        };

        let Some(frame) = resp_opt else {
            return Err(self
                .handle_aether_transport_failure(record, expected_gen, RpcFrameError::UnexpectedEof)
                .await);
        };
        if frame.request_id != req_id {
            return Err(ApiError::internal(format!(
                "aether RPC response id mismatch: expected {req_id}, got {}",
                frame.request_id
            ))
            .with_edge_id(&self.inner.config.edge_id));
        }
        Self::return_stream_if_still_valid(record, expected_gen, stream);
        match frame.response {
            AetherRpcResponse::Error(err) => Err(self.tag_err(err)),
            ok => Ok(ok),
        }
    }

    pub(super) async fn send_aether_rpc_binary_resp(
        &self,
        record: &Arc<SandboxRecord>,
        request: AetherRpcRequest,
        max_binary_bytes: usize,
        rpc_timeout: Duration,
    ) -> ApiResult<(AetherRpcResponse, Vec<u8>)> {
        let (pre_state, expected_gen) = record.state_with_gen();
        if pre_state == SandboxState::Failed {
            return Err(self.failed_err(&record.sandbox_id));
        }
        if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
            return Err(self.stopped_err(&record.sandbox_id));
        }

        enum RespExchangeErr {
            Connect(ApiError),
            Transport(RpcFrameError),
        }

        let req_id = self.next_request_id();
        let outcome = tokio::time::timeout(rpc_timeout, async {
            let mut stream = self
                .open_aether_stream_checked(record, expected_gen)
                .await
                .map_err(RespExchangeErr::Connect)?;
            write_rpc_request(&mut stream, req_id, request)
                .await
                .map_err(RespExchangeErr::Transport)?;
            let resp_opt = read_rpc_response_with_binary(&mut stream, max_binary_bytes)
                .await
                .map_err(RespExchangeErr::Transport)?;
            Ok::<_, RespExchangeErr>((stream, resp_opt))
        })
        .await;

        let (stream, resp_opt) = match outcome {
            Ok(Ok(pair)) => pair,
            Ok(Err(RespExchangeErr::Connect(e))) => return Err(e),
            Ok(Err(RespExchangeErr::Transport(re))) => {
                return Err(self
                    .handle_aether_transport_failure(record, expected_gen, re)
                    .await);
            }
            Err(_) => {
                return Err(self
                    .handle_aether_timeout_failure(record, expected_gen, rpc_timeout)
                    .await);
            }
        };

        let Some((frame, bin)) = resp_opt else {
            return Err(self
                .handle_aether_transport_failure(record, expected_gen, RpcFrameError::UnexpectedEof)
                .await);
        };
        if frame.request_id != req_id {
            return Err(ApiError::internal(format!(
                "aether RPC response id mismatch: expected {req_id}, got {}",
                frame.request_id
            ))
            .with_edge_id(&self.inner.config.edge_id));
        }
        Self::return_stream_if_still_valid(record, expected_gen, stream);
        match frame.response {
            AetherRpcResponse::Error(err) => Err(self.tag_err(err)),
            ok => Ok((ok, bin)),
        }
    }
}
