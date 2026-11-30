//! Aether RPC pooling/dispatch with `lifecycle_gen` safety and deadlock-free `FAILED` state
//! transitions.

use crate::service::EdgeDaemon;
use crate::state::SandboxRecord;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult,
    ErrorCode, SandboxState,
};

const PING_RPC_TIMEOUT: Duration = Duration::from_secs(5);

impl EdgeDaemon {
    pub(crate) async fn send_aether_rpc(
        &self,
        record: &Arc<SandboxRecord>,
        request: AetherRpcRequest,
        rpc_timeout: Duration,
    ) -> ApiResult<AetherRpcResponse> {
        let (pre_state, expected_gen) = record.state_with_gen();
        if pre_state == SandboxState::Failed {
            return Err(self.failed_err(&record.sandbox_id));
        }
        if matches!(pre_state, SandboxState::Stopping | SandboxState::Stopped) {
            return Err(self.stopped_err(&record.sandbox_id));
        }
        let (res, _transitioned) = self
            .send_aether_rpc_with_gen(record, expected_gen, request, rpc_timeout)
            .await;
        res
    }

    /// Returns `true` iff this health probe observed an unexpected control-channel failure and
    /// actually transitioned `record` from `(Running, expected_gen)` to `SandboxState::Failed`.
    pub(super) async fn ping_aether_for_health(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
    ) -> bool {
        let (_res, transitioned) = self
            .send_aether_rpc_with_gen(
                record,
                expected_gen,
                AetherRpcRequest::Ping,
                PING_RPC_TIMEOUT,
            )
            .await;
        transitioned
    }

    async fn send_aether_rpc_with_gen(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
        request: AetherRpcRequest,
        rpc_timeout: Duration,
    ) -> (ApiResult<AetherRpcResponse>, bool) {
        let endpoint = match record.aether_endpoint() {
            Some(ep) => ep,
            None => {
                return (
                    Err(ApiError::internal(format!(
                        "missing aether_endpoint for sandbox '{}'",
                        record.sandbox_id
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                    false,
                );
            }
        };

        enum RpcAttemptError {
            Connect(ApiError),
            Transport(stratabox_proto::RpcFrameError),
        }

        let request_id = self.next_request_id();
        let idle_stream = record.pop_idle_stream();
        let exchange = tokio::time::timeout(rpc_timeout, async {
            let mut stream = match idle_stream {
                Some(s) => s,
                None => match self
                    .inner
                    .runtime
                    .connect_aether(&record.sandbox_id, &endpoint)
                    .await
                {
                    Ok(s) => s,
                    Err(err) => return Err(RpcAttemptError::Connect(err)),
                },
            };
            write_rpc_request(&mut stream, request_id, request)
                .await
                .map_err(RpcAttemptError::Transport)?;
            let frame_opt = read_rpc_response(&mut stream)
                .await
                .map_err(RpcAttemptError::Transport)?;
            Ok((stream, frame_opt))
        })
        .await;

        let (stream, frame_opt) = match exchange {
            Ok(Ok(pair)) => pair,
            Ok(Err(RpcAttemptError::Connect(err))) if err.code == ErrorCode::Timeout => {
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
                    return (
                        Err(self.post_disconnect_err(record, transitioned, reason)),
                        transitioned,
                    );
                }
                return (Err(self.tag_err(err)), false);
            }
            Ok(Err(RpcAttemptError::Connect(err))) => {
                let transitioned = self
                    .transition_running_to_failed(record, expected_gen, &err.message)
                    .await;
                return (
                    Err(self.post_disconnect_err(record, transitioned, &err.message)),
                    transitioned,
                );
            }
            Ok(Err(RpcAttemptError::Transport(rpc_err))) => {
                let reason = format!("aether RPC transport broken: {rpc_err}");
                let transitioned = self
                    .transition_running_to_failed(record, expected_gen, &reason)
                    .await;
                return (
                    Err(self.post_disconnect_err(record, transitioned, &reason)),
                    transitioned,
                );
            }
            Err(_) => {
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
                    return (
                        Err(self.post_disconnect_err(record, transitioned, reason)),
                        transitioned,
                    );
                }
                return (
                    Err(ApiError::timeout(format!(
                        "aether RPC timed out after {} ms on sandbox '{}'",
                        rpc_timeout.as_millis(),
                        record.sandbox_id
                    ))
                    .with_edge_id(&self.inner.config.edge_id)),
                    false,
                );
            }
        };

        let Some(frame) = frame_opt else {
            let reason = "unexpected EOF on aether control channel";
            let transitioned = self
                .transition_running_to_failed(record, expected_gen, reason)
                .await;
            return (
                Err(self.post_disconnect_err(record, transitioned, reason)),
                transitioned,
            );
        };

        if frame.request_id != request_id {
            return (
                Err(ApiError::internal(format!(
                    "aether RPC response id mismatch: expected {request_id}, got {}",
                    frame.request_id
                ))
                .with_edge_id(&self.inner.config.edge_id)),
                false,
            );
        }

        let snap = record.runtime_state_snapshot();
        if snap.state == SandboxState::Running
            && !snap.pausing
            && snap.lifecycle_gen == expected_gen
        {
            record.push_idle_stream(stream);
        }

        match frame.response {
            AetherRpcResponse::Error(err) => (Err(self.tag_err(err)), false),
            ok_resp => (Ok(ok_resp), false),
        }
    }

    pub(crate) fn post_disconnect_err(
        &self,
        record: &Arc<SandboxRecord>,
        transitioned: bool,
        detail: &str,
    ) -> ApiError {
        if transitioned || record.state() == SandboxState::Failed {
            self.failed_err_with_detail(&record.sandbox_id, detail)
        } else if matches!(
            record.state(),
            SandboxState::Stopping | SandboxState::Stopped
        ) {
            self.stopped_err(&record.sandbox_id)
        } else {
            self.failed_err_with_detail(&record.sandbox_id, detail)
        }
    }

    pub(crate) async fn transition_running_to_failed(
        &self,
        record: &Arc<SandboxRecord>,
        expected_gen: u64,
        reason: &str,
    ) -> bool {
        loop {
            let state_changed = record.state_changed_notified();
            tokio::pin!(state_changed);
            state_changed.as_mut().enable();
            {
                let snap = record.runtime_state_snapshot();
                if snap.state != SandboxState::Running
                    || snap.pausing
                    || snap.lifecycle_gen != expected_gen
                {
                    return false;
                }
            }
            tokio::select! {
                _guard = record.lifecycle_lock.lock() => {
                    let snap = record.runtime_state_snapshot();
                    if snap.state == SandboxState::Running
                        && !snap.pausing
                        && snap.lifecycle_gen == expected_gen
                    {
                        self.mark_failed_locked(record, reason).await;
                        return true;
                    }
                    return false;
                }
                _ = state_changed => {
                    continue;
                }
            }
        }
    }

    pub(crate) async fn mark_failed_locked(&self, record: &Arc<SandboxRecord>, reason: &str) {
        tracing::warn!(
            sandbox_id = %record.sandbox_id,
            edge_id = %self.inner.config.edge_id,
            reason = %reason,
            "transitioning sandbox to FAILED"
        );
        self.close_pause_interval(record);
        self.inner
            .time_machine
            .unregister_sandbox(&record.sandbox_id);
        record.set_state(SandboxState::Failed);
        record.clear_idle_streams();
        let _ = self.inner.runtime.stop(&record.sandbox_id).await;
        if let Some(rootfs) = record.take_rootfs() {
            let _ = self
                .inner
                .storage
                .cleanup_rootfs(&record.sandbox_id, &rootfs)
                .await;
        }
        record.remove_persisted_state_blocking();
        let _ = tokio::fs::remove_dir_all(&record.host_runtime_dir).await;
        self.release_admission_once(record);
    }
}
