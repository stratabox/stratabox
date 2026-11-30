//! Stateful sandbox execution, interactive streaming, PTY WebSocket, port HTTP/WebSocket tunnel,
//! HTTP proxy, session teardown, network policy updates, and stateless `FnCall` dispatch.

mod exec_stream;
mod http_stream;
mod port_tunnel;
mod pty_ws;
mod ws_tunnel;

#[cfg(test)]
mod tests;

pub(crate) use port_tunnel::handle_port_tunnel;
pub(crate) use pty_ws::handle_pty_ws;

use super::{AutoResumeOutcome, EdgeDaemon};
use crate::state::{ActiveStreamGuard, SandboxRecord};
use axum::http::header::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::rpc::{read_rpc_response, write_rpc_request};
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, BoxedAetherStream,
    HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS,
};

pub(in crate::service) const STREAM_RPC_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const RPC_GRACE_MARGIN_MS: u64 = 5_000;

impl EdgeDaemon {
    /// Acquire an active `Running` op (auto-resuming if `Paused`), send a typed
    /// `AetherRpcRequest`, and extract the expected `AetherRpcResponse` variant.
    pub(super) async fn run_running_aether_op<T, F>(
        &self,
        raw_id: &str,
        op_name: &str,
        rpc_timeout: Duration,
        request: AetherRpcRequest,
        extract: F,
    ) -> ApiResult<(T, AutoResumeOutcome)>
    where
        F: FnOnce(AetherRpcResponse) -> Result<T, AetherRpcResponse>,
    {
        let record = self.lookup_record(raw_id)?;
        let (_active, outcome) = self.acquire_running_op(&record).await?;
        let resp = self.send_aether_rpc(&record, request, rpc_timeout).await?;
        match extract(resp) {
            Ok(out) => Ok((out, outcome)),
            Err(other) => Err(ApiError::internal(format!(
                "unexpected aether response for {op_name}: {other:?}"
            ))
            .with_edge_id(&self.inner.config.edge_id)),
        }
    }

    /// Open a dedicated `Aether` stream for `TcpTunnel { port }` (`127.0.0.1:{port}` inside guest),
    /// transparently auto-resuming paused sandboxes before dialing.
    pub async fn open_tcp_tunnel(
        &self,
        raw_id: &str,
        port: u16,
    ) -> ApiResult<(BoxedAetherStream, Arc<SandboxRecord>, AutoResumeOutcome)> {
        let (stream, record, _guard, outcome) = self.open_tcp_tunnel_guarded(raw_id, port).await?;
        Ok((stream, record, outcome))
    }

    pub(super) async fn open_tcp_tunnel_guarded(
        &self,
        raw_id: &str,
        port: u16,
    ) -> ApiResult<(
        BoxedAetherStream,
        Arc<SandboxRecord>,
        ActiveStreamGuard,
        AutoResumeOutcome,
    )> {
        if port == 0 {
            return Err(
                ApiError::invalid_argument("port must be between 1 and 65535")
                    .with_edge_id(&self.inner.config.edge_id),
            );
        }
        let record = self.lookup_record(raw_id)?;
        let (_active, outcome) = self.acquire_running_op(&record).await?;
        let endpoint = record.aether_endpoint().ok_or_else(|| {
            ApiError::internal(format!(
                "missing aether_endpoint for sandbox '{}'",
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;

        let req_id = self.next_request_id();
        let exchange = tokio::time::timeout(STREAM_RPC_TIMEOUT, async {
            let mut stream = self
                .inner
                .runtime
                .connect_aether(&record.sandbox_id, &endpoint)
                .await?;
            write_rpc_request(&mut stream, req_id, AetherRpcRequest::TcpTunnel { port })
                .await
                .map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed writing TcpTunnel RPC for '{}': {e}",
                        record.sandbox_id
                    ))
                })?;
            let resp = read_rpc_response(&mut stream)
                .await
                .map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed reading TcpTunnel reply for '{}': {e}",
                        record.sandbox_id
                    ))
                })?
                .ok_or_else(|| {
                    ApiError::sandbox_failed(format!(
                        "unexpected EOF awaiting TcpTunnelReady for '{}'",
                        record.sandbox_id
                    ))
                })?;
            Ok::<_, ApiError>((stream, resp))
        })
        .await
        .map_err(|_| {
            ApiError::timeout(format!(
                "TcpTunnel({port}) timed out after {} ms on sandbox '{}'",
                STREAM_RPC_TIMEOUT.as_millis(),
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;

        let (stream, frame) = exchange.map_err(|e| self.tag_err(e))?;
        match frame.response {
            AetherRpcResponse::TcpTunnelReady => {
                let stream_guard = record.begin_active_stream();
                Ok((stream, record, stream_guard, outcome))
            }
            AetherRpcResponse::Error(err) => Err(self.tag_err(err)),
            other => Err(ApiError::internal(format!(
                "unexpected aether response for TcpTunnel: {other:?}"
            ))
            .with_edge_id(&self.inner.config.edge_id)),
        }
    }
}

pub(super) fn attach_auto_resume_headers(headers: &mut HeaderMap, outcome: AutoResumeOutcome) {
    headers.insert(
        HeaderName::from_static(HEADER_AUTO_RESUMED),
        HeaderValue::from_static(if outcome.auto_resumed {
            "true"
        } else {
            "false"
        }),
    );
    if let Ok(ms_val) = HeaderValue::from_str(&outcome.auto_resume_ms.to_string()) {
        headers.insert(HeaderName::from_static(HEADER_AUTO_RESUME_MS), ms_val);
    }
}
