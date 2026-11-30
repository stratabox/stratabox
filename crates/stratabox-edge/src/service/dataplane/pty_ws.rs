//! Interactive PTY WebSocket upgrade (`GET /v1/edge/sandboxes/{id}/pty`) and bidirectional
//! Aether `PtyFrame` bridge.

use super::{attach_auto_resume_headers, STREAM_RPC_TIMEOUT};
use crate::router::EdgeQuery;
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use crate::state::{ActiveStreamGuard, SandboxRecord};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::response::Response;
use futures::{SinkExt, StreamExt};
use std::sync::Arc;
use stratabox_proto::rpc::{read_pty_frame, read_rpc_response, write_pty_frame, write_rpc_request};
use stratabox_proto::ws::MAX_WS_FRAME_BYTES;
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, BoxedAetherStream, PtyFrame,
    PtySessionStartRequest, PtyStreamQuery, PtyWsClientControl, PtyWsServerControl,
};
use tokio::sync::mpsc;

impl EdgeDaemon {
    /// Open a dedicated `Aether` stream for `PtySessionStart`, transparently auto-resuming
    /// paused sandboxes before initiating the session.
    pub async fn open_pty_stream(
        &self,
        raw_id: &str,
        req: PtySessionStartRequest,
    ) -> ApiResult<(
        BoxedAetherStream,
        Arc<SandboxRecord>,
        u32,
        AutoResumeOutcome,
    )> {
        let (stream, record, pid, _guard, outcome) =
            self.open_pty_stream_guarded(raw_id, req).await?;
        Ok((stream, record, pid, outcome))
    }

    pub(super) async fn open_pty_stream_guarded(
        &self,
        raw_id: &str,
        req: PtySessionStartRequest,
    ) -> ApiResult<(
        BoxedAetherStream,
        Arc<SandboxRecord>,
        u32,
        ActiveStreamGuard,
        AutoResumeOutcome,
    )> {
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
            write_rpc_request(&mut stream, req_id, AetherRpcRequest::PtySessionStart(req))
                .await
                .map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed writing PtySessionStart RPC for '{}': {e}",
                        record.sandbox_id
                    ))
                })?;
            let resp = read_rpc_response(&mut stream)
                .await
                .map_err(|e| {
                    ApiError::sandbox_failed(format!(
                        "failed reading PtySessionStart reply for '{}': {e}",
                        record.sandbox_id
                    ))
                })?
                .ok_or_else(|| {
                    ApiError::sandbox_failed(format!(
                        "unexpected EOF awaiting PtySessionStarted for '{}'",
                        record.sandbox_id
                    ))
                })?;
            Ok::<_, ApiError>((stream, resp))
        })
        .await
        .map_err(|_| {
            ApiError::timeout(format!(
                "PtySessionStart timed out after {} ms on sandbox '{}'",
                STREAM_RPC_TIMEOUT.as_millis(),
                record.sandbox_id
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;

        let (stream, frame) = exchange.map_err(|e| self.tag_err(e))?;
        match frame.response {
            AetherRpcResponse::PtySessionStarted { pid } => {
                let stream_guard = record.begin_active_stream();
                Ok((stream, record, pid, stream_guard, outcome))
            }
            AetherRpcResponse::Error(err) => Err(self.tag_err(err)),
            other => Err(ApiError::internal(format!(
                "unexpected aether response for PtySessionStart: {other:?}"
            ))
            .with_edge_id(&self.inner.config.edge_id)),
        }
    }
}

/// Axum handler for `GET /v1/edge/sandboxes/{id}/pty` (`EDGE_SANDBOX_PTY_WS`).
pub(crate) async fn handle_pty_ws(
    State(edge): State<EdgeDaemon>,
    Path(id): Path<String>,
    EdgeQuery(query): EdgeQuery<PtyStreamQuery>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let (aether_stream, record, _pid, stream_guard, outcome) = edge
        .open_pty_stream_guarded(&id, query.into_start_request())
        .await?;
    let mut resp = ws
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .max_message_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| {
            bridge_edge_pty_ws(socket, aether_stream, record, stream_guard)
        });
    attach_auto_resume_headers(resp.headers_mut(), outcome);
    Ok(resp)
}

async fn bridge_edge_pty_ws(
    socket: WebSocket,
    aether_stream: BoxedAetherStream,
    record: Arc<SandboxRecord>,
    _stream_guard: ActiveStreamGuard,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (mut aether_rx, mut aether_tx) = tokio::io::split(aether_stream);

    let (pty_tx, mut pty_rx) = mpsc::channel(64);
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_pty_frame(&mut aether_rx).await;
            let is_end = matches!(res, Ok(None) | Err(_));
            if pty_tx.send(res).await.is_err() || is_end {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            ws_item = ws_rx.next() => {
                match ws_item {
                    Some(Ok(Message::Binary(bytes))) => {
                        record.touch_active();
                        if write_pty_frame(&mut aether_tx, &PtyFrame::Data(bytes.to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        record.touch_active();
                        if let Ok(ctrl) = serde_json::from_str::<PtyWsClientControl>(text.as_str()) {
                            let frame = match ctrl {
                                PtyWsClientControl::Resize { cols, rows } => {
                                    PtyFrame::Resize { cols, rows }
                                }
                                PtyWsClientControl::Signal { signal } => PtyFrame::Signal(signal),
                                PtyWsClientControl::Eof => PtyFrame::Eof,
                            };
                            if write_pty_frame(&mut aether_tx, &frame).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
            pty_item = pty_rx.recv() => {
                match pty_item {
                    Some(Ok(Some(PtyFrame::Data(bytes)))) => {
                        record.touch_active();
                        if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Some(PtyFrame::Exit(exit_code)))) => {
                        record.touch_active();
                        let exit_json = serde_json::to_string(&PtyWsServerControl::Exit { exit_code })
                            .unwrap_or_else(|_| format!("{{\"type\":\"exit\",\"exit_code\":{exit_code}}}"));
                        let _ = ws_tx.send(Message::Text(exit_json.into())).await;
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                    Some(Ok(Some(_))) => {}
                    Some(Ok(None)) | Some(Err(_)) | None => {
                        let _ = ws_tx.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
        }
    }
    reader_task.abort();
    let _ = ws_tx.close().await;
}
