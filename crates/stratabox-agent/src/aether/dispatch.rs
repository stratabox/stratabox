//! Multiplexed connection loop and `AetherRpcRequest` routing across `chronus` sessions.

mod stream_conn;

use super::AetherServer;
use crate::chronus::effective_replay_key;
use crate::fs_ops::{download_tar, handle_file_op};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, CloseSessionResponse, ErrorCode,
    StreamKillResponse, DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_SESSION_ID,
};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

impl AetherServer {
    /// Dispatch a single `AetherRpcRequest` across the session table.
    pub async fn dispatch_rpc(self: &Arc<Self>, req: AetherRpcRequest) -> AetherRpcResponse {
        self.dispatch_rpc_cancellable(req, None).await
    }

    async fn dispatch_rpc_cancellable(
        self: &Arc<Self>,
        req: AetherRpcRequest,
        conn_cancel: Option<CancellationToken>,
    ) -> AetherRpcResponse {
        match req {
            AetherRpcRequest::Ping => AetherRpcResponse::Pong {
                pid: std::process::id(),
                active_sessions: self.active_session_count(),
            },
            AetherRpcRequest::Exec(mut exec_req) => {
                if exec_req.session_id.is_empty() {
                    exec_req.session_id = DEFAULT_SESSION_ID.to_string();
                }
                if exec_req.timeout_ms == 0 {
                    exec_req.timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
                }
                let replay_key = effective_replay_key(&exec_req);
                if let Some(ref key) = replay_key {
                    if let Some(mut cached) = self.command_log.lock().get(key) {
                        cached.replayed_from_log = true;
                        return AetherRpcResponse::Exec(cached);
                    }
                }
                let sid = exec_req.session_id.clone();
                let timeout_ms = exec_req.timeout_ms;
                let rpc_ceiling = Duration::from_millis(timeout_ms.saturating_add(2_000));
                let handle = match self.get_or_spawn_session(&sid).await {
                    Ok(h) => h,
                    Err(e) => return AetherRpcResponse::Error(e),
                };

                // Serialize `Exec` dispatch per session so client-EOF cancellation only cancels
                // the command owned by the disconnected connection.
                let _exec_guard = match conn_cancel.as_ref() {
                    Some(tok) => {
                        tokio::select! {
                            biased;
                            _ = tok.cancelled() => {
                                return AetherRpcResponse::Error(ApiError::timeout(
                                    "command cancelled due to client disconnect",
                                ));
                            }
                            guard = handle.exec_lock.lock() => guard,
                        }
                    }
                    None => handle.exec_lock.lock().await,
                };

                if let Some(ref key) = replay_key {
                    if let Some(mut cached) = self.command_log.lock().get(key) {
                        cached.replayed_from_log = true;
                        return AetherRpcResponse::Exec(cached);
                    }
                }

                let (req_id, mut rx) = match handle
                    .send_rpc_start(AetherRpcRequest::Exec(exec_req))
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => return AetherRpcResponse::Error(e),
                };

                enum ExecWait {
                    Reply(Result<ApiResult<AetherRpcResponse>, oneshot::error::RecvError>),
                    TimedOut,
                    ClientDisconnected,
                }

                let sleep_ceiling = tokio::time::sleep(rpc_ceiling);
                tokio::pin!(sleep_ceiling);

                let outcome = match conn_cancel.as_ref() {
                    Some(tok) => {
                        tokio::select! {
                            res = &mut rx => ExecWait::Reply(res),
                            _ = &mut sleep_ceiling => ExecWait::TimedOut,
                            _ = tok.cancelled() => ExecWait::ClientDisconnected,
                        }
                    }
                    None => {
                        tokio::select! {
                            res = &mut rx => ExecWait::Reply(res),
                            _ = &mut sleep_ceiling => ExecWait::TimedOut,
                        }
                    }
                };

                match outcome {
                    ExecWait::Reply(Ok(Ok(AetherRpcResponse::Exec(resp)))) => {
                        if let Some(key) = replay_key {
                            if !resp.replayed_from_log {
                                self.command_log.lock().insert(key, resp.clone());
                            }
                        }
                        AetherRpcResponse::Exec(resp)
                    }
                    ExecWait::Reply(Ok(Ok(other))) => other,
                    ExecWait::Reply(Ok(Err(e))) => AetherRpcResponse::Error(e),
                    ExecWait::Reply(Err(_)) => AetherRpcResponse::Error(ApiError::sandbox_failed(
                        format!("chronus session '{sid}' closed before replying"),
                    )),
                    ExecWait::TimedOut => {
                        handle.pending.remove(&req_id);
                        if let Some((_, dead)) = self.sessions.remove(&sid) {
                            dead.close_and_kill().await;
                        }
                        AetherRpcResponse::Error(ApiError::timeout(format!(
                            "command timed out after {timeout_ms}ms"
                        )))
                    }
                    ExecWait::ClientDisconnected => {
                        // Signal `chronus` to kill `-cmd_pgid` and wait briefly for confirmation
                        // so `exec_serial_lock` releases cleanly before unlocking `exec_lock`.
                        handle.cancel_current_exec();
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        let mut aborted_cleanly = false;
                        loop {
                            let now = tokio::time::Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let step = (deadline - now).min(Duration::from_millis(100));
                            match tokio::time::timeout(step, &mut rx).await {
                                Ok(_) => {
                                    aborted_cleanly = true;
                                    break;
                                }
                                Err(_) => {
                                    handle.cancel_current_exec();
                                }
                            }
                        }
                        handle.pending.remove(&req_id);
                        if !aborted_cleanly {
                            if let Some((_, dead)) = self.sessions.remove(&sid) {
                                dead.close_and_kill().await;
                            }
                        }
                        AetherRpcResponse::Error(ApiError::timeout(
                            "command cancelled due to client disconnect",
                        ))
                    }
                }
            }
            AetherRpcRequest::StreamStart(mut start_req) => {
                if start_req.session_id.is_empty() {
                    start_req.session_id = DEFAULT_SESSION_ID.to_string();
                }
                let sid = start_req.session_id.clone();
                let handle = match self.get_or_spawn_session(&sid).await {
                    Ok(h) => h,
                    Err(e) => return AetherRpcResponse::Error(e),
                };
                match handle
                    .send_rpc(AetherRpcRequest::StreamStart(start_req))
                    .await
                {
                    Ok(AetherRpcResponse::StreamStart(resp)) => {
                        self.stream_owners.insert(resp.stream_id.clone(), sid);
                        AetherRpcResponse::StreamStart(resp)
                    }
                    Ok(other) => other,
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::StreamInput(in_req) => {
                let stream_id = in_req.stream_id.clone();
                let Some(sid) = self
                    .stream_owners
                    .get(&stream_id)
                    .map(|v| v.value().clone())
                else {
                    return AetherRpcResponse::Error(ApiError::not_found(format!(
                        "stream '{stream_id}' not found"
                    )));
                };
                let Some(handle) = self
                    .sessions
                    .get(&sid)
                    .map(|h| Arc::clone(h.value()))
                    .filter(|h| h.is_alive())
                else {
                    self.stream_owners.remove(&stream_id);
                    return AetherRpcResponse::Error(ApiError::not_found(format!(
                        "owning session '{sid}' for stream '{stream_id}' is closed"
                    )));
                };
                match handle.send_rpc(AetherRpcRequest::StreamInput(in_req)).await {
                    Ok(AetherRpcResponse::Error(err)) => {
                        if err.code == ErrorCode::NotFound {
                            self.stream_owners.remove(&stream_id);
                        }
                        AetherRpcResponse::Error(err)
                    }
                    Ok(resp) => resp,
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::StreamKill(kill_req) => {
                let stream_id = kill_req.stream_id.clone();
                let Some(sid) = self
                    .stream_owners
                    .get(&stream_id)
                    .map(|v| v.value().clone())
                else {
                    return AetherRpcResponse::StreamKill(StreamKillResponse {
                        stream_id,
                        killed: false,
                    });
                };
                let Some(handle) = self
                    .sessions
                    .get(&sid)
                    .map(|h| Arc::clone(h.value()))
                    .filter(|h| h.is_alive())
                else {
                    self.stream_owners.remove(&stream_id);
                    return AetherRpcResponse::StreamKill(StreamKillResponse {
                        stream_id,
                        killed: false,
                    });
                };
                match handle.send_rpc(AetherRpcRequest::StreamKill(kill_req)).await {
                    Ok(AetherRpcResponse::StreamKill(resp)) => {
                        // Retain route briefly so an immediate trailing `StreamPoll` can observe
                        // `done == true` and buffered output before eviction.
                        let weak_owners = Arc::downgrade(&self.stream_owners);
                        let evict_id = stream_id;
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            if let Some(map) = weak_owners.upgrade() {
                                map.remove(&evict_id);
                            }
                        });
                        AetherRpcResponse::StreamKill(resp)
                    }
                    Ok(AetherRpcResponse::Error(err)) if err.code == ErrorCode::NotFound => {
                        self.stream_owners.remove(&stream_id);
                        AetherRpcResponse::StreamKill(StreamKillResponse {
                            stream_id,
                            killed: false,
                        })
                    }
                    Ok(other) => other,
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::StreamPoll(poll_req) => {
                let stream_id = poll_req.stream_id.clone();
                let Some(sid) = self
                    .stream_owners
                    .get(&stream_id)
                    .map(|v| v.value().clone())
                else {
                    return AetherRpcResponse::Error(ApiError::not_found(format!(
                        "stream '{stream_id}' not found"
                    )));
                };
                let Some(handle) = self
                    .sessions
                    .get(&sid)
                    .map(|h| Arc::clone(h.value()))
                    .filter(|h| h.is_alive())
                else {
                    self.stream_owners.remove(&stream_id);
                    return AetherRpcResponse::Error(ApiError::not_found(format!(
                        "owning session '{sid}' for stream '{stream_id}' is closed"
                    )));
                };
                match handle.send_rpc(AetherRpcRequest::StreamPoll(poll_req)).await {
                    Ok(AetherRpcResponse::StreamPoll(resp)) => {
                        if resp.done {
                            self.stream_owners.remove(&stream_id);
                        }
                        AetherRpcResponse::StreamPoll(resp)
                    }
                    Ok(AetherRpcResponse::Error(err)) => {
                        if err.code == ErrorCode::NotFound {
                            self.stream_owners.remove(&stream_id);
                        }
                        AetherRpcResponse::Error(err)
                    }
                    Ok(other) => other,
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::FileOp { session_id, req } => {
                if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
                    let handle = match self.get_or_spawn_session(&sid).await {
                        Ok(h) => h,
                        Err(e) => return AetherRpcResponse::Error(e),
                    };
                    return match handle
                        .send_rpc(AetherRpcRequest::FileOp {
                            session_id: Some(sid),
                            req,
                        })
                        .await
                    {
                        Ok(resp) => resp,
                        Err(e) => AetherRpcResponse::Error(e),
                    };
                }
                if let Some(handle) = self
                    .sessions
                    .get(DEFAULT_SESSION_ID)
                    .map(|h| Arc::clone(h.value()))
                    .filter(|h| h.is_alive())
                {
                    if let Ok(resp) = handle
                        .send_rpc(AetherRpcRequest::FileOp {
                            session_id: None,
                            req: req.clone(),
                        })
                        .await
                    {
                        return resp;
                    }
                }
                let base_cwd = self
                    .config
                    .default_cwd
                    .clone()
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| PathBuf::from("/"));
                match handle_file_op(req, &base_cwd).await {
                    Ok(resp) => AetherRpcResponse::FileOp(resp),
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::DownloadTar { source_dir } => {
                if let Some(handle) = self
                    .sessions
                    .get(DEFAULT_SESSION_ID)
                    .map(|h| Arc::clone(h.value()))
                    .filter(|h| h.is_alive())
                {
                    if let Ok(resp) = handle
                        .send_rpc(AetherRpcRequest::DownloadTar {
                            source_dir: source_dir.clone(),
                        })
                        .await
                    {
                        return resp;
                    }
                }
                let base_cwd = self
                    .config
                    .default_cwd
                    .clone()
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| PathBuf::from("/"));
                match download_tar(&source_dir, &base_cwd).await {
                    Ok(resp) => AetherRpcResponse::DownloadTar {
                        tar_b64: resp.tar_b64,
                        file_count: resp.file_count,
                        total_bytes: resp.total_bytes,
                    },
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::HttpProxy { session_id, req } => {
                if let Some(sid) = session_id.filter(|s| !s.is_empty()) {
                    let handle = match self.get_or_spawn_session(&sid).await {
                        Ok(h) => h,
                        Err(e) => return AetherRpcResponse::Error(e),
                    };
                    return match handle
                        .send_rpc(AetherRpcRequest::HttpProxy {
                            session_id: Some(sid),
                            req,
                        })
                        .await
                    {
                        Ok(resp) => resp,
                        Err(e) => AetherRpcResponse::Error(e),
                    };
                }
                match self.http_proxy.execute(req).await {
                    Ok(resp) => AetherRpcResponse::HttpProxy(resp),
                    Err(e) => AetherRpcResponse::Error(e),
                }
            }
            AetherRpcRequest::PtySessionStart(_)
            | AetherRpcRequest::TcpTunnel { .. }
            | AetherRpcRequest::FileReadRaw { .. }
            | AetherRpcRequest::FileWriteRaw { .. }
            | AetherRpcRequest::BatchWriteTarRaw { .. }
            | AetherRpcRequest::DownloadTarRaw { .. } => {
                AetherRpcResponse::Error(ApiError::invalid_argument(
                    "streaming PTY, TCP tunnel, and raw binary trailer RPCs must be invoked over an Aether stream",
                ))
            }
            AetherRpcRequest::RebindSandboxContext {
                guest_ipv4_cidr,
                gateway_ipv4,
                resolv_conf,
                env_overrides,
            } => {
                if let Err(err) = super::rebind::apply_sandbox_rebind(
                    guest_ipv4_cidr.as_deref(),
                    gateway_ipv4.as_deref(),
                    resolv_conf.as_deref(),
                ) {
                    return AetherRpcResponse::Error(err);
                }
                if !env_overrides.is_empty() {
                    {
                        let mut guard = self.env_overrides.write();
                        for (k, v) in &env_overrides {
                            guard.insert(k.clone(), v.clone());
                        }
                    }
                    let live_handles: Vec<Arc<super::ChronusSessionHandle>> = self
                        .sessions
                        .iter()
                        .filter(|e| e.value().is_alive())
                        .map(|e| Arc::clone(e.value()))
                        .collect();
                    for handle in live_handles {
                        let _ = handle
                            .send_rpc(AetherRpcRequest::RebindSandboxContext {
                                guest_ipv4_cidr: None,
                                gateway_ipv4: None,
                                resolv_conf: None,
                                env_overrides: env_overrides.clone(),
                            })
                            .await;
                    }
                }
                AetherRpcResponse::SandboxContextRebound
            }
            AetherRpcRequest::CloseSession { session_id } => {
                let target_sid = if session_id.is_empty() {
                    DEFAULT_SESSION_ID.to_string()
                } else {
                    session_id
                };
                self.stream_owners.retain(|_, owner| owner != &target_sid);
                if let Some((_, handle)) = self.sessions.remove(&target_sid) {
                    let killed = handle.close_and_kill().await;
                    AetherRpcResponse::CloseSession(CloseSessionResponse {
                        session_id: target_sid,
                        closed: true,
                        killed_processes: killed,
                    })
                } else {
                    AetherRpcResponse::CloseSession(CloseSessionResponse {
                        session_id: target_sid,
                        closed: false,
                        killed_processes: 0,
                    })
                }
            }
            AetherRpcRequest::Shutdown => {
                self.close_all_sessions().await;
                self.command_log.lock().clear();
                AetherRpcResponse::ShutdownAck
            }
        }
    }
}
