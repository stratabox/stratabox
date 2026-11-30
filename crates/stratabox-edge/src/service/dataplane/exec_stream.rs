//! Command execution (`exec`), interactive stream sessions (`stream_*`), `http_proxy`,
//! `close_session`, `update_network_rules`, and stateless `FnCall` invocation.

use super::{RPC_GRACE_MARGIN_MS, STREAM_RPC_TIMEOUT};
use crate::command_log::CommandLog;
use crate::service::{AutoResumeOutcome, EdgeDaemon};
use crate::state::SandboxRecord;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ApiError, ApiResult, CloseSessionResponse, ExecRequest,
    ExecResponse, FnCallInvokeRequest, FnCallInvokeResponse, HttpProxyRequest, HttpProxyResponse,
    StreamInputRequest, StreamInputResponse, StreamKillRequest, StreamKillResponse,
    StreamPollRequest, StreamPollResponse, StreamStartRequest, StreamStartResponse,
    UpdateNetworkRulesRequest, UpdateNetworkRulesResponse, DEFAULT_EXEC_TIMEOUT_MS,
    DEFAULT_HTTP_PROXY_TIMEOUT_MS,
};

impl EdgeDaemon {
    pub async fn exec(&self, raw_id: &str, mut req: ExecRequest) -> ApiResult<ExecResponse> {
        let record = self.lookup_record(raw_id)?;
        let (_active, outcome) = self.acquire_running_op(&record).await?;

        if req.timeout_ms == 0 {
            req.timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
        }
        let rpc_timeout = Duration::from_millis(req.timeout_ms.saturating_add(RPC_GRACE_MARGIN_MS));

        if let Some(replay_key) = CommandLog::key_for(&req) {
            if let Some(mut replayed) = record.command_log.get_replayed(&replay_key) {
                replayed.auto_resumed = outcome.auto_resumed;
                replayed.auto_resume_ms = outcome.auto_resume_ms;
                return Ok(replayed);
            }
            let key_mutex = record.command_log.key_lock(&replay_key);
            let _key_guard = key_mutex.lock().await;
            if let Some(mut replayed) = record.command_log.get_replayed(&replay_key) {
                replayed.auto_resumed = outcome.auto_resumed;
                replayed.auto_resume_ms = outcome.auto_resume_ms;
                return Ok(replayed);
            }

            let mut resp = self
                .dispatch_exec_rpc(&record, req.clone(), rpc_timeout)
                .await?;
            record.command_log.record(replay_key, &req, &resp);
            resp.auto_resumed = outcome.auto_resumed;
            resp.auto_resume_ms = outcome.auto_resume_ms;
            return Ok(resp);
        }

        let mut resp = self.dispatch_exec_rpc(&record, req, rpc_timeout).await?;
        resp.auto_resumed = outcome.auto_resumed;
        resp.auto_resume_ms = outcome.auto_resume_ms;
        Ok(resp)
    }

    async fn dispatch_exec_rpc(
        &self,
        record: &Arc<SandboxRecord>,
        req: ExecRequest,
        rpc_timeout: Duration,
    ) -> ApiResult<ExecResponse> {
        match self
            .send_aether_rpc(record, AetherRpcRequest::Exec(req), rpc_timeout)
            .await?
        {
            AetherRpcResponse::Exec(mut out) => {
                out.replayed_from_log = false;
                out.auto_resumed = false;
                out.auto_resume_ms = 0;
                Ok(out)
            }
            other => Err(ApiError::internal(format!(
                "unexpected aether response for Exec: {other:?}"
            ))
            .with_edge_id(&self.inner.config.edge_id)),
        }
    }

    pub async fn stream_start(
        &self,
        raw_id: &str,
        req: StreamStartRequest,
    ) -> ApiResult<StreamStartResponse> {
        self.stream_start_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn stream_start_with_outcome(
        &self,
        raw_id: &str,
        req: StreamStartRequest,
    ) -> ApiResult<(StreamStartResponse, AutoResumeOutcome)> {
        self.run_running_aether_op(
            raw_id,
            "StreamStart",
            STREAM_RPC_TIMEOUT,
            AetherRpcRequest::StreamStart(req),
            |r| match r {
                AetherRpcResponse::StreamStart(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn stream_input(
        &self,
        raw_id: &str,
        req: StreamInputRequest,
    ) -> ApiResult<StreamInputResponse> {
        self.stream_input_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn stream_input_with_outcome(
        &self,
        raw_id: &str,
        req: StreamInputRequest,
    ) -> ApiResult<(StreamInputResponse, AutoResumeOutcome)> {
        self.run_running_aether_op(
            raw_id,
            "StreamInput",
            STREAM_RPC_TIMEOUT,
            AetherRpcRequest::StreamInput(req),
            |r| match r {
                AetherRpcResponse::StreamInput(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn stream_poll(
        &self,
        raw_id: &str,
        req: StreamPollRequest,
    ) -> ApiResult<StreamPollResponse> {
        self.stream_poll_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn stream_poll_with_outcome(
        &self,
        raw_id: &str,
        req: StreamPollRequest,
    ) -> ApiResult<(StreamPollResponse, AutoResumeOutcome)> {
        let poll_timeout = Duration::from_millis(
            req.wait_ms
                .unwrap_or(5_000)
                .saturating_add(STREAM_RPC_TIMEOUT.as_millis() as u64),
        );
        self.run_running_aether_op(
            raw_id,
            "StreamPoll",
            poll_timeout,
            AetherRpcRequest::StreamPoll(req),
            |r| match r {
                AetherRpcResponse::StreamPoll(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn stream_kill(
        &self,
        raw_id: &str,
        req: StreamKillRequest,
    ) -> ApiResult<StreamKillResponse> {
        self.stream_kill_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn stream_kill_with_outcome(
        &self,
        raw_id: &str,
        req: StreamKillRequest,
    ) -> ApiResult<(StreamKillResponse, AutoResumeOutcome)> {
        self.run_running_aether_op(
            raw_id,
            "StreamKill",
            STREAM_RPC_TIMEOUT,
            AetherRpcRequest::StreamKill(req),
            |r| match r {
                AetherRpcResponse::StreamKill(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn http_proxy(
        &self,
        raw_id: &str,
        req: HttpProxyRequest,
    ) -> ApiResult<HttpProxyResponse> {
        self.http_proxy_with_outcome(raw_id, req)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn http_proxy_with_outcome(
        &self,
        raw_id: &str,
        mut req: HttpProxyRequest,
    ) -> ApiResult<(HttpProxyResponse, AutoResumeOutcome)> {
        if req.timeout_ms == 0 {
            req.timeout_ms = DEFAULT_HTTP_PROXY_TIMEOUT_MS;
        }
        let rpc_timeout = Duration::from_millis(req.timeout_ms.saturating_add(RPC_GRACE_MARGIN_MS));
        self.run_running_aether_op(
            raw_id,
            "HttpProxy",
            rpc_timeout,
            AetherRpcRequest::HttpProxy {
                session_id: None,
                req,
            },
            |r| match r {
                AetherRpcResponse::HttpProxy(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn close_session(
        &self,
        raw_id: &str,
        session_id: String,
    ) -> ApiResult<CloseSessionResponse> {
        self.close_session_with_outcome(raw_id, session_id)
            .await
            .map(|(resp, _)| resp)
    }

    pub(crate) async fn close_session_with_outcome(
        &self,
        raw_id: &str,
        session_id: String,
    ) -> ApiResult<(CloseSessionResponse, AutoResumeOutcome)> {
        self.run_running_aether_op(
            raw_id,
            "CloseSession",
            STREAM_RPC_TIMEOUT,
            AetherRpcRequest::CloseSession { session_id },
            |r| match r {
                AetherRpcResponse::CloseSession(resp) => Ok(resp),
                other => Err(other),
            },
        )
        .await
    }

    pub async fn update_network_rules(
        &self,
        raw_id: &str,
        req: UpdateNetworkRulesRequest,
    ) -> ApiResult<UpdateNetworkRulesResponse> {
        let record = self.lookup_record(raw_id)?;
        let (_active, _state) = self.acquire_running_or_paused_op(&record).await?;

        self.inner
            .runtime
            .update_network_rules(
                &record.sandbox_id,
                &req.network_rules,
                &req.custom_network_allowlist,
            )
            .await
            .map_err(|e| self.tag_err(e))?;

        record.update_network_policy(
            req.network_rules.clone(),
            req.custom_network_allowlist.clone(),
        );

        Ok(UpdateNetworkRulesResponse {
            sandbox_id: record.sandbox_id.clone(),
            network_rules: req.network_rules,
            custom_network_allowlist: req.custom_network_allowlist,
        })
    }

    /// Stateless `FnCall` fast path bypassing `aether` and `chronus`.
    pub async fn invoke_fncall(&self, req: FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
        let _guard = self.inner.admission.try_admit_fncall(&req)?;
        let res = self
            .inner
            .runtime
            .invoke_fncall(&req)
            .await
            .map_err(|e| self.tag_err(e));
        self.inner
            .total_fncall_invocations
            .fetch_add(1, Ordering::Relaxed);
        let mut resp = res?;
        if resp.warm_hit {
            self.inner
                .total_fncall_warm_hits
                .fetch_add(1, Ordering::Relaxed);
        }
        resp.edge_id = self.inner.config.edge_id.clone();
        Ok(resp)
    }
}
