//! Upstream edge proxying, bounded-concurrency fleet fanout, placement retry, and IAM helpers.

mod authz;
mod raw_stream;

use super::ApiServer;
use crate::util::{
    decode_upstream_response, extract_bearer_token, map_edge_transport_error,
    maybe_extract_bearer_token,
};
use axum::body::Bytes;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::Json;
use futures::stream::{self, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::time::Duration;
use stratabox_proto::constants::{
    HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS, HEADER_PLACEMENT_RETRIES,
};
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::iam::{IamAuthorizeRequest, IamAuthorizeResponse, Permission};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, PlacementSelectRequest, PlacementSelectResponse};
use stratabox_proto::routes;

const MAX_FANOUT_CONCURRENCY: usize = 64;
const DEFAULT_FANOUT_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn extract_forwarded_edge_headers(upstream: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in [HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS] {
        if let Some(val) = upstream.get(name) {
            if let Ok(hv) = HeaderValue::from_bytes(val.as_bytes()) {
                out.insert(HeaderName::from_static(name), hv);
            }
        }
    }
    out
}

pub(super) fn placement_retry_headers(placement_retries: u32) -> HeaderMap {
    let mut out = HeaderMap::new();
    if let Ok(hv) = HeaderValue::from_str(&placement_retries.to_string()) {
        out.insert(HeaderName::from_static(HEADER_PLACEMENT_RETRIES), hv);
    }
    out
}

/// Parameters for [`ApiServer::execute_with_placement_retry`].
pub(super) struct PlacementRetrySpec {
    pub backend: BackendKind,
    pub hardware_tags: Vec<String>,
    pub required_layers: Vec<String>,
    pub required_snapshot_id: Option<String>,
    pub memory_limit_mb: u64,
    pub cpu_cores_limit: u32,
    pub project_id: String,
    pub op_label: &'static str,
}

impl ApiServer {
    /// Per-edge timeout applied to cluster-wide metadata fanouts so a single stalled edge
    /// cannot block cluster queries for the full `upstream_timeout`.
    pub(super) fn fanout_timeout(&self) -> Duration {
        DEFAULT_FANOUT_TIMEOUT.min(self.config.upstream_timeout)
    }

    /// Fan out an async probe across all healthy edges in the fleet snapshot with bounded
    /// concurrency (`MAX_FANOUT_CONCURRENCY`).
    pub(super) async fn fanout_healthy_edges<T, F, Fut>(&self, probe: F) -> ApiResult<Vec<T>>
    where
        F: FnMut((String, String)) -> Fut,
        Fut: Future<Output = Option<T>>,
    {
        let fleet = self.watcher.fleet_snapshot().await?;
        let healthy_edges: Vec<(String, String)> = fleet
            .edges
            .into_iter()
            .filter(|e| e.healthy && !e.endpoint.is_empty())
            .map(|e| (e.edge_id, e.endpoint))
            .collect();

        let results: Vec<Option<T>> = stream::iter(healthy_edges)
            .map(probe)
            .buffer_unordered(MAX_FANOUT_CONCURRENCY)
            .collect()
            .await;

        Ok(results.into_iter().flatten().collect())
    }

    /// Shared `PlacementEngine::select` + `503 RESOURCE_EXHAUSTED` retry loop used by
    /// `POST /v1/sandboxes` and `POST /v1/fncall/invoke`.
    pub(super) async fn execute_with_placement_retry<T, F, Fut>(
        &self,
        spec: PlacementRetrySpec,
        mut attempt_fn: F,
    ) -> ApiResult<(PlacementSelectResponse, T, u32)>
    where
        F: FnMut(PlacementSelectResponse) -> Fut,
        Fut: Future<Output = ApiResult<T>>,
    {
        let mut exclude_edges: Vec<String> = Vec::new();
        let mut last_retryable_err: Option<ApiError> = None;
        let mut placement_retries: u32 = 0;

        for attempt in 0..=self.config.max_placement_retries {
            let select_req = PlacementSelectRequest {
                backend: spec.backend,
                hardware_tags: spec.hardware_tags.clone(),
                required_layers: spec.required_layers.clone(),
                required_snapshot_id: spec.required_snapshot_id.clone(),
                memory_limit_mb: spec.memory_limit_mb,
                cpu_cores_limit: spec.cpu_cores_limit,
                exclude_edges: exclude_edges.clone(),
                ..Default::default()
            };

            let selected = match self.placement.select(&select_req).await {
                Ok(s) => {
                    if s.is_cloud && self.placement.is_remote() {
                        self.metrics.record_cloud_burst_selection();
                    }
                    s
                }
                Err(place_err) => {
                    if last_retryable_err.is_some() {
                        self.metrics.record_placement_failure("retries_exhausted");
                    } else if self.placement.is_remote() {
                        let reason = if place_err.code == ErrorCode::ResourceExhausted {
                            "no_candidate"
                        } else {
                            "placement_error"
                        };
                        self.metrics.record_placement_failure(reason);
                    }
                    let final_err = last_retryable_err.unwrap_or(place_err);
                    tracing::error!(
                        project_id = %spec.project_id,
                        backend = %spec.backend,
                        placement_retries,
                        op = spec.op_label,
                        status = final_err.code.http_status_u16(),
                        error = %final_err.message,
                        "placement failed"
                    );
                    return Err(final_err);
                }
            };

            match attempt_fn(selected.clone()).await {
                Ok(out) => return Ok((selected, out, placement_retries)),
                Err(edge_err) => {
                    if edge_err.is_placement_retryable()
                        && attempt < self.config.max_placement_retries
                    {
                        placement_retries = placement_retries.saturating_add(1);
                        self.metrics.record_placement_retry();
                        tracing::warn!(
                            edge_id = %selected.edge_id,
                            project_id = %spec.project_id,
                            backend = %spec.backend,
                            op = spec.op_label,
                            attempt = attempt + 1,
                            max_retries = self.config.max_placement_retries,
                            status = edge_err.code.http_status_u16(),
                            error = %edge_err.message,
                            "edge returned retryable 503; excluding edge and retrying"
                        );
                        if !exclude_edges.contains(&selected.edge_id) {
                            exclude_edges.push(selected.edge_id);
                        }
                        last_retryable_err = Some(edge_err);
                        continue;
                    }
                    let failure_reason = if edge_err.is_placement_retryable() {
                        "retries_exhausted"
                    } else {
                        "edge_rejected"
                    };
                    self.metrics.record_placement_failure(failure_reason);
                    tracing::error!(
                        edge_id = %selected.edge_id,
                        project_id = %spec.project_id,
                        backend = %spec.backend,
                        op = spec.op_label,
                        placement_retries,
                        reason = failure_reason,
                        status = edge_err.code.http_status_u16(),
                        error = %edge_err.message,
                        "edge rejected placement request"
                    );
                    return Err(edge_err);
                }
            }
        }

        self.metrics.record_placement_failure("retries_exhausted");
        Err(last_retryable_err
            .unwrap_or_else(|| ApiError::resource_exhausted("placement retries exhausted")))
    }

    /// Extract required Bearer token, recording low-cardinality IAM auth failures without
    /// logging raw token bytes.
    pub(super) fn extract_bearer_or_record(&self, headers: &HeaderMap) -> ApiResult<String> {
        match extract_bearer_token(headers) {
            Ok(tok) => Ok(tok),
            Err(err) => {
                let reason = if headers.get(header::AUTHORIZATION).is_none() {
                    "missing_header"
                } else {
                    "malformed_header"
                };
                self.metrics.record_iam_auth_failure(reason);
                tracing::warn!(
                    reason = reason,
                    status = 401u16,
                    "rejected HTTP request: missing or malformed Authorization header"
                );
                Err(err)
            }
        }
    }

    /// Extract optional Bearer token, recording malformed-header failures without logging header bytes.
    pub(super) fn maybe_extract_bearer_or_record(
        &self,
        headers: &HeaderMap,
    ) -> ApiResult<Option<String>> {
        match maybe_extract_bearer_token(headers) {
            Ok(opt) => Ok(opt),
            Err(err) => {
                self.metrics.record_iam_auth_failure("malformed_header");
                tracing::warn!(
                    reason = "malformed_header",
                    status = 401u16,
                    "rejected HTTP request: malformed optional Authorization header"
                );
                Err(err)
            }
        }
    }

    /// Mirror auth and quota rejections into local `ControlMetrics` when calling a remote
    /// `IamService` over HTTP (in-process `IamService` records them directly).
    pub(super) fn observe_iam_error(&self, err: &ApiError) {
        if !self.iam.is_remote() {
            return;
        }
        match err.code {
            ErrorCode::Unauthorized => self.metrics.record_iam_auth_failure("unauthorized"),
            ErrorCode::Forbidden => self.metrics.record_iam_auth_failure("forbidden"),
            ErrorCode::QuotaExceeded => self.metrics.record_iam_quota_exceeded(),
            _ => {}
        }
    }

    /// Authorize and reserve quota in `IAM`. On `429 QUOTA_EXCEEDED`, trigger one fresh
    /// `Watcher` fleet poll and `IAM` reconciliation before retrying once so sub-interval
    /// edge TTL auto-stops or `FAILED` crashes do not cause false `429` rejections.
    pub(super) async fn authorize_with_quota_reconcile_retry(
        &self,
        req: IamAuthorizeRequest,
    ) -> ApiResult<IamAuthorizeResponse> {
        match self.iam.authorize(req.clone()).await {
            Ok(res) => Ok(res),
            Err(err) if err.code == ErrorCode::QuotaExceeded => {
                tracing::debug!(
                    target_project_id = ?req.target_project_id,
                    "IAM quota exceeded; triggering fresh watcher poll and reconciliation before retry"
                );
                if let Ok((fresh_snap, poll_started)) = self.watcher.poll_fleet_now().await {
                    if !fresh_snap.edges.is_empty() {
                        let _ = self
                            .iam
                            .reconcile_fleet(&fresh_snap, Some(poll_started))
                            .await;
                        let retry_res = self.iam.authorize(req).await;
                        if let Err(ref retry_err) = retry_res {
                            self.observe_iam_error(retry_err);
                        }
                        return retry_res;
                    }
                }
                self.observe_iam_error(&err);
                Err(err)
            }
            Err(err) => {
                self.observe_iam_error(&err);
                Err(err)
            }
        }
    }

    pub(super) async fn resolve_sandbox_edge(
        &self,
        raw_sandbox_id: &str,
    ) -> ApiResult<(String, String)> {
        let edge_id = SandboxId::extract_edge_id(raw_sandbox_id)
            .map_err(|e| {
                tracing::warn!(
                    sandbox_id = %raw_sandbox_id,
                    error = %e,
                    "failed extracting edge_id from malformed sandbox_id"
                );
                ApiError::invalid_argument(format!("invalid sandbox_id '{raw_sandbox_id}': {e}"))
            })?
            .to_string();

        let Some(endpoint) = self.watcher.resolve_edge_endpoint(&edge_id).await? else {
            tracing::warn!(
                sandbox_id = %raw_sandbox_id,
                edge_id = %edge_id,
                status = 404u16,
                "owning edge for sandbox not found in watcher registry"
            );
            return Err(ApiError::not_found(format!(
                "unknown owning edge '{edge_id}' for sandbox '{raw_sandbox_id}'"
            ))
            .with_edge_id(&edge_id));
        };

        Ok((edge_id, endpoint))
    }

    pub(super) async fn proxy_sandbox_post_json<Req, Resp>(
        &self,
        headers: &HeaderMap,
        required_permission: Option<Permission>,
        sandbox_id: &str,
        public_path: &str,
        payload: &Req,
        timeout_override: Option<Duration>,
    ) -> ApiResult<(HeaderMap, Json<Resp>)>
    where
        Req: Serialize + Sync,
        Resp: DeserializeOwned,
    {
        let token = self.extract_bearer_or_record(headers)?;
        let (auth, edge_id, endpoint) = self
            .authorize_sandbox_access(&token, required_permission, sandbox_id)
            .await?;
        let url = routes::to_edge_url(&endpoint, public_path);

        let mut req_builder = self.http_client.post(&url).json(payload);
        if let Some(t) = timeout_override {
            req_builder = req_builder.timeout(t);
        }

        let resp = req_builder.send().await.map_err(|e| {
            let err = map_edge_transport_error(e, &edge_id, false);
            tracing::warn!(
                sandbox_id = %sandbox_id,
                edge_id = %edge_id,
                project_id = %auth.project_id,
                status = err.code.http_status_u16(),
                error = %err.message,
                "edge proxy POST request transport error"
            );
            err
        })?;
        let status = resp.status().as_u16();
        let forwarded = extract_forwarded_edge_headers(resp.headers());
        let decoded: Resp = decode_upstream_response(resp, Some(&edge_id)).await?;
        tracing::debug!(
            sandbox_id = %sandbox_id,
            edge_id = %edge_id,
            project_id = %auth.project_id,
            status,
            "proxied sandbox POST request to edge"
        );
        Ok((forwarded, Json(decoded)))
    }

    pub(super) async fn proxy_sandbox_post_empty_or_json<Resp>(
        &self,
        headers: &HeaderMap,
        required_permission: Option<Permission>,
        sandbox_id: &str,
        public_path: &str,
        raw_body: Bytes,
    ) -> ApiResult<(HeaderMap, Json<Resp>)>
    where
        Resp: DeserializeOwned,
    {
        let token = self.extract_bearer_or_record(headers)?;
        let (auth, edge_id, endpoint) = self
            .authorize_sandbox_access(&token, required_permission, sandbox_id)
            .await?;
        let url = routes::to_edge_url(&endpoint, public_path);

        let body_to_send = if raw_body.is_empty() {
            Bytes::from_static(b"{}")
        } else {
            raw_body
        };

        let resp = self
            .http_client
            .post(&url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body_to_send)
            .send()
            .await
            .map_err(|e| {
                let err = map_edge_transport_error(e, &edge_id, false);
                tracing::warn!(
                    sandbox_id = %sandbox_id,
                    edge_id = %edge_id,
                    project_id = %auth.project_id,
                    status = err.code.http_status_u16(),
                    error = %err.message,
                    "edge proxy POST request transport error"
                );
                err
            })?;
        let status = resp.status().as_u16();
        let forwarded = extract_forwarded_edge_headers(resp.headers());
        let decoded: Resp = decode_upstream_response(resp, Some(&edge_id)).await?;
        tracing::info!(
            sandbox_id = %sandbox_id,
            edge_id = %edge_id,
            project_id = %auth.project_id,
            status,
            "completed sandbox lifecycle POST operation on edge"
        );
        Ok((forwarded, Json(decoded)))
    }

}
