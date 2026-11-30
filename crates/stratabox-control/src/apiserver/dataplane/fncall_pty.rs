//! Stateless `FnCall` invocation (`POST /v1/fncall/invoke`) and full-duplex WebSocket PTY
//! (`GET /v1/sandboxes/{id}/pty`) handlers on `ApiServer`.

use crate::apiserver::preview::proxy_ws_to_edge;
use crate::apiserver::{placement_retry_headers, ApiServer, PlacementRetrySpec};
use crate::util::{decode_upstream_response, map_edge_transport_error, ApiJson, ApiQuery};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::constants::DEFAULT_EXEC_TIMEOUT_MS;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::iam::{IamAuthorizeRequest, IamResourceDelta, Permission};
use stratabox_proto::models::{
    BackendKind, FnCallInvokeRequest, FnCallInvokeResponse, GpuMode, PtyStreamQuery,
};
use stratabox_proto::routes;
use stratabox_proto::ws::MAX_WS_FRAME_BYTES;

pub(in crate::apiserver) async fn invoke_fncall(
    State(srv): State<Arc<ApiServer>>,
    headers: HeaderMap,
    ApiJson(mut req): ApiJson<FnCallInvokeRequest>,
) -> ApiResult<(HeaderMap, Json<FnCallInvokeResponse>)> {
    let token = srv.extract_bearer_or_record(&headers)?;

    let fn_delta = IamResourceDelta {
        backend: BackendKind::FnCall,
        cpu_cores: 0,
        memory_mb: 0,
    };

    let authz = srv
        .authorize_with_quota_reconcile_retry(IamAuthorizeRequest {
            token,
            required_permission: Permission::FnCall,
            target_project_id: req.project_id.clone(),
            reserve_resources: Some(fn_delta.clone()),
        })
        .await?;

    let effective_project_id = authz.project.project_id.clone();
    req.project_id = Some(effective_project_id.clone());

    let hardware_tags = match req.gpu_mode {
        GpuMode::None => Vec::new(),
        GpuMode::Shared => vec!["gpu".to_string()],
        GpuMode::ExclusiveMig => vec!["gpu".to_string(), "mig".to_string()],
    };
    if req.timeout_ms == 0 {
        req.timeout_ms = DEFAULT_EXEC_TIMEOUT_MS;
    }
    let invoke_timeout = Duration::from_millis(req.timeout_ms.saturating_add(10_000));

    let retry_spec = PlacementRetrySpec {
        backend: BackendKind::FnCall,
        hardware_tags,
        required_layers: Vec::new(),
        required_snapshot_id: None,
        memory_limit_mb: 0,
        cpu_cores_limit: 0,
        project_id: effective_project_id.clone(),
        op_label: "fncall_invoke",
    };

    let res = srv
        .execute_with_placement_retry(retry_spec, |selected| {
            let srv_ref = &srv;
            let req_ref = &req;
            async move {
                let edge_url = routes::to_edge_url(&selected.endpoint, routes::FNCALL_INVOKE);
                let send_res = srv_ref
                    .http_client
                    .post(&edge_url)
                    .timeout(invoke_timeout)
                    .json(req_ref)
                    .send()
                    .await;
                match send_res {
                    Ok(resp) => {
                        decode_upstream_response::<FnCallInvokeResponse>(
                            resp,
                            Some(&selected.edge_id),
                        )
                        .await
                    }
                    Err(e) => Err(map_edge_transport_error(e, &selected.edge_id, true)),
                }
            }
        })
        .await;

    let _ = srv
        .iam
        .release_resources(&effective_project_id, &fn_delta, true)
        .await;

    let (selected, mut out, placement_retries) = res?;
    if out.edge_id.is_empty() {
        out.edge_id = selected.edge_id;
    }
    tracing::debug!(
        edge_id = %out.edge_id,
        project_id = %effective_project_id,
        backend = %BackendKind::FnCall,
        warm_hit = out.warm_hit,
        placement_retries,
        status = 200u16,
        "completed fncall invocation"
    );
    Ok((placement_retry_headers(placement_retries), Json(out)))
}

pub(in crate::apiserver) fn strip_token_from_raw_query(raw_query: Option<&str>) -> String {
    let Some(q) = raw_query else {
        return String::new();
    };
    let kept: Vec<&str> = q
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("");
            !key.is_empty() && key != "token"
        })
        .collect();
    kept.join("&")
}

/// `GET /v1/sandboxes/{id}/pty` (`SANDBOX_PTY_WS`): authenticates via `Authorization: Bearer <token>`
/// header or `?token=<token>` query parameter, resolves the owning edge in `O(1)`, and bridges
/// full-duplex WebSocket PTY frames.
pub(in crate::apiserver) async fn pty_ws_sandbox(
    State(srv): State<Arc<ApiServer>>,
    Path(id): Path<String>,
    ApiQuery(query): ApiQuery<PtyStreamQuery>,
    req: Request,
) -> ApiResult<Response> {
    let (mut parts, _body) = req.into_parts();

    let token = match srv.maybe_extract_bearer_or_record(&parts.headers)? {
        Some(t) => t,
        None => match query.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(qtok) => qtok.to_string(),
            None => {
                srv.metrics.record_iam_auth_failure("missing_header");
                return Err(ApiError::unauthorized(
                    "missing Authorization: Bearer <token> header or ?token=<token> query parameter",
                ));
            }
        },
    };

    let (_auth, edge_id, endpoint) = srv.authorize_sandbox_access(&token, None, &id).await?;

    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &srv)
        .await
        .map_err(|e| {
            ApiError::invalid_argument(format!(
                "expected WebSocket upgrade request: {}",
                e.body_text()
            ))
        })?
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .max_message_size(MAX_WS_FRAME_BYTES);

    let stripped_query = strip_token_from_raw_query(parts.uri.query());
    let edge_path = if stripped_query.is_empty() {
        format!("/v1/edge/sandboxes/{id}/pty")
    } else {
        format!("/v1/edge/sandboxes/{id}/pty?{stripped_query}")
    };

    proxy_ws_to_edge(ws, &edge_id, &endpoint, &edge_path, None).await
}
