//! Stateless ingress `ApiServer` decomposed into control, sandbox lifecycle, data-plane,
//! layer catalog, VM snapshot, and upstream proxy submodules.

mod control_routes;
mod dataplane;
mod layers;
pub mod preview;
mod proxy;
mod sandboxes;
mod snapshots;

pub use preview::{parse_preview_host, PreviewTarget};

use crate::iam::{IamClient, IamService};
use crate::metrics::ControlMetrics;
use crate::placement::{PlacementClient, PlacementEngine};
use crate::util::{build_http_client, healthz_handler};
use crate::watcher::{WatcherClient, WatcherService};
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::Router;
use control_routes::{
    iam_authorize, iam_create_project, iam_get_project, iam_issue_token, iam_update_quotas,
    placement_select, watcher_get_fleet, watcher_register_edge,
};
use dashmap::DashMap;
use dataplane::{
    close_session, create_transfer_ticket, diff_files, exec_sandbox, file_batch_write, file_delete,
    file_download_tar, file_list, file_raw_get, file_raw_put, file_read, file_stat,
    file_tar_stream_get, file_write, http_proxy, invoke_fncall, pack_diff_sandbox, pause_sandbox,
    pty_ws_sandbox, resume_sandbox, stream_input, stream_kill, stream_poll, stream_start,
    update_network_rules,
};
use layers::{
    delete_layer, get_layer, import_oci_layer, list_layers, upload_layer, upload_layer_stream,
};
use proxy::{placement_retry_headers, PlacementRetrySpec};
use sandboxes::{
    create_sandbox, delete_sandbox, delete_sandboxes, fork_sandbox, get_sandbox, list_sandboxes,
};
use snapshots::{
    clone_snapshot, create_sandbox_snapshot, delete_snapshot, get_snapshot, list_snapshots,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::constants::{
    DEFAULT_MAX_PLACEMENT_RETRIES, DEFAULT_TRANSFER_HMAC_SECRET, DEFAULT_TRANSFER_TICKET_TTL_SECS,
    ENV_TRANSFER_HMAC_SECRET, MAX_RPC_FRAME_BYTES,
};
use stratabox_proto::metrics::PROMETHEUS_CONTENT_TYPE;
use stratabox_proto::routes;
use tower_http::trace::TraceLayer;

#[derive(Debug, Clone)]
pub struct ApiServerConfig {
    /// Maximum placement retries after an edge returns `503 RESOURCE_EXHAUSTED` (`default = 4`).
    pub max_placement_retries: usize,
    /// Default upstream HTTP client timeout when proxying to edge nodes.
    pub upstream_timeout: Duration,
    /// Optional wildcard preview base domain (e.g. `"sandbox.yourdomain.com"`).
    /// When `None`, any `Host` matching `<port>-<sandbox_id>.<domain>` is routed.
    pub preview_base_domain: Option<String>,
    /// Shared cluster HMAC-SHA256 secret used to sign Direct-Edge transfer tickets
    /// (`STRATABOX_TRANSFER_HMAC_SECRET`, falling back to `DEFAULT_TRANSFER_HMAC_SECRET`).
    pub transfer_hmac_secret: String,
    /// Default TTL in seconds for issued Direct-Edge transfer tickets (`default = 300`).
    pub default_transfer_ticket_ttl_secs: u64,
}

impl Default for ApiServerConfig {
    fn default() -> Self {
        let preview_base_domain = std::env::var("STRATABOX_PREVIEW_BASE_DOMAIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let transfer_hmac_secret = std::env::var(ENV_TRANSFER_HMAC_SECRET)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TRANSFER_HMAC_SECRET.to_string());
        Self {
            max_placement_retries: DEFAULT_MAX_PLACEMENT_RETRIES,
            upstream_timeout: Duration::from_secs(130),
            preview_base_domain,
            transfer_hmac_secret,
            default_transfer_ticket_ttl_secs: DEFAULT_TRANSFER_TICKET_TTL_SECS,
        }
    }
}

/// Stateless cluster ingress gateway.
///
/// Holds zero resting per-sandbox state: restarted `ApiServer` instances immediately route
/// `exec`, `files/*`, `stream/*`, `http`, `pty`, preview URLs, `pause`, `resume`, `pack_diff`,
/// `network_rules`, and `DELETE` requests to live sandboxes using the `<edge_id>` encoded in `SandboxId`.
pub struct ApiServer {
    pub(super) config: ApiServerConfig,
    pub(super) iam: IamClient,
    pub(super) watcher: WatcherClient,
    pub(super) placement: PlacementClient,
    pub(super) http_client: reqwest::Client,
    pub(super) preview_http_client: reqwest::Client,
    pub(super) metrics: Arc<ControlMetrics>,
    /// Ephemeral per-request lock removed on completion (`len() == 0` at rest) to prevent
    /// concurrent `DELETE /v1/sandboxes/{id}` calls on the same replica from double-releasing
    /// `IAM` quota.
    pub(super) inflight_deletes: DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// Bounded soft routing hint cache mapping `snapshot_id -> edge_id` (rebuilt via healthy-edge
    /// fanout on cache miss or cold restart).
    pub(super) snapshot_edges: DashMap<String, String>,
}

pub(super) struct EphemeralDeleteSlot<'a> {
    pub(super) map: &'a DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    pub(super) key: String,
    pub(super) mutex: Arc<tokio::sync::Mutex<()>>,
}

impl Drop for EphemeralDeleteSlot<'_> {
    fn drop(&mut self) {
        // Remove map entry once no other concurrent caller holds an `Arc` clone (`strong_count == 2`:
        // one in `self.mutex`, one inside the map), checking pointer identity under the shard lock.
        self.map
            .remove_if(&self.key, |_, v| {
                Arc::ptr_eq(v, &self.mutex) && Arc::strong_count(v) <= 2
            });
    }
}

impl ApiServer {
    /// Construct an `ApiServer` backed by in-process `IAM`, `Watcher`, and `PlacementEngine` services.
    pub fn new(
        config: ApiServerConfig,
        iam: Arc<IamService>,
        watcher: Arc<WatcherService>,
        placement: Arc<PlacementEngine>,
    ) -> Self {
        Self::with_clients(
            config,
            IamClient::in_process(iam),
            WatcherClient::in_process(watcher),
            PlacementClient::in_process(placement),
        )
    }

    /// Construct an `ApiServer` backed by remote HTTP microservices (`IAM`, `Watcher`,
    /// and `PlacementEngine`).
    pub fn new_microservices(
        config: ApiServerConfig,
        iam_endpoint: impl Into<String>,
        watcher_endpoint: impl Into<String>,
        placement_endpoint: impl Into<String>,
    ) -> Self {
        Self::with_clients(
            config,
            IamClient::remote(iam_endpoint),
            WatcherClient::remote(watcher_endpoint),
            PlacementClient::remote(placement_endpoint),
        )
    }

    pub fn with_clients(
        config: ApiServerConfig,
        iam: IamClient,
        watcher: WatcherClient,
        placement: PlacementClient,
    ) -> Self {
        let http_client = build_http_client(Some(config.upstream_timeout));
        let preview_http_client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.upstream_timeout)
            .build()
            .unwrap_or_else(|_| http_client.clone());
        Self {
            config,
            iam,
            watcher,
            placement,
            http_client,
            preview_http_client,
            metrics: Arc::new(ControlMetrics::new()),
            inflight_deletes: DashMap::new(),
            snapshot_edges: DashMap::new(),
        }
    }

    /// Access the Control Plane Prometheus metrics registry.
    pub fn metrics(&self) -> &Arc<ControlMetrics> {
        &self.metrics
    }

    /// Number of resting per-sandbox entries held by `ApiServer` (`0` when idle).
    pub fn resting_sandbox_state_len(&self) -> usize {
        self.inflight_deletes.len()
    }

    /// Unified public Axum router implementing all routes in `stratabox_proto::routes`.
    pub fn router(self: &Arc<Self>) -> Router {
        let standard_routes = Router::new()
            .route(routes::HEALTHZ, get(healthz_handler))
            .route(routes::METRICS, get(metrics_handler))
            .route(routes::IAM_PROJECTS, post(iam_create_project))
            .route(routes::IAM_PROJECT_BY_ID, get(iam_get_project))
            .route(routes::IAM_PROJECT_QUOTAS, patch(iam_update_quotas))
            .route(routes::IAM_TOKENS, post(iam_issue_token))
            .route(routes::IAM_AUTHORIZE, post(iam_authorize))
            .route(routes::WATCHER_FLEET, get(watcher_get_fleet))
            .route(routes::WATCHER_REGISTER_EDGE, post(watcher_register_edge))
            .route(routes::PLACEMENT_SELECT, post(placement_select))
            .route(routes::LAYERS, get(list_layers).post(upload_layer))
            .route(routes::LAYERS_IMPORT_OCI, post(import_oci_layer))
            .route(
                routes::LAYER_BY_ID,
                get(get_layer).delete(delete_layer),
            )
            .route(
                routes::SANDBOXES,
                get(list_sandboxes)
                    .post(create_sandbox)
                    .delete(delete_sandboxes),
            )
            .route(
                routes::SANDBOX_BY_ID,
                get(get_sandbox).delete(delete_sandbox),
            )
            .route(routes::SANDBOX_EXEC, post(exec_sandbox))
            .route(routes::SANDBOX_STREAM_START, post(stream_start))
            .route(routes::SANDBOX_STREAM_INPUT, post(stream_input))
            .route(routes::SANDBOX_STREAM_POLL, post(stream_poll))
            .route(routes::SANDBOX_STREAM_KILL, post(stream_kill))
            .route(routes::SANDBOX_FILE_READ, post(file_read))
            .route(routes::SANDBOX_FILE_WRITE, post(file_write))
            .route(routes::SANDBOX_FILES_BATCH_WRITE, post(file_batch_write))
            .route(routes::SANDBOX_FILES_DOWNLOAD_TAR, post(file_download_tar))
            .route(routes::SANDBOX_FILE_LIST, post(file_list))
            .route(routes::SANDBOX_FILE_STAT, post(file_stat))
            .route(routes::SANDBOX_FILE_DELETE, post(file_delete))
            .route(
                routes::SANDBOX_TRANSFER_TICKET,
                post(create_transfer_ticket),
            )
            .route(routes::SANDBOX_DIFF_FILES, get(diff_files))
            .route(routes::SANDBOX_HTTP_PROXY, post(http_proxy))
            .route(routes::SANDBOX_PTY_WS, get(pty_ws_sandbox))
            .route(routes::SANDBOX_SESSION_CLOSE, post(close_session))
            .route(routes::SANDBOX_PAUSE, post(pause_sandbox))
            .route(routes::SANDBOX_RESUME, post(resume_sandbox))
            .route(routes::SANDBOX_PACK_DIFF, post(pack_diff_sandbox))
            .route(routes::SANDBOX_NETWORK_RULES, patch(update_network_rules))
            .route(routes::SANDBOX_SNAPSHOTS, post(create_sandbox_snapshot))
            .route(routes::SNAPSHOTS, get(list_snapshots))
            .route(
                routes::SNAPSHOT_BY_ID,
                get(get_snapshot).delete(delete_snapshot),
            )
            .route(routes::SNAPSHOT_CLONE, post(clone_snapshot))
            .route(routes::SANDBOX_FORK, post(fork_sandbox))
            .route(routes::FNCALL_INVOKE, post(invoke_fncall))
            .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES));

        let streaming_routes = Router::new()
            .route(routes::LAYERS_UPLOAD, post(upload_layer_stream))
            .route(
                routes::SANDBOX_FILE_RAW,
                get(file_raw_get).put(file_raw_put),
            )
            .route(routes::SANDBOX_TAR_STREAM, get(file_tar_stream_get))
            .layer(DefaultBodyLimit::disable());

        standard_routes
            .merge(streaming_routes)
            .fallback(unmatched_route_handler)
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(self),
                http_metrics_middleware,
            ))
            .layer(TraceLayer::new_for_http())
            .with_state(Arc::clone(self))
            .layer(middleware::from_fn_with_state(
                Arc::clone(self),
                preview::preview_host_middleware,
            ))
    }

    /// Serve `ApiServer` on `listener`.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }
}

async fn http_metrics_middleware(
    State(srv): State<Arc<ApiServer>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|mp| mp.as_str().to_string())
        .unwrap_or_else(|| "unmatched".to_string());
    let start = Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    srv.metrics
        .record_http_request(&method, &route, status, start.elapsed());
    resp
}

async fn unmatched_route_handler(
    State(srv): State<Arc<ApiServer>>,
    method: Method,
) -> StatusCode {
    srv.metrics
        .record_http_request(method.as_str(), "unmatched", 404, Duration::ZERO);
    StatusCode::NOT_FOUND
}

async fn metrics_handler(
    State(srv): State<Arc<ApiServer>>,
) -> (StatusCode, [(HeaderName, HeaderValue); 1], String) {
    let fleet = srv.watcher.latest_snapshot_for_metrics().await;
    let iam_snap = srv.iam.metrics_snapshot();
    let placement_snap = srv.placement.metrics_snapshot();
    let body = srv.metrics.render_prometheus(
        fleet.as_ref(),
        iam_snap.as_ref(),
        placement_snap.as_ref(),
    );
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
        )],
        body,
    )
}
