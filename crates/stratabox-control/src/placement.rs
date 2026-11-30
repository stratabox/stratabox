//! Two-stage stateless `PlacementEngine`.
//!
//! Schedules incoming sandbox and `FnCall` requests in two stages:
//! 1. Capability, headroom, and cloud-bursting filter:
//!    - Excludes unhealthy edges and any `edge_id` listed in `req.exclude_edges` (from `503` retries).
//!    - Requires `supported_backends` containing `req.backend`, `hardware_tags` superset of
//!      `req.hardware_tags`, and node slot/memory/per-sandbox-CPU headroom.
//!    - On-premise edges (`!is_cloud`) are always eligible; cloud edges (`is_cloud`) are eligible
//!      only when aggregate on-premise utilization exceeds `CLOUD_BURST_UTIL_THRESHOLD` (`0.80`)
//!      (or zero healthy on-prem edges exist) and every layer in `req.required_layers` belongs to
//!      `cloud_synced_layers` or that cloud edge's `cached_layers`.
//! 2. Power-of-k-Choices with `LocalInFlightDelta` overlay:
//!    - Samples `min(k, candidates.len())` distinct candidate edges uniformly at random via
//!      `partial_shuffle` for uniform tie-breaking.
//!    - Picks the candidate minimizing `load_ratio + in_flight_delta` and increments
//!      `LocalInFlightDelta(winner)` tagged with the current `Watcher` `snapshot_seq`.
//!    - Clears `LocalInFlightDelta` entries monotonically only when `snapshot.version` strictly
//!      exceeds `overlay.snapshot_seq`.

use crate::metrics::{PlacementMetrics, PlacementMetricsSnapshot};
use crate::util::{build_http_client, decode_upstream_response, healthz_handler, ApiJson};
use crate::watcher::{WatcherClient, WatcherService};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use parking_lot::{Mutex, RwLock};
use rand::seq::SliceRandom;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::constants::{
    CLOUD_BURST_UTIL_THRESHOLD, DEFAULT_PLACEMENT_K, MAX_RPC_FRAME_BYTES,
};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    EdgeHeartbeatSnapshot, FleetSnapshot, GpuMode, PlacementSelectRequest, PlacementSelectResponse,
};
use stratabox_proto::routes;
use tower_http::trace::TraceLayer;

const HEADER_PREFERRED_SNAPSHOT: &str = "x-stratabox-preferred-snapshot";
const WARM_SNAPSHOT_LOAD_BONUS: f64 = 0.25;

#[derive(Debug, Clone)]
pub struct PlacementConfig {
    /// Number of random candidates sampled in Power-of-k-Choices (default `2`).
    pub k: usize,
    /// Aggregate on-premise utilization threshold above which cloud edges become eligible (`0.80`).
    pub cloud_burst_threshold: f64,
    /// Configured cloud-synced layer set eligible for cloud-bursting.
    pub cloud_synced_layers: BTreeSet<String>,
}

impl Default for PlacementConfig {
    fn default() -> Self {
        Self {
            k: DEFAULT_PLACEMENT_K,
            cloud_burst_threshold: CLOUD_BURST_UTIL_THRESHOLD,
            cloud_synced_layers: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Default)]
struct InFlightOverlay {
    snapshot_seq: u64,
    counts_by_edge: HashMap<String, u64>,
}

/// Stateless two-stage scheduler with local in-flight load overlay.
pub struct PlacementEngine {
    k: usize,
    cloud_burst_threshold: f64,
    cloud_synced_layers: RwLock<BTreeSet<String>>,
    watcher: WatcherClient,
    overlay: Mutex<InFlightOverlay>,
    metrics: PlacementMetrics,
}

impl PlacementEngine {
    pub fn new(config: PlacementConfig, watcher: Arc<WatcherService>) -> Self {
        Self::new_with_client(config, WatcherClient::in_process(watcher))
    }

    pub fn new_with_remote_watcher(
        config: PlacementConfig,
        watcher_endpoint: impl Into<String>,
    ) -> Self {
        Self::new_with_client(config, WatcherClient::remote(watcher_endpoint))
    }

    pub fn new_with_client(config: PlacementConfig, watcher: WatcherClient) -> Self {
        Self {
            k: config.k.max(1),
            cloud_burst_threshold: config.cloud_burst_threshold,
            cloud_synced_layers: RwLock::new(config.cloud_synced_layers),
            watcher,
            overlay: Mutex::new(InFlightOverlay::default()),
            metrics: PlacementMetrics::default(),
        }
    }

    /// Snapshot atomic placement metrics (failures by reason and cloud-burst selections) for `/metrics`.
    pub fn metrics_snapshot(&self) -> PlacementMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Replace the configured cloud-synced layer catalog at runtime.
    pub fn set_cloud_synced_layers(&self, layers: impl IntoIterator<Item = impl Into<String>>) {
        let set: BTreeSet<String> = layers.into_iter().map(Into::into).collect();
        *self.cloud_synced_layers.write() = set;
    }

    /// Inspect current `LocalInFlightDelta` placement count recorded for `edge_id`.
    pub fn in_flight_count(&self, edge_id: &str) -> u64 {
        self.overlay
            .lock()
            .counts_by_edge
            .get(edge_id)
            .copied()
            .unwrap_or(0)
    }

    /// Inspect total `LocalInFlightDelta` placements tracked under the current `snapshot_seq`.
    pub fn total_in_flight(&self) -> u64 {
        self.overlay.lock().counts_by_edge.values().sum()
    }

    /// Inspect the `snapshot_seq` currently bound to `LocalInFlightDelta`.
    pub fn overlay_snapshot_seq(&self) -> u64 {
        self.overlay.lock().snapshot_seq
    }

    /// Select an eligible edge node for `req` using Filter + Cloud-Bursting + Power-of-k-Choices.
    pub async fn select(&self, req: &PlacementSelectRequest) -> ApiResult<PlacementSelectResponse> {
        let snapshot = self.watcher.fleet_snapshot().await?;
        self.select_from_snapshot(&snapshot, req)
    }

    /// Select an eligible edge node for a cluster-wide snapshot clone, preferring warm edges that
    /// advertise `preferred_snapshot_id` in `cached_snapshots` (while they have remaining capacity)
    /// and seamlessly scaling out onto cold idle edges when warm nodes are full or excluded.
    pub async fn select_for_snapshot_clone(
        &self,
        req: &PlacementSelectRequest,
        preferred_snapshot_id: &str,
    ) -> ApiResult<PlacementSelectResponse> {
        let snapshot = self.watcher.fleet_snapshot().await?;
        self.select_from_snapshot_with_preferred(&snapshot, req, Some(preferred_snapshot_id))
    }

    /// Execute two-stage placement selection against an explicit `FleetSnapshot`.
    pub fn select_from_snapshot(
        &self,
        snapshot: &FleetSnapshot,
        req: &PlacementSelectRequest,
    ) -> ApiResult<PlacementSelectResponse> {
        self.select_from_snapshot_with_preferred(snapshot, req, None)
    }

    /// Execute two-stage placement selection with optional soft cache affinity for `preferred_snapshot_id`.
    pub fn select_from_snapshot_with_preferred(
        &self,
        snapshot: &FleetSnapshot,
        req: &PlacementSelectRequest,
        preferred_snapshot_id: Option<&str>,
    ) -> ApiResult<PlacementSelectResponse> {
        let has_healthy_on_prem = snapshot.edges.iter().any(|e| !e.is_cloud && e.healthy);
        let allow_cloud_burst =
            !has_healthy_on_prem || snapshot.on_prem_utilization > self.cloud_burst_threshold;

        let cloud_layers_guard = self.cloud_synced_layers.read();
        let mut candidates: Vec<&EdgeHeartbeatSnapshot> = snapshot
            .edges
            .iter()
            .filter(|edge| is_edge_eligible(edge, req, allow_cloud_burst, &cloud_layers_guard))
            .collect();
        drop(cloud_layers_guard);

        if candidates.is_empty() {
            self.metrics.record_failure("no_candidate");
            tracing::warn!(
                backend = %req.backend,
                required_snapshot_id = ?req.required_snapshot_id,
                preferred_snapshot_id = ?preferred_snapshot_id,
                memory_limit_mb = req.memory_limit_mb,
                cpu_cores_limit = req.cpu_cores_limit,
                excluded_count = req.exclude_edges.len(),
                allow_cloud_burst,
                on_prem_utilization = snapshot.on_prem_utilization,
                "placement engine found no eligible healthy edge node"
            );
            let msg = match req.required_snapshot_id {
                Some(ref snap_id) => format!(
                    "no eligible healthy edge node available for backend '{}' with snapshot '{}' (excluded={:?})",
                    req.backend, snap_id, req.exclude_edges
                ),
                None => format!(
                    "no eligible healthy edge node available for backend '{}' (excluded={:?})",
                    req.backend, req.exclude_edges
                ),
            };
            return Err(ApiError::resource_exhausted(msg));
        }

        // Use monotonic `>` comparison so an out-of-order concurrent `select()` carrying an older
        // `snapshot.version` never regresses `overlay.snapshot_seq` or wipes newer in-flight deltas.
        let mut overlay = self.overlay.lock();
        if snapshot.version > overlay.snapshot_seq {
            overlay.snapshot_seq = snapshot.version;
            overlay.counts_by_edge.clear();
        }

        // When `preferred_snapshot_id` is set, prefer Tier-1 warm candidates that already hold the
        // snapshot locally and still have slot headroom after accounting for `in_flight` deltas;
        // once all warm nodes reach capacity (or are excluded), seamlessly fall through to cold nodes.
        let mut warm_pool: Vec<&EdgeHeartbeatSnapshot> =
            if let Some(pref_id) = preferred_snapshot_id {
                candidates
                    .iter()
                    .copied()
                    .filter(|cand| {
                        let in_flight = overlay
                            .counts_by_edge
                            .get(&cand.edge_id)
                            .copied()
                            .unwrap_or(0);
                        cand.cached_snapshots.iter().any(|s| s == pref_id)
                            && (cand.active_sandboxes as u64).saturating_add(in_flight)
                                < (cand.max_sandboxes as u64)
                    })
                    .collect()
            } else {
                Vec::new()
            };

        let pool: &mut Vec<&EdgeHeartbeatSnapshot> = if !warm_pool.is_empty() {
            &mut warm_pool
        } else {
            &mut candidates
        };

        let sample_k = self.k.min(pool.len());
        let mut rng = rand::thread_rng();
        let (sampled, _) = pool.partial_shuffle(&mut rng, sample_k);

        let mut best_edge: Option<&EdgeHeartbeatSnapshot> = None;
        let mut best_load = f64::INFINITY;
        let mut best_raw_load = 0.0f64;

        for &cand in sampled.iter() {
            let in_flight = overlay
                .counts_by_edge
                .get(&cand.edge_id)
                .copied()
                .unwrap_or(0);
            let local_delta = in_flight as f64 / (cand.max_sandboxes.max(1) as f64);
            let raw_load = cand.load_ratio() + local_delta;
            let warm_bonus = if preferred_snapshot_id
                .is_some_and(|pref_id| cand.cached_snapshots.iter().any(|s| s == pref_id))
            {
                WARM_SNAPSHOT_LOAD_BONUS
            } else {
                0.0
            };
            let scored_load = raw_load - warm_bonus;
            if scored_load < best_load {
                best_load = scored_load;
                best_raw_load = raw_load;
                best_edge = Some(cand);
            }
        }

        let winner = best_edge.expect("sampled is non-empty when candidates is non-empty");
        if snapshot.version == overlay.snapshot_seq {
            let entry = overlay
                .counts_by_edge
                .entry(winner.edge_id.clone())
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
        drop(overlay);

        if winner.is_cloud {
            self.metrics.record_cloud_burst_selection();
            tracing::info!(
                edge_id = %winner.edge_id,
                backend = %req.backend,
                is_cloud = true,
                effective_load = best_raw_load,
                on_prem_utilization = snapshot.on_prem_utilization,
                "placement engine selected elastic cloud-burst edge node"
            );
        } else {
            tracing::debug!(
                edge_id = %winner.edge_id,
                backend = %req.backend,
                is_cloud = false,
                effective_load = best_raw_load,
                candidates = candidates.len(),
                "placement engine selected on-prem edge node"
            );
        }

        Ok(PlacementSelectResponse {
            edge_id: winner.edge_id.clone(),
            endpoint: winner.endpoint.clone(),
            is_cloud: winner.is_cloud,
            effective_load: best_raw_load,
        })
    }

    /// Standalone Axum microservice router for `PlacementEngine`.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route(routes::HEALTHZ, get(healthz_handler))
            .route(routes::PLACEMENT_SELECT, post(select_handler))
            .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES))
            .layer(TraceLayer::new_for_http())
            .with_state(Arc::clone(self))
    }

    /// Serve `PlacementEngine` as an independent HTTP microservice on `listener`.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }
}

/// Dual-mode (`InProcess` or `RemoteHttp`) client for [`PlacementEngine`].
#[derive(Clone)]
pub enum PlacementClient {
    InProcess(Arc<PlacementEngine>),
    RemoteHttp {
        endpoint: String,
        client: reqwest::Client,
    },
}

impl PlacementClient {
    pub fn in_process(engine: Arc<PlacementEngine>) -> Self {
        Self::InProcess(engine)
    }

    pub fn remote(endpoint: impl Into<String>) -> Self {
        Self::RemoteHttp {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            client: build_http_client(Some(Duration::from_secs(5))),
        }
    }

    /// Snapshot in-process placement metrics if wired locally (`None` when using `RemoteHttp`).
    pub fn metrics_snapshot(&self) -> Option<PlacementMetricsSnapshot> {
        match self {
            Self::InProcess(pe) => Some(pe.metrics_snapshot()),
            Self::RemoteHttp { .. } => None,
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::RemoteHttp { .. })
    }

    pub async fn select(&self, req: &PlacementSelectRequest) -> ApiResult<PlacementSelectResponse> {
        match self {
            Self::InProcess(pe) => pe.select(req).await,
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{}", routes::PLACEMENT_SELECT);
                let resp = client.post(&url).json(req).send().await.map_err(|e| {
                    ApiError::internal(format!("PlacementEngine service unreachable: {e}"))
                })?;
                decode_upstream_response(resp, None).await
            }
        }
    }

    pub async fn select_for_snapshot_clone(
        &self,
        req: &PlacementSelectRequest,
        preferred_snapshot_id: &str,
    ) -> ApiResult<PlacementSelectResponse> {
        match self {
            Self::InProcess(pe) => {
                pe.select_for_snapshot_clone(req, preferred_snapshot_id)
                    .await
            }
            Self::RemoteHttp { endpoint, client } => {
                let url = format!("{endpoint}{}", routes::PLACEMENT_SELECT);
                let resp = client
                    .post(&url)
                    .header(HEADER_PREFERRED_SNAPSHOT, preferred_snapshot_id)
                    .json(req)
                    .send()
                    .await
                    .map_err(|e| {
                        ApiError::internal(format!("PlacementEngine service unreachable: {e}"))
                    })?;
                decode_upstream_response(resp, None).await
            }
        }
    }
}

fn is_edge_eligible(
    edge: &EdgeHeartbeatSnapshot,
    req: &PlacementSelectRequest,
    allow_cloud_burst: bool,
    cloud_synced_layers: &BTreeSet<String>,
) -> bool {
    if !edge.healthy {
        return false;
    }
    if req.exclude_edges.iter().any(|ex| ex == &edge.edge_id) {
        return false;
    }
    if !edge.supported_backends.contains(&req.backend) {
        return false;
    }
    match req.gpu_mode {
        GpuMode::None => {}
        GpuMode::Shared => {
            if !edge.hardware_tags.iter().any(|t| t == "gpu") {
                return false;
            }
        }
        GpuMode::ExclusiveMig => {
            if !edge.hardware_tags.iter().any(|t| t == "mig") {
                return false;
            }
        }
    }
    if !req
        .hardware_tags
        .iter()
        .all(|req_tag| edge.hardware_tags.iter().any(|t| t == req_tag))
    {
        return false;
    }
    if let Some(ref snap_id) = req.required_snapshot_id {
        if !edge.cached_snapshots.iter().any(|s| s == snap_id) {
            return false;
        }
    }

    if edge.max_sandboxes == 0 || edge.active_sandboxes >= edge.max_sandboxes {
        return false;
    }
    if req.memory_limit_mb > 0
        && edge.memory_total_mb > 0
        && edge.memory_used_mb.saturating_add(req.memory_limit_mb) > edge.memory_total_mb
    {
        return false;
    }
    if req.cpu_cores_limit > 0
        && edge.cpu_cores_total > 0
        && req.cpu_cores_limit > edge.cpu_cores_total
    {
        return false;
    }

    // Cloud edges are eligible only when on-prem utilization exceeds the burst threshold
    // (or no healthy on-prem node exists) and every requested layer is synced or locally cached.
    if edge.is_cloud {
        if !allow_cloud_burst {
            return false;
        }
        let all_layers_available = req.required_layers.iter().all(|layer| {
            cloud_synced_layers.contains(layer) || edge.cached_layers.iter().any(|c| c == layer)
        });
        if !all_layers_available {
            return false;
        }
    }

    true
}

async fn select_handler(
    State(engine): State<Arc<PlacementEngine>>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<PlacementSelectRequest>,
) -> ApiResult<Json<PlacementSelectResponse>> {
    if let Some(pref_id) = headers
        .get(HEADER_PREFERRED_SNAPSHOT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Json(engine.select_for_snapshot_clone(&req, pref_id).await?));
    }
    Ok(Json(engine.select(&req).await?))
}

#[cfg(test)]
mod tests;
