//! Stateless fleet poller and crash-recovery `WatcherService`.
//!
//! `WatcherService` maintains zero durable per-sandbox state. It polls `GET /v1/edge/heartbeat`
//! across registered or seed edge endpoints with bounded concurrency, stamping each
//! `FleetSnapshot` with a monotonically increasing `version` (`snapshot_seq`) and `timestamp_ms`.

mod aggregate;
mod client;
mod poller;

pub use aggregate::compute_on_prem_utilization;
pub use client::WatcherClient;
pub use poller::WatcherPollerHandle;

use crate::iam::IamClient;
use crate::util::{build_http_client, healthz_handler, ApiJson};
use aggregate::{
    aggregate_fncall_telemetry, aggregate_group_counts, aggregate_pause_telemetry,
    normalize_endpoint,
};
use axum::extract::{DefaultBodyLimit, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use client::{StampedFleetSnapshot, WATCHER_INTERNAL_POLL};
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::constants::MAX_RPC_FRAME_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    BackendKind, EdgeHeartbeatSnapshot, FleetSnapshot, RegisterEdgeRequest, RegisterEdgeResponse,
    SandboxGroupCount,
};
use stratabox_proto::{now_epoch_ms, routes};
use tower_http::trace::TraceLayer;

#[derive(Debug, Clone)]
pub struct WatcherConfig {
    /// Raw edge base URLs (`["http://127.0.0.1:19001", ...]`); `edge_id` is discovered
    /// automatically on the first `GET /v1/edge/heartbeat` poll.
    pub seed_endpoints: Vec<String>,
    /// Optional pre-named edge registrations known at startup.
    pub seed_edges: Vec<RegisterEdgeRequest>,
    /// Periodic background poll interval.
    pub poll_interval: Duration,
    /// Per-edge HTTP heartbeat timeout.
    pub heartbeat_timeout: Duration,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            seed_endpoints: Vec::new(),
            seed_edges: Vec::new(),
            poll_interval: Duration::from_secs(2),
            heartbeat_timeout: Duration::from_secs(2),
        }
    }
}

impl WatcherConfig {
    pub fn with_seed_endpoints(endpoints: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            seed_endpoints: endpoints.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct RegisteredTarget {
    pub(super) endpoint: String,
    pub(super) known_edge_id: Option<String>,
    pub(super) is_cloud_hint: bool,
    pub(super) last_snapshot: Option<EdgeHeartbeatSnapshot>,
}

#[derive(Debug)]
pub(super) struct WatcherState {
    /// Normalized endpoint URL -> target metadata.
    pub(super) targets_by_endpoint: BTreeMap<String, RegisteredTarget>,
    /// O(1) routing table: `edge_id -> normalized endpoint URL`.
    pub(super) endpoints_by_edge_id: HashMap<String, String>,
    /// Monotonically increasing `snapshot_seq` (`FleetSnapshot.version`).
    pub(super) snapshot_seq: u64,
    /// Latest assembled fleet view.
    pub(super) latest_snapshot: FleetSnapshot,
    /// Aggregated live counts keyed by `(backend, edge_id, project_id, task_id)`.
    pub(super) aggregated_counts: Vec<SandboxGroupCount>,
}

/// In-memory cluster fleet monitor.
pub struct WatcherService {
    pub(super) config: WatcherConfig,
    pub(super) http_client: reqwest::Client,
    /// Serializes concurrent `poll_once` executions so `snapshot_seq` reflects monotonically
    /// ordered poll cycles without out-of-order overwrites.
    pub(super) poll_mutex: tokio::sync::Mutex<()>,
    pub(super) state: RwLock<WatcherState>,
    /// Optional `IamClient` notified after each non-empty fleet poll so edge TTL auto-stops
    /// and `FAILED` crashes reclaim `IAM` project quota.
    pub(super) iam_reconciler: RwLock<Option<IamClient>>,
}

impl Default for WatcherService {
    fn default() -> Self {
        Self::new(WatcherConfig::default())
    }
}

impl WatcherService {
    pub fn new(config: WatcherConfig) -> Self {
        let mut targets_by_endpoint = BTreeMap::new();
        let mut endpoints_by_edge_id = HashMap::new();

        for raw_ep in &config.seed_endpoints {
            let ep = normalize_endpoint(raw_ep);
            if !ep.is_empty() {
                targets_by_endpoint
                    .entry(ep.clone())
                    .or_insert_with(|| RegisteredTarget {
                        endpoint: ep,
                        known_edge_id: None,
                        is_cloud_hint: false,
                        last_snapshot: None,
                    });
            }
        }

        for reg in &config.seed_edges {
            let ep = normalize_endpoint(&reg.endpoint);
            if !ep.is_empty() && !reg.edge_id.trim().is_empty() {
                endpoints_by_edge_id.insert(reg.edge_id.clone(), ep.clone());
                targets_by_endpoint.insert(
                    ep.clone(),
                    RegisteredTarget {
                        endpoint: ep,
                        known_edge_id: Some(reg.edge_id.clone()),
                        is_cloud_hint: reg.is_cloud,
                        last_snapshot: None,
                    },
                );
            }
        }

        let http_client = build_http_client(Some(config.heartbeat_timeout));

        Self {
            config,
            http_client,
            poll_mutex: tokio::sync::Mutex::new(()),
            state: RwLock::new(WatcherState {
                targets_by_endpoint,
                endpoints_by_edge_id,
                snapshot_seq: 0,
                latest_snapshot: FleetSnapshot::default(),
                aggregated_counts: Vec::new(),
            }),
            iam_reconciler: RwLock::new(None),
        }
    }

    /// Attach an `IamClient` so completed fleet polls reconcile `IAM` usage.
    pub fn set_iam_reconciler(&self, iam: IamClient) {
        *self.iam_reconciler.write() = Some(iam);
    }

    /// Construct a `WatcherService` pointed at raw edge HTTP endpoints for cold start
    /// and crash-restart recovery.
    pub fn with_seed_endpoints(endpoints: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(WatcherConfig::with_seed_endpoints(endpoints))
    }

    /// Register or update an edge endpoint in memory without polling immediately.
    pub fn register_edge_sync(&self, req: RegisterEdgeRequest) -> ApiResult<RegisterEdgeResponse> {
        let edge_id = req.edge_id.trim().to_string();
        let endpoint = normalize_endpoint(&req.endpoint);
        if edge_id.is_empty() {
            return Err(ApiError::invalid_argument("edge_id must not be empty"));
        }
        if endpoint.is_empty() {
            return Err(ApiError::invalid_argument("endpoint must not be empty"));
        }

        let mut guard = self.state.write();
        if let Some(prev_ep) = guard
            .endpoints_by_edge_id
            .insert(edge_id.clone(), endpoint.clone())
        {
            if prev_ep != endpoint {
                guard.targets_by_endpoint.remove(&prev_ep);
            }
        }
        let entry = guard
            .targets_by_endpoint
            .entry(endpoint.clone())
            .or_insert_with(|| RegisteredTarget {
                endpoint: endpoint.clone(),
                known_edge_id: Some(edge_id.clone()),
                is_cloud_hint: req.is_cloud,
                last_snapshot: None,
            });
        entry.known_edge_id = Some(edge_id.clone());
        entry.is_cloud_hint = req.is_cloud;

        let fleet_size = guard.targets_by_endpoint.len();
        tracing::info!(
            edge_id = %edge_id,
            endpoint = %endpoint,
            is_cloud = req.is_cloud,
            fleet_size,
            "registered edge node with watcher"
        );
        Ok(RegisterEdgeResponse {
            registered: true,
            fleet_size,
        })
    }

    /// Register an edge endpoint and immediately probe its `/v1/edge/heartbeat` so newly joined
    /// edges become schedulable without waiting for the next background tick.
    pub async fn register_edge(&self, req: RegisterEdgeRequest) -> ApiResult<RegisterEdgeResponse> {
        let resp = self.register_edge_sync(req)?;
        let _ = self.poll_once().await;
        let fleet_size = self.state.read().targets_by_endpoint.len();
        Ok(RegisterEdgeResponse {
            registered: resp.registered,
            fleet_size,
        })
    }

    /// Directly inject a synthetic `FleetSnapshot` for deterministic unit and integration tests.
    pub fn replace_snapshot(&self, mut snapshot: FleetSnapshot) {
        let mut guard = self.state.write();
        let next_seq = if snapshot.version > guard.snapshot_seq {
            snapshot.version
        } else {
            guard.snapshot_seq + 1
        };
        snapshot.version = next_seq;
        if snapshot.timestamp_ms == 0 {
            snapshot.timestamp_ms = now_epoch_ms();
        }
        snapshot.on_prem_utilization = compute_on_prem_utilization(&snapshot.edges);
        let (
            total_paused_sandboxes,
            total_auto_pause_count,
            total_auto_resume_count,
            total_reclaimed_bytes,
            total_paused_gib_hours_saved,
        ) = aggregate_pause_telemetry(&snapshot.edges);
        let (total_fncall_warm_hits, total_fncall_invocations) =
            aggregate_fncall_telemetry(&snapshot.edges);
        snapshot.total_paused_sandboxes = total_paused_sandboxes;
        snapshot.total_auto_pause_count = total_auto_pause_count;
        snapshot.total_auto_resume_count = total_auto_resume_count;
        snapshot.total_reclaimed_bytes = total_reclaimed_bytes;
        snapshot.total_paused_gib_hours_saved = total_paused_gib_hours_saved;
        snapshot.total_fncall_warm_hits = total_fncall_warm_hits;
        snapshot.total_fncall_invocations = total_fncall_invocations;

        for edge in &snapshot.edges {
            let ep = normalize_endpoint(&edge.endpoint);
            if !edge.edge_id.is_empty() && !ep.is_empty() {
                guard
                    .endpoints_by_edge_id
                    .insert(edge.edge_id.clone(), ep.clone());
                guard.targets_by_endpoint.insert(
                    ep.clone(),
                    RegisteredTarget {
                        endpoint: ep,
                        known_edge_id: Some(edge.edge_id.clone()),
                        is_cloud_hint: edge.is_cloud,
                        last_snapshot: Some(edge.clone()),
                    },
                );
            }
        }
        guard.aggregated_counts = aggregate_group_counts(&snapshot.edges);
        guard.snapshot_seq = next_seq;
        guard.latest_snapshot = snapshot;
    }

    /// Current monotonic `snapshot_seq` (`0` before the first poll cycle completes).
    pub fn snapshot_seq(&self) -> u64 {
        self.state.read().snapshot_seq
    }

    /// Read the latest cached `FleetSnapshot` in memory.
    pub fn snapshot(&self) -> FleetSnapshot {
        self.state.read().latest_snapshot.clone()
    }

    /// Read the latest `FleetSnapshot`, executing an initial poll if `snapshot_seq == 0`
    /// and seed targets are configured.
    pub async fn snapshot_or_initial_poll(&self) -> FleetSnapshot {
        {
            let guard = self.state.read();
            if guard.snapshot_seq > 0 || guard.targets_by_endpoint.is_empty() {
                return guard.latest_snapshot.clone();
            }
        }
        self.poll_once().await
    }

    /// O(1) resolution of `edge_id -> endpoint` from the in-memory routing map.
    pub fn resolve_edge_endpoint(&self, edge_id: &str) -> Option<String> {
        self.state.read().endpoints_by_edge_id.get(edge_id).cloned()
    }

    /// O(1) resolution of `edge_id -> endpoint`, falling back to a single cold-start poll if
    /// `WatcherService` has just started (`snapshot_seq == 0`) with configured seed targets.
    pub async fn resolve_edge_endpoint_or_poll(&self, edge_id: &str) -> Option<String> {
        if let Some(ep) = self.resolve_edge_endpoint(edge_id) {
            return Some(ep);
        }
        let needs_cold_poll = {
            let guard = self.state.read();
            guard.snapshot_seq == 0 && !guard.targets_by_endpoint.is_empty()
        };
        if needs_cold_poll {
            let _ = self.poll_once().await;
            return self.resolve_edge_endpoint(edge_id);
        }
        None
    }

    /// Aggregated sandbox counts across all healthy edges grouped by
    /// `(backend, edge_id, project_id, task_id)`.
    pub fn aggregated_counts(&self) -> Vec<SandboxGroupCount> {
        self.state.read().aggregated_counts.clone()
    }

    /// Aggregated sandbox counts summed by `(project_id, backend)` across the healthy fleet.
    pub fn counts_by_project_backend(&self) -> BTreeMap<(String, BackendKind), u32> {
        let guard = self.state.read();
        let mut map: BTreeMap<(String, BackendKind), u32> = BTreeMap::new();
        for g in &guard.aggregated_counts {
            let entry = map.entry((g.project_id.clone(), g.backend)).or_insert(0u32);
            *entry = entry.saturating_add(g.count);
        }
        map
    }

    /// Standalone Axum microservice router for `WatcherService`.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route(routes::HEALTHZ, get(healthz_handler))
            .route(routes::WATCHER_FLEET, get(get_fleet_handler))
            .route(routes::WATCHER_REGISTER_EDGE, post(register_edge_handler))
            .route(WATCHER_INTERNAL_POLL, post(poll_fleet_now_handler))
            .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES))
            .layer(TraceLayer::new_for_http())
            .with_state(Arc::clone(self))
    }

    /// Serve `WatcherService` as an independent HTTP microservice on `listener`.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        axum::serve(listener, self.router()).await
    }
}

async fn get_fleet_handler(State(watcher): State<Arc<WatcherService>>) -> Json<FleetSnapshot> {
    Json(watcher.snapshot_or_initial_poll().await)
}

async fn register_edge_handler(
    State(watcher): State<Arc<WatcherService>>,
    ApiJson(req): ApiJson<RegisterEdgeRequest>,
) -> ApiResult<Json<RegisterEdgeResponse>> {
    Ok(Json(watcher.register_edge(req).await?))
}

async fn poll_fleet_now_handler(
    State(watcher): State<Arc<WatcherService>>,
) -> Json<StampedFleetSnapshot> {
    let (snapshot, poll_started) = watcher.poll_once_stamped().await;
    Json(StampedFleetSnapshot {
        snapshot,
        poll_started,
    })
}
