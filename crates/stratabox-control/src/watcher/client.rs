//! Dual-mode (`InProcess` / `RemoteHttp`) client abstraction for [`super::WatcherService`].

use super::aggregate::normalize_endpoint;
use super::WatcherService;
use crate::util::{build_http_client, decode_upstream_response, CausalStamp};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{FleetSnapshot, RegisterEdgeRequest, RegisterEdgeResponse};
use stratabox_proto::routes;

/// Internal endpoint allowing `ApiServer` in remote-HTTP microservice mode to trigger an
/// immediate fresh fleet poll before retrying `IAM` quota authorization.
pub(crate) const WATCHER_INTERNAL_POLL: &str = "/v1/watcher/internal/poll";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StampedFleetSnapshot {
    pub snapshot: FleetSnapshot,
    pub poll_started: CausalStamp,
}

/// Allows `PlacementEngine` and `ApiServer` to read fleet snapshots and `{edge_id -> endpoint}`
/// mappings either directly in-process or from a remote `WatcherService` over HTTP.
#[derive(Clone)]
pub enum WatcherClient {
    InProcess(Arc<WatcherService>),
    RemoteHttp {
        endpoint: String,
        client: reqwest::Client,
        route_cache: Arc<RwLock<HashMap<String, String>>>,
    },
}

impl WatcherClient {
    pub fn in_process(watcher: Arc<WatcherService>) -> Self {
        Self::InProcess(watcher)
    }

    pub fn remote(endpoint: impl Into<String>) -> Self {
        Self::RemoteHttp {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            client: build_http_client(Some(Duration::from_secs(5))),
            route_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn fleet_snapshot(&self) -> ApiResult<FleetSnapshot> {
        match self {
            Self::InProcess(w) => Ok(w.snapshot_or_initial_poll().await),
            Self::RemoteHttp {
                endpoint,
                client,
                route_cache,
            } => {
                let url = format!("{endpoint}{}", routes::WATCHER_FLEET);
                let resp = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("Watcher service unreachable: {e}")))?;
                let snap: FleetSnapshot = decode_upstream_response(resp, None).await?;
                {
                    let mut cache = route_cache.write();
                    for edge in &snap.edges {
                        if !edge.edge_id.is_empty() && !edge.endpoint.is_empty() {
                            cache.insert(edge.edge_id.clone(), normalize_endpoint(&edge.endpoint));
                        }
                    }
                }
                Ok(snap)
            }
        }
    }

    /// Return the latest in-memory `FleetSnapshot` without blocking on network polls when in-process,
    /// or fetch from the remote `WatcherService` in microservices mode (used by `/metrics`).
    pub async fn latest_snapshot_for_metrics(&self) -> Option<FleetSnapshot> {
        match self {
            Self::InProcess(w) => Some(w.snapshot()),
            Self::RemoteHttp { .. } => self.fleet_snapshot().await.ok(),
        }
    }

    pub async fn poll_fleet_now(&self) -> ApiResult<(FleetSnapshot, CausalStamp)> {
        match self {
            Self::InProcess(w) => Ok(w.poll_once_stamped().await),
            Self::RemoteHttp {
                endpoint,
                client,
                route_cache,
            } => {
                let url = format!("{endpoint}{WATCHER_INTERNAL_POLL}");
                let resp = client
                    .post(&url)
                    .json(&serde_json::json!({}))
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("Watcher service unreachable: {e}")))?;
                let out: StampedFleetSnapshot = decode_upstream_response(resp, None).await?;
                {
                    let mut cache = route_cache.write();
                    for edge in &out.snapshot.edges {
                        if !edge.edge_id.is_empty() && !edge.endpoint.is_empty() {
                            cache.insert(edge.edge_id.clone(), normalize_endpoint(&edge.endpoint));
                        }
                    }
                }
                Ok((out.snapshot, out.poll_started))
            }
        }
    }

    pub async fn resolve_edge_endpoint(&self, edge_id: &str) -> ApiResult<Option<String>> {
        match self {
            Self::InProcess(w) => Ok(w.resolve_edge_endpoint_or_poll(edge_id).await),
            Self::RemoteHttp { route_cache, .. } => {
                if let Some(ep) = route_cache.read().get(edge_id).cloned() {
                    return Ok(Some(ep));
                }
                let _ = self.fleet_snapshot().await?;
                Ok(route_cache.read().get(edge_id).cloned())
            }
        }
    }

    pub async fn register_edge(&self, req: RegisterEdgeRequest) -> ApiResult<RegisterEdgeResponse> {
        match self {
            Self::InProcess(w) => w.register_edge(req).await,
            Self::RemoteHttp {
                endpoint,
                client,
                route_cache,
            } => {
                let edge_id = req.edge_id.clone();
                let edge_ep = normalize_endpoint(&req.endpoint);
                let url = format!("{endpoint}{}", routes::WATCHER_REGISTER_EDGE);
                let resp = client
                    .post(&url)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("Watcher service unreachable: {e}")))?;
                let out: RegisterEdgeResponse = decode_upstream_response(resp, None).await?;
                if out.registered && !edge_id.is_empty() && !edge_ep.is_empty() {
                    route_cache.write().insert(edge_id, edge_ep);
                }
                Ok(out)
            }
        }
    }
}
