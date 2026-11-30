//! VM snapshot CRUD, multi-edge owner discovery with bounded soft hint caching, and
//! cross-sandbox clone routing (`/v1/snapshots`).

mod handlers;
pub(super) use handlers::*;

use super::ApiServer;
use crate::util::{decode_upstream_response, map_edge_transport_error};
use axum::body::Bytes;
use axum::http::HeaderMap;
use serde::de::DeserializeOwned;
use std::path::PathBuf;
use std::time::Duration;
use stratabox_proto::constants::{DEFAULT_CREATE_TIMEOUT_MS, HEADER_SNAPSHOT_SOURCE};
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use stratabox_proto::iam::{AuthContext, Permission};
use stratabox_proto::models::{
    CloneSnapshotRequest, PlacementSelectRequest, PlacementSelectResponse, SandboxInfo,
    SnapshotChunkManifest, SnapshotInfo,
};
use stratabox_proto::routes;

const MAX_SNAPSHOT_HINT_ENTRIES: usize = 4096;

/// Resolved placement strategy for a snapshot-backed `POST /v1/sandboxes` (`from_snapshot_id`) request.
pub(super) enum SnapshotPlacementTarget {
    /// One or more healthy edges advertise `snapshot_id` in `FleetSnapshot::edges[*].cached_snapshots`;
    /// schedule across all eligible owning edges via `PlacementEngine` (Power-of-k + 503 retry).
    FleetScheduled { snap: SnapshotInfo },
    /// No healthy edge currently advertises `snapshot_id` in `cached_snapshots` (e.g. before the
    /// next Watcher heartbeat poll or legacy edge); route directly to the single discovered owner.
    DirectOwner {
        edge_id: String,
        endpoint: String,
        snap: SnapshotInfo,
    },
}

/// Resolved cluster-wide snapshot metadata and optional peer source endpoint for stateless
/// `POST /v1/snapshots/{snapshot_id}/clone` and cross-edge `fork` overflow scheduling.
#[derive(Debug, Clone)]
pub(super) struct ResolvedClusterSnapshot {
    pub owner_edge_id: Option<String>,
    pub owner_endpoint: Option<String>,
    pub snap: SnapshotInfo,
    pub advertised_in_fleet: bool,
}

fn read_shared_catalog_snapshot_info(snapshot_id: &str) -> Option<SnapshotInfo> {
    let raw_dir = std::env::var("STRATABOX_SNAPSHOT_SHARED_DIR").ok()?;
    let trimmed = raw_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let manifest_path = PathBuf::from(trimmed)
        .join(snapshot_id)
        .join("chunk_manifest.json");
    let bytes = std::fs::read(manifest_path).ok()?;
    let manifest: SnapshotChunkManifest = serde_json::from_slice(&bytes).ok()?;
    Some(manifest.info)
}

fn parse_optional_json<T: DeserializeOwned>(body: Bytes) -> ApiResult<T> {
    let slice = if body.is_empty() {
        b"{}".as_slice()
    } else {
        body.as_ref()
    };
    serde_json::from_slice::<T>(slice)
        .map_err(|e| ApiError::invalid_argument(format!("invalid JSON payload: {e}")))
}

impl ApiServer {
    pub(super) fn cache_snapshot_edge(&self, snapshot_id: String, edge_id: String) {
        if self.snapshot_edges.len() >= MAX_SNAPSHOT_HINT_ENTRIES
            && !self.snapshot_edges.contains_key(&snapshot_id)
        {
            if let Some(victim) = self.snapshot_edges.iter().next().map(|e| e.key().clone()) {
                self.snapshot_edges.remove(&victim);
            }
        }
        self.snapshot_edges.insert(snapshot_id, edge_id);
    }

    pub(self) async fn require_snapshot_create_auth(&self, headers: &HeaderMap) -> ApiResult<AuthContext> {
        let token = self.extract_bearer_or_record(headers)?;
        let auth = self
            .iam
            .authenticate_and_check(&token, None, None)
            .await
            .inspect_err(|e| self.observe_iam_error(e))?;
        if !auth.permissions.contains(&Permission::Pause)
            && !auth.permissions.contains(&Permission::PackDiff)
        {
            self.metrics.record_iam_auth_failure("forbidden");
            tracing::warn!(
                reason = "forbidden",
                project_id = %auth.project_id,
                principal = %auth.principal,
                status = 403u16,
                "rejected snapshot create: principal lacks Pause or PackDiff permission"
            );
            return Err(ApiError::forbidden(format!(
                "principal '{}' lacks Pause or PackDiff permission required to create snapshots",
                auth.principal
            )));
        }
        Ok(auth)
    }

    /// Locate the healthy edge owning `snapshot_id`, consulting the soft `snapshot_edges` hint
    /// cache first and falling back to parallel bounded-timeout healthy-edge discovery on miss.
    pub(super) async fn locate_snapshot_owner(
        &self,
        snapshot_id: &str,
        encoded_id: &str,
    ) -> ApiResult<(String, String, SnapshotInfo)> {
        let public_path = format!("/v1/snapshots/{encoded_id}");
        let timeout = self.fanout_timeout();

        if let Some(cached_edge_id) = self.snapshot_edges.get(snapshot_id).map(|e| e.clone()) {
            if let Ok(Some(endpoint)) = self.watcher.resolve_edge_endpoint(&cached_edge_id).await {
                let url = routes::to_edge_url(&endpoint, &public_path);
                if let Ok(resp) = self.http_client.get(&url).timeout(timeout).send().await {
                    if resp.status().is_success() {
                        if let Ok(mut info) = resp.json::<SnapshotInfo>().await {
                            if info.edge_id.is_empty() {
                                info.edge_id = cached_edge_id.clone();
                            }
                            return Ok((cached_edge_id, endpoint, info));
                        }
                    }
                }
            }
            self.snapshot_edges.remove(snapshot_id);
        }

        let mut matches = self
            .fanout_healthy_edges(|(edge_id, endpoint)| {
                let client = self.http_client.clone();
                let url = routes::to_edge_url(&endpoint, &public_path);
                async move {
                    match client.get(&url).timeout(timeout).send().await {
                        Ok(resp) if resp.status().is_success() => resp
                            .json::<SnapshotInfo>()
                            .await
                            .ok()
                            .map(|info| (edge_id, endpoint, info)),
                        _ => None,
                    }
                }
            })
            .await?;
        matches.sort_by(|a, b| a.0.cmp(&b.0));

        if let Some((edge_id, endpoint, mut info)) = matches.into_iter().next() {
            if info.edge_id.is_empty() {
                info.edge_id = edge_id.clone();
            }
            self.cache_snapshot_edge(snapshot_id.to_string(), edge_id.clone());
            Ok((edge_id, endpoint, info))
        } else {
            Err(ApiError::not_found(format!(
                "snapshot '{snapshot_id}' not found"
            )))
        }
    }

    /// Resolve snapshot metadata and choose between fleet-wide Power-of-k scheduling (when one or
    /// more healthy edges advertise `snapshot_id` in `cached_snapshots`) and direct single-owner
    /// fallback via [`Self::locate_snapshot_owner`].
    pub(super) async fn resolve_snapshot_for_placement(
        &self,
        snapshot_id: &str,
        encoded_id: &str,
    ) -> ApiResult<SnapshotPlacementTarget> {
        let fleet = self.watcher.fleet_snapshot().await?;
        let mut advertised: Vec<(String, String)> = fleet
            .edges
            .into_iter()
            .filter(|e| {
                e.healthy
                    && !e.endpoint.is_empty()
                    && e.cached_snapshots.iter().any(|s| s == snapshot_id)
            })
            .map(|e| (e.edge_id, e.endpoint))
            .collect();

        if !advertised.is_empty() {
            // Prefer probing the cached hint edge first when it is among the advertising edges.
            if let Some(hint_edge_id) = self.snapshot_edges.get(snapshot_id).map(|e| e.clone()) {
                if let Some(pos) = advertised.iter().position(|(id, _)| id == &hint_edge_id) {
                    if pos > 0 {
                        advertised.swap(0, pos);
                    }
                }
            }

            let public_path = format!("/v1/snapshots/{encoded_id}");
            let timeout = self.fanout_timeout();
            for (edge_id, endpoint) in advertised {
                let url = routes::to_edge_url(&endpoint, &public_path);
                if let Ok(resp) = self.http_client.get(&url).timeout(timeout).send().await {
                    if resp.status().is_success() {
                        if let Ok(mut info) = resp.json::<SnapshotInfo>().await {
                            if info.edge_id.is_empty() {
                                info.edge_id = edge_id.clone();
                            }
                            self.cache_snapshot_edge(snapshot_id.to_string(), edge_id);
                            return Ok(SnapshotPlacementTarget::FleetScheduled { snap: info });
                        }
                    }
                }
            }
        }

        let (edge_id, endpoint, snap) = self.locate_snapshot_owner(snapshot_id, encoded_id).await?;
        Ok(SnapshotPlacementTarget::DirectOwner {
            edge_id,
            endpoint,
            snap,
        })
    }

    /// Resolve snapshot metadata across advertising edges, healthy-edge fanout, or shared snapshot
    /// catalog for cluster-wide stateless `POST /v1/snapshots/{snapshot_id}/clone` placement.
    pub(super) async fn resolve_snapshot_for_cluster_clone(
        &self,
        snapshot_id: &str,
        encoded_id: &str,
    ) -> ApiResult<ResolvedClusterSnapshot> {
        let fleet = self.watcher.fleet_snapshot().await?;
        let mut advertised: Vec<(String, String)> = fleet
            .edges
            .into_iter()
            .filter(|e| {
                e.healthy
                    && !e.endpoint.is_empty()
                    && e.cached_snapshots.iter().any(|s| s == snapshot_id)
            })
            .map(|e| (e.edge_id, e.endpoint))
            .collect();

        if !advertised.is_empty() {
            if let Some(hint_edge_id) = self.snapshot_edges.get(snapshot_id).map(|e| e.clone()) {
                if let Some(pos) = advertised.iter().position(|(id, _)| id == &hint_edge_id) {
                    if pos > 0 {
                        advertised.swap(0, pos);
                    }
                }
            }

            let public_path = format!("/v1/snapshots/{encoded_id}");
            let timeout = self.fanout_timeout();
            for (edge_id, endpoint) in advertised {
                let url = routes::to_edge_url(&endpoint, &public_path);
                if let Ok(resp) = self.http_client.get(&url).timeout(timeout).send().await {
                    if resp.status().is_success() {
                        if let Ok(mut info) = resp.json::<SnapshotInfo>().await {
                            if info.edge_id.is_empty() {
                                info.edge_id = edge_id.clone();
                            }
                            self.cache_snapshot_edge(snapshot_id.to_string(), edge_id.clone());
                            return Ok(ResolvedClusterSnapshot {
                                owner_edge_id: Some(edge_id),
                                owner_endpoint: Some(endpoint),
                                snap: info,
                                advertised_in_fleet: true,
                            });
                        }
                    }
                }
            }
        }

        match self.locate_snapshot_owner(snapshot_id, encoded_id).await {
            Ok((edge_id, endpoint, snap)) => Ok(ResolvedClusterSnapshot {
                owner_edge_id: Some(edge_id),
                owner_endpoint: Some(endpoint),
                snap,
                advertised_in_fleet: false,
            }),
            Err(err) if err.code == ErrorCode::NotFound => {
                if let Some(shared_info) = read_shared_catalog_snapshot_info(snapshot_id) {
                    Ok(ResolvedClusterSnapshot {
                        owner_edge_id: None,
                        owner_endpoint: None,
                        snap: shared_info,
                        advertised_in_fleet: false,
                    })
                } else {
                    Err(err)
                }
            }
            Err(other) => Err(other),
        }
    }

    /// Schedule and execute one snapshot clone across the cluster via `PlacementEngine` (giving
    /// warm-cache affinity to nodes advertising `snapshot_id` and seamlessly scaling out onto
    /// cold nodes via `x-stratabox-snapshot-source` / SharedDir / S3 when warm nodes are full).
    pub(super) async fn execute_cluster_snapshot_clone(
        &self,
        snapshot_id: &str,
        encoded_id: &str,
        resolved: &ResolvedClusterSnapshot,
        req: &CloneSnapshotRequest,
        project_id: &str,
        try_unadvertised_owner_first: bool,
    ) -> ApiResult<(SandboxInfo, u32)> {
        let clone_timeout = Duration::from_millis(DEFAULT_CREATE_TIMEOUT_MS.saturating_add(5_000));
        let clone_path = format!("/v1/snapshots/{encoded_id}/clone");
        let mut exclude_edges: Vec<String> = Vec::new();
        let mut last_retryable_err: Option<ApiError> = None;
        let mut placement_retries: u32 = 0;

        let send_clone_to_edge = |edge_id: String, endpoint: String| {
            let client = self.http_client.clone();
            let url = routes::to_edge_url(&endpoint, &clone_path);
            let req_clone = req.clone();
            let peer_src = resolved
                .owner_endpoint
                .as_deref()
                .filter(|ep| ep.trim_end_matches('/') != endpoint.trim_end_matches('/'))
                .map(str::to_string);
            async move {
                let mut builder = client.post(&url).timeout(clone_timeout).json(&req_clone);
                if let Some(src) = peer_src {
                    builder = builder.header(HEADER_SNAPSHOT_SOURCE, src);
                }
                match builder.send().await {
                    Ok(resp) => decode_upstream_response::<SandboxInfo>(resp, Some(&edge_id)).await,
                    Err(e) => Err(map_edge_transport_error(e, &edge_id, true)),
                }
            }
        };

        // When `Watcher` has not yet polled `cached_snapshots` for `owner_edge_id` (or on legacy
        // edges that omit `cached_snapshots`), try the warm owner first if it has capacity in `FleetSnapshot`.
        if try_unadvertised_owner_first && !resolved.advertised_in_fleet {
            if let (Some(owner_id), Some(owner_ep)) =
                (&resolved.owner_edge_id, &resolved.owner_endpoint)
            {
                let owner_has_headroom = self
                    .watcher
                    .fleet_snapshot()
                    .await
                    .ok()
                    .and_then(|f| f.edges.into_iter().find(|e| &e.edge_id == owner_id))
                    .is_some_and(|e| {
                        e.healthy
                            && e.max_sandboxes > 0
                            && e.active_sandboxes < e.max_sandboxes
                            && (resolved.snap.memory_limit_mb == 0
                                || e.memory_total_mb == 0
                                || e.memory_used_mb
                                    .saturating_add(resolved.snap.memory_limit_mb)
                                    <= e.memory_total_mb)
                    });

                if owner_has_headroom {
                    match send_clone_to_edge(owner_id.clone(), owner_ep.clone()).await {
                        Ok(info) => return Ok((info, 0)),
                        Err(edge_err) if edge_err.is_placement_retryable() => {
                            placement_retries = placement_retries.saturating_add(1);
                            self.metrics.record_placement_retry();
                            exclude_edges.push(owner_id.clone());
                            last_retryable_err = Some(edge_err);
                        }
                        Err(fatal_err) => {
                            self.metrics.record_placement_failure("edge_rejected");
                            return Err(fatal_err);
                        }
                    }
                } else {
                    exclude_edges.push(owner_id.clone());
                }
            }
        }

        let max_attempts = self.config.max_placement_retries.saturating_add(2);
        for attempt in 0..=max_attempts {
            let select_req = PlacementSelectRequest {
                backend: resolved.snap.backend,
                hardware_tags: Vec::new(),
                required_layers: Vec::new(),
                required_snapshot_id: None,
                memory_limit_mb: resolved.snap.memory_limit_mb,
                cpu_cores_limit: resolved.snap.cpu_cores_limit.max(1),
                exclude_edges: exclude_edges.clone(),
                ..Default::default()
            };

            let selected: PlacementSelectResponse = match self
                .placement
                .select_for_snapshot_clone(&select_req, snapshot_id)
                .await
            {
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
                    return Err(last_retryable_err.unwrap_or(place_err));
                }
            };

            match send_clone_to_edge(selected.edge_id.clone(), selected.endpoint.clone()).await {
                Ok(info) => {
                    tracing::info!(
                        sandbox_id = %info.sandbox_id,
                        edge_id = %info.edge_id,
                        project_id = %project_id,
                        backend = %resolved.snap.backend,
                        snapshot_id = %snapshot_id,
                        restore_mode = ?info.restore_mode,
                        is_cloud = selected.is_cloud,
                        placement_retries,
                        status = 200u16,
                        "cloned sandbox from snapshot via cluster placement engine"
                    );
                    return Ok((info, placement_retries));
                }
                Err(edge_err) => {
                    let is_cold_not_found = edge_err.code == ErrorCode::NotFound
                        && resolved.owner_edge_id.as_deref() != Some(selected.edge_id.as_str());

                    if is_cold_not_found {
                        if !exclude_edges.contains(&selected.edge_id) {
                            exclude_edges.push(selected.edge_id);
                        }
                        continue;
                    }

                    if edge_err.is_placement_retryable()
                        && attempt < self.config.max_placement_retries
                    {
                        placement_retries = placement_retries.saturating_add(1);
                        self.metrics.record_placement_retry();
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
                    return Err(edge_err);
                }
            }
        }

        self.metrics.record_placement_failure("retries_exhausted");
        Err(last_retryable_err
            .unwrap_or_else(|| ApiError::resource_exhausted("snapshot clone placement retries exhausted")))
    }
}

