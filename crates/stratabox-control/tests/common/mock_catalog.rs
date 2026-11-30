//! Mock edge handlers for layer catalog CRUD, OCI import, streaming upload, and VM snapshots.

use super::mock_edge::{MockEdgeState, StoredMockSandbox};
use axum::extract::{Path, Query, State};
use axum::Json;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    CloneSnapshotRequest, CreateSnapshotRequest, CreateSnapshotResponse, DeleteLayerResponse,
    DeleteSnapshotResponse, ImportOciLayerRequest, LayerInfo, LayerKind, ListLayersQuery,
    ListLayersResponse, ListSnapshotsResponse, OciRuntimeConfig, QoSClass, SandboxInfo,
    SandboxState, SnapshotInfo, SnapshotKind, UploadLayerRequest,
};
use stratabox_proto::now_epoch_ms;

fn mock_decode_layer_id(raw: &str) -> String {
    raw.trim_start_matches('/')
        .replace("%2F", "/")
        .replace("%2f", "/")
        .replace("%3A", ":")
        .replace("%3a", ":")
}

pub(super) async fn mock_edge_list_layers(
    State(st): State<Arc<MockEdgeState>>,
    Query(query): Query<ListLayersQuery>,
) -> Json<ListLayersResponse> {
    let mut layers: Vec<LayerInfo> = st
        .layers
        .iter()
        .map(|e| e.value().clone())
        .filter(|info| query.kind.is_none_or(|k| info.kind == k))
        .filter(|info| {
            query
                .prefix
                .as_deref()
                .is_none_or(|p| p.is_empty() || info.layer_id.starts_with(p))
        })
        .collect();
    layers.sort_by(|a, b| a.layer_id.cmp(&b.layer_id));
    Json(ListLayersResponse { layers })
}

pub(super) async fn mock_edge_upload_layer(
    State(st): State<Arc<MockEdgeState>>,
    Json(req): Json<UploadLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    if !req.overwrite && st.layers.contains_key(&req.layer_id) {
        return Err(ApiError::already_exists(format!(
            "layer '{}' already exists",
            req.layer_id
        )));
    }
    let raw = req
        .decode_archive()
        .map_err(|e| ApiError::invalid_argument(format!("bad archive_b64: {e}")))?;
    let info = LayerInfo {
        layer_id: req.layer_id.clone(),
        kind: req.kind,
        size_bytes: raw.len() as u64,
        sha256: format!("mock-sha-{}", raw.len()),
        edge_ids: vec![st.edge_id.clone()],
        oci_config: None,
    };
    st.layers.insert(req.layer_id.clone(), info.clone());
    let mut cached = st.cached_layers.write();
    if !cached.contains(&req.layer_id) {
        cached.push(req.layer_id);
    }
    Ok(Json(info))
}

pub(super) async fn mock_edge_import_oci(
    State(st): State<Arc<MockEdgeState>>,
    Json(req): Json<ImportOciLayerRequest>,
) -> ApiResult<Json<LayerInfo>> {
    let info = LayerInfo {
        layer_id: req.layer_id.clone(),
        kind: LayerKind::Base,
        size_bytes: 8192,
        sha256: format!("oci-{}", req.layer_id),
        edge_ids: vec![st.edge_id.clone()],
        oci_config: Some(OciRuntimeConfig {
            working_dir: Some("/workspace".to_string()),
            user: Some("builder".to_string()),
            env: BTreeMap::from([("SOURCE".to_string(), req.source)]),
            ..Default::default()
        }),
    };
    st.layers.insert(info.layer_id.clone(), info.clone());
    Ok(Json(info))
}

#[derive(serde::Deserialize)]
pub(super) struct MockStreamUploadQuery {
    layer_id: String,
    #[serde(default)]
    kind: LayerKind,
    #[serde(default)]
    format: String,
    #[serde(default)]
    overwrite: bool,
}

pub(super) async fn mock_edge_upload_layer_stream(
    State(st): State<Arc<MockEdgeState>>,
    Query(q): Query<MockStreamUploadQuery>,
    body: axum::body::Bytes,
) -> ApiResult<Json<LayerInfo>> {
    let _ = (q.format, q.overwrite);
    *st.last_stream_upload_bytes.write() = body.to_vec();
    let info = LayerInfo {
        layer_id: q.layer_id.clone(),
        kind: q.kind,
        size_bytes: body.len() as u64,
        sha256: format!("stream-{}", body.len()),
        edge_ids: vec![st.edge_id.clone()],
        oci_config: None,
    };
    st.layers.insert(info.layer_id.clone(), info.clone());
    Ok(Json(info))
}

pub(super) async fn mock_edge_get_layer(
    State(st): State<Arc<MockEdgeState>>,
    Path(raw_id): Path<String>,
) -> ApiResult<Json<LayerInfo>> {
    let lid = mock_decode_layer_id(&raw_id);
    let entry = st
        .layers
        .get(&lid)
        .ok_or_else(|| ApiError::not_found(format!("layer '{lid}' not found")))?;
    Ok(Json(entry.value().clone()))
}

pub(super) async fn mock_edge_delete_layer(
    State(st): State<Arc<MockEdgeState>>,
    Path(raw_id): Path<String>,
) -> Json<DeleteLayerResponse> {
    let lid = mock_decode_layer_id(&raw_id);
    let deleted = st.layers.remove(&lid).is_some();
    if deleted {
        st.cached_layers.write().retain(|l| l != &lid);
    }
    Json(DeleteLayerResponse {
        layer_id: lid,
        deleted,
        deleted_edges: if deleted {
            vec![st.edge_id.clone()]
        } else {
            Vec::new()
        },
    })
}

pub(super) async fn mock_edge_create_snapshot(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<CreateSnapshotRequest>,
) -> ApiResult<Json<CreateSnapshotResponse>> {
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let n = st.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let snapshot_id = req
        .snapshot_id
        .unwrap_or_else(|| format!("snap-{}-{n}", st.edge_id));
    if st.snapshots.contains_key(&snapshot_id) {
        return Err(ApiError::already_exists(format!(
            "snapshot '{snapshot_id}' already exists"
        )));
    }
    let parent_snapshot_id = if req.snapshot_kind == SnapshotKind::Diff {
        st.snapshots
            .iter()
            .find(|s| s.source_sandbox_id == entry.info.sandbox_id)
            .map(|s| s.snapshot_id.clone())
    } else {
        None
    };
    let mem_size_bytes = entry.info.memory_limit_mb.saturating_mul(1024 * 1024);
    let dirty_bytes = match req.snapshot_kind {
        SnapshotKind::Full => mem_size_bytes,
        SnapshotKind::Diff => (4 * 1024 * 1024u64).min(mem_size_bytes),
    };
    if !req.keep_running {
        entry.info.state = SandboxState::Paused;
    }
    let info = SnapshotInfo {
        snapshot_id: snapshot_id.clone(),
        source_sandbox_id: entry.info.sandbox_id.clone(),
        edge_id: st.edge_id.clone(),
        project_id: Some(entry.info.project_id.clone()),
        backend: entry.info.backend,
        snapshot_kind: req.snapshot_kind,
        parent_snapshot_id,
        mem_size_bytes,
        dirty_bytes,
        memory_limit_mb: entry.info.memory_limit_mb,
        cpu_cores_limit: entry.info.cpu_cores_limit,
        created_at_ms: now_epoch_ms(),
        labels: req.labels,
    };
    st.snapshots.insert(snapshot_id, info.clone());
    Ok(Json(CreateSnapshotResponse {
        snapshot: info,
        duration_ms: 4,
    }))
}

pub(super) async fn mock_edge_list_snapshots(
    State(st): State<Arc<MockEdgeState>>,
) -> Json<ListSnapshotsResponse> {
    let snapshots = st.snapshots.iter().map(|e| e.value().clone()).collect();
    Json(ListSnapshotsResponse { snapshots })
}

pub(super) async fn mock_edge_get_snapshot(
    State(st): State<Arc<MockEdgeState>>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<SnapshotInfo>> {
    st.snapshots
        .get(&snapshot_id)
        .map(|e| Json(e.value().clone()))
        .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))
}

pub(super) async fn mock_edge_delete_snapshot(
    State(st): State<Arc<MockEdgeState>>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<DeleteSnapshotResponse>> {
    if st.snapshots.remove(&snapshot_id).is_none() {
        return Err(ApiError::not_found(format!(
            "snapshot '{snapshot_id}' not found"
        )));
    }
    Ok(Json(DeleteSnapshotResponse {
        snapshot_id,
        deleted: true,
    }))
}

pub(super) async fn mock_edge_clone_snapshot(
    State(st): State<Arc<MockEdgeState>>,
    Path(snapshot_id): Path<String>,
    Json(req): Json<CloneSnapshotRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    let snap = st
        .snapshots
        .get(&snapshot_id)
        .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))?
        .clone();
    if st.force_503.load(Ordering::SeqCst) {
        return Err(
            ApiError::resource_exhausted("clone rejected (forced 503)").with_edge_id(&st.edge_id)
        );
    }
    *st.last_clone_restore_mode.write() = Some(req.restore_mode);

    let n = st.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let sandbox_id = SandboxId::new(&st.edge_id, snap.backend, format!("cln{n:08x}")).unwrap();
    let now = now_epoch_ms();
    let info = SandboxInfo {
        sandbox_id: sandbox_id.clone(),
        edge_id: st.edge_id.clone(),
        backend: snap.backend,
        state: SandboxState::Running,
        project_id: req.project_id.unwrap_or_else(|| "root".to_string()),
        task_id: req.task_id,
        qos_class: req.qos_class.unwrap_or(QoSClass::BE),
        gpu_mode: Default::default(),
        allocated_gpus: Vec::new(),
        memory_limit_mb: snap.memory_limit_mb,
        cpu_cores_limit: snap.cpu_cores_limit,
        ttl_running_stop: req.ttl_running_stop.unwrap_or(300),
        ttl_max_lifetime: req.ttl_max_lifetime.unwrap_or(14_400),
        init_user: "root".into(),
        base_layer: None,
        workspace_layers: Vec::new(),
        toolkit_layers: Vec::new(),
        network_rules: req.network_rules,
        custom_network_allowlist: req.custom_network_allowlist,
        knowledge_cutoff: req.knowledge_cutoff,
        blocked_repos: req.blocked_repos,
        created_at_ms: now,
        last_active_at_ms: now,
        idle_auto_pause_ms: req.idle_auto_pause_ms,
        pause_count: 0,
        auto_pause_count: 0,
        resume_count: 0,
        auto_resume_count: 0,
        reclaimed_bytes: 0,
        total_paused_ms: 0,
        restore_mode: Some(
            match req.restore_mode {
                stratabox_proto::models::SnapshotRestoreMode::Uffd => "uffd",
                stratabox_proto::models::SnapshotRestoreMode::File
                | stratabox_proto::models::SnapshotRestoreMode::Auto => "file",
            }
            .to_string(),
        ),
    };
    st.sandboxes.insert(
        sandbox_id.to_string(),
        StoredMockSandbox {
            info: info.clone(),
            files: Arc::new(DashMap::new()),
        },
    );
    Ok(Json(info))
}
