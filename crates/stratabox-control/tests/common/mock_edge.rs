//! Stateful in-memory Axum mock edge server and sandbox lifecycle handlers for control-plane tests.

#![allow(dead_code, unused_imports)]

use super::mock_catalog::{
    mock_edge_clone_snapshot, mock_edge_create_snapshot, mock_edge_delete_layer,
    mock_edge_delete_snapshot, mock_edge_get_layer, mock_edge_get_snapshot, mock_edge_import_oci,
    mock_edge_list_layers, mock_edge_list_snapshots, mock_edge_upload_layer,
    mock_edge_upload_layer_stream,
};
use super::mock_dataplane::{
    mock_edge_close_session, mock_edge_diff_files, mock_edge_download_tar, mock_edge_exec,
    mock_edge_file_batch_write, mock_edge_file_delete, mock_edge_file_list, mock_edge_file_read,
    mock_edge_file_stat, mock_edge_file_write, mock_edge_fncall, mock_edge_http_proxy,
    mock_edge_network_rules, mock_edge_pack_diff, mock_edge_pause, mock_edge_resume,
    mock_edge_stream_input, mock_edge_stream_kill, mock_edge_stream_poll, mock_edge_stream_start,
};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use stratabox_proto::constants::MAX_RPC_FRAME_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, EdgeHeartbeatSnapshot, LayerInfo, LayerKind,
    ListSandboxesQuery, ListSandboxesResponse, SandboxGroupCount, SandboxInfo, SandboxState,
    SnapshotInfo, SnapshotRestoreMode, StopSandboxResponse,
};
use stratabox_proto::{now_epoch_ms, routes};
use tokio::net::TcpListener;
use tokio::task::AbortHandle;

#[derive(Clone)]
pub struct StoredMockSandbox {
    pub info: SandboxInfo,
    pub files: Arc<DashMap<String, Vec<u8>>>,
}

pub struct MockEdgeState {
    pub edge_id: String,
    pub endpoint: RwLock<String>,
    pub is_cloud: bool,
    pub healthy: AtomicBool,
    pub force_503: AtomicBool,
    pub supported_backends: Vec<BackendKind>,
    pub hardware_tags: Vec<String>,
    pub cached_layers: RwLock<Vec<String>>,
    /// When `true` (default), `GET /v1/edge/heartbeat` advertises all snapshot IDs in `snapshots`.
    /// Tests may set `false` to simulate legacy edges that do not populate `cached_snapshots`.
    pub advertise_cached_snapshots: AtomicBool,
    pub cpu_utilization: RwLock<f64>,
    pub cpu_cores_total: u32,
    pub memory_used_override_mb: RwLock<Option<u64>>,
    pub memory_total_mb: u64,
    pub active_override: RwLock<Option<u32>>,
    pub max_sandboxes: u32,
    pub create_calls: AtomicUsize,
    pub fncall_calls: AtomicUsize,
    pub layers: DashMap<String, LayerInfo>,
    pub sandboxes: DashMap<String, StoredMockSandbox>,
    pub snapshots: DashMap<String, SnapshotInfo>,
    pub last_clone_restore_mode: RwLock<Option<SnapshotRestoreMode>>,
    pub seq: AtomicU32,
    pub auto_pause_count: AtomicU64,
    pub auto_resume_count: AtomicU64,
    pub reclaimed_bytes_total: AtomicU64,
    pub paused_gib_hours_saved: RwLock<f64>,
    pub last_exec_timeout_ms: AtomicU64,
    pub last_stream_upload_bytes: RwLock<Vec<u8>>,
}

pub struct RunningMockEdge {
    pub state: Arc<MockEdgeState>,
    pub url: String,
    pub abort: AbortHandle,
}

impl Drop for RunningMockEdge {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

impl RunningMockEdge {
    pub async fn spawn(
        edge_id: &str,
        is_cloud: bool,
        max_sandboxes: u32,
        memory_total_mb: u64,
        cached_layers: Vec<String>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock edge");
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");

        let layers = DashMap::new();
        for lid in &cached_layers {
            let kind = if lid.starts_with("base/") || lid.starts_with("base:") {
                LayerKind::Base
            } else if lid.starts_with("tk/") || lid.starts_with("toolkit/") {
                LayerKind::Toolkit
            } else {
                LayerKind::Workspace
            };
            layers.insert(
                lid.clone(),
                LayerInfo {
                    layer_id: lid.clone(),
                    kind,
                    size_bytes: 4096,
                    sha256: format!("sha256-{edge_id}-{lid}"),
                    edge_ids: vec![edge_id.to_string()],
                    oci_config: None,
                },
            );
        }

        let state = Arc::new(MockEdgeState {
            edge_id: edge_id.to_string(),
            endpoint: RwLock::new(url.clone()),
            is_cloud,
            healthy: AtomicBool::new(true),
            force_503: AtomicBool::new(false),
            supported_backends: BackendKind::ALL.to_vec(),
            hardware_tags: vec!["cpu".into(), "kvm".into(), "gpu".into()],
            cached_layers: RwLock::new(cached_layers),
            advertise_cached_snapshots: AtomicBool::new(true),
            cpu_utilization: RwLock::new(0.05),
            cpu_cores_total: 64,
            memory_used_override_mb: RwLock::new(None),
            memory_total_mb,
            active_override: RwLock::new(None),
            max_sandboxes,
            create_calls: AtomicUsize::new(0),
            fncall_calls: AtomicUsize::new(0),
            layers,
            sandboxes: DashMap::new(),
            snapshots: DashMap::new(),
            last_clone_restore_mode: RwLock::new(None),
            seq: AtomicU32::new(0),
            auto_pause_count: AtomicU64::new(0),
            auto_resume_count: AtomicU64::new(0),
            reclaimed_bytes_total: AtomicU64::new(0),
            paused_gib_hours_saved: RwLock::new(0.0),
            last_exec_timeout_ms: AtomicU64::new(0),
            last_stream_upload_bytes: RwLock::new(Vec::new()),
        });

        let router = Router::new()
            .route(routes::EDGE_HEARTBEAT, get(mock_edge_heartbeat))
            .route(
                routes::EDGE_LAYERS,
                get(mock_edge_list_layers).post(mock_edge_upload_layer),
            )
            .route(routes::EDGE_LAYERS_IMPORT_OCI, post(mock_edge_import_oci))
            .route(
                routes::EDGE_LAYERS_UPLOAD,
                post(mock_edge_upload_layer_stream).layer(DefaultBodyLimit::disable()),
            )
            .route(
                routes::EDGE_LAYER_BY_ID,
                get(mock_edge_get_layer).delete(mock_edge_delete_layer),
            )
            .route(
                routes::EDGE_SANDBOXES,
                get(mock_edge_list_sandboxes).post(mock_edge_create_sandbox),
            )
            .route(
                routes::EDGE_SANDBOX_BY_ID,
                get(mock_edge_get_sandbox).delete(mock_edge_delete_sandbox),
            )
            .route(routes::EDGE_SANDBOX_EXEC, post(mock_edge_exec))
            .route(
                routes::EDGE_SANDBOX_STREAM_START,
                post(mock_edge_stream_start),
            )
            .route(
                routes::EDGE_SANDBOX_STREAM_INPUT,
                post(mock_edge_stream_input),
            )
            .route(
                routes::EDGE_SANDBOX_STREAM_POLL,
                post(mock_edge_stream_poll),
            )
            .route(
                routes::EDGE_SANDBOX_STREAM_KILL,
                post(mock_edge_stream_kill),
            )
            .route(routes::EDGE_SANDBOX_FILE_WRITE, post(mock_edge_file_write))
            .route(
                routes::EDGE_SANDBOX_FILES_BATCH_WRITE,
                post(mock_edge_file_batch_write),
            )
            .route(
                routes::EDGE_SANDBOX_FILES_DOWNLOAD_TAR,
                post(mock_edge_download_tar),
            )
            .route(routes::EDGE_SANDBOX_FILE_READ, post(mock_edge_file_read))
            .route(routes::EDGE_SANDBOX_FILE_LIST, post(mock_edge_file_list))
            .route(routes::EDGE_SANDBOX_FILE_STAT, post(mock_edge_file_stat))
            .route(
                routes::EDGE_SANDBOX_FILE_DELETE,
                post(mock_edge_file_delete),
            )
            .route(routes::EDGE_SANDBOX_DIFF_FILES, get(mock_edge_diff_files))
            .route(routes::EDGE_SANDBOX_HTTP_PROXY, post(mock_edge_http_proxy))
            .route(
                routes::EDGE_SANDBOX_SESSION_CLOSE,
                post(mock_edge_close_session),
            )
            .route(routes::EDGE_SANDBOX_PAUSE, post(mock_edge_pause))
            .route(routes::EDGE_SANDBOX_RESUME, post(mock_edge_resume))
            .route(routes::EDGE_SANDBOX_PACK_DIFF, post(mock_edge_pack_diff))
            .route(
                routes::EDGE_SANDBOX_NETWORK_RULES,
                patch(mock_edge_network_rules),
            )
            .route(
                routes::EDGE_SANDBOX_SNAPSHOTS,
                post(mock_edge_create_snapshot),
            )
            .route(routes::EDGE_SNAPSHOTS, get(mock_edge_list_snapshots))
            .route(
                routes::EDGE_SNAPSHOT_BY_ID,
                get(mock_edge_get_snapshot).delete(mock_edge_delete_snapshot),
            )
            .route(routes::EDGE_SNAPSHOT_CLONE, post(mock_edge_clone_snapshot))
            .route(routes::EDGE_FNCALL_INVOKE, post(mock_edge_fncall))
            .layer(DefaultBodyLimit::max(MAX_RPC_FRAME_BYTES))
            .with_state(Arc::clone(&state));

        let join = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            state,
            url,
            abort: join.abort_handle(),
        }
    }
}

pub async fn spawn_router_server(router: Router) -> (String, AbortHandle) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test control server");
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let join = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (url, join.abort_handle())
}

async fn mock_edge_heartbeat(
    State(st): State<Arc<MockEdgeState>>,
) -> ApiResult<Json<EdgeHeartbeatSnapshot>> {
    let mut grouped: BTreeMap<(BackendKind, String, Option<String>), u32> = BTreeMap::new();
    let mut live_count = 0u32;
    let mut mem_used = 0u64;

    for entry in st.sandboxes.iter() {
        if !entry.info.state.is_terminal() {
            live_count += 1;
            mem_used = mem_used.saturating_add(entry.info.memory_limit_mb);
            let key = (
                entry.info.backend,
                entry.info.project_id.clone(),
                entry.info.task_id.clone(),
            );
            *grouped.entry(key).or_insert(0) += 1;
        }
    }

    let active_sandboxes = st.active_override.read().unwrap_or(live_count);
    let memory_used_mb = st.memory_used_override_mb.read().unwrap_or(mem_used);
    let counts_by_group = grouped
        .into_iter()
        .map(
            |((backend, project_id, task_id), count)| SandboxGroupCount {
                backend,
                edge_id: st.edge_id.clone(),
                project_id,
                task_id,
                count,
            },
        )
        .collect();

    let cached_snapshots = if st.advertise_cached_snapshots.load(Ordering::SeqCst) {
        let mut snaps: Vec<String> = st.snapshots.iter().map(|e| e.key().clone()).collect();
        snaps.sort();
        snaps
    } else {
        Vec::new()
    };

    Ok(Json(EdgeHeartbeatSnapshot {
        edge_id: st.edge_id.clone(),
        healthy: st.healthy.load(Ordering::SeqCst),
        endpoint: st.endpoint.read().clone(),
        is_cloud: st.is_cloud,
        supported_backends: st.supported_backends.clone(),
        hardware_tags: st.hardware_tags.clone(),
        cached_layers: st.cached_layers.read().clone(),
        cached_snapshots,
        cpu_utilization: *st.cpu_utilization.read(),
        cpu_cores_total: st.cpu_cores_total,
        memory_used_mb,
        memory_total_mb: st.memory_total_mb,
        active_sandboxes,
        max_sandboxes: st.max_sandboxes,
        counts_by_group,
        timestamp_ms: now_epoch_ms(),
        paused_sandboxes: st
            .sandboxes
            .iter()
            .filter(|e| e.info.state == SandboxState::Paused)
            .count() as u32,
        auto_pause_count: st.auto_pause_count.load(Ordering::SeqCst),
        auto_resume_count: st.auto_resume_count.load(Ordering::SeqCst),
        reclaimed_bytes_total: st.reclaimed_bytes_total.load(Ordering::SeqCst),
        paused_gib_hours_saved: *st.paused_gib_hours_saved.read(),
        fncall_warm_pool: 0,
        fncall_warm_hits: 0,
        fncall_invocations: 0,
        host_resources: None,
    }))
}

async fn mock_edge_create_sandbox(
    State(st): State<Arc<MockEdgeState>>,
    Json(mut req): Json<CreateSandboxRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    st.create_calls.fetch_add(1, Ordering::SeqCst);

    if let Some(ref snap_id) = req.from_snapshot_id {
        let snap = st
            .snapshots
            .get(snap_id)
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{snap_id}' not found")))?
            .clone();
        req.backend = snap.backend;
        req.memory_limit_mb = snap.memory_limit_mb;
        req.cpu_cores_limit = snap.cpu_cores_limit;
        *st.last_clone_restore_mode.write() = Some(req.snapshot_restore_mode.unwrap_or_default());
    }

    if st.force_503.load(Ordering::SeqCst) {
        return Err(
            ApiError::resource_exhausted("node-local admission rejected (forced 503)")
                .with_edge_id(&st.edge_id),
        );
    }

    let live_count = st
        .sandboxes
        .iter()
        .filter(|e| !e.info.state.is_terminal())
        .count() as u32;
    if live_count >= st.max_sandboxes {
        return Err(ApiError::resource_exhausted(format!(
            "edge '{}' active sandboxes ({live_count}/{}) at capacity",
            st.edge_id, st.max_sandboxes
        ))
        .with_edge_id(&st.edge_id));
    }

    let n = st.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let sandbox_id = SandboxId::new(&st.edge_id, req.backend, format!("uid{n:08x}")).unwrap();
    let now = now_epoch_ms();
    let info = SandboxInfo {
        sandbox_id: sandbox_id.clone(),
        edge_id: st.edge_id.clone(),
        backend: req.backend,
        state: SandboxState::Running,
        project_id: req.project_id.unwrap_or_else(|| "root".to_string()),
        task_id: req.task_id,
        qos_class: req.qos_class,
        gpu_mode: req.gpu_mode,
        allocated_gpus: Vec::new(),
        memory_limit_mb: req.memory_limit_mb,
        cpu_cores_limit: req.cpu_cores_limit,
        ttl_running_stop: req.ttl_running_stop,
        ttl_max_lifetime: req.ttl_max_lifetime,
        init_user: req.init_user,
        base_layer: req.base_layer.or(req.container_image),
        workspace_layers: req.workspace_layers,
        toolkit_layers: req.toolkit_layers,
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
        restore_mode: req.snapshot_restore_mode.map(|m| match m {
            SnapshotRestoreMode::Uffd => "uffd".to_string(),
            SnapshotRestoreMode::File | SnapshotRestoreMode::Auto => "file".to_string(),
        }),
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

async fn mock_edge_get_sandbox(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<SandboxInfo>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    Ok(Json(entry.info.clone()))
}

async fn mock_edge_delete_sandbox(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<StopSandboxResponse>> {
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    entry.info.state = SandboxState::Stopped;
    Ok(Json(StopSandboxResponse {
        sandbox_id: entry.info.sandbox_id.clone(),
        state: SandboxState::Stopped,
    }))
}

async fn mock_edge_list_sandboxes(
    State(st): State<Arc<MockEdgeState>>,
    Query(query): Query<ListSandboxesQuery>,
) -> Json<ListSandboxesResponse> {
    let mut sandboxes: Vec<SandboxInfo> = st
        .sandboxes
        .iter()
        .map(|e| e.value().info.clone())
        .filter(|s| query.include_stopped || !s.state.is_terminal())
        .filter(|s| {
            query
                .project_id
                .as_deref()
                .is_none_or(|p| s.project_id == p)
        })
        .filter(|s| query.state.is_none_or(|st| s.state == st))
        .filter(|s| query.backend.is_none_or(|b| s.backend == b))
        .filter(|s| {
            query
                .task_id
                .as_deref()
                .is_none_or(|t| s.task_id.as_deref() == Some(t))
        })
        .collect();
    sandboxes.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
    Json(ListSandboxesResponse { sandboxes })
}
