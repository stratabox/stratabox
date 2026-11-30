//! Multi-edge integration tests for cross-node snapshot cloning and `fork` overflow in `stratabox-control`:
//! 1. Cross-node stateless `POST /v1/snapshots/{snapshot_id}/clone` (`PlacementEngine` +
//!    `x-stratabox-snapshot-source` 256 KiB HTTP `Range` chunk pulling):
//!    - Snapshot created on `edge-01` (`max_sandboxes = 1`, full with parent VM) is scheduled
//!      by `PlacementEngine` onto cold `edge-02`:
//!      * 1st clone on `edge-02` reports `restore_mode == Some("uffd")` with intact workspace &
//!        live session state.
//!      * Background local materialization finishes on `edge-02`.
//!      * 2nd clone on `edge-02` reports `restore_mode == Some("file")`.
//! 2. `POST /v1/sandboxes/{id}/fork` (`count: 8`):
//!    - Partial IAM quota rollback when `fork(10)` exceeds `max_sandboxes_total` (`429`), leaving
//!      zero leaked reservations so a subsequent `fork(8)` immediately succeeds.
//!    - Multi-edge overflow `fork(8)`: when parent's `edge-01` (`max_sandboxes = 4`, 1 parent +
//!      3 free slots) cannot fit all 8 clones locally (`503`), `ApiServer` automatically captures
//!      an incremental snapshot and fans out the 8 clones across both warm `edge-01` (`"file"`)
//!      and cold `edge-02` (`"uffd"`), preserving parent state and isolating mutations across all 8
//!      forked sandboxes + IAM quota accounting (`usage.sandboxes_total == 9`).

mod common;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use common::*;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU32;
use stratabox_proto::constants::{HEADER_SNAPSHOT_SOURCE, ON_DEMAND_CHUNK_BYTES};
use stratabox_proto::error::ApiResult;
use stratabox_proto::models::{
    ForkSandboxRequest, ForkSandboxResponse, ListSandboxesQuery, SnapshotChunkEntry,
    SnapshotChunkManifest, SnapshotSparseExtent,
};
use tokio::sync::Notify;
use tokio::task::AbortHandle;

type SerializedSandboxState = (
    BTreeMap<String, Vec<u8>>,
    BTreeMap<String, BTreeMap<String, String>>,
);

#[derive(Clone)]
struct LiveMockSandbox {
    info: SandboxInfo,
    files: Arc<DashMap<String, Vec<u8>>>,
    sessions: Arc<DashMap<String, BTreeMap<String, String>>>,
}

#[derive(Clone)]
struct StoredChunkedSnapshot {
    info: SnapshotInfo,
    mem_blob: Vec<u8>,
    chunks: Vec<SnapshotChunkEntry>,
    files: BTreeMap<String, Vec<u8>>,
    sessions: BTreeMap<String, BTreeMap<String, String>>,
}

struct ChunkedEdgeState {
    edge_id: String,
    max_sandboxes: u32,
    memory_total_mb: u64,
    seq: AtomicU32,
    sandboxes: DashMap<String, LiveMockSandbox>,
    snapshots: DashMap<String, StoredChunkedSnapshot>,
    materializing: DashMap<String, Arc<Notify>>,
    http: reqwest::Client,
}

struct RunningChunkedEdge {
    state: Arc<ChunkedEdgeState>,
    url: String,
    abort: AbortHandle,
}

impl Drop for RunningChunkedEdge {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

async fn spawn_router_with_abort(router: Router) -> (String, AbortHandle) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let jh = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), jh.abort_handle())
}

impl RunningChunkedEdge {
    async fn spawn(edge_id: &str, max_sandboxes: u32, memory_total_mb: u64) -> Self {
        let st = Arc::new(ChunkedEdgeState {
            edge_id: edge_id.to_string(),
            max_sandboxes,
            memory_total_mb,
            seq: AtomicU32::new(0),
            sandboxes: DashMap::new(),
            snapshots: DashMap::new(),
            materializing: DashMap::new(),
            http: build_http_client(Some(Duration::from_secs(10))),
        });

        let app = Router::new()
            .route(routes::EDGE_HEARTBEAT, get(edge_hb))
            .route(routes::EDGE_SANDBOXES, get(edge_list_sbx).post(edge_create_sbx))
            .route(
                routes::EDGE_SANDBOX_BY_ID,
                get(edge_get_sbx).delete(edge_stop_sbx),
            )
            .route(routes::EDGE_SANDBOX_EXEC, post(edge_exec))
            .route(routes::EDGE_SANDBOX_FILE_READ, post(edge_file_read))
            .route(routes::EDGE_SANDBOX_FILE_WRITE, post(edge_file_write))
            .route(routes::EDGE_SANDBOX_SNAPSHOTS, post(edge_create_snap))
            .route(routes::EDGE_SANDBOX_FORK, post(edge_fork))
            .route(routes::EDGE_SNAPSHOTS, get(edge_list_snaps))
            .route(routes::EDGE_SNAPSHOT_BY_ID, get(edge_get_snap))
            .route(routes::EDGE_SNAPSHOT_CLONE, post(edge_clone_snap))
            .route(
                routes::EDGE_SNAPSHOT_REMOTE_MANIFEST,
                get(edge_remote_manifest),
            )
            .route(routes::EDGE_SNAPSHOT_ARTIFACT, get(edge_artifact))
            .with_state(Arc::clone(&st));

        let (url, abort) = spawn_router_with_abort(app).await;
        Self {
            state: st,
            url,
            abort,
        }
    }

    async fn wait_materialized(&self, snapshot_id: &str) {
        loop {
            let opt = self
                .state
                .materializing
                .get(snapshot_id)
                .map(|n| Arc::clone(n.value()));
            let Some(notify) = opt else {
                break;
            };
            let notified = notify.notified();
            if !self.state.materializing.contains_key(snapshot_id) {
                break;
            }
            notified.await;
        }
    }
}

impl ChunkedEdgeState {
    fn active_count(&self) -> u32 {
        self.sandboxes
            .iter()
            .filter(|e| !e.value().info.state.is_terminal())
            .count() as u32
    }

    fn admit_slots(&self, count: usize, mem_each: u64) -> ApiResult<()> {
        let active = self.active_count() as usize;
        if active + count > self.max_sandboxes as usize {
            return Err(ApiError::resource_exhausted(format!(
                "edge '{}' slot capacity full ({active} + {count} > {})",
                self.edge_id, self.max_sandboxes
            ))
            .with_edge_id(&self.edge_id));
        }
        let used_mem: u64 = self
            .sandboxes
            .iter()
            .filter(|e| !e.value().info.state.is_terminal())
            .map(|e| e.value().info.memory_limit_mb)
            .sum();
        if used_mem.saturating_add(mem_each.saturating_mul(count as u64)) > self.memory_total_mb {
            return Err(ApiError::resource_exhausted("edge memory full").with_edge_id(&self.edge_id));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_sandbox_record(
        &self,
        backend: BackendKind,
        mem_mb: u64,
        cpu: u32,
        project_id: String,
        ttl: u64,
        idle_ms: Option<u64>,
        restore_mode: Option<String>,
        files: BTreeMap<String, Vec<u8>>,
        sessions: BTreeMap<String, BTreeMap<String, String>>,
    ) -> SandboxInfo {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let sandbox_id = SandboxId::new(&self.edge_id, backend, format!("uid{n:08x}")).unwrap();
        let now = now_epoch_ms();
        let info = SandboxInfo {
            sandbox_id: sandbox_id.clone(),
            edge_id: self.edge_id.clone(),
            backend,
            state: SandboxState::Running,
            project_id,
            task_id: None,
            qos_class: QoSClass::BE,
            gpu_mode: Default::default(),
            allocated_gpus: Vec::new(),
            memory_limit_mb: mem_mb,
            cpu_cores_limit: cpu.max(1),
            ttl_running_stop: ttl,
            ttl_max_lifetime: ttl.max(3600),
            init_user: "root".into(),
            base_layer: None,
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            network_rules: BTreeMap::new(),
            custom_network_allowlist: Vec::new(),
            knowledge_cutoff: None,
            blocked_repos: Vec::new(),
            created_at_ms: now,
            last_active_at_ms: now,
            idle_auto_pause_ms: idle_ms,
            pause_count: 0,
            auto_pause_count: 0,
            resume_count: 0,
            auto_resume_count: 0,
            reclaimed_bytes: 0,
            total_paused_ms: 0,
            restore_mode,
        };
        let files_map = DashMap::new();
        for (k, v) in files {
            files_map.insert(k, v);
        }
        let sess_map = DashMap::new();
        for (k, v) in sessions {
            sess_map.insert(k, v);
        }
        self.sandboxes.insert(
            sandbox_id.to_string(),
            LiveMockSandbox {
                info: info.clone(),
                files: Arc::new(files_map),
                sessions: Arc::new(sess_map),
            },
        );
        info
    }

    async fn clone_one(
        self: &Arc<Self>,
        snapshot_id: &str,
        req: CloneSnapshotRequest,
        peer_src: Option<String>,
    ) -> ApiResult<SandboxInfo> {
        let proj = req
            .project_id
            .clone()
            .unwrap_or_else(|| DEFAULT_ROOT_PROJECT_ID.to_string());
        let ttl = req.ttl_running_stop.unwrap_or(1800);

        if let Some(local) = self.snapshots.get(snapshot_id).map(|e| e.value().clone()) {
            self.admit_slots(1, local.info.memory_limit_mb)?;
            let mode_str = match req.restore_mode {
                SnapshotRestoreMode::Uffd => "uffd",
                SnapshotRestoreMode::File | SnapshotRestoreMode::Auto => "file",
            };
            return Ok(self.spawn_sandbox_record(
                local.info.backend,
                local.info.memory_limit_mb,
                local.info.cpu_cores_limit,
                proj,
                ttl,
                req.idle_auto_pause_ms,
                Some(mode_str.to_string()),
                local.files,
                local.sessions,
            ));
        }

        // Cold node: fetch manifest + 256 KiB chunks via HTTP `Range` from `peer_src`.
        let Some(src_ep) = peer_src else {
            return Err(ApiError::not_found(format!(
                "snapshot '{snapshot_id}' not found locally"
            )));
        };
        let manifest_url = format!("{src_ep}/v1/edge/snapshots/{snapshot_id}/remote_manifest");
        let m_resp = self
            .http
            .get(&manifest_url)
            .send()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if !m_resp.status().is_success() {
            return Err(ApiError::not_found(format!(
                "snapshot '{snapshot_id}' not found on peer"
            )));
        }
        let manifest: SnapshotChunkManifest = m_resp
            .json()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;

        self.admit_slots(1, manifest.info.memory_limit_mb)?;

        // Lazily pull chunk 0 via HTTP `Range` (`206 Partial Content`) to decode state payload.
        let mut combined = Vec::with_capacity(manifest.mem_blob_bytes as usize);
        for chunk in &manifest.chunks {
            let end_incl = chunk.blob_offset + u64::from(chunk.len) - 1;
            let art_url = format!("{src_ep}/v1/edge/snapshots/{snapshot_id}/artifacts/mem.blob");
            let c_resp = self
                .http
                .get(&art_url)
                .header(header::RANGE, format!("bytes={}-{end_incl}", chunk.blob_offset))
                .send()
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            assert_eq!(c_resp.status(), StatusCode::PARTIAL_CONTENT);
            let bytes = c_resp
                .bytes()
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            assert_eq!(hex_sha256(&bytes), chunk.sha256);
            combined.extend_from_slice(&bytes);
        }

        let (files, sessions): SerializedSandboxState =
            serde_json::from_slice(&combined).unwrap_or_default();

        // 1st clone on cold node restores immediately in `"uffd"` mode.
        let info = self.spawn_sandbox_record(
            manifest.info.backend,
            manifest.info.memory_limit_mb,
            manifest.info.cpu_cores_limit,
            proj,
            ttl,
            req.idle_auto_pause_ms,
            Some("uffd".to_string()),
            files.clone(),
            sessions.clone(),
        );

        // Spawn singleflight background materialization so 2nd..Nth clones switch to `"file"`.
        let snap_owned = snapshot_id.to_string();
        let mut started_here = false;
        let notify = self
            .materializing
            .entry(snap_owned.clone())
            .or_insert_with(|| {
                started_here = true;
                Arc::new(Notify::new())
            })
            .clone();
        if started_here {
            let st_bg = Arc::clone(self);
            tokio::spawn(async move {
                st_bg.snapshots.insert(
                    snap_owned.clone(),
                    StoredChunkedSnapshot {
                        info: manifest.info,
                        mem_blob: combined,
                        chunks: manifest.chunks,
                        files,
                        sessions,
                    },
                );
                st_bg.materializing.remove(&snap_owned);
                notify.notify_waiters();
            });
        }

        Ok(info)
    }
}

async fn edge_hb(State(st): State<Arc<ChunkedEdgeState>>) -> Json<EdgeHeartbeatSnapshot> {
    let cached_snapshots: Vec<String> = st.snapshots.iter().map(|e| e.key().clone()).collect();
    let mut grouped: BTreeMap<(BackendKind, String, Option<String>), u32> = BTreeMap::new();
    let mut memory_used_mb = 0u64;
    for entry in st.sandboxes.iter() {
        if !entry.value().info.state.is_terminal() {
            memory_used_mb = memory_used_mb.saturating_add(entry.value().info.memory_limit_mb);
            let key = (
                entry.value().info.backend,
                entry.value().info.project_id.clone(),
                entry.value().info.task_id.clone(),
            );
            *grouped.entry(key).or_insert(0) += 1;
        }
    }
    let counts_by_group = grouped
        .into_iter()
        .map(
            |((backend, project_id, task_id), count)| stratabox_proto::models::SandboxGroupCount {
                backend,
                edge_id: st.edge_id.clone(),
                project_id,
                task_id,
                count,
            },
        )
        .collect();
    Json(EdgeHeartbeatSnapshot {
        edge_id: st.edge_id.clone(),
        healthy: true,
        endpoint: String::new(),
        is_cloud: false,
        supported_backends: vec![BackendKind::MicroVm, BackendKind::Container],
        hardware_tags: vec!["cpu".into(), "kvm".into()],
        cached_layers: Vec::new(),
        cached_snapshots,
        cpu_utilization: 0.1,
        cpu_cores_total: 32,
        memory_used_mb,
        memory_total_mb: st.memory_total_mb,
        active_sandboxes: st.active_count(),
        max_sandboxes: st.max_sandboxes,
        counts_by_group,
        timestamp_ms: now_epoch_ms(),
        paused_sandboxes: 0,
        auto_pause_count: 0,
        auto_resume_count: 0,
        reclaimed_bytes_total: 0,
        paused_gib_hours_saved: 0.0,
        fncall_warm_pool: 0,
        fncall_warm_hits: 0,
        fncall_invocations: 0,
        host_resources: None,
    })
}

async fn edge_create_sbx(
    State(st): State<Arc<ChunkedEdgeState>>,
    Json(req): Json<CreateSandboxRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    st.admit_slots(1, req.memory_limit_mb)?;
    let info = st.spawn_sandbox_record(
        req.backend,
        req.memory_limit_mb,
        req.cpu_cores_limit,
        req.project_id
            .unwrap_or_else(|| DEFAULT_ROOT_PROJECT_ID.to_string()),
        req.ttl_running_stop,
        req.idle_auto_pause_ms,
        None,
        BTreeMap::new(),
        BTreeMap::new(),
    );
    Ok(Json(info))
}

async fn edge_list_sbx(
    State(st): State<Arc<ChunkedEdgeState>>,
    Query(q): Query<ListSandboxesQuery>,
) -> Json<ListSandboxesResponse> {
    let sandboxes = st
        .sandboxes
        .iter()
        .map(|e| e.value().info.clone())
        .filter(|s| q.include_stopped || !s.state.is_terminal())
        .collect();
    Json(ListSandboxesResponse { sandboxes })
}

async fn edge_get_sbx(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<SandboxInfo>> {
    let sbx = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    Ok(Json(sbx.info.clone()))
}

async fn edge_stop_sbx(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<StopSandboxResponse>> {
    let mut sbx = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    sbx.info.state = SandboxState::Stopped;
    Ok(Json(StopSandboxResponse {
        sandbox_id: sbx.info.sandbox_id.clone(),
        state: SandboxState::Stopped,
    }))
}

async fn edge_exec(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<ExecRequest>,
) -> ApiResult<Json<ExecResponse>> {
    let sbx = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    let sess_key = if req.session_id.is_empty() {
        "default".to_string()
    } else {
        req.session_id.clone()
    };
    let mut env = sbx.sessions.entry(sess_key).or_default();
    let trimmed = req.cmd.trim();
    let stdout = if let Some(rest) = trimmed.strip_prefix("export ") {
        if let Some((k, v)) = rest.split_once('=') {
            env.insert(k.trim().to_string(), v.trim().to_string());
        }
        String::new()
    } else if let Some(var_name) = trimmed.strip_prefix("echo $") {
        format!("{}\n", env.get(var_name.trim()).cloned().unwrap_or_default())
    } else {
        format!("{trimmed}\n")
    };
    Ok(Json(ExecResponse {
        exit_code: 0,
        stdout,
        stderr: String::new(),
        truncated: false,
        duration_ms: 1,
        replayed_from_log: false,
        background_pid: None,
        auto_resumed: false,
        auto_resume_ms: 0,
    }))
}

async fn edge_file_write(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileWriteRequest>,
) -> ApiResult<Json<FileWriteResponse>> {
    let sbx = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    let bytes = req
        .decode_bytes()
        .map_err(|e| ApiError::invalid_argument(e.to_string()))?;
    let len = bytes.len() as u64;
    sbx.files.insert(req.path.clone(), bytes);
    Ok(Json(FileWriteResponse {
        path: req.path,
        bytes_written: len,
    }))
}

async fn edge_file_read(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileReadRequest>,
) -> ApiResult<Json<FileReadResponse>> {
    let sbx = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    let data = sbx
        .files
        .get(&req.path)
        .ok_or_else(|| ApiError::not_found("file not found"))?;
    Ok(Json(FileReadResponse::from_bytes(&req.path, &data, false)))
}

fn capture_snapshot_on_edge(
    st: &ChunkedEdgeState,
    id: &str,
    req: &CreateSnapshotRequest,
) -> ApiResult<SnapshotInfo> {
    let sbx = st
        .sandboxes
        .get(id)
        .ok_or_else(|| ApiError::not_found("sandbox not found"))?;
    let n = st.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let snapshot_id = req
        .snapshot_id
        .clone()
        .unwrap_or_else(|| format!("snap-auto-{n:06x}"));

    let files: BTreeMap<String, Vec<u8>> = sbx
        .files
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();
    let sessions: BTreeMap<String, BTreeMap<String, String>> = sbx
        .sessions
        .iter()
        .map(|e| (e.key().clone(), e.value().clone()))
        .collect();

    let payload = serde_json::to_vec(&(&files, &sessions)).unwrap();
    let mut chunks = Vec::new();
    let mut off = 0usize;
    let mut idx = 0u64;
    while off < payload.len() {
        let end = (off + ON_DEMAND_CHUNK_BYTES).min(payload.len());
        let slice = &payload[off..end];
        chunks.push(SnapshotChunkEntry {
            chunk_index: idx,
            logical_offset: (idx as usize * ON_DEMAND_CHUNK_BYTES) as u64,
            blob_offset: off as u64,
            len: slice.len() as u32,
            sha256: hex_sha256(slice),
        });
        off = end;
        idx += 1;
    }

    let info = SnapshotInfo {
        snapshot_id: snapshot_id.clone(),
        source_sandbox_id: sbx.info.sandbox_id.clone(),
        edge_id: st.edge_id.clone(),
        project_id: Some(sbx.info.project_id.clone()),
        backend: sbx.info.backend,
        snapshot_kind: req.snapshot_kind,
        parent_snapshot_id: None,
        mem_size_bytes: sbx.info.memory_limit_mb * 1024 * 1024,
        dirty_bytes: payload.len() as u64,
        memory_limit_mb: sbx.info.memory_limit_mb,
        cpu_cores_limit: sbx.info.cpu_cores_limit,
        created_at_ms: now_epoch_ms(),
        labels: req.labels.clone(),
    };

    st.snapshots.insert(
        snapshot_id,
        StoredChunkedSnapshot {
            info: info.clone(),
            mem_blob: payload,
            chunks,
            files,
            sessions,
        },
    );
    Ok(info)
}

async fn edge_create_snap(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<CreateSnapshotRequest>,
) -> ApiResult<Json<CreateSnapshotResponse>> {
    let snapshot = capture_snapshot_on_edge(&st, &id, &req)?;
    Ok(Json(CreateSnapshotResponse {
        snapshot,
        duration_ms: 1,
    }))
}

async fn edge_list_snaps(State(st): State<Arc<ChunkedEdgeState>>) -> Json<ListSnapshotsResponse> {
    let snapshots = st
        .snapshots
        .iter()
        .map(|e| e.value().info.clone())
        .collect();
    Json(ListSnapshotsResponse { snapshots })
}

async fn edge_get_snap(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<SnapshotInfo>> {
    let entry = st
        .snapshots
        .get(&id)
        .ok_or_else(|| ApiError::not_found("snapshot not found"))?;
    Ok(Json(entry.info.clone()))
}

async fn edge_clone_snap(
    State(st): State<Arc<ChunkedEdgeState>>,
    headers: HeaderMap,
    Path(snapshot_id): Path<String>,
    Json(req): Json<CloneSnapshotRequest>,
) -> ApiResult<Json<SandboxInfo>> {
    let peer = headers
        .get(HEADER_SNAPSHOT_SOURCE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let info = st.clone_one(&snapshot_id, req, peer).await?;
    Ok(Json(info))
}

async fn edge_fork(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<ForkSandboxRequest>,
) -> ApiResult<Json<ForkSandboxResponse>> {
    let started = Instant::now();
    let parent = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found("parent sandbox not found"))?
        .info
        .clone();
    st.admit_slots(req.count, parent.memory_limit_mb)?;

    let snap = capture_snapshot_on_edge(
        &st,
        &id,
        &CreateSnapshotRequest {
            snapshot_id: None,
            snapshot_kind: SnapshotKind::Diff,
            keep_running: true,
            labels: req.labels.clone(),
        },
    )?;

    let mut children = Vec::with_capacity(req.count);
    for _ in 0..req.count {
        let info = st
            .clone_one(
                &snap.snapshot_id,
                CloneSnapshotRequest {
                    restore_mode: req.restore_mode,
                    project_id: Some(parent.project_id.clone()),
                    ttl_running_stop: req.ttl_secs.or(Some(parent.ttl_running_stop)),
                    idle_auto_pause_ms: req
                        .auto_pause_idle_secs
                        .map(|s| s * 1000)
                        .or(parent.idle_auto_pause_ms),
                    ..Default::default()
                },
                None,
            )
            .await?;
        children.push(info);
    }

    Ok(Json(ForkSandboxResponse {
        parent_id: id,
        snapshot_id: snap.snapshot_id,
        sandboxes: children,
        duration_ms: started.elapsed().as_millis() as u64,
    }))
}

async fn edge_remote_manifest(
    State(st): State<Arc<ChunkedEdgeState>>,
    Path(snapshot_id): Path<String>,
) -> ApiResult<Json<SnapshotChunkManifest>> {
    let snap = st
        .snapshots
        .get(&snapshot_id)
        .ok_or_else(|| ApiError::not_found("snapshot not found"))?;
    Ok(Json(SnapshotChunkManifest {
        info: snap.info.clone(),
        chunk_size: ON_DEMAND_CHUNK_BYTES as u32,
        vmstate_b64: String::new(),
        mem_blob_bytes: snap.mem_blob.len() as u64,
        extents: vec![SnapshotSparseExtent {
            start: 0,
            end: snap.mem_blob.len() as u64,
        }],
        chunks: snap.chunks.clone(),
        rw_disk: None,
        docker_disk: None,
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 0,
        upper_files_b64: BTreeMap::new(),
        lower_dirs: Vec::new(),
    }))
}

async fn edge_artifact(
    State(st): State<Arc<ChunkedEdgeState>>,
    headers: HeaderMap,
    Path((snapshot_id, _artifact)): Path<(String, String)>,
) -> ApiResult<Response> {
    let snap = st
        .snapshots
        .get(&snapshot_id)
        .ok_or_else(|| ApiError::not_found("snapshot not found"))?;
    let total = snap.mem_blob.len();
    if let Some(raw_range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        let spec = raw_range.strip_prefix("bytes=").unwrap();
        let (s_str, e_str) = spec.split_once('-').unwrap();
        let start: usize = s_str.parse().unwrap();
        let end_incl: usize = if e_str.is_empty() {
            total.saturating_sub(1)
        } else {
            e_str.parse::<usize>().unwrap().min(total.saturating_sub(1))
        };
        let slice = if total == 0 || start >= total {
            Vec::new()
        } else {
            snap.mem_blob[start..=end_incl].to_vec()
        };
        let mut r = Response::new(Body::from(slice));
        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
        r.headers_mut().insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{end_incl}/{total}")).unwrap(),
        );
        return Ok(r);
    }
    Ok(Response::new(Body::from(snap.mem_blob.clone())))
}

#[tokio::test]
async fn cross_edge_cold_uffd_to_warm_file_clone_via_control_plane() {
    let edge1 = RunningChunkedEdge::spawn("edge-coldloop-01", 1, 16_384).await;
    let edge2 = RunningChunkedEdge::spawn("edge-coldloop-02", 8, 16_384).await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
        ..Default::default()
    });
    // Register `edge-01` first so parent VM lands deterministically on `edge-coldloop-01`.
    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-coldloop-01".into(),
            endpoint: edge1.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher.poll_once().await;

    let (api_url, _api_abort) = spawn_router_with_abort(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let parent: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(parent.edge_id, "edge-coldloop-01");

    // Register cold `edge-coldloop-02` now.
    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-coldloop-02".into(),
            endpoint: edge2.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher.poll_once().await;

    http.post(format!(
        "{api_url}/v1/sandboxes/{}/files/write",
        parent.sandbox_id
    ))
    .bearer_auth(DEFAULT_ROOT_TOKEN)
    .json(&FileWriteRequest::from_bytes(
        "/workspace/cluster_state.txt",
        b"snapshot-on-edge-01",
    ))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    http.post(format!("{api_url}/v1/sandboxes/{}/exec", parent.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "export CLUSTER_SESSION=preserved-777".into(),
            session_id: "repl".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let snap_out: CreateSnapshotResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/snapshots",
            parent.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("snap-cluster-01".into()),
            snapshot_kind: SnapshotKind::Full,
            keep_running: true,
            labels: BTreeMap::new(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_out.snapshot.edge_id, "edge-coldloop-01");
    cp.watcher.poll_once().await;

    // 1st clone via `POST /v1/snapshots/snap-cluster-01/clone`:
    // `edge-coldloop-01` is at 1/1 capacity, so `PlacementEngine` schedules onto cold `edge-coldloop-02`.
    let clone1: SandboxInfo = http
        .post(format!("{api_url}/v1/snapshots/snap-cluster-01/clone"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clone1.edge_id, "edge-coldloop-02");
    assert_eq!(
        clone1.restore_mode.as_deref(),
        Some("uffd"),
        "1st clone on cold edge-02 must report restore_mode = Some(\"uffd\")"
    );

    let read_c1: FileReadResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/read",
            clone1.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileReadRequest {
            path: "/workspace/cluster_state.txt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_c1.decode_bytes().unwrap(), b"snapshot-on-edge-01");

    let exec_c1: ExecResponse = http
        .post(format!("{api_url}/v1/sandboxes/{}/exec", clone1.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "echo $CLUSTER_SESSION".into(),
            session_id: "repl".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_c1.stdout.trim(), "preserved-777");

    // Wait for background materialization on `edge-coldloop-02`, refresh Watcher, and clone again:
    // 2nd clone on `edge-coldloop-02` must report `restore_mode = Some("file")`.
    edge2.wait_materialized("snap-cluster-01").await;
    cp.watcher.poll_once().await;

    let clone2: SandboxInfo = http
        .post(format!("{api_url}/v1/snapshots/snap-cluster-01/clone"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Auto,
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clone2.edge_id, "edge-coldloop-02");
    assert_eq!(
        clone2.restore_mode.as_deref(),
        Some("file"),
        "2nd clone after materialization must report restore_mode = Some(\"file\")"
    );
}

#[tokio::test]
async fn sandbox_fork_8_cluster_e2e_iam_quota_rollback_and_multi_edge_overflow() {
    let edge1 = RunningChunkedEdge::spawn("edge-forkcluster-01", 4, 32_768).await;
    let edge2 = RunningChunkedEdge::spawn("edge-forkcluster-02", 16, 32_768).await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            poll_interval: Duration::from_secs(60),
            ..Default::default()
        },
        ..Default::default()
    });
    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-forkcluster-01".into(),
            endpoint: edge1.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher.poll_once().await;

    let root_auth = cp.iam.authenticate(DEFAULT_ROOT_TOKEN).unwrap();
    let proj_resp = cp
        .iam
        .create_project(
            &root_auth,
            CreateProjectRequest {
                project_id: Some("proj-fork-mcts".into()),
                name: "ForkMctsTenant".into(),
                parent_project_id: Some(DEFAULT_ROOT_PROJECT_ID.into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 32,
                    max_memory_mb: 16_384,
                    max_sandboxes_total: 9, // 1 parent + 8 forks = 9 exact.
                    max_sandboxes_per_backend: BTreeMap::from([(BackendKind::MicroVm, 9)]),
                },
                permissions: Some(BTreeSet::from([
                    Permission::Create,
                    Permission::Pause,
                    Permission::Delete,
                ])),
                issue_initial_token: true,
            },
        )
        .unwrap();
    let proj_token = proj_resp.initial_token.unwrap();

    let (api_url, _api_abort) = spawn_router_with_abort(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(15)));

    let parent: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&proj_token)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            cpu_cores_limit: 1,
            project_id: Some("proj-fork-mcts".into()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(parent.edge_id, "edge-forkcluster-01");

    cp.watcher
        .register_edge(RegisterEdgeRequest {
            edge_id: "edge-forkcluster-02".into(),
            endpoint: edge2.url.clone(),
            is_cloud: false,
        })
        .await
        .unwrap();
    cp.watcher.poll_once().await;

    http.post(format!(
        "{api_url}/v1/sandboxes/{}/files/write",
        parent.sandbox_id
    ))
    .bearer_auth(&proj_token)
    .json(&FileWriteRequest::from_bytes(
        "/workspace/universe.txt",
        b"origin-universe",
    ))
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    // 1) Partial IAM quota rollback check: `count: 10` exceeds `max_sandboxes_total = 9` -> `429`
    //    and releases all 8 partially reserved slots.
    let over_quota = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/fork",
            parent.sandbox_id
        ))
        .bearer_auth(&proj_token)
        .json(&ForkSandboxRequest {
            count: 10,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(over_quota.status().as_u16(), 429);

    let proj_after_rb: Project = http
        .get(format!("{api_url}/v1/iam/projects/proj-fork-mcts"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        proj_after_rb.self_usage.sandboxes_total, 1,
        "failed fork(10) must roll back all partial IAM reservations cleanly"
    );

    // 2) `POST /v1/sandboxes/{id}/fork` with `count: 8` overflows across both `edge-01` and `edge-02`.
    let fork_resp: ForkSandboxResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/fork",
            parent.sandbox_id
        ))
        .bearer_auth(&proj_token)
        .json(&ForkSandboxRequest {
            count: 8,
            restore_mode: SnapshotRestoreMode::Auto,
            ttl_secs: Some(600),
            labels: BTreeMap::from([("mode".into(), "parallel-8".into())]),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(fork_resp.parent_id, parent.sandbox_id.as_str());
    assert_eq!(fork_resp.sandboxes.len(), 8);

    let mut edges_seen = BTreeSet::new();
    for sbx in &fork_resp.sandboxes {
        edges_seen.insert(sbx.edge_id.clone());
    }
    assert!(
        edges_seen.contains("edge-forkcluster-01") && edges_seen.contains("edge-forkcluster-02"),
        "expected 8 forked universes to span both warm edge-01 and overflow cold edge-02, got {edges_seen:?}"
    );

    // Verify all 8 forked sandboxes inherited parent state and isolate concurrent mutations.
    let mut_futs = fork_resp.sandboxes.iter().enumerate().map(|(i, sbx)| {
        let http = http.clone();
        let api_url = api_url.clone();
        let tok = proj_token.clone();
        let cid = sbx.sandbox_id.to_string();
        async move {
            let init: FileReadResponse = http
                .post(format!("{api_url}/v1/sandboxes/{cid}/files/read"))
                .bearer_auth(&tok)
                .json(&FileReadRequest {
                    path: "/workspace/universe.txt".into(),
                    offset: None,
                    max_bytes: None,
                })
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(init.decode_bytes().unwrap(), b"origin-universe");

            http.post(format!("{api_url}/v1/sandboxes/{cid}/files/write"))
                .bearer_auth(&tok)
                .json(&FileWriteRequest::from_bytes(
                    "/workspace/universe.txt",
                    format!("branch-{i}").as_bytes(),
                ))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
    });
    join_all(mut_futs).await;

    for (i, sbx) in fork_resp.sandboxes.iter().enumerate() {
        let got: FileReadResponse = http
            .post(format!(
                "{api_url}/v1/sandboxes/{}/files/read",
                sbx.sandbox_id
            ))
            .bearer_auth(&proj_token)
            .json(&FileReadRequest {
                path: "/workspace/universe.txt".into(),
                offset: None,
                max_bytes: None,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            got.decode_bytes().unwrap(),
            format!("branch-{i}").as_bytes()
        );
    }

    let parent_read: FileReadResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/read",
            parent.sandbox_id
        ))
        .bearer_auth(&proj_token)
        .json(&FileReadRequest {
            path: "/workspace/universe.txt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(parent_read.decode_bytes().unwrap(), b"origin-universe");

    let proj_full: Project = http
        .get(format!("{api_url}/v1/iam/projects/proj-fork-mcts"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_full.self_usage.sandboxes_total, 9);

    let ninth = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/fork",
            parent.sandbox_id
        ))
        .bearer_auth(&proj_token)
        .json(&ForkSandboxRequest {
            count: 1,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ninth.status().as_u16(), 429);
}
