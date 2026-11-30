//! Mock edge data-plane, file I/O, stream, lifecycle, and `FnCall` route handlers.

use super::mock_edge::MockEdgeState;
use axum::extract::{Path, State};
use axum::Json;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{
    BatchFileWriteRequest, BatchFileWriteResponse, CloseSessionResponse, ExecRequest, ExecResponse,
    FileChangeKind, FileDeleteRequest, FileDeleteResponse, FileEntry, FileListRequest,
    FileListResponse, FileReadRequest, FileReadResponse, FileStatRequest, FileStatResponse,
    FileWriteRequest, FileWriteResponse, FnCallInvokeRequest, FnCallInvokeResponse,
    HttpProxyRequest, HttpProxyResponse, ListModifiedFilesResponse, ModifiedFileEntry,
    PackDiffRequest, PackDiffResponse, PauseResponse, ResumeResponse, SandboxState, StreamFrame,
    StreamInputRequest, StreamInputResponse, StreamKillRequest, StreamKillResponse,
    StreamPollRequest, StreamPollResponse, StreamStartRequest, StreamStartResponse,
    UpdateNetworkRulesRequest, UpdateNetworkRulesResponse,
};

pub(super) async fn mock_edge_exec(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<ExecRequest>,
) -> ApiResult<(axum::http::HeaderMap, Json<ExecResponse>)> {
    st.last_exec_timeout_ms
        .store(req.timeout_ms, Ordering::SeqCst);
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let mut auto_resumed = false;
    let mut auto_resume_ms = 0u64;
    if entry.info.state == SandboxState::Paused {
        entry.info.state = SandboxState::Running;
        entry.info.resume_count += 1;
        entry.info.auto_resume_count += 1;
        auto_resumed = true;
        auto_resume_ms = 7;
    }
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::HeaderName::from_static(stratabox_proto::HEADER_AUTO_RESUMED),
        axum::http::header::HeaderValue::from_static(if auto_resumed { "true" } else { "false" }),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static(stratabox_proto::HEADER_AUTO_RESUME_MS),
        axum::http::header::HeaderValue::from_str(&auto_resume_ms.to_string()).unwrap(),
    );
    Ok((
        headers,
        Json(ExecResponse {
            exit_code: 0,
            stdout: format!("[{}]{}\n", st.edge_id, req.cmd),
            stderr: String::new(),
            truncated: false,
            duration_ms: 2,
            replayed_from_log: false,
            background_pid: None,
            auto_resumed,
            auto_resume_ms,
        }),
    ))
}

pub(super) async fn mock_edge_stream_start(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<StreamStartRequest>,
) -> ApiResult<Json<StreamStartResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(StreamStartResponse {
        stream_id: "stream-01".into(),
        session_id: req.session_id,
    }))
}

pub(super) async fn mock_edge_stream_input(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(_req): Json<StreamInputRequest>,
) -> ApiResult<Json<StreamInputResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(StreamInputResponse { accepted: true }))
}

pub(super) async fn mock_edge_stream_poll(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<StreamPollRequest>,
) -> ApiResult<Json<StreamPollResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(StreamPollResponse {
        stream_id: req.stream_id,
        frames: vec![
            StreamFrame::stdout(1, b"stream-chunk\n"),
            StreamFrame::exit(2, 0),
        ],
        done: true,
        truncated: false,
    }))
}

pub(super) async fn mock_edge_stream_kill(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<StreamKillRequest>,
) -> ApiResult<Json<StreamKillResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(StreamKillResponse {
        stream_id: req.stream_id,
        killed: true,
    }))
}

pub(super) async fn mock_edge_file_write(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileWriteRequest>,
) -> ApiResult<Json<FileWriteResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let bytes = req
        .decode_bytes()
        .map_err(|e| ApiError::invalid_argument(e.to_string()))?;
    let len = bytes.len() as u64;
    entry.files.insert(req.path.clone(), bytes);
    Ok(Json(FileWriteResponse {
        path: req.path,
        bytes_written: len,
    }))
}

pub(super) async fn mock_edge_file_read(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileReadRequest>,
) -> ApiResult<Json<FileReadResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let data = entry
        .files
        .get(&req.path)
        .ok_or_else(|| ApiError::not_found(format!("file '{}' not found", req.path)))?;
    Ok(Json(FileReadResponse::from_bytes(&req.path, &data, false)))
}

pub(super) async fn mock_edge_file_list(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileListRequest>,
) -> ApiResult<Json<FileListResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let entries = entry
        .files
        .iter()
        .map(|f| FileEntry {
            name: f.key().rsplit('/').next().unwrap_or(f.key()).to_string(),
            path: f.key().clone(),
            is_dir: false,
            is_symlink: false,
            size_bytes: f.value().len() as u64,
            mode: 0o644,
            modified_at_ms: 0,
        })
        .collect();
    Ok(Json(FileListResponse {
        path: req.path,
        entries,
    }))
}

pub(super) async fn mock_edge_file_stat(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileStatRequest>,
) -> ApiResult<Json<FileStatResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let maybe = entry.files.get(&req.path);
    Ok(Json(FileStatResponse {
        path: req.path,
        exists: maybe.is_some(),
        is_dir: false,
        is_file: maybe.is_some(),
        is_symlink: false,
        size_bytes: maybe.map(|b| b.len() as u64).unwrap_or(0),
        mode: 0o644,
        uid: 0,
        gid: 0,
        modified_at_ms: 0,
    }))
}

pub(super) async fn mock_edge_file_delete(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<FileDeleteRequest>,
) -> ApiResult<Json<FileDeleteResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let deleted = entry.files.remove(&req.path).is_some();
    Ok(Json(FileDeleteResponse {
        path: req.path,
        deleted,
    }))
}

pub(super) async fn mock_edge_file_batch_write(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<BatchFileWriteRequest>,
) -> ApiResult<Json<BatchFileWriteResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;
    for w in &req.files {
        let bytes = w
            .decode_bytes()
            .map_err(|e| ApiError::invalid_argument(e.to_string()))?;
        bytes_written = bytes_written.saturating_add(bytes.len() as u64);
        entry.files.insert(w.path.clone(), bytes);
        files_written += 1;
    }
    Ok(Json(BatchFileWriteResponse {
        files_written,
        bytes_written,
    }))
}

pub(super) async fn mock_edge_download_tar(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<stratabox_proto::DownloadTarRequest>,
) -> ApiResult<Json<stratabox_proto::DownloadTarResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let prefix = if req.source_dir == "/" {
        "/".to_string()
    } else {
        format!("{}/", req.source_dir.trim_end_matches('/'))
    };
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    for f in entry.files.iter() {
        if f.key().starts_with(&prefix) {
            file_count += 1;
            total_bytes = total_bytes.saturating_add(f.value().len() as u64);
        }
    }
    if file_count == 0 {
        return Err(ApiError::not_found(format!(
            "download_tar '{}': directory not found",
            req.source_dir
        )));
    }
    let fake_gz = [0x1fu8, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    Ok(Json(stratabox_proto::DownloadTarResponse::from_tar_bytes(
        &fake_gz,
        file_count,
        total_bytes,
    )))
}

pub(super) async fn mock_edge_diff_files(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<ListModifiedFilesResponse>> {
    let entry = st
        .sandboxes
        .get(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    let mut files: Vec<ModifiedFileEntry> = entry
        .files
        .iter()
        .map(|f| ModifiedFileEntry {
            path: f.key().clone(),
            change: FileChangeKind::Added,
            size_bytes: f.value().len() as u64,
        })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Json(ListModifiedFilesResponse { files }))
}

pub(super) async fn mock_edge_http_proxy(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<HttpProxyRequest>,
) -> ApiResult<Json<HttpProxyResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(HttpProxyResponse::from_parts(
        200,
        BTreeMap::from([("x-edge".into(), st.edge_id.clone())]),
        format!("{} {}", req.method, req.url).as_bytes(),
    )))
}

pub(super) async fn mock_edge_close_session(
    State(st): State<Arc<MockEdgeState>>,
    Path((id, session_id)): Path<(String, String)>,
) -> ApiResult<Json<CloseSessionResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    Ok(Json(CloseSessionResponse {
        session_id,
        closed: true,
        killed_processes: 2,
    }))
}

pub(super) async fn mock_edge_pause(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<PauseResponse>> {
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    entry.info.state = SandboxState::Paused;
    Ok(Json(PauseResponse {
        sandbox_id: entry.info.sandbox_id.clone(),
        state: SandboxState::Paused,
        reclaimed_bytes: 32 * 1024 * 1024,
        cgroup_reclaimed_bytes: 32 * 1024 * 1024,
        advised_vma_bytes: 64 * 1024 * 1024,
    }))
}

pub(super) async fn mock_edge_resume(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<ResumeResponse>> {
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    entry.info.state = SandboxState::Running;
    Ok(Json(ResumeResponse {
        sandbox_id: entry.info.sandbox_id.clone(),
        state: SandboxState::Running,
        auto_resumed: false,
        duration_ms: 3,
    }))
}

pub(super) async fn mock_edge_pack_diff(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<PackDiffRequest>,
) -> ApiResult<Json<PackDiffResponse>> {
    if !st.sandboxes.contains_key(&id) {
        return Err(ApiError::not_found(format!("sandbox '{id}' not found")));
    }
    let layer_id = req.layer_id.unwrap_or_else(|| "ws/packed-layer:v1".into());
    st.cached_layers.write().push(layer_id.clone());
    Ok(Json(PackDiffResponse {
        layer_id,
        layer_kind: req.layer_kind,
        size_bytes: 65536,
        scrubbed_entries: req.scrub_paths.len(),
    }))
}

pub(super) async fn mock_edge_network_rules(
    State(st): State<Arc<MockEdgeState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateNetworkRulesRequest>,
) -> ApiResult<Json<UpdateNetworkRulesResponse>> {
    let mut entry = st
        .sandboxes
        .get_mut(&id)
        .ok_or_else(|| ApiError::not_found(format!("sandbox '{id}' not found")))?;
    entry.info.network_rules = req.network_rules.clone();
    entry.info.custom_network_allowlist = req.custom_network_allowlist.clone();
    Ok(Json(UpdateNetworkRulesResponse {
        sandbox_id: entry.info.sandbox_id.clone(),
        network_rules: req.network_rules,
        custom_network_allowlist: req.custom_network_allowlist,
    }))
}

pub(super) async fn mock_edge_fncall(
    State(st): State<Arc<MockEdgeState>>,
    Json(req): Json<FnCallInvokeRequest>,
) -> ApiResult<Json<FnCallInvokeResponse>> {
    st.fncall_calls.fetch_add(1, Ordering::SeqCst);
    if st.force_503.load(Ordering::SeqCst) {
        return Err(ApiError::resource_exhausted("fncall pool saturated").with_edge_id(&st.edge_id));
    }
    Ok(Json(FnCallInvokeResponse {
        exit_code: 0,
        stdout: format!("fn@{}:{}", st.edge_id, req.code),
        stderr: String::new(),
        truncated: false,
        compile_duration_ms: 0,
        run_duration_ms: 1,
        warm_hit: req.use_warm_python,
        edge_id: st.edge_id.clone(),
        output_files_b64: BTreeMap::new(),
    }))
}
