//! Layer CRUD, sandbox listing filters, batch file writes, `diff_files`, and `download_tar` tests.

mod common;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use common::{send_json, test_config};
use http_body_util::BodyExt;
use std::sync::Arc;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    BackendKind, BatchFileWriteRequest, BatchFileWriteResponse, CreateSandboxRequest,
    DeleteLayerResponse, DownloadTarRequest, DownloadTarResponse, ErrorCode, FileChangeKind,
    FileReadRequest, FileStatRequest, FileStatResponse, FileWriteRequest, LayerInfo, LayerKind,
    ListLayersResponse, ListModifiedFilesResponse, ListSandboxesResponse, MockSandboxRuntime,
    MockStorageProvider, UploadLayerRequest, HEADER_AUTO_RESUMED,
};
use tower::ServiceExt;

#[tokio::test]
async fn layer_crud_routes_support_raw_and_percent_encoded_ids_and_head() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-layer-01");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);
    let app = edge.router();

    // List initial layers and filter by kind and prefix.
    let (status, list_res) =
        send_json::<(), ListLayersResponse>(&app, Method::GET, routes::EDGE_LAYERS, None).await;
    assert_eq!(status, StatusCode::OK);
    let list = list_res.unwrap();
    assert_eq!(list.layers.len(), 3);
    assert!(list
        .layers
        .iter()
        .all(|l| l.edge_ids == vec!["edge-layer-01".to_string()]));

    let (status, filtered_res) = send_json::<(), ListLayersResponse>(
        &app,
        Method::GET,
        &format!("{}?kind=toolkit&prefix=tk/", routes::EDGE_LAYERS),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let filtered = filtered_res.unwrap();
    assert_eq!(filtered.layers.len(), 1);
    assert_eq!(filtered.layers[0].layer_id, "tk/harness:v4.1");

    // HEAD on an absent layer returns 404 with an empty body.
    let head_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/v1/edge/layers/ws%2Fcustom%3Av1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head_missing.status(), StatusCode::NOT_FOUND);
    assert!(head_missing
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());

    // Upload a new layer (`POST /v1/edge/layers`), and verify `overwrite = false` rejects duplicates with 409.
    let upload_req = UploadLayerRequest {
        layer_id: "ws/custom:v1".into(),
        kind: LayerKind::Workspace,
        archive_b64: B64.encode(b"fake-tar-payload"),
        overwrite: false,
    };
    let (status, uploaded) =
        send_json::<_, LayerInfo>(&app, Method::POST, routes::EDGE_LAYERS, Some(&upload_req)).await;
    assert_eq!(status, StatusCode::OK);
    let info = uploaded.unwrap();
    assert_eq!(info.layer_id, "ws/custom:v1");
    assert_eq!(info.kind, LayerKind::Workspace);
    assert_eq!(info.size_bytes, 16);
    assert_eq!(info.edge_ids, vec!["edge-layer-01".to_string()]);

    let (status, dup_err) =
        send_json::<_, LayerInfo>(&app, Method::POST, routes::EDGE_LAYERS, Some(&upload_req)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(dup_err.unwrap_err().code, ErrorCode::AlreadyExists);

    // GET and HEAD succeed with both raw multi-segment and percent-encoded layer IDs.
    for uri in [
        "/v1/edge/layers/ws/custom:v1",
        "/v1/edge/layers/ws%2Fcustom%3Av1",
    ] {
        let (status, got) = send_json::<(), LayerInfo>(&app, Method::GET, uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(got.unwrap().layer_id, "ws/custom:v1");

        let head_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head_ok.status(), StatusCode::OK);
        assert!(head_ok
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    // DELETE layer returns `deleted = true`, followed by 404 on GET and `deleted = false` on repeat DELETE.
    let (status, del1) = send_json::<(), DeleteLayerResponse>(
        &app,
        Method::DELETE,
        "/v1/edge/layers/ws%2Fcustom%3Av1",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let del1 = del1.unwrap();
    assert!(del1.deleted);
    assert_eq!(del1.deleted_edges, vec!["edge-layer-01".to_string()]);

    let (status, _) =
        send_json::<(), LayerInfo>(&app, Method::GET, "/v1/edge/layers/ws/custom:v1", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, del2) = send_json::<(), DeleteLayerResponse>(
        &app,
        Method::DELETE,
        "/v1/edge/layers/ws/custom:v1",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!del2.unwrap().deleted);
}

#[tokio::test]
async fn list_sandboxes_filters_by_project_state_backend_task_and_include_stopped() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-list-01");
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let app = edge.router();

    let s1 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            project_id: Some("proj-a".into()),
            task_id: Some("task-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s2 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            project_id: Some("proj-a".into()),
            task_id: Some("task-2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s3 = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            project_id: Some("proj-b".into()),
            task_id: Some("task-1".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    edge.pause_sandbox(s2.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(s3.sandbox_id.as_str()).await.unwrap();

    let (status, all_live) =
        send_json::<(), ListSandboxesResponse>(&app, Method::GET, routes::EDGE_SANDBOXES, None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all_live.unwrap().sandboxes.len(), 2);

    let (status, with_stopped) = send_json::<(), ListSandboxesResponse>(
        &app,
        Method::GET,
        &format!("{}?include_stopped=true", routes::EDGE_SANDBOXES),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(with_stopped.unwrap().sandboxes.len(), 3);

    let (status, paused_uvm) = send_json::<(), ListSandboxesResponse>(
        &app,
        Method::GET,
        &format!(
            "{}?project_id=proj-a&state=PAUSED&backend=microvm&task_id=task-2",
            routes::EDGE_SANDBOXES
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let paused_uvm = paused_uvm.unwrap();
    assert_eq!(paused_uvm.sandboxes.len(), 1);
    assert_eq!(paused_uvm.sandboxes[0].sandbox_id, s2.sandbox_id);

    edge.stop_sandbox(s1.sandbox_id.as_str()).await.unwrap();
    edge.stop_sandbox(s2.sandbox_id.as_str()).await.unwrap();
}

#[tokio::test]
async fn batch_write_and_diff_files_routes_work_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-batch-01");
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    // Build a minimal ustar plain tar archive containing `sub/tar_file.txt`.
    let mut tar_bytes = vec![0u8; 2048];
    let fname = b"sub/tar_file.txt";
    tar_bytes[..fname.len()].copy_from_slice(fname);
    let content = b"from-tar!";
    let size_octal = format!("{:011o}\0", content.len());
    tar_bytes[124..136].copy_from_slice(size_octal.as_bytes());
    tar_bytes[156] = b'0';
    tar_bytes[512..512 + content.len()].copy_from_slice(content);

    let batch_req = BatchFileWriteRequest {
        files: vec![
            FileWriteRequest::from_bytes("/workspace/a.py", b"a = 1\n"),
            FileWriteRequest::from_bytes("/workspace/b.py", b"b = 22\n"),
        ],
        tar_b64: Some(B64.encode(&tar_bytes)),
        dest_dir: Some("/workspace/repo".into()),
    };

    let (status, batch_resp) = send_json::<_, BatchFileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/batch_write"),
        Some(&batch_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let batch_resp = batch_resp.unwrap();
    assert_eq!(batch_resp.files_written, 3);
    assert_eq!(batch_resp.bytes_written, 6 + 7 + 9);

    let read = edge
        .file_read(
            id,
            FileReadRequest {
                path: "/workspace/repo/sub/tar_file.txt".into(),
                offset: None,
                max_bytes: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(read.decode_bytes().unwrap(), b"from-tar!");

    let (status, diff_resp) = send_json::<(), ListModifiedFilesResponse>(
        &app,
        Method::GET,
        &format!("/v1/edge/sandboxes/{id}/diff_files"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let files = diff_resp.unwrap().files;
    assert_eq!(files.len(), 3);
    assert_eq!(files[0].path, "/workspace/a.py");
    assert_eq!(files[0].change, FileChangeKind::Added);
    assert_eq!(files[1].path, "/workspace/b.py");
    assert_eq!(files[2].path, "/workspace/repo/sub/tar_file.txt");

    edge.stop_sandbox(id).await.unwrap();
}

#[tokio::test]
async fn download_tar_and_init_dirs_work_with_auto_resume_and_not_found() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-dltar-01");
    let edge = EdgeDaemon::new(
        cfg,
        Arc::new(MockStorageProvider::default()),
        Arc::new(MockSandboxRuntime::default()),
    );
    let app = edge.router();

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            init_dirs: vec![
                "/logs/agent".into(),
                "/logs/verifier".into(),
                "/artifacts".into(),
                "../unsafe".into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    for dir in ["/logs/agent", "/logs/verifier", "/artifacts"] {
        let st: FileStatResponse = edge
            .file_stat(id, FileStatRequest { path: dir.into() })
            .await
            .unwrap();
        assert!(st.exists && st.is_dir, "expected init_dir {dir} to exist");
    }

    edge.file_write(
        id,
        FileWriteRequest::from_bytes("/logs/agent/out.txt", b"agent-log-bytes"),
    )
    .await
    .unwrap();
    edge.file_write(
        id,
        FileWriteRequest::from_bytes("/logs/verifier/score.json", b"{\"score\":1}"),
    )
    .await
    .unwrap();

    let (status, dl_res) = send_json::<_, DownloadTarResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/download_tar"),
        Some(&DownloadTarRequest {
            source_dir: "/logs".into(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let dl = dl_res.unwrap();
    assert_eq!(dl.file_count, 2);
    assert_eq!(
        dl.total_bytes,
        (b"agent-log-bytes".len() + b"{\"score\":1}".len()) as u64
    );
    let gz = dl.decode_tar().unwrap();
    assert!(gz.len() >= 2 && gz[0] == 0x1f && gz[1] == 0x8b);

    let (status, missing_res) = send_json::<_, DownloadTarResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/download_tar"),
        Some(&DownloadTarRequest {
            source_dir: "/no/such/dir".into(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(missing_res.unwrap_err().code, ErrorCode::NotFound);

    // Paused Container serves `download_tar` directly via zero-wake `openat2(..., RESOLVE_IN_ROOT)`
    // (`x-stratabox-auto-resumed: false`), remaining `Paused`.
    edge.pause_sandbox(id).await.unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/edge/sandboxes/{id}/files/download_tar"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&DownloadTarRequest {
                source_dir: "/logs".into(),
            })
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        edge.get_sandbox(id).unwrap().state,
        stratabox_proto::SandboxState::Paused
    );

    edge.stop_sandbox(id).await.unwrap();
}
