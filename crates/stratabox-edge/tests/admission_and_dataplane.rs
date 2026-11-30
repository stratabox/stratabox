//! Node-local admission control (`503 RESOURCE_EXHAUSTED`), initial-ping rollback, and
//! full Axum router data-plane roundtrip integration tests.

mod common;
use axum::http::{Method, StatusCode};
use common::{send_json, test_config, InstrumentedRuntime};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::EdgeDaemon;
use stratabox_proto::routes;
use stratabox_proto::{
    BackendKind, CloseSessionResponse, CreateSandboxRequest, ErrorCode, ExecRequest, ExecResponse,
    FileDeleteRequest, FileDeleteResponse, FileListRequest, FileListResponse, FileReadRequest,
    FileReadResponse, FileStatRequest, FileStatResponse, FileWriteRequest, FileWriteResponse,
    FnCallInvokeRequest, FnCallInvokeResponse, GpuMode, HttpProxyRequest, HttpProxyResponse,
    MockSandboxRuntime, MockStorageProvider, SandboxInfo, SandboxState, StopSandboxResponse,
    StreamInputRequest, StreamInputResponse, StreamPollRequest, StreamPollResponse,
    StreamStartRequest, StreamStartResponse, UpdateNetworkRulesRequest, UpdateNetworkRulesResponse,
};

#[tokio::test]
async fn admission_rejects_capacity_memory_backend_and_tags_with_503_and_edge_id() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-adm-01");
    cfg.max_sandboxes = 2;
    cfg.memory_capacity_mb = 6144;
    cfg.supported_backends = vec![BackendKind::Container, BackendKind::FnCall];
    cfg.hardware_tags = vec!["cpu".into()];

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);
    let app = edge.router();

    // Unsupported backend returns 503 RESOURCE_EXHAUSTED with edge_id set.
    let (status, res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 1024,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.edge_id.as_deref(), Some("edge-adm-01"));
    assert!(err.is_placement_retryable());

    // Unsupported hardware_tags returns 503 RESOURCE_EXHAUSTED with edge_id set.
    let (status, res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 1024,
            hardware_tags: vec!["gpu".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.edge_id.as_deref(), Some("edge-adm-01"));

    // Admit first sandbox (4096 MiB of 6144 MiB).
    let (status, res1) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 4096,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx1 = res1.unwrap();
    assert_eq!(sbx1.sandbox_id.edge_id(), "edge-adm-01");

    // Memory overflow (4096 + 4096 > 6144) returns 503 RESOURCE_EXHAUSTED.
    let (status, res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 4096,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let err = res.unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.edge_id.as_deref(), Some("edge-adm-01"));

    // Admit second sandbox (4096 + 2048 == 6144 MiB, 2/2 slots full).
    let (status, res2) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 2048,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let sbx2 = res2.unwrap();

    // Max sandboxes reached (2/2) rejects both sandbox creation and FnCall with 503.
    let (status, res) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            memory_limit_mb: 0,
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.unwrap_err().code, ErrorCode::ResourceExhausted);

    let (status, fn_res) = send_json::<_, FnCallInvokeResponse>(
        &app,
        Method::POST,
        routes::EDGE_FNCALL_INVOKE,
        Some(&FnCallInvokeRequest {
            language: "python".into(),
            code: "ok".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fn_res.unwrap_err().edge_id.as_deref(), Some("edge-adm-01"));

    // Deleting sbx2 frees capacity immediately so new workloads can be admitted.
    let del_uri = format!("/v1/edge/sandboxes/{}", sbx2.sandbox_id);
    let (status, stop_res) =
        send_json::<(), StopSandboxResponse>(&app, Method::DELETE, &del_uri, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stop_res.unwrap().state, SandboxState::Stopped);

    // GPU FnCall is rejected on a CPU-only node with 503 while CPU FnCall succeeds.
    let (status, gpu_fn) = send_json::<_, FnCallInvokeResponse>(
        &app,
        Method::POST,
        routes::EDGE_FNCALL_INVOKE,
        Some(&FnCallInvokeRequest {
            language: "python".into(),
            code: "gpu".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::Shared,
            timeout_ms: 5000,
            max_output_bytes: 4096,
            project_id: None,
            task_id: None,
            env: BTreeMap::new(),
            return_workspace_files: false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(gpu_fn.unwrap_err().code, ErrorCode::ResourceExhausted);

    let (status, cpu_fn) = send_json::<_, FnCallInvokeResponse>(
        &app,
        Method::POST,
        routes::EDGE_FNCALL_INVOKE,
        Some(&FnCallInvokeRequest {
            language: "python".into(),
            code: "hello-fncall".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5000,
            max_output_bytes: 4096,
            project_id: Some("proj-fn".into()),
            task_id: Some("oj-1".into()),
            env: BTreeMap::new(),
            return_workspace_files: false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fn_out = cpu_fn.unwrap();
    assert_eq!(fn_out.stdout, "hello-fncall");
    assert!(fn_out.warm_hit);
    assert_eq!(fn_out.edge_id, "edge-adm-01");

    let _ = edge.stop_sandbox(sbx1.sandbox_id.as_str()).await.unwrap();
}

#[tokio::test]
async fn spawn_initial_ping_failure_rolls_back_runtime_rootfs_and_admission_slot() {
    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-rollback");
    cfg.max_sandboxes = 1;
    cfg.memory_capacity_mb = 4096;

    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(InstrumentedRuntime::new(Duration::ZERO));
    runtime.fail_initial_connect.store(true, Ordering::Release);

    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let err = edge
        .create_sandbox(CreateSandboxRequest {
            memory_limit_mb: 4096,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::SandboxFailed);
    assert_eq!(err.edge_id.as_deref(), Some("edge-rollback"));
    assert_eq!(runtime.stop_calls.load(Ordering::Acquire), 1);

    let hb = edge.heartbeat_snapshot();
    assert_eq!(hb.active_sandboxes, 0);
    assert_eq!(hb.memory_used_mb, 0);

    runtime.fail_initial_connect.store(false, Ordering::Release);
    let created = edge
        .create_sandbox(CreateSandboxRequest {
            memory_limit_mb: 4096,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(created.state, SandboxState::Running);
    edge.stop_sandbox(created.sandbox_id.as_str())
        .await
        .unwrap();
}

#[tokio::test]
async fn full_router_data_plane_roundtrips_exec_files_http_stream_and_close_session() {
    let temp = tempfile::tempdir().unwrap();
    let cfg = test_config(&temp, "edge-dp-01");
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime.clone());
    let app = edge.router();

    let (status, created) = send_json::<_, SandboxInfo>(
        &app,
        Method::POST,
        routes::EDGE_SANDBOXES,
        Some(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: vec!["ws/demo:v1".into()],
            project_id: Some("swe-team".into()),
            task_id: Some("django-11099".into()),
            network_rules: BTreeMap::from([("pypi".to_string(), true)]),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let info = created.unwrap();
    let id = info.sandbox_id.as_str();

    let (status, got) =
        send_json::<(), SandboxInfo>(&app, Method::GET, &format!("/v1/edge/sandboxes/{id}"), None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(got.unwrap().state, SandboxState::Running);

    // Exec roundtrip.
    let (status, exec_res) = send_json::<_, ExecResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/exec"),
        Some(&ExecRequest {
            session_id: "sess-alpha".into(),
            cmd: "echo hello from edge".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exec_out = exec_res.unwrap();
    assert_eq!(exec_out.exit_code, 0);
    assert_eq!(exec_out.stdout, "hello from edge\n");
    assert!(!exec_out.replayed_from_log);

    // Files roundtrip: write -> stat -> list -> read -> delete.
    let payload_bytes = b"\x00\x01binary-patch-payload\xff";
    let (status, write_res) = send_json::<_, FileWriteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/write"),
        Some(&FileWriteRequest::from_bytes(
            "/workspace/src/patch.bin",
            payload_bytes,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(write_res.unwrap().bytes_written, payload_bytes.len() as u64);

    let (status, stat_res) = send_json::<_, FileStatResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/stat"),
        Some(&FileStatRequest {
            path: "/workspace/src/patch.bin".into(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let stat_out = stat_res.unwrap();
    assert!(stat_out.exists && stat_out.is_file);
    assert_eq!(stat_out.size_bytes, payload_bytes.len() as u64);

    let (status, list_res) = send_json::<_, FileListResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/list"),
        Some(&FileListRequest {
            path: "/workspace/src".into(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let entries = list_res.unwrap().entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "patch.bin");

    let (status, read_res) = send_json::<_, FileReadResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/read"),
        Some(&FileReadRequest {
            path: "/workspace/src/patch.bin".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read_res.unwrap().decode_bytes().unwrap(), payload_bytes);

    let (status, del_res) = send_json::<_, FileDeleteResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/files/delete"),
        Some(&FileDeleteRequest {
            path: "/workspace/src/patch.bin".into(),
            recursive: false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(del_res.unwrap().deleted);

    // HTTP proxy inside sandbox.
    let (status, http_res) = send_json::<_, HttpProxyResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/http"),
        Some(&HttpProxyRequest {
            method: "GET".into(),
            url: "http://127.0.0.1:8080/healthz".into(),
            headers: BTreeMap::new(),
            body_b64: None,
            timeout_ms: 5000,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let proxy_out = http_res.unwrap();
    assert_eq!(proxy_out.status, 200);
    assert_eq!(
        proxy_out.decode_body().unwrap(),
        b"http://127.0.0.1:8080/healthz"
    );

    // Interactive streaming: start -> input -> poll.
    let (status, start_res) = send_json::<_, StreamStartResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/stream/start"),
        Some(&StreamStartRequest {
            session_id: "sess-alpha".into(),
            cmd: "python3 -i".into(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: true,
            max_output_bytes: 65536,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let started = start_res.unwrap();
    assert_eq!(started.session_id, "sess-alpha");

    let (status, in_res) = send_json::<_, StreamInputResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/stream/input"),
        Some(&StreamInputRequest::from_bytes(
            &started.stream_id,
            b"print(42)\n",
            true,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(in_res.unwrap().accepted);

    let (status, poll_res) = send_json::<_, StreamPollResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/stream/poll"),
        Some(&StreamPollRequest {
            stream_id: started.stream_id.clone(),
            after_seq: Some(0),
            wait_ms: Some(100),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let polled = poll_res.unwrap();
    assert!(polled.done);
    assert_eq!(polled.frames.len(), 2);

    // Dynamic network rules PATCH.
    let (status, net_res) = send_json::<_, UpdateNetworkRulesResponse>(
        &app,
        Method::PATCH,
        &format!("/v1/edge/sandboxes/{id}/network_rules"),
        Some(&UpdateNetworkRulesRequest {
            network_rules: BTreeMap::from([
                ("pypi".to_string(), false),
                ("npm".to_string(), false),
            ]),
            custom_network_allowlist: vec!["10.0.0.0/8:443".into()],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(net_res.unwrap().network_rules.get("pypi"), Some(&false));
    assert_eq!(
        runtime.network_rules(&info.sandbox_id).unwrap().get("pypi"),
        Some(&false)
    );

    // Close session with an empty HTTP body.
    let (status, close_res) = send_json::<(), CloseSessionResponse>(
        &app,
        Method::POST,
        &format!("/v1/edge/sandboxes/{id}/sessions/sess-alpha/close"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let closed = close_res.unwrap();
    assert_eq!(closed.session_id, "sess-alpha");
    assert!(closed.closed);
    assert_eq!(closed.killed_processes, 1);

    // Stop sandbox.
    let (status, stop_res) = send_json::<(), StopSandboxResponse>(
        &app,
        Method::DELETE,
        &format!("/v1/edge/sandboxes/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stop_res.unwrap().state, SandboxState::Stopped);
}

#[tokio::test]
async fn edge_pty_websocket_and_port_tunnel_http_and_ws_with_auto_resume() {
    use axum::extract::ws::{Message, WebSocketUpgrade};
    use axum::routing::{any, get};
    use axum::Router;
    use futures::StreamExt;
    use stratabox_proto::routes::{HEADER_FORWARD_HOST, HEADER_FORWARD_URI};
    use stratabox_proto::{HEADER_AUTO_RESUMED, PtyWsClientControl, PtyWsServerControl};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&temp, "edge-ws-01");
    cfg.min_host_swap_free_pct = 0.0;
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(cfg, storage, runtime);

    let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_srv = edge.clone();
    let _edge_task = tokio::spawn(async move {
        let _ = edge_srv.serve_with_listener(edge_listener).await;
    });

    let sbx = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::Container,
            ..Default::default()
        })
        .await
        .unwrap();
    let id = sbx.sandbox_id.as_str();

    // Missing sandbox returns 404 JSON ApiError before WebSocket 101 upgrade.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let missing_resp = http
        .get(format!(
            "http://{edge_addr}/v1/edge/sandboxes/stratabox-edge-ws-01-ctr-missing/pty"
        ))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await
        .unwrap();
    assert_eq!(missing_resp.status().as_u16(), 404);

    // Pause sandbox first to verify WebSocket PTY transparently auto-resumes it.
    edge.pause_sandbox(id).await.unwrap();
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Paused);

    // Connect raw RFC 6455 client to `/v1/edge/sandboxes/{id}/pty?cols=80&rows=24`.
    let mut tcp = tokio::net::TcpStream::connect(edge_addr).await.unwrap();
    let handshake = format!(
        "GET /v1/edge/sandboxes/{id}/pty?cols=80&rows=24 HTTP/1.1\r\n\
         Host: {edge_addr}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    tcp.write_all(handshake.as_bytes()).await.unwrap();

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        head_buf.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(head_str.starts_with("HTTP/1.1 101"), "got: {head_str}");
    assert!(
        head_str
            .to_ascii_lowercase()
            .contains(&format!("{HEADER_AUTO_RESUMED}: true")),
        "expected auto-resumed header in: {head_str}"
    );
    assert_eq!(edge.get_sandbox(id).unwrap().state, SandboxState::Running);

    async fn send_masked_frame(s: &mut tokio::net::TcpStream, opcode: u8, data: &[u8]) {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = vec![0x80 | opcode, 0x80 | (data.len() as u8)];
        out.extend_from_slice(&mask);
        for (i, &b) in data.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        s.write_all(&out).await.unwrap();
    }

    async fn recv_server_frame(s: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).await.unwrap();
        let opcode = h[0] & 0x0f;
        let len = (h[1] & 0x7f) as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        (opcode, payload)
    }

    // Resize to 132x43, query `stty size`, and `exit`.
    let resize_msg = serde_json::to_vec(&PtyWsClientControl::Resize { cols: 132, rows: 43 }).unwrap();
    send_masked_frame(&mut tcp, 0x1, &resize_msg).await;
    send_masked_frame(&mut tcp, 0x2, b"stty size\n").await;
    let (op1, data1) = recv_server_frame(&mut tcp).await;
    assert_eq!(op1, 0x2);
    assert_eq!(data1, b"43 132\n");

    send_masked_frame(&mut tcp, 0x2, b"exit\n").await;
    let (op2, data2) = recv_server_frame(&mut tcp).await;
    assert_eq!(op2, 0x1);
    let ctrl: PtyWsServerControl = serde_json::from_slice(&data2).unwrap();
    assert_eq!(ctrl, PtyWsServerControl::Exit { exit_code: 0 });
    drop(tcp);

    // Start a live HTTP + WebSocket app server on 127.0.0.1:0 to test `EDGE_SANDBOX_PORT_TUNNEL`.
    let app_router = Router::new()
        .route(
            "/ws/hmr",
            get(|ws: WebSocketUpgrade| async move {
                ws.protocols(["vite-hmr"]).on_upgrade(|mut sock| async move {
                    while let Some(Ok(msg)) = sock.next().await {
                        match msg {
                            Message::Text(t) => {
                                let _ = sock.send(Message::Text(format!("hmr:{t}").into())).await;
                            }
                            Message::Binary(b) => {
                                let mut reply = b"bin:".to_vec();
                                reply.extend_from_slice(&b);
                                let _ = sock.send(Message::Binary(reply.into())).await;
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                })
            }),
        )
        .route(
            "/{*path}",
            any(|req: axum::extract::Request| async move {
                let method = req.method().to_string();
                let uri = req.uri().to_string();
                let custom = req
                    .headers()
                    .get("x-test-hdr")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                (
                    [("x-app-reply", "from-sandbox")],
                    format!("{method} {uri} [{custom}] body={}", String::from_utf8_lossy(&body)),
                )
            }),
        );

    let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let _app_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, app_router).await;
    });

    // Pause again and tunnel HTTP POST through `/v1/edge/sandboxes/{id}/port/{app_port}`.
    edge.pause_sandbox(id).await.unwrap();
    let tunnel_http = http
        .post(format!(
            "http://{edge_addr}/v1/edge/sandboxes/{id}/port/{app_port}"
        ))
        .header(HEADER_FORWARD_URI, "/api/items?limit=5")
        .header(HEADER_FORWARD_HOST, format!("{app_port}-{id}.sandbox.localhost"))
        .header("x-test-hdr", "magic-42")
        .body("payload-xyz")
        .send()
        .await
        .unwrap();
    assert_eq!(tunnel_http.status().as_u16(), 200);
    assert_eq!(
        tunnel_http
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        tunnel_http
            .headers()
            .get("x-app-reply")
            .and_then(|v| v.to_str().ok()),
        Some("from-sandbox")
    );
    let body_txt = tunnel_http.text().await.unwrap();
    assert_eq!(body_txt, "POST /api/items?limit=5 [magic-42] body=payload-xyz");

    // Tunnel WebSocket (`Upgrade: websocket` + `Sec-WebSocket-Protocol: vite-hmr`) through Edge port tunnel.
    let mut ws_tcp = tokio::net::TcpStream::connect(edge_addr).await.unwrap();
    let ws_req = format!(
        "GET /v1/edge/sandboxes/{id}/port/{app_port} HTTP/1.1\r\n\
         Host: {edge_addr}\r\n\
         {HEADER_FORWARD_URI}: /ws/hmr\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Protocol: vite-hmr\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    ws_tcp.write_all(ws_req.as_bytes()).await.unwrap();
    let mut ws_head = Vec::new();
    while !ws_head.ends_with(b"\r\n\r\n") {
        ws_tcp.read_exact(&mut byte).await.unwrap();
        ws_head.push(byte[0]);
    }
    let ws_head_str = String::from_utf8_lossy(&ws_head);
    assert!(ws_head_str.starts_with("HTTP/1.1 101"), "got: {ws_head_str}");
    assert!(
        ws_head_str.to_ascii_lowercase().contains("sec-websocket-protocol: vite-hmr"),
        "expected subprotocol in: {ws_head_str}"
    );

    send_masked_frame(&mut ws_tcp, 0x1, b"reload-css").await;
    let (op_t, data_t) = recv_server_frame(&mut ws_tcp).await;
    assert_eq!(op_t, 0x1);
    assert_eq!(data_t, b"hmr:reload-css");

    send_masked_frame(&mut ws_tcp, 0x2, &[1, 2, 3, 4]).await;
    let (op_b, data_b) = recv_server_frame(&mut ws_tcp).await;
    assert_eq!(op_b, 0x2);
    assert_eq!(data_b, b"bin:\x01\x02\x03\x04");
    drop(ws_tcp);

    edge.stop_sandbox(id).await.unwrap();
    edge.shutdown();
}
