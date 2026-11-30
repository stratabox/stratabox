//! Auto-resume/placement-retry telemetry headers, fleet savings aggregation, OCI import, and streaming upload.

mod common;
use common::*;

#[tokio::test]
async fn p99_telemetry_headers_and_fleet_memory_savings_aggregation() {
    use stratabox_proto::{HEADER_AUTO_RESUMED, HEADER_AUTO_RESUME_MS, HEADER_PLACEMENT_RETRIES};

    let edge1 = RunningMockEdge::spawn("edge-retry-01", false, 16, 65_536, vec![]).await;
    let edge2 = RunningMockEdge::spawn("edge-retry-02", false, 16, 65_536, vec![]).await;
    edge1.state.force_503.store(true, Ordering::SeqCst);
    *edge2.state.cpu_utilization.write() = 0.85;

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints(vec![edge1.url.clone(), edge2.url.clone()]),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let api_srv = Arc::clone(&cp.apiserver);
    let _api_task = tokio::spawn(async move {
        let _ = api_srv.serve(listener).await;
    });
    let http = build_http_client(Some(Duration::from_secs(10)));

    // `POST /v1/sandboxes` retries once from `edge-retry-01` (503) onto `edge-retry-02` (200).
    let create_resp = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status().as_u16(), 200);
    assert_eq!(
        create_resp
            .headers()
            .get(HEADER_PLACEMENT_RETRIES)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let sbx1: SandboxInfo = create_resp.json().await.unwrap();
    assert_eq!(sbx1.edge_id, "edge-retry-02");

    // `POST /v1/fncall/invoke` also retries once from `edge-retry-01` onto `edge-retry-02`.
    let _ = cp.watcher.poll_once().await;
    let fn_resp = http
        .post(format!("{api_url}{}", routes::FNCALL_INVOKE))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FnCallInvokeRequest {
            language: "python".into(),
            code: "print(42)".into(),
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
        })
        .send()
        .await
        .unwrap();
    assert_eq!(fn_resp.status().as_u16(), 200);
    assert_eq!(
        fn_resp
            .headers()
            .get(HEADER_PLACEMENT_RETRIES)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let fn_out: FnCallInvokeResponse = fn_resp.json().await.unwrap();
    assert_eq!(fn_out.edge_id, "edge-retry-02");

    edge1.state.force_503.store(false, Ordering::SeqCst);
    let _ = cp.watcher.poll_once().await;
    let create_zero = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap();
    assert_eq!(create_zero.status().as_u16(), 200);
    assert_eq!(
        create_zero
            .headers()
            .get(HEADER_PLACEMENT_RETRIES)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let sbx2: SandboxInfo = create_zero.json().await.unwrap();
    assert_eq!(sbx2.edge_id, "edge-retry-01");

    // Pause `sbx1` and verify `exec` forwards `X-StrataBox-Auto-Resumed` and `X-StrataBox-Auto-Resume-Ms`.
    let pause_res = http
        .post(format!("{api_url}/v1/sandboxes/{}/pause", sbx1.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pause_res.status().as_u16(), 200);

    let exec_resumed_resp = http
        .post(format!("{api_url}/v1/sandboxes/{}/exec", sbx1.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "echo wake".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(exec_resumed_resp.status().as_u16(), 200);
    assert_eq!(
        exec_resumed_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        exec_resumed_resp
            .headers()
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );
    let exec_resumed: ExecResponse = exec_resumed_resp.json().await.unwrap();
    assert!(exec_resumed.auto_resumed);
    assert_eq!(exec_resumed.auto_resume_ms, 7);

    let exec_warm_resp = http
        .post(format!("{api_url}/v1/sandboxes/{}/exec", sbx1.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "echo warm".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(exec_warm_resp.status().as_u16(), 200);
    assert_eq!(
        exec_warm_resp
            .headers()
            .get(HEADER_AUTO_RESUMED)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    assert_eq!(
        exec_warm_resp
            .headers()
            .get(HEADER_AUTO_RESUME_MS)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let exec_warm: ExecResponse = exec_warm_resp.json().await.unwrap();
    assert!(!exec_warm.auto_resumed);
    assert_eq!(exec_warm.auto_resume_ms, 0);

    // Verify fleet memory-savings aggregation across both edges via `GET /v1/watcher/fleet`.
    let pause_sbx2 = http
        .post(format!("{api_url}/v1/sandboxes/{}/pause", sbx2.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(pause_sbx2.status().as_u16(), 200);

    edge1.state.auto_pause_count.store(3, Ordering::SeqCst);
    edge1.state.auto_resume_count.store(2, Ordering::SeqCst);
    edge1
        .state
        .reclaimed_bytes_total
        .store(64 * 1024 * 1024, Ordering::SeqCst);
    *edge1.state.paused_gib_hours_saved.write() = 0.125;

    edge2.state.auto_pause_count.store(5, Ordering::SeqCst);
    edge2.state.auto_resume_count.store(4, Ordering::SeqCst);
    edge2
        .state
        .reclaimed_bytes_total
        .store(192 * 1024 * 1024, Ordering::SeqCst);
    *edge2.state.paused_gib_hours_saved.write() = 0.375;

    let _ = cp.watcher.poll_once().await;

    let fleet: FleetSnapshot = http
        .get(format!("{api_url}{}", routes::WATCHER_FLEET))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet.total_paused_sandboxes, 1);
    assert_eq!(fleet.total_auto_pause_count, 8);
    assert_eq!(fleet.total_auto_resume_count, 6);
    assert_eq!(fleet.total_reclaimed_bytes, 256 * 1024 * 1024);
    assert!((fleet.total_paused_gib_hours_saved - 0.5).abs() < 1e-9);
}

#[tokio::test]
async fn control_plane_exec_timeout_zero_stream_kill_import_oci_and_streaming_upload() {
    let edge = RunningMockEdge::spawn("edge-harbor-01", false, 10, 32_768, vec![]).await;
    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge.url]),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let (api_url, _srv_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let limited_tok: stratabox_proto::iam::IssueTokenResponse = http
        .post(format!("{api_url}{}", routes::IAM_TOKENS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&IssueTokenRequest {
            project_id: DEFAULT_ROOT_PROJECT_ID.to_string(),
            principal: "readonly-viewer".into(),
            permissions: Some(BTreeSet::from([Permission::Pause])),
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // `timeout_ms: 0` normalizes to `DEFAULT_EXEC_TIMEOUT_MS` (60_000).
    let sbx: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let exec_out: ExecResponse = http
        .post(format!("{api_url}/v1/sandboxes/{}/exec", sbx.sandbox_id))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "echo zero".into(),
            timeout_ms: 0,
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
    assert_eq!(exec_out.exit_code, 0);
    assert_eq!(
        edge.state.last_exec_timeout_ms.load(Ordering::SeqCst),
        stratabox_proto::DEFAULT_EXEC_TIMEOUT_MS
    );

    let unauth_kill = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/stream/kill",
            sbx.sandbox_id
        ))
        .json(&StreamKillRequest {
            stream_id: "s-1".into(),
            signal: 9,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_kill.status().as_u16(), 401);

    let kill_out: StreamKillResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/stream/kill",
            sbx.sandbox_id
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&StreamKillRequest {
            stream_id: "s-1".into(),
            signal: 15,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(kill_out.stream_id, "s-1");
    assert!(kill_out.killed);

    // `POST /v1/layers/import_oci` enforces IAM and forwards to the target edge.
    let forbidden_import = http
        .post(format!("{api_url}{}", routes::LAYERS_IMPORT_OCI))
        .bearer_auth(&limited_tok.token)
        .json(&ImportOciLayerRequest {
            layer_id: "base/denied:v1".into(),
            source: "docker:alpine:3.20".into(),
            image_ref: None,
            multi_device: false,
            overwrite: true,
            pull_if_missing: true,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_import.status().as_u16(), 403);

    let imported: LayerInfo = http
        .post(format!("{api_url}{}", routes::LAYERS_IMPORT_OCI))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ImportOciLayerRequest {
            layer_id: "base/imported:v1".into(),
            source: "docker:python:3.12-slim".into(),
            image_ref: Some("python:3.12-slim".into()),
            multi_device: false,
            overwrite: true,
            pull_if_missing: true,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(imported.layer_id, "base/imported:v1");
    assert_eq!(imported.edge_ids, vec!["edge-harbor-01".to_string()]);
    assert_eq!(
        imported
            .oci_config
            .as_ref()
            .and_then(|c| c.user.as_deref()),
        Some("builder")
    );

    // `POST /v1/layers/upload` enforces IAM and streams raw binary payloads to the target edge.
    let raw_tar = vec![0x5Au8; 256 * 1024];
    let forbidden_upload = http
        .post(format!(
            "{api_url}{}?layer_id=base/nope:v1&kind=base&format=oci_tar&overwrite=true",
            routes::LAYERS_UPLOAD
        ))
        .bearer_auth(&limited_tok.token)
        .body(raw_tar.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_upload.status().as_u16(), 403);

    let uploaded: LayerInfo = http
        .post(format!(
            "{api_url}{}?layer_id=base/streamed:v2&kind=base&format=oci_tar&overwrite=true",
            routes::LAYERS_UPLOAD
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .header("content-type", "application/octet-stream")
        .body(raw_tar.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uploaded.layer_id, "base/streamed:v2");
    assert_eq!(uploaded.kind, LayerKind::Base);
    assert_eq!(uploaded.size_bytes, raw_tar.len() as u64);
    assert_eq!(uploaded.edge_ids, vec!["edge-harbor-01".to_string()]);
    assert_eq!(*edge.state.last_stream_upload_bytes.read(), raw_tar);
}

#[tokio::test]
async fn apiserver_pty_ws_auth_and_stateless_preview_subdomain_http_and_ws_reverse_proxy() {
    use axum::extract::ws::{Message, WebSocketUpgrade};
    use axum::extract::{Path, Query, Request};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::{any, get};
    use axum::{Json, Router};
    use futures::StreamExt;
    use stratabox_proto::routes::{HEADER_FORWARD_HOST, HEADER_FORWARD_URI};
    use stratabox_proto::{
        EdgeHeartbeatSnapshot, PtyStreamQuery, PtyWsClientControl, PtyWsServerControl, SandboxId,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Spin up a real in-sandbox app server on 127.0.0.1:0 serving HTTP (GET/POST/DELETE/302) + WebSocket HMR.
    let sandbox_app = Router::new()
        .route("/redirect", get(|| async { Redirect::temporary("/login") }))
        .route(
            "/ws/echo",
            get(|ws: WebSocketUpgrade, req: Request| async move {
                let q = req.uri().query().unwrap_or("").to_string();
                ws.on_upgrade(move |mut sock| async move {
                    let _ = sock.send(Message::Text(format!("connected:{q}").into())).await;
                    while let Some(Ok(msg)) = sock.next().await {
                        match msg {
                            Message::Text(t) => {
                                let _ = sock.send(Message::Text(format!("echo:{t}").into())).await;
                            }
                            Message::Binary(b) => {
                                let mut out = b"raw:".to_vec();
                                out.extend_from_slice(&b);
                                let _ = sock.send(Message::Binary(out.into())).await;
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                })
            }),
        )
        .fallback(any(|req: Request| async move {
            let method = req.method().to_string();
            let path_q = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let host = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let custom = req
                .headers()
                .get("x-preview-hdr")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                .await
                .unwrap();
            (
                StatusCode::OK,
                [("x-sandbox-app", "ok")],
                format!(
                    "{method} {path_q} host={host} hdr={custom} body={}",
                    String::from_utf8_lossy(&body)
                ),
            )
        }));

    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let _app_task = tokio::spawn(async move {
        let _ = axum::serve(app_listener, sandbox_app).await;
    });

    // 2. Spin up a mock Edge node supporting heartbeat, `/v1/edge/sandboxes/{id}/pty` (asserting `token`
    //    query param was stripped by ApiServer), and `/v1/edge/sandboxes/{id}/port/{port}` tunneling
    //    into `127.0.0.1:{port}`.
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_url = format!("http://{edge_addr}");
    let edge_url_hb = edge_url.clone();
    let target_sbx_id =
        SandboxId::new("edge-prev-01", BackendKind::MicroVm, "abcdef012345").unwrap();
    let expected_sbx_str = target_sbx_id.to_string();

    let edge_router = Router::new()
        .route(
            routes::EDGE_HEARTBEAT,
            get(move || {
                let ep = edge_url_hb.clone();
                async move {
                    Json(EdgeHeartbeatSnapshot {
                        edge_id: "edge-prev-01".into(),
                        healthy: true,
                        endpoint: ep,
                        is_cloud: false,
                        supported_backends: vec![BackendKind::MicroVm, BackendKind::Container],
                        hardware_tags: vec!["cpu".into(), "kvm".into()],
                        cached_layers: vec![],
                        cached_snapshots: vec![],
                        cpu_utilization: 0.1,
                        cpu_cores_total: 16,
                        memory_used_mb: 1024,
                        memory_total_mb: 32768,
                        active_sandboxes: 1,
                        max_sandboxes: 32,
                        counts_by_group: vec![],
                        timestamp_ms: stratabox_proto::now_epoch_ms(),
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
            }),
        )
        .route(
            routes::EDGE_SANDBOX_PTY_WS,
            get(
                move |Path(id): Path<String>,
                      Query(q): Query<PtyStreamQuery>,
                      ws: WebSocketUpgrade| {
                    let valid_id = expected_sbx_str.clone();
                    async move {
                        // Ensure ApiServer stripped `?token=...` before forwarding upstream.
                        assert!(q.token.is_none(), "ApiServer must strip token query param");
                        if id != valid_id {
                            return ApiError::not_found("sandbox not found").into_response();
                        }
                        let mut cols = q.cols.unwrap_or(80);
                        let mut rows = q.rows.unwrap_or(24);
                        ws.on_upgrade(move |mut sock| async move {
                            while let Some(Ok(msg)) = sock.next().await {
                                match msg {
                                    Message::Binary(b) => {
                                        if b.as_ref() == b"size\n" {
                                            let _ = sock
                                                .send(Message::Binary(
                                                    format!("{rows} {cols}\n").into_bytes().into(),
                                                ))
                                                .await;
                                        } else if b.as_ref() == b"exit\n" {
                                            let exit_txt = serde_json::to_string(
                                                &PtyWsServerControl::Exit { exit_code: 0 },
                                            )
                                            .unwrap();
                                            let _ = sock.send(Message::Text(exit_txt.into())).await;
                                            let _ = sock.send(Message::Close(None)).await;
                                            break;
                                        } else {
                                            let _ = sock.send(Message::Binary(b)).await;
                                        }
                                    }
                                    Message::Text(t) => {
                                        if let Ok(PtyWsClientControl::Resize {
                                            cols: c,
                                            rows: r,
                                        }) = serde_json::from_str::<PtyWsClientControl>(&t)
                                        {
                                            cols = c;
                                            rows = r;
                                        }
                                    }
                                    Message::Close(_) => break,
                                    _ => {}
                                }
                            }
                        })
                    }
                },
            ),
        )
        .route(
            routes::EDGE_SANDBOX_PORT_TUNNEL,
            any(|Path((_id, port)): Path<(String, u16)>, req: Request| async move {
                let fwd_uri = req
                    .headers()
                    .get(HEADER_FORWARD_URI)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("/")
                    .to_string();
                let fwd_host = req
                    .headers()
                    .get(HEADER_FORWARD_HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("localhost")
                    .to_string();

                let is_ws = req
                    .headers()
                    .get("upgrade")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s.eq_ignore_ascii_case("websocket"));

                if is_ws {
                    let (mut parts, _) = req.into_parts();
                    let ws =
                        <WebSocketUpgrade as axum::extract::FromRequestParts<()>>::from_request_parts(
                            &mut parts, &(),
                        )
                        .await
                        .unwrap();
                    return ws.on_upgrade(move |mut client_ws| async move {
                        let mut upstream =
                            tokio::net::TcpStream::connect(("127.0.0.1", port))
                                .await
                                .unwrap();
                        let hs = format!(
                            "GET {fwd_uri} HTTP/1.1\r\n\
                             Host: {fwd_host}\r\n\
                             Connection: Upgrade\r\n\
                             Upgrade: websocket\r\n\
                             Sec-WebSocket-Version: 13\r\n\
                             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                        );
                        upstream.write_all(hs.as_bytes()).await.unwrap();
                        let mut hb = Vec::new();
                        let mut b = [0u8; 1];
                        while !hb.ends_with(b"\r\n\r\n") {
                            upstream.read_exact(&mut b).await.unwrap();
                            hb.push(b[0]);
                        }
                        // Read initial greeting frame from `sandbox_app` and echo loop.
                        loop {
                            tokio::select! {
                                cm = client_ws.next() => {
                                    match cm {
                                        Some(Ok(Message::Text(t))) => {
                                            let mask = [1u8, 2, 3, 4];
                                            let mut f = vec![0x81, 0x80 | (t.len() as u8)];
                                            f.extend_from_slice(&mask);
                                            for (i, &ch) in t.as_bytes().iter().enumerate() {
                                                f.push(ch ^ mask[i & 3]);
                                            }
                                            if upstream.write_all(&f).await.is_err() { break; }
                                        }
                                        Some(Ok(Message::Binary(bin))) => {
                                            let mask = [5u8, 6, 7, 8];
                                            let mut f = vec![0x82, 0x80 | (bin.len() as u8)];
                                            f.extend_from_slice(&mask);
                                            for (i, &ch) in bin.iter().enumerate() {
                                                f.push(ch ^ mask[i & 3]);
                                            }
                                            if upstream.write_all(&f).await.is_err() { break; }
                                        }
                                        _ => break,
                                    }
                                }
                                hdr_res = async {
                                    let mut h = [0u8; 2];
                                    upstream.read_exact(&mut h).await.map(|_| h)
                                } => {
                                    let Ok(h) = hdr_res else { break };
                                    let op = h[0] & 0x0f;
                                    let len = (h[1] & 0x7f) as usize;
                                    let mut p = vec![0u8; len];
                                    if upstream.read_exact(&mut p).await.is_err() { break; }
                                    let msg = if op == 0x1 {
                                        Message::Text(String::from_utf8_lossy(&p).into_owned().into())
                                    } else if op == 0x2 {
                                        Message::Binary(p.into())
                                    } else {
                                        break;
                                    };
                                    if client_ws.send(msg).await.is_err() { break; }
                                }
                            }
                        }
                    });
                }

                let method = req.method().clone();
                let headers = req.headers().clone();
                let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap();
                let mut rb = client
                    .request(method, format!("http://127.0.0.1:{port}{fwd_uri}"))
                    .header("host", &fwd_host);
                if let Some(v) = headers.get("x-preview-hdr") {
                    rb = rb.header("x-preview-hdr", v);
                }
                let up = rb.body(body).send().await.unwrap();
                let st = StatusCode::from_u16(up.status().as_u16()).unwrap();
                let mut out_hdrs = axum::http::HeaderMap::new();
                for (k, v) in up.headers() {
                    out_hdrs.append(k.clone(), v.clone());
                }
                let bytes = up.bytes().await.unwrap();
                (st, out_hdrs, bytes).into_response()
            }),
        );

    let _edge_srv = tokio::spawn(async move {
        let _ = axum::serve(edge_listener, edge_router).await;
    });

    // 3. Boot stateless ControlPlane with `preview_base_domain = Some("sandbox.yourdomain.com")`.
    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge_url]),
        apiserver: ApiServerConfig {
            preview_base_domain: Some("sandbox.yourdomain.com".into()),
            ..Default::default()
        },
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;
    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_url = format!("http://{api_addr}");
    let cp_router = cp.router();
    let _api_task = tokio::spawn(async move {
        let _ = axum::serve(api_listener, cp_router).await;
    });

    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Unauthenticated `/v1/sandboxes/{id}/pty` returns 401.
    let unauth = http
        .get(format!("{api_url}/v1/sandboxes/{target_sbx_id}/pty"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // Browser-style `?token=<token>` query parameter auth on `/v1/sandboxes/{id}/pty` upgrades cleanly.
    async fn ws_send(s: &mut tokio::net::TcpStream, op: u8, payload: &[u8]) {
        let mask = [0xaa, 0xbb, 0xcc, 0xdd];
        let mut f = vec![0x80 | op, 0x80 | (payload.len() as u8)];
        f.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            f.push(b ^ mask[i & 3]);
        }
        s.write_all(&f).await.unwrap();
    }
    async fn ws_recv(s: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
        let mut h = [0u8; 2];
        s.read_exact(&mut h).await.unwrap();
        let op = h[0] & 0x0f;
        let len = (h[1] & 0x7f) as usize;
        let mut p = vec![0u8; len];
        s.read_exact(&mut p).await.unwrap();
        (op, p)
    }

    let mut pty_sock = tokio::net::TcpStream::connect(api_addr).await.unwrap();
    let pty_hs = format!(
        "GET /v1/sandboxes/{target_sbx_id}/pty?cols=80&rows=24&token={DEFAULT_ROOT_TOKEN} HTTP/1.1\r\n\
         Host: {api_addr}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    pty_sock.write_all(pty_hs.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut b1 = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        pty_sock.read_exact(&mut b1).await.unwrap();
        head.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));

    let resize_txt =
        serde_json::to_vec(&PtyWsClientControl::Resize { cols: 140, rows: 50 }).unwrap();
    ws_send(&mut pty_sock, 0x1, &resize_txt).await;
    ws_send(&mut pty_sock, 0x2, b"size\n").await;
    let (op, out) = ws_recv(&mut pty_sock).await;
    assert_eq!(op, 0x2);
    assert_eq!(out, b"50 140\n");

    ws_send(&mut pty_sock, 0x2, b"exit\n").await;
    let (op_exit, exit_bytes) = ws_recv(&mut pty_sock).await;
    assert_eq!(op_exit, 0x1);
    assert_eq!(
        serde_json::from_slice::<PtyWsServerControl>(&exit_bytes).unwrap(),
        PtyWsServerControl::Exit { exit_code: 0 }
    );
    drop(pty_sock);

    // 4. Preview URL HTTP reverse proxy (`Host: {app_port}-{target_sbx_id}.sandbox.yourdomain.com`):
    let preview_host = format!("{app_port}-{target_sbx_id}.sandbox.yourdomain.com");

    // POST with query string + custom header + body (even on a path like `/healthz` or `/v1/custom`).
    let prev_post = http
        .post(format!("{api_url}/v1/app/submit?step=2"))
        .header("Host", &preview_host)
        .header("x-preview-hdr", "vite-dev")
        .body("hello-preview")
        .send()
        .await
        .unwrap();
    assert_eq!(prev_post.status().as_u16(), 200);
    assert_eq!(
        prev_post
            .headers()
            .get("x-sandbox-app")
            .and_then(|v| v.to_str().ok()),
        Some("ok")
    );
    assert_eq!(
        prev_post.text().await.unwrap(),
        format!("POST /v1/app/submit?step=2 host={preview_host} hdr=vite-dev body=hello-preview")
    );

    // 302 Redirect from sandbox app is returned verbatim (not followed by ApiServer).
    let prev_redir = http
        .get(format!("{api_url}/redirect"))
        .header("Host", &preview_host)
        .send()
        .await
        .unwrap();
    assert_eq!(prev_redir.status().as_u16(), 307);
    assert_eq!(
        prev_redir
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok()),
        Some("/login")
    );

    // Non-matching domain (`evil.example.com`) is not treated as a preview domain when `preview_base_domain` is set.
    let non_matching = http
        .get(format!("{api_url}/healthz"))
        .header("Host", format!("{app_port}-{target_sbx_id}.evil.example.com"))
        .send()
        .await
        .unwrap();
    assert_eq!(non_matching.status().as_u16(), 200);
    assert_eq!(
        non_matching.json::<serde_json::Value>().await.unwrap()["status"],
        "ok"
    );

    // 5. Preview URL WebSocket upgrade (`Host: {app_port}-{target_sbx_id}.sandbox.yourdomain.com`, `/ws/echo?mode=hmr`):
    let mut prev_ws = tokio::net::TcpStream::connect(api_addr).await.unwrap();
    let prev_ws_hs = format!(
        "GET /ws/echo?mode=hmr HTTP/1.1\r\n\
         Host: {preview_host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    prev_ws.write_all(prev_ws_hs.as_bytes()).await.unwrap();
    let mut prev_head = Vec::new();
    while !prev_head.ends_with(b"\r\n\r\n") {
        prev_ws.read_exact(&mut b1).await.unwrap();
        prev_head.push(b1[0]);
    }
    assert!(String::from_utf8_lossy(&prev_head).starts_with("HTTP/1.1 101"));

    let (op_g, greet) = ws_recv(&mut prev_ws).await;
    assert_eq!(op_g, 0x1);
    assert_eq!(greet, b"connected:mode=hmr");

    ws_send(&mut prev_ws, 0x1, b"hot-update").await;
    let (op_e, echoed) = ws_recv(&mut prev_ws).await;
    assert_eq!(op_e, 0x1);
    assert_eq!(echoed, b"echo:hot-update");

    ws_send(&mut prev_ws, 0x2, &[0xde, 0xad, 0xbe, 0xef]).await;
    let (op_b, bin_echo) = ws_recv(&mut prev_ws).await;
    assert_eq!(op_b, 0x2);
    assert_eq!(bin_echo, b"raw:\xde\xad\xbe\xef");
    drop(prev_ws);

    // ApiServer remains 100% stateless (`resting_sandbox_state_len() == 0`).
    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);
}
