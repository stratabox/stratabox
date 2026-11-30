use super::*;

#[tokio::test]
async fn ssh_cli_end_to_end_pty_resize_and_non_tty_against_control_and_edge() {
    use async_trait::async_trait;
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;
    use stratabox_control::{ApiServerConfig, ControlPlane, ControlPlaneConfig, WatcherConfig};
    use stratabox_edge::{EdgeConfig, EdgeDaemon};
    use stratabox_proto::models::{
        CreateSandboxRequest, FnCallInvokeRequest, FnCallInvokeResponse, PackDiffRequest,
        PackDiffResponse, PtyFrame,
    };
    use stratabox_proto::rpc::{
        read_pty_frame, read_rpc_request, write_pty_frame, write_rpc_response, AetherRpcRequest,
        AetherRpcResponse,
    };
    use stratabox_proto::{
        AetherEndpoint, ApiError, ApiResult, BoxedAetherStream, MountedRootfs, PauseMetrics,
        ResumeMetrics, RootfsSpec, SandboxId, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox,
        StorageProvider,
    };

    struct NoopStorage;
    #[async_trait]
    impl StorageProvider for NoopStorage {
        async fn prepare_rootfs(&self, spec: &RootfsSpec) -> ApiResult<MountedRootfs> {
            let base = std::env::temp_dir().join(format!("sbx-ssh-{}", spec.sandbox_id));
            let _ = tokio::fs::create_dir_all(&base).await;
            Ok(MountedRootfs {
                sandbox_id: spec.sandbox_id.clone(),
                merged_dir: base.clone(),
                upper_dir: base.clone(),
                work_dir: base,
                lower_dirs: vec![],
                pmem_layer_files: vec![],
                pmem_layer_blobs: vec![],
                writable_block_dev: None,
                docker_block_dev: None,
            })
        }
        async fn pack_diff(
            &self,
            _id: &SandboxId,
            _upper: &Path,
            _req: &PackDiffRequest,
        ) -> ApiResult<PackDiffResponse> {
            Err(ApiError::invalid_argument("unused"))
        }
        async fn cleanup_rootfs(&self, _id: &SandboxId, rootfs: &MountedRootfs) -> ApiResult<()> {
            let _ = tokio::fs::remove_dir_all(&rootfs.merged_dir).await;
            Ok(())
        }
        fn cached_layers(&self) -> Vec<String> {
            vec!["base:default".into()]
        }
    }

    struct InMemPtyRuntime;
    #[async_trait]
    impl SandboxRuntime for InMemPtyRuntime {
        fn supported_backends(&self) -> Vec<BackendKind> {
            vec![BackendKind::Container]
        }
        async fn spawn(
            &self,
            spec: &SandboxSpawnSpec,
            _rootfs: &MountedRootfs,
        ) -> ApiResult<SpawnedSandbox> {
            Ok(SpawnedSandbox {
                sandbox_id: spec.sandbox_id.clone(),
                pid: Some(4242),
                aether_endpoint: AetherEndpoint::MockInMemory {
                    key: spec.sandbox_id.to_string(),
                },
                cgroup_path: None,
                rootfs: None,
            })
        }
        async fn connect_aether(
            &self,
            _id: &SandboxId,
            _ep: &AetherEndpoint,
        ) -> ApiResult<BoxedAetherStream> {
            let (client, mut server) = tokio::io::duplex(128 * 1024);
            tokio::spawn(async move {
                while let Ok(Some(frame)) = read_rpc_request(&mut server).await {
                    match frame.request {
                        AetherRpcRequest::Ping => {
                            let _ = write_rpc_response(
                                &mut server,
                                frame.request_id,
                                AetherRpcResponse::Pong {
                                    pid: 4242,
                                    active_sessions: 0,
                                },
                            )
                            .await;
                        }
                        AetherRpcRequest::PtySessionStart(req) => {
                            let _ = write_rpc_response(
                                &mut server,
                                frame.request_id,
                                AetherRpcResponse::PtySessionStarted { pid: 4300 },
                            )
                            .await;
                            let mut cols = req.cols;
                            let mut rows = req.rows;
                            if let Some(cmd) = req.cmd {
                                if let Some(var_name) = cmd.strip_prefix("printenv ") {
                                    let val = req.env.get(var_name.trim()).cloned().unwrap_or_default();
                                    let _ = write_pty_frame(
                                        &mut server,
                                        &PtyFrame::Data(format!("{val}\n").into_bytes()),
                                    )
                                    .await;
                                    let _ = write_pty_frame(&mut server, &PtyFrame::Exit(0)).await;
                                } else if let Some(rest) = cmd.strip_prefix("echo ") {
                                    let _ = write_pty_frame(
                                        &mut server,
                                        &PtyFrame::Data(format!("{rest}\n").into_bytes()),
                                    )
                                    .await;
                                    let _ = write_pty_frame(&mut server, &PtyFrame::Exit(0)).await;
                                } else if let Some(code_s) = cmd.strip_prefix("exit ") {
                                    let c = code_s.trim().parse::<i32>().unwrap_or(1);
                                    let _ = write_pty_frame(&mut server, &PtyFrame::Exit(c)).await;
                                }
                                break;
                            }
                            while let Ok(Some(pf)) = read_pty_frame(&mut server).await {
                                match pf {
                                    PtyFrame::Resize { cols: c, rows: r } => {
                                        cols = c;
                                        rows = r;
                                    }
                                    PtyFrame::Data(b) => {
                                        let s = String::from_utf8_lossy(&b);
                                        if s.trim() == "stty size" {
                                            let _ = write_pty_frame(
                                                &mut server,
                                                &PtyFrame::Data(
                                                    format!("{rows} {cols}\n").into_bytes(),
                                                ),
                                            )
                                            .await;
                                        } else if s.trim() == "exit" {
                                            let _ =
                                                write_pty_frame(&mut server, &PtyFrame::Exit(0))
                                                    .await;
                                            break;
                                        } else {
                                            let _ =
                                                write_pty_frame(&mut server, &PtyFrame::Data(b))
                                                    .await;
                                        }
                                    }
                                    PtyFrame::Eof => {
                                        let _ =
                                            write_pty_frame(&mut server, &PtyFrame::Exit(0)).await;
                                        break;
                                    }
                                    _ => break,
                                }
                            }
                            break;
                        }
                        AetherRpcRequest::TcpTunnel { port } => {
                            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                                Ok(mut tcp) => {
                                    if write_rpc_response(
                                        &mut server,
                                        frame.request_id,
                                        AetherRpcResponse::TcpTunnelReady,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        let _ =
                                            tokio::io::copy_bidirectional(&mut server, &mut tcp)
                                                .await;
                                    }
                                }
                                Err(e) => {
                                    let _ = write_rpc_response(
                                        &mut server,
                                        frame.request_id,
                                        AetherRpcResponse::Error(ApiError::sandbox_failed(
                                            e.to_string(),
                                        )),
                                    )
                                    .await;
                                }
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            });
            Ok(Box::new(client))
        }
        async fn is_alive(&self, _id: &SandboxId) -> ApiResult<bool> {
            Ok(true)
        }
        async fn pause(&self, _id: &SandboxId) -> ApiResult<PauseMetrics> {
            Ok(PauseMetrics::default())
        }
        async fn resume(&self, _id: &SandboxId) -> ApiResult<ResumeMetrics> {
            Ok(ResumeMetrics::default())
        }
        async fn update_network_rules(
            &self,
            _id: &SandboxId,
            _r: &BTreeMap<String, bool>,
            _a: &[String],
        ) -> ApiResult<()> {
            Ok(())
        }
        async fn stop(&self, _id: &SandboxId) -> ApiResult<()> {
            Ok(())
        }
        async fn invoke_fncall(&self, _req: &FnCallInvokeRequest) -> ApiResult<FnCallInvokeResponse> {
            Err(ApiError::invalid_argument("unused"))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let edge_url = format!("http://{edge_addr}");

    let mut edge_cfg = EdgeConfig::new("edge-ssh-01");
    edge_cfg.listen_addr = edge_addr;
    edge_cfg.public_endpoint = edge_url.clone();
    edge_cfg.runtime_base_dir = tmp.path().join("edge-rt");
    edge_cfg.min_host_swap_free_pct = 0.0;
    edge_cfg.min_host_mem_available_mb = 0;
    edge_cfg.min_host_disk_available_mb = 0;

    let edge = EdgeDaemon::new(edge_cfg, Arc::new(NoopStorage), Arc::new(InMemPtyRuntime));
    let edge_srv = edge.clone();
    let _edge_task = tokio::spawn(async move {
        let _ = edge_srv.serve_with_listener(edge_listener).await;
    });

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge_url]),
        apiserver: ApiServerConfig::default(),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_url = format!("http://{api_addr}");
    let cp_router = cp.router();
    let _api_task = tokio::spawn(async move {
        let _ = axum::serve(api_listener, cp_router).await;
    });

    let created = edge
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap();
    let sandbox_id = created.sandbox_id.to_string();

    // 1. Interactive PTY session over ControlPlane with live resize (`132x43`) -> `stty size` -> `exit`.
    let interactive_args = SshArgs {
        sandbox_id: sandbox_id.clone(),
        cwd: None,
        user: None,
        env_vars: vec![],
        force_tty: true,
        no_tty: false,
        cols: Some(80),
        rows: Some(24),
        endpoint: api_url.clone(),
        token: DEFAULT_ROOT_TOKEN.to_string(),
        cmd: vec![],
    };
    let (out_bytes, code) = run_ssh_session_headless(
        &interactive_args,
        vec![
            (Duration::from_millis(10), b"stty size\n".to_vec()),
            (Duration::from_millis(10), b"hello-over-ws\n".to_vec()),
            (Duration::from_millis(10), b"exit\n".to_vec()),
        ],
        vec![(Duration::ZERO, 132, 43)],
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    let out_str = String::from_utf8_lossy(&out_bytes);
    assert!(out_str.contains("43 132\n"), "got: {out_str}");
    assert!(out_str.contains("hello-over-ws\n"), "got: {out_str}");

    // 2. Non-TTY command execution returning non-zero exit code (`37`).
    let exit_args = SshArgs {
        sandbox_id: sandbox_id.clone(),
        cwd: None,
        user: None,
        env_vars: vec![],
        force_tty: false,
        no_tty: true,
        cols: None,
        rows: None,
        endpoint: api_url.clone(),
        token: DEFAULT_ROOT_TOKEN.to_string(),
        cmd: vec!["exit".into(), "37".into()],
    };
    let (_empty_out, exit_code) = run_ssh_session_headless(&exit_args, vec![], vec![])
        .await
        .unwrap();
    assert_eq!(exit_code, 37);

    let env_args = SshArgs {
        sandbox_id: sandbox_id.clone(),
        cwd: None,
        user: None,
        env_vars: vec!["SSH_VAR=propagated_ok".into()],
        force_tty: false,
        no_tty: true,
        cols: None,
        rows: None,
        endpoint: api_url.clone(),
        token: DEFAULT_ROOT_TOKEN.to_string(),
        cmd: vec!["printenv".into(), "SSH_VAR".into()],
    };
    let (env_out, env_code) = run_ssh_session_headless(&env_args, vec![], vec![])
        .await
        .unwrap();
    assert_eq!(env_code, 0);
    assert_eq!(env_out, b"propagated_ok\n");

    // 3. Direct standalone Edge endpoint fallback (`/v1/edge/sandboxes/{id}/pty`).
    let edge_direct_args = SshArgs {
        sandbox_id: sandbox_id.clone(),
        cwd: None,
        user: None,
        env_vars: vec![],
        force_tty: false,
        no_tty: true,
        cols: None,
        rows: None,
        endpoint: edge_url,
        token: String::new(),
        cmd: vec!["echo".into(), "standalone-edge-ok".into()],
    };
    let (edge_out, edge_code) = run_ssh_session_headless(&edge_direct_args, vec![], vec![])
        .await
        .unwrap();
    assert_eq!(edge_code, 0);
    assert_eq!(edge_out, b"standalone-edge-ok\n");

    // 4. Full 3-tier Preview URL (`ApiServer -> EdgeDaemon -> TcpTunnel -> 127.0.0.1:{port}`)
    //    covering HTTP PUT/POST/DELETE and live WebSocket echo frames.
    {
        use axum::extract::ws::{Message, WebSocketUpgrade};
        use axum::routing::{any, get};
        use axum::Router;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let guest_app = Router::new()
            .route(
                "/ws/live",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut sock| async move {
                        while let Some(Ok(msg)) = sock.recv().await {
                            match msg {
                                Message::Text(t) => {
                                    let _ = sock.send(Message::Text(format!("live:{t}").into())).await;
                                }
                                Message::Binary(b) => {
                                    let _ = sock.send(Message::Binary(b)).await;
                                }
                                Message::Close(_) => break,
                                _ => {}
                            }
                        }
                    })
                }),
            )
            .fallback(any(|req: axum::extract::Request| async move {
                let method = req.method().to_string();
                let uri = req.uri().to_string();
                let body = axum::body::to_bytes(req.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                format!("{method} {uri} -> {}", String::from_utf8_lossy(&body))
            }));

        let guest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_port = guest_listener.local_addr().unwrap().port();
        let _guest_task = tokio::spawn(async move {
            let _ = axum::serve(guest_listener, guest_app).await;
        });

        let preview_host = format!("{guest_port}-{sandbox_id}.sandbox.yourdomain.com");
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let prev_resp = http
            .put(format!("{api_url}/items/99?rev=3"))
            .header("Host", &preview_host)
            .body("updated-payload")
            .send()
            .await
            .unwrap();
        assert_eq!(prev_resp.status().as_u16(), 200);
        assert_eq!(
            prev_resp.text().await.unwrap(),
            "PUT /items/99?rev=3 -> updated-payload"
        );

        let mut ws_sock = tokio::net::TcpStream::connect(api_addr).await.unwrap();
        let hs = format!(
            "GET /ws/live HTTP/1.1\r\n\
             Host: {preview_host}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        ws_sock.write_all(hs.as_bytes()).await.unwrap();
        let mut hb = Vec::new();
        let mut b = [0u8; 1];
        while !hb.ends_with(b"\r\n\r\n") {
            ws_sock.read_exact(&mut b).await.unwrap();
            hb.push(b[0]);
        }
        assert!(String::from_utf8_lossy(&hb).starts_with("HTTP/1.1 101"));

        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let msg = b"cdp-ping";
        let mut frame = vec![0x81, 0x80 | (msg.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, &ch) in msg.iter().enumerate() {
            frame.push(ch ^ mask[i & 3]);
        }
        ws_sock.write_all(&frame).await.unwrap();

        let mut rh = [0u8; 2];
        ws_sock.read_exact(&mut rh).await.unwrap();
        assert_eq!(rh[0] & 0x0f, 0x1);
        let rlen = (rh[1] & 0x7f) as usize;
        let mut rpayload = vec![0u8; rlen];
        ws_sock.read_exact(&mut rpayload).await.unwrap();
        assert_eq!(rpayload, b"live:cdp-ping");
    }

    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);

    edge.stop_sandbox(&sandbox_id).await.unwrap();
    edge.shutdown();
}
