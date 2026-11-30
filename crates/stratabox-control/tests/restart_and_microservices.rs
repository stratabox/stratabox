//! Stateless `ApiServer` + `Watcher` restart recovery and standalone four-microservice HTTP mode.

mod common;
use common::*;

#[tokio::test]
async fn stateless_apiserver_and_watcher_kill_restart_recovery_preserves_live_sandboxes() {
    let edge_alpha = RunningMockEdge::spawn("edge-alpha", false, 64, 256_000, vec![]).await;
    let edge_beta = RunningMockEdge::spawn("edge-beta", false, 64, 256_000, vec![]).await;

    let http = build_http_client(Some(Duration::from_secs(10)));

    // Generation 1 control plane.
    let cp_gen1 = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            seed_endpoints: vec![edge_alpha.url.clone(), edge_beta.url.clone()],
            poll_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ..Default::default()
    });
    let poller_gen1 = cp_gen1.start_watcher_poller();
    let (api_url_gen1, abort_gen1) = spawn_router_server(cp_gen1.router()).await;

    let mut sbx_alpha_id = None;
    let mut sbx_beta_id = None;
    for i in 0..8 {
        let info: SandboxInfo = http
            .post(format!("{api_url_gen1}{}", routes::SANDBOXES))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .json(&CreateSandboxRequest {
                backend: BackendKind::Container,
                task_id: Some(format!("rollout-{i}")),
                ..Default::default()
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if info.edge_id == "edge-alpha" && sbx_alpha_id.is_none() {
            sbx_alpha_id = Some(info.sandbox_id.to_string());
        }
        if info.edge_id == "edge-beta" && sbx_beta_id.is_none() {
            sbx_beta_id = Some(info.sandbox_id.to_string());
        }
    }
    let sbx_a = sbx_alpha_id.expect("at least one sandbox placed on edge-alpha");
    let sbx_b = sbx_beta_id.expect("at least one sandbox placed on edge-beta");

    for (sbx_id, msg) in [
        (&sbx_a, b"alpha-alive-across-restart" as &[u8]),
        (&sbx_b, b"beta-alive"),
    ] {
        let wr = http
            .post(format!("{api_url_gen1}/v1/sandboxes/{sbx_id}/files/write"))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .json(&FileWriteRequest::from_bytes("/workspace/checkpoint.txt", msg))
            .send()
            .await
            .unwrap();
        assert_eq!(wr.status().as_u16(), 200);
    }

    assert_eq!(
        cp_gen1.apiserver.resting_sandbox_state_len(),
        0,
        "ApiServer must hold zero resting per-sandbox state"
    );

    // Tear down generation 1 control plane.
    abort_gen1.abort();
    poller_gen1.stop();
    drop(poller_gen1);
    drop(cp_gen1);

    // Boot generation 2 control plane pointed only at raw edge URLs without an explicit warm-up poll.
    let cp_gen2 = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig::with_seed_endpoints([&edge_alpha.url, &edge_beta.url]),
        ..Default::default()
    });
    let (api_url_gen2, _abort_gen2) = spawn_router_server(cp_gen2.router()).await;

    let rd_a: FileReadResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/files/read"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileReadRequest {
            path: "/workspace/checkpoint.txt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rd_a.decode_bytes().unwrap(), b"alpha-alive-across-restart");

    let rd_b: FileReadResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_b}/files/read"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileReadRequest {
            path: "/workspace/checkpoint.txt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rd_b.decode_bytes().unwrap(), b"beta-alive");

    // Verify generation 2 `Watcher` reconstructed fleet counts on its initial cold-start poll.
    let fleet_gen2: FleetSnapshot = http
        .get(format!("{api_url_gen2}{}", routes::WATCHER_FLEET))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet_gen2.version, 1);
    let total_reconstructed: u32 = fleet_gen2.edges.iter().map(|e| e.active_sandboxes).sum();
    assert_eq!(total_reconstructed, 8);
    let by_proj = cp_gen2.watcher.counts_by_project_backend();
    assert_eq!(
        by_proj.get(&("root".to_string(), BackendKind::Container)),
        Some(&8)
    );

    // Exercise remaining `/v1/sandboxes/{id}/*` endpoints against `sbx_a` on generation 2.
    let exec_out: ExecResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/exec"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&ExecRequest {
            cmd: "uname -s".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_out.stdout, "[edge-alpha]uname -s\n");

    let list_out: FileListResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/files/list"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileListRequest {
            path: "/workspace".into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_out.entries.len(), 1);

    let stat_out: FileStatResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/files/stat"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileStatRequest {
            path: "/workspace/checkpoint.txt".into(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(stat_out.exists);

    let st_start: StreamStartResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/stream/start"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&StreamStartRequest {
            session_id: "interactive".into(),
            cmd: "python3 -i".into(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: true,
            max_output_bytes: 1024 * 1024,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let st_in: StreamInputResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/stream/input"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&StreamInputRequest::from_bytes(
            &st_start.stream_id,
            b"1+1\n",
            false,
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(st_in.accepted);

    let st_poll: StreamPollResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/stream/poll"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&StreamPollRequest {
            stream_id: st_start.stream_id,
            after_seq: None,
            wait_ms: Some(50),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(st_poll.done);

    let http_proxy_out: HttpProxyResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/http"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&HttpProxyRequest {
            method: "GET".into(),
            url: "http://127.0.0.1:8000/health".into(),
            headers: BTreeMap::new(),
            body_b64: None,
            timeout_ms: 5000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(http_proxy_out.status, 200);
    assert_eq!(
        http_proxy_out.decode_body().unwrap(),
        b"GET http://127.0.0.1:8000/health"
    );

    let close_out: CloseSessionResponse = http
        .post(format!(
            "{api_url_gen2}/v1/sandboxes/{sbx_a}/sessions/interactive/close"
        ))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(close_out.closed);

    let pause_out: PauseResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/pause"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pause_out.state, SandboxState::Paused);
    assert!(pause_out.reclaimed_bytes > 0);
    assert_eq!(pause_out.reclaimed_bytes, pause_out.cgroup_reclaimed_bytes);
    assert!(pause_out.advised_vma_bytes >= pause_out.cgroup_reclaimed_bytes);

    let resume_out: ResumeResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/resume"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resume_out.state, SandboxState::Running);

    let pack_out: PackDiffResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/pack_diff"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&PackDiffRequest {
            layer_kind: LayerKind::Workspace,
            layer_id: Some("ws/rebuilt-after-restart:v1".into()),
            scrub_paths: vec!["/root/.secret".into()],
            scrub_builder_uid: Some(1000),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pack_out.layer_id, "ws/rebuilt-after-restart:v1");
    assert_eq!(pack_out.scrubbed_entries, 1);

    let net_out: UpdateNetworkRulesResponse = http
        .patch(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/network_rules"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&UpdateNetworkRulesRequest {
            network_rules: BTreeMap::from([("pypi".into(), false), ("npm".into(), false)]),
            custom_network_allowlist: vec!["10.0.0.0/8:443".into()],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(net_out.network_rules.get("pypi"), Some(&false));

    let fdel_out: FileDeleteResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}/files/delete"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&FileDeleteRequest {
            path: "/workspace/checkpoint.txt".into(),
            recursive: false,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(fdel_out.deleted);

    let stop_out: StopSandboxResponse = http
        .delete(format!("{api_url_gen2}/v1/sandboxes/{sbx_a}"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stop_out.state, SandboxState::Stopped);
    assert_eq!(cp_gen2.apiserver.resting_sandbox_state_len(), 0);
}

#[tokio::test]
async fn independent_four_microservices_operate_over_http() {
    let edge = RunningMockEdge::spawn("edge-ms-01", false, 32, 128_000, vec![]).await;

    let iam = Arc::new(IamService::default());
    let (iam_url, _iam_abort) = spawn_router_server(iam.router()).await;

    let watcher = Arc::new(WatcherService::default());
    let (watcher_url, _watcher_abort) = spawn_router_server(watcher.router()).await;

    let placement = Arc::new(PlacementEngine::new_with_remote_watcher(
        PlacementConfig::default(),
        &watcher_url,
    ));
    let (placement_url, _placement_abort) = spawn_router_server(placement.router()).await;

    let apiserver = Arc::new(ApiServer::new_microservices(
        ApiServerConfig::default(),
        &iam_url,
        &watcher_url,
        &placement_url,
    ));
    let (api_url, _api_abort) = spawn_router_server(apiserver.router()).await;

    let http = build_http_client(Some(Duration::from_secs(10)));

    let reg: RegisterEdgeResponse = http
        .post(format!("{api_url}{}", routes::WATCHER_REGISTER_EDGE))
        .json(&RegisterEdgeRequest {
            edge_id: "edge-ms-01".into(),
            endpoint: edge.url.clone(),
            is_cloud: false,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(reg.registered);
    assert_eq!(reg.fleet_size, 1);

    let proj_resp: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("ms-team".into()),
            name: "Microservice Team".into(),
            parent_project_id: Some("root".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 8,
                max_memory_mb: 16_384,
                max_sandboxes_total: 2,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ms_tok = proj_resp.initial_token.unwrap();

    let sbx: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&ms_tok)
        .json(&CreateSandboxRequest::default())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sbx.edge_id, "edge-ms-01");

    let pause_denied = http
        .post(format!("{api_url}/v1/sandboxes/{}/pause", sbx.sandbox_id))
        .bearer_auth(&ms_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(pause_denied.status().as_u16(), 403);

    let exec_res: ExecResponse = http
        .post(format!("{api_url}/v1/sandboxes/{}/exec", sbx.sandbox_id))
        .bearer_auth(&ms_tok)
        .json(&ExecRequest {
            cmd: "echo microservice-ok".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exec_res.stdout, "[edge-ms-01]echo microservice-ok\n");

    let del_res = http
        .delete(format!("{api_url}/v1/sandboxes/{}", sbx.sandbox_id))
        .bearer_auth(&ms_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status().as_u16(), 200);

    let ms_proj: Project = http
        .get(format!("{api_url}/v1/iam/projects/ms-team"))
        .bearer_auth(&ms_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ms_proj.self_usage.sandboxes_total, 0);
}

#[tokio::test]
async fn iam_microservice_and_apiserver_restart_preserves_hierarchy_tokens_and_live_quotas() {
    let tmp_dir =
        std::env::temp_dir().join(format!("stratabox-ms-iam-wal-{}", uuid::Uuid::new_v4()));
    let db_path = tmp_dir.join("iam-ms.sqlite3");

    let edge = RunningMockEdge::spawn("edge-ms-wal", false, 32, 128_000, vec![]).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    // Generation 1 standalone microservices (`IamService` + `Watcher` + `Placement` + `ApiServer`).
    let (team_tok, live_sbx_id) = {
        let iam_gen1 = Arc::new(
            IamService::open(&db_path, IamConfig::with_sqlite_path(&db_path))
                .expect("open gen1 IAM microservice SQLite WAL"),
        );
        assert_eq!(
            iam_gen1
                .journal_mode()
                .unwrap()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("wal")
        );
        let (iam_url, iam_abort) = spawn_router_server(iam_gen1.router()).await;

        let watcher_gen1 = Arc::new(WatcherService::new(WatcherConfig::with_seed_endpoints([
            &edge.url,
        ])));
        watcher_gen1.set_iam_reconciler(stratabox_control::IamClient::remote(&iam_url));
        let _ = watcher_gen1.poll_once().await;
        let (watcher_url, watcher_abort) = spawn_router_server(watcher_gen1.router()).await;

        let placement_gen1 = Arc::new(PlacementEngine::new_with_remote_watcher(
            PlacementConfig::default(),
            &watcher_url,
        ));
        let (placement_url, placement_abort) = spawn_router_server(placement_gen1.router()).await;

        let apiserver_gen1 = Arc::new(ApiServer::new_microservices(
            ApiServerConfig::default(),
            &iam_url,
            &watcher_url,
            &placement_url,
        ));
        let (api_url, api_abort) = spawn_router_server(apiserver_gen1.router()).await;

        // Create root -> org-plat -> team-agent
        let org_resp: stratabox_proto::iam::CreateProjectResponse = http
            .post(format!("{api_url}{}", routes::IAM_PROJECTS))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .json(&CreateProjectRequest {
                project_id: Some("org-plat".into()),
                name: "Platform Org".into(),
                parent_project_id: Some("root".into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 16,
                    max_memory_mb: 32_768,
                    max_sandboxes_total: 4,
                    max_sandboxes_per_backend: BTreeMap::new(),
                },
                permissions: Some(BTreeSet::from([
                    Permission::Create,
                    Permission::Delete,
                    Permission::ManageSubproject,
                ])),
                issue_initial_token: true,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let org_tok = org_resp.initial_token.unwrap();

        let _team_resp: stratabox_proto::iam::CreateProjectResponse = http
            .post(format!("{api_url}{}", routes::IAM_PROJECTS))
            .bearer_auth(&org_tok)
            .json(&CreateProjectRequest {
                project_id: Some("team-agent".into()),
                name: "Agent Team".into(),
                parent_project_id: Some("org-plat".into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 12,
                    max_memory_mb: 24_576,
                    max_sandboxes_total: 3,
                    max_sandboxes_per_backend: BTreeMap::new(),
                },
                permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
                issue_initial_token: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Update `team-agent` quota ceiling down to `max_sandboxes_total = 2` via PATCH.
        let updated_proj: Project = http
            .patch(format!("{api_url}/v1/iam/projects/team-agent/quotas"))
            .bearer_auth(&org_tok)
            .json(&UpdateProjectQuotasRequest {
                quotas: ProjectQuotas {
                    max_cpu_cores: 8,
                    max_memory_mb: 16_384,
                    max_sandboxes_total: 2,
                    max_sandboxes_per_backend: BTreeMap::new(),
                },
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(updated_proj.quotas.max_sandboxes_total, 2);

        let tok_resp: stratabox_proto::iam::IssueTokenResponse = http
            .post(format!("{api_url}{}", routes::IAM_TOKENS))
            .bearer_auth(&org_tok)
            .json(&IssueTokenRequest {
                project_id: "team-agent".into(),
                principal: "ci-bot".into(),
                permissions: None,
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Launch 1 live sandbox under `team-agent` before control-plane restart.
        let sbx1: SandboxInfo = http
            .post(format!("{api_url}{}", routes::SANDBOXES))
            .bearer_auth(&tok_resp.token)
            .json(&CreateSandboxRequest {
                backend: BackendKind::Container,
                cpu_cores_limit: 2,
                memory_limit_mb: 2048,
                ..Default::default()
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(sbx1.project_id, "team-agent");

        let wr = http
            .post(format!(
                "{api_url}/v1/sandboxes/{}/files/write",
                sbx1.sandbox_id
            ))
            .bearer_auth(&tok_resp.token)
            .json(&FileWriteRequest::from_bytes(
                "/workspace/state.txt",
                b"iam-sqlite-survived",
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(wr.status().as_u16(), 200);

        // Tear down all 4 control-plane microservices completely.
        api_abort.abort();
        placement_abort.abort();
        watcher_abort.abort();
        iam_abort.abort();
        drop(apiserver_gen1);
        drop(placement_gen1);
        drop(watcher_gen1);
        drop(iam_gen1);

        (tok_resp.token, sbx1.sandbox_id.to_string())
    };

    // Generation 2: restart fresh `IamService` + `Watcher` + `Placement` + `ApiServer` over HTTP
    // pointing at the same `db_path` and raw `edge.url`.
    let iam_gen2 = Arc::new(
        IamService::open(&db_path, IamConfig::with_sqlite_path(&db_path))
            .expect("reopen gen2 IAM microservice SQLite WAL"),
    );
    let (iam_url_gen2, iam_abort_gen2) = spawn_router_server(iam_gen2.router()).await;

    let watcher_gen2 = Arc::new(WatcherService::new(WatcherConfig::with_seed_endpoints([
        &edge.url,
    ])));
    watcher_gen2.set_iam_reconciler(stratabox_control::IamClient::remote(&iam_url_gen2));
    let _ = watcher_gen2.poll_once().await;
    let (watcher_url_gen2, watcher_abort_gen2) = spawn_router_server(watcher_gen2.router()).await;

    let placement_gen2 = Arc::new(PlacementEngine::new_with_remote_watcher(
        PlacementConfig::default(),
        &watcher_url_gen2,
    ));
    let (placement_url_gen2, placement_abort_gen2) =
        spawn_router_server(placement_gen2.router()).await;

    let apiserver_gen2 = Arc::new(ApiServer::new_microservices(
        ApiServerConfig::default(),
        &iam_url_gen2,
        &watcher_url_gen2,
        &placement_url_gen2,
    ));
    let (api_url_gen2, api_abort_gen2) = spawn_router_server(apiserver_gen2.router()).await;

    // Pre-restart scoped token reads live sandbox file and sees reconciled live usage (`1 / 2`).
    let rd: FileReadResponse = http
        .post(format!("{api_url_gen2}/v1/sandboxes/{live_sbx_id}/files/read"))
        .bearer_auth(&team_tok)
        .json(&FileReadRequest {
            path: "/workspace/state.txt".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rd.decode_bytes().unwrap(), b"iam-sqlite-survived");

    let proj_gen2: Project = http
        .get(format!("{api_url_gen2}/v1/iam/projects/team-agent"))
        .bearer_auth(&team_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_gen2.quotas.max_sandboxes_total, 2);
    assert_eq!(
        proj_gen2.self_usage.sandboxes_total, 1,
        "Watcher fleet reconciliation into restored SQLite subproject must recover 1 live sandbox"
    );

    // 2nd sandbox succeeds (`2 / 2`); 3rd sandbox hits `429 QUOTA_EXCEEDED`.
    let sbx2 = http
        .post(format!("{api_url_gen2}{}", routes::SANDBOXES))
        .bearer_auth(&team_tok)
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            cpu_cores_limit: 2,
            memory_limit_mb: 2048,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(sbx2.status().as_u16(), 200);

    let sbx3 = http
        .post(format!("{api_url_gen2}{}", routes::SANDBOXES))
        .bearer_auth(&team_tok)
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            cpu_cores_limit: 2,
            memory_limit_mb: 2048,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(sbx3.status().as_u16(), 429);

    api_abort_gen2.abort();
    placement_abort_gen2.abort();
    watcher_abort_gen2.abort();
    iam_abort_gen2.abort();
    drop(apiserver_gen2);
    drop(placement_gen2);
    drop(watcher_gen2);
    drop(iam_gen2);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
