//! Multi-edge layer catalog CRUD, IAM-scoped sandbox listing, batch teardown, and file operations.

mod common;
use common::*;

#[tokio::test]
async fn layer_crud_sandbox_listing_batch_stop_and_file_ops_stateless() {
    let edge_a = RunningMockEdge::spawn(
        "edge-layer-a",
        false,
        32,
        128_000,
        vec!["base:default".into(), "ws/shared:v1".into()],
    )
    .await;
    let edge_b = RunningMockEdge::spawn(
        "edge-layer-b",
        false,
        32,
        128_000,
        vec!["base:default".into(), "tk/tools:v1".into()],
    )
    .await;
    *edge_a.state.active_override.write() = Some(16);

    let cp = ControlPlane::new(ControlPlaneConfig {
        watcher: WatcherConfig {
            seed_endpoints: vec![edge_a.url.clone(), edge_b.url.clone()],
            ..Default::default()
        },
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;
    let (api_url, _api_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    // `GET /v1/layers` merges and deduplicates across both edges with sorted `edge_ids`.
    let listed: ListLayersResponse = http
        .get(format!("{api_url}{}", routes::LAYERS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let base_layer = listed
        .layers
        .iter()
        .find(|l| l.layer_id == "base:default")
        .expect("base:default present");
    assert_eq!(
        base_layer.edge_ids,
        vec!["edge-layer-a".to_string(), "edge-layer-b".to_string()]
    );

    let tk_only: ListLayersResponse = http
        .get(format!("{api_url}{}?kind=toolkit", routes::LAYERS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tk_only.layers.len(), 1);
    assert_eq!(tk_only.layers[0].layer_id, "tk/tools:v1");

    // `POST /v1/layers` selects lowest-load non-cloud edge (`edge-layer-b`) and enforces IAM.
    let sub_a = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("proj-alpha".into()),
            name: "Alpha".into(),
            parent_project_id: Some(DEFAULT_ROOT_PROJECT_ID.into()),
            permissions: Some(Permission::all()),
            quotas: ProjectQuotas {
                max_cpu_cores: 16,
                max_memory_mb: 32_768,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<stratabox_proto::iam::CreateProjectResponse>()
        .await
        .unwrap();
    let token_alpha = sub_a.initial_token.unwrap();

    let sub_b = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("proj-beta".into()),
            name: "Beta".into(),
            parent_project_id: Some(DEFAULT_ROOT_PROJECT_ID.into()),
            permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
            quotas: ProjectQuotas {
                max_cpu_cores: 16,
                max_memory_mb: 32_768,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<stratabox_proto::iam::CreateProjectResponse>()
        .await
        .unwrap();
    let token_beta = sub_b.initial_token.unwrap();

    let ro_tok: stratabox_proto::iam::IssueTokenResponse = http
        .post(format!("{api_url}{}", routes::IAM_TOKENS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&IssueTokenRequest {
            project_id: "proj-alpha".into(),
            principal: "ro-user".into(),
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
    let denied_upload = http
        .post(format!("{api_url}{}", routes::LAYERS))
        .bearer_auth(&ro_tok.token)
        .json(&UploadLayerRequest::from_bytes(
            "ws/denied:v1",
            LayerKind::Workspace,
            b"abc",
            true,
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_upload.status().as_u16(), 403);

    let uploaded: LayerInfo = http
        .post(format!("{api_url}{}", routes::LAYERS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&UploadLayerRequest::from_bytes(
            "ws/foo:v1",
            LayerKind::Workspace,
            b"fake-tar-payload",
            true,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uploaded.layer_id, "ws/foo:v1");
    assert_eq!(uploaded.edge_ids, vec!["edge-layer-b".to_string()]);

    // `GET` and `HEAD` handle both raw multi-segment `ws/foo:v1` and percent-encoded `ws%2Ffoo%3Av1`.
    for path in ["/v1/layers/ws/foo:v1", "/v1/layers/ws%2Ffoo%3Av1"] {
        let head_ok = http
            .head(format!("{api_url}{path}"))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(head_ok.status().as_u16(), 200);
        assert!(head_ok.bytes().await.unwrap().is_empty());

        let got: LayerInfo = http
            .get(format!("{api_url}{path}"))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(got.layer_id, "ws/foo:v1");
    }
    let head_missing = http
        .head(format!("{api_url}/v1/layers/ws/does-not-exist:v9"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head_missing.status().as_u16(), 404);

    // `DELETE /v1/layers/{*id}` fans out across all healthy edges.
    let del_res: DeleteLayerResponse = http
        .delete(format!("{api_url}/v1/layers/ws%2Ffoo%3Av1"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del_res.deleted);
    assert_eq!(del_res.deleted_edges, vec!["edge-layer-b".to_string()]);
    let head_after_del = http
        .head(format!("{api_url}/v1/layers/ws/foo:v1"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(head_after_del.status().as_u16(), 404);

    // `GET /v1/sandboxes` enforces IAM subtree scoping.
    let sbx_a1: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&token_alpha)
        .json(&CreateSandboxRequest {
            project_id: Some("proj-alpha".into()),
            task_id: Some("t-alpha".into()),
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
    tokio::time::sleep(Duration::from_millis(5)).await;
    let sbx_a2: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&token_alpha)
        .json(&CreateSandboxRequest {
            project_id: Some("proj-alpha".into()),
            task_id: Some("t-alpha".into()),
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
    let sbx_b1: SandboxInfo = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&token_beta)
        .json(&CreateSandboxRequest {
            project_id: Some("proj-beta".into()),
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

    let alpha_list: ListSandboxesResponse = http
        .get(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&token_alpha)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alpha_list.sandboxes.len(), 2);
    assert!(alpha_list
        .sandboxes
        .iter()
        .all(|s| s.project_id == "proj-alpha"));
    assert!(alpha_list.sandboxes[0].created_at_ms >= alpha_list.sandboxes[1].created_at_ms);

    let cross_list = http
        .get(format!("{api_url}{}?project_id=proj-beta", routes::SANDBOXES))
        .bearer_auth(&token_alpha)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_list.status().as_u16(), 403);

    let root_list: ListSandboxesResponse = http
        .get(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root_list.sandboxes.len(), 3);

    // Stateless `batch_write`, `diff_files`, and `download_tar` proxying.
    let bw: BatchFileWriteResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/batch_write",
            sbx_a1.sandbox_id
        ))
        .bearer_auth(&token_alpha)
        .json(&BatchFileWriteRequest {
            files: vec![
                FileWriteRequest::from_bytes("/workspace/a.py", b"print(1)\n"),
                FileWriteRequest::from_bytes("/workspace/b.py", b"print(2)\n"),
            ],
            tar_b64: None,
            dest_dir: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bw.files_written, 2);

    let diff: ListModifiedFilesResponse = http
        .get(format!(
            "{api_url}/v1/sandboxes/{}/diff_files",
            sbx_a1.sandbox_id
        ))
        .bearer_auth(&token_alpha)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diff.files.len(), 2);
    assert_eq!(diff.files[0].path, "/workspace/a.py");
    assert_eq!(diff.files[1].path, "/workspace/b.py");

    let unauth_dl = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/download_tar",
            sbx_a1.sandbox_id
        ))
        .json(&stratabox_proto::DownloadTarRequest {
            source_dir: "/workspace".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_dl.status().as_u16(), 401);

    let dl: stratabox_proto::DownloadTarResponse = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/download_tar",
            sbx_a1.sandbox_id
        ))
        .bearer_auth(&token_alpha)
        .json(&stratabox_proto::DownloadTarRequest {
            source_dir: "/workspace".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dl.file_count, 2);
    assert_eq!(
        dl.total_bytes,
        (b"print(1)\n".len() + b"print(2)\n".len()) as u64
    );
    assert!(dl.decode_tar().unwrap().starts_with(&[0x1f, 0x8b]));

    let missing_dl = http
        .post(format!(
            "{api_url}/v1/sandboxes/{}/files/download_tar",
            sbx_a1.sandbox_id
        ))
        .bearer_auth(&token_alpha)
        .json(&stratabox_proto::DownloadTarRequest {
            source_dir: "/nonexistent".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(missing_dl.status().as_u16(), 404);

    // `DELETE /v1/sandboxes` requires either `project_id` or `all=true`.
    let unsafe_del = http
        .delete(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(unsafe_del.status().as_u16(), 400);

    let batch_stopped: BatchStopSandboxesResponse = http
        .delete(format!(
            "{api_url}{}?project_id=proj-alpha",
            routes::SANDBOXES
        ))
        .bearer_auth(&token_alpha)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch_stopped.stopped_ids.len(), 2);
    assert!(batch_stopped.failed.is_empty());
    assert!(batch_stopped
        .stopped_ids
        .contains(&sbx_a1.sandbox_id.to_string()));
    assert!(batch_stopped
        .stopped_ids
        .contains(&sbx_a2.sandbox_id.to_string()));

    let alpha_proj: Project = http
        .get(format!("{api_url}/v1/iam/projects/proj-alpha"))
        .bearer_auth(&token_alpha)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alpha_proj.self_usage.sandboxes_total, 0);
    assert_eq!(alpha_proj.self_usage.memory_mb_used, 0);

    let remaining: ListSandboxesResponse = http
        .get(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(remaining.sandboxes.len(), 1);
    assert_eq!(remaining.sandboxes[0].sandbox_id, sbx_b1.sandbox_id);
    assert_eq!(cp.apiserver.resting_sandbox_state_len(), 0);
}
