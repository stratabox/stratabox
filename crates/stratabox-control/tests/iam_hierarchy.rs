//! Nested three-level IAM permission and quota monotonicity, token scoping, and `429` admission tests.

mod common;
use common::*;

#[tokio::test]
async fn nested_iam_three_level_monotonicity_and_429_admission() {
    let edge = RunningMockEdge::spawn("edge-iam-01", false, 100, 512_000, vec![]).await;

    let cp = ControlPlane::new(ControlPlaneConfig {
        iam: IamConfig {
            root_project_id: DEFAULT_ROOT_PROJECT_ID.to_string(),
            root_project_name: "Root".to_string(),
            root_token: DEFAULT_ROOT_TOKEN.to_string(),
            root_quotas: ProjectQuotas {
                max_cpu_cores: 40,
                max_memory_mb: 81_920,
                max_sandboxes_total: 10,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 10),
                    (BackendKind::MicroVm, 4),
                    (BackendKind::FullVm, 2),
                    (BackendKind::FnCall, 10),
                ]),
            },
            ..Default::default()
        },
        watcher: WatcherConfig::with_seed_endpoints([&edge.url]),
        ..Default::default()
    });
    let _ = cp.watcher.poll_once().await;

    let (api_url, _srv_abort) = spawn_router_server(cp.router()).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    let unauth = http
        .get(format!("{api_url}/v1/iam/projects/root"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // Level 1 (`root -> team-rl`): subset of permissions and quotas.
    let team_perms = BTreeSet::from([
        Permission::Create,
        Permission::Delete,
        Permission::Pause,
        Permission::ManageSubproject,
        Permission::FnCall,
    ]);
    let team_resp: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .json(&CreateProjectRequest {
            project_id: Some("team-rl".into()),
            name: "RL Training Team".into(),
            parent_project_id: Some("root".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 24,
                max_memory_mb: 49_152,
                max_sandboxes_total: 6,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 6),
                    (BackendKind::MicroVm, 2),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 6),
                ]),
            },
            permissions: Some(team_perms.clone()),
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let team_token = team_resp.initial_token.expect("initial token issued");

    // Permission monotonicity: `team-rl` lacks `PackDiff`; granting `PackDiff` to a child fails with 403.
    let esc_resp = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(&team_token)
        .json(&CreateProjectRequest {
            project_id: Some("harness-bad".into()),
            name: "Escalating Harness".into(),
            parent_project_id: Some("team-rl".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 4,
                max_memory_mb: 4096,
                max_sandboxes_total: 1,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 1),
                    (BackendKind::MicroVm, 0),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 1),
                ]),
            },
            permissions: Some(BTreeSet::from([Permission::Create, Permission::PackDiff])),
            issue_initial_token: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(esc_resp.status().as_u16(), 403);
    let esc_err: ApiError = esc_resp.json().await.unwrap();
    assert_eq!(esc_err.code, ErrorCode::Forbidden);

    // Scope isolation: `team-rl` cannot create a sibling directly under `root`.
    let cross_scope = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(&team_token)
        .json(&CreateProjectRequest {
            project_id: Some("rogue-sibling".into()),
            name: "Rogue".into(),
            parent_project_id: Some("root".into()),
            quotas: ProjectQuotas::zero(),
            permissions: None,
            issue_initial_token: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(cross_scope.status().as_u16(), 403);

    // Level 2 (`team-rl -> harness-swe`): child carving 4 sandboxes (`MicroVm: 2`).
    let harness_resp: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(&team_token)
        .json(&CreateProjectRequest {
            project_id: Some("harness-swe".into()),
            name: "SWE Harness".into(),
            parent_project_id: Some("team-rl".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 16,
                max_memory_mb: 32_768,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 4),
                    (BackendKind::MicroVm, 2),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 4),
                ]),
            },
            permissions: None,
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let harness_token = harness_resp.initial_token.unwrap();

    // Quota monotonicity across siblings: both `MicroVm` slots in `team-rl` are already carved.
    let over_carve = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(&team_token)
        .json(&CreateProjectRequest {
            project_id: Some("harness-2".into()),
            name: "Overflow Harness".into(),
            parent_project_id: Some("team-rl".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 4,
                max_memory_mb: 4096,
                max_sandboxes_total: 1,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 1),
                    (BackendKind::MicroVm, 1),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 1),
                ]),
            },
            permissions: None,
            issue_initial_token: false,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(over_carve.status().as_u16(), 429);

    // Level 3 (`harness-swe -> sub-agent-01`): leaf worker with max 2 sandboxes (`Create` + `Delete`).
    let sub_resp: stratabox_proto::iam::CreateProjectResponse = http
        .post(format!("{api_url}{}", routes::IAM_PROJECTS))
        .bearer_auth(&harness_token)
        .json(&CreateProjectRequest {
            project_id: Some("sub-agent-01".into()),
            name: "Leaf Rollout Sub-Agent".into(),
            parent_project_id: Some("harness-swe".into()),
            quotas: ProjectQuotas {
                max_cpu_cores: 8,
                max_memory_mb: 8192,
                max_sandboxes_total: 2,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 2),
                    (BackendKind::MicroVm, 0),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 0),
                ]),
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
    assert_eq!(sub_resp.project.project_id, "sub-agent-01");

    // Token issuance monotonicity: issuing `Pause` for `sub-agent-01` fails with 403.
    let bad_tok_resp = http
        .post(format!("{api_url}{}", routes::IAM_TOKENS))
        .bearer_auth(&harness_token)
        .json(&IssueTokenRequest {
            project_id: "sub-agent-01".into(),
            principal: "worker-1".into(),
            permissions: Some(BTreeSet::from([Permission::Create, Permission::Pause])),
            ttl_secs: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok_resp.status().as_u16(), 403);

    let leaf_tok: stratabox_proto::iam::IssueTokenResponse = http
        .post(format!("{api_url}{}", routes::IAM_TOKENS))
        .bearer_auth(&harness_token)
        .json(&IssueTokenRequest {
            project_id: "sub-agent-01".into(),
            principal: "worker-1".into(),
            permissions: None,
            ttl_secs: Some(3600),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Expired token (`ttl_secs = 0`) returns 401.
    let expired_tok: stratabox_proto::iam::IssueTokenResponse = http
        .post(format!("{api_url}{}", routes::IAM_TOKENS))
        .bearer_auth(&harness_token)
        .json(&IssueTokenRequest {
            project_id: "sub-agent-01".into(),
            principal: "ephemeral".into(),
            permissions: None,
            ttl_secs: Some(0),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let exp_check = http
        .get(format!("{api_url}/v1/iam/projects/sub-agent-01"))
        .bearer_auth(&expired_tok.token)
        .send()
        .await
        .unwrap();
    assert_eq!(exp_check.status().as_u16(), 401);

    // Subproject principal cannot raise its own quota ceiling without parent authority.
    let self_esc = http
        .patch(format!("{api_url}/v1/iam/projects/team-rl/quotas"))
        .bearer_auth(&team_token)
        .json(&UpdateProjectQuotasRequest {
            quotas: ProjectQuotas {
                max_cpu_cores: 36,
                max_memory_mb: 49_152,
                max_sandboxes_total: 9,
                max_sandboxes_per_backend: BTreeMap::from([
                    (BackendKind::Container, 9),
                    (BackendKind::MicroVm, 2),
                    (BackendKind::FullVm, 0),
                    (BackendKind::FnCall, 9),
                ]),
            },
        })
        .send()
        .await
        .unwrap();
    assert_eq!(self_esc.status().as_u16(), 403);

    // Create 2 sandboxes in `sub-agent-01` using all 2 slots.
    let mut created_ids = Vec::new();
    for _ in 0..2 {
        let res = http
            .post(format!("{api_url}{}", routes::SANDBOXES))
            .bearer_auth(&leaf_tok.token)
            .json(&CreateSandboxRequest {
                backend: BackendKind::Container,
                cpu_cores_limit: 4,
                memory_limit_mb: 4096,
                ..Default::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 200);
        let info: SandboxInfo = res.json().await.unwrap();
        assert_eq!(info.project_id, "sub-agent-01");
        created_ids.push(info.sandbox_id.to_string());
    }
    assert_eq!(edge.state.create_calls.load(Ordering::SeqCst), 2);

    // Third sandbox is rejected with 429 before invoking PlacementEngine or hitting the edge.
    let third = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&leaf_tok.token)
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            cpu_cores_limit: 4,
            memory_limit_mb: 4096,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(third.status().as_u16(), 429);
    let third_err: ApiError = third.json().await.unwrap();
    assert_eq!(third_err.code, ErrorCode::QuotaExceeded);
    assert_eq!(
        edge.state.create_calls.load(Ordering::SeqCst),
        2,
        "429 IAM quota rejection must not invoke PlacementEngine or hit edge"
    );

    // Deleting the first sandbox releases its `(4 cpu, 4096 MiB, 1 Container)` reservation.
    let del_res = http
        .delete(format!("{api_url}/v1/sandboxes/{}", created_ids[0]))
        .bearer_auth(&leaf_tok.token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status().as_u16(), 200);

    let replacement = http
        .post(format!("{api_url}{}", routes::SANDBOXES))
        .bearer_auth(&leaf_tok.token)
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            cpu_cores_limit: 4,
            memory_limit_mb: 4096,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(replacement.status().as_u16(), 200);

    // Simulate TTL expiry on the edge and verify Watcher -> IAM fleet reconciliation.
    for mut item in edge.state.sandboxes.iter_mut() {
        item.info.state = SandboxState::Stopped;
    }
    let refreshed_fleet = cp.watcher.poll_once().await;
    cp.iam.reconcile_from_fleet(&refreshed_fleet);

    let proj_after_reconcile: Project = http
        .get(format!("{api_url}/v1/iam/projects/sub-agent-01"))
        .bearer_auth(&leaf_tok.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_after_reconcile.self_usage.sandboxes_total, 0);
    assert_eq!(proj_after_reconcile.self_usage.cpu_cores_used, 0);
    assert_eq!(proj_after_reconcile.self_usage.memory_mb_used, 0);
}

#[tokio::test]
async fn sqlite_wal_nested_hierarchy_quotas_tokens_and_revocation_survive_restart() {
    let tmp_dir =
        std::env::temp_dir().join(format!("stratabox-iam-wal-test-{}", uuid::Uuid::new_v4()));
    let db_path = tmp_dir.join("state/iam.sqlite3");

    let edge = RunningMockEdge::spawn("edge-iam-wal", false, 100, 512_000, vec![]).await;
    let http = build_http_client(Some(Duration::from_secs(10)));

    // Generation 1: bootstrap with SQLite WAL, build root -> org -> team, customize quotas,
    // issue scoped/expired/revoked tokens, and verify no plaintext secrets touch disk.
    let (org_token, team_token, revoked_token, expired_token) = {
        let cp_gen1 = ControlPlane::new(ControlPlaneConfig {
            iam: IamConfig {
                root_project_id: DEFAULT_ROOT_PROJECT_ID.to_string(),
                root_project_name: "Persisted Root".to_string(),
                root_token: DEFAULT_ROOT_TOKEN.to_string(),
                root_quotas: ProjectQuotas {
                    max_cpu_cores: 64,
                    max_memory_mb: 131_072,
                    max_sandboxes_total: 16,
                    max_sandboxes_per_backend: BTreeMap::from([
                        (BackendKind::Container, 16),
                        (BackendKind::MicroVm, 8),
                        (BackendKind::FullVm, 4),
                        (BackendKind::FnCall, 16),
                    ]),
                },
                db_path: Some(db_path.clone()),
            },
            watcher: WatcherConfig::with_seed_endpoints([&edge.url]),
            ..Default::default()
        });
        assert_eq!(
            cp_gen1
                .iam
                .journal_mode()
                .unwrap()
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("wal"),
            "SQLite PRAGMA journal_mode must report 'wal'"
        );
        assert_eq!(cp_gen1.iam.db_path(), Some(db_path.as_path()));
        let _ = cp_gen1.watcher.poll_once().await;

        let (api_url, srv_abort) = spawn_router_server(cp_gen1.router()).await;

        // Level 1: root -> org-ai
        let org_resp: stratabox_proto::iam::CreateProjectResponse = http
            .post(format!("{api_url}{}", routes::IAM_PROJECTS))
            .bearer_auth(DEFAULT_ROOT_TOKEN)
            .json(&CreateProjectRequest {
                project_id: Some("org-ai".into()),
                name: "AI Research Org".into(),
                parent_project_id: Some("root".into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 32,
                    max_memory_mb: 65_536,
                    max_sandboxes_total: 8,
                    max_sandboxes_per_backend: BTreeMap::from([
                        (BackendKind::Container, 8),
                        (BackendKind::MicroVm, 4),
                        (BackendKind::FullVm, 0),
                        (BackendKind::FnCall, 8),
                    ]),
                },
                permissions: Some(BTreeSet::from([
                    Permission::Create,
                    Permission::Delete,
                    Permission::Pause,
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
        let org_tok = org_resp.initial_token.expect("org initial token");

        // Level 2: org-ai -> team-eval
        let _team_resp: stratabox_proto::iam::CreateProjectResponse = http
            .post(format!("{api_url}{}", routes::IAM_PROJECTS))
            .bearer_auth(&org_tok)
            .json(&CreateProjectRequest {
                project_id: Some("team-eval".into()),
                name: "Eval Team".into(),
                parent_project_id: Some("org-ai".into()),
                quotas: ProjectQuotas {
                    max_cpu_cores: 16,
                    max_memory_mb: 32_768,
                    max_sandboxes_total: 4,
                    max_sandboxes_per_backend: BTreeMap::from([
                        (BackendKind::Container, 4),
                        (BackendKind::MicroVm, 2),
                        (BackendKind::FullVm, 0),
                        (BackendKind::FnCall, 4),
                    ]),
                },
                permissions: Some(BTreeSet::from([
                    Permission::Create,
                    Permission::Delete,
                    Permission::ManageSubproject,
                ])),
                issue_initial_token: false,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Dynamically tighten `team-eval` quotas via PATCH (`max_sandboxes_total: 4 -> 2`).
        let patched_team: Project = http
            .patch(format!("{api_url}/v1/iam/projects/team-eval/quotas"))
            .bearer_auth(&org_tok)
            .json(&UpdateProjectQuotasRequest {
                quotas: ProjectQuotas {
                    max_cpu_cores: 12,
                    max_memory_mb: 24_576,
                    max_sandboxes_total: 2,
                    max_sandboxes_per_backend: BTreeMap::from([
                        (BackendKind::Container, 2),
                        (BackendKind::MicroVm, 1),
                        (BackendKind::FullVm, 0),
                        (BackendKind::FnCall, 2),
                    ]),
                },
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(patched_team.quotas.max_sandboxes_total, 2);

        // Issue active scoped token (`Create` + `Delete`) for `team-eval`.
        let issued_team: stratabox_proto::iam::IssueTokenResponse = http
            .post(format!("{api_url}{}", routes::IAM_TOKENS))
            .bearer_auth(&org_tok)
            .json(&IssueTokenRequest {
                project_id: "team-eval".into(),
                principal: "eval-runner".into(),
                permissions: Some(BTreeSet::from([Permission::Create, Permission::Delete])),
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Issue a token and revoke it before restart.
        let to_revoke: stratabox_proto::iam::IssueTokenResponse = http
            .post(format!("{api_url}{}", routes::IAM_TOKENS))
            .bearer_auth(&org_tok)
            .json(&IssueTokenRequest {
                project_id: "team-eval".into(),
                principal: "temp-contractor".into(),
                permissions: Some(BTreeSet::from([Permission::Create])),
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let org_auth = cp_gen1.iam.authenticate(&org_tok).unwrap();
        cp_gen1
            .iam
            .revoke_token(&org_auth, &to_revoke.token_id)
            .expect("revoke issued token");

        // Issue an already-expired token (`ttl_secs = 0`).
        let issued_exp: stratabox_proto::iam::IssueTokenResponse = http
            .post(format!("{api_url}{}", routes::IAM_TOKENS))
            .bearer_auth(&org_tok)
            .json(&IssueTokenRequest {
                project_id: "team-eval".into(),
                principal: "short-lived".into(),
                permissions: Some(BTreeSet::from([Permission::Create])),
                ttl_secs: Some(0),
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        // Verify raw SQLite database and WAL files contain zero plaintext bearer tokens.
        let mut raw_bytes = std::fs::read(&db_path).unwrap();
        let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
        if let Ok(wal) = std::fs::read(&wal_path) {
            raw_bytes.extend_from_slice(&wal);
        }
        for secret in [
            DEFAULT_ROOT_TOKEN,
            org_tok.as_str(),
            issued_team.token.as_str(),
            to_revoke.token.as_str(),
        ] {
            assert!(
                !raw_bytes
                    .windows(secret.len())
                    .any(|w| w == secret.as_bytes()),
                "plaintext token must never be stored in SQLite files"
            );
        }

        srv_abort.abort();
        drop(cp_gen1);
        (org_tok, issued_team.token, to_revoke.token, issued_exp.token)
    };

    // Generation 2: cold restart `IamService::open` + `ApiServer` from the persisted SQLite WAL file.
    let iam_gen2 = Arc::new(
        IamService::open(&db_path, IamConfig::with_sqlite_path(&db_path))
            .expect("reopen persisted SQLite WAL IAM store"),
    );
    assert_eq!(
        iam_gen2
            .journal_mode()
            .unwrap()
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("wal")
    );

    let watcher_gen2 = Arc::new(WatcherService::new(WatcherConfig::with_seed_endpoints([
        &edge.url,
    ])));
    watcher_gen2.set_iam_reconciler(stratabox_control::IamClient::in_process(Arc::clone(
        &iam_gen2,
    )));
    let _ = watcher_gen2.poll_once().await;
    let placement_gen2 = Arc::new(PlacementEngine::new(
        PlacementConfig::default(),
        Arc::clone(&watcher_gen2),
    ));
    let apiserver_gen2 = Arc::new(ApiServer::new(
        ApiServerConfig::default(),
        Arc::clone(&iam_gen2),
        Arc::clone(&watcher_gen2),
        Arc::clone(&placement_gen2),
    ));
    let (api_url_gen2, abort_gen2) = spawn_router_server(apiserver_gen2.router()).await;

    // Hierarchy, children_ids, and PATCHed quota limits survived intact.
    let root_after: Project = http
        .get(format!("{api_url_gen2}/v1/iam/projects/root"))
        .bearer_auth(DEFAULT_ROOT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root_after.name, "Persisted Root");
    assert_eq!(root_after.quotas.max_sandboxes_total, 16);
    assert_eq!(root_after.children_ids, vec!["org-ai".to_string()]);

    let org_after: Project = http
        .get(format!("{api_url_gen2}/v1/iam/projects/org-ai"))
        .bearer_auth(&org_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(org_after.children_ids, vec!["team-eval".to_string()]);

    let team_after: Project = http
        .get(format!("{api_url_gen2}/v1/iam/projects/team-eval"))
        .bearer_auth(&team_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(team_after.quotas.max_sandboxes_total, 2);
    assert_eq!(team_after.quotas.max_cpu_cores, 12);
    assert_eq!(team_after.quotas.max_memory_mb, 24_576);

    // Revoked and expired tokens remain rejected (`401`) after restart.
    let rev_res = http
        .get(format!("{api_url_gen2}/v1/iam/projects/team-eval"))
        .bearer_auth(&revoked_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rev_res.status().as_u16(), 401);

    let exp_res = http
        .get(format!("{api_url_gen2}/v1/iam/projects/team-eval"))
        .bearer_auth(&expired_token)
        .send()
        .await
        .unwrap();
    assert_eq!(exp_res.status().as_u16(), 401);

    // Direct `POST /v1/iam/authorize` hot-path check succeeds for `Create` and denies `Pause` (403).
    let authz_ok: stratabox_proto::iam::IamAuthorizeResponse = http
        .post(format!("{api_url_gen2}{}", routes::IAM_AUTHORIZE))
        .json(&stratabox_proto::iam::IamAuthorizeRequest {
            token: team_token.clone(),
            required_permission: Permission::Create,
            target_project_id: None,
            reserve_resources: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authz_ok.project.project_id, "team-eval");

    let authz_pause = http
        .post(format!("{api_url_gen2}{}", routes::IAM_AUTHORIZE))
        .json(&stratabox_proto::iam::IamAuthorizeRequest {
            token: team_token.clone(),
            required_permission: Permission::Pause,
            target_project_id: None,
            reserve_resources: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(authz_pause.status().as_u16(), 403);

    // Persisted PATCHed quota (`max_sandboxes_total = 2`) enforces 200 x 2 then 429 on 3rd sandbox.
    for _ in 0..2 {
        let ok = http
            .post(format!("{api_url_gen2}{}", routes::SANDBOXES))
            .bearer_auth(&team_token)
            .json(&CreateSandboxRequest {
                backend: BackendKind::Container,
                cpu_cores_limit: 4,
                memory_limit_mb: 4096,
                ..Default::default()
            })
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status().as_u16(), 200);
    }
    let third = http
        .post(format!("{api_url_gen2}{}", routes::SANDBOXES))
        .bearer_auth(&team_token)
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            cpu_cores_limit: 4,
            memory_limit_mb: 4096,
            ..Default::default()
        })
        .send()
        .await
        .unwrap();
    assert_eq!(third.status().as_u16(), 429);

    abort_gen2.abort();
    drop(apiserver_gen2);
    drop(watcher_gen2);
    drop(iam_gen2);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
