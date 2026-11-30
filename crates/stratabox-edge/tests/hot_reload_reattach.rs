//! Integration tests for `EdgeDaemon` shim-style hot upgrade (`shutdown_for_hot_upgrade`) and
//! zero-downtime sandbox re-attach (`recover_sandboxes` + atomic `state.json` + dead-sandbox `orphan_gc`).

mod common;

use axum::http::{Method, StatusCode};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use common::{send_json, test_config};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use stratabox_edge::{
    EdgeDaemon, PersistedSandboxState, SANDBOX_STATE_FILE_NAME, SANDBOX_STATE_TMP_FILE_NAME,
};
use stratabox_proto::{
    now_epoch_ms, read_rpc_request, write_rpc_response, AetherEndpoint, AetherRpcRequest,
    AetherRpcResponse, BackendKind, CloneSnapshotRequest, CloseSessionResponse,
    CreateSandboxRequest, CreateSnapshotRequest, ExecRequest, ExecResponse, FileOpRequest,
    FileOpResponse, FileReadRequest, FileReadResponse, FileWriteRequest, FileWriteResponse,
    ForkSandboxRequest, ForkSandboxResponse, ListSandboxesQuery, MockSandboxRuntime,
    MockStorageProvider, PauseResponse, ResumeResponse, SandboxId, SandboxInfo, SandboxState,
    SnapshotKind, SnapshotRestoreMode, StopSandboxResponse, UpdateNetworkRulesRequest,
    UpdateNetworkRulesResponse,
};

fn read_persisted_json(runtime_base_dir: & std::path::Path, id: &SandboxId) -> PersistedSandboxState {
    let dir = runtime_base_dir.join("sandboxes").join(id.as_str());
    assert!(
        !dir.join(SANDBOX_STATE_TMP_FILE_NAME).exists(),
        ".state.json.tmp must not remain after atomic rename"
    );
    let raw = std::fs::read(dir.join(SANDBOX_STATE_FILE_NAME))
        .expect("state.json must exist on disk for live sandbox");
    serde_json::from_slice(&raw).expect("valid PersistedSandboxState JSON")
}

/// 1. End-to-end hot upgrade across `edge1 -> shutdown_for_hot_upgrade() -> drop(edge1) -> edge2`:
///    - `Running` sandbox keeps its pre-restart shell session (`$RL_TRAJECTORY_STEP`) & files alive.
///    - `Paused` sandbox stays `Paused` across Edge restart (zero wake during recovery) and resumes cleanly on demand.
///    - `AdmissionController` active slot, reserved memory, and reserved vCPU counts match recovered sandboxes,
///      and `stop_sandbox` on `edge2` deterministically tears them down and deletes `state.json`.
#[tokio::test]
async fn hot_upgrade_preserves_running_session_and_paused_sandbox_across_edge_restart() {
    let temp = tempfile::tempdir().unwrap();
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());

    let mut cfg1 = test_config(&temp, "edge-hot-01");
    cfg1.ttl_check_interval = Duration::ZERO;
    cfg1.health_check_interval = Duration::ZERO;

    let running_id: SandboxId;
    let paused_id: SandboxId;

    {
        let edge1 = EdgeDaemon::new(
            cfg1.clone(),
            Arc::clone(&storage) as _,
            Arc::clone(&runtime) as _,
        );
        let app1 = edge1.router();

        // Spawn Running sandbox (512 MiB, 2 vCPUs) and establish session + file + custom network rule.
        let (st, res): (_, Result<SandboxInfo, _>) = send_json(
            &app1,
            Method::POST,
            "/v1/edge/sandboxes",
            Some(&CreateSandboxRequest {
                backend: BackendKind::Container,
                base_layer: Some("base/ubuntu:24.04".into()),
                memory_limit_mb: 512,
                cpu_cores_limit: 2,
                project_id: Some("proj-rl".into()),
                task_id: Some("grpo-rollout-7".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let running_info = res.unwrap();
        running_id = running_info.sandbox_id.clone();

        let (st_wr, _): (_, Result<FileWriteResponse, _>) = send_json(
            &app1,
            Method::POST,
            &format!("/v1/edge/sandboxes/{running_id}/files/write"),
            Some(&FileWriteRequest {
                path: "/workspace/checkpoint.txt".into(),
                content_b64: B64_STD.encode(b"rollout-reward=0.97"),
                mode: Some(0o644),
                create_dirs: true,
                append: false,
            }),
        )
        .await;
        assert_eq!(st_wr, StatusCode::OK);

        let (st_ex1, ex1): (_, Result<ExecResponse, _>) = send_json(
            &app1,
            Method::POST,
            &format!("/v1/edge/sandboxes/{running_id}/exec"),
            Some(&ExecRequest {
                cmd: "echo step_42".into(),
                session_id: "sess-rl-1".into(),
                background: true,
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st_ex1, StatusCode::OK);
        let ex1_out = ex1.unwrap();
        assert_eq!(ex1_out.stdout.trim(), "step_42");
        assert_eq!(ex1_out.background_pid, Some(10_001));

        let mut rules = BTreeMap::new();
        rules.insert("pypi".into(), true);
        let (st_net, _): (_, Result<UpdateNetworkRulesResponse, _>) = send_json(
            &app1,
            Method::PATCH,
            &format!("/v1/edge/sandboxes/{running_id}/network_rules"),
            Some(&UpdateNetworkRulesRequest {
                network_rules: rules.clone(),
                custom_network_allowlist: vec!["93.184.216.34:443".into()],
            }),
        )
        .await;
        assert_eq!(st_net, StatusCode::OK);

        // Spawn Paused sandbox (1024 MiB, 4 vCPUs), write state, and explicitly pause it.
        let (st2, res2): (_, Result<SandboxInfo, _>) = send_json(
            &app1,
            Method::POST,
            "/v1/edge/sandboxes",
            Some(&CreateSandboxRequest {
                backend: BackendKind::Container,
                base_layer: Some("base/ubuntu:24.04".into()),
                memory_limit_mb: 1024,
                cpu_cores_limit: 4,
                project_id: Some("proj-rl".into()),
                task_id: Some("grpo-rollout-8".into()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st2, StatusCode::OK);
        paused_id = res2.unwrap().sandbox_id;

        let (st_wr2, _): (_, Result<FileWriteResponse, _>) = send_json(
            &app1,
            Method::POST,
            &format!("/v1/edge/sandboxes/{paused_id}/files/write"),
            Some(&FileWriteRequest {
                path: "/workspace/frozen_state.txt".into(),
                content_b64: B64_STD.encode(b"frozen-before-upgrade"),
                mode: Some(0o644),
                create_dirs: true,
                append: false,
            }),
        )
        .await;
        assert_eq!(st_wr2, StatusCode::OK);

        let (st_pause, pause_resp): (_, Result<PauseResponse, _>) = send_json::<(), PauseResponse>(
            &app1,
            Method::POST,
            &format!("/v1/edge/sandboxes/{paused_id}/pause"),
            None,
        )
        .await;
        assert_eq!(st_pause, StatusCode::OK);
        assert_eq!(pause_resp.unwrap().state, SandboxState::Paused);

        // Verify persisted state.json files before shutdown.
        let p_run = read_persisted_json(&cfg1.runtime_base_dir, &running_id);
        assert_eq!(p_run.state, SandboxState::Running);
        assert_eq!(p_run.request.network_rules.get("pypi"), Some(&true));
        assert_eq!(
            p_run.request.custom_network_allowlist,
            vec!["93.184.216.34:443".to_string()]
        );

        let p_paused = read_persisted_json(&cfg1.runtime_base_dir, &paused_id);
        assert_eq!(p_paused.state, SandboxState::Paused);
        assert_eq!(p_paused.pause_count, 1);
        assert!(p_paused.reclaimed_bytes > 0);

        // Perform shim-style hot upgrade shutdown (even calling shutdown_blocking_cleanup afterwards
        // must preserve live sandboxes because hot-upgrade mode was armed).
        edge1.shutdown_for_hot_upgrade();
        edge1.shutdown_blocking_cleanup();
    } // `edge1` is completely dropped here.

    assert_eq!(
        runtime.is_paused(&running_id),
        Some(false),
        "running sandbox must survive edge1 drop"
    );
    assert_eq!(
        runtime.is_paused(&paused_id),
        Some(true),
        "paused sandbox must survive edge1 drop still frozen"
    );

    // Boot a brand-new `edge2` on the same `runtime_base_dir` and recover live sandboxes.
    let edge2 = EdgeDaemon::new(
        cfg1.clone(),
        Arc::clone(&storage) as _,
        Arc::clone(&runtime) as _,
    );
    assert_eq!(edge2.admission_snapshot().active_sandboxes, 0);

    let report = edge2.recover_sandboxes().await.expect("recover_sandboxes");
    assert_eq!(report.recovered_count, 2);
    assert_eq!(report.recovered_running_count, 1);
    assert_eq!(report.recovered_paused_count, 1);
    assert_eq!(report.cleaned_orphans_count, 0);
    assert_eq!(storage.recovered_rootfs_sandbox_ids().len(), 2);

    // Verify AdmissionController slot, memory (512 + 1024 = 1536 MiB), and vCPU (2 + 4 = 6) accounting.
    let adm = edge2.admission_snapshot();
    assert_eq!(adm.active_sandboxes, 2);
    assert_eq!(adm.reserved_memory_mb, 1536);
    assert_eq!(adm.reserved_vcpus, 6);

    let hb = edge2.heartbeat_snapshot();
    assert_eq!(hb.active_sandboxes, 2);
    assert_eq!(hb.memory_used_mb, 1536);
    assert_eq!(hb.paused_sandboxes, 1);

    let prom = edge2.render_prometheus_metrics();
    assert!(
        prom.contains("stratabox_edge_recovered_sandboxes_total{edge_id=\"edge-hot-01\"} 2\n"),
        "expected recovered counter in prometheus output:\n{prom}"
    );

    let app2 = edge2.router();

    // Verify Paused sandbox stayed Paused (not unfrozen during recovery).
    let paused_info = edge2.get_sandbox(paused_id.as_str()).unwrap();
    assert_eq!(paused_info.state, SandboxState::Paused);
    assert_eq!(paused_info.pause_count, 1);
    assert_eq!(paused_info.resume_count, 0);
    assert_eq!(runtime.is_paused(&paused_id), Some(true));

    // Verify Running sandbox responds to `exec` and still owns its pre-restart `sess-rl-1` session.
    let (st_ex2, ex2): (_, Result<ExecResponse, _>) = send_json(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{running_id}/exec"),
        Some(&ExecRequest {
            cmd: "echo post_upgrade_alive".into(),
            session_id: "sess-rl-2".into(),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(st_ex2, StatusCode::OK);
    assert_eq!(ex2.unwrap().stdout.trim(), "post_upgrade_alive");

    let (st_cls, cls_resp): (_, Result<CloseSessionResponse, _>) =
        send_json::<(), CloseSessionResponse>(
            &app2,
            Method::POST,
            &format!("/v1/edge/sandboxes/{running_id}/sessions/sess-rl-1/close"),
            None,
        )
        .await;
    assert_eq!(st_cls, StatusCode::OK);
    assert!(
        cls_resp.unwrap().closed,
        "pre-restart session sess-rl-1 must still exist inside running sandbox after hot upgrade"
    );

    let (st_rd, rd): (_, Result<FileReadResponse, _>) = send_json(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{running_id}/files/read"),
        Some(&FileReadRequest {
            path: "/workspace/checkpoint.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(st_rd, StatusCode::OK);
    assert_eq!(
        B64_STD.decode(rd.unwrap().content_b64).unwrap(),
        b"rollout-reward=0.97"
    );

    // Resume Paused sandbox explicitly on `edge2` and verify its pre-restart file is intact.
    let (st_res, res_out): (_, Result<ResumeResponse, _>) = send_json::<(), ResumeResponse>(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{paused_id}/resume"),
        None,
    )
    .await;
    assert_eq!(st_res, StatusCode::OK);
    assert_eq!(res_out.unwrap().state, SandboxState::Running);
    assert_eq!(runtime.is_paused(&paused_id), Some(false));
    assert_eq!(
        read_persisted_json(&cfg1.runtime_base_dir, &paused_id).state,
        SandboxState::Running
    );

    let (st_rd2, rd2): (_, Result<FileReadResponse, _>) = send_json(
        &app2,
        Method::POST,
        &format!("/v1/edge/sandboxes/{paused_id}/files/read"),
        Some(&FileReadRequest {
            path: "/workspace/frozen_state.txt".into(),
            offset: None,
            max_bytes: None,
        }),
    )
    .await;
    assert_eq!(st_rd2, StatusCode::OK);
    assert_eq!(
        B64_STD.decode(rd2.unwrap().content_b64).unwrap(),
        b"frozen-before-upgrade"
    );

    // Stop both sandboxes on `edge2`: verify AdmissionController drops to 0 and state.json is deleted.
    for id in [&running_id, &paused_id] {
        let (st_del, stop_resp): (_, Result<StopSandboxResponse, _>) =
            send_json::<(), StopSandboxResponse>(
                &app2,
                Method::DELETE,
                &format!("/v1/edge/sandboxes/{id}"),
                None,
            )
            .await;
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(stop_resp.unwrap().state, SandboxState::Stopped);
        assert!(
            !cfg1
                .runtime_base_dir
                .join("sandboxes")
                .join(id.as_str())
                .join(SANDBOX_STATE_FILE_NAME)
                .exists(),
            "state.json must be deleted on stop_sandbox"
        );
    }

    let adm_final = edge2.admission_snapshot();
    assert_eq!(adm_final.active_sandboxes, 0);
    assert_eq!(adm_final.reserved_memory_mb, 0);
    assert_eq!(adm_final.reserved_vcpus, 0);
}

/// 2. Dead-sandbox `orphan_gc`:
///    Simulates sandboxes whose `aether` process died while `EdgeDaemon` was down (plus a corrupt
///    `state.json` directory) and verifies `recover_sandboxes()` detects failed `Ping` / liveness,
///    invokes `storage.cleanup_rootfs`, deletes stale `state.json` & runtime directories, and
///    increments `cleaned_orphans_count` without leaking admission slots.
#[tokio::test]
async fn recover_sandboxes_detects_dead_aether_and_corrupt_state_performing_orphan_gc() {
    let temp = tempfile::tempdir().unwrap();
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());

    let mut cfg = test_config(&temp, "edge-gc-01");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let alive_id: SandboxId;
    let dead_running_id: SandboxId;
    let dead_paused_id: SandboxId;

    {
        let edge1 = EdgeDaemon::new(
            cfg.clone(),
            Arc::clone(&storage) as _,
            Arc::clone(&runtime) as _,
        );
        let s_alive = edge1
            .create_sandbox(CreateSandboxRequest {
                memory_limit_mb: 256,
                cpu_cores_limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let s_dead_run = edge1
            .create_sandbox(CreateSandboxRequest {
                memory_limit_mb: 512,
                cpu_cores_limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        let s_dead_pause = edge1
            .create_sandbox(CreateSandboxRequest {
                memory_limit_mb: 768,
                cpu_cores_limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        edge1
            .pause_sandbox(s_dead_pause.sandbox_id.as_str())
            .await
            .unwrap();

        alive_id = s_alive.sandbox_id;
        dead_running_id = s_dead_run.sandbox_id;
        dead_paused_id = s_dead_pause.sandbox_id;

        edge1.shutdown_for_hot_upgrade();
    }

    // While Edge is down: kill `dead_running_id` and `dead_paused_id`, and plant a corrupt state.json.
    runtime.kill_abruptly(&dead_running_id);
    runtime.kill_abruptly(&dead_paused_id);

    let corrupt_dir = cfg
        .runtime_base_dir
        .join("sandboxes")
        .join("stratabox-edge-gc-01-corrupt00001");
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    std::fs::write(corrupt_dir.join(SANDBOX_STATE_FILE_NAME), b"{invalid-json").unwrap();

    let (edge2, report) = EdgeDaemon::start_with_recovery(
        cfg.clone(),
        Arc::clone(&storage) as _,
        Arc::clone(&runtime) as _,
    )
    .await
    .expect("start_with_recovery");

    assert_eq!(report.recovered_count, 1);
    assert_eq!(report.recovered_running_count, 1);
    assert_eq!(report.recovered_paused_count, 0);
    assert_eq!(report.recovered_sandbox_ids, vec![alive_id.clone()]);
    assert_eq!(report.cleaned_orphans_count, 3);

    // Verify cleanup_rootfs was invoked for both dead sandboxes that had mounted rootfses.
    let cleaned_rootfs_ids = storage.cleaned_up_sandbox_ids();
    assert!(cleaned_rootfs_ids.contains(&dead_running_id));
    assert!(cleaned_rootfs_ids.contains(&dead_paused_id));
    assert!(!cleaned_rootfs_ids.contains(&alive_id));

    // Verify stale state.json & runtime directories were deleted for all 3 orphans.
    for dead_dir in [
        cfg.runtime_base_dir
            .join("sandboxes")
            .join(dead_running_id.as_str()),
        cfg.runtime_base_dir
            .join("sandboxes")
            .join(dead_paused_id.as_str()),
        corrupt_dir,
    ] {
        assert!(
            !dead_dir.exists(),
            "orphan directory {} must be removed",
            dead_dir.display()
        );
    }

    // AdmissionController must account only for the 1 surviving sandbox (256 MiB, 1 vCPU).
    let adm = edge2.admission_snapshot();
    assert_eq!(adm.active_sandboxes, 1);
    assert_eq!(adm.reserved_memory_mb, 256);
    assert_eq!(adm.reserved_vcpus, 1);

    let prom = edge2.render_prometheus_metrics();
    assert!(prom.contains("stratabox_edge_recovered_sandboxes_total{edge_id=\"edge-gc-01\"} 1\n"));
    assert!(prom.contains("stratabox_edge_cleaned_orphans_total{edge_id=\"edge-gc-01\"} 3\n"));

    edge2.stop_sandbox(alive_id.as_str()).await.unwrap();
    assert_eq!(edge2.admission_snapshot().active_sandboxes, 0);
}

/// Spawn a lightweight real Unix-Domain-Socket Aether RPC server speaking the framed binary
/// `AetherRpcRequest` / `AetherRpcResponse` protocol (`Ping` -> `Pong`, stateful `Exec`, `FileRead`).
fn spawn_real_uds_aether_daemon(sock_path: PathBuf) -> Arc<AtomicBool> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let _ = std::fs::remove_file(&sock_path);
    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind real aether UDS");
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop_flag);
    let exec_counter = Arc::new(AtomicU64::new(100));

    tokio::spawn(async move {
        loop {
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            let accept_res =
                tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
            let Ok(Ok((mut stream, _))) = accept_res else {
                continue;
            };
            let counter_conn = Arc::clone(&exec_counter);
            let stop_conn = Arc::clone(&stop_c);
            tokio::spawn(async move {
                while let Ok(Some(frame)) = read_rpc_request(&mut stream).await {
                    if stop_conn.load(Ordering::Acquire) {
                        break;
                    }
                    let resp = match frame.request {
                        AetherRpcRequest::Ping => AetherRpcResponse::Pong {
                            pid: std::process::id(),
                            active_sessions: 0,
                        },
                        AetherRpcRequest::Exec(req) => {
                            let n = counter_conn.fetch_add(1, Ordering::AcqRel) + 1;
                            AetherRpcResponse::Exec(ExecResponse {
                                exit_code: 0,
                                stdout: format!("uds-daemon:{}:{n}\n", req.cmd),
                                stderr: String::new(),
                                truncated: false,
                                duration_ms: 1,
                                replayed_from_log: false,
                                auto_resumed: false,
                                auto_resume_ms: 0,
                                background_pid: None,
                            })
                        }
                        AetherRpcRequest::FileOp {
                            req: FileOpRequest::Read(r),
                            ..
                        } => AetherRpcResponse::FileOp(FileOpResponse::Read(FileReadResponse {
                            path: r.path.clone(),
                            content_b64: B64_STD.encode(format!("uds-file:{}", r.path).as_bytes()),
                            size_bytes: 16,
                            truncated: false,
                        })),
                        _ => AetherRpcResponse::ShutdownAck,
                    };
                    if write_rpc_response(&mut stream, frame.request_id, resp)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        let _ = std::fs::remove_file(&sock_path);
    });

    stop_flag
}

/// 3. Real `Aether` UDS transport across two completely unshared `MockSandboxRuntime` + `EdgeDaemon`
///    instances (`recover_on_startup = true` via real TCP HTTP listener):
///    Proves that even when `runtime1` is dropped with zero shared Rust state, `edge2` reads
///    `state.json`, connects over the real Unix Domain Socket (`AetherEndpoint::UnixSocket`),
///    verifies `Ping -> Pong`, preserves the live UDS daemon's in-memory counter, and GCs a dead
///    UDS daemon whose socket closed while Edge was offline.
#[tokio::test]
async fn real_uds_aether_daemon_survives_unshared_runtime_and_http_serve_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let short_sock_dir = tempfile::Builder::new()
        .prefix("sbx-uds-")
        .tempdir_in("/tmp")
        .unwrap();

    let mut cfg = test_config(&temp, "edge-uds-01");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;
    cfg.recover_on_startup = true;

    let live_id = SandboxId::generate("edge-uds-01", BackendKind::Container).unwrap();
    let dead_id = SandboxId::generate("edge-uds-01", BackendKind::Container).unwrap();

    let live_sock = short_sock_dir.path().join("live_aether.sock");
    let dead_sock = short_sock_dir.path().join("dead_aether.sock");

    let live_stop = spawn_real_uds_aether_daemon(live_sock.clone());
    let dead_stop = spawn_real_uds_aether_daemon(dead_sock.clone());

    let storage1 = Arc::new(MockStorageProvider::default());
    let live_rf = stratabox_proto::StorageProvider::prepare_rootfs(
        storage1.as_ref(),
        &stratabox_proto::RootfsSpec {
            sandbox_id: live_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            scratch_quota_mb: None,
            enable_docker_disk: false,
        },
    )
    .await
    .unwrap();
    let dead_rf = stratabox_proto::StorageProvider::prepare_rootfs(
        storage1.as_ref(),
        &stratabox_proto::RootfsSpec {
            sandbox_id: dead_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            scratch_quota_mb: None,
            enable_docker_disk: false,
        },
    )
    .await
    .unwrap();

    let now = now_epoch_ms();
    for (sid, sock, rf) in [
        (&live_id, &live_sock, &live_rf),
        (&dead_id, &dead_sock, &dead_rf),
    ] {
        let sbx_dir = cfg.runtime_base_dir.join("sandboxes").join(sid.as_str());
        stratabox_edge::write_persisted_state_atomic(
            &sbx_dir,
            &PersistedSandboxState {
                sandbox_id: sid.clone(),
                edge_id: "edge-uds-01".into(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    memory_limit_mb: 384,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                state: SandboxState::Running,
                pid: Some(std::process::id()),
                aether_endpoint: Some(AetherEndpoint::UnixSocket { path: sock.clone() }),
                cgroup_path: None,
                rootfs: Some(rf.clone()),
                created_at_ms: now,
                last_active_at_ms: now,
                pause_count: 0,
                auto_pause_count: 0,
                resume_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes: 0,
                last_pause_reclaimed_bytes: 0,
                paused_since_ms: 0,
                completed_paused_ms: Some(0),
                total_paused_ms: 0,
                restore_mode: None,
                allocated_gpus: Vec::new(),
                persisted_at_ms: now,
            },
        )
        .unwrap();
    }

    // Kill the `dead_id` UDS daemon before booting `edge2`.
    dead_stop.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = std::fs::remove_file(&dead_sock);

    // Boot `edge2` with a brand-new `MockSandboxRuntime` and `serve_with_listener` (`recover_on_startup = true`).
    let runtime2 = Arc::new(MockSandboxRuntime::default());
    let edge2 = EdgeDaemon::new(
        cfg.clone(),
        Arc::clone(&storage1) as _,
        Arc::clone(&runtime2) as _,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let edge_srv = edge2.clone();
    let srv_handle = tokio::spawn(async move { edge_srv.serve_with_listener(listener).await });

    // Wait briefly for `serve_with_listener` startup recovery to finish before accepting traffic.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let health_resp = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    // `live_id` must be recovered and respond over the real UDS daemon; `dead_id` must be GC'd.
    assert_eq!(edge2.admission_snapshot().active_sandboxes, 1);
    assert_eq!(edge2.admission_snapshot().reserved_memory_mb, 384);
    assert!(storage1.cleaned_up_sandbox_ids().contains(&dead_id));
    assert!(
        !cfg.runtime_base_dir
            .join("sandboxes")
            .join(dead_id.as_str())
            .exists()
    );

    let ex_http: ExecResponse = client
        .post(format!("http://{addr}/v1/edge/sandboxes/{live_id}/exec"))
        .json(&ExecRequest {
            cmd: "ping-real-uds".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ex_http.exit_code, 0);
    assert_eq!(ex_http.stdout.trim(), "uds-daemon:ping-real-uds:101");

    let ex_http2: ExecResponse = client
        .post(format!("http://{addr}/v1/edge/sandboxes/{live_id}/exec"))
        .json(&ExecRequest {
            cmd: "step-2".into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ex_http2.stdout.trim(), "uds-daemon:step-2:102");

    edge2.shutdown();
    let _ = srv_handle.await;
    live_stop.store(true, Ordering::Release);
}

/// 4. Atomic `state.json` persistence across `clone_from_snapshot`, `fork_sandbox`,
///    `update_network_rules`, and verification that default `shutdown_blocking_cleanup()`
///    (when `preserve_sandboxes_on_shutdown == false`) cleans up all sandboxes and deletes `state.json`.
#[tokio::test]
async fn state_json_persists_across_clone_fork_and_cleans_up_on_default_shutdown() {
    let temp = tempfile::tempdir().unwrap();
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());

    let mut cfg = test_config(&temp, "edge-persist-01");
    cfg.max_sandboxes = 16;
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let edge = EdgeDaemon::new(
        cfg.clone(),
        Arc::clone(&storage) as _,
        Arc::clone(&runtime) as _,
    );

    let parent = edge
        .create_sandbox(CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 512,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        read_persisted_json(&cfg.runtime_base_dir, &parent.sandbox_id).state,
        SandboxState::Running
    );

    // Snapshot + clone_from_snapshot (`Uffd` restore_mode) -> verify `state.json` records `restore_mode`.
    let snap = edge
        .create_sandbox_snapshot(
            parent.sandbox_id.as_str(),
            CreateSnapshotRequest {
                snapshot_id: Some("snap-hot-1".into()),
                snapshot_kind: SnapshotKind::Full,
                keep_running: true,
                labels: BTreeMap::new(),
            },
        )
        .await
        .unwrap();

    let cloned = edge
        .clone_from_snapshot(
            &snap.snapshot.snapshot_id,
            CloneSnapshotRequest {
                restore_mode: SnapshotRestoreMode::Uffd,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let p_cloned = read_persisted_json(&cfg.runtime_base_dir, &cloned.sandbox_id);
    assert_eq!(p_cloned.state, SandboxState::Running);
    assert_eq!(p_cloned.restore_mode.as_deref(), Some("uffd"));

    // fork_sandbox(count=2) -> verify both forked children have atomic `state.json` on disk.
    let forked: ForkSandboxResponse = edge
        .fork_sandbox(
            parent.sandbox_id.as_str(),
            ForkSandboxRequest {
                count: 2,
                restore_mode: SnapshotRestoreMode::Auto,
                ttl_secs: Some(300),
                auto_pause_idle_secs: None,
                labels: BTreeMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(forked.sandboxes.len(), 2);
    for child in &forked.sandboxes {
        let p_child = read_persisted_json(&cfg.runtime_base_dir, &child.sandbox_id);
        assert_eq!(p_child.state, SandboxState::Running);
    }

    assert_eq!(
        edge.list_sandboxes(&ListSandboxesQuery::default())
            .sandboxes
            .len(),
        4
    );

    // Default `shutdown_blocking_cleanup()` (preserve_sandboxes_on_shutdown == false) must stop
    // all 4 sandboxes and remove all per-sandbox runtime dirs & state.json files.
    edge.shutdown_blocking_cleanup();
    for id in [
        &parent.sandbox_id,
        &cloned.sandbox_id,
        &forked.sandboxes[0].sandbox_id,
        &forked.sandboxes[1].sandbox_id,
    ] {
        assert!(
            !cfg.runtime_base_dir
                .join("sandboxes")
                .join(id.as_str())
                .exists(),
            "non-preserving shutdown_blocking_cleanup must remove sandbox dir for {id}"
        );
    }
}

/// 5. Paused-sandbox cgroup (`cgroup.events` + `cgroup.freeze`) & real OS PID liveness verification:
///    - Live paused container (`populated 1`, `frozen 1`, live OS PID, real UDS socket) recovers in
///      `Paused` state without touching `cgroup.freeze`.
///    - Dead paused container (`populated 0` or exited PID) is rejected and cleaned up via `orphan_gc`.
#[tokio::test]
async fn paused_sandbox_recovery_verifies_cgroup_events_freeze_and_pid_without_unfreezing() {
    use std::process::{Command, Stdio};

    let temp = tempfile::tempdir().unwrap();
    let short_sock_dir = tempfile::Builder::new()
        .prefix("sbx-pause-cg-")
        .tempdir_in("/tmp")
        .unwrap();

    let mut cfg = test_config(&temp, "edge-pause-cg");
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let mut live_sleep = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live sleep");
    let live_pid = live_sleep.id();

    let live_paused_id = SandboxId::generate("edge-pause-cg", BackendKind::Container).unwrap();
    let dead_paused_id = SandboxId::generate("edge-pause-cg", BackendKind::Container).unwrap();

    let live_cg = temp.path().join("cg_live_paused");
    let dead_cg = temp.path().join("cg_dead_paused");
    std::fs::create_dir_all(&live_cg).unwrap();
    std::fs::create_dir_all(&dead_cg).unwrap();
    std::fs::write(live_cg.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
    std::fs::write(live_cg.join("cgroup.freeze"), "1\n").unwrap();
    std::fs::write(dead_cg.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
    std::fs::write(dead_cg.join("cgroup.freeze"), "0\n").unwrap();

    let live_sock = short_sock_dir.path().join("paused_live.sock");
    let dead_sock = short_sock_dir.path().join("paused_dead.sock");
    let live_stop = spawn_real_uds_aether_daemon(live_sock.clone());
    let dead_stop = spawn_real_uds_aether_daemon(dead_sock.clone());

    let storage = Arc::new(MockStorageProvider::default());
    let live_rf = stratabox_proto::StorageProvider::prepare_rootfs(
        storage.as_ref(),
        &stratabox_proto::RootfsSpec {
            sandbox_id: live_paused_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            scratch_quota_mb: None,
            enable_docker_disk: false,
        },
    )
    .await
    .unwrap();
    let dead_rf = stratabox_proto::StorageProvider::prepare_rootfs(
        storage.as_ref(),
        &stratabox_proto::RootfsSpec {
            sandbox_id: dead_paused_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: Vec::new(),
            toolkit_layers: Vec::new(),
            scratch_quota_mb: None,
            enable_docker_disk: false,
        },
    )
    .await
    .unwrap();

    let now = now_epoch_ms();
    for (sid, pid, sock, cg, rf) in [
        (&live_paused_id, live_pid, &live_sock, &live_cg, &live_rf),
        (&dead_paused_id, 999_999_999, &dead_sock, &dead_cg, &dead_rf),
    ] {
        let sbx_dir = cfg.runtime_base_dir.join("sandboxes").join(sid.as_str());
        stratabox_edge::write_persisted_state_atomic(
            &sbx_dir,
            &PersistedSandboxState {
                sandbox_id: sid.clone(),
                edge_id: "edge-pause-cg".into(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    memory_limit_mb: 512,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                state: SandboxState::Paused,
                pid: Some(pid),
                aether_endpoint: Some(AetherEndpoint::UnixSocket { path: sock.clone() }),
                cgroup_path: Some(cg.clone()),
                rootfs: Some(rf.clone()),
                created_at_ms: now,
                last_active_at_ms: now,
                pause_count: 1,
                auto_pause_count: 1,
                resume_count: 0,
                auto_resume_count: 0,
                reclaimed_bytes: 8 * 1024 * 1024,
                last_pause_reclaimed_bytes: 8 * 1024 * 1024,
                paused_since_ms: now,
                completed_paused_ms: Some(0),
                total_paused_ms: 0,
                restore_mode: None,
                allocated_gpus: Vec::new(),
                persisted_at_ms: now,
            },
        )
        .unwrap();
    }

    let runtime = Arc::new(MockSandboxRuntime::default());
    let edge = EdgeDaemon::new(
        cfg.clone(),
        Arc::clone(&storage) as _,
        Arc::clone(&runtime) as _,
    );
    let report = edge.recover_sandboxes().await.unwrap();

    assert_eq!(report.recovered_count, 1);
    assert_eq!(report.recovered_paused_count, 1);
    assert_eq!(report.recovered_running_count, 0);
    assert_eq!(report.cleaned_orphans_count, 1);
    assert!(storage.cleaned_up_sandbox_ids().contains(&dead_paused_id));

    // Confirm `live_paused_id` remained in `Paused` state and `cgroup.freeze` was not modified.
    let info = edge.get_sandbox(live_paused_id.as_str()).unwrap();
    assert_eq!(info.state, SandboxState::Paused);
    assert_eq!(
        std::fs::read_to_string(live_cg.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "1"
    );

    edge.stop_sandbox(live_paused_id.as_str()).await.unwrap();
    let _ = live_sleep.kill();
    let _ = live_sleep.wait();
    live_stop.store(true, Ordering::Release);
    dead_stop.store(true, Ordering::Release);
}

/// 6. Regression test for VM `pause -> resume` (explicit & auto-resume), `create_snapshot(keep_running=true)`,
///    and `clone_from_snapshot` / `fork_sandbox` hypervisor PID refresh across `EdgeDaemon` hot upgrade:
///    Verifies `state.json` never retains a stale pre-pause VMM PID when Firecracker/QEMU spawns a
///    fresh VMM process on resume or live snapshot.
#[tokio::test]
async fn vm_pause_resume_and_snapshot_clone_refresh_pid_and_recover_across_hot_upgrade() {
    let temp = tempfile::tempdir().unwrap();
    let storage = Arc::new(MockStorageProvider::default());
    let runtime = Arc::new(MockSandboxRuntime::default());

    let mut cfg = test_config(&temp, "edge-vm-pid");
    cfg.max_sandboxes = 16;
    cfg.ttl_check_interval = Duration::ZERO;
    cfg.health_check_interval = Duration::ZERO;

    let vm1_id: SandboxId;
    let vm2_id: SandboxId;
    let cloned_id: SandboxId;
    let forked_id: SandboxId;

    {
        let edge1 = EdgeDaemon::new(
            cfg.clone(),
            Arc::clone(&storage) as _,
            Arc::clone(&runtime) as _,
        );
        let app1 = edge1.router();

        // 1. MicroVm explicit pause -> explicit resume -> snapshot(keep_running=true) -> clone + fork.
        let vm1 = edge1
            .create_sandbox(CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                memory_limit_mb: 512,
                cpu_cores_limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        vm1_id = vm1.sandbox_id;
        let pid_initial = read_persisted_json(&cfg.runtime_base_dir, &vm1_id)
            .pid
            .expect("initial VM pid");

        edge1.pause_sandbox(vm1_id.as_str()).await.unwrap();
        assert_eq!(
            read_persisted_json(&cfg.runtime_base_dir, &vm1_id).pid,
            None,
            "paused MicroVm must clear exited VMM pid in state.json"
        );

        edge1.resume_sandbox(vm1_id.as_str()).await.unwrap();
        let pid_after_resume = read_persisted_json(&cfg.runtime_base_dir, &vm1_id)
            .pid
            .expect("resumed VM pid");
        assert_ne!(
            pid_after_resume, pid_initial,
            "explicit resume must persist the newly spawned VMM pid"
        );
        assert_eq!(runtime.current_mock_pid(&vm1_id), Some(pid_after_resume));

        let snap = edge1
            .create_sandbox_snapshot(
                vm1_id.as_str(),
                CreateSnapshotRequest {
                    snapshot_id: Some("snap-vm-hot".into()),
                    snapshot_kind: SnapshotKind::Full,
                    keep_running: true,
                    labels: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        let pid_after_snap = read_persisted_json(&cfg.runtime_base_dir, &vm1_id)
            .pid
            .expect("post-snapshot VM pid");
        assert_ne!(
            pid_after_snap, pid_after_resume,
            "create_snapshot(keep_running=true) must refresh respawned VMM pid in state.json"
        );

        let cloned = edge1
            .clone_from_snapshot(
                &snap.snapshot.snapshot_id,
                CloneSnapshotRequest {
                    restore_mode: SnapshotRestoreMode::Auto,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        cloned_id = cloned.sandbox_id;

        let forked = edge1
            .fork_sandbox(
                vm1_id.as_str(),
                ForkSandboxRequest {
                    count: 1,
                    restore_mode: SnapshotRestoreMode::Uffd,
                    ttl_secs: None,
                    auto_pause_idle_secs: None,
                    labels: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        forked_id = forked.sandboxes[0].sandbox_id.clone();

        // 2. FullVm explicit pause -> transparent auto-resume on `exec`.
        let vm2 = edge1
            .create_sandbox(CreateSandboxRequest {
                backend: BackendKind::FullVm,
                memory_limit_mb: 512,
                cpu_cores_limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        vm2_id = vm2.sandbox_id;
        let vm2_pid0 = read_persisted_json(&cfg.runtime_base_dir, &vm2_id)
            .pid
            .unwrap();
        edge1.pause_sandbox(vm2_id.as_str()).await.unwrap();

        let (st_ex, ex_res): (_, Result<ExecResponse, _>) = send_json(
            &app1,
            Method::POST,
            &format!("/v1/edge/sandboxes/{vm2_id}/exec"),
            Some(&ExecRequest {
                cmd: "echo auto_resumed_vm".into(),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(st_ex, StatusCode::OK);
        assert!(ex_res.unwrap().auto_resumed);
        let vm2_pid1 = read_persisted_json(&cfg.runtime_base_dir, &vm2_id)
            .pid
            .expect("auto-resumed FullVm pid");
        assert_ne!(
            vm2_pid1, vm2_pid0,
            "transparent auto-resume must persist newly spawned FullVm pid"
        );

        edge1.shutdown_for_hot_upgrade();
    }

    // Boot `edge2` and verify all 4 VMs pass strict live-PID matching and recover with 0 orphans.
    let (edge2, report) = EdgeDaemon::start_with_recovery(
        cfg.clone(),
        Arc::clone(&storage) as _,
        Arc::clone(&runtime) as _,
    )
    .await
    .expect("recover VMs on edge2");
    assert_eq!(report.recovered_count, 4);
    assert_eq!(report.cleaned_orphans_count, 0);

    for id in [&vm1_id, &vm2_id, &cloned_id, &forked_id] {
        edge2.stop_sandbox(id.as_str()).await.unwrap();
    }
    assert_eq!(edge2.admission_snapshot().active_sandboxes, 0);
}
