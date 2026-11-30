//! End-to-end CLI binary tests for `stratabox` (`--help`, `doctor`, `fleet` / `status`,
//! `layer ls` / `layer rm`, `exec` stream/exit-code forwarding, and `--log-format json`).

use axum::extract::Path as AxumPath;
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::models::{
    BackendKind, DeleteLayerResponse, EdgeHeartbeatSnapshot, ExecRequest, ExecResponse,
    FleetSnapshot, LayerInfo, LayerKind, ListLayersResponse,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const STRATABOX_BIN: &str = env!("CARGO_BIN_EXE_stratabox");
const DAEMON_BIN: &str = env!("CARGO_BIN_EXE_stratabox-daemon");

#[test]
fn short_and_daemon_binaries_report_distinct_help_names() {
    let short_out = Command::new(STRATABOX_BIN)
        .arg("--help")
        .output()
        .expect("run stratabox --help");
    assert!(short_out.status.success());
    let short_stdout = String::from_utf8_lossy(&short_out.stdout);
    assert!(
        short_stdout.contains("Usage: stratabox [OPTIONS] <COMMAND>"),
        "unexpected stratabox --help:\n{short_stdout}"
    );
    assert!(
        short_stdout.contains("--log-format"),
        "expected --log-format in stratabox --help:\n{short_stdout}"
    );
    for cmd in ["doctor", "fleet", "layer", "ps", "exec", "rm", "cluster"] {
        assert!(
            short_stdout.contains(cmd),
            "expected subcommand '{cmd}' in stratabox --help:\n{short_stdout}"
        );
    }

    let daemon_out = Command::new(DAEMON_BIN)
        .arg("--help")
        .output()
        .expect("run stratabox-daemon --help");
    assert!(daemon_out.status.success());
    let daemon_stdout = String::from_utf8_lossy(&daemon_out.stdout);
    assert!(
        daemon_stdout.contains("Usage: stratabox-daemon [OPTIONS] <COMMAND>"),
        "unexpected stratabox-daemon --help:\n{daemon_stdout}"
    );
    assert!(
        daemon_stdout.contains("--log-format"),
        "expected --log-format in stratabox-daemon --help:\n{daemon_stdout}"
    );
}

#[test]
fn stratabox_doctor_runs_fast_and_emits_valid_json() {
    let t0 = Instant::now();
    let out = Command::new(STRATABOX_BIN)
        .args(["doctor", "--json"])
        .output()
        .expect("run stratabox doctor --json");
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_secs_f64() < 3.0,
        "stratabox doctor should complete quickly, took {:?}",
        elapsed
    );

    let parsed: Value =
        serde_json::from_slice(&out.stdout).expect("doctor --json must emit valid JSON");
    let checks = parsed["checks"].as_array().expect("checks array");
    assert_eq!(checks.len(), 9, "expected all 9 diagnostic checks");
    let failed = parsed["failed"].as_u64().unwrap_or(99);
    if failed == 0 {
        assert!(out.status.success(), "exit code must be 0 when failed == 0");
    } else {
        assert!(
            !out.status.success(),
            "exit code must be non-zero when failed > 0"
        );
    }
}

#[tokio::test]
async fn stratabox_ops_fleet_layer_ls_rm_and_exec_forward_streams_and_exit_code() {
    let deleted_layers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let last_exec: Arc<Mutex<Option<(String, ExecRequest)>>> = Arc::new(Mutex::new(None));

    let deleted_ref = Arc::clone(&deleted_layers);
    let exec_ref = Arc::clone(&last_exec);

    let app = Router::new()
        .route(
            "/v1/watcher/fleet",
            get(|| async {
                Json(FleetSnapshot {
                    version: 3,
                    timestamp_ms: 1_700_000_000_000,
                    edges: vec![EdgeHeartbeatSnapshot {
                        edge_id: "edge-01".into(),
                        healthy: true,
                        endpoint: "http://127.0.0.1:19001".into(),
                        is_cloud: false,
                        supported_backends: vec![
                            BackendKind::FnCall,
                            BackendKind::Container,
                            BackendKind::MicroVm,
                        ],
                        hardware_tags: vec!["cpu".into(), "kvm".into()],
                        cached_layers: vec!["base:default".into()],
                        cached_snapshots: vec![],
                        cpu_utilization: 0.1,
                        cpu_cores_total: 16,
                        memory_used_mb: 1024,
                        memory_total_mb: 32768,
                        active_sandboxes: 3,
                        max_sandboxes: 64,
                        counts_by_group: vec![],
                        timestamp_ms: 1_700_000_000_000,
                        paused_sandboxes: 1,
                        auto_pause_count: 5,
                        auto_resume_count: 4,
                        reclaimed_bytes_total: 128 * 1024 * 1024,
                        paused_gib_hours_saved: 0.5,
                        fncall_warm_pool: 4,
                        fncall_warm_hits: 18,
                        fncall_invocations: 20,
                        host_resources: None,
                    }],
                    on_prem_utilization: 0.047,
                    total_paused_sandboxes: 1,
                    total_auto_pause_count: 5,
                    total_auto_resume_count: 4,
                    total_reclaimed_bytes: 128 * 1024 * 1024,
                    total_paused_gib_hours_saved: 0.5,
                    total_fncall_warm_hits: 18,
                    total_fncall_invocations: 20,
                })
            }),
        )
        .route(
            "/v1/layers",
            get(|| async {
                Json(ListLayersResponse {
                    layers: vec![
                        LayerInfo {
                            layer_id: "base:default".into(),
                            kind: LayerKind::Base,
                            size_bytes: 20 * 1024 * 1024,
                            sha256: "aaa".into(),
                            edge_ids: vec!["edge-01".into()],
                            oci_config: None,
                        },
                        LayerInfo {
                            layer_id: "ws/demo:v1".into(),
                            kind: LayerKind::Workspace,
                            size_bytes: 4096,
                            sha256: "bbb".into(),
                            edge_ids: vec!["edge-01".into()],
                            oci_config: None,
                        },
                    ],
                })
            }),
        )
        .route(
            "/v1/layers/{*id}",
            delete(move |AxumPath(id): AxumPath<String>| {
                let deleted_ref = Arc::clone(&deleted_ref);
                async move {
                    let clean = id.trim_start_matches('/').to_string();
                    deleted_ref.lock().await.push(clean.clone());
                    (
                        StatusCode::OK,
                        Json(DeleteLayerResponse {
                            layer_id: clean,
                            deleted: true,
                            deleted_edges: vec!["edge-01".into()],
                        }),
                    )
                }
            }),
        )
        .route(
            "/v1/sandboxes/{id}/exec",
            post(
                move |AxumPath(id): AxumPath<String>, Json(req): Json<ExecRequest>| {
                    let exec_ref = Arc::clone(&exec_ref);
                    async move {
                        *exec_ref.lock().await = Some((id, req));
                        Json(ExecResponse {
                            exit_code: 42,
                            stdout: "hello from sandbox\n".into(),
                            stderr: "warning on stderr\n".into(),
                            truncated: false,
                            duration_ms: 7,
                            replayed_from_log: false,
                            background_pid: None,
                            auto_resumed: false,
                            auto_resume_ms: 0,
                        })
                    }
                },
            ),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ep1 = endpoint.clone();
    let fleet_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["status", "--endpoint", &ep1, "--token", "test-tok"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        fleet_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&fleet_out.stderr)
    );
    let fleet_txt = String::from_utf8_lossy(&fleet_out.stdout);
    assert!(fleet_txt.contains("edge-01"), "fleet output:\n{fleet_txt}");
    assert!(fleet_txt.contains("HEALTHY"));
    assert!(fleet_txt.contains("1024/32768"));
    assert!(fleet_txt.contains("2/1/64"));
    assert!(fleet_txt.contains("128.0 MB"));
    assert!(
        fleet_txt.contains("pool=4 hits=18/20"),
        "expected FnCall pool & hit stats in fleet output:\n{fleet_txt}"
    );
    assert!(fleet_txt.contains("FnCall: 18/20 warm hits"));

    let ep2 = endpoint.clone();
    let ls_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["layer", "ls", "--endpoint", &ep2, "--token", "test-tok"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(ls_out.status.success());
    let ls_txt = String::from_utf8_lossy(&ls_out.stdout);
    assert!(ls_txt.contains("LAYER_ID"));
    assert!(ls_txt.contains("base:default"));
    assert!(ls_txt.contains("ws/demo:v1"));

    let ep3 = endpoint.clone();
    let rm_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "layer",
                "rm",
                "--endpoint",
                &ep3,
                "--token",
                "test-tok",
                "ws/demo:v1",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(rm_out.status.success());
    assert_eq!(String::from_utf8_lossy(&rm_out.stdout).trim(), "ws/demo:v1");
    assert_eq!(deleted_layers.lock().await.as_slice(), &["ws/demo:v1"]);

    let ep4 = endpoint.clone();
    let exec_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "exec",
                "stratabox-edge-01-ctr-deadbeef",
                "--endpoint",
                &ep4,
                "--token",
                "test-tok",
                "--cwd",
                "/workspace",
                "--user",
                "nobody",
                "--timeout-secs",
                "15",
                "--",
                "sh",
                "-c",
                "exit 42",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(exec_out.status.code(), Some(42));
    assert_eq!(
        String::from_utf8_lossy(&exec_out.stdout),
        "hello from sandbox\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&exec_out.stderr),
        "warning on stderr\n"
    );

    let recorded = last_exec.lock().await.clone().expect("exec captured");
    assert_eq!(recorded.0, "stratabox-edge-01-ctr-deadbeef");
    assert_eq!(recorded.1.cwd.as_deref(), Some("/workspace"));
    assert_eq!(recorded.1.user.as_deref(), Some("nobody"));
    assert_eq!(recorded.1.timeout_ms, 15_000);
    assert_eq!(recorded.1.cmd, "sh -c 'exit 42'");

    let ep5 = endpoint.clone();
    let fleet_json_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["fleet", "--json", "--endpoint", &ep5, "--token", "test-tok"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(fleet_json_out.status.success());
    let fleet_json: Value = serde_json::from_slice(&fleet_json_out.stdout).unwrap();
    assert_eq!(fleet_json["version"], json!(3));

    srv_task.abort();
}

#[test]
fn log_format_json_flag_and_env_emit_valid_json_logs_on_control_binary() {
    let tmp = tempfile::tempdir().expect("tempdir");

    for (case_name, use_env) in [("flag", false), ("env", true)] {
        let ready_file = tmp.path().join(format!("ready-{case_name}.json"));
        let mut cmd = Command::new(STRATABOX_BIN);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd.env_remove("RUST_LOG")
            .env_remove("STRATABOX_LOG_FORMAT");
        if use_env {
            cmd.env("STRATABOX_LOG_FORMAT", "json");
            cmd.args([
                "control",
                "--listen",
                "127.0.0.1:0",
                "--ready-file",
                ready_file.to_str().unwrap(),
            ]);
        } else {
            cmd.args([
                "--log-format",
                "json",
                "control",
                "--listen",
                "127.0.0.1:0",
                "--ready-file",
                ready_file.to_str().unwrap(),
            ]);
        }

        let mut child = cmd.spawn().expect("spawn stratabox control");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_file.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            ready_file.exists(),
            "case={case_name}: control binary did not write ready file in time"
        );

        let _ = child.kill();
        let output = child.wait_with_output().expect("collect control output");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let json_lines: Vec<Value> = combined
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .collect();
        assert!(
            !json_lines.is_empty(),
            "case={case_name}: expected valid JSON log lines from control binary, got:\n{combined}"
        );
        assert!(
            json_lines.iter().any(|v| {
                v["level"] == "INFO"
                    && v["fields"]["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("ControlPlane listening"))
                    && v.get("timestamp").is_some()
            }),
            "case={case_name}: expected startup INFO JSON log line, got: {json_lines:?}"
        );
    }
}
