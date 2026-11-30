//! End-to-end CLI tests for standalone Edge `/v1/...` -> `/v1/edge/...` fallback, `FnCall`
//! fast-path invocation, shell completion script execution, and `__complete` dynamic candidates.

mod common;

use axum::extract::Path as AxumPath;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use common::sample_sandbox_info;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, ExecRequest, ExecResponse, FnCallInvokeRequest,
    FnCallInvokeResponse, LayerInfo, LayerKind, ListLayersResponse, ListSandboxesResponse,
    ListSnapshotsResponse, SandboxState, SnapshotInfo, SnapshotKind, StopSandboxResponse,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const STRATABOX_BIN: &str = env!("CARGO_BIN_EXE_stratabox");
const DAEMON_BIN: &str = env!("CARGO_BIN_EXE_stratabox-daemon");

#[tokio::test]
async fn standalone_edge_404_fallback_and_dynamic_completion_live_and_offline() {
    let edge_deleted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let del_ref = Arc::clone(&edge_deleted);

    let sbx_running = SandboxId::new("edge-solo", BackendKind::Container, "live01").unwrap();
    let sbx_paused = SandboxId::new("edge-solo", BackendKind::MicroVm, "paused02").unwrap();
    let sbx_list = vec![
        sample_sandbox_info(
            sbx_running.clone(),
            BackendKind::Container,
            SandboxState::Running,
            "edge-solo",
        ),
        sample_sandbox_info(
            sbx_paused.clone(),
            BackendKind::MicroVm,
            SandboxState::Paused,
            "edge-solo",
        ),
    ];

    // Standalone Edge router mounts only `/v1/edge/...` routes (returns 404 on `/v1/...`).
    let edge_app = Router::new()
        .route(
            "/v1/edge/sandboxes",
            get({
                let sbx_list = sbx_list.clone();
                move || {
                    let sbx_list = sbx_list.clone();
                    async move {
                        Json(ListSandboxesResponse {
                            sandboxes: sbx_list,
                        })
                    }
                }
            })
            .post(|Json(req): Json<CreateSandboxRequest>| async move {
                let sid = SandboxId::new("edge-solo", req.backend, "run01").unwrap();
                Json(sample_sandbox_info(
                    sid,
                    req.backend,
                    SandboxState::Running,
                    "edge-solo",
                ))
            }),
        )
        .route(
            "/v1/edge/sandboxes/{id}/exec",
            post(
                |AxumPath(_id): AxumPath<String>, Json(req): Json<ExecRequest>| async move {
                    Json(ExecResponse {
                        exit_code: 0,
                        stdout: format!("edge-ran:{}\n", req.cmd),
                        stderr: String::new(),
                        truncated: false,
                        duration_ms: 2,
                        replayed_from_log: false,
                        background_pid: None,
                        auto_resumed: false,
                        auto_resume_ms: 0,
                    })
                },
            ),
        )
        .route(
            "/v1/edge/sandboxes/{id}",
            delete(move |AxumPath(id): AxumPath<String>| {
                let del_ref = Arc::clone(&del_ref);
                async move {
                    del_ref.lock().await.push(id.clone());
                    Json(StopSandboxResponse {
                        sandbox_id: SandboxId::parse(&id).unwrap(),
                        state: SandboxState::Stopped,
                    })
                }
            }),
        )
        .route(
            "/v1/edge/layers",
            get(|| async {
                Json(ListLayersResponse {
                    layers: vec![
                        LayerInfo {
                            layer_id: "base:default".into(),
                            kind: LayerKind::Base,
                            size_bytes: 1024,
                            sha256: "a".into(),
                            edge_ids: vec!["edge-solo".into()],
                            oci_config: None,
                        },
                        LayerInfo {
                            layer_id: "ws/swe-django:v1".into(),
                            kind: LayerKind::Workspace,
                            size_bytes: 2048,
                            sha256: "b".into(),
                            edge_ids: vec!["edge-solo".into()],
                            oci_config: None,
                        },
                        LayerInfo {
                            layer_id: "tk/pytest:v2".into(),
                            kind: LayerKind::Toolkit,
                            size_bytes: 512,
                            sha256: "c".into(),
                            edge_ids: vec!["edge-solo".into()],
                            oci_config: None,
                        },
                    ],
                })
            }),
        )
        .route(
            "/v1/edge/snapshots",
            get(|| async {
                Json(ListSnapshotsResponse {
                    snapshots: vec![SnapshotInfo {
                        snapshot_id: "snap-fc-warm-01".into(),
                        source_sandbox_id: SandboxId::new(
                            "edge-solo",
                            BackendKind::MicroVm,
                            "src01",
                        )
                        .unwrap(),
                        edge_id: "edge-solo".into(),
                        project_id: None,
                        backend: BackendKind::MicroVm,
                        snapshot_kind: SnapshotKind::Full,
                        parent_snapshot_id: None,
                        mem_size_bytes: 256 * 1024 * 1024,
                        dirty_bytes: 0,
                        memory_limit_mb: 256,
                        cpu_cores_limit: 2,
                        created_at_ms: 1_700_000_000_000,
                        labels: BTreeMap::new(),
                    }],
                })
            }),
        )
        .route(
            "/v1/edge/fncall/invoke",
            post(|Json(req): Json<FnCallInvokeRequest>| async move {
                Json(FnCallInvokeResponse {
                    exit_code: 0,
                    stdout: format!("fn:{}:{}:{}\n", req.language, req.use_warm_python, req.code),
                    stderr: String::new(),
                    truncated: false,
                    compile_duration_ms: 0,
                    run_duration_ms: 1,
                    warm_hit: req.use_warm_python,
                    edge_id: "edge-solo".into(),
                    output_files_b64: BTreeMap::new(),
                })
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_url = format!("http://{}", listener.local_addr().unwrap());
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, edge_app).await;
    });

    let ep = edge_url.clone();
    let edge_run = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["run", "--rm", "--endpoint", &ep, "uname", "-s"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        edge_run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&edge_run.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&edge_run.stdout),
        "edge-ran:uname -s\n"
    );
    assert_eq!(
        edge_deleted.lock().await.as_slice(),
        &["stratabox-edge-solo-ctr-run01"]
    );

    let ep = edge_url.clone();
    let fn_run = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "run",
                "-b",
                "fn",
                "--endpoint",
                &ep,
                "python3",
                "-c",
                "print(42)",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(fn_run.status.success());
    assert_eq!(
        String::from_utf8_lossy(&fn_run.stdout),
        "fn:python:true:print(42)\n"
    );

    let ep = edge_url.clone();
    let live_bash_comp = tokio::task::spawn_blocking(move || {
        let bash_cmd = format!(
            r#"
            set -e
            source <("{bin}" completion bash)
            COMP_WORDBREAKS=$' \t\n"\'><=;|&(:'

            COMP_LINE='"{bin}" create --endpoint {ep} --base-layer base:de'
            COMP_POINT=${{#COMP_LINE}}
            COMP_WORDS=("{bin}" create --endpoint "{ep}" --base-layer base : de)
            COMP_CWORD=7
            _stratabox_completions
            printf 'A=%s\n' "${{COMPREPLY[*]}}"

            COMP_LINE='"{bin}" run --qos=l'
            COMP_POINT=${{#COMP_LINE}}
            COMP_WORDS=("{bin}" run --qos = l)
            COMP_CWORD=4
            _stratabox_completions
            printf 'B=%s\n' "${{COMPREPLY[*]}}"

            COMP_LINE='"{bin}" create --endpoint {ep} --base-layer=base:de'
            COMP_POINT=${{#COMP_LINE}}
            COMP_WORDS=("{bin}" create --endpoint "{ep}" --base-layer = base : de)
            COMP_CWORD=8
            _stratabox_completions
            printf 'C=%s\n' "${{COMPREPLY[*]}}"
            "#,
            bin = STRATABOX_BIN,
            ep = ep
        );
        Command::new("bash")
            .args(["-c", &bash_cmd])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        live_bash_comp.status.success(),
        "live bash completion failed: {}",
        String::from_utf8_lossy(&live_bash_comp.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&live_bash_comp.stdout).trim(),
        "A=default\nB=ls\nC=default"
    );

    let lf_all = Command::new(STRATABOX_BIN)
        .env("STRATABOX_LOG_FORMAT", "invalid-should-be-ignored")
        .args(["__complete", "--log-format", ""])
        .output()
        .unwrap();
    assert!(
        lf_all.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&lf_all.stderr)
    );
    let lf_all_txt = String::from_utf8_lossy(&lf_all.stdout);
    assert!(lf_all_txt.contains("text\t"), "got:\n{lf_all_txt}");
    assert!(lf_all_txt.contains("json\t"), "got:\n{lf_all_txt}");

    let lf_j = Command::new(STRATABOX_BIN)
        .args(["__complete", "--log-format", "j"])
        .output()
        .unwrap();
    assert!(
        lf_j.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&lf_j.stderr)
    );
    let lf_j_txt = String::from_utf8_lossy(&lf_j.stdout);
    assert!(lf_j_txt.starts_with("json\t"), "got:\n{lf_j_txt}");
    assert!(!lf_j_txt.contains("text\t"), "got:\n{lf_j_txt}");

    let dashdash_stop = Command::new(STRATABOX_BIN)
        .args(["__complete", "exec", "sbx-1", "--", "--"])
        .output()
        .unwrap();
    assert!(dashdash_stop.status.success());
    assert!(dashdash_stop.stdout.is_empty());
    for bin in [STRATABOX_BIN, DAEMON_BIN] {
        let comp = Command::new(bin)
            .args(["completion", "bash"])
            .output()
            .unwrap();
        assert!(comp.status.success());
        let mut syntax = Command::new("bash")
            .arg("-n")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        syntax
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&comp.stdout)
            .unwrap();
        let syntax_out = syntax.wait_with_output().unwrap();
        assert!(
            syntax_out.status.success(),
            "bash -n failed:\n{}",
            String::from_utf8_lossy(&syntax_out.stderr)
        );
    }

    let ep = edge_url.clone();
    let exec_comp = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["__complete", "exec", "--endpoint", &ep, ""])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(exec_comp.status.success());
    let exec_txt = String::from_utf8_lossy(&exec_comp.stdout);
    assert!(exec_txt.contains("stratabox-edge-solo-ctr-live01\tcontainer/RUNNING"));
    assert!(exec_txt.contains("stratabox-edge-solo-uvm-paused02\tmicrovm/PAUSED"));

    let ep = edge_url.clone();
    let layer_rm_comp = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["__complete", "layer", "rm", "--endpoint", &ep, ""])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let layer_rm_txt = String::from_utf8_lossy(&layer_rm_comp.stdout);
    assert!(layer_rm_txt.contains("base:default\tbase"));
    assert!(layer_rm_txt.contains("ws/swe-django:v1\tworkspace"));
    assert!(layer_rm_txt.contains("tk/pytest:v2\ttoolkit"));

    for (flag, expected_only, excluded) in [
        ("--base-layer", "base:default\tbase", "ws/swe-django:v1"),
        ("-w", "ws/swe-django:v1\tworkspace", "base:default"),
        ("--toolkit-layer", "tk/pytest:v2\ttoolkit", "base:default"),
    ] {
        let ep = edge_url.clone();
        let out = tokio::task::spawn_blocking(move || {
            Command::new(STRATABOX_BIN)
                .args(["__complete", "run", "--endpoint", &ep, flag, ""])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(txt.contains(expected_only), "flag={flag} got:\n{txt}");
        assert!(
            !txt.contains(excluded),
            "flag={flag} should exclude {excluded}:\n{txt}"
        );
    }

    let ep = edge_url.clone();
    let snap_comp = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "__complete",
                "create",
                "--endpoint",
                &ep,
                "--from-snapshot",
                "",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let snap_txt = String::from_utf8_lossy(&snap_comp.stdout);
    assert!(snap_txt.contains("snap-fc-warm-01\tmicrovm/full"));

    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_url = format!("http://{dead_addr}");

    let t0 = Instant::now();
    let offline_out = Command::new(STRATABOX_BIN)
        .args(["__complete", "rm", "--endpoint", &dead_url, ""])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(offline_out.status.success());
    assert!(offline_out.stdout.is_empty());
    assert!(offline_out.stderr.is_empty());
    assert!(
        elapsed < Duration::from_millis(300),
        "offline __complete took too long: {elapsed:?}"
    );

    srv_task.abort();
}

#[test]
fn cli_lifecycle_subcommands_and_aliases_parse_help_cleanly() {
    for args in [
        &["list", "--help"][..],
        &["inspect", "--help"][..],
        &["pause", "--help"][..],
        &["resume", "--help"][..],
        &["stop", "--help"][..],
        &["fork", "--help"][..],
        &["snapshot", "--help"][..],
        &["snapshot", "create", "--help"][..],
        &["snapshot", "ls", "--help"][..],
        &["snapshot", "clone", "--help"][..],
        &["completions", "--help"][..],
    ] {
        let out = Command::new(STRATABOX_BIN).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "stratabox {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
