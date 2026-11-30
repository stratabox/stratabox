//! End-to-end CLI tests for `stratabox create` and `stratabox run` (`--from-snapshot`, `--rm`,
//! `-d`, `-i` interactive streaming, `SIGINT` signal forwarding, and invalid flag combinations).

mod common;

use axum::extract::Path as AxumPath;
use axum::routing::{delete, post};
use axum::{Json, Router};
use common::sample_sandbox_info;
use serde_json::Value;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CloneSnapshotRequest, CreateSandboxRequest, ExecRequest, ExecResponse,
    SandboxState, SnapshotRestoreMode, StopSandboxResponse, StreamFrame, StreamInputRequest,
    StreamInputResponse, StreamKillRequest, StreamKillResponse, StreamPollRequest,
    StreamPollResponse, StreamStartRequest, StreamStartResponse,
};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const STRATABOX_BIN: &str = env!("CARGO_BIN_EXE_stratabox");

#[derive(Default)]
struct MockStreamState {
    started_cmds: Vec<StreamStartRequest>,
    stdin_bytes: Vec<u8>,
    stdin_eof: bool,
    hold_forever: bool,
    killed_signals: Vec<i32>,
}

#[tokio::test]
async fn stratabox_create_and_run_detach_rm_interactive_sigint_and_invalid_combos() {
    let created_reqs: Arc<Mutex<Vec<CreateSandboxRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let cloned_snaps: Arc<Mutex<Vec<(String, CloneSnapshotRequest)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let deleted_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stream_state: Arc<Mutex<MockStreamState>> =
        Arc::new(Mutex::new(MockStreamState::default()));
    let seq_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let c_reqs = Arc::clone(&created_reqs);
    let c_snaps = Arc::clone(&cloned_snaps);
    let d_ids = Arc::clone(&deleted_ids);
    let st_start = Arc::clone(&stream_state);
    let st_in = Arc::clone(&stream_state);
    let st_poll = Arc::clone(&stream_state);
    let st_kill = Arc::clone(&stream_state);
    let ctr_ref = Arc::clone(&seq_counter);

    let app = Router::new()
        .route(
            "/v1/sandboxes",
            post(move |Json(req): Json<CreateSandboxRequest>| {
                let c_reqs = Arc::clone(&c_reqs);
                let ctr_ref = Arc::clone(&ctr_ref);
                async move {
                    let n = ctr_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    let sid = SandboxId::new("edge-01", req.backend, format!("sbx{n:04}")).unwrap();
                    let info =
                        sample_sandbox_info(sid, req.backend, SandboxState::Running, "edge-01");
                    c_reqs.lock().await.push(req);
                    Json(info)
                }
            }),
        )
        .route(
            "/v1/snapshots/{snapshot_id}/clone",
            post(
                move |AxumPath(snap_id): AxumPath<String>,
                      Json(req): Json<CloneSnapshotRequest>| {
                    let c_snaps = Arc::clone(&c_snaps);
                    async move {
                        c_snaps.lock().await.push((snap_id, req));
                        let sid =
                            SandboxId::new("edge-01", BackendKind::MicroVm, "cloned01").unwrap();
                        Json(sample_sandbox_info(
                            sid,
                            BackendKind::MicroVm,
                            SandboxState::Running,
                            "edge-01",
                        ))
                    }
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(move |AxumPath(id): AxumPath<String>| {
                let d_ids = Arc::clone(&d_ids);
                async move {
                    d_ids.lock().await.push(id.clone());
                    let parsed = SandboxId::parse(&id).unwrap_or_else(|_| {
                        SandboxId::new("edge-01", BackendKind::Container, "fallback").unwrap()
                    });
                    Json(StopSandboxResponse {
                        sandbox_id: parsed,
                        state: SandboxState::Stopped,
                    })
                }
            }),
        )
        .route(
            "/v1/sandboxes/{id}/exec",
            post(
                |AxumPath(_id): AxumPath<String>, Json(req): Json<ExecRequest>| async move {
                    let code = if req.cmd.contains("exit 17") { 17 } else { 0 };
                    Json(ExecResponse {
                        exit_code: code,
                        stdout: format!("exec:{}\n", req.cmd),
                        stderr: String::new(),
                        truncated: false,
                        duration_ms: 4,
                        replayed_from_log: false,
                        background_pid: None,
                        auto_resumed: false,
                        auto_resume_ms: 0,
                    })
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/stream/start",
            post(
                move |AxumPath(_id): AxumPath<String>, Json(req): Json<StreamStartRequest>| {
                    let st_start = Arc::clone(&st_start);
                    async move {
                        let mut guard = st_start.lock().await;
                        guard.stdin_bytes.clear();
                        guard.stdin_eof = false;
                        guard.hold_forever = req.cmd.contains("sleep");
                        guard.started_cmds.push(req.clone());
                        Json(StreamStartResponse {
                            stream_id: "stream-test-1".into(),
                            session_id: req.session_id,
                        })
                    }
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/stream/input",
            post(
                move |AxumPath(_id): AxumPath<String>, Json(req): Json<StreamInputRequest>| {
                    let st_in = Arc::clone(&st_in);
                    async move {
                        let mut guard = st_in.lock().await;
                        if let Ok(bytes) = req.decode_bytes() {
                            guard.stdin_bytes.extend_from_slice(&bytes);
                        }
                        if req.eof {
                            guard.stdin_eof = true;
                        }
                        Json(StreamInputResponse { accepted: true })
                    }
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/stream/poll",
            post(
                move |AxumPath(_id): AxumPath<String>, Json(req): Json<StreamPollRequest>| {
                    let st_poll = Arc::clone(&st_poll);
                    async move {
                        let guard = st_poll.lock().await;
                        if !guard.killed_signals.is_empty() {
                            let sig = *guard.killed_signals.last().unwrap();
                            return Json(StreamPollResponse {
                                stream_id: req.stream_id,
                                frames: vec![StreamFrame::exit(10, 128 + sig)],
                                done: true,
                                truncated: false,
                            });
                        }
                        if guard.hold_forever || !guard.stdin_eof {
                            return Json(StreamPollResponse {
                                stream_id: req.stream_id,
                                frames: vec![],
                                done: false,
                                truncated: false,
                            });
                        }
                        let echoed =
                            format!("echoed:{}", String::from_utf8_lossy(&guard.stdin_bytes));
                        let after = req.after_seq.unwrap_or(0);
                        let all_frames = vec![
                            StreamFrame::stdout(1, echoed.as_bytes()),
                            StreamFrame::stderr(2, b"stream-warn\n"),
                            StreamFrame::exit(3, 23),
                        ];
                        let frames = all_frames.into_iter().filter(|f| f.seq > after).collect();
                        Json(StreamPollResponse {
                            stream_id: req.stream_id,
                            frames,
                            done: true,
                            truncated: false,
                        })
                    }
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/stream/kill",
            post(
                move |AxumPath(_id): AxumPath<String>, Json(req): Json<StreamKillRequest>| {
                    let st_kill = Arc::clone(&st_kill);
                    async move {
                        st_kill.lock().await.killed_signals.push(req.signal);
                        Json(StreamKillResponse {
                            stream_id: req.stream_id,
                            killed: true,
                        })
                    }
                },
            ),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let srv_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ep = endpoint.clone();
    let create_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "create",
                "-b",
                "uvm",
                "--base-layer",
                "base:default",
                "-w",
                "ws/demo:v1",
                "--qos",
                "ls",
                "--endpoint",
                &ep,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(create_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&create_out.stdout).trim(),
        "stratabox-edge-01-uvm-sbx0001"
    );

    let ep = endpoint.clone();
    let snap_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "create",
                "--from-snapshot",
                "snap-01",
                "--restore-mode",
                "uffd",
                "--json",
                "--endpoint",
                &ep,
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(snap_out.status.success());
    let snap_json: Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    assert_eq!(snap_json["sandbox_id"], "stratabox-edge-01-uvm-cloned01");
    {
        let snaps = cloned_snaps.lock().await;
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].0, "snap-01");
        assert_eq!(snaps[0].1.restore_mode, SnapshotRestoreMode::Uffd);
    }

    let ep = endpoint.clone();
    let run_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["run", "--rm", "--endpoint", &ep, "echo", "-n", "hi"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(run_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&run_out.stdout),
        "exec:echo -n hi\n"
    );

    let ep = endpoint.clone();
    let run_fail = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args([
                "run",
                "--rm",
                "--endpoint",
                &ep,
                "--",
                "sh",
                "-c",
                "exit 17",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(run_fail.status.code(), Some(17));
    assert_eq!(deleted_ids.lock().await.len(), 2);

    let ep = endpoint.clone();
    let detach_out = tokio::task::spawn_blocking(move || {
        Command::new(STRATABOX_BIN)
            .args(["run", "-d", "--endpoint", &ep, "python3", "worker.py"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(detach_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&detach_out.stdout).trim(),
        "stratabox-edge-01-ctr-sbx0004"
    );
    assert_eq!(deleted_ids.lock().await.len(), 2);
    assert_eq!(
        stream_state.lock().await.started_cmds.last().unwrap().cmd,
        "python3 worker.py"
    );

    let ep = endpoint.clone();
    let interactive_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(STRATABOX_BIN)
            .args(["run", "--rm", "-i", "--endpoint", &ep])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(b"hello interactive\n").unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(interactive_out.status.code(), Some(23));
    assert_eq!(
        String::from_utf8_lossy(&interactive_out.stdout),
        "echoed:hello interactive\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&interactive_out.stderr),
        "stream-warn\n"
    );
    assert_eq!(
        stream_state.lock().await.started_cmds.last().unwrap().cmd,
        "/bin/sh"
    );
    assert_eq!(deleted_ids.lock().await.len(), 3);

    let prev_started = stream_state.lock().await.started_cmds.len();
    let sigint_child = Command::new(STRATABOX_BIN)
        .args(["run", "--rm", "-i", "--endpoint", &endpoint, "sleep", "60"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while stream_state.lock().await.started_cmds.len() == prev_started
        && Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    // SAFETY: `sigint_child.id()` is the live child process spawned above.
    unsafe {
        nix::libc::kill(sigint_child.id() as i32, nix::libc::SIGINT);
    }
    let sigint_out = tokio::task::spawn_blocking(move || sigint_child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert_eq!(sigint_out.status.code(), Some(130));
    assert_eq!(
        stream_state.lock().await.killed_signals.as_slice(),
        &[nix::libc::SIGINT]
    );
    assert_eq!(deleted_ids.lock().await.len(), 4);

    for bad in [
        &["run", "-d", "--rm", "echo", "hi"][..],
        &["run", "-d", "-i"],
        &["run", "-d", "--local", "echo", "hi"],
    ] {
        let out = Command::new(STRATABOX_BIN).args(bad).output().unwrap();
        assert!(!out.status.success(), "expected failure for {bad:?}");
    }

    srv_task.abort();
}
