//! Multi-session state isolation, process-tree teardown, output capping, idempotent replay,
//! and client-EOF cancellation integration tests.

mod common;

use common::{agent_bin, pid_is_alive_non_zombie, rpc_call, wait_for_pid_death};
use std::sync::Arc;
use std::time::Duration;
use stratabox_agent::{AetherConfig, AetherServer};
use stratabox_proto::{
    write_rpc_request, AetherRpcRequest, AetherRpcResponse, ErrorCode, ExecRequest,
};
use tokio::net::UnixStream;

#[tokio::test]
async fn multi_session_cd_and_export_persistence_and_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_a = tmp.path().join("alpha");
    let dir_b = tmp.path().join("beta");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();

    let sock_path = tmp.path().join("aether.sock");
    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let srv_bg = Arc::clone(&server);
    let sock_bg = sock_path.clone();
    let srv_task = tokio::spawn(async move { srv_bg.serve_unix_path(sock_bg).await });

    let mut client = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    match rpc_call(&mut client, 1, AetherRpcRequest::Ping).await {
        AetherRpcResponse::Pong {
            active_sessions, ..
        } => assert_eq!(active_sessions, 0),
        other => panic!("expected Pong, got {other:?}"),
    }

    let r1 = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "session_a".into(),
            cmd: format!(
                "cd '{}' && export FOO=alpha_val && export SPECIAL='hello world=42'",
                dir_a.display()
            ),
            ..Default::default()
        }),
    )
    .await;
    match r1 {
        AetherRpcResponse::Exec(res) => assert_eq!(res.exit_code, 0),
        other => panic!("unexpected: {other:?}"),
    }

    let r2 = rpc_call(
        &mut client,
        3,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "session_b".into(),
            cmd: format!(
                "printf 'B_BEFORE=%s\\n' \"${{FOO:-unset}}\" && cd '{}' && export FOO=beta_val",
                dir_b.display()
            ),
            ..Default::default()
        }),
    )
    .await;
    match r2 {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "B_BEFORE=unset\n");
        }
        other => panic!("unexpected: {other:?}"),
    }

    let r3 = rpc_call(
        &mut client,
        4,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "session_a".into(),
            cmd: "printf '%s|%s|%s' \"$PWD\" \"$FOO\" \"$SPECIAL\"".into(),
            ..Default::default()
        }),
    )
    .await;
    match r3 {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            let canon_a = std::fs::canonicalize(&dir_a).unwrap();
            assert_eq!(
                res.stdout,
                format!("{}|alpha_val|hello world=42", canon_a.display())
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    let r4 = rpc_call(
        &mut client,
        5,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "session_b".into(),
            cmd: "printf '%s|%s' \"$PWD\" \"$FOO\"".into(),
            ..Default::default()
        }),
    )
    .await;
    match r4 {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            let canon_b = std::fs::canonicalize(&dir_b).unwrap();
            assert_eq!(res.stdout, format!("{}|beta_val", canon_b.display()));
        }
        other => panic!("unexpected: {other:?}"),
    }

    let ack = rpc_call(&mut client, 6, AetherRpcRequest::Shutdown).await;
    assert!(matches!(ack, AetherRpcResponse::ShutdownAck));
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn close_session_kills_background_grandchild_while_preserving_sibling_session() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("aether-close.sock");
    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let srv_bg = Arc::clone(&server);
    let sock_bg = sock_path.clone();
    let srv_task = tokio::spawn(async move { srv_bg.serve_unix_path(sock_bg).await });

    let mut client = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let pid_file_a = tmp.path().join("bg_a.pid");
    let pid_file_b = tmp.path().join("bg_b.pid");

    let r_a = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "sess_kill".into(),
            cmd: format!(
                "( sleep 120 </dev/null >/dev/null 2>&1 & echo $! > '{}' )",
                pid_file_a.display()
            ),
            ..Default::default()
        }),
    )
    .await;
    assert!(matches!(r_a, AetherRpcResponse::Exec(ref e) if e.exit_code == 0));

    let r_b = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "sess_keep".into(),
            cmd: format!(
                "( sleep 120 </dev/null >/dev/null 2>&1 & echo $! > '{}' )",
                pid_file_b.display()
            ),
            ..Default::default()
        }),
    )
    .await;
    assert!(matches!(r_b, AetherRpcResponse::Exec(ref e) if e.exit_code == 0));

    let bg_pid_a: i32 = std::fs::read_to_string(&pid_file_a)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let bg_pid_b: i32 = std::fs::read_to_string(&pid_file_b)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    assert!(
        pid_is_alive_non_zombie(bg_pid_a),
        "grandchild A should be alive"
    );
    assert!(
        pid_is_alive_non_zombie(bg_pid_b),
        "grandchild B should be alive"
    );

    let close_resp = rpc_call(
        &mut client,
        3,
        AetherRpcRequest::CloseSession {
            session_id: "sess_kill".into(),
        },
    )
    .await;
    match close_resp {
        AetherRpcResponse::CloseSession(c) => {
            assert!(c.closed);
            assert!(c.killed_processes >= 1);
        }
        other => panic!("expected CloseSession, got {other:?}"),
    }

    assert!(
        wait_for_pid_death(bg_pid_a, Duration::from_secs(2)).await,
        "grandchild sleep process in closed session must be killed"
    );
    assert!(
        pid_is_alive_non_zombie(bg_pid_b),
        "sibling session background process must remain alive"
    );

    let ack = rpc_call(&mut client, 4, AetherRpcRequest::Shutdown).await;
    assert!(matches!(ack, AetherRpcResponse::ShutdownAck));
    srv_task.await.unwrap().unwrap();

    assert!(
        wait_for_pid_death(bg_pid_b, Duration::from_secs(2)).await,
        "Shutdown must kill all remaining session processes"
    );
}

#[tokio::test]
async fn yes_stdout_capping_and_timeout_reap_zero_survivors() {
    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let (mut client, server_side) = tokio::io::duplex(256 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    let r_cap = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "cap_sess".into(),
            cmd: "yes stratabox_line | head -c 262144".into(),
            max_output_bytes: 4096,
            timeout_ms: 5000,
            ..Default::default()
        }),
    )
    .await;
    match r_cap {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(res.truncated, "expected truncated=true when stdout > 4096");
            assert_eq!(res.stdout.len(), 4096);
            assert!(res.stdout.starts_with("stratabox_line\n"));
        }
        other => panic!("expected capped ExecResponse, got {other:?}"),
    }

    let tmp = tempfile::tempdir().unwrap();
    let yes_pid_file = tmp.path().join("yes.pid");
    let r_timeout = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "cap_sess".into(),
            cmd: format!(
                "yes & YPID=$!; echo $YPID > '{}'; wait $YPID",
                yes_pid_file.display()
            ),
            max_output_bytes: 8192,
            timeout_ms: 200,
            ..Default::default()
        }),
    )
    .await;
    match r_timeout {
        AetherRpcResponse::Error(err) => {
            assert_eq!(err.code, ErrorCode::Timeout);
            let details = err.details.expect("timeout details");
            assert_eq!(
                details.get("truncated").and_then(|v| v.as_bool()),
                Some(true)
            );
        }
        other => panic!("expected Timeout error on infinite `yes`, got {other:?}"),
    }

    let yes_pid: i32 = std::fs::read_to_string(&yes_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_for_pid_death(yes_pid, Duration::from_secs(2)).await,
        "`yes` child must be SIGKILLed and reaped on timeout"
    );

    server.close_all_sessions().await;
}

#[tokio::test]
async fn command_log_idempotent_replay_skips_duplicate_side_effects() {
    let tmp = tempfile::tempdir().unwrap();
    let counter_file = tmp.path().join("side_effect_count.txt");

    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let (mut client, server_side) = tokio::io::duplex(256 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    let req = ExecRequest {
        session_id: "rollout_sess".into(),
        cmd: format!(
            "echo x >> '{}' && wc -l < '{}' | tr -d ' '",
            counter_file.display(),
            counter_file.display()
        ),
        rollout_id: Some("rollout-42".into()),
        step_seq: Some(7),
        idempotency_key: Some("step-7-key".into()),
        ..Default::default()
    };

    let first = rpc_call(&mut client, 1, AetherRpcRequest::Exec(req.clone())).await;
    match first {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(!res.replayed_from_log);
            assert_eq!(res.stdout.trim(), "1");
        }
        other => panic!("unexpected {other:?}"),
    }

    let second = rpc_call(&mut client, 2, AetherRpcRequest::Exec(req.clone())).await;
    match second {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0);
            assert!(res.replayed_from_log);
            assert_eq!(res.stdout.trim(), "1");
        }
        other => panic!("unexpected {other:?}"),
    }

    let _ = rpc_call(
        &mut client,
        3,
        AetherRpcRequest::CloseSession {
            session_id: "rollout_sess".into(),
        },
    )
    .await;

    let third = rpc_call(&mut client, 4, AetherRpcRequest::Exec(req)).await;
    match third {
        AetherRpcResponse::Exec(res) => {
            assert!(res.replayed_from_log);
            assert_eq!(res.stdout.trim(), "1");
        }
        other => panic!("unexpected {other:?}"),
    }

    let on_disk_lines = std::fs::read_to_string(&counter_file)
        .unwrap()
        .lines()
        .count();
    assert_eq!(on_disk_lines, 1, "side effect must only execute once");

    server.close_all_sessions().await;
}

#[tokio::test]
async fn close_session_interrupts_in_flight_long_exec_immediately() {
    let tmp = tempfile::tempdir().unwrap();
    let pid_file = tmp.path().join("inflight.pid");
    let sock_path = tmp.path().join("aether-inflight.sock");

    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let srv_bg = Arc::clone(&server);
    let sock_bg = sock_path.clone();
    let srv_task = tokio::spawn(async move { srv_bg.serve_unix_path(sock_bg).await });

    let mut conn1 = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let mut conn2 = UnixStream::connect(&sock_path).await.unwrap();

    let pid_file_bg = pid_file.clone();
    let exec_task = tokio::spawn(async move {
        rpc_call(
            &mut conn1,
            1,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "stuck_sess".into(),
                cmd: format!(
                    "sleep 120 & SP=$!; echo $SP > '{}'; wait $SP",
                    pid_file_bg.display()
                ),
                timeout_ms: 60_000,
                ..Default::default()
            }),
        )
        .await
    });

    let sleep_pid: i32 = loop {
        if let Ok(s) = std::fs::read_to_string(&pid_file) {
            if let Ok(p) = s.trim().parse::<i32>() {
                break p;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(pid_is_alive_non_zombie(sleep_pid));

    let close_res = tokio::time::timeout(
        Duration::from_secs(2),
        rpc_call(
            &mut conn2,
            2,
            AetherRpcRequest::CloseSession {
                session_id: "stuck_sess".into(),
            },
        ),
    )
    .await
    .expect("CloseSession must not block behind in-flight Exec");
    assert!(matches!(
        close_res,
        AetherRpcResponse::CloseSession(ref c) if c.closed
    ));

    assert!(
        wait_for_pid_death(sleep_pid, Duration::from_secs(2)).await,
        "in-flight sleep process must be killed by CloseSession"
    );

    let _ = tokio::time::timeout(Duration::from_secs(2), exec_task)
        .await
        .expect("in-flight Exec caller must wake after CloseSession");

    let _ = rpc_call(&mut conn2, 3, AetherRpcRequest::Shutdown).await;
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn exec_timeout_zero_normalizes_and_client_eof_cancels_inflight_exec() {
    let tmp = tempfile::tempdir().unwrap();

    for (label, cfg) in [
        ("subprocess", AetherConfig::subprocess(agent_bin())),
        ("in_process", AetherConfig::default()),
    ] {
        let sock_path = tmp.path().join(format!("aether-eof-{label}.sock"));
        let server = AetherServer::new(cfg).unwrap();
        let srv_bg = Arc::clone(&server);
        let sock_bg = sock_path.clone();
        let srv_task = tokio::spawn(async move { srv_bg.serve_unix_path(sock_bg).await });

        let mut client = loop {
            if let Ok(s) = UnixStream::connect(&sock_path).await {
                break s;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };

        let r_zero = rpc_call(
            &mut client,
            1,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "eof_sess".into(),
                cmd: "export KEEP_VAR=alive_after_eof && sleep 0.12 && printf 'zero_ok'".into(),
                timeout_ms: 0,
                ..Default::default()
            }),
        )
        .await;
        match r_zero {
            AetherRpcResponse::Exec(res) => {
                assert_eq!(res.exit_code, 0, "[{label}] stderr={}", res.stderr);
                assert_eq!(res.stdout, "zero_ok");
            }
            other => panic!("[{label}] timeout_ms=0 must succeed, got {other:?}"),
        }

        let pid_file = tmp.path().join(format!("eof-sleep-{label}.pid"));
        write_rpc_request(
            &mut client,
            2,
            AetherRpcRequest::Exec(ExecRequest {
                session_id: "eof_sess".into(),
                cmd: format!(
                    "sleep 120 & SP=$!; echo $SP > '{}'; wait $SP",
                    pid_file.display()
                ),
                timeout_ms: 60_000,
                ..Default::default()
            }),
        )
        .await
        .unwrap();

        let sleep_pid: i32 = loop {
            if let Ok(s) = std::fs::read_to_string(&pid_file) {
                if let Ok(p) = s.trim().parse::<i32>() {
                    break p;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        };
        assert!(pid_is_alive_non_zombie(sleep_pid));

        drop(client);

        assert!(
            wait_for_pid_death(sleep_pid, Duration::from_secs(3)).await,
            "[{label}] client-EOF must kill in-flight Exec process group (pid={sleep_pid})"
        );

        let mut client2 = UnixStream::connect(&sock_path).await.unwrap();
        let after_eof = tokio::time::timeout(
            Duration::from_secs(3),
            rpc_call(
                &mut client2,
                3,
                AetherRpcRequest::Exec(ExecRequest {
                    session_id: "eof_sess".into(),
                    cmd: "printf 'RECOVERED:%s' \"$KEEP_VAR\"".into(),
                    timeout_ms: 5_000,
                    ..Default::default()
                }),
            ),
        )
        .await
        .expect("subsequent Exec on same session must not hang behind cancelled Exec");
        match after_eof {
            AetherRpcResponse::Exec(res) => {
                assert_eq!(res.exit_code, 0);
                assert_eq!(res.stdout, "RECOVERED:alive_after_eof");
            }
            other => panic!("[{label}] expected Exec after client-EOF recovery, got {other:?}"),
        }

        let _ = rpc_call(&mut client2, 4, AetherRpcRequest::Shutdown).await;
        srv_task.await.unwrap().unwrap();
    }
}
