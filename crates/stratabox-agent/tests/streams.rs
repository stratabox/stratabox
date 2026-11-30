//! Interactive streaming (`StreamStart`, `StreamInput`, `StreamPoll`, `StreamKill`) and
//! stream-route eviction integration tests.

mod common;

use common::{agent_bin, pid_is_alive_non_zombie, rpc_call, wait_for_pid_death};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use stratabox_agent::{AetherConfig, AetherServer};
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, StreamChannel, StreamInputRequest, StreamKillRequest,
    StreamPollRequest, StreamStartRequest,
};
use tokio::net::UnixStream;

#[tokio::test]
async fn interactive_streaming_io_stdin_stdout_stderr_and_exit() {
    let server = AetherServer::new(AetherConfig::subprocess(agent_bin())).unwrap();
    let (mut client, server_side) = tokio::io::duplex(256 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    let start_resp = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::StreamStart(StreamStartRequest {
            session_id: "interactive".into(),
            cmd: "while IFS= read -r line; do printf 'OUT:%s\\n' \"$line\"; printf 'ERR:%s\\n' \"$line\" >&2; done; exit 7".into(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: false,
            max_output_bytes: 65536,
        }),
    )
    .await;

    let stream_id = match start_resp {
        AetherRpcResponse::StreamStart(s) => s.stream_id,
        other => panic!("expected StreamStart, got {other:?}"),
    };

    let in1 = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::StreamInput(StreamInputRequest::from_bytes(
            &stream_id, b"hello\n", false,
        )),
    )
    .await;
    assert!(matches!(
        in1,
        AetherRpcResponse::StreamInput(ref r) if r.accepted
    ));

    let mut seen_out = String::new();
    let mut seen_err = String::new();
    let mut cursor = 0u64;

    for req_id in 10..30 {
        let poll = rpc_call(
            &mut client,
            req_id,
            AetherRpcRequest::StreamPoll(StreamPollRequest {
                stream_id: stream_id.clone(),
                after_seq: Some(cursor),
                wait_ms: Some(200),
            }),
        )
        .await;
        match poll {
            AetherRpcResponse::StreamPoll(p) => {
                assert!(!p.done, "process should still be waiting for more stdin");
                for f in p.frames {
                    cursor = cursor.max(f.seq);
                    match f.channel {
                        StreamChannel::Stdout => {
                            let bytes = f.decode_data().unwrap().unwrap_or_default();
                            seen_out.push_str(&String::from_utf8_lossy(&bytes));
                        }
                        StreamChannel::Stderr => {
                            let bytes = f.decode_data().unwrap().unwrap_or_default();
                            seen_err.push_str(&String::from_utf8_lossy(&bytes));
                        }
                        _ => {}
                    }
                }
                if seen_out.contains("OUT:hello\n") && seen_err.contains("ERR:hello\n") {
                    break;
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(seen_out, "OUT:hello\n");
    assert_eq!(seen_err, "ERR:hello\n");

    let in2 = rpc_call(
        &mut client,
        40,
        AetherRpcRequest::StreamInput(StreamInputRequest::from_bytes(&stream_id, b"world\n", true)),
    )
    .await;
    assert!(matches!(
        in2,
        AetherRpcResponse::StreamInput(ref r) if r.accepted
    ));

    let mut exit_code = None;
    for req_id in 50..70 {
        let poll = rpc_call(
            &mut client,
            req_id,
            AetherRpcRequest::StreamPoll(StreamPollRequest {
                stream_id: stream_id.clone(),
                after_seq: Some(cursor),
                wait_ms: Some(250),
            }),
        )
        .await;
        match poll {
            AetherRpcResponse::StreamPoll(p) => {
                for f in p.frames {
                    cursor = cursor.max(f.seq);
                    match f.channel {
                        StreamChannel::Stdout => {
                            let bytes = f.decode_data().unwrap().unwrap_or_default();
                            seen_out.push_str(&String::from_utf8_lossy(&bytes));
                        }
                        StreamChannel::Stderr => {
                            let bytes = f.decode_data().unwrap().unwrap_or_default();
                            seen_err.push_str(&String::from_utf8_lossy(&bytes));
                        }
                        StreamChannel::Exit => {
                            exit_code = f.exit_code;
                        }
                        _ => {}
                    }
                }
                if p.done {
                    break;
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    assert_eq!(seen_out, "OUT:hello\nOUT:world\n");
    assert_eq!(seen_err, "ERR:hello\nERR:world\n");
    assert_eq!(exit_code, Some(7));

    server.close_all_sessions().await;
}

#[tokio::test]
async fn stream_kill_terminates_process_wakes_poll_and_evicts_finished_streams() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("aether-stream-kill.sock");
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

    let quick_id = match rpc_call(
        &mut conn1,
        1,
        AetherRpcRequest::StreamStart(StreamStartRequest {
            session_id: "evict_sess".into(),
            cmd: "printf 'quick_ok'".into(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: false,
            max_output_bytes: 65536,
        }),
    )
    .await
    {
        AetherRpcResponse::StreamStart(s) => s.stream_id,
        other => panic!("expected StreamStart, got {other:?}"),
    };
    assert_eq!(server.tracked_stream_count(), 1);

    let mut cursor = 0u64;
    for req_id in 2..20 {
        match rpc_call(
            &mut conn1,
            req_id,
            AetherRpcRequest::StreamPoll(StreamPollRequest {
                stream_id: quick_id.clone(),
                after_seq: Some(cursor),
                wait_ms: Some(500),
            }),
        )
        .await
        {
            AetherRpcResponse::StreamPoll(p) => {
                for f in &p.frames {
                    cursor = cursor.max(f.seq);
                }
                if p.done {
                    break;
                }
            }
            other => panic!("unexpected poll response: {other:?}"),
        }
    }
    assert_eq!(
        server.tracked_stream_count(),
        0,
        "finished stream must be evicted from aether.stream_owners once polled with done=true"
    );

    let pid_file = tmp.path().join("stream_sleep.pid");
    let long_id = match rpc_call(
        &mut conn1,
        30,
        AetherRpcRequest::StreamStart(StreamStartRequest {
            session_id: "kill_sess".into(),
            cmd: format!(
                "sleep 120 & SP=$!; echo $SP > '{}'; wait $SP",
                pid_file.display()
            ),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: false,
            max_output_bytes: 65536,
        }),
    )
    .await
    {
        AetherRpcResponse::StreamStart(s) => s.stream_id,
        other => panic!("expected StreamStart, got {other:?}"),
    };

    let sleep_pid: i32 = loop {
        if let Ok(s) = std::fs::read_to_string(&pid_file) {
            if let Ok(p) = s.trim().parse::<i32>() {
                break p;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(pid_is_alive_non_zombie(sleep_pid));

    let poll_stream_id = long_id.clone();
    let waiter = tokio::spawn(async move {
        rpc_call(
            &mut conn2,
            31,
            AetherRpcRequest::StreamPoll(StreamPollRequest {
                stream_id: poll_stream_id,
                after_seq: Some(0),
                wait_ms: Some(10_000),
            }),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let kill_resp = rpc_call(
        &mut conn1,
        32,
        AetherRpcRequest::StreamKill(StreamKillRequest {
            stream_id: long_id.clone(),
            signal: libc::SIGKILL,
        }),
    )
    .await;
    match kill_resp {
        AetherRpcResponse::StreamKill(k) => {
            assert_eq!(k.stream_id, long_id);
            assert!(k.killed);
        }
        other => panic!("expected StreamKill response, got {other:?}"),
    }

    assert!(
        wait_for_pid_death(sleep_pid, Duration::from_secs(2)).await,
        "StreamKill must terminate child process group"
    );

    let woken = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("StreamKill must wake parked StreamPoll waiter promptly")
        .unwrap();
    match woken {
        AetherRpcResponse::StreamPoll(p) => {
            assert!(
                p.done,
                "woken poll must observe done=true after StreamKill"
            );
            assert!(
                p.frames.iter().any(|f| f.channel == StreamChannel::Exit),
                "woken poll must contain an Exit frame"
            );
        }
        other => panic!("expected StreamPoll response, got {other:?}"),
    }

    assert_eq!(
        server.tracked_stream_count(),
        0,
        "killed stream must be evicted from aether once polled with done=true"
    );

    let second_kill = rpc_call(
        &mut conn1,
        33,
        AetherRpcRequest::StreamKill(StreamKillRequest {
            stream_id: long_id.clone(),
            signal: libc::SIGKILL,
        }),
    )
    .await;
    match second_kill {
        AetherRpcResponse::StreamKill(k) => assert!(!k.killed),
        other => panic!("expected idempotent StreamKill response, got {other:?}"),
    }

    let term_pid_file = tmp.path().join("stream_term.pid");
    let term_id = match rpc_call(
        &mut conn1,
        40,
        AetherRpcRequest::StreamStart(StreamStartRequest {
            session_id: "kill_sess".into(),
            cmd: format!("echo $$ > '{}'; exec sleep 120", term_pid_file.display()),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            pty: false,
            max_output_bytes: 65536,
        }),
    )
    .await
    {
        AetherRpcResponse::StreamStart(s) => s.stream_id,
        other => panic!("expected StreamStart, got {other:?}"),
    };
    let term_pid: i32 = loop {
        if let Ok(s) = std::fs::read_to_string(&term_pid_file) {
            if let Ok(p) = s.trim().parse::<i32>() {
                break p;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(pid_is_alive_non_zombie(term_pid));
    let term_resp = rpc_call(
        &mut conn1,
        41,
        AetherRpcRequest::StreamKill(StreamKillRequest {
            stream_id: term_id,
            signal: libc::SIGTERM,
        }),
    )
    .await;
    assert!(matches!(term_resp, AetherRpcResponse::StreamKill(k) if k.killed));
    assert!(wait_for_pid_death(term_pid, Duration::from_secs(2)).await);

    let _ = rpc_call(&mut conn1, 99, AetherRpcRequest::Shutdown).await;
    srv_task.await.unwrap().unwrap();
}

fn count_self_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

#[tokio::test]
async fn real_openpty_session_isatty_resize_sigwinch_and_zero_leak_on_disconnect() {
    use stratabox_proto::rpc::{read_pty_frame, read_rpc_response, write_pty_frame, write_rpc_request};
    use stratabox_proto::{ErrorCode, PtyFrame, PtySessionStartRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = AetherServer::new(AetherConfig::default()).unwrap();

    // 1. Real interactive PTY: verify isatty, TERM, initial winsize, TIOCSWINSZ resize + SIGWINCH, and exit code.
    let (mut client, server_side) = tokio::io::duplex(256 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    write_rpc_request(
        &mut client,
        1,
        AetherRpcRequest::PtySessionStart(PtySessionStartRequest {
            cmd: Some(
                "trap 'echo WINCH:$(stty size)' WINCH; \
                 if [ -t 0 ] && [ -t 1 ]; then echo TTY:yes:$TERM:$(stty size); else echo TTY:no; fi; \
                 while IFS= read -r line; do \
                   if [ \"$line\" = \"size\" ]; then echo SIZE:$(stty size); \
                   elif [ \"$line\" = \"quit\" ]; then exit 19; \
                   else echo ECHO:$line; fi; \
                 done"
                    .into(),
            ),
            cols: 80,
            rows: 24,
            cwd: None,
            pty: true,
            user: None,
            env: BTreeMap::new(),
        }),
    )
    .await
    .unwrap();

    let started = read_rpc_response(&mut client).await.unwrap().unwrap();
    let pty_pid = match started.response {
        AetherRpcResponse::PtySessionStarted { pid } => pid as i32,
        other => panic!("expected PtySessionStarted, got {other:?}"),
    };
    assert!(pty_pid > 1);

    let mut transcript = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !transcript.contains("TTY:yes:xterm-256color:24 80") {
        let frame = tokio::time::timeout_at(deadline, read_pty_frame(&mut client))
            .await
            .expect("timed out waiting for initial TTY banner")
            .unwrap()
            .unwrap();
        if let PtyFrame::Data(bytes) = frame {
            transcript.push_str(&String::from_utf8_lossy(&bytes));
        }
    }

    // Resize PTY to 132x43 -> kernel delivers SIGWINCH and updates `stty size`.
    write_pty_frame(&mut client, &PtyFrame::Resize { cols: 132, rows: 43 })
        .await
        .unwrap();
    write_pty_frame(&mut client, &PtyFrame::Data(b"size\n".to_vec()))
        .await
        .unwrap();

    while !transcript.contains("SIZE:43 132") {
        let frame = tokio::time::timeout_at(deadline, read_pty_frame(&mut client))
            .await
            .expect("timed out waiting for resized stty output")
            .unwrap()
            .unwrap();
        if let PtyFrame::Data(bytes) = frame {
            transcript.push_str(&String::from_utf8_lossy(&bytes));
        }
    }

    write_pty_frame(&mut client, &PtyFrame::Data(b"hello-pty\nquit\n".to_vec()))
        .await
        .unwrap();

    let mut final_exit = None;
    while let Some(frame) = tokio::time::timeout_at(deadline, read_pty_frame(&mut client))
        .await
        .expect("timed out waiting for PTY exit")
        .unwrap()
    {
        match frame {
            PtyFrame::Data(bytes) => transcript.push_str(&String::from_utf8_lossy(&bytes)),
            PtyFrame::Exit(code) => {
                final_exit = Some(code);
                break;
            }
            _ => {}
        }
    }
    assert!(
        transcript.contains("ECHO:hello-pty"),
        "transcript missing echo: {transcript}"
    );
    assert_eq!(final_exit, Some(19));
    assert!(wait_for_pid_death(pty_pid, Duration::from_secs(2)).await);

    // 2. Abrupt client disconnect: verify zero leaked PTY fds and zero zombie processes.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let fds_before = count_self_open_fds();

    let (mut abrupt_client, abrupt_server) = tokio::io::duplex(64 * 1024);
    let srv_bg2 = Arc::clone(&server);
    let conn_task = tokio::spawn(async move {
        let _ = srv_bg2.serve_connection(abrupt_server).await;
    });

    write_rpc_request(
        &mut abrupt_client,
        2,
        AetherRpcRequest::PtySessionStart(PtySessionStartRequest {
            cmd: Some("trap '' HUP; sleep 120".into()),
            cols: 80,
            rows: 24,
            cwd: None,
            pty: true,
            user: None,
            env: BTreeMap::new(),
        }),
    )
    .await
    .unwrap();

    let abrupt_pid = match read_rpc_response(&mut abrupt_client)
        .await
        .unwrap()
        .unwrap()
        .response
    {
        AetherRpcResponse::PtySessionStarted { pid } => pid as i32,
        other => panic!("expected PtySessionStarted, got {other:?}"),
    };
    assert!(pid_is_alive_non_zombie(abrupt_pid));

    // Abruptly drop client stream.
    drop(abrupt_client);
    tokio::time::timeout(Duration::from_secs(3), conn_task)
        .await
        .expect("aether connection task must exit promptly on disconnect")
        .unwrap();

    assert!(
        wait_for_pid_death(abrupt_pid, Duration::from_secs(2)).await,
        "abruptly disconnected PTY child must be killed and reaped (zero zombies)"
    );
    assert_eq!(server.active_pty_count(), 0);

    tokio::time::sleep(Duration::from_millis(30)).await;
    let fds_after = count_self_open_fds();
    assert!(
        fds_after <= fds_before + 1,
        "must not leak PTY master/slave descriptors (before={fds_before}, after={fds_after})"
    );

    // 3. TcpTunnel: splice bytes to a live localhost listener and return 502 SandboxFailed on closed port.
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(b"pong:").await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let (mut tun_client, tun_server) = tokio::io::duplex(64 * 1024);
    let srv_bg3 = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg3.serve_connection(tun_server).await;
    });

    write_rpc_request(
        &mut tun_client,
        3,
        AetherRpcRequest::TcpTunnel { port: echo_port },
    )
    .await
    .unwrap();
    let tun_resp = read_rpc_response(&mut tun_client).await.unwrap().unwrap();
    assert!(matches!(tun_resp.response, AetherRpcResponse::TcpTunnelReady));

    tun_client.write_all(b"ping-tunnel").await.unwrap();
    tun_client.shutdown().await.unwrap();
    let mut tun_out = Vec::new();
    tun_client.read_to_end(&mut tun_out).await.unwrap();
    assert_eq!(tun_out, b"pong:ping-tunnel");
    echo_task.await.unwrap();

    // Closed port returns SandboxFailed (502) cleanly.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let (mut dead_client, dead_server) = tokio::io::duplex(64 * 1024);
    let srv_bg4 = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg4.serve_connection(dead_server).await;
    });
    write_rpc_request(
        &mut dead_client,
        4,
        AetherRpcRequest::TcpTunnel { port: dead_port },
    )
    .await
    .unwrap();
    let dead_resp = read_rpc_response(&mut dead_client).await.unwrap().unwrap();
    match dead_resp.response {
        AetherRpcResponse::Error(err) => assert_eq!(err.code, ErrorCode::SandboxFailed),
        other => panic!("expected SandboxFailed on closed port, got {other:?}"),
    }

    server.close_all_sessions().await;
}
