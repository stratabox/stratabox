//! `AF_VSOCK`, in-process session mode, standalone `chronus` CLI, and `--env-file` integration tests.

mod common;

use common::{agent_bin, rpc_call, ChildProcessGuard};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use stratabox_agent::{
    connect_vsock, AetherConfig, AetherServer, VsockListener, VSOCK_CID_ANY, VSOCK_CID_LOCAL,
};
use stratabox_proto::{AetherRpcRequest, AetherRpcResponse, ExecRequest};
use tokio::net::UnixStream;
use tokio::process::Command;

#[tokio::test]
async fn vsock_listener_bind_and_loopback_if_available() {
    let listener = match VsockListener::bind(VSOCK_CID_ANY, libc::VMADDR_PORT_ANY) {
        Ok(l) => l,
        Err(e) => {
            assert!(
                matches!(
                    e.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::ENODEV | libc::EPROTONOSUPPORT)
                ),
                "unexpected vsock bind error: {e}"
            );
            return;
        }
    };

    let (_cid, port) = listener.local_addr().unwrap();
    assert!(port > 0 && port != libc::VMADDR_PORT_ANY);

    let server = AetherServer::new(AetherConfig::default()).unwrap();
    let srv_bg = Arc::clone(&server);
    let srv_task = tokio::spawn(async move { srv_bg.serve_vsock_listener(listener).await });

    if let Ok(mut client) = connect_vsock(VSOCK_CID_LOCAL, port).await {
        let pong = rpc_call(&mut client, 1, AetherRpcRequest::Ping).await;
        assert!(matches!(pong, AetherRpcResponse::Pong { .. }));
        let ack = rpc_call(&mut client, 2, AetherRpcRequest::Shutdown).await;
        assert!(matches!(ack, AetherRpcResponse::ShutdownAck));
    } else {
        server.shutdown_token().cancel();
    }

    let _ = srv_task.await;
}

#[tokio::test]
async fn in_process_mode_and_standalone_chronus_cli_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let dir_x = tmp.path().join("inproc_dir");
    std::fs::create_dir_all(&dir_x).unwrap();

    let server = AetherServer::new(AetherConfig::default()).unwrap();
    let (mut client, server_side) = tokio::io::duplex(128 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    let _ = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "s_inproc".into(),
            cmd: format!("cd '{}' && export INPROC_VAR=works", dir_x.display()),
            ..Default::default()
        }),
    )
    .await;
    let r2 = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "s_inproc".into(),
            cmd: "printf '%s|%s' \"$PWD\" \"$INPROC_VAR\"".into(),
            ..Default::default()
        }),
    )
    .await;
    match r2 {
        AetherRpcResponse::Exec(res) => {
            let canon = std::fs::canonicalize(&dir_x).unwrap();
            assert_eq!(res.stdout, format!("{}|works", canon.display()));
        }
        other => panic!("unexpected {other:?}"),
    }
    server.close_all_sessions().await;

    let chronus_sock = tmp.path().join("direct-chronus.sock");
    let child = Command::new(agent_bin())
        .arg("chronus")
        .arg("--session-id")
        .arg("direct")
        .arg("--unix-socket")
        .arg(&chronus_sock)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let _guard = ChildProcessGuard { child };

    let mut c_stream = loop {
        if let Ok(s) = UnixStream::connect(&chronus_sock).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let pong = rpc_call(&mut c_stream, 1, AetherRpcRequest::Ping).await;
    assert!(matches!(
        pong,
        AetherRpcResponse::Pong {
            active_sessions: 1,
            ..
        }
    ));
    let ack = rpc_call(&mut c_stream, 2, AetherRpcRequest::Shutdown).await;
    assert!(matches!(ack, AetherRpcResponse::ShutdownAck));
}

#[tokio::test]
async fn aether_cli_env_file_applies_env_and_oci_workdir() {
    let tmp = tempfile::tempdir().unwrap();
    let workdir = tmp.path().join("oci_app_dir");
    std::fs::create_dir_all(&workdir).unwrap();

    let env_file = tmp.path().join("stratabox_env.json");
    let env_payload = serde_json::json!({
        "STRATABOX_OCI_WORKDIR": workdir.to_string_lossy(),
        "HARBOR_CUSTOM_ENV": "loaded_from_json",
        "VALUE_WITH_EQUALS": "k=v=123",
    });
    std::fs::write(&env_file, serde_json::to_vec(&env_payload).unwrap()).unwrap();

    let sock_path = tmp.path().join("aether-env-file.sock");
    let child = Command::new(agent_bin())
        .arg("aether")
        .arg("--unix-socket")
        .arg(&sock_path)
        .arg("--env-file")
        .arg(&env_file)
        .env_remove("STRATABOX_OCI_WORKDIR")
        .env_remove("HARBOR_CUSTOM_ENV")
        .env_remove("VALUE_WITH_EQUALS")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let _guard = ChildProcessGuard { child };

    let mut client = loop {
        if let Ok(s) = UnixStream::connect(&sock_path).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let resp = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            session_id: "env_sess".into(),
            cmd: "printf '%s|%s|%s' \"$PWD\" \"$HARBOR_CUSTOM_ENV\" \"$VALUE_WITH_EQUALS\"".into(),
            ..Default::default()
        }),
    )
    .await;
    match resp {
        AetherRpcResponse::Exec(res) => {
            assert_eq!(res.exit_code, 0, "stderr={}", res.stderr);
            let canon_wd = std::fs::canonicalize(&workdir).unwrap();
            assert_eq!(
                res.stdout,
                format!("{}|loaded_from_json|k=v=123", canon_wd.display())
            );
        }
        other => panic!("expected Exec response, got {other:?}"),
    }

    let _ = rpc_call(&mut client, 2, AetherRpcRequest::Shutdown).await;
}
