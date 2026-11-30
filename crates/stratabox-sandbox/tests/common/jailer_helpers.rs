//! Shared Firecracker `jailer`, HTTP API, and vsock helpers for jailer integration tests.
#![allow(dead_code, unused_imports)]

use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use stratabox_proto::models::ExecRequest;
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use stratabox_sandbox::container::connect_unix_stream_any_path;
use stratabox_sandbox::firecracker::connect_firecracker_vsock_uds;
use stratabox_sandbox::jailer::default_firecracker_jailer_path;
use stratabox_sandbox::network::SandboxTapLink;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;

pub fn host_jailer_path() -> PathBuf {
    default_firecracker_jailer_path()
}

pub fn host_vmlinux_path() -> PathBuf {
    if let Ok(env_k) = std::env::var("STRATABOX_FIRECRACKER_KERNEL") {
        let p = PathBuf::from(env_k);
        if p.is_file() {
            return p;
        }
    }
    if let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        let ws_k = ws_root.join("var/firecracker/vmlinux");
        if ws_k.is_file() {
            return ws_k;
        }
    }
    let rel = PathBuf::from("var/firecracker/vmlinux");
    if rel.is_file() {
        return rel;
    }
    PathBuf::from("/var/lib/stratabox/firecracker/vmlinux")
}

pub struct TempDirGuard(pub PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct TapGuard(pub Option<SandboxTapLink>);

impl Drop for TapGuard {
    fn drop(&mut self) {
        if let Some(ref tap) = self.0 {
            tap.teardown();
        }
    }
}

pub struct ChildGuard(pub Option<Child>);

impl ChildGuard {
    pub async fn kill_and_wait(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.start_kill();
        }
    }
}

pub fn locate_agent_binary() -> Option<PathBuf> {
    if let Ok(env_p) = std::env::var("STRATABOX_AGENT_BIN") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        for rel in [
            "target/x86_64-unknown-linux-musl/release/stratabox-agent",
            "target/x86_64-unknown-linux-musl/debug/stratabox-agent",
            "target/release/stratabox-agent",
            "target/debug/stratabox-agent",
        ] {
            let p = ws_root.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let sys_p = PathBuf::from("/usr/local/bin/stratabox-agent");
    if sys_p.is_file() {
        return Some(sys_p);
    }
    None
}

pub async fn fc_api_request(
    api_sock: &Path,
    method: &str,
    uri_path: &str,
    body: &Value,
) -> io::Result<(u16, String)> {
    let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
    let connect_deadline = Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match connect_unix_stream_any_path(api_sock).await {
            Ok(s) => break s,
            Err(e)
                if Instant::now() < connect_deadline
                    && matches!(
                        e.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => return Err(e),
        }
    };

    let req_head = format!(
        "{method} {uri_path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Accept: application/json\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        payload.len()
    );
    stream.write_all(req_head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let mut hdr = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF reading Firecracker HTTP headers",
            ));
        }
        hdr.push(b[0]);
    }

    let hdr_str = String::from_utf8_lossy(&hdr);
    let mut lines = hdr_str.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok((status, String::new()));
    }

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_len == 0 {
        return Ok((status, String::new()));
    }
    let mut buf = vec![0u8; content_len];
    stream.read_exact(&mut buf).await?;
    Ok((status, String::from_utf8_lossy(&buf).into_owned()))
}

pub async fn wait_for_socket(child: &mut Child, sock: &Path, timeout_ms: u64) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if sock.exists() {
            return;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!(
                "jailed Firecracker exited prematurely ({st}) waiting for {}",
                sock.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for socket {}", sock.display());
}

pub async fn wait_for_vsock_ping(child: &mut Child, vsock_uds: &Path, port: u32, timeout_ms: u64) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut last_err = String::from("booting");
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            panic!("jailed Firecracker exited prematurely ({st}) before vsock ready ({last_err})");
        }
        if vsock_uds.exists() {
            match connect_firecracker_vsock_uds(vsock_uds, port).await {
                Ok(mut stream) => {
                    if write_rpc_request(&mut stream, 1, AetherRpcRequest::Ping)
                        .await
                        .is_ok()
                    {
                        match tokio::time::timeout(
                            Duration::from_millis(1500),
                            read_rpc_response(&mut stream),
                        )
                        .await
                        {
                            Ok(Ok(Some(frame))) => {
                                if matches!(frame.response, AetherRpcResponse::Pong { .. }) {
                                    return;
                                }
                                last_err = format!("unexpected reply: {:?}", frame.response);
                            }
                            Ok(Ok(None)) => last_err = "EOF on Ping".into(),
                            Ok(Err(e)) => last_err = format!("RPC decode error: {e}"),
                            Err(_) => last_err = "Ping timeout".into(),
                        }
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for jailed Firecracker vsock {}:{port}: {last_err}",
        vsock_uds.display()
    );
}

pub async fn vsock_exec(vsock_uds: &Path, port: u32, cmd: &str) -> (i32, String, String) {
    let mut stream = connect_firecracker_vsock_uds(vsock_uds, port)
        .await
        .expect("connect vsock for exec");
    write_rpc_request(
        &mut stream,
        42,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: cmd.to_string(),
            timeout_ms: 15_000,
            ..Default::default()
        }),
    )
    .await
    .expect("write Exec RPC");
    let frame = tokio::time::timeout(Duration::from_secs(20), read_rpc_response(&mut stream))
        .await
        .expect("Exec RPC timeout")
        .expect("Exec RPC decode")
        .expect("Exec RPC frame");
    match frame.response {
        AetherRpcResponse::Exec(resp) => (resp.exit_code, resp.stdout, resp.stderr),
        other => panic!("unexpected Exec RPC response: {other:?}"),
    }
}
