//! Native filesystem RPCs (`FileOp`, `DownloadTar`) and localhost `HttpProxy` integration tests.

mod common;

use common::{agent_bin, rpc_call, ChildProcessGuard};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use stratabox_agent::{AetherConfig, AetherServer};
use stratabox_proto::{
    AetherRpcRequest, AetherRpcResponse, ErrorCode, FileDeleteRequest, FileListRequest,
    FileOpRequest, FileOpResponse, FileReadRequest, FileStatRequest, FileWriteRequest,
    HttpProxyRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::Command;

#[tokio::test]
async fn native_filesystem_operations_and_error_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let server = AetherServer::new(AetherConfig {
        default_cwd: Some(tmp.path().to_path_buf()),
        ..AetherConfig::default()
    })
    .unwrap();
    let (mut client, server_side) = tokio::io::duplex(256 * 1024);
    let srv_bg = Arc::clone(&server);
    tokio::spawn(async move {
        let _ = srv_bg.serve_connection(server_side).await;
    });

    let nested_file = tmp.path().join("nested/sub/payload.bin");
    let raw_payload: Vec<u8> = (0u8..=255u8).collect();

    let mut write_req = FileWriteRequest::from_bytes(nested_file.to_string_lossy(), &raw_payload);
    write_req.mode = Some(0o640);
    let w_resp = rpc_call(
        &mut client,
        1,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Write(write_req),
        },
    )
    .await;
    match w_resp {
        AetherRpcResponse::FileOp(FileOpResponse::Write(w)) => {
            assert_eq!(w.bytes_written, 256);
        }
        other => panic!("unexpected {other:?}"),
    }

    let r_full = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: nested_file.to_string_lossy().into_owned(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await;
    match r_full {
        AetherRpcResponse::FileOp(FileOpResponse::Read(r)) => {
            assert!(!r.truncated);
            assert_eq!(r.decode_bytes().unwrap(), raw_payload);
        }
        other => panic!("unexpected {other:?}"),
    }

    let r_slice = rpc_call(
        &mut client,
        3,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: nested_file.to_string_lossy().into_owned(),
                offset: Some(10),
                max_bytes: Some(20),
            }),
        },
    )
    .await;
    match r_slice {
        AetherRpcResponse::FileOp(FileOpResponse::Read(r)) => {
            assert!(r.truncated);
            assert_eq!(r.decode_bytes().unwrap(), &raw_payload[10..30]);
        }
        other => panic!("unexpected {other:?}"),
    }

    let st_ok = rpc_call(
        &mut client,
        4,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Stat(FileStatRequest {
                path: nested_file.to_string_lossy().into_owned(),
            }),
        },
    )
    .await;
    match st_ok {
        AetherRpcResponse::FileOp(FileOpResponse::Stat(s)) => {
            assert!(s.exists);
            assert!(s.is_file);
            assert!(!s.is_dir);
            assert_eq!(s.size_bytes, 256);
            assert_eq!(s.mode & 0o777, 0o640);
        }
        other => panic!("unexpected {other:?}"),
    }

    let st_missing = rpc_call(
        &mut client,
        5,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Stat(FileStatRequest {
                path: tmp
                    .path()
                    .join("does-not-exist")
                    .to_string_lossy()
                    .into_owned(),
            }),
        },
    )
    .await;
    match st_missing {
        AetherRpcResponse::FileOp(FileOpResponse::Stat(s)) => assert!(!s.exists),
        other => panic!("unexpected {other:?}"),
    }

    let list_resp = rpc_call(
        &mut client,
        6,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::List(FileListRequest {
                path: tmp.path().join("nested/sub").to_string_lossy().into_owned(),
            }),
        },
    )
    .await;
    match list_resp {
        AetherRpcResponse::FileOp(FileOpResponse::List(l)) => {
            assert_eq!(l.entries.len(), 1);
            assert_eq!(l.entries[0].name, "payload.bin");
        }
        other => panic!("unexpected {other:?}"),
    }

    let err_missing = rpc_call(
        &mut client,
        7,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: tmp.path().join("nope.txt").to_string_lossy().into_owned(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await;
    assert!(matches!(
        err_missing,
        AetherRpcResponse::Error(ref e) if e.code == ErrorCode::NotFound
    ));

    let err_isdir = rpc_call(
        &mut client,
        8,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: tmp.path().join("nested").to_string_lossy().into_owned(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await;
    assert!(matches!(
        err_isdir,
        AetherRpcResponse::Error(ref e) if e.code == ErrorCode::InvalidArgument
    ));

    let err_nonrec = rpc_call(
        &mut client,
        9,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Delete(FileDeleteRequest {
                path: tmp.path().join("nested").to_string_lossy().into_owned(),
                recursive: false,
            }),
        },
    )
    .await;
    assert!(matches!(
        err_nonrec,
        AetherRpcResponse::Error(ref e) if e.code == ErrorCode::InvalidArgument
    ));

    let del_rec = rpc_call(
        &mut client,
        10,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Delete(FileDeleteRequest {
                path: tmp.path().join("nested").to_string_lossy().into_owned(),
                recursive: true,
            }),
        },
    )
    .await;
    match del_rec {
        AetherRpcResponse::FileOp(FileOpResponse::Delete(d)) => assert!(d.deleted),
        other => panic!("unexpected {other:?}"),
    }
    assert!(!nested_file.exists());
}

#[tokio::test]
async fn localhost_http_proxy_bypasses_env_proxy_and_roundtrips_headers_and_body() {
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let mut lines = head_str.lines();
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            let mut content_len = 0usize;
            let mut custom_hdr = "missing".to_string();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let k_low = k.trim().to_ascii_lowercase();
                    let v_trim = v.trim();
                    if k_low == "content-length" {
                        content_len = v_trim.parse().unwrap_or(0);
                    } else if k_low == "x-stratabox-test" {
                        custom_hdr = v_trim.to_string();
                    }
                }
            }
            while raw.len() < header_end + content_len {
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body_str = String::from_utf8_lossy(&raw[header_end..header_end + content_len]);
            let reply_body = format!("method={method};path={path};hdr={custom_hdr};body={body_str}");
            let http_resp = format!(
                "HTTP/1.1 201 Created\r\nx-sandbox-svc: ok\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                reply_body.len(),
                reply_body
            );
            let _ = sock.write_all(http_resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    // Spawn `stratabox-agent aether` with unreachable `HTTP_PROXY` env vars to verify `.no_proxy()`.
    let tcp_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let aether_addr = tcp_probe.local_addr().unwrap();
    drop(tcp_probe);

    let child = Command::new(agent_bin())
        .arg("aether")
        .arg("--tcp-addr")
        .arg(aether_addr.to_string())
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let _guard = ChildProcessGuard { child };

    let mut stream = loop {
        if let Ok(s) = TcpStream::connect(aether_addr).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    let mut headers = BTreeMap::new();
    headers.insert("x-stratabox-test".into(), "chronus-proxy".into());
    use base64::Engine as _;
    let body_b64 = base64::engine::general_purpose::STANDARD.encode(b"payload-123");

    let resp = rpc_call(
        &mut stream,
        1,
        AetherRpcRequest::HttpProxy {
            session_id: Some("http_sess".into()),
            req: HttpProxyRequest {
                method: "POST".into(),
                url: format!("http://{http_addr}/echo/v1"),
                headers,
                body_b64: Some(body_b64),
                timeout_ms: 5000,
            },
        },
    )
    .await;

    match resp {
        AetherRpcResponse::HttpProxy(h) => {
            assert_eq!(h.status, 201);
            assert_eq!(
                h.headers.get("x-sandbox-svc").map(String::as_str),
                Some("ok")
            );
            let decoded = String::from_utf8(h.decode_body().unwrap()).unwrap();
            assert_eq!(
                decoded,
                "method=POST;path=/echo/v1;hdr=chronus-proxy;body=payload-123"
            );
        }
        other => panic!("expected HttpProxy response, got {other:?}"),
    }

    let _ = rpc_call(&mut stream, 2, AetherRpcRequest::Shutdown).await;
    let _ = http_srv.await;
}

#[tokio::test]
async fn aether_download_tar_rpc_packs_nested_tree_and_returns_not_found() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let export_dir = tmp.path().join("logs");
    std::fs::create_dir_all(export_dir.join("agent/sub")).unwrap();
    std::fs::create_dir_all(export_dir.join("empty")).unwrap();
    std::fs::write(export_dir.join("agent/run.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(
        export_dir.join("agent/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("run.sh", export_dir.join("agent/latest.sh")).unwrap();

    let sock_path = tmp.path().join("aether-dltar.sock");
    let child = Command::new(agent_bin())
        .arg("aether")
        .arg("--unix-socket")
        .arg(&sock_path)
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
        AetherRpcRequest::DownloadTar {
            source_dir: export_dir.to_string_lossy().into_owned(),
        },
    )
    .await;
    let (tar_b64, file_count, total_bytes) = match resp {
        AetherRpcResponse::DownloadTar {
            tar_b64,
            file_count,
            total_bytes,
        } => (tar_b64, file_count, total_bytes),
        other => panic!("expected DownloadTar response, got {other:?}"),
    };
    assert_eq!(file_count, 2);
    assert_eq!(total_bytes, b"#!/bin/sh\necho hi\n".len() as u64);

    let gz_bytes = B64.decode(&tar_b64).unwrap();
    assert!(gz_bytes.starts_with(&[0x1f, 0x8b]));
    let dec = flate2::read::GzDecoder::new(Cursor::new(gz_bytes));
    let mut ar = tar::Archive::new(dec);
    let mut seen_run = false;
    let mut seen_link = false;
    let mut seen_empty = false;
    for entry in ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().into_owned();
        if path == "agent/run.sh" {
            assert_eq!(entry.header().mode().unwrap() & 0o777, 0o755);
            let mut body = String::new();
            std::io::Read::read_to_string(&mut entry, &mut body).unwrap();
            assert_eq!(body, "#!/bin/sh\necho hi\n");
            seen_run = true;
        } else if path == "agent/latest.sh" {
            assert!(entry.header().entry_type().is_symlink());
            assert_eq!(entry.link_name().unwrap().unwrap().to_str(), Some("run.sh"));
            seen_link = true;
        } else if path == "empty" || path == "empty/" {
            assert!(entry.header().entry_type().is_dir());
            seen_empty = true;
        }
    }
    assert!(seen_run && seen_link && seen_empty);

    let err_resp = rpc_call(
        &mut client,
        2,
        AetherRpcRequest::DownloadTar {
            source_dir: "/does/not/exist/aether_dltar".into(),
        },
    )
    .await;
    match err_resp {
        AetherRpcResponse::Error(err) => assert_eq!(err.code, ErrorCode::NotFound),
        other => panic!("expected NotFound error, got {other:?}"),
    }

    let _ = rpc_call(&mut client, 3, AetherRpcRequest::Shutdown).await;
}
