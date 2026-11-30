//! Request dispatcher for `MockSandboxRuntime` Aether RPC sessions, including PTY and TCP tunnel
//! stream hijacking.

mod fs_ops;

use super::runtime::MockSandboxEntry;
use super::tar_codec::{pack_mock_dir_to_targz, unpack_mock_plain_tar};
use crate::constants::MAX_RPC_FRAME_BYTES;
use crate::error::ApiError;
use crate::id::SandboxId;
use crate::models::{
    BatchFileWriteResponse, CloseSessionResponse, ExecResponse, HttpProxyResponse, PtyFrame,
    PtySessionStartRequest, StreamFrame, StreamInputResponse, StreamKillResponse,
    StreamPollResponse, StreamStartResponse,
};
use crate::rpc::{
    drain_binary_payload, read_binary_payload_to_vec, read_pty_frame, read_rpc_request_header,
    write_pty_frame, write_rpc_response, AetherRpcRequest, AetherRpcResponse, FileOpResponse,
};
use dashmap::DashMap;
use fs_ops::{handle_mock_download_tar_raw, handle_mock_file_op, handle_mock_file_read_raw, handle_mock_file_write_raw};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

pub(in crate::mocks) async fn serve_mock_aether_stream<S>(
    sandboxes: Arc<DashMap<SandboxId, MockSandboxEntry>>,
    id: SandboxId,
    server: &mut S,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Ok(Some((frame, bin_len))) = read_rpc_request_header(server).await {
        let Some(curr) = sandboxes.get(&id).map(|r| r.clone()) else {
            break;
        };
        if !curr.alive {
            break;
        }
        match frame.request {
            AetherRpcRequest::PtySessionStart(req) => {
                let _ = drain_binary_payload(server, bin_len).await;
                serve_mock_pty_session(server, frame.request_id, req).await;
                break;
            }
            AetherRpcRequest::TcpTunnel { port } => {
                let _ = drain_binary_payload(server, bin_len).await;
                serve_mock_tcp_tunnel(server, frame.request_id, port).await;
                break;
            }
            AetherRpcRequest::FileWriteRaw {
                path,
                mode,
                create_dirs,
                append,
                ..
            } => {
                let resp = handle_mock_file_write_raw(
                    &curr,
                    server,
                    bin_len,
                    path,
                    mode,
                    create_dirs,
                    append,
                )
                .await;
                if write_rpc_response(server, frame.request_id, resp)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            AetherRpcRequest::BatchWriteTarRaw { dest_dir, .. } => {
                let resp = match read_binary_payload_to_vec(server, bin_len, MAX_RPC_FRAME_BYTES)
                    .await
                {
                    Ok(raw_tar) => {
                        let dest_rel = dest_dir
                            .as_deref()
                            .unwrap_or("/workspace")
                            .trim_start_matches('/');
                        match unpack_mock_plain_tar(
                            &raw_tar,
                            dest_rel,
                            &curr.merged_dir,
                            &curr.upper_dir,
                        ) {
                            Ok((files_written, bytes_written)) => AetherRpcResponse::FileOp(
                                FileOpResponse::BatchWrite(BatchFileWriteResponse {
                                    files_written,
                                    bytes_written,
                                }),
                            ),
                            Err(err) => AetherRpcResponse::Error(err),
                        }
                    }
                    Err(e) => AetherRpcResponse::Error(ApiError::invalid_argument(e.to_string())),
                };
                if write_rpc_response(server, frame.request_id, resp)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            AetherRpcRequest::FileReadRaw {
                path,
                offset,
                max_bytes,
                ..
            } => {
                let _ = drain_binary_payload(server, bin_len).await;
                if handle_mock_file_read_raw(&curr, server, frame.request_id, path, offset, max_bytes)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            AetherRpcRequest::DownloadTarRaw {
                source_dir,
                max_uncompressed_bytes,
                max_compressed_bytes,
            } => {
                let _ = drain_binary_payload(server, bin_len).await;
                if handle_mock_download_tar_raw(
                    &curr,
                    server,
                    frame.request_id,
                    source_dir,
                    max_uncompressed_bytes,
                    max_compressed_bytes,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            other => {
                if drain_binary_payload(server, bin_len).await.is_err() {
                    break;
                }
                let resp = handle_mock_rpc(&curr, other).await;
                let is_shutdown = matches!(resp, AetherRpcResponse::ShutdownAck);
                if write_rpc_response(server, frame.request_id, resp)
                    .await
                    .is_err()
                {
                    break;
                }
                if is_shutdown {
                    break;
                }
            }
        }
    }
}

pub(super) async fn serve_mock_pty_session<S>(
    server: &mut S,
    request_id: u64,
    req: PtySessionStartRequest,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if write_rpc_response(
        server,
        request_id,
        AetherRpcResponse::PtySessionStarted { pid: 10_042 },
    )
    .await
    .is_err()
    {
        return;
    }

    let mut cols = req.cols.max(1);
    let mut rows = req.rows.max(1);

    if let Some(cmd) = req.cmd {
        let trimmed = cmd.trim();
        let (out, exit_code) = if let Some(rest) = trimmed.strip_prefix("echo ") {
            (format!("{rest}\n"), 0)
        } else if trimmed == "stty size" {
            (format!("{rows} {cols}\n"), 0)
        } else if let Some(code_str) = trimmed.strip_prefix("exit ") {
            let code = code_str.trim().parse::<i32>().unwrap_or(1);
            (String::new(), code)
        } else {
            (format!("mock:{cmd}\n"), 0)
        };
        if !out.is_empty() && write_pty_frame(server, &PtyFrame::Data(out.into_bytes())).await.is_err() {
            return;
        }
        let _ = write_pty_frame(server, &PtyFrame::Exit(exit_code)).await;
        return;
    }

    while let Ok(Some(pty_frame)) = read_pty_frame(server).await {
        match pty_frame {
            PtyFrame::Data(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let trimmed = text.trim();
                if trimmed == "exit" {
                    let _ = write_pty_frame(server, &PtyFrame::Exit(0)).await;
                    break;
                } else if trimmed == "stty size" {
                    let reply = format!("{rows} {cols}\n").into_bytes();
                    if write_pty_frame(server, &PtyFrame::Data(reply)).await.is_err() {
                        break;
                    }
                } else if write_pty_frame(server, &PtyFrame::Data(bytes)).await.is_err() {
                    break;
                }
            }
            PtyFrame::Resize {
                cols: new_cols,
                rows: new_rows,
            } => {
                cols = new_cols.max(1);
                rows = new_rows.max(1);
            }
            PtyFrame::Signal(sig) => {
                let code = 128 + sig.max(1);
                let _ = write_pty_frame(server, &PtyFrame::Exit(code)).await;
                break;
            }
            PtyFrame::Eof => {
                let _ = write_pty_frame(server, &PtyFrame::Exit(0)).await;
                break;
            }
            PtyFrame::Exit(_) => break,
        }
    }
}

pub(super) async fn serve_mock_tcp_tunnel<S>(server: &mut S, request_id: u64, port: u16)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if port == 0 {
        let _ = write_rpc_response(
            server,
            request_id,
            AetherRpcResponse::Error(ApiError::invalid_argument("port must be >= 1")),
        )
        .await;
        return;
    }

    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    {
        Ok(Ok(mut tcp)) => {
            let _ = tcp.set_nodelay(true);
            if write_rpc_response(server, request_id, AetherRpcResponse::TcpTunnelReady)
                .await
                .is_ok()
            {
                let _ = tokio::io::copy_bidirectional(server, &mut tcp).await;
            }
        }
        Ok(Err(err)) => {
            let _ = write_rpc_response(
                server,
                request_id,
                AetherRpcResponse::Error(ApiError::sandbox_failed(format!(
                    "failed connecting to 127.0.0.1:{port} inside sandbox: {err}"
                ))),
            )
            .await;
        }
        Err(_) => {
            let _ = write_rpc_response(
                server,
                request_id,
                AetherRpcResponse::Error(ApiError::timeout(format!(
                    "timed out connecting to 127.0.0.1:{port} inside sandbox"
                ))),
            )
            .await;
        }
    }
}

pub(super) async fn handle_mock_rpc(
    entry: &MockSandboxEntry,
    req: AetherRpcRequest,
) -> AetherRpcResponse {
    match req {
        AetherRpcRequest::Ping => AetherRpcResponse::Pong {
            pid: 10_000,
            active_sessions: entry.sessions.len(),
        },
        AetherRpcRequest::Exec(exec) => {
            entry.sessions.entry(exec.session_id.clone()).or_default();
            let mut out = if let Some(rest) = exec.cmd.strip_prefix("echo ") {
                format!("{rest}\n")
            } else {
                format!("mock:{}\n", exec.cmd)
            };
            let mut truncated = false;
            if out.len() > exec.max_output_bytes {
                out.truncate(exec.max_output_bytes);
                truncated = true;
            }
            AetherRpcResponse::Exec(ExecResponse {
                exit_code: 0,
                stdout: out,
                stderr: String::new(),
                truncated,
                duration_ms: 1,
                replayed_from_log: false,
                background_pid: exec.background.then_some(10_001),
                auto_resumed: false,
                auto_resume_ms: 0,
            })
        }
        AetherRpcRequest::StreamStart(s) => AetherRpcResponse::StreamStart(StreamStartResponse {
            stream_id: format!("stream-{}", Uuid::new_v4().simple()),
            session_id: s.session_id,
        }),
        AetherRpcRequest::StreamInput(_) => {
            AetherRpcResponse::StreamInput(StreamInputResponse { accepted: true })
        }
        AetherRpcRequest::StreamPoll(p) => AetherRpcResponse::StreamPoll(StreamPollResponse {
            stream_id: p.stream_id,
            frames: vec![
                StreamFrame::stdout(1, b"mock stream\n"),
                StreamFrame::exit(2, 0),
            ],
            done: true,
            truncated: false,
        }),
        AetherRpcRequest::StreamKill(k) => AetherRpcResponse::StreamKill(StreamKillResponse {
            stream_id: k.stream_id,
            killed: true,
        }),
        AetherRpcRequest::CloseSession { session_id } => {
            let existed = entry.sessions.remove(&session_id).is_some();
            AetherRpcResponse::CloseSession(CloseSessionResponse {
                session_id,
                closed: existed,
                killed_processes: usize::from(existed),
            })
        }
        AetherRpcRequest::FileOp { req: fop, .. } => handle_mock_file_op(entry, fop).await,
        AetherRpcRequest::DownloadTar { source_dir } => {
            if source_dir.is_empty() || source_dir.contains('\0') {
                return AetherRpcResponse::Error(ApiError::invalid_argument(
                    "source_dir must be non-empty and contain no NUL bytes",
                ));
            }
            let rel = source_dir.trim_start_matches('/');
            let mut clean = PathBuf::new();
            for comp in Path::new(rel).components() {
                match comp {
                    std::path::Component::Normal(p) => clean.push(p),
                    std::path::Component::CurDir | std::path::Component::RootDir => {}
                    std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                        return AetherRpcResponse::Error(ApiError::invalid_argument(format!(
                            "disallowed path traversal in source_dir '{source_dir}'"
                        )));
                    }
                }
            }
            let target = if clean.as_os_str().is_empty() {
                entry.merged_dir.clone()
            } else {
                entry.merged_dir.join(&clean)
            };
            match pack_mock_dir_to_targz(&target, &source_dir) {
                Ok((tar_b64, file_count, total_bytes)) => AetherRpcResponse::DownloadTar {
                    tar_b64,
                    file_count,
                    total_bytes,
                },
                Err(err) => AetherRpcResponse::Error(err),
            }
        }
        AetherRpcRequest::HttpProxy { req, .. } => AetherRpcResponse::HttpProxy(
            HttpProxyResponse::from_parts(200, BTreeMap::new(), req.url.as_bytes()),
        ),
        AetherRpcRequest::PtySessionStart(_) => {
            AetherRpcResponse::PtySessionStarted { pid: 10_042 }
        }
        AetherRpcRequest::TcpTunnel { .. } => AetherRpcResponse::TcpTunnelReady,
        AetherRpcRequest::RebindSandboxContext { env_overrides, .. } => {
            if !env_overrides.is_empty() {
                for mut sess in entry.sessions.iter_mut() {
                    for (k, v) in &env_overrides {
                        sess.value_mut().insert(k.clone(), v.clone());
                    }
                }
            }
            AetherRpcResponse::SandboxContextRebound
        }
        AetherRpcRequest::FileReadRaw { .. }
        | AetherRpcRequest::FileWriteRaw { .. }
        | AetherRpcRequest::BatchWriteTarRaw { .. }
        | AetherRpcRequest::DownloadTarRaw { .. } => AetherRpcResponse::Error(ApiError::internal(
            "binary trailer RPC must be dispatched via serve_mock_aether_stream",
        )),
        AetherRpcRequest::Shutdown => AetherRpcResponse::ShutdownAck,
    }
}
