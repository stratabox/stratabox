//! Multiplexed `Aether` stream connection loop, raw binary trailer handlers, and guest `TcpTunnel`.

use crate::aether::AetherServer;
use crate::chronus::pty::serve_pty_session;
use crate::fs_ops::{
    file_batch_write_tar_raw, file_write_raw_stream, stream_download_tar_raw, stream_file_read_raw,
};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use stratabox_proto::{
    drain_binary_payload, read_rpc_request_header, write_rpc_response, AetherRpcRequest,
    AetherRpcResponse, ApiError, FileOpResponse,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

impl AetherServer {
    /// Serve a single accepted client connection (`edge <-> aether`) until EOF or `Shutdown`.
    pub async fn serve_connection<S>(self: &Arc<Self>, stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(AsyncMutex::new(writer));
        let conn_closed = CancellationToken::new();

        loop {
            let maybe_frame = tokio::select! {
                _ = self.shutdown_token.cancelled() => break,
                res = read_rpc_request_header(&mut reader) => res,
            };

            let (frame, bin_len) = match maybe_frame {
                Ok(Some(pair)) => pair,
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!(error = %e, "aether client stream closed with frame error");
                    break;
                }
            };

            match frame.request {
                AetherRpcRequest::PtySessionStart(pty_req) => {
                    if drain_binary_payload(&mut reader, bin_len).await.is_err() {
                        break;
                    }
                    let env_overrides = self.env_overrides.read().clone();
                    let mut w = writer.lock().await;
                    serve_pty_session(
                        pty_req,
                        frame.request_id,
                        reader,
                        &mut *w,
                        self.config.default_cwd.as_deref(),
                        self.config.init_user.as_deref(),
                        &env_overrides,
                        &self.child_tracker,
                        &self.pty_pgids,
                        &self.shutdown_token,
                    )
                    .await;
                    break;
                }
                AetherRpcRequest::TcpTunnel { port } => {
                    if drain_binary_payload(&mut reader, bin_len).await.is_err() {
                        break;
                    }
                    let mut w = writer.lock().await;
                    serve_tcp_tunnel(
                        &mut reader,
                        &mut *w,
                        frame.request_id,
                        port,
                        &self.shutdown_token,
                    )
                    .await;
                    break;
                }
                AetherRpcRequest::FileWriteRaw {
                    path,
                    mode,
                    create_dirs,
                    append,
                    ..
                } => {
                    let base_cwd = self.effective_fs_base_cwd();
                    let resp = match file_write_raw_stream(
                        path,
                        mode,
                        create_dirs,
                        append,
                        &base_cwd,
                        &mut reader,
                        bin_len,
                    )
                    .await
                    {
                        Ok(w_resp) => AetherRpcResponse::FileOp(FileOpResponse::Write(w_resp)),
                        Err(err) => AetherRpcResponse::Error(err),
                    };
                    let mut w = writer.lock().await;
                    if write_rpc_response(&mut *w, frame.request_id, resp)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                AetherRpcRequest::BatchWriteTarRaw { dest_dir, .. } => {
                    let base_cwd = self.effective_fs_base_cwd();
                    let resp = match file_batch_write_tar_raw(
                        dest_dir.as_deref(),
                        &base_cwd,
                        &mut reader,
                        bin_len,
                    )
                    .await
                    {
                        Ok(bw) => AetherRpcResponse::FileOp(FileOpResponse::BatchWrite(bw)),
                        Err(err) => AetherRpcResponse::Error(err),
                    };
                    let mut w = writer.lock().await;
                    if write_rpc_response(&mut *w, frame.request_id, resp)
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
                    if drain_binary_payload(&mut reader, bin_len).await.is_err() {
                        break;
                    }
                    let base_cwd = self.effective_fs_base_cwd();
                    let writer_clone = Arc::clone(&writer);
                    let req_id = frame.request_id;
                    tokio::spawn(async move {
                        let mut w = writer_clone.lock().await;
                        let _ = stream_file_read_raw(
                            path, offset, max_bytes, &base_cwd, req_id, &mut *w,
                        )
                        .await;
                    });
                }
                AetherRpcRequest::DownloadTarRaw {
                    source_dir,
                    max_uncompressed_bytes,
                    max_compressed_bytes,
                } => {
                    if drain_binary_payload(&mut reader, bin_len).await.is_err() {
                        break;
                    }
                    let base_cwd = self.effective_fs_base_cwd();
                    let writer_clone = Arc::clone(&writer);
                    let req_id = frame.request_id;
                    tokio::spawn(async move {
                        let mut w = writer_clone.lock().await;
                        let _ = stream_download_tar_raw(
                            source_dir,
                            &base_cwd,
                            max_uncompressed_bytes,
                            max_compressed_bytes,
                            req_id,
                            &mut *w,
                        )
                        .await;
                    });
                }
                req => {
                    if drain_binary_payload(&mut reader, bin_len).await.is_err() {
                        break;
                    }
                    let server = Arc::clone(self);
                    let writer_clone = Arc::clone(&writer);
                    let conn_cancel = conn_closed.clone();

                    tokio::spawn(async move {
                        let is_shutdown = matches!(req, AetherRpcRequest::Shutdown);
                        let resp = server.dispatch_rpc_cancellable(req, Some(conn_cancel)).await;
                        {
                            let mut w = writer_clone.lock().await;
                            let _ = write_rpc_response(&mut *w, frame.request_id, resp).await;
                        }
                        if is_shutdown {
                            server.shutdown_token.cancel();
                        }
                    });
                }
            }
        }
        // Client connection dropped: cancel any in-flight `Exec` started on this connection so
        // `chronus` kills `-cmd_pgid` instead of leaving orphaned foreground jobs running.
        conn_closed.cancel();
        Ok(())
    }

    pub(super) fn effective_fs_base_cwd(&self) -> PathBuf {
        self.config
            .default_cwd
            .clone()
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"))
    }
}

async fn serve_tcp_tunnel<R, W>(
    reader: &mut R,
    writer: &mut W,
    request_id: u64,
    port: u16,
    shutdown_token: &CancellationToken,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    if port == 0 {
        let _ = write_rpc_response(
            writer,
            request_id,
            AetherRpcResponse::Error(ApiError::invalid_argument("port must be >= 1")),
        )
        .await;
        return;
    }

    let mut tcp = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::sandbox_failed(format!(
                    "failed connecting to 127.0.0.1:{port} inside sandbox: {err}"
                ))),
            )
            .await;
            return;
        }
        Err(_) => {
            let _ = write_rpc_response(
                writer,
                request_id,
                AetherRpcResponse::Error(ApiError::timeout(format!(
                    "timed out connecting to 127.0.0.1:{port} inside sandbox"
                ))),
            )
            .await;
            return;
        }
    };

    let _ = tcp.set_nodelay(true);
    if write_rpc_response(writer, request_id, AetherRpcResponse::TcpTunnelReady)
        .await
        .is_err()
    {
        return;
    }

    let (mut tcp_r, mut tcp_w) = tcp.split();
    let client_to_target = async {
        let _ = tokio::io::copy(reader, &mut tcp_w).await;
        let _ = tcp_w.shutdown().await;
    };
    let target_to_client = async {
        let _ = tokio::io::copy(&mut tcp_r, writer).await;
        let _ = writer.shutdown().await;
    };

    tokio::select! {
        _ = shutdown_token.cancelled() => {}
        _ = async { tokio::join!(client_to_target, target_to_client) } => {}
    }
}
