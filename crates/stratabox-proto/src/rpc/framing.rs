//! 8-byte `[json_len: u32][bin_len: u32]` RPC request/response framing and compact binary
//! `PtyFrame` codec.

use super::chunked::{drain_binary_payload, finish_binary_chunks, write_binary_chunk};
use super::types::{
    encode_header, AetherRpcRequest, AetherRpcResponse, RpcFrameError, RpcRequestFrame,
    RpcResponseFrame, BIN_LEN_CHUNKED, INITIAL_FRAME_ALLOC_CAP,
};
use crate::constants::{BINARY_STREAM_CHUNK_BYTES, MAX_RPC_FRAME_BYTES};
use crate::models::PtyFrame;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Write an `[json_len: u32][bin_len = 0: u32]` JSON frame to `writer`.
pub async fn write_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    let hdr = encode_header(payload.len(), 0)?;
    writer.write_all(&hdr).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Write an `[json_len: u32][bin_len: u32]` JSON frame plus raw `binary` trailer bytes to `writer`.
///
/// Automatically switches to `BIN_LEN_CHUNKED` 64 KiB continuation chunks if `binary.len() >= u32::MAX as usize`.
pub async fn write_frame_with_binary<W, T>(
    writer: &mut W,
    msg: &T,
    binary: &[u8],
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if binary.len() < (BIN_LEN_CHUNKED as usize) {
        let hdr = encode_header(payload.len(), binary.len() as u32)?;
        writer.write_all(&hdr).await?;
        writer.write_all(&payload).await?;
        if !binary.is_empty() {
            writer.write_all(binary).await?;
        }
        writer.flush().await?;
    } else {
        let hdr = encode_header(payload.len(), BIN_LEN_CHUNKED)?;
        writer.write_all(&hdr).await?;
        writer.write_all(&payload).await?;
        for chunk in binary.chunks(BINARY_STREAM_CHUNK_BYTES) {
            write_binary_chunk(writer, chunk).await?;
        }
        finish_binary_chunks(writer).await?;
    }
    Ok(())
}

/// Read an 8-byte `[json_len: u32][bin_len: u32]` frame header + JSON metadata from `reader`,
/// leaving the `bin_len` binary trailer unread on `reader` so callers can stream `reader.take(bin_len)`
/// or `read_next_binary_chunk(reader)` with `O(1)` memory.
///
/// Returns `Ok(None)` on clean EOF before the first header byte.
pub async fn read_frame_header<R, T>(reader: &mut R) -> Result<Option<(T, u32)>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
    T: DeserializeOwned,
{
    let mut hdr = [0u8; 8];
    let first = reader.read(&mut hdr[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut hdr[1..])
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
            _ => RpcFrameError::Io(e),
        })?;

    let json_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let bin_len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);

    if json_len > MAX_RPC_FRAME_BYTES {
        return Err(RpcFrameError::FrameTooLarge(json_len));
    }

    let mut payload = Vec::with_capacity(json_len.min(INITIAL_FRAME_ALLOC_CAP));
    let got = reader.take(json_len as u64).read_to_end(&mut payload).await?;
    if got < json_len {
        return Err(RpcFrameError::UnexpectedEof);
    }

    let decoded = serde_json::from_slice(&payload)?;
    Ok(Some((decoded, bin_len)))
}

/// Read an `[json_len: u32][bin_len: u32]` JSON frame from `reader` (draining any unexpected trailer).
///
/// Returns `Ok(None)` on clean EOF before the first header byte.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
    T: DeserializeOwned,
{
    let Some((decoded, bin_len)) = read_frame_header(reader).await? else {
        return Ok(None);
    };
    if bin_len != 0 {
        drain_binary_payload(reader, bin_len).await?;
    }
    Ok(Some(decoded))
}

/// Canonical helper for sending a multiplexed `AetherRpcRequest` frame (`bin_len = 0`).
pub async fn write_rpc_request<W>(
    writer: &mut W,
    request_id: u64,
    request: AetherRpcRequest,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame(
        writer,
        &RpcRequestFrame {
            request_id,
            request,
        },
    )
    .await
}

/// Send a multiplexed `AetherRpcRequest` frame accompanied by raw `binary` trailer bytes.
pub async fn write_rpc_request_with_binary<W>(
    writer: &mut W,
    request_id: u64,
    request: AetherRpcRequest,
    binary: &[u8],
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame_with_binary(
        writer,
        &RpcRequestFrame {
            request_id,
            request,
        },
        binary,
    )
    .await
}

/// Canonical helper for reading a multiplexed `RpcRequestFrame` (`bin_len == 0`).
pub async fn read_rpc_request<R>(reader: &mut R) -> Result<Option<RpcRequestFrame>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    read_frame(reader).await
}

/// Read an `RpcRequestFrame` header and its raw `bin_len` (`0`, byte count, or `BIN_LEN_CHUNKED`),
/// allowing the caller to stream `reader.take(bin_len as u64)` or `copy_binary_payload` directly
/// without allocating a giant `Vec<u8>`.
pub async fn read_rpc_request_header<R>(
    reader: &mut R,
) -> Result<Option<(RpcRequestFrame, u32)>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    read_frame_header(reader).await
}

/// Canonical helper for sending a multiplexed `AetherRpcResponse` frame (`bin_len = 0`).
pub async fn write_rpc_response<W>(
    writer: &mut W,
    request_id: u64,
    response: AetherRpcResponse,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame(
        writer,
        &RpcResponseFrame {
            request_id,
            response,
        },
    )
    .await
}

/// Send a multiplexed `AetherRpcResponse` frame accompanied by raw `binary` trailer bytes.
pub async fn write_rpc_response_with_binary<W>(
    writer: &mut W,
    request_id: u64,
    response: AetherRpcResponse,
    binary: &[u8],
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame_with_binary(
        writer,
        &RpcResponseFrame {
            request_id,
            response,
        },
        binary,
    )
    .await
}

/// Canonical helper for reading a multiplexed `RpcResponseFrame` (`bin_len == 0`).
pub async fn read_rpc_response<R>(reader: &mut R) -> Result<Option<RpcResponseFrame>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    read_frame(reader).await
}

/// Read an `RpcResponseFrame` header and its raw `bin_len` (`0`, byte count, or `BIN_LEN_CHUNKED`),
/// allowing the caller to stream `reader.take(bin_len as u64)` or `copy_binary_payload` directly.
pub async fn read_rpc_response_header<R>(
    reader: &mut R,
) -> Result<Option<(RpcResponseFrame, u32)>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    read_frame_header(reader).await
}

const PTY_TAG_DATA: u8 = 0x01;
const PTY_TAG_RESIZE: u8 = 0x02;
const PTY_TAG_SIGNAL: u8 = 0x03;
const PTY_TAG_EXIT: u8 = 0x04;
const PTY_TAG_EOF: u8 = 0x05;

/// Write a compact binary `PtyFrame` (`[tag: u8][len: u32 BE][payload]`) on a dedicated PTY stream.
pub async fn write_pty_frame<W>(writer: &mut W, frame: &PtyFrame) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    match frame {
        PtyFrame::Data(bytes) => {
            if bytes.len() > MAX_RPC_FRAME_BYTES {
                return Err(RpcFrameError::FrameTooLarge(bytes.len()));
            }
            let mut hdr = [0u8; 5];
            hdr[0] = PTY_TAG_DATA;
            hdr[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
            writer.write_all(&hdr).await?;
            writer.write_all(bytes).await?;
        }
        PtyFrame::Resize { cols, rows } => {
            let mut buf = [0u8; 9];
            buf[0] = PTY_TAG_RESIZE;
            buf[1..5].copy_from_slice(&4u32.to_be_bytes());
            buf[5..7].copy_from_slice(&cols.to_be_bytes());
            buf[7..9].copy_from_slice(&rows.to_be_bytes());
            writer.write_all(&buf).await?;
        }
        PtyFrame::Signal(sig) => {
            let mut buf = [0u8; 9];
            buf[0] = PTY_TAG_SIGNAL;
            buf[1..5].copy_from_slice(&4u32.to_be_bytes());
            buf[5..9].copy_from_slice(&sig.to_be_bytes());
            writer.write_all(&buf).await?;
        }
        PtyFrame::Exit(code) => {
            let mut buf = [0u8; 9];
            buf[0] = PTY_TAG_EXIT;
            buf[1..5].copy_from_slice(&4u32.to_be_bytes());
            buf[5..9].copy_from_slice(&code.to_be_bytes());
            writer.write_all(&buf).await?;
        }
        PtyFrame::Eof => {
            let buf = [PTY_TAG_EOF, 0, 0, 0, 0];
            writer.write_all(&buf).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

/// Read a compact binary `PtyFrame` from a dedicated PTY stream.
///
/// Returns `Ok(None)` on clean EOF before the tag byte.
pub async fn read_pty_frame<R>(reader: &mut R) -> Result<Option<PtyFrame>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut hdr = [0u8; 5];
    let first = reader.read(&mut hdr[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut hdr[1..])
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
            _ => RpcFrameError::Io(e),
        })?;

    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_RPC_FRAME_BYTES {
        return Err(RpcFrameError::FrameTooLarge(len));
    }

    match tag {
        PTY_TAG_DATA => {
            let mut data = Vec::with_capacity(len.min(INITIAL_FRAME_ALLOC_CAP));
            let got = reader.take(len as u64).read_to_end(&mut data).await?;
            if got < len {
                return Err(RpcFrameError::UnexpectedEof);
            }
            Ok(Some(PtyFrame::Data(data)))
        }
        PTY_TAG_RESIZE => {
            if len != 4 {
                return Err(RpcFrameError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid PtyFrame::Resize payload length {len}"),
                )));
            }
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await.map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
                _ => RpcFrameError::Io(e),
            })?;
            Ok(Some(PtyFrame::Resize {
                cols: u16::from_be_bytes([b[0], b[1]]),
                rows: u16::from_be_bytes([b[2], b[3]]),
            }))
        }
        PTY_TAG_SIGNAL => {
            if len != 4 {
                return Err(RpcFrameError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid PtyFrame::Signal payload length {len}"),
                )));
            }
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await.map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
                _ => RpcFrameError::Io(e),
            })?;
            Ok(Some(PtyFrame::Signal(i32::from_be_bytes(b))))
        }
        PTY_TAG_EXIT => {
            if len != 4 {
                return Err(RpcFrameError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid PtyFrame::Exit payload length {len}"),
                )));
            }
            let mut b = [0u8; 4];
            reader.read_exact(&mut b).await.map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
                _ => RpcFrameError::Io(e),
            })?;
            Ok(Some(PtyFrame::Exit(i32::from_be_bytes(b))))
        }
        PTY_TAG_EOF => {
            if len != 0 {
                let mut skip = Vec::with_capacity(len.min(INITIAL_FRAME_ALLOC_CAP));
                let _ = reader.take(len as u64).read_to_end(&mut skip).await?;
            }
            Ok(Some(PtyFrame::Eof))
        }
        other => Err(RpcFrameError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown PtyFrame tag 0x{other:02x}"),
        ))),
    }
}
