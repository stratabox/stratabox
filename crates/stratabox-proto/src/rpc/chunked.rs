//! Multi-chunk `BIN_LEN_CHUNKED` (`u32::MAX`) binary trailer streaming, draining, and `O(1)`-RAM
//! splicing helpers for payloads `> 64 MiB` and `> 4 GiB`.

use super::framing::{read_rpc_request_header, read_rpc_response_header};
use super::types::{
    encode_header, AetherRpcRequest, AetherRpcResponse, RpcFrameError, RpcRequestFrame,
    RpcResponseFrame, BIN_LEN_CHUNKED, CHUNK_ABORT_BIT, INITIAL_FRAME_ALLOC_CAP,
    MAX_ABORT_MESSAGE_BYTES,
};
use crate::constants::{BINARY_STREAM_CHUNK_BYTES, MAX_RPC_FRAME_BYTES};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Write an `[json_len: u32][BIN_LEN_CHUNKED: u32]` header + JSON metadata to begin a multi-chunk
/// binary trailer stream (`write_binary_chunk` ... `finish_binary_chunks`).
pub async fn write_frame_chunked_header<W, T>(writer: &mut W, msg: &T) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    let hdr = encode_header(payload.len(), BIN_LEN_CHUNKED)?;
    writer.write_all(&hdr).await?;
    writer.write_all(&payload).await?;
    Ok(())
}

/// Write one non-empty binary continuation chunk (`[chunk_len: u32 BE][bytes]`) into an active
/// `BIN_LEN_CHUNKED` stream, automatically slicing inputs larger than `MAX_RPC_FRAME_BYTES`.
pub async fn write_binary_chunk<W>(writer: &mut W, data: &[u8]) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    if data.is_empty() {
        return Ok(());
    }
    for sub in data.chunks(MAX_RPC_FRAME_BYTES) {
        let len_bytes = (sub.len() as u32).to_be_bytes();
        writer.write_all(&len_bytes).await?;
        writer.write_all(sub).await?;
    }
    Ok(())
}

/// Terminate a `BIN_LEN_CHUNKED` binary stream cleanly (`[0u32 BE]`) and flush `writer`.
pub async fn finish_binary_chunks<W>(writer: &mut W) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    writer.write_all(&0u32.to_be_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Signal mid-stream abort on an active `BIN_LEN_CHUNKED` binary stream so the receiving peer
/// surfaces `RpcFrameError::StreamAborted` instead of committing a truncated file/stream.
pub async fn abort_binary_chunks<W>(writer: &mut W, reason: &str) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let raw = reason.as_bytes();
    let capped = &raw[..raw.len().min(MAX_ABORT_MESSAGE_BYTES)];
    let word = CHUNK_ABORT_BIT | (capped.len() as u32);
    writer.write_all(&word.to_be_bytes()).await?;
    if !capped.is_empty() {
        writer.write_all(capped).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Stream all bytes from `src` into an active `BIN_LEN_CHUNKED` writer in 64 KiB chunks (`O(1)` RAM).
pub async fn write_binary_chunks_from_reader<W, R>(
    writer: &mut W,
    src: &mut R,
) -> Result<u64, RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
    R: AsyncRead + Unpin + ?Sized,
{
    let mut buf = vec![0u8; BINARY_STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        write_binary_chunk(writer, &buf[..n]).await?;
        total = total.saturating_add(n as u64);
    }
    finish_binary_chunks(writer).await?;
    Ok(total)
}

/// Read the next binary continuation chunk from a `BIN_LEN_CHUNKED` stream.
///
/// Returns `Ok(None)` when the terminating `0u32` chunk is reached.
pub async fn read_next_binary_chunk<R>(reader: &mut R) -> Result<Option<Vec<u8>>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
            _ => RpcFrameError::Io(e),
        })?;

    let word = u32::from_be_bytes(len_buf);
    if word == 0 {
        return Ok(None);
    }
    if (word & CHUNK_ABORT_BIT) != 0 {
        let msg_len = (word & !CHUNK_ABORT_BIT) as usize;
        if msg_len > MAX_ABORT_MESSAGE_BYTES {
            return Err(RpcFrameError::FrameTooLarge(msg_len));
        }
        let mut msg_bytes = Vec::with_capacity(msg_len.min(4096));
        let got = reader
            .take(msg_len as u64)
            .read_to_end(&mut msg_bytes)
            .await?;
        if got < msg_len {
            return Err(RpcFrameError::UnexpectedEof);
        }
        let msg = String::from_utf8_lossy(&msg_bytes).into_owned();
        return Err(RpcFrameError::StreamAborted(msg));
    }

    let chunk_len = word as usize;
    if chunk_len > MAX_RPC_FRAME_BYTES {
        return Err(RpcFrameError::FrameTooLarge(chunk_len));
    }
    let mut chunk = Vec::with_capacity(chunk_len.min(INITIAL_FRAME_ALLOC_CAP));
    let got = reader
        .take(chunk_len as u64)
        .read_to_end(&mut chunk)
        .await?;
    if got < chunk_len {
        return Err(RpcFrameError::UnexpectedEof);
    }
    Ok(Some(chunk))
}

/// Drain and discard any unread binary trailer (`0`, fixed `bin_len`, or `BIN_LEN_CHUNKED`)
/// using an 8 KiB stack buffer (`O(1)` stack memory, zero heap allocation).
pub async fn drain_binary_payload<R>(reader: &mut R, bin_len: u32) -> Result<(), RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if bin_len == 0 {
        return Ok(());
    }
    let mut scratch = [0u8; 8192];
    if bin_len == BIN_LEN_CHUNKED {
        loop {
            let mut len_buf = [0u8; 4];
            reader
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
                    _ => RpcFrameError::Io(e),
                })?;
            let word = u32::from_be_bytes(len_buf);
            if word == 0 {
                return Ok(());
            }
            let is_abort = (word & CHUNK_ABORT_BIT) != 0;
            let mut rem = (word & !CHUNK_ABORT_BIT) as usize;
            if rem > MAX_RPC_FRAME_BYTES {
                return Err(RpcFrameError::FrameTooLarge(rem));
            }
            while rem > 0 {
                let step = rem.min(scratch.len());
                let n = reader.read(&mut scratch[..step]).await?;
                if n == 0 {
                    return Err(RpcFrameError::UnexpectedEof);
                }
                rem -= n;
            }
            if is_abort {
                return Err(RpcFrameError::StreamAborted(
                    "peer aborted chunked binary payload".to_string(),
                ));
            }
        }
    } else {
        let mut rem = bin_len as u64;
        while rem > 0 {
            let step = (rem.min(scratch.len() as u64)) as usize;
            let n = reader.read(&mut scratch[..step]).await?;
            if n == 0 {
                return Err(RpcFrameError::UnexpectedEof);
            }
            rem -= n as u64;
        }
        Ok(())
    }
}

/// Stream a binary trailer (`0`, fixed `bin_len`, or `BIN_LEN_CHUNKED` of arbitrary multi-GiB size)
/// from `reader` directly into `dst` in 64 KiB chunks (`O(1)` memory).
pub async fn copy_binary_payload<R, W>(
    reader: &mut R,
    bin_len: u32,
    dst: &mut W,
) -> Result<u64, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    if bin_len == 0 {
        return Ok(0);
    }
    if bin_len == BIN_LEN_CHUNKED {
        let mut total = 0u64;
        let mut buf = vec![0u8; BINARY_STREAM_CHUNK_BYTES];
        loop {
            let mut len_buf = [0u8; 4];
            reader
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::UnexpectedEof => RpcFrameError::UnexpectedEof,
                    _ => RpcFrameError::Io(e),
                })?;
            let word = u32::from_be_bytes(len_buf);
            if word == 0 {
                break;
            }
            if (word & CHUNK_ABORT_BIT) != 0 {
                let msg_len = (word & !CHUNK_ABORT_BIT) as usize;
                if msg_len > MAX_ABORT_MESSAGE_BYTES {
                    return Err(RpcFrameError::FrameTooLarge(msg_len));
                }
                let mut msg_bytes = Vec::with_capacity(msg_len.min(4096));
                let got = reader
                    .take(msg_len as u64)
                    .read_to_end(&mut msg_bytes)
                    .await?;
                if got < msg_len {
                    return Err(RpcFrameError::UnexpectedEof);
                }
                return Err(RpcFrameError::StreamAborted(
                    String::from_utf8_lossy(&msg_bytes).into_owned(),
                ));
            }
            let chunk_len = word as usize;
            if chunk_len > MAX_RPC_FRAME_BYTES {
                return Err(RpcFrameError::FrameTooLarge(chunk_len));
            }
            let mut rem = chunk_len;
            while rem > 0 {
                let step = rem.min(buf.len());
                let n = reader.read(&mut buf[..step]).await?;
                if n == 0 {
                    return Err(RpcFrameError::UnexpectedEof);
                }
                dst.write_all(&buf[..n]).await?;
                rem -= n;
                total = total.saturating_add(n as u64);
            }
        }
        Ok(total)
    } else {
        let mut buf = vec![0u8; BINARY_STREAM_CHUNK_BYTES];
        let mut rem = bin_len as u64;
        let mut total = 0u64;
        while rem > 0 {
            let step = (rem.min(buf.len() as u64)) as usize;
            let n = reader.read(&mut buf[..step]).await?;
            if n == 0 {
                return Err(RpcFrameError::UnexpectedEof);
            }
            dst.write_all(&buf[..n]).await?;
            rem -= n as u64;
            total = total.saturating_add(n as u64);
        }
        Ok(total)
    }
}

/// Read a bounded binary trailer into a `Vec<u8>` (enforcing `max_bytes` before/during read so
/// spoofed headers cannot pre-allocate memory).
pub async fn read_binary_payload_to_vec<R>(
    reader: &mut R,
    bin_len: u32,
    max_bytes: usize,
) -> Result<Vec<u8>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if bin_len == 0 {
        return Ok(Vec::new());
    }
    if bin_len == BIN_LEN_CHUNKED {
        let mut out = Vec::new();
        while let Some(chunk) = read_next_binary_chunk(reader).await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(RpcFrameError::FrameTooLarge(
                    out.len().saturating_add(chunk.len()),
                ));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    } else {
        let len = bin_len as usize;
        if len > max_bytes {
            return Err(RpcFrameError::FrameTooLarge(len));
        }
        let mut out = Vec::with_capacity(len.min(INITIAL_FRAME_ALLOC_CAP));
        let got = reader.take(len as u64).read_to_end(&mut out).await?;
        if got < len {
            return Err(RpcFrameError::UnexpectedEof);
        }
        Ok(out)
    }
}

/// Begin a `BIN_LEN_CHUNKED` streaming `AetherRpcRequest` frame (follow with `write_binary_chunk`
/// and `finish_binary_chunks` / `abort_binary_chunks`).
pub async fn write_rpc_request_chunked_header<W>(
    writer: &mut W,
    request_id: u64,
    request: AetherRpcRequest,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame_chunked_header(
        writer,
        &RpcRequestFrame {
            request_id,
            request,
        },
    )
    .await
}

/// Begin a `BIN_LEN_CHUNKED` streaming `AetherRpcResponse` frame (follow with `write_binary_chunk`
/// and `finish_binary_chunks` / `abort_binary_chunks`).
pub async fn write_rpc_response_chunked_header<W>(
    writer: &mut W,
    request_id: u64,
    response: AetherRpcResponse,
) -> Result<(), RpcFrameError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    write_frame_chunked_header(
        writer,
        &RpcResponseFrame {
            request_id,
            response,
        },
    )
    .await
}

/// Read an `RpcRequestFrame` together with a bounded binary trailer (`<= MAX_RPC_FRAME_BYTES`).
pub async fn read_rpc_request_with_binary<R>(
    reader: &mut R,
) -> Result<Option<(RpcRequestFrame, Vec<u8>)>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let Some((frame, bin_len)) = read_rpc_request_header(reader).await? else {
        return Ok(None);
    };
    let bin = read_binary_payload_to_vec(reader, bin_len, MAX_RPC_FRAME_BYTES).await?;
    Ok(Some((frame, bin)))
}

/// Read an `RpcResponseFrame` together with a bounded binary trailer (`<= max_bytes`).
pub async fn read_rpc_response_with_binary<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(RpcResponseFrame, Vec<u8>)>, RpcFrameError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let Some((frame, bin_len)) = read_rpc_response_header(reader).await? else {
        return Ok(None);
    };
    let bin = read_binary_payload_to_vec(reader, bin_len, max_bytes).await?;
    Ok(Some((frame, bin)))
}
