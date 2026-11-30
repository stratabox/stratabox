//! Wire DTOs, frame envelopes, and error types for the multiplexed Aether RPC protocol.

use crate::constants::MAX_RPC_FRAME_BYTES;
use crate::error::ApiError;
use crate::models::{
    default_true, BatchFileWriteRequest, BatchFileWriteResponse, CloseSessionResponse, ExecRequest,
    ExecResponse, FileDeleteRequest, FileDeleteResponse, FileListRequest, FileListResponse,
    FileReadRequest, FileReadResponse, FileStatRequest, FileStatResponse, FileWriteRequest,
    FileWriteResponse, HttpProxyRequest, HttpProxyResponse, ListModifiedFilesResponse,
    PtySessionStartRequest, StreamInputRequest, StreamInputResponse, StreamKillRequest,
    StreamKillResponse, StreamPollRequest, StreamPollResponse, StreamStartRequest,
    StreamStartResponse,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Initial allocation cap (64 KiB) when reading length-prefixed frames so spoofed multi-megabyte
/// headers cannot trigger pre-read memory exhaustion before payload bytes actually arrive.
pub(super) const INITIAL_FRAME_ALLOC_CAP: usize = 64 * 1024;

/// Sentinel value in `[json_len: u32][bin_len: u32]` indicating that the JSON header is followed
/// by a sequence of `[chunk_len: u32 BE][chunk_bytes]` binary continuation chunks terminated by
/// `0u32` (enabling `O(1)`-RAM streaming for payloads `> 64 MiB`, `> 4 GiB`, or unknown length).
pub const BIN_LEN_CHUNKED: u32 = u32::MAX;

/// High-bit marker on a chunk length word indicating the peer aborted a chunked binary stream
/// mid-transfer with an error message of length `(word & !CHUNK_ABORT_BIT)`.
pub(super) const CHUNK_ABORT_BIT: u32 = 0x8000_0000;
pub(super) const MAX_ABORT_MESSAGE_BYTES: usize = 64 * 1024;

pub(super) fn encode_header(json_len: usize, bin_len: u32) -> Result<[u8; 8], RpcFrameError> {
    if json_len > MAX_RPC_FRAME_BYTES {
        return Err(RpcFrameError::FrameTooLarge(json_len));
    }
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&(json_len as u32).to_be_bytes());
    hdr[4..8].copy_from_slice(&bin_len.to_be_bytes());
    Ok(hdr)
}

#[derive(Debug, Error)]
pub enum RpcFrameError {
    #[error("I/O error on RPC stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("unexpected EOF mid-frame on RPC stream")]
    UnexpectedEof,
    #[error("RPC frame size {0} exceeds MAX_RPC_FRAME_BYTES ({MAX_RPC_FRAME_BYTES})")]
    FrameTooLarge(usize),
    #[error("JSON serialization error on RPC frame: {0}")]
    Json(#[from] serde_json::Error),
    #[error("binary RPC stream aborted by peer: {0}")]
    StreamAborted(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum FileOpRequest {
    Read(FileReadRequest),
    Write(FileWriteRequest),
    BatchWrite(BatchFileWriteRequest),
    List(FileListRequest),
    Stat(FileStatRequest),
    Delete(FileDeleteRequest),
    ListModified { upper_dir: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum FileOpResponse {
    Read(FileReadResponse),
    Write(FileWriteResponse),
    BatchWrite(BatchFileWriteResponse),
    List(FileListResponse),
    Stat(FileStatResponse),
    Delete(FileDeleteResponse),
    ModifiedFiles(ListModifiedFilesResponse),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum AetherRpcRequest {
    Ping,
    Exec(ExecRequest),
    StreamStart(StreamStartRequest),
    StreamInput(StreamInputRequest),
    StreamPoll(StreamPollRequest),
    StreamKill(StreamKillRequest),
    CloseSession {
        session_id: String,
    },
    FileOp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        req: FileOpRequest,
    },
    FileReadRaw {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    FileWriteRaw {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default = "default_true")]
        create_dirs: bool,
        #[serde(default)]
        append: bool,
    },
    BatchWriteTarRaw {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dest_dir: Option<String>,
    },
    DownloadTar {
        source_dir: String,
    },
    DownloadTarRaw {
        source_dir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_uncompressed_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_compressed_bytes: Option<usize>,
    },
    HttpProxy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        req: HttpProxyRequest,
    },
    PtySessionStart(PtySessionStartRequest),
    TcpTunnel {
        port: u16,
    },
    RebindSandboxContext {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guest_ipv4_cidr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway_ipv4: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolv_conf: Option<String>,
        #[serde(default)]
        env_overrides: BTreeMap<String, String>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", content = "payload", rename_all = "snake_case")]
pub enum AetherRpcResponse {
    Pong {
        pid: u32,
        active_sessions: usize,
    },
    Exec(ExecResponse),
    StreamStart(StreamStartResponse),
    StreamInput(StreamInputResponse),
    StreamPoll(StreamPollResponse),
    StreamKill(StreamKillResponse),
    CloseSession(CloseSessionResponse),
    FileOp(FileOpResponse),
    FileReadRaw {
        path: String,
        size_bytes: u64,
        #[serde(default)]
        truncated: bool,
    },
    DownloadTar {
        tar_b64: String,
        file_count: u64,
        total_bytes: u64,
    },
    DownloadTarRaw {
        file_count: u64,
        total_bytes: u64,
    },
    HttpProxy(HttpProxyResponse),
    PtySessionStarted {
        pid: u32,
    },
    TcpTunnelReady,
    SandboxContextRebound,
    ShutdownAck,
    Error(ApiError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequestFrame {
    pub request_id: u64,
    pub request: AetherRpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponseFrame {
    pub request_id: u64,
    pub response: AetherRpcResponse,
}
