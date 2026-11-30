//! Interactive streaming I/O and stateful Chronus session close DTOs.

use super::exec_fs::{default_max_stdout_bytes, default_session_id};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn default_sigkill() -> i32 {
    9
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamChannel {
    Stdin,
    Stdout,
    Stderr,
    Exit,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamFrame {
    pub seq: u64,
    pub channel: StreamChannel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub eof: bool,
}

impl StreamFrame {
    pub fn stdout(seq: u64, bytes: &[u8]) -> Self {
        Self {
            seq,
            channel: StreamChannel::Stdout,
            data_b64: Some(B64.encode(bytes)),
            exit_code: None,
            eof: false,
        }
    }

    pub fn stderr(seq: u64, bytes: &[u8]) -> Self {
        Self {
            seq,
            channel: StreamChannel::Stderr,
            data_b64: Some(B64.encode(bytes)),
            exit_code: None,
            eof: false,
        }
    }

    pub fn exit(seq: u64, exit_code: i32) -> Self {
        Self {
            seq,
            channel: StreamChannel::Exit,
            data_b64: None,
            exit_code: Some(exit_code),
            eof: true,
        }
    }

    pub fn decode_data(&self) -> Result<Option<Vec<u8>>, base64::DecodeError> {
        self.data_b64.as_ref().map(|b| B64.decode(b)).transpose()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamStartRequest {
    #[serde(default = "default_session_id")]
    pub session_id: String,
    pub cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub pty: bool,
    #[serde(default = "default_max_stdout_bytes")]
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamStartResponse {
    pub stream_id: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInputRequest {
    pub stream_id: String,
    pub data_b64: String,
    #[serde(default)]
    pub eof: bool,
}

impl StreamInputRequest {
    pub fn from_bytes(stream_id: impl Into<String>, bytes: &[u8], eof: bool) -> Self {
        Self {
            stream_id: stream_id.into(),
            data_b64: B64.encode(bytes),
            eof,
        }
    }

    pub fn decode_bytes(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.data_b64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInputResponse {
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamPollRequest {
    pub stream_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamPollResponse {
    pub stream_id: String,
    pub frames: Vec<StreamFrame>,
    pub done: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamKillRequest {
    pub stream_id: String,
    #[serde(default = "default_sigkill")]
    pub signal: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamKillResponse {
    pub stream_id: String,
    pub killed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseSessionResponse {
    pub session_id: String,
    pub closed: bool,
    #[serde(default)]
    pub killed_processes: usize,
}

pub const DEFAULT_PTY_COLS: u16 = 80;
pub const DEFAULT_PTY_ROWS: u16 = 24;

fn default_pty_cols() -> u16 {
    DEFAULT_PTY_COLS
}

fn default_pty_rows() -> u16 {
    DEFAULT_PTY_ROWS
}

/// Query-string parameters for `GET /v1/sandboxes/{id}/pty` and `GET /v1/edge/sandboxes/{id}/pty`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyStreamQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional URL-safe Base64-encoded JSON map (`BTreeMap<String, String>`) of per-PTY env vars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_b64: Option<String>,
}

impl PtyStreamQuery {
    pub fn encode_env_b64(env: &BTreeMap<String, String>) -> Option<String> {
        if env.is_empty() {
            return None;
        }
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        serde_json::to_vec(env)
            .ok()
            .map(|raw| URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn decode_env_b64(raw: &str) -> Result<BTreeMap<String, String>, String> {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
        use base64::Engine as _;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(BTreeMap::new());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| STANDARD.decode(trimmed))
            .map_err(|e| format!("invalid base64 in env_b64: {e}"))?;
        serde_json::from_slice(&decoded).map_err(|e| format!("invalid JSON map in env_b64: {e}"))
    }

    pub fn into_start_request(self) -> PtySessionStartRequest {
        let env = self
            .env_b64
            .as_deref()
            .and_then(|raw| Self::decode_env_b64(raw).ok())
            .unwrap_or_default();
        PtySessionStartRequest {
            cmd: self.cmd.filter(|c| !c.is_empty()),
            cols: self.cols.unwrap_or(DEFAULT_PTY_COLS).max(1),
            rows: self.rows.unwrap_or(DEFAULT_PTY_ROWS).max(1),
            cwd: self.cwd.filter(|c| !c.is_empty()),
            pty: self.pty.unwrap_or(true),
            user: self.user.filter(|u| !u.is_empty()),
            env,
        }
    }
}

/// Dedicated `Edge -> Aether` RPC payload starting an interactive PTY (or pipe) session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySessionStartRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmd: Option<String>,
    #[serde(default = "default_pty_cols")]
    pub cols: u16,
    #[serde(default = "default_pty_rows")]
    pub rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default = "super::default_true")]
    pub pty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl Default for PtySessionStartRequest {
    fn default() -> Self {
        Self {
            cmd: None,
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
            cwd: None,
            pty: true,
            user: None,
            env: BTreeMap::new(),
        }
    }
}

/// Client-to-server JSON control text frames sent over the `/pty` WebSocket channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PtyWsClientControl {
    Resize {
        cols: u16,
        rows: u16,
    },
    Signal {
        signal: i32,
    },
    #[serde(alias = "stdin_eof")]
    Eof,
}

/// Server-to-client JSON control text frames emitted over the `/pty` WebSocket channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PtyWsServerControl {
    Exit { exit_code: i32 },
    Error { message: String },
}

/// Bidirectional multiplexed frame exchanged over a dedicated `Edge <-> Aether` PTY stream
/// after `AetherRpcResponse::PtySessionStarted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum PtyFrame {
    Data(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Signal(i32),
    Exit(i32),
    Eof,
}
