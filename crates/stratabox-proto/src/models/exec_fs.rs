//! Shell execution, native in-sandbox filesystem operations, upperdir diff, and HTTP proxy DTOs.

use super::default_true;
use crate::constants::{
    DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_HTTP_PROXY_TIMEOUT_MS, DEFAULT_MAX_STDOUT_BYTES,
    DEFAULT_SESSION_ID,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) fn default_session_id() -> String {
    DEFAULT_SESSION_ID.to_string()
}
pub(crate) fn default_exec_timeout_ms() -> u64 {
    DEFAULT_EXEC_TIMEOUT_MS
}
fn default_http_proxy_timeout_ms() -> u64 {
    DEFAULT_HTTP_PROXY_TIMEOUT_MS
}
pub(crate) fn default_max_stdout_bytes() -> usize {
    DEFAULT_MAX_STDOUT_BYTES
}

/// Shell command execution request (`sandbox.run_shell(...)`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    #[serde(default = "default_session_id")]
    pub session_id: String,
    pub cmd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default = "default_exec_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_stdout_bytes")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub background: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            session_id: DEFAULT_SESSION_ID.to_string(),
            cmd: String::new(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            timeout_ms: DEFAULT_EXEC_TIMEOUT_MS,
            max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
            background: false,
            stdin: None,
            rollout_id: None,
            step_seq: None,
            idempotency_key: None,
        }
    }
}

impl ExecRequest {
    /// Composite command-log replay key `(rollout_id, step_seq, idempotency_key)`.
    pub fn replay_key(&self) -> Option<String> {
        match (&self.rollout_id, self.step_seq, &self.idempotency_key) {
            (Some(r), Some(seq), Some(k)) => Some(format!("{r}:{seq}:{k}")),
            (None, None, Some(k)) => Some(format!("idem:{k}")),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
    #[serde(default)]
    pub replayed_from_log: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_pid: Option<u32>,
    #[serde(default)]
    pub auto_resumed: bool,
    #[serde(default)]
    pub auto_resume_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReadRequest {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReadResponse {
    pub path: String,
    pub content_b64: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub truncated: bool,
}

impl FileReadResponse {
    pub fn from_bytes(path: impl Into<String>, bytes: &[u8], truncated: bool) -> Self {
        Self {
            path: path.into(),
            content_b64: B64.encode(bytes),
            size_bytes: bytes.len() as u64,
            truncated,
        }
    }

    pub fn decode_bytes(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.content_b64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileWriteRequest {
    pub path: String,
    pub content_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default = "default_true")]
    pub create_dirs: bool,
    #[serde(default)]
    pub append: bool,
}

impl FileWriteRequest {
    pub fn from_bytes(path: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            path: path.into(),
            content_b64: B64.encode(bytes),
            mode: None,
            create_dirs: true,
            append: false,
        }
    }

    pub fn decode_bytes(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.content_b64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileWriteResponse {
    pub path: String,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileListRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size_bytes: u64,
    pub mode: u32,
    pub modified_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileListResponse {
    pub path: String,
    pub entries: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStatRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStatResponse {
    pub path: String,
    pub exists: bool,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub size_bytes: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub modified_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDeleteRequest {
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDeleteResponse {
    pub path: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchFileWriteRequest {
    #[serde(default)]
    pub files: Vec<FileWriteRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tar_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_dir: Option<String>,
}

impl BatchFileWriteRequest {
    pub fn decode_tar(&self) -> Result<Option<Vec<u8>>, base64::DecodeError> {
        self.tar_b64.as_ref().map(|b| B64.decode(b)).transpose()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchFileWriteResponse {
    pub files_written: usize,
    pub bytes_written: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadTarRequest {
    pub source_dir: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadTarResponse {
    pub tar_b64: String,
    pub file_count: u64,
    pub total_bytes: u64,
}

impl DownloadTarResponse {
    pub fn from_tar_bytes(tar_bytes: &[u8], file_count: u64, total_bytes: u64) -> Self {
        Self {
            tar_b64: B64.encode(tar_bytes),
            file_count,
            total_bytes,
        }
    }

    pub fn decode_tar(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.tar_b64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    Added,
    Modified,
    Deleted,
    OpaqueDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifiedFileEntry {
    pub path: String,
    pub change: FileChangeKind,
    #[serde(default)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListModifiedFilesResponse {
    pub files: Vec<ModifiedFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_b64: Option<String>,
    #[serde(default = "default_http_proxy_timeout_ms")]
    pub timeout_ms: u64,
}

impl HttpProxyRequest {
    pub fn decode_body(&self) -> Result<Option<Vec<u8>>, base64::DecodeError> {
        self.body_b64.as_ref().map(|b| B64.decode(b)).transpose()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpProxyResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body_b64: String,
}

impl HttpProxyResponse {
    pub fn from_parts(status: u16, headers: BTreeMap<String, String>, body: &[u8]) -> Self {
        Self {
            status,
            headers,
            body_b64: B64.encode(body),
        }
    }

    pub fn decode_body(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.body_b64)
    }
}

/// Query parameters for `GET /v1/sandboxes/{id}/files/raw` (`SANDBOX_FILE_RAW`) and
/// `GET /v1/edge/sandboxes/{id}/files/raw` (`EDGE_SANDBOX_FILE_RAW`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFileReadQuery {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

/// Query parameters for `PUT /v1/sandboxes/{id}/files/raw` (`SANDBOX_FILE_RAW`) and
/// `PUT /v1/edge/sandboxes/{id}/files/raw` (`EDGE_SANDBOX_FILE_RAW`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFileWriteQuery {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    #[serde(default = "default_true", alias = "create_dirs")]
    pub create_parents: bool,
    #[serde(default)]
    pub append: bool,
}

/// Query parameters for `GET /v1/sandboxes/{id}/files/tar_stream` (`SANDBOX_TAR_STREAM`) and
/// `GET /v1/edge/sandboxes/{id}/files/tar_stream` (`EDGE_SANDBOX_TAR_STREAM`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawTarStreamQuery {
    #[serde(alias = "source_dir")]
    pub path: String,
}

/// Capability scope encoded inside a short-lived Direct-Edge HMAC transfer ticket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferTicketScope {
    #[serde(alias = "download")]
    Read,
    #[serde(alias = "upload")]
    Write,
    #[default]
    #[serde(alias = "exec", alias = "all", alias = "rw")]
    ReadWrite,
}

impl TransferTicketScope {
    pub fn allows_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    pub fn allows_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

/// Optional JSON body for `POST /v1/sandboxes/{id}/transfer_ticket` (`SANDBOX_TRANSFER_TICKET`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTicketRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub scope: TransferTicketScope,
}

/// Response returned by `POST /v1/sandboxes/{id}/transfer_ticket` (`SANDBOX_TRANSFER_TICKET`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTicketResponse {
    pub sandbox_id: String,
    pub edge_endpoint: String,
    pub ticket: String,
    pub expires_at_ms: u64,
}

/// Signed payload inside a `sbxt1.<payload_b64url>.<hmac_hex>` Direct-Edge transfer ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTicketClaims {
    pub v: u8,
    pub sid: String,
    pub exp: u64,
    #[serde(default)]
    pub scope: TransferTicketScope,
}
