//! Advanced VM snapshot (`Full` / incremental `Diff`), UFFD restore, and cross-sandbox clone DTOs.

use super::default_true;
use super::sandbox::{BackendKind, QoSClass};
use crate::id::SandboxId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// VM snapshot granularity (`Full` base memory image vs incremental `Diff` dirty pages).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotKind {
    #[default]
    #[serde(alias = "Full", alias = "FULL")]
    Full,
    #[serde(alias = "Diff", alias = "DIFF")]
    Diff,
}

impl SnapshotKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Diff => "diff",
        }
    }
}

impl fmt::Display for SnapshotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Memory restoration backend for VM snapshot resume and cross-sandbox cloning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotRestoreMode {
    #[default]
    #[serde(alias = "Auto", alias = "AUTO")]
    Auto,
    #[serde(alias = "File", alias = "FILE")]
    File,
    #[serde(alias = "Uffd", alias = "UFFD")]
    Uffd,
}

impl SnapshotRestoreMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::File => "file",
            Self::Uffd => "uffd",
        }
    }
}

impl fmt::Display for SnapshotRestoreMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical metadata for a reusable VM snapshot template stored on an `edge` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub snapshot_id: String,
    pub source_sandbox_id: SandboxId,
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub backend: BackendKind,
    pub snapshot_kind: SnapshotKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
    pub mem_size_bytes: u64,
    #[serde(default)]
    pub dirty_bytes: u64,
    pub memory_limit_mb: u64,
    pub cpu_cores_limit: u32,
    pub created_at_ms: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Request body for `POST /v1/sandboxes/{id}/snapshots` (`POST /v1/edge/sandboxes/{id}/snapshots`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub snapshot_kind: SnapshotKind,
    #[serde(default = "default_true")]
    pub keep_running: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl Default for CreateSnapshotRequest {
    fn default() -> Self {
        Self {
            snapshot_id: None,
            snapshot_kind: SnapshotKind::Full,
            keep_running: true,
            labels: BTreeMap::new(),
        }
    }
}

/// Response body for `POST /v1/sandboxes/{id}/snapshots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotResponse {
    pub snapshot: SnapshotInfo,
    pub duration_ms: u64,
}

/// Response body for `GET /v1/snapshots` (`GET /v1/edge/snapshots`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSnapshotsResponse {
    pub snapshots: Vec<SnapshotInfo>,
}

/// Response body for `DELETE /v1/snapshots/{snapshot_id}` (`DELETE /v1/edge/snapshots/{snapshot_id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSnapshotResponse {
    pub snapshot_id: String,
    pub deleted: bool,
}

/// Request body for `POST /v1/snapshots/{snapshot_id}/clone` (`POST /v1/edge/snapshots/{snapshot_id}/clone`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloneSnapshotRequest {
    #[serde(default)]
    pub restore_mode: SnapshotRestoreMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_running_stop: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_max_lifetime: Option<u64>,
    #[serde(default)]
    pub network_rules: BTreeMap<String, bool>,
    #[serde(default)]
    pub custom_network_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_class: Option<QoSClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_auto_pause_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_cutoff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_repos: Vec<String>,
}

fn default_s3_region() -> String {
    "us-east-1".to_string()
}

/// Half-open non-hole byte extent `[start, end)` in a sparse snapshot memory or disk image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSparseExtent {
    pub start: u64,
    pub end: u64,
}

/// Descriptor for one non-zero 256 KiB chunk inside a compacted remote snapshot blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunkEntry {
    /// 256 KiB chunk index (`logical_offset / chunk_size`).
    pub chunk_index: u64,
    /// Logical byte offset in the guest memory or disk file.
    pub logical_offset: u64,
    /// Byte offset inside the compacted remote `mem.blob` / disk blob object.
    pub blob_offset: u64,
    /// Byte length of this chunk (`<= chunk_size`).
    pub len: u32,
    /// Hex-encoded SHA-256 digest of the chunk bytes.
    pub sha256: String,
}

/// Descriptor for an auxiliary sparse writable disk image (`rwdisk` / `dockerdisk`) exported in chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiskChunkManifest {
    pub artifact_name: String,
    pub logical_bytes: u64,
    pub blob_bytes: u64,
    #[serde(default)]
    pub extents: Vec<SnapshotSparseExtent>,
    #[serde(default)]
    pub chunks: Vec<SnapshotChunkEntry>,
}

/// Preserved read-only layer/blob stage mapping (`jail_rel -> host_path`) for VM snapshot restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStagedBacking {
    pub jail_rel: String,
    pub host_path: String,
}

/// Portable cross-node snapshot manifest published in 256 KiB chunks to SharedDir, S3, or Peer-Edge HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChunkManifest {
    pub info: SnapshotInfo,
    pub chunk_size: u32,
    /// Base64-encoded VMM state (`vm.snap` for Firecracker; empty for Container/Mock).
    #[serde(default)]
    pub vmstate_b64: String,
    pub mem_blob_bytes: u64,
    #[serde(default)]
    pub extents: Vec<SnapshotSparseExtent>,
    #[serde(default)]
    pub chunks: Vec<SnapshotChunkEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rw_disk: Option<SnapshotDiskChunkManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_disk: Option<SnapshotDiskChunkManifest>,
    #[serde(default)]
    pub pmem_layer_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pmem_layer_blobs: Vec<Option<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_pmem_backings: Vec<SnapshotStagedBacking>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_ro_drive_backings: Vec<SnapshotStagedBacking>,
    #[serde(default)]
    pub has_tap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default)]
    pub vsock_port: u32,
    /// Optional serialized filesystem files (`rel_path -> base64(bytes)`) for Container / Mock CoW fork.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upper_files_b64: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lower_dirs: Vec<String>,
}

/// Configuration for native S3 / HTTP Range remote snapshot push and pull.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSnapshotS3Config {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub access_key: String,
    #[serde(default)]
    pub secret_key: String,
    #[serde(default = "super::default_true")]
    pub path_style: bool,
}
