//! Composable EROFS layer catalog, OCI image runtime config, upload/import, and `pack_diff` DTOs.

use super::default_true;
use super::sandbox::{CreateSandboxRequest, LayerKind};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

fn default_upload_format() -> String {
    "rootfs_tar".to_string()
}

/// Extracted runtime metadata (`Env`, `WorkingDir`, `User`, `Entrypoint`, `Cmd`) from an OCI image config JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimeConfig {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
}

impl OciRuntimeConfig {
    /// Merge this OCI image's `Env`, `WorkingDir` (`STRATABOX_OCI_WORKDIR`), and `User` (`init_user`)
    /// defaults into a `CreateSandboxRequest` without clobbering caller-specified overrides.
    pub fn apply_to_sandbox_request(&self, req: &mut CreateSandboxRequest) {
        for (k, v) in &self.env {
            req.env.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if let Some(wd) = self.working_dir.as_deref().filter(|s| !s.is_empty()) {
            req.env
                .entry("STRATABOX_OCI_WORKDIR".to_string())
                .or_insert_with(|| wd.to_string());
        }
        if let Some(u) = self.user.as_deref().filter(|s| !s.is_empty()) {
            if req.init_user.is_empty() || req.init_user == "root" {
                req.init_user = u.to_string();
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerInfo {
    pub layer_id: String,
    pub kind: LayerKind,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub edge_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportOciLayerRequest {
    pub layer_id: String,
    /// `"docker:<ref>"`, local OCI layout dir, or local `docker save` tarball on edge host.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default)]
    pub multi_device: bool,
    #[serde(default = "default_true")]
    pub overwrite: bool,
    #[serde(default = "default_true")]
    pub pull_if_missing: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListLayersQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<LayerKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListLayersResponse {
    pub layers: Vec<LayerInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadLayerRequest {
    pub layer_id: String,
    #[serde(default)]
    pub kind: LayerKind,
    pub archive_b64: String,
    #[serde(default = "default_true")]
    pub overwrite: bool,
}

impl UploadLayerRequest {
    pub fn from_bytes(
        layer_id: impl Into<String>,
        kind: LayerKind,
        archive_bytes: &[u8],
        overwrite: bool,
    ) -> Self {
        Self {
            layer_id: layer_id.into(),
            kind,
            archive_b64: B64.encode(archive_bytes),
            overwrite,
        }
    }

    pub fn decode_archive(&self) -> Result<Vec<u8>, base64::DecodeError> {
        B64.decode(&self.archive_b64)
    }
}

/// Query parameters for streaming layer uploads (`POST /v1/layers/upload` & `/v1/edge/layers/upload`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadLayerStreamQuery {
    pub layer_id: String,
    #[serde(default)]
    pub kind: LayerKind,
    #[serde(default = "default_upload_format")]
    pub format: String,
    #[serde(default = "default_true")]
    pub overwrite: bool,
}

impl Default for UploadLayerStreamQuery {
    fn default() -> Self {
        Self {
            layer_id: String::new(),
            kind: LayerKind::default(),
            format: default_upload_format(),
            overwrite: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteLayerResponse {
    pub layer_id: String,
    pub deleted: bool,
    #[serde(default)]
    pub deleted_edges: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackDiffRequest {
    #[serde(default)]
    pub layer_kind: LayerKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<String>,
    #[serde(default)]
    pub scrub_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_builder_uid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackDiffResponse {
    pub layer_id: String,
    pub layer_kind: LayerKind,
    pub size_bytes: u64,
    pub scrubbed_entries: usize,
}

/// Sidecar filename written inside a VM sandbox's host storage directory (`<sandbox_root>/overlaybd_volume.json`)
/// recording its attached OverlayBD block device and dirty byte intervals.
pub const OVERLAYBD_SIDECAR_FILENAME: &str = "overlaybd_volume.json";

/// Host-side metadata sidecar describing an active VM sandbox's OverlayBD CoW volume (`ublk` or `loop_fuse`),
/// allowing VM snapshot export to copy only dirty byte ranges without reading cold remote chunks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayBdSandboxSidecar {
    pub device_path: String,
    pub backend_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ublk_dev_id: Option<u32>,
    pub virtual_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<String>,
    #[serde(
        default,
        alias = "dirty_Overlay_dir",
        skip_serializing_if = "Option::is_none"
    )]
    pub dirty_overlay_dir: Option<String>,
    #[serde(default)]
    pub has_remote_backing: bool,
    /// Sorted `[byte_offset, byte_len)` intervals modified above the read-only remote layer stack.
    #[serde(default)]
    pub dirty_ranges: Vec<(u64, u64)>,
}

impl OverlayBdSandboxSidecar {
    /// Total dirty span length in bytes across all recorded `[byte_offset, byte_len)` intervals.
    pub fn dirty_bytes_total(&self) -> u64 {
        self.dirty_ranges
            .iter()
            .fold(0u64, |acc, &(_, len)| acc.saturating_add(len))
    }
}
