//! Configuration and catalog record types for `LinuxStorageProvider`.

use crate::backing::{L2WatermarkConfig, S3BackendConfig};
use crate::oci::OciSourceResolver;
use crate::overlaybd::OverlayBdLayerMeta;
use crate::quota::QuotaEnforcementMode;
use crate::ublk_dev::BlockBackendMode;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use stratabox_proto::constants::COMPACTION_THRESHOLD_BYTES;
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};

/// Node-local writable scratch storage mode for sandbox `upperdir` and `workdir`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScratchBackend {
    /// Node-local `ext4` directories (`upper` and `work` on local disk).
    #[default]
    LocalExt4,
    /// Ephemeral RAM-backed `tmpfs` mount per sandbox (`size=<quota_mb>m`).
    Tmpfs { default_size_mb: u64 },
}

/// Configuration for `LinuxStorageProvider`.
#[derive(Clone)]
pub struct StorageConfig {
    /// Primary storage root directory on the node.
    pub root_dir: PathBuf,
    /// Writable scratch backend (`LocalExt4` or RAM `Tmpfs`).
    pub scratch_backend: ScratchBackend,
    /// Optional default Container `LocalExt4` scratch quota (in MiB) applied when
    /// `RootfsSpec.scratch_quota_mb` is `None`. `None` preserves the unquoted path.
    pub default_scratch_quota_mb: Option<u64>,
    /// Enforcement strategy for Container `LocalExt4` scratch disk and inode hard quotas.
    pub quota_enforcement_mode: QuotaEnforcementMode,
    /// Default writable VM disk size (in MiB) when provisioning `MicroVm` / `FullVm` block files.
    pub vm_writable_disk_mb: u64,
    /// Block driver attachment preference (`Auto` = `ublk` with `LoopFuse` fallback) for VM disks.
    pub vm_block_backend: BlockBackendMode,
    /// Default `/var/lib/docker` raw `ext4` disk size (in MiB) when `enable_docker_disk == true`.
    pub docker_disk_mb: u64,
    /// Offline base-layer compaction threshold (`COMPACTION_THRESHOLD_BYTES` = 3 GiB default).
    pub compaction_threshold_bytes: u64,
    /// High/Low watermark LRU eviction settings for node-local 256 KiB L2 chunk cache.
    pub l2_watermarks: L2WatermarkConfig,
    pub(crate) has_custom_l2_watermarks: bool,
    /// Optional S3 HTTP Range configuration when auto-initializing `ChunkedBackingStore`.
    pub s3_config: Option<S3BackendConfig>,
    /// Optional local directory containing OCI Image Layouts or `docker save` tarballs for
    /// automatic OCI-to-EROFS remote cache conversion on cache miss.
    pub oci_registry_dir: Option<PathBuf>,
    /// Optional custom callback mapping an OCI image reference (e.g. `"python:3.12"`) to a local
    /// OCI Image Layout directory or archive file.
    pub oci_resolver: Option<OciSourceResolver>,
    /// When `true`, allow `docker pull` fallback on unknown OCI image references during `prepare_rootfs`.
    pub auto_pull_docker_oci: bool,
    /// When `true`, skip destructive startup mount/loop GC so live/paused sandboxes can be
    /// re-adopted by `EdgeDaemon::recover_sandboxes()`.
    pub preserve_existing_mounts: bool,
}

impl std::fmt::Debug for StorageConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageConfig")
            .field("root_dir", &self.root_dir)
            .field("scratch_backend", &self.scratch_backend)
            .field("default_scratch_quota_mb", &self.default_scratch_quota_mb)
            .field("quota_enforcement_mode", &self.quota_enforcement_mode)
            .field("vm_writable_disk_mb", &self.vm_writable_disk_mb)
            .field("vm_block_backend", &self.vm_block_backend)
            .field("docker_disk_mb", &self.docker_disk_mb)
            .field(
                "compaction_threshold_bytes",
                &self.compaction_threshold_bytes,
            )
            .field("l2_watermarks", &self.l2_watermarks)
            .field("s3_config", &self.s3_config)
            .field("oci_registry_dir", &self.oci_registry_dir)
            .field("has_oci_resolver", &self.oci_resolver.is_some())
            .field("auto_pull_docker_oci", &self.auto_pull_docker_oci)
            .finish()
    }
}

impl StorageConfig {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        let oci_registry_dir = std::env::var("STRATABOX_OCI_REGISTRY_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        Self {
            root_dir: root_dir.into(),
            scratch_backend: ScratchBackend::LocalExt4,
            default_scratch_quota_mb: None,
            quota_enforcement_mode: QuotaEnforcementMode::Auto,
            vm_writable_disk_mb: 256,
            vm_block_backend: BlockBackendMode::Auto,
            docker_disk_mb: 256,
            compaction_threshold_bytes: COMPACTION_THRESHOLD_BYTES,
            l2_watermarks: L2WatermarkConfig::default(),
            has_custom_l2_watermarks: false,
            s3_config: None,
            oci_registry_dir,
            oci_resolver: None,
            auto_pull_docker_oci: false,
            preserve_existing_mounts: false,
        }
    }

    pub fn with_scratch_backend(mut self, scratch_backend: ScratchBackend) -> Self {
        self.scratch_backend = scratch_backend;
        self
    }

    pub fn with_default_scratch_quota_mb(mut self, quota_mb: Option<u64>) -> Self {
        self.default_scratch_quota_mb = quota_mb;
        self
    }

    pub fn with_quota_enforcement_mode(mut self, mode: QuotaEnforcementMode) -> Self {
        self.quota_enforcement_mode = mode;
        self
    }

    pub fn with_compaction_threshold(mut self, threshold_bytes: u64) -> Self {
        self.compaction_threshold_bytes = threshold_bytes;
        self
    }

    pub fn with_max_l2_bytes(mut self, max_l2_bytes: Option<u64>) -> Self {
        self.l2_watermarks = self.l2_watermarks.with_max_l2_bytes(max_l2_bytes);
        self.has_custom_l2_watermarks = true;
        self
    }

    pub fn with_l2_watermarks(mut self, high_pct: u8, low_pct: u8) -> Self {
        self.l2_watermarks = self.l2_watermarks.with_watermarks(high_pct, low_pct);
        self.has_custom_l2_watermarks = true;
        self
    }

    pub fn with_l2_watermark_config(mut self, watermarks: L2WatermarkConfig) -> Self {
        self.l2_watermarks = watermarks;
        self.has_custom_l2_watermarks = true;
        self
    }

    pub fn with_s3_config(mut self, s3_config: S3BackendConfig) -> Self {
        self.s3_config = Some(s3_config);
        self
    }

    pub fn with_oci_registry_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.oci_registry_dir = Some(dir.into());
        self
    }

    pub fn with_oci_resolver(mut self, resolver: OciSourceResolver) -> Self {
        self.oci_resolver = Some(resolver);
        self
    }

    pub fn with_auto_pull_docker_oci(mut self, enabled: bool) -> Self {
        self.auto_pull_docker_oci = enabled;
        self
    }

    pub fn with_preserve_existing_mounts(mut self, preserve: bool) -> Self {
        self.preserve_existing_mounts = preserve;
        self
    }

    pub fn with_vm_block_backend(mut self, mode: BlockBackendMode) -> Self {
        self.vm_block_backend = mode;
        self
    }
}

/// Physical storage backing of an immutable layer registered in `LayerCatalog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LayerBacking {
    /// Single-file immutable EROFS image (`mkfs.erofs --chunksize=262144 --ovlfs-strip=0`).
    ErofsSingle { image_path: PathBuf },
    /// Multi-device EROFS image (`meta.erofs` + live FUSE `--blobdev` 256 KiB chunked blob).
    ErofsMultiDev {
        meta_path: PathBuf,
        blob_path: PathBuf,
        blob_id: Option<String>,
    },
    /// Pre-unpacked read-only directory tree.
    Directory { dir_path: PathBuf },
    /// Composite base stack ordered bottom -> top (`[base_bottom, ..., base_top]`).
    CompositeStack { bottom_to_top_ids: Vec<String> },
}

/// Immutable layer descriptor stored in `LayerCatalog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerRecord {
    pub layer_id: String,
    pub kind: LayerKind,
    pub backing: LayerBacking,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_config: Option<OciRuntimeConfig>,
}

/// Descriptor for an OverlayBD-style 256 KiB chunked VM disk image or incremental block snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmBlockLayerRecord {
    pub layer_id: String,
    pub kind: LayerKind,
    pub base_blob_id: Option<String>,
    pub snapshot_id: Option<String>,
    pub total_bytes: u64,
}

/// Catalog descriptor for an OverlayBD (`ZFile` + `LsmBlockIndex`) VM disk or incremental layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayBdCatalogRecord {
    pub layer_id: String,
    pub kind: LayerKind,
    pub meta: OverlayBdLayerMeta,
}
