//! `stratabox-storage`: composable EROFS/OverlayFS layers, offline `<= 3 GiB` compaction,
//! 256 KiB on-demand chunked backing store with node-local L2 cache, CoW VM block devices,
//! and scrubbed `pack_diff` layer packaging.

pub mod backing;
pub mod block_metrics;
pub mod compactor;
pub mod cow_block;
pub mod erofs;
pub mod fs_util;
pub mod fuse_dev;
pub mod oci;
pub mod orphan_gc;
pub mod overlaybd;
pub mod provider;
pub mod quota;
pub mod scrub;
pub mod stats;
pub mod ublk_dev;

pub use backing::{
    aws_uri_encode, format_amz_datetime, hmac_sha256, parse_s3_endpoint_url,
    sample_filesystem_usage_statvfs, sha256_base64, sha256_hex, sign_s3_v4_request,
    ChunkDescriptor, ChunkedBackingStore, ChunkedBlobManifest, ChunkedBlobReader,
    ChunkedLayerManifest, DiskSpaceProbe, EagerBaselineReport, EagerTarGzBaseline,
    EvictionPassReport, FileChunkSpan, FilesystemUsage, L2ChunkEvictor, L2EvictorSnapshot,
    L2WatermarkConfig, LayerEntryMeta, LayerPinGuard, LocalDirBackend, ParsedEndpointUrl,
    PrefetchedMultiDevLayer, RemoteChunkBackend, S3BackendConfig, S3RangeBackend, SigV4Params,
    SignedHeaders, DEFAULT_L2_HIGH_WATERMARK_PCT, DEFAULT_L2_LOW_WATERMARK_PCT,
    EMPTY_PAYLOAD_SHA256, UNSIGNED_PAYLOAD,
};
pub use block_metrics::{
    BlockDeviceBackend, BlockDeviceGaugeGuard, BlockIoMetrics, MeteredBlockTarget,
};
pub use compactor::{
    compact_layers, compact_layers_default, plan_compaction_groups, CompactedLayer,
    CompactionInputLayer, CompactionInputSource,
};
pub use cow_block::{
    attach_loop_device, detach_loop_device, format_ext4_image, gc_stale_loop_devices,
    BlockSnapshotChunkRef, BlockSnapshotManifest, CowBlockDevice, CowBlockEngine,
};
pub use erofs::{
    enter_private_mount_namespace, gc_stale_mounts_and_loops, init_private_mounts_root,
    mount_erofs_file_backed, mount_overlayfs, mount_tmpfs_scratch, unmount_clean, ErofsArtifact,
    ErofsBuildOptions, ErofsBuilder, MKFS_EROFS_BIN,
};
pub use fs_util::{disk_usage_stats, DiskUsageStats};
pub use fuse_dev::{FuseServer, FuseVirtualFile};
pub use oci::{
    find_in_oci_registry_dir, looks_like_oci_image_ref, normalize_oci_layer_id,
    stage_oci_source_to_rootfs, OciSourceResolver,
};
pub use orphan_gc::{
    gc_orphan_fallback_ext4_dirs, gc_orphan_fallback_ext4_dirs_in, gc_orphan_fc_dirs,
    gc_orphan_fc_dirs_in, gc_orphan_fncall_pool_dirs, gc_orphan_fncall_pool_dirs_in,
    gc_orphan_stratabox_cgroups, gc_orphan_stratabox_cgroups_excluding,
    gc_orphan_stratabox_cgroups_in, gc_orphan_stratabox_cgroups_in_with_locks,
    is_locked_orphan_dir_live, is_stratabox_cgroup_live_in, CgroupCleanupReport, CgroupOwnerLock,
    OrphanCleanupReport, CGROUP_OWNER_LOCK_DIR, CGROUP_V2_ROOT, DEFAULT_LEGACY_ORPHAN_GRACE_PERIOD,
    FALLBACK_EXT4_BASE_DIR, FALLBACK_EXT4_DIR_PREFIX, FALLBACK_OWNER_LOCK_FILE,
    FC_WORKDIR_BASE_DIR, FC_WORKDIR_DIR_PREFIX, FNCALL_POOL_BASE_DIR, FNCALL_POOL_DIR_PREFIX,
    STRATABOX_CGROUP_PREFIX,
};
pub use overlaybd::{
    has_overlaybd_layer_in_store, import_raw_disk_to_overlaybd_store,
    load_overlaybd_layer_from_store, ActiveRwLayer, BlockTargetOps, LsmBlockIndex, LsmExtentEntry,
    LsmExtentKind, OverlayBdLayerMeta, OverlayBdStack, OverlayBdVolume, ZFileBuilder,
    ZFileFrameEntry, ZFileHeader, ZFileReader, ACTIVE_DATA_FILENAME, ACTIVE_WAL_FILENAME,
    DEFAULT_ZFILE_FRAME_BYTES, OVERLAYBD_BLOCK_SIZE, OVERLAYBD_LSM_FORMAT_VERSION,
};
pub use provider::{
    LayerBacking, LayerRecord, LinuxStorageProvider, OverlayBdCatalogRecord, ScratchBackend,
    StorageConfig, VmBlockLayerRecord,
};
pub use quota::{
    read_fsxattr, FsXattr, ProjectIdPool, QuotaEnforcementMode, ScratchQuotaKind,
    ScratchQuotaLimits, ScratchQuotaStatus, DEFAULT_INODES_PER_MB, DEFAULT_PROJID_END,
    DEFAULT_PROJID_START, MAX_INODE_LIMIT, MIN_INODE_LIMIT, MIN_LOOPBACK_EXT4_MB,
};
pub use scrub::{scrub_staged_upper, ScrubReport, DEFAULT_LEAK_FILENAMES};
pub use stats::{DetailedStorageStats, StorageMetrics};
pub use stratabox_proto::constants::{COMPACTION_THRESHOLD_BYTES, ON_DEMAND_CHUNK_BYTES};
pub use stratabox_proto::models::{
    LayerKind, OverlayBdSandboxSidecar, PackDiffRequest, PackDiffResponse,
    OVERLAYBD_SIDECAR_FILENAME,
};
pub use stratabox_proto::traits::{
    BlockIoTelemetry, MountedRootfs, RootfsSpec, StorageProvider, StorageStats,
};
pub use ublk_dev::{
    detach_ublk_device_by_id, detach_ublk_device_by_path, gc_stale_ublk_devices,
    probe_ublk_available, BlockBackendMode, LoopFuseBlockDevice, ManagedBlockDevice,
    UblkBlockTarget, UblkDevice,
};

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::fs_util::{safe_layer_slug, sanitize_relative_path};

    #[test]
    fn sanitize_relative_path_rejects_parent_traversal() {
        assert_eq!(
            sanitize_relative_path("/root/.secret").unwrap(),
            std::path::PathBuf::from("root/.secret")
        );
        assert!(sanitize_relative_path("../etc/shadow").is_err());
        assert!(sanitize_relative_path("/workspace/../../etc/passwd").is_err());
    }

    #[test]
    fn safe_layer_slug_strips_overlayfs_delimiters() {
        let slug = safe_layer_slug("registry.local:5000/tk/dsh:v4.1,beta");
        assert!(!slug.contains(':'));
        assert!(!slug.contains(','));
        assert!(!slug.contains('/'));
    }

    #[test]
    fn storage_metrics_roundtrip_and_reset() {
        let m = StorageMetrics::new();
        m.record_metadata_prefetch(4096);
        m.record_remote_fetch(262_144, 1);
        m.record_local_write(262_144);
        m.record_l2_cache_hit(3);
        m.record_layer_mounted();

        let proto = m.snapshot_proto();
        assert_eq!(proto.bytes_fetched_remote, 4096 + 262_144);
        assert_eq!(proto.chunks_fetched, 1);
        assert_eq!(proto.cache_hits, 3);
        assert_eq!(proto.bytes_written_local, 4096 + 262_144);

        let det = m.snapshot_detailed();
        assert_eq!(det.metadata_prefetches, 1);
        assert_eq!(det.layers_mounted, 1);

        m.reset();
        assert_eq!(m.snapshot_proto(), StorageStats::default());
    }
}
