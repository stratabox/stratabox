//! Firecracker v1.18.0 snapshot and `userfaultfd(2)` demand-paging subsystem:
//! - Linux `userfaultfd(2)` ABI bindings and [`UffdServer`] demand-paging server
//!   (supports `FullFile` and unmerged multi-layer `DiffChain` snapshots via `SCM_RIGHTS`)
//! - Sparse extent indexing ([`SparseExtentMap`]), sparse memory inspection
//!   ([`measure_sparse_mem_file`]), and `FICLONE` CoW sparse diff merging
//!   ([`DiffSnapshotChain`], [`merge_diff_into_base`])
//! - Cross-sandbox reusable snapshot template store ([`SnapshotTemplateStore`],
//!   [`SnapshotTemplateManifest`], [`clone_disk_cow`]).

mod abi;
mod aggregator;
mod chain;
pub mod remote;
mod server;
mod sparse;
mod store;
#[cfg(test)]
mod tests;

pub use abi::{
    create_userfaultfd, probe_uffd_support, uffd_api_handshake, uffd_copy, uffd_msg,
    uffd_register_missing, uffd_wake, uffd_zeropage, uffdio_api, uffdio_copy, uffdio_range,
    uffdio_register, uffdio_zeropage, UffdCapability, UffdForkArg, UffdMsg, UffdMsgArg,
    UffdPagefaultArg, UffdRemapArg, UffdRemoveArg, UffdioApi, UffdioCopy, UffdioRange,
    UffdioRegister, UffdioZeropage, FICLONE, SEEK_DATA, SEEK_HOLE, SNAPSHOT_KIND_DIFF,
    SNAPSHOT_KIND_FULL, SYS_USERFAULTFD, UFFDIO_API, UFFDIO_COPY, UFFDIO_COPY_MODE_DONTWAKE,
    UFFDIO_COPY_MODE_WP, UFFDIO_REGISTER, UFFDIO_REGISTER_MODE_MINOR, UFFDIO_REGISTER_MODE_MISSING,
    UFFDIO_REGISTER_MODE_WP, UFFDIO_UNREGISTER, UFFDIO_WAKE, UFFDIO_ZEROPAGE,
    UFFDIO_ZEROPAGE_MODE_DONTWAKE, UFFD_API, UFFD_EVENT_FORK, UFFD_EVENT_PAGEFAULT,
    UFFD_EVENT_REMAP, UFFD_EVENT_REMOVE, UFFD_EVENT_UNMAP, UFFD_FEATURE_EVENT_FORK,
    UFFD_FEATURE_EVENT_REMAP, UFFD_FEATURE_EVENT_REMOVE, UFFD_FEATURE_EVENT_UNMAP,
    UFFD_FEATURE_THREAD_ID, UFFD_PAGEFAULT_FLAG_MINOR, UFFD_PAGEFAULT_FLAG_WP,
    UFFD_PAGEFAULT_FLAG_WRITE, UFFD_USER_MODE_ONLY,
};
pub use aggregator::UffdTelemetryAggregator;
pub use chain::{
    clone_disk_cow, clone_file_cow_sparse, merge_diff_into_base, DiffSnapshotChain, MergeStats,
};
pub use remote::{
    export_disk_to_chunk_manifest, export_sparse_file_to_blob, materialize_sparse_file_from_chunks,
    RemoteChunkedBacking, RemoteSnapshotBackend, S3SnapshotClient,
};
pub use server::{
    send_uffd_handshake, GuestRegionUffdMapping, UffdBacking, UffdMetrics, UffdMetricsSnapshot,
    UffdServer, UffdServerConfig,
};
pub use sparse::{measure_sparse_mem_file, SparseExtent, SparseExtentMap, SparseMemStats};
pub use store::{validate_snapshot_id, SnapshotTemplateManifest, SnapshotTemplateStore};
