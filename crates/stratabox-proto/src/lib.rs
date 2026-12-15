//! `stratabox-proto`: canonical wire contracts, constants, codecs, RPC framing, ELF linkage
//! inspection, and subsystem trait boundaries for StrataBox.

pub mod constants;
#[cfg(feature = "host")]
pub mod crypto;
pub mod elf;
pub mod error;
pub mod iam;
pub mod id;
pub mod metrics;
#[cfg(any(test, feature = "test-utils"))]
pub mod mocks;
pub mod models;
pub mod routes;
pub mod rpc;
#[cfg(feature = "host")]
pub mod sigv4;
pub mod time_util;
#[cfg(any(test, feature = "host", feature = "test-utils"))]
pub mod traits;
#[cfg(feature = "host")]
pub mod ws;

pub use constants::*;
pub use elf::{
    elf_interpreter_path, inspect_elf_linkage, is_executable_runnable_in_current_rootfs,
    is_static_elf_binary, ElfLinkageInfo,
};
pub use error::{ApiError, ApiResult, ErrorCode};
pub use iam::*;
pub use id::{
    encode_snapshot_id_for_path, validate_and_encode_snapshot_id, validate_snapshot_id,
    IdParseError, SandboxId, SandboxIdParts,
};
pub use metrics::{
    LatencyHistogram, LatencyHistogramSnapshot, PrometheusBuilder,
    DEFAULT_BLOCK_IO_LATENCY_BUCKETS, DEFAULT_HTTP_LATENCY_BUCKETS, PROMETHEUS_CONTENT_TYPE,
};
#[cfg(any(test, feature = "test-utils"))]
pub use mocks::{MockSandboxRuntime, MockStorageProvider};
pub use models::*;
pub use rpc::{
    abort_binary_chunks, copy_binary_payload, drain_binary_payload, finish_binary_chunks,
    read_binary_payload_to_vec, read_frame, read_frame_header, read_next_binary_chunk,
    read_rpc_request, read_rpc_request_header, read_rpc_request_with_binary, read_rpc_response,
    read_rpc_response_header, read_rpc_response_with_binary, write_binary_chunk,
    write_binary_chunks_from_reader, write_frame, write_frame_chunked_header,
    write_frame_with_binary, write_rpc_request, write_rpc_request_chunked_header,
    write_rpc_request_with_binary, write_rpc_response, write_rpc_response_chunked_header,
    write_rpc_response_with_binary, AetherRpcRequest, AetherRpcResponse, FileOpRequest,
    FileOpResponse, RpcFrameError, RpcRequestFrame, RpcResponseFrame, BIN_LEN_CHUNKED,
};
#[cfg(any(test, feature = "host", feature = "test-utils"))]
pub use traits::{
    AetherEndpoint, AsyncReadWrite, BlockIoTelemetry, BoxedAetherStream, FnCallPoolTelemetry,
    MountedRootfs, PauseMetrics, RemoteChunkFetcher, ResumeMetrics, RootfsSpec,
    SandboxReattachSpec, SandboxRuntime, SandboxSpawnSpec, SpawnedSandbox, StorageProvider,
    StorageStats, UffdTelemetry,
};

use std::time::{SystemTime, UNIX_EPOCH};

/// Current UNIX epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn protocol_constants_match_defaults() {
        assert_eq!(COMPACTION_THRESHOLD_BYTES, 3 * 1024 * 1024 * 1024);
        assert_eq!(ON_DEMAND_CHUNK_BYTES, 256 * 1024);
        assert_eq!(BALLOON_FPR_ORDER, 9);
        assert_eq!(BALLOON_FPR_BLOCK_BYTES, 2 * 1024 * 1024);
        assert_eq!(DEFAULT_MAX_STDOUT_BYTES, 16 * 1024 * 1024);
        assert!((CLOUD_BURST_UTIL_THRESHOLD - 0.80).abs() < f64::EPSILON);
        assert_eq!(XFS_IOC_SWAPEXT_CMD, 0x586d);
    }

    #[test]
    fn routes_translation_and_fleet_fncall_dtos() {
        assert_eq!(
            routes::to_edge_url("http://127.0.0.1:19001/", "/v1/sandboxes/abc/exec"),
            "http://127.0.0.1:19001/v1/edge/sandboxes/abc/exec"
        );
        assert_eq!(
            routes::to_edge_url("http://127.0.0.1:19001", routes::FNCALL_INVOKE),
            "http://127.0.0.1:19001/v1/edge/fncall/invoke"
        );
        assert_eq!(
            routes::to_edge_url("http://127.0.0.1:19001", routes::SNAPSHOTS),
            "http://127.0.0.1:19001/v1/edge/snapshots"
        );
        assert_eq!(
            routes::to_edge_url("http://127.0.0.1:19001", "/v1/sandboxes/abc/snapshots"),
            "http://127.0.0.1:19001/v1/edge/sandboxes/abc/snapshots"
        );
        assert_eq!(
            routes::to_edge_url("http://127.0.0.1:19001", "/v1/snapshots/snap-1/clone"),
            "http://127.0.0.1:19001/v1/edge/snapshots/snap-1/clone"
        );
        assert_eq!(
            routes::to_edge_url(
                "http://127.0.0.1:19001",
                "/v1/sandboxes/abc/files/download_tar"
            ),
            "http://127.0.0.1:19001/v1/edge/sandboxes/abc/files/download_tar"
        );

        let hb = EdgeHeartbeatSnapshot {
            edge_id: "edge-01".into(),
            healthy: true,
            endpoint: "http://127.0.0.1:19001".into(),
            is_cloud: false,
            supported_backends: vec![BackendKind::Container, BackendKind::FnCall],
            hardware_tags: vec!["cpu".into(), "kvm".into()],
            cached_layers: vec!["base/py312".into()],
            cached_snapshots: vec!["snap-py312-warm".into()],
            cpu_utilization: 0.25,
            cpu_cores_total: 16,
            memory_used_mb: 4096,
            memory_total_mb: 32768,
            active_sandboxes: 10,
            max_sandboxes: 100,
            counts_by_group: vec![SandboxGroupCount {
                backend: BackendKind::Container,
                edge_id: "edge-01".into(),
                project_id: "root".into(),
                task_id: Some("swe-bench-run-1".into()),
                count: 10,
            }],
            timestamp_ms: now_epoch_ms(),
            paused_sandboxes: 0,
            auto_pause_count: 0,
            auto_resume_count: 0,
            reclaimed_bytes_total: 0,
            paused_gib_hours_saved: 0.0,
            fncall_warm_pool: 4,
            fncall_warm_hits: 9,
            fncall_invocations: 10,
            host_resources: Some(HostResourceMetrics {
                host_cpu_utilization: 0.35,
                mem_available_mb: 16384,
                mem_total_mb: 32768,
                swap_free_mb: 4096,
                swap_total_mb: 8192,
                disk_available_mb: 102400,
                disk_total_mb: 512000,
                inode_free_pct: 88.5,
            }),
        };
        let json = serde_json::to_string(&hb).unwrap();
        let hb_back: EdgeHeartbeatSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(hb_back.counts_by_group.len(), 1);
        assert_eq!(hb_back.counts_by_group[0].count, 10);
        assert_eq!(hb_back.fncall_warm_pool, 4);
        assert_eq!(hb_back.fncall_warm_hits, 9);
        assert_eq!(hb_back.fncall_invocations, 10);
        assert_eq!(hb_back.cached_snapshots, vec!["snap-py312-warm"]);
        assert_eq!(hb_back.host_resources, hb.host_resources);

        // Backward compatibility: omitting `host_resources` and `cached_snapshots` deserializes
        // legacy payloads to `None` / empty `Vec`.
        let mut hb_legacy = hb.clone();
        hb_legacy.host_resources = None;
        let mut legacy_val = serde_json::to_value(&hb_legacy).unwrap();
        assert!(legacy_val.get("host_resources").is_none());
        legacy_val
            .as_object_mut()
            .unwrap()
            .remove("cached_snapshots");
        let legacy_back: EdgeHeartbeatSnapshot = serde_json::from_value(legacy_val).unwrap();
        assert!(legacy_back.host_resources.is_none());
        assert!(legacy_back.cached_snapshots.is_empty());

        // Backward compatibility for `PlacementSelectRequest::required_snapshot_id`.
        let legacy_place_req = PlacementSelectRequest {
            backend: BackendKind::MicroVm,
            ..Default::default()
        };
        let legacy_place_val = serde_json::to_value(&legacy_place_req).unwrap();
        assert!(legacy_place_val.get("required_snapshot_id").is_none());
        let legacy_place_back: PlacementSelectRequest =
            serde_json::from_value(legacy_place_val).unwrap();
        assert_eq!(legacy_place_back.required_snapshot_id, None);

        let snap_place_req = PlacementSelectRequest {
            backend: BackendKind::MicroVm,
            required_snapshot_id: Some("snap-py312-warm".into()),
            ..Default::default()
        };
        let snap_place_json = serde_json::to_string(&snap_place_req).unwrap();
        let snap_place_back: PlacementSelectRequest =
            serde_json::from_str(&snap_place_json).unwrap();
        assert_eq!(
            snap_place_back.required_snapshot_id.as_deref(),
            Some("snap-py312-warm")
        );

        let fn_req = FnCallInvokeRequest {
            language: "python".into(),
            code: "print(6 * 7)".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5000,
            max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
            project_id: Some("root".into()),
            task_id: Some("oj-eval".into()),
            env: BTreeMap::new(),
            return_workspace_files: false,
        };
        let fn_json = serde_json::to_string(&fn_req).unwrap();
        let fn_back: FnCallInvokeRequest = serde_json::from_str(&fn_json).unwrap();
        assert!(fn_back.use_warm_python);
        assert_eq!(fn_back.language, "python");

        let gpu_sbx_req = CreateSandboxRequest {
            backend: BackendKind::Container,
            gpu_mode: GpuMode::ExclusiveMig,
            ..Default::default()
        };
        assert_eq!(gpu_sbx_req.effective_gpu_count(), 1);
        assert_eq!(
            gpu_sbx_req.effective_hardware_tags(),
            vec!["mig".to_string()]
        );
        let gpu_sbx_json = serde_json::to_value(&gpu_sbx_req).unwrap();
        assert_eq!(gpu_sbx_json["gpu_mode"], "exclusive_mig");
        assert!(gpu_sbx_json.get("gpu_count").is_none());
        let gpu_sbx_back: CreateSandboxRequest = serde_json::from_value(gpu_sbx_json).unwrap();
        assert_eq!(gpu_sbx_back.gpu_mode, GpuMode::ExclusiveMig);
        assert_eq!(gpu_sbx_back.gpu_count, None);

        let legacy_telem: FnCallPoolTelemetry =
            serde_json::from_str(r#"{"warm_pool_slots":4,"warm_hits":10,"total_invocations":12}"#)
                .unwrap();
        assert_eq!(legacy_telem.compile_cache_hits, 0);
        assert_eq!(legacy_telem.compile_cache_misses, 0);
    }
}
