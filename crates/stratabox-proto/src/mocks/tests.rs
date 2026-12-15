use super::*;
use crate::id::SandboxId;
use crate::models::{
    BackendKind, CreateSandboxRequest, CreateSnapshotRequest, ExecRequest, FileReadRequest,
    FileWriteRequest, PackDiffRequest, SnapshotKind, SnapshotRestoreMode,
};
use crate::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse, FileOpRequest,
    FileOpResponse,
};
use crate::traits::{
    BlockIoTelemetry, RootfsSpec, SandboxRuntime, SandboxSpawnSpec, StorageProvider, UffdTelemetry,
};
use std::collections::BTreeMap;

#[tokio::test]
async fn mock_storage_and_runtime_end_to_end() {
    let storage = MockStorageProvider::default();
    let runtime = MockSandboxRuntime::default();

    let sandbox_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let rootfs = storage
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: sandbox_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: vec!["ws/demo:v1".into()],
            toolkit_layers: vec![],
            scratch_quota_mb: Some(256),
            enable_docker_disk: false,
        })
        .await
        .unwrap();

    let spawned = runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: sandbox_id.clone(),
                request: CreateSandboxRequest::default(),
                host_runtime_dir: rootfs.work_dir.clone(),
            },
            &rootfs,
        )
        .await
        .unwrap();

    let mut stream = runtime
        .connect_aether(&sandbox_id, &spawned.aether_endpoint)
        .await
        .unwrap();

    write_rpc_request(
        &mut stream,
        10,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: "echo hello stratabox".into(),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    let reply = read_rpc_response(&mut stream).await.unwrap().unwrap();
    match reply.response {
        AetherRpcResponse::Exec(r) => assert_eq!(r.stdout, "hello stratabox\n"),
        other => panic!("unexpected {other:?}"),
    }

    write_rpc_request(
        &mut stream,
        11,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Write(FileWriteRequest::from_bytes("/a/b.txt", b"secret")),
        },
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut stream).await.unwrap().unwrap();

    write_rpc_request(
        &mut stream,
        12,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: "/a/b.txt".into(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await
    .unwrap();
    let read_reply = read_rpc_response(&mut stream).await.unwrap().unwrap();
    match read_reply.response {
        AetherRpcResponse::FileOp(FileOpResponse::Read(r)) => {
            assert_eq!(r.decode_bytes().unwrap(), b"secret");
        }
        other => panic!("unexpected {other:?}"),
    }

    let paused = runtime.pause(&sandbox_id).await.unwrap();
    assert!(paused.reclaimed_bytes > 0);
    assert_eq!(runtime.is_paused(&sandbox_id), Some(true));
    runtime.resume(&sandbox_id).await.unwrap();
    assert_eq!(runtime.is_paused(&sandbox_id), Some(false));

    tokio::fs::write(rootfs.upper_dir.join("leak.txt"), b"ans")
        .await
        .unwrap();
    let packed = storage
        .pack_diff(
            &sandbox_id,
            &rootfs.upper_dir,
            &PackDiffRequest {
                scrub_paths: vec!["/leak.txt".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(packed.scrubbed_entries, 1);
    assert!(storage.has_layer(&packed.layer_id));

    runtime.stop(&sandbox_id).await.unwrap();
    storage.cleanup_rootfs(&sandbox_id, &rootfs).await.unwrap();
    assert!(!runtime.is_alive(&sandbox_id).await.unwrap());
}

#[tokio::test]
async fn mock_runtime_snapshot_create_list_get_clone_delete() {
    let storage = MockStorageProvider::default();
    let runtime = MockSandboxRuntime::default();
    let src_id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let rootfs = storage
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: src_id.clone(),
            backend: BackendKind::MicroVm,
            base_layer: Some("base/ubuntu:24.04".into()),
            workspace_layers: vec![],
            toolkit_layers: vec![],
            scratch_quota_mb: None,
            enable_docker_disk: false,
        })
        .await
        .unwrap();

    let spawned = runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: src_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 512,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rootfs.work_dir.clone(),
            },
            &rootfs,
        )
        .await
        .unwrap();

    let mut stream = runtime
        .connect_aether(&src_id, &spawned.aether_endpoint)
        .await
        .unwrap();
    write_rpc_request(
        &mut stream,
        1,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Write(FileWriteRequest::from_bytes(
                "/workspace/seed.txt",
                b"hello-from-snap",
            )),
        },
    )
    .await
    .unwrap();
    let _ = read_rpc_response(&mut stream).await.unwrap().unwrap();

    let full = runtime
        .create_snapshot(
            &src_id,
            &CreateSnapshotRequest {
                snapshot_id: Some("snap-full-1".into()),
                snapshot_kind: SnapshotKind::Full,
                keep_running: true,
                labels: BTreeMap::from([("env".into(), "py312".into())]),
            },
        )
        .await
        .unwrap();
    assert_eq!(full.snapshot_id, "snap-full-1");
    assert_eq!(full.snapshot_kind, SnapshotKind::Full);
    assert_eq!(full.parent_snapshot_id, None);
    assert_eq!(full.memory_limit_mb, 512);
    assert_eq!(full.cpu_cores_limit, 2);
    assert_eq!(runtime.is_paused(&src_id), Some(false));

    let diff = runtime
        .create_snapshot(
            &src_id,
            &CreateSnapshotRequest {
                snapshot_id: Some("snap-diff-1".into()),
                snapshot_kind: SnapshotKind::Diff,
                keep_running: false,
                labels: BTreeMap::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(diff.snapshot_kind, SnapshotKind::Diff);
    assert_eq!(diff.parent_snapshot_id.as_deref(), Some("snap-full-1"));
    assert_eq!(runtime.is_paused(&src_id), Some(true));

    let listed = runtime.list_snapshots().await.unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(
        runtime
            .get_snapshot("snap-full-1")
            .await
            .unwrap()
            .snapshot_id,
        "snap-full-1"
    );

    let clone_id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let clone_dir = tempfile::tempdir().unwrap();
    let cloned = runtime
        .clone_from_snapshot(
            &SandboxSpawnSpec {
                sandbox_id: clone_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 512,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: clone_dir.path().to_path_buf(),
            },
            "snap-diff-1",
            SnapshotRestoreMode::Uffd,
        )
        .await
        .unwrap();
    assert_eq!(
        runtime.clone_restore_mode(&clone_id),
        Some(SnapshotRestoreMode::Uffd)
    );

    let mut clone_stream = runtime
        .connect_aether(&clone_id, &cloned.aether_endpoint)
        .await
        .unwrap();
    write_rpc_request(
        &mut clone_stream,
        2,
        AetherRpcRequest::FileOp {
            session_id: None,
            req: FileOpRequest::Read(FileReadRequest {
                path: "/workspace/seed.txt".into(),
                offset: None,
                max_bytes: None,
            }),
        },
    )
    .await
    .unwrap();
    let reply = read_rpc_response(&mut clone_stream).await.unwrap().unwrap();
    match reply.response {
        AetherRpcResponse::FileOp(FileOpResponse::Read(r)) => {
            assert_eq!(r.decode_bytes().unwrap(), b"hello-from-snap");
        }
        other => panic!("unexpected {other:?}"),
    }

    runtime.delete_snapshot("snap-diff-1").await.unwrap();
    assert!(runtime.get_snapshot("snap-diff-1").await.is_err());
    assert_eq!(runtime.list_snapshots().await.unwrap().len(), 1);

    for bad_id in [".", "..", "../escape", "a/b", ""] {
        let err = runtime
            .create_snapshot(
                &src_id,
                &CreateSnapshotRequest {
                    snapshot_id: Some(bad_id.into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::ErrorCode::InvalidArgument);
    }
}

#[test]
fn mock_runtime_and_storage_telemetry_overrides() {
    let runtime = MockSandboxRuntime::default();
    let storage = MockStorageProvider::default();

    assert_eq!(runtime.uffd_telemetry(), UffdTelemetry::default());
    assert_eq!(storage.block_io_telemetry(), BlockIoTelemetry::default());

    let custom_uffd = UffdTelemetry {
        active_sessions: 3,
        faults_served_total: 120,
        bytes_copied_total: 491_520,
        zero_pages_served_total: 18,
        diff_layer_hits_total: 42,
        base_layer_hits_total: 60,
        concurrent_eexist_total: 2,
        remove_events_total: 1,
        eagain_retries_total: 4,
        errors_total: 0,
    };
    runtime.set_uffd_telemetry(custom_uffd);
    assert_eq!(runtime.uffd_telemetry(), custom_uffd);

    let read_hist = crate::metrics::LatencyHistogram::default_block_io();
    read_hist.observe(0.0005);
    let write_hist = crate::metrics::LatencyHistogram::default_block_io();
    write_hist.observe(0.004);
    let custom_block = BlockIoTelemetry {
        active_ublk_devices: 2,
        active_loop_fuse_devices: 1,
        active_overlaybd_volumes: 3,
        overlaybd_dirty_bytes: 65_536,
        read_ops_total: 10,
        write_ops_total: 5,
        flush_ops_total: 2,
        discard_ops_total: 1,
        read_bytes_total: 40_960,
        write_bytes_total: 20_480,
        io_errors_total: 1,
        read_duration: read_hist.snapshot(),
        write_duration: write_hist.snapshot(),
    };
    storage.set_block_io_telemetry(custom_block.clone());
    assert_eq!(storage.block_io_telemetry(), custom_block);
}
