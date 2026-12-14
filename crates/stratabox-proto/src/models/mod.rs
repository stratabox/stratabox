//! Canonical REST DTOs for Control Plane (`apiserver`, `watcher`, `placement engine`),
//! Node Runtime (`edge`), Guest Agent (`aether` / `chronus`), and User SDKs (`stratabox`).

pub mod exec_fs;
pub mod fleet;
pub mod fncall;
pub mod layer;
pub mod sandbox;
pub mod snapshot;
pub mod stream;

pub use exec_fs::*;
pub use fleet::*;
pub use fncall::*;
pub use layer::*;
pub use sandbox::*;
pub use snapshot::*;
pub use stream::*;

pub(crate) fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::SandboxId;
    use std::collections::BTreeMap;

    #[test]
    fn create_sandbox_defaults_and_serde() {
        let raw = r#"{
            "container_image": "registry/sphinx-9658:official",
            "workspace_layers": ["ws/swe-django-11099:v1"],
            "toolkit_layers": ["tk/deepseek-harness:v4.1"],
            "qos_class": "BE",
            "network_rules": {"npm": false, "pypi": true}
        }"#;
        let req: CreateSandboxRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.backend, BackendKind::Container);
        assert_eq!(
            req.effective_base_layer(),
            Some("registry/sphinx-9658:official")
        );
        assert_eq!(req.memory_limit_mb, 4096);
        assert_eq!(req.cpu_cores_limit, 4);
        assert_eq!(req.ttl_running_stop, 300);
        assert_eq!(req.init_user, "root");
        assert_eq!(req.network_rules.get("pypi"), Some(&true));
        assert_eq!(req.network_rules.get("npm"), Some(&false));
        assert_eq!(req.all_requested_layers().len(), 3);
    }

    #[test]
    fn file_and_http_b64_helpers() {
        let write = FileWriteRequest::from_bytes("/workspace/hello.bin", &[0, 159, 255, 42]);
        assert_eq!(write.decode_bytes().unwrap(), vec![0, 159, 255, 42]);

        let read = FileReadResponse::from_bytes("/workspace/hello.bin", b"abc", false);
        assert_eq!(read.decode_bytes().unwrap(), b"abc");

        let http_res = HttpProxyResponse::from_parts(200, BTreeMap::new(), b"{\"ok\":true}");
        assert_eq!(http_res.decode_body().unwrap(), b"{\"ok\":true}");
    }

    #[test]
    fn snapshot_models_defaults_and_backward_compat_serde() {
        let legacy: CreateSandboxRequest =
            serde_json::from_str(r#"{"backend":"microvm"}"#).unwrap();
        assert_eq!(legacy.from_snapshot_id, None);
        assert_eq!(legacy.snapshot_restore_mode, None);

        let with_snap: CreateSandboxRequest = serde_json::from_str(
            r#"{"from_snapshot_id":"snap-base-1","snapshot_restore_mode":"uffd"}"#,
        )
        .unwrap();
        assert_eq!(with_snap.from_snapshot_id.as_deref(), Some("snap-base-1"));
        assert_eq!(
            with_snap.snapshot_restore_mode,
            Some(SnapshotRestoreMode::Uffd)
        );

        let snap_req: CreateSnapshotRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(snap_req.snapshot_kind, SnapshotKind::Full);
        assert!(snap_req.keep_running);
        assert!(snap_req.snapshot_id.is_none());
        assert!(snap_req.labels.is_empty());

        let diff_req: CreateSnapshotRequest = serde_json::from_str(
            r#"{"snapshot_id":"snap-diff-1","snapshot_kind":"diff","keep_running":false,"labels":{"step":"3"}}"#,
        )
        .unwrap();
        assert_eq!(diff_req.snapshot_id.as_deref(), Some("snap-diff-1"));
        assert_eq!(diff_req.snapshot_kind, SnapshotKind::Diff);
        assert!(!diff_req.keep_running);
        assert_eq!(diff_req.labels.get("step").map(String::as_str), Some("3"));

        let clone_req: CloneSnapshotRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(clone_req.restore_mode, SnapshotRestoreMode::Auto);
        assert!(clone_req.project_id.is_none());
        assert!(clone_req.network_rules.is_empty());

        let uffd_clone: CloneSnapshotRequest = serde_json::from_str(
            r#"{"restore_mode":"uffd","qos_class":"LS","ttl_running_stop":120}"#,
        )
        .unwrap();
        assert_eq!(uffd_clone.restore_mode, SnapshotRestoreMode::Uffd);
        assert_eq!(uffd_clone.qos_class, Some(QoSClass::LS));
        assert_eq!(uffd_clone.ttl_running_stop, Some(120));

        let sid = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
        let raw_info = serde_json::json!({
            "snapshot_id": "snap-01",
            "source_sandbox_id": sid,
            "edge_id": "edge01",
            "backend": "microvm",
            "snapshot_kind": "full",
            "mem_size_bytes": 536_870_912u64,
            "memory_limit_mb": 512u64,
            "cpu_cores_limit": 2u32,
            "created_at_ms": 1_700_000_000_000u64,
        });
        let info: SnapshotInfo = serde_json::from_value(raw_info).unwrap();
        assert_eq!(info.snapshot_kind, SnapshotKind::Full);
        assert_eq!(info.parent_snapshot_id, None);
        assert_eq!(info.dirty_bytes, 0);
        assert!(info.labels.is_empty());
        assert_eq!(
            serde_json::to_string(&SnapshotKind::Full).unwrap(),
            "\"full\""
        );
        assert_eq!(
            serde_json::to_string(&SnapshotKind::Diff).unwrap(),
            "\"diff\""
        );
        assert_eq!(
            serde_json::to_string(&SnapshotRestoreMode::Auto).unwrap(),
            "\"auto\""
        );
        assert_eq!(
            serde_json::to_string(&SnapshotRestoreMode::File).unwrap(),
            "\"file\""
        );
        assert_eq!(
            serde_json::to_string(&SnapshotRestoreMode::Uffd).unwrap(),
            "\"uffd\""
        );
    }

    #[test]
    fn init_dirs_upload_query_and_download_tar_models_backward_compat_serde() {
        let legacy: CreateSandboxRequest = serde_json::from_str("{}").unwrap();
        assert!(legacy.init_dirs.is_empty());
        let serialized_legacy = serde_json::to_value(&legacy).unwrap();
        assert!(serialized_legacy.get("init_dirs").is_none());

        let with_dirs: CreateSandboxRequest =
            serde_json::from_str(r#"{"init_dirs":["/logs/agent","/logs/verifier","/artifacts"]}"#)
                .unwrap();
        assert_eq!(
            with_dirs.init_dirs,
            vec!["/logs/agent", "/logs/verifier", "/artifacts"]
        );
        let roundtrip: CreateSandboxRequest =
            serde_json::from_str(&serde_json::to_string(&with_dirs).unwrap()).unwrap();
        assert_eq!(roundtrip.init_dirs, with_dirs.init_dirs);

        let dl_req: DownloadTarRequest = serde_json::from_str(r#"{"source_dir":"/logs"}"#).unwrap();
        assert_eq!(dl_req.source_dir, "/logs");

        let dl_resp = DownloadTarResponse::from_tar_bytes(&[0x1f, 0x8b, 0x08, 0x00], 3, 512);
        assert_eq!(dl_resp.file_count, 3);
        assert_eq!(dl_resp.total_bytes, 512);
        assert_eq!(dl_resp.decode_tar().unwrap(), vec![0x1f, 0x8b, 0x08, 0x00]);
        let dl_back: DownloadTarResponse =
            serde_json::from_str(&serde_json::to_string(&dl_resp).unwrap()).unwrap();
        assert_eq!(dl_back, dl_resp);

        let q: UploadLayerStreamQuery =
            serde_json::from_str(r#"{"layer_id":"ws/demo:v1"}"#).unwrap();
        assert_eq!(q.layer_id, "ws/demo:v1");
        assert_eq!(q.kind, LayerKind::Workspace);
        assert_eq!(q.format, "rootfs_tar");
        assert!(q.overwrite);
    }

    #[test]
    fn fork_sandbox_and_restore_mode_wire_contracts_serde() {
        let default_fork: ForkSandboxRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(default_fork.count, 1);
        assert_eq!(default_fork.restore_mode, SnapshotRestoreMode::Auto);
        assert_eq!(default_fork.ttl_secs, None);
        assert_eq!(default_fork.auto_pause_idle_secs, None);
        assert!(default_fork.labels.is_empty());

        let fork_val = serde_json::to_value(&default_fork).unwrap();
        assert!(fork_val.get("ttl_secs").is_none());
        assert!(fork_val.get("auto_pause_idle_secs").is_none());

        let custom_fork: ForkSandboxRequest = serde_json::from_str(
            r#"{"count":8,"restore_mode":"uffd","ttl_secs":600,"auto_pause_idle_secs":30,"labels":{"universe":"alpha"}}"#,
        )
        .unwrap();
        assert_eq!(custom_fork.count, 8);
        assert_eq!(custom_fork.restore_mode, SnapshotRestoreMode::Uffd);
        assert_eq!(custom_fork.ttl_secs, Some(600));
        assert_eq!(custom_fork.auto_pause_idle_secs, Some(30));
        assert_eq!(
            custom_fork.labels.get("universe").map(String::as_str),
            Some("alpha")
        );

        let sid = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
        let resp = ForkSandboxResponse {
            parent_id: sid.to_string(),
            snapshot_id: "snap-fork-1".into(),
            sandboxes: Vec::new(),
            duration_ms: 42,
        };
        let resp_back: ForkSandboxResponse =
            serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
        assert_eq!(resp_back.parent_id, sid.to_string());
        assert_eq!(resp_back.snapshot_id, "snap-fork-1");
        assert_eq!(resp_back.duration_ms, 42);
    }

    #[test]
    fn overlaybd_sandbox_sidecar_serde_and_defaults() {
        assert_eq!(OVERLAYBD_SIDECAR_FILENAME, "overlaybd_volume.json");

        let sidecar = OverlayBdSandboxSidecar {
            device_path: "/dev/ublkb0".into(),
            backend_kind: "ublk".into(),
            ublk_dev_id: Some(0),
            virtual_size_bytes: 8 * 1024 * 1024 * 1024,
            layer_id: Some("ws/swe-bench-py312:v1".into()),
            dirty_overlay_dir: Some("/var/tmp/sbx/active_rw".into()),
            has_remote_backing: true,
            dirty_ranges: vec![(4096, 8192), (1024 * 1024, 4096)],
        };
        assert_eq!(sidecar.dirty_bytes_total(), 12_288);

        let raw = serde_json::to_string(&sidecar).unwrap();
        let back: OverlayBdSandboxSidecar = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, sidecar);

        let minimal: OverlayBdSandboxSidecar = serde_json::from_str(
            r#"{"device_path":"/dev/loop2","backend_kind":"loop_fuse","virtual_size_bytes":268435456}"#,
        )
        .unwrap();
        assert_eq!(minimal.device_path, "/dev/loop2");
        assert_eq!(minimal.backend_kind, "loop_fuse");
        assert_eq!(minimal.ublk_dev_id, None);
        assert_eq!(minimal.layer_id, None);
        assert_eq!(minimal.dirty_overlay_dir, None);
        assert!(!minimal.has_remote_backing);
        assert!(minimal.dirty_ranges.is_empty());
        assert_eq!(minimal.dirty_bytes_total(), 0);
    }
}
