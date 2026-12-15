use super::*;
use crate::fs_util::{remove_any_entry, writable_fallback_base_dir};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::models::{LayerKind, OciRuntimeConfig};
use stratabox_proto::traits::StorageProvider;
use uuid::Uuid;

struct Ext4TempDir(PathBuf);

impl Ext4TempDir {
    fn new(prefix: &str) -> Self {
        let base = writable_fallback_base_dir();
        let p = base.join(format!(
            "{prefix}-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Ext4TempDir {
    fn drop(&mut self) {
        let _ = remove_any_entry(&self.0);
    }
}

#[test]
fn set_layer_oci_config_and_lookup_roundtrip() {
    let work = Ext4TempDir::new("stratabox-prov-oci-cfg");
    let src_dir = work.path().join("src");
    fs::create_dir_all(src_dir.join("app")).unwrap();
    fs::write(src_dir.join("app/hello.txt"), b"hello").unwrap();

    let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();
    provider
        .import_directory("oci/test-base:v1", LayerKind::Base, &src_dir)
        .unwrap();

    assert!(provider.get_layer_oci_config("oci/test-base:v1").is_none());
    assert!(provider
        .get_layer_info("oci/test-base:v1")
        .unwrap()
        .oci_config
        .is_none());

    let mut env = BTreeMap::new();
    env.insert("APP_MODE".into(), "harbor".into());
    let cfg = OciRuntimeConfig {
        env,
        working_dir: Some("/app".into()),
        user: Some("1000:1000".into()),
        entrypoint: vec!["/bin/sh".into()],
        cmd: vec!["-c".into(), "true".into()],
        labels: BTreeMap::new(),
        architecture: Some("amd64".into()),
        os: Some("linux".into()),
    };

    assert!(!provider.set_layer_oci_config("oci/missing:v1", cfg.clone()));
    assert!(provider.set_layer_oci_config("oci/test-base:v1", cfg.clone()));

    assert_eq!(
        provider.get_layer("oci/test-base:v1").unwrap().oci_config,
        Some(cfg.clone())
    );
    assert_eq!(
        provider.get_layer_oci_config("oci/test-base:v1"),
        Some(cfg.clone())
    );
    assert_eq!(
        provider
            .get_layer_info("oci/test-base:v1")
            .unwrap()
            .oci_config,
        Some(cfg.clone())
    );
    assert!(provider
        .list_layer_infos()
        .into_iter()
        .any(|i| i.layer_id == "oci/test-base:v1" && i.oci_config == Some(cfg.clone())));
    assert_eq!(provider.inner.catalog_reg_locks.len(), 0);

    drop(provider);
}

#[tokio::test]
async fn import_layer_file_handles_gzip_without_extension_and_overwrite() {
    let work = Ext4TempDir::new("stratabox-prov-tar-file");
    let src_dir = work.path().join("ws_src");
    fs::create_dir_all(src_dir.join("workspace")).unwrap();
    fs::write(src_dir.join("workspace/data.txt"), b"tarball-payload").unwrap();

    // Save gzip-compressed tar under a `.tmp` filename without `.tar.gz` suffix to verify
    // magic-byte compression detection during streaming `POST /v1/layers/upload`.
    let tar_tmp = work.path().join("upload-stream.tmp");
    {
        let f = File::create(&tar_tmp).unwrap();
        let enc = GzEncoder::new(f, Compression::fast());
        let mut builder = tar::Builder::new(enc);
        builder.append_dir_all(".", &src_dir).unwrap();
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap();
    }

    let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();
    let info = provider
        .import_layer_file(
            "ws/streamed:v1",
            LayerKind::Workspace,
            &tar_tmp,
            "rootfs_tar",
            false,
        )
        .await
        .unwrap();
    assert_eq!(info.layer_id, "ws/streamed:v1");
    assert_eq!(info.kind, LayerKind::Workspace);
    assert!(info.size_bytes > 0);
    assert!(!info.sha256.is_empty());

    let dup_err = provider
        .import_layer_file(
            "ws/streamed:v1",
            LayerKind::Workspace,
            &tar_tmp,
            "rootfs_tar",
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::AlreadyExists);

    let overwritten = provider
        .import_layer_file(
            "ws/streamed:v1",
            LayerKind::Workspace,
            &tar_tmp,
            "rootfs_tar",
            true,
        )
        .await
        .unwrap();
    assert_eq!(overwritten.layer_id, "ws/streamed:v1");

    let bad_fmt = provider
        .import_layer_file("ws/bad:v1", LayerKind::Workspace, &tar_tmp, "zip", true)
        .await
        .unwrap_err();
    assert_eq!(bad_fmt.code, ErrorCode::InvalidArgument);

    drop(provider);
}

#[tokio::test]
async fn delete_layer_preserves_files_referenced_by_alias_or_active_sandbox() {
    let work = Ext4TempDir::new("stratabox-prov-del-guard");
    let src_dir = work.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("file.txt"), b"hello-layer").unwrap();

    let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();
    let rec = provider
        .import_directory("base/orig:v1", LayerKind::Base, &src_dir)
        .unwrap();
    let LayerBacking::ErofsSingle { image_path } = &rec.backing else {
        panic!("expected ErofsSingle");
    };

    // Alias sharing the same backing image path: deleting original must keep `image_path`.
    let alias = LayerRecord {
        layer_id: "base/alias:v1".into(),
        ..rec.clone()
    };
    provider
        .inner
        .catalog
        .insert("base/alias:v1".into(), Arc::new(alias));

    assert!(provider.delete_layer("base/orig:v1").await.unwrap());
    assert!(
        image_path.exists(),
        "aliased EROFS image must not be unlinked while alias remains"
    );

    // Active sandbox referencing the layer's mount_dir: deleting alias must keep image and mount entry.
    let mount_key = format!(
        "{}-{}",
        crate::fs_util::safe_layer_slug("base/alias:v1"),
        &rec.sha256[..12]
    );
    let fake_mount_dir = provider.inner.mounts_root.join("layers").join(&mount_key);
    provider.inner.active_layer_mounts.insert(
        mount_key.clone(),
        ActiveLayerMount {
            mount_dir: fake_mount_dir.clone(),
            pmem_file: Some(image_path.clone()),
            blob_file: None,
            is_kernel_mount: false,
        },
    );
    let sbx_id =
        SandboxId::generate("edge-01", stratabox_proto::models::BackendKind::Container).unwrap();
    provider.inner.active_sandbox_mounts.insert(
        sbx_id.clone(),
        ActiveSandboxMount {
            sandbox_root: work.path().join("fake-sbx"),
            merged_dir: work.path().join("fake-sbx/merged"),
            lower_dirs: vec![fake_mount_dir],
            scratch_tmpfs_dir: None,
            scratch_quota: None,
            managed_block_dev: None,
            overlaybd_vol: None,
            overlaybd_target: None,
            cow_block_dev: None,
            recovered_loop_dev: None,
            layer_pins: Vec::new(),
        },
    );

    assert!(provider.delete_layer("base/alias:v1").await.unwrap());
    assert!(
        image_path.exists(),
        "EROFS image pinned by active sandbox lower_dirs must not be unlinked"
    );
    assert!(provider.inner.active_layer_mounts.contains_key(&mount_key));

    provider.inner.active_sandbox_mounts.remove(&sbx_id);
    provider.inner.active_layer_mounts.remove(&mount_key);
    drop(provider);
}

#[test]
fn register_multidev_erofs_image_tracks_companion_blob_backing() {
    use crate::erofs::{ErofsBuildOptions, ErofsBuilder, MKFS_EROFS_BIN};

    if !Path::new(MKFS_EROFS_BIN).is_file() {
        return;
    }

    let work = Ext4TempDir::new("stratabox-prov-multidev");
    let src_dir = work.path().join("rootfs_src");
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::create_dir_all(src_dir.join("opt")).unwrap();

    let mut passwd_data = String::from("root:x:0:0:root:/root:/bin/sh\n");
    for uid in 1000..1200 {
        passwd_data.push_str(&format!(
            "user{uid}:x:{uid}:{uid}:User {uid}:/home/user{uid}:/bin/sh\n"
        ));
    }
    assert!(passwd_data.len() > 6 * 1024);
    fs::write(src_dir.join("etc/passwd"), passwd_data.as_bytes()).unwrap();
    fs::write(src_dir.join("opt/blob_payload.bin"), vec![0x5Au8; 300 * 1024]).unwrap();

    let meta_path = work.path().join("meta.erofs");
    let blob_path = work.path().join("blob.erofs");
    let opts = ErofsBuildOptions {
        blobdev_path: Some(blob_path.clone()),
        ..ErofsBuildOptions::default()
    };
    let artifact = ErofsBuilder::build_from_dir(&src_dir, &meta_path, &opts).unwrap();
    assert!(artifact.image_size_bytes > 0);
    assert!(artifact.blob_size_bytes >= 300 * 1024);

    let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();
    let rec = provider
        .register_erofs_image(
            "base/multidev:v1",
            LayerKind::Base,
            &meta_path,
            Some(&blob_path),
        )
        .unwrap();
    let (expected_meta, expected_blob) = match &rec.backing {
        LayerBacking::ErofsMultiDev {
            meta_path: m,
            blob_path: b,
            blob_id,
        } => {
            assert!(m.is_file());
            assert!(b.is_file());
            assert_eq!(fs::read(m).unwrap().len(), artifact.image_size_bytes as usize);
            assert_eq!(fs::read(b).unwrap().len(), artifact.blob_size_bytes as usize);
            assert!(blob_id.is_none());
            (m.clone(), b.clone())
        }
        other => panic!("expected ErofsMultiDev backing, got {other:?}"),
    };

    let spec = stratabox_proto::traits::RootfsSpec {
        sandbox_id: SandboxId::generate("edge01", stratabox_proto::models::BackendKind::MicroVm)
            .unwrap(),
        backend: stratabox_proto::models::BackendKind::MicroVm,
        base_layer: Some("base/multidev:v1".into()),
        workspace_layers: Vec::new(),
        toolkit_layers: Vec::new(),
        scratch_quota_mb: None,
        enable_docker_disk: false,
    };
    match provider.prepare_rootfs_blocking(&spec) {
        Ok(mounted) => {
            assert_eq!(mounted.pmem_layer_files, vec![expected_meta]);
            assert_eq!(mounted.pmem_layer_blobs, vec![Some(expected_blob)]);
            provider
                .cleanup_rootfs_blocking(&spec.sandbox_id, &mounted)
                .unwrap();
        }
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("prepare_rootfs_blocking failed unexpectedly: {e:?}"),
    }

    drop(provider);
}

#[test]
fn provider_block_io_telemetry_aggregates_overlaybd_dirty_spans_and_monotonic_counters() {
    use crate::block_metrics::{BlockDeviceBackend, MeteredBlockTarget};
    use crate::overlaybd::{ActiveRwLayer, BlockTargetOps, OverlayBdVolume, OVERLAYBD_BLOCK_SIZE};

    let work = Ext4TempDir::new("stratabox-prov-blk-tel");
    let provider = LinuxStorageProvider::new(work.path().join("storage")).unwrap();

    let rw = ActiveRwLayer::open_or_create(
        work.path().join("obd_rw"),
        16 * 1024 * 1024,
        None,
        Arc::clone(provider.metrics()),
    )
    .unwrap();
    let vol = Arc::new(OverlayBdVolume::standalone_writable(rw).unwrap());
    let metered = MeteredBlockTarget::new(
        Arc::clone(&vol) as Arc<dyn BlockTargetOps>,
        Arc::clone(provider.block_io_metrics()),
    );
    let dev_guard = provider
        .block_io_metrics()
        .register_device(BlockDeviceBackend::Ublk);

    let sbx_id =
        SandboxId::generate("edge-01", stratabox_proto::models::BackendKind::MicroVm).unwrap();
    provider.inner.active_sandbox_mounts.insert(
        sbx_id.clone(),
        ActiveSandboxMount {
            sandbox_root: work.path().join("fake-vm"),
            merged_dir: work.path().join("fake-vm/merged"),
            lower_dirs: Vec::new(),
            scratch_tmpfs_dir: None,
            scratch_quota: None,
            managed_block_dev: None,
            overlaybd_vol: Some(Arc::clone(&vol)),
            overlaybd_target: None,
            cow_block_dev: None,
            recovered_loop_dev: None,
            layer_pins: Vec::new(),
        },
    );

    // Write at a high non-zero offset (8 MiB), read back, flush, discard, and trigger out-of-bounds error.
    let high_off = 8 * 1024 * 1024;
    assert_eq!(metered.write_at(high_off, &[0x6B; 8192]).unwrap(), 8192);
    let mut rbuf = [0u8; 8192];
    assert_eq!(metered.read_at(high_off, &mut rbuf).unwrap(), 8192);
    assert!(rbuf.iter().all(|&b| b == 0x6B));
    metered.flush().unwrap();
    metered
        .discard(12 * 1024 * 1024, OVERLAYBD_BLOCK_SIZE)
        .unwrap();
    assert_eq!(
        metered.write_at(16 * 1024 * 1024, &[1; 4096]),
        Err(libc::ENOSPC)
    );

    let live = StorageProvider::block_io_telemetry(&provider);
    assert_eq!(live.active_ublk_devices, 1);
    assert_eq!(live.active_loop_fuse_devices, 0);
    assert_eq!(live.active_overlaybd_volumes, 1);
    assert_eq!(live.overlaybd_dirty_bytes, 8192 + OVERLAYBD_BLOCK_SIZE);
    assert_eq!(live.write_ops_total, 1);
    assert_eq!(live.write_bytes_total, 8192);
    assert_eq!(live.read_ops_total, 1);
    assert_eq!(live.read_bytes_total, 8192);
    assert_eq!(live.flush_ops_total, 1);
    assert_eq!(live.discard_ops_total, 1);
    assert_eq!(live.io_errors_total, 1);
    assert_eq!(live.read_duration.count, 1);
    assert_eq!(live.write_duration.count, 1);

    provider.inner.active_sandbox_mounts.remove(&sbx_id);
    dev_guard.release();

    let after = StorageProvider::block_io_telemetry(&provider);
    assert_eq!(after.active_ublk_devices, 0);
    assert_eq!(after.active_overlaybd_volumes, 0);
    assert_eq!(after.overlaybd_dirty_bytes, 0);
    assert_eq!(after.write_ops_total, 1);
    assert_eq!(after.read_ops_total, 1);
    assert_eq!(after.io_errors_total, 1);

    drop(provider);
}
