use super::*;
use crate::bootstrap::load_startup_oci_manifests;
use crate::fs_atomic::default_writable_work_base_dir;
use crate::layer_cli::build_erofs_layer;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::models::BackendKind;
use stratabox_storage::fs_util::remove_any_entry;
use uuid::Uuid;

struct Ext4TempDir(PathBuf);

impl Ext4TempDir {
    fn new(prefix: &str) -> Self {
        let p = default_writable_work_base_dir().join(format!(
            "{prefix}-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        fs::create_dir_all(&p).expect("create temp work dir");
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

fn create_tar_with_cli(src_dir: &Path, dst_archive: &Path, gzip: bool) {
    let mut cmd = Command::new("tar");
    if gzip {
        cmd.arg("-czf");
    } else {
        cmd.arg("-cf");
    }
    let out = cmd
        .arg(dst_archive)
        .arg("-C")
        .arg(src_dir)
        .arg(".")
        .output()
        .expect("invoke tar");
    assert!(
        out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn build_sample_docker_save_tar_gz(work: &Path, dst_path: &Path) {
    let stage = work.join(format!(
        "ds_stage_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    fs::create_dir_all(stage.join("layer0")).unwrap();

    let l0_tree = work.join(format!(
        "l0_tree_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    fs::create_dir_all(l0_tree.join("testbed")).unwrap();
    fs::write(l0_tree.join("testbed/hello.txt"), b"harbor-oci-hello").unwrap();
    create_tar_with_cli(&l0_tree, &stage.join("layer0/layer.tar"), false);

    fs::write(
        stage.join("img_config.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["HARBOR_TEST=1", "PATH=/usr/local/bin:/usr/bin:/bin"],
                "WorkingDir": "/testbed",
                "User": "1000:1000",
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "echo ok"]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        stage.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!([
            {
                "Config": "img_config.json",
                "RepoTags": ["local/harbor-unit:v1"],
                "Layers": ["layer0/layer.tar"]
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    create_tar_with_cli(&stage, dst_path, true);
}

#[tokio::test]
async fn composite_stack_3fs_publish_and_sync_roundtrip() {
    let work = Ext4TempDir::new("stratabox-3fs-composite");
    let shared_dir = work.path().join("shared_3fs");

    let edge1 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(work.path().join("edge1_storage")).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();
    let edge2 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(work.path().join("edge2_storage")).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();

    let p0_src = work.path().join("part0_src");
    fs::create_dir_all(p0_src.join("etc")).unwrap();
    fs::write(p0_src.join("etc/base.txt"), b"from_part0").unwrap();
    fs::write(p0_src.join("etc/override.txt"), b"old_part0").unwrap();

    let p1_src = work.path().join("part1_src");
    fs::create_dir_all(p1_src.join("etc")).unwrap();
    fs::create_dir_all(p1_src.join("app")).unwrap();
    fs::write(p1_src.join("etc/override.txt"), b"new_part1").unwrap();
    fs::write(p1_src.join("app/top.txt"), vec![b'X'; 300 * 1024]).unwrap();

    let p0_erofs = work.path().join("part0.erofs");
    build_erofs_layer(&p0_src, &p0_erofs, None, ON_DEMAND_CHUNK_BYTES).unwrap();

    let p1_meta = work.path().join("part1.meta.erofs");
    let p1_blob = work.path().join("part1.data.blob");
    build_erofs_layer(&p1_src, &p1_meta, Some(&p1_blob), ON_DEMAND_CHUNK_BYTES).unwrap();

    edge1
        .local()
        .register_erofs_image("oci/big:v1/part-0", LayerKind::Base, &p0_erofs, None)
        .unwrap();
    edge1
        .local()
        .register_erofs_image(
            "oci/big:v1/part-1",
            LayerKind::Base,
            &p1_meta,
            Some(&p1_blob),
        )
        .unwrap();
    edge1
        .local()
        .register_composite_base(
            "oci/big:v1",
            vec![
                "oci/big:v1/part-0".to_string(),
                "oci/big:v1/part-1".to_string(),
            ],
        )
        .unwrap();

    let mut env = BTreeMap::new();
    env.insert("BIG_MODEL".into(), "true".into());
    let expected_cfg = OciRuntimeConfig {
        env,
        working_dir: Some("/app".into()),
        user: Some("1000:1000".into()),
        entrypoint: vec!["/bin/sh".into()],
        cmd: vec![],
        labels: BTreeMap::new(),
        architecture: Some("amd64".into()),
        os: Some("linux".into()),
    };
    assert!(edge1
        .local()
        .set_layer_oci_config("oci/big:v1", expected_cfg.clone()));

    edge1.publish_local_layer("oci/big:v1").unwrap();

    let listed = edge2.list_layer_infos();
    let composite_listed = listed
        .iter()
        .find(|i| i.layer_id == "oci/big:v1")
        .expect("composite layer must appear in list_layer_infos on peer edge");
    assert_eq!(composite_listed.oci_config, Some(expected_cfg.clone()));

    assert!(edge2.ensure_synced_from_3fs("oci/big:v1").unwrap());
    assert_eq!(
        edge2.get_layer_oci_config("oci/big:v1"),
        Some(expected_cfg.clone())
    );
    assert_eq!(
        edge2.get_layer_info("oci/big:v1").unwrap().oci_config,
        Some(expected_cfg.clone())
    );
    match edge2.local().get_layer("oci/big:v1").unwrap().backing {
        LayerBacking::CompositeStack { bottom_to_top_ids } => {
            assert_eq!(
                bottom_to_top_ids,
                vec![
                    "oci/big:v1/part-0".to_string(),
                    "oci/big:v1/part-1".to_string()
                ]
            );
        }
        other => panic!("expected CompositeStack on peer edge2, got {other:?}"),
    }

    let sbx_id = SandboxId::generate("edge-02", BackendKind::Container).unwrap();
    match edge2
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: sbx_id.clone(),
            backend: BackendKind::Container,
            base_layer: Some("oci/big:v1".to_string()),
            workspace_layers: vec![],
            toolkit_layers: vec![],
            scratch_quota_mb: None,
            enable_docker_disk: false,
        })
        .await
    {
        Ok(rootfs) => {
            assert_eq!(
                fs::read_to_string(rootfs.merged_dir.join("etc/base.txt")).unwrap(),
                "from_part0"
            );
            assert_eq!(
                fs::read_to_string(rootfs.merged_dir.join("etc/override.txt")).unwrap(),
                "new_part1"
            );
            assert_eq!(
                fs::read(rootfs.merged_dir.join("app/top.txt"))
                    .unwrap()
                    .len(),
                300 * 1024
            );
            edge2.cleanup_rootfs(&sbx_id, &rootfs).await.unwrap();
        }
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("prepare_rootfs failed unexpectedly: {e:?}"),
    }
    assert!(edge2.delete_layer("oci/big:v1").await.unwrap());
    assert!(!edge2.local().has_layer("oci/big:v1"));
    assert!(!edge2.local().has_layer("oci/big:v1/part-0"));
    assert!(!edge2.local().has_layer("oci/big:v1/part-1"));

    drop(edge2);
    drop(edge1);
}

#[tokio::test]
async fn import_oci_layer_and_startup_manifest_reload() {
    let work = Ext4TempDir::new("stratabox-oci-reload");
    let shared_dir = work.path().join("shared_3fs");
    let docker_save_tgz = work.path().join("harbor-unit.tar.gz");
    build_sample_docker_save_tar_gz(work.path(), &docker_save_tgz);

    let edge1_storage_root = work.path().join("edge1_storage");
    let edge1 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(&edge1_storage_root).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();
    let edge2 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(work.path().join("edge2_storage")).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();

    let req = ImportOciLayerRequest {
        layer_id: "oci/reloaded:v1".to_string(),
        source: docker_save_tgz.to_string_lossy().to_string(),
        image_ref: Some("local/harbor-unit:v1".to_string()),
        multi_device: false,
        overwrite: false,
        pull_if_missing: false,
    };
    let info = edge1.import_oci_layer(&req).await.unwrap();
    assert_eq!(info.layer_id, "oci/reloaded:v1");
    let cfg = info
        .oci_config
        .expect("import_oci_layer must populate oci_config");
    assert_eq!(cfg.working_dir.as_deref(), Some("/testbed"));
    assert_eq!(cfg.user.as_deref(), Some("1000:1000"));
    assert_eq!(cfg.env.get("HARBOR_TEST").map(String::as_str), Some("1"));

    let dup_err = edge1.import_oci_layer(&req).await.unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::AlreadyExists);

    assert_eq!(
        edge2.get_layer_oci_config("oci/reloaded:v1"),
        Some(cfg.clone())
    );

    drop(edge1);
    drop(edge2);

    let restarted = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(&edge1_storage_root).unwrap(),
        None,
    )
    .unwrap();
    assert!(restarted.local().get_layer("oci/reloaded:v1").is_none());

    let restored = load_startup_oci_manifests(&restarted, &[]);
    assert!(
        restored.iter().any(|id| id == "oci/reloaded:v1"),
        "expected oci/reloaded:v1 in restored list, got {restored:?}"
    );
    assert_eq!(
        restarted.get_layer_oci_config("oci/reloaded:v1"),
        Some(cfg.clone())
    );
    assert_eq!(
        restarted
            .get_layer_info("oci/reloaded:v1")
            .unwrap()
            .oci_config,
        Some(cfg)
    );

    drop(restarted);
}

#[tokio::test]
async fn import_layer_file_supports_oci_tar_and_rootfs_tar() {
    let work = Ext4TempDir::new("stratabox-import-file");
    let shared_dir = work.path().join("shared_3fs");

    let edge1 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(work.path().join("edge1_storage")).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();
    let edge2 = Shared3fsStorageProvider::new(
        LinuxStorageProvider::new(work.path().join("edge2_storage")).unwrap(),
        Some(shared_dir.clone()),
    )
    .unwrap();

    let oci_tmp = work.path().join("streamed-oci-upload.tmp");
    build_sample_docker_save_tar_gz(work.path(), &oci_tmp);

    let oci_info = edge1
        .import_layer_file(
            "oci/uploaded:v1",
            LayerKind::Base,
            &oci_tmp,
            "oci_tar",
            false,
        )
        .await
        .unwrap();
    assert_eq!(oci_info.layer_id, "oci/uploaded:v1");
    assert_eq!(oci_info.kind, LayerKind::Base);
    let oci_cfg = oci_info
        .oci_config
        .expect("oci_tar upload must return oci_config");
    assert_eq!(oci_cfg.working_dir.as_deref(), Some("/testbed"));
    assert_eq!(oci_cfg.user.as_deref(), Some("1000:1000"));
    assert_eq!(edge2.get_layer_oci_config("oci/uploaded:v1"), Some(oci_cfg));

    let dup_oci = edge1
        .import_layer_file(
            "oci/uploaded:v1",
            LayerKind::Base,
            &oci_tmp,
            "oci_tar",
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(dup_oci.code, ErrorCode::AlreadyExists);

    let overwrite_oci = edge1
        .import_layer_file(
            "oci/uploaded:v1",
            LayerKind::Base,
            &oci_tmp,
            "oci_tar",
            true,
        )
        .await
        .unwrap();
    assert_eq!(overwrite_oci.layer_id, "oci/uploaded:v1");

    let ws_tree = work.path().join("ws_tree");
    fs::create_dir_all(ws_tree.join("workspace")).unwrap();
    fs::write(ws_tree.join("workspace/readme.txt"), b"rootfs-tar-ok").unwrap();
    let rootfs_tmp = work.path().join("streamed-rootfs-upload.tmp");
    create_tar_with_cli(&ws_tree, &rootfs_tmp, true);

    let ws_info = edge1
        .import_layer_file(
            "ws/uploaded:v1",
            LayerKind::Workspace,
            &rootfs_tmp,
            "rootfs_tar",
            false,
        )
        .await
        .unwrap();
    assert_eq!(ws_info.layer_id, "ws/uploaded:v1");
    assert_eq!(ws_info.kind, LayerKind::Workspace);
    assert!(ws_info.oci_config.is_none());
    assert!(edge2.has_layer("ws/uploaded:v1"));
    assert_eq!(
        edge2.get_layer_info("ws/uploaded:v1").unwrap().sha256,
        ws_info.sha256
    );

    let bad = edge1
        .import_layer_file("ws/bad:v1", LayerKind::Workspace, &rootfs_tmp, "zip", true)
        .await
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::InvalidArgument);

    drop(edge2);
    drop(edge1);
}
