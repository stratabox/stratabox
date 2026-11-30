use super::*;
use crate::layer_cli::{LayerCommand, LayerKindArg};
use crate::ops_cli::{complete_cli_words, parse_cli_from, Commands};
use serde_json::json;
use std::process::Command;
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::BackendKind;
use stratabox_proto::traits::{RootfsSpec, StorageProvider};
use stratabox_storage::{ChunkedLayerManifest, LinuxStorageProvider, StorageConfig};

fn sorted_names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

fn create_tar_file(src_dir: &Path, dst_archive: &Path, gzip: bool) {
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

#[test]
fn cli_parses_publish_dir_flags_and_completes_subcommand() {
    let cli = parse_cli_from(
        "stratabox",
        [
            "stratabox",
            "layer",
            "publish-dir",
            "--source",
            "./rootfs_src",
            "--layer-id",
            "swebench/ws:django__django-11099",
            "--out-remote-dir",
            "./hf_export",
        ],
    )
    .unwrap();

    match cli.command {
        Commands::Layer {
            subcommand:
                LayerCommand::PublishDir {
                    source,
                    layer_id,
                    kind,
                    out_remote_dir,
                    chunk_size,
                    image_ref,
                    pull_if_missing,
                },
        } => {
            assert_eq!(source, "./rootfs_src");
            assert_eq!(layer_id, "swebench/ws:django__django-11099");
            assert!(matches!(kind, LayerKindArg::Workspace));
            assert_eq!(out_remote_dir, PathBuf::from("./hf_export"));
            assert_eq!(chunk_size, ON_DEMAND_CHUNK_BYTES);
            assert!(image_ref.is_none());
            assert!(!pull_if_missing);
        }
        other => panic!("expected LayerCommand::PublishDir, got {other:?}"),
    }

    let cands = complete_cli_words("stratabox", &["layer".into(), "pub".into()]);
    assert!(cands.iter().any(|c| c.value == "publish-dir"));
}

#[tokio::test]
async fn publish_dir_produces_clean_five_file_layout_for_inline_archive_and_oci_sources() {
    let stage = Ext4StageGuard::new("stratabox-publish-dir-test").unwrap();
    let export_dir = stage.path().join("hf_export");

    // 0. Directory-only layer (`data.blob` == 0 bytes, `chunk_count` == 0).
    let empty_src = stage.path().join("empty_ws");
    fs::create_dir_all(empty_src.join("testbed/empty_subdir")).unwrap();
    let empty_summary = publish_layer_dir(&PublishLayerDirOptions {
        source: empty_src.to_string_lossy().into_owned(),
        layer_id: "swebench/ws:empty-skeleton".into(),
        kind: LayerKind::Workspace,
        out_remote_dir: export_dir.clone(),
        chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
        image_ref: None,
        pull_if_missing: false,
    })
    .unwrap();
    assert_eq!(empty_summary.blob_size_bytes, 0);
    assert_eq!(empty_summary.chunk_count, 0);

    // 1. Small single-block directory (`<= 4 KiB` file).
    let tiny_src = stage.path().join("tiny_ws");
    fs::create_dir_all(tiny_src.join("testbed")).unwrap();
    fs::write(tiny_src.join("testbed/README.txt"), b"tiny-inline-layer\n").unwrap();

    let tiny_summary = publish_layer_dir(&PublishLayerDirOptions {
        source: tiny_src.to_string_lossy().into_owned(),
        layer_id: "swebench/ws:tiny-inline".into(),
        kind: LayerKind::Workspace,
        out_remote_dir: export_dir.clone(),
        chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
        image_ref: None,
        pull_if_missing: false,
    })
    .unwrap();
    assert!(tiny_summary.blob_size_bytes <= 4096);
    assert!(tiny_summary.chunk_count <= 1);
    assert!(tiny_summary.meta_size_bytes > 0);
    assert_eq!(tiny_summary.sha256.len(), 64);

    // 2. `.tar.tgz` archive with multi-chunk payload (`> 512 KiB`).
    let tk_tree = stage.path().join("tk_tree");
    fs::create_dir_all(tk_tree.join("opt/miniconda3/lib")).unwrap();
    let lib_bytes: Vec<u8> = (0usize..600_000)
        .map(|i| ((i.wrapping_mul(43).wrapping_add(19)) % 251 + 1) as u8)
        .collect();
    fs::write(tk_tree.join("opt/miniconda3/lib/libpy.bin"), &lib_bytes).unwrap();
    let tk_tgz = stage.path().join("toolkit.tar.tgz");
    create_tar_file(&tk_tree, &tk_tgz, true);

    let tk_summary = publish_layer_dir(&PublishLayerDirOptions {
        source: tk_tgz.to_string_lossy().into_owned(),
        layer_id: "swebench/tk:django-py39".into(),
        kind: LayerKind::Toolkit,
        out_remote_dir: export_dir.clone(),
        chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
        image_ref: None,
        pull_if_missing: false,
    })
    .unwrap();
    assert!(tk_summary.blob_size_bytes >= 600_000);
    assert!(tk_summary.chunk_count >= 3);

    // 3. Synthetic 2-layer OCI Image Layout with whiteout + runtime config.
    let oci_dir = stage.path().join("oci_layout");
    let blobs_sha = oci_dir.join("blobs/sha256");
    fs::create_dir_all(&blobs_sha).unwrap();
    fs::write(
        oci_dir.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();

    let l0_dir = stage.path().join("oci_l0");
    fs::create_dir_all(l0_dir.join("etc")).unwrap();
    fs::write(l0_dir.join("etc/os-release"), b"ID=ubuntu\n").unwrap();
    fs::write(l0_dir.join("etc/obsolete.conf"), b"remove-me\n").unwrap();
    let l0_tar_path = stage.path().join("l0.tar");
    create_tar_file(&l0_dir, &l0_tar_path, false);
    let l0_tar = fs::read(&l0_tar_path).unwrap();
    let l0_hex = sha256_hex(&l0_tar);
    fs::write(blobs_sha.join(&l0_hex), &l0_tar).unwrap();

    let l1_dir = stage.path().join("oci_l1");
    fs::create_dir_all(l1_dir.join("etc")).unwrap();
    fs::write(l1_dir.join("etc/.wh.obsolete.conf"), []).unwrap();
    let l1_tar_path = stage.path().join("l1.tar");
    create_tar_file(&l1_dir, &l1_tar_path, false);
    let l1_tar = fs::read(&l1_tar_path).unwrap();
    let l1_hex = sha256_hex(&l1_tar);
    fs::write(blobs_sha.join(&l1_hex), &l1_tar).unwrap();

    let cfg_bytes = serde_json::to_vec(&json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/opt/miniconda3/bin:/usr/bin:/bin"],
            "WorkingDir": "/testbed",
            "Cmd": ["/bin/sh"]
        }
    }))
    .unwrap();
    let cfg_hex = sha256_hex(&cfg_bytes);
    fs::write(blobs_sha.join(&cfg_hex), &cfg_bytes).unwrap();

    let mf_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{cfg_hex}"),
            "size": cfg_bytes.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{l0_hex}"),
                "size": l0_tar.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{l1_hex}"),
                "size": l1_tar.len()
            }
        ]
    }))
    .unwrap();
    let mf_hex = sha256_hex(&mf_bytes);
    fs::write(blobs_sha.join(&mf_hex), &mf_bytes).unwrap();

    let idx_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{mf_hex}"),
            "size": mf_bytes.len(),
            "annotations": { "org.opencontainers.image.ref.name": "ubuntu:22.04" }
        }]
    }))
    .unwrap();
    fs::write(oci_dir.join("index.json"), &idx_bytes).unwrap();

    let base_summary = publish_layer_dir(&PublishLayerDirOptions {
        source: oci_dir.to_string_lossy().into_owned(),
        layer_id: "swebench/base:ubuntu22".into(),
        kind: LayerKind::Base,
        out_remote_dir: export_dir.clone(),
        chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
        image_ref: Some("ubuntu:22.04".into()),
        pull_if_missing: false,
    })
    .unwrap();

    // Top-level export directory contains only `blobs` and `layers`, and 5 files per layer.
    assert_eq!(sorted_names(&export_dir), vec!["blobs", "layers"]);
    for s in [&empty_summary, &tiny_summary, &tk_summary, &base_summary] {
        assert_eq!(
            sorted_names(&export_dir.join("blobs").join(&s.blob_slug)),
            vec!["blob_manifest.json", "data.blob"]
        );
        assert_eq!(
            sorted_names(&export_dir.join("layers").join(&s.slug)),
            vec!["layer_id.txt", "layer_manifest.json", "meta.erofs"]
        );
    }

    let base_mf: ChunkedLayerManifest = serde_json::from_slice(
        &fs::read(
            export_dir
                .join("layers")
                .join(&base_summary.slug)
                .join("layer_manifest.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        base_mf
            .oci_config
            .as_ref()
            .and_then(|c| c.working_dir.as_deref()),
        Some("/testbed")
    );
    assert!(base_mf
        .entries
        .get("etc/obsolete.conf")
        .is_none_or(|e| !e.is_file && !e.is_dir));

    // Verify cold ChunkedBackingStore + LinuxStorageProvider reads and mounts all 3 layers.
    let cold_l2 = stage.path().join("cold_l2");
    let reader_store = Arc::new(ChunkedBackingStore::new(&export_dir, &cold_l2).unwrap());
    let chunk0 = reader_store
        .fetch_chunk("blob:swebench/tk:django-py39", 0)
        .unwrap();
    assert_eq!(chunk0.len(), ON_DEMAND_CHUNK_BYTES);
    match reader_store.read_file("swebench/tk:django-py39", "/opt/miniconda3/lib/libpy.bin") {
        Ok(bytes) => assert_eq!(bytes, lib_bytes),
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("read_file failed unexpectedly: {e:?}"),
    }

    let cold_l2_mount = stage.path().join("cold_l2_mount");
    let mount_store = Arc::new(ChunkedBackingStore::new(&export_dir, &cold_l2_mount).unwrap());
    let provider = LinuxStorageProvider::with_config(
        StorageConfig::new(stage.path().join("provider_root")),
        Some(Arc::clone(&mount_store)),
    )
    .unwrap();
    let sbx = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
    match provider
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: sbx.clone(),
            backend: BackendKind::Container,
            base_layer: Some("swebench/base:ubuntu22".into()),
            workspace_layers: vec!["swebench/ws:tiny-inline".into()],
            toolkit_layers: vec!["swebench/tk:django-py39".into()],
            scratch_quota_mb: None,
            enable_docker_disk: false,
        })
        .await
    {
        Ok(rootfs) => {
            assert_eq!(
                fs::read(rootfs.merged_dir.join("etc/os-release")).unwrap(),
                b"ID=ubuntu\n"
            );
            assert!(!rootfs.merged_dir.join("etc/obsolete.conf").exists());
            assert_eq!(
                fs::read(rootfs.merged_dir.join("opt/miniconda3/lib/libpy.bin")).unwrap(),
                lib_bytes
            );
            assert_eq!(
                fs::read(rootfs.merged_dir.join("testbed/README.txt")).unwrap(),
                b"tiny-inline-layer\n"
            );
            provider.cleanup_rootfs(&sbx, &rootfs).await.unwrap();
        }
        Err(e) if e.message.contains("ENOSYS") || e.message.contains("EPERM") => {}
        Err(e) => panic!("prepare_rootfs failed unexpectedly: {e:?}"),
    }
}
