//! End-to-end integration tests for offline OCI Image Layout, `docker save` tarball, and
//! `docker:<image_ref>` conversion into compacted multi-device EROFS layers with whiteout support.

mod common;

use common::{
    assert_no_leaked_mounts, create_tar_archive, move_file_to_oci_blob,
    populate_minimal_foreign_busybox_rootfs, write_oci_blob, DockerTempImageGuard, Ext4TestDir,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use stratabox_daemon::{
    cleanup_process_bootstrap_cache, ensure_static_agent_binary, import_oci_image,
    register_oci_import_manifest, register_oci_import_manifest_file, EdgeNodeConfig,
    OciImportManifest, OciImportOptions, RunningEdgeNode,
};
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, ExecRequest, ExecResponse, FileReadRequest, FileReadResponse, FileStatRequest,
    FileStatResponse, SandboxInfo, StopSandboxResponse,
};
use stratabox_proto::traits::{RootfsSpec, StorageProvider};
use stratabox_storage::{LayerBacking, LinuxStorageProvider};
use uuid::Uuid;

#[tokio::test]
async fn oci_image_layout_cli_multidev_compaction_whiteouts_and_container_e2e() {
    let work = Ext4TestDir::new("stratabox-oci-converter-e2e");
    if !common::host_kernel_isolation_available() || !common::host_trusted_xattr_available(work.path()) {
        eprintln!("skipping oci_image_layout_cli E2E test: host cgroup/mountns/trusted xattr unavailable");
        return;
    }
    let tag_token = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let oci_layout = work.path().join("oci_layout_src");
    fs::create_dir_all(oci_layout.join("blobs/sha256")).unwrap();
    fs::write(
        oci_layout.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();

    let l0_src = work.path().join("l0_src");
    populate_minimal_foreign_busybox_rootfs(&l0_src);
    fs::create_dir_all(l0_src.join("workspace/service")).unwrap();
    fs::create_dir_all(l0_src.join("etc/legacy.d")).unwrap();
    fs::set_permissions(
        l0_src.join("workspace/service"),
        fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    fs::write(l0_src.join("workspace/service/keep.txt"), b"from_layer_0\n").unwrap();
    fs::write(
        l0_src.join("workspace/service/config.json"),
        b"{\"version\":1}\n",
    )
    .unwrap();
    fs::write(
        l0_src.join("workspace/service/secret_l0.key"),
        b"MUST_BE_DELETED_BY_L1",
    )
    .unwrap();
    fs::write(
        l0_src.join("workspace/service/cross_run_obsolete.txt"),
        b"MUST_BE_DELETED_ACROSS_COMPACTION_RUNS_BY_L3",
    )
    .unwrap();
    fs::write(l0_src.join("etc/legacy.d/old_a.conf"), b"legacy_a").unwrap();
    fs::write(l0_src.join("etc/legacy.d/old_b.conf"), b"legacy_b").unwrap();

    // 320 KiB deterministic binary spanning two 256 KiB EROFS `--blobdev` chunks.
    let weights_bytes: Vec<u8> = (0..327_680usize)
        .map(|i| ((i.wrapping_mul(73).wrapping_add(19)) % 251) as u8)
        .collect();
    fs::write(l0_src.join("workspace/service/weights.bin"), &weights_bytes).unwrap();

    let l0_tar = work.path().join("l0.tar");
    create_tar_archive(&l0_src, &l0_tar, "none");
    let (l0_digest, l0_size) = move_file_to_oci_blob(&oci_layout, &l0_tar);

    let l1_src = work.path().join("l1_src");
    fs::create_dir_all(l1_src.join("workspace/service")).unwrap();
    fs::write(
        l1_src.join("workspace/service/config.json"),
        b"{\"version\":2,\"patched\":true}\n",
    )
    .unwrap();
    fs::write(l1_src.join("workspace/service/.wh.secret_l0.key"), b"").unwrap();
    fs::write(
        l1_src.join("workspace/service/added_l1.txt"),
        b"added_by_l1\n",
    )
    .unwrap();
    let l1_tgz = work.path().join("l1.tar.gz");
    create_tar_archive(&l1_src, &l1_tgz, "gzip");
    let (l1_digest, l1_size) = move_file_to_oci_blob(&oci_layout, &l1_tgz);

    // Layer 2 (~1.2 MiB) pushes `L0 + L1 + L2` past the 3.3 MB compaction threshold, splitting
    // `[L0, L1]` into `part-0` and `[L2, L3]` into `part-1`.
    let l2_src = work.path().join("l2_src");
    fs::create_dir_all(l2_src.join("etc/legacy.d")).unwrap();
    fs::create_dir_all(l2_src.join("workspace/service")).unwrap();
    fs::write(l2_src.join("etc/legacy.d/.wh..wh..opq"), b"").unwrap();
    fs::write(l2_src.join("etc/legacy.d/fresh_v3.conf"), b"opaque_v3_ok\n").unwrap();
    let l2_pad = vec![b'Z'; 1_200_000];
    fs::write(l2_src.join("workspace/service/zstd_asset.dat"), &l2_pad).unwrap();
    let l2_tzst = work.path().join("l2.tar.zst");
    create_tar_archive(&l2_src, &l2_tzst, "zstd");
    let (l2_digest, l2_size) = move_file_to_oci_blob(&oci_layout, &l2_tzst);

    let l3_src = work.path().join("l3_src");
    fs::create_dir_all(l3_src.join("workspace/service")).unwrap();
    fs::write(
        l3_src.join("workspace/service/.wh.cross_run_obsolete.txt"),
        b"",
    )
    .unwrap();
    fs::write(
        l3_src.join("workspace/service/ready_l3.txt"),
        b"all_4_layers_ready\n",
    )
    .unwrap();
    let l3_tgz = work.path().join("l3.tar.gz");
    create_tar_archive(&l3_src, &l3_tgz, "gzip");
    let (l3_digest, l3_size) = move_file_to_oci_blob(&oci_layout, &l3_tgz);

    let config_json = serde_json::to_vec_pretty(&json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "User": "1000:1000",
            "WorkingDir": "/workspace/service",
            "Env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "APP_ENV=oci_production",
                "MODEL_REV=r42"
            ],
            "Entrypoint": ["/bin/sh"],
            "Cmd": ["-c", "cat ready_l3.txt"]
        }
    }))
    .unwrap();
    let (cfg_digest, cfg_size) = write_oci_blob(&oci_layout, &config_json);

    let img_manifest_bytes = serde_json::to_vec_pretty(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_digest,
            "size": cfg_size
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": l0_digest,
                "size": l0_size
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": l1_digest,
                "size": l1_size
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                "digest": l2_digest,
                "size": l2_size
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": l3_digest,
                "size": l3_size
            }
        ]
    }))
    .unwrap();
    let (manifest_digest, manifest_size) = write_oci_blob(&oci_layout, &img_manifest_bytes);

    let nested_index_bytes = serde_json::to_vec_pretty(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": manifest_size,
                "platform": { "architecture": "amd64", "os": "linux" }
            }
        ]
    }))
    .unwrap();
    let (nested_idx_digest, nested_idx_size) = write_oci_blob(&oci_layout, &nested_index_bytes);

    let top_index = json!({
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": nested_idx_digest,
                "size": nested_idx_size,
                "annotations": {
                    "org.opencontainers.image.ref.name": "demo/service:v4"
                }
            }
        ]
    });
    fs::write(
        oci_layout.join("index.json"),
        serde_json::to_vec_pretty(&top_index).unwrap(),
    )
    .unwrap();

    let erofs_out_dir = work.path().join("oci_erofs_out");
    let manifest_json_path = erofs_out_dir.join("imported-service.json");
    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_stratabox-daemon"));

    let cli_out = Command::new(&daemon_bin)
        .args([
            "layer",
            "import-oci",
            "--source",
            &oci_layout.to_string_lossy(),
            "--output-dir",
            &erofs_out_dir.to_string_lossy(),
            "--layer-id",
            "oci/demo-service:v4",
            "--image-ref",
            "demo/service:v4",
            "--multi-device",
            "--chunk-size",
            "262144",
            "--threshold-bytes",
            "3300000",
            "--manifest-out",
            &manifest_json_path.to_string_lossy(),
        ])
        .output()
        .expect("execute stratabox-daemon layer import-oci");
    assert!(
        cli_out.status.success(),
        "stratabox-daemon layer import-oci failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );

    let static_agent = ensure_static_agent_binary(None, false).unwrap();
    let mut edge_cfg = EdgeNodeConfig::new_ephemeral("edge-oci");
    edge_cfg.work_dir = work.path().join("edge_oci_work");
    edge_cfg.bootstrap_default_base = false;
    edge_cfg.enable_container_veth = false;
    edge_cfg.warm_python_workers = 0;
    edge_cfg.agent_binary_path = Some(static_agent);

    let mut edge = RunningEdgeNode::start(edge_cfg).await.unwrap();
    let (manifest, base_rec): (OciImportManifest, _) =
        register_oci_import_manifest_file(edge.storage(), &manifest_json_path)
            .expect("register OCI import manifest");

    assert_eq!(manifest.input_layer_count, 4);
    assert!(manifest.multi_device);
    assert_eq!(
        manifest.compacted_layers.len(),
        2,
        "expected 4 OCI layers compacted into 2 runs, got {:?}",
        manifest.compacted_layers
    );
    assert_eq!(manifest.compacted_layers[0].merged_oci_digests.len(), 2);
    assert_eq!(manifest.compacted_layers[1].merged_oci_digests.len(), 2);
    for c in &manifest.compacted_layers {
        assert!(c.erofs_path.is_file(), "missing {}", c.erofs_path.display());
        let bp = c
            .blob_path
            .as_ref()
            .expect("multi_device must emit blob_path");
        assert!(bp.is_file(), "missing blobdev {}", bp.display());
        assert!(c.blob_size_bytes > 0);
    }
    assert!(matches!(
        base_rec.backing,
        LayerBacking::CompositeStack { .. }
    ));

    assert_eq!(
        manifest.config.working_dir.as_deref(),
        Some("/workspace/service")
    );
    assert_eq!(manifest.config.user.as_deref(), Some("1000:1000"));
    assert_eq!(
        manifest.config.env.get("APP_ENV").map(String::as_str),
        Some("oci_production")
    );
    assert_eq!(
        manifest.config.env.get("MODEL_REV").map(String::as_str),
        Some("r42")
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let endpoint = edge.endpoint().to_string();
    let mut create_req = manifest.to_create_sandbox_request();
    create_req.memory_limit_mb = 256;
    create_req.cpu_cores_limit = 2;

    let sbx: SandboxInfo = client
        .post(format!("{endpoint}/v1/edge/sandboxes"))
        .json(&create_req)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = sbx.sandbox_id.to_string();

    let exec_verify: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{sid}/exec"))
        .json(&ExecRequest {
            cmd: "pwd && \
                  echo UID=$(id -u):GID=$(id -g) && \
                  echo ENV=$APP_ENV:$MODEL_REV && \
                  cat keep.txt && \
                  cat config.json && \
                  cat added_l1.txt && \
                  cat ready_l3.txt && \
                  cat /etc/legacy.d/fresh_v3.conf && \
                  test ! -e secret_l0.key && \
                  test ! -e cross_run_obsolete.txt && \
                  test ! -e /etc/legacy.d/old_a.conf && \
                  test ! -e /etc/legacy.d/old_b.conf && \
                  test ! -e /lib/x86_64-linux-gnu/libc.so.6 && \
                  echo WHITEOUTS_VERIFIED"
                .into(),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        exec_verify.exit_code, 0,
        "OCI container verification failed:\nstdout={}\nstderr={}",
        exec_verify.stdout, exec_verify.stderr
    );
    assert!(exec_verify.stdout.contains("/workspace/service"));
    assert!(exec_verify.stdout.contains("UID=1000:GID=1000"));
    assert!(exec_verify.stdout.contains("ENV=oci_production:r42"));
    assert!(exec_verify.stdout.contains("from_layer_0"));
    assert!(exec_verify
        .stdout
        .contains("{\"version\":2,\"patched\":true}"));
    assert!(exec_verify.stdout.contains("added_by_l1"));
    assert!(exec_verify.stdout.contains("all_4_layers_ready"));
    assert!(exec_verify.stdout.contains("opaque_v3_ok"));
    assert!(exec_verify.stdout.contains("WHITEOUTS_VERIFIED"));

    let weights_read: FileReadResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{sid}/files/read"))
        .json(&FileReadRequest {
            path: "/workspace/service/weights.bin".into(),
            offset: None,
            max_bytes: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(weights_read.decode_bytes().unwrap(), weights_bytes);

    for vanished in [
        "/workspace/service/secret_l0.key",
        "/workspace/service/cross_run_obsolete.txt",
        "/etc/legacy.d/old_a.conf",
    ] {
        let st: FileStatResponse = client
            .post(format!("{endpoint}/v1/edge/sandboxes/{sid}/files/stat"))
            .json(&FileStatRequest {
                path: vanished.into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !st.exists,
            "whiteout-deleted path '{vanished}' must not exist"
        );
    }

    let _: StopSandboxResponse = client
        .delete(format!("{endpoint}/v1/edge/sandboxes/{sid}"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    edge.shutdown().await;
    cleanup_process_bootstrap_cache();
    assert_no_leaked_mounts(&tag_token);
}

#[tokio::test]
async fn docker_save_tarball_and_local_docker_daemon_export_import() {
    let work = Ext4TestDir::new("stratabox-docker-save-test");
    if !common::host_trusted_xattr_available(work.path()) {
        eprintln!("skipping docker_save_tarball E2E test: host trusted.overlay.opaque xattr unavailable");
        return;
    }
    let tag_token = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let ds_stage = work.path().join("docker_save_stage");
    fs::create_dir_all(ds_stage.join("layer_a")).unwrap();
    fs::create_dir_all(ds_stage.join("layer_b")).unwrap();

    let la_tree = work.path().join("la_tree");
    fs::create_dir_all(la_tree.join("app/sub")).unwrap();
    fs::write(la_tree.join("app/keep.txt"), b"docker_save_l0").unwrap();
    fs::write(la_tree.join("app/remove_me.txt"), b"gone").unwrap();
    fs::write(la_tree.join("app/sub/stale.txt"), b"stale").unwrap();
    create_tar_archive(&la_tree, &ds_stage.join("layer_a/layer.tar"), "none");

    let lb_tree = work.path().join("lb_tree");
    fs::create_dir_all(lb_tree.join("app/sub")).unwrap();
    fs::write(lb_tree.join("app/.wh.remove_me.txt"), b"").unwrap();
    fs::write(lb_tree.join("app/sub/.wh..wh..opq"), b"").unwrap();
    fs::write(lb_tree.join("app/sub/clean.txt"), b"clean_after_opq").unwrap();
    create_tar_archive(&lb_tree, &ds_stage.join("layer_b/layer.tar"), "none");

    fs::write(
        ds_stage.join("img_config.json"),
        serde_json::to_vec_pretty(&json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["DOCKER_SAVE_VAR=yes_1"],
                "WorkingDir": "/app"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        ds_stage.join("manifest.json"),
        serde_json::to_vec_pretty(&json!([
            {
                "Config": "img_config.json",
                "RepoTags": ["local/docker-saved:v1"],
                "Layers": ["layer_a/layer.tar", "layer_b/layer.tar"]
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    let docker_save_tgz = work.path().join("docker-saved.tar.gz");
    create_tar_archive(&ds_stage, &docker_save_tgz, "gzip");

    let provider = LinuxStorageProvider::new(work.path().join("storage_root")).unwrap();
    let mut opts = OciImportOptions::new(
        docker_save_tgz.to_string_lossy().to_string(),
        work.path().join("ds_out"),
        "oci/docker-saved:v1",
    );
    opts.image_ref = Some("local/docker-saved:v1".into());
    let ds_manifest = import_oci_image(&opts).expect("import docker save tarball");
    assert_eq!(ds_manifest.input_layer_count, 2);
    assert_eq!(ds_manifest.compacted_layers.len(), 1);
    assert_eq!(
        ds_manifest
            .config
            .env
            .get("DOCKER_SAVE_VAR")
            .map(String::as_str),
        Some("yes_1")
    );

    register_oci_import_manifest(&provider, &ds_manifest).unwrap();
    let sbx_a = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
    let rootfs_a = provider
        .prepare_rootfs(&RootfsSpec {
            sandbox_id: sbx_a.clone(),
            backend: BackendKind::Container,
            base_layer: Some("oci/docker-saved:v1".into()),
            workspace_layers: vec![],
            toolkit_layers: vec![],
            scratch_quota_mb: None,
            enable_docker_disk: false,
        })
        .await
        .unwrap();

    assert_eq!(
        fs::read_to_string(rootfs_a.merged_dir.join("app/keep.txt")).unwrap(),
        "docker_save_l0"
    );
    assert_eq!(
        fs::read_to_string(rootfs_a.merged_dir.join("app/sub/clean.txt")).unwrap(),
        "clean_after_opq"
    );
    assert!(!rootfs_a.merged_dir.join("app/remove_me.txt").exists());
    assert!(!rootfs_a.merged_dir.join("app/sub/stale.txt").exists());
    provider.cleanup_rootfs(&sbx_a, &rootfs_a).await.unwrap();

    let docker_ok = Command::new("docker")
        .arg("info")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if docker_ok {
        let temp_tag = format!(
            "stratabox-oci-cli-probe:{}",
            &Uuid::new_v4().simple().to_string()[..10]
        );
        let _docker_guard = DockerTempImageGuard {
            tag: temp_tag.clone(),
        };

        let mini_tar = work.path().join("docker_import_seed.tar");
        let seed_dir = work.path().join("docker_seed_dir");
        fs::create_dir_all(seed_dir.join("etc")).unwrap();
        fs::write(
            seed_dir.join("etc/from_docker_cli"),
            b"live_docker_daemon_ok",
        )
        .unwrap();
        create_tar_archive(&seed_dir, &mini_tar, "none");

        let imp_out = Command::new("docker")
            .args([
                "import",
                "--change",
                "ENV FROM_DOCKER_CLI=verified",
                "--change",
                "WORKDIR /etc",
            ])
            .arg(&mini_tar)
            .arg(&temp_tag)
            .output()
            .expect("docker import temp image");
        assert!(
            imp_out.status.success(),
            "docker import failed: {}",
            String::from_utf8_lossy(&imp_out.stderr)
        );

        let mut cli_opts = OciImportOptions::new(
            format!("docker:{temp_tag}"),
            work.path().join("docker_cli_out"),
            "oci/live-docker:v1",
        );
        cli_opts.multi_device = true;
        let live_manifest = import_oci_image(&cli_opts).expect("import docker:<image_ref>");
        assert_eq!(
            live_manifest
                .config
                .env
                .get("FROM_DOCKER_CLI")
                .map(String::as_str),
            Some("verified")
        );
        assert_eq!(live_manifest.config.working_dir.as_deref(), Some("/etc"));

        register_oci_import_manifest(&provider, &live_manifest).unwrap();
        let sbx_b = SandboxId::generate("edge-01", BackendKind::Container).unwrap();
        let rootfs_b = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_b.clone(),
                backend: BackendKind::Container,
                base_layer: Some("oci/live-docker:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: None,
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        assert_eq!(
            fs::read_to_string(rootfs_b.merged_dir.join("etc/from_docker_cli")).unwrap(),
            "live_docker_daemon_ok"
        );
        provider.cleanup_rootfs(&sbx_b, &rootfs_b).await.unwrap();
    }

    drop(provider);
    assert_no_leaked_mounts(&tag_token);
}
