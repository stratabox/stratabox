//! Cluster integration tests for layer CRUD via `Shared3fsStorageProvider`, `batch_write`,
//! `diff_files` whiteout detection, idle auto-pause/auto-resume, and `ps`/`rm` CLI operations.

mod common;

use common::http_client;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::Duration;
use stratabox_daemon::{cleanup_process_bootstrap_cache, ClusterConfig, RunningCluster};
use stratabox_proto::iam::{CreateProjectRequest, CreateProjectResponse, Project, ProjectQuotas};
use stratabox_proto::models::{
    BackendKind, BatchFileWriteRequest, BatchFileWriteResponse, CreateSandboxRequest,
    DeleteLayerResponse, ExecRequest, ExecResponse, FileChangeKind, FileDeleteRequest,
    FileWriteRequest, LayerInfo, LayerKind, ListLayersResponse, ListModifiedFilesResponse,
    ListSandboxesResponse, SandboxInfo, SandboxState, UploadLayerRequest,
};

#[tokio::test]
async fn dx_features_layer_crud_batch_files_idle_auto_pause_and_cli_ps_rm() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping cluster DX integration test: host cgroup/mountns unavailable");
        return;
    }
    let cfg = ClusterConfig::multi_edge_ephemeral(2, false);
    let work_dir = cfg.work_dir.clone();
    let mut cluster = RunningCluster::start(cfg)
        .await
        .expect("start 2-edge cluster for DX integration test");
    let base_url = cluster.endpoint().to_string();
    let root_token = cluster.root_token().to_string();
    let client = http_client(&root_token);

    let head_before = client
        .head(format!("{base_url}/v1/layers/ws/dx-upload:v1"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_before.status().as_u16(), 404);

    let layer_src = work_dir.join("dx_upload_src");
    fs::create_dir_all(layer_src.join("workspace")).unwrap();
    fs::write(
        layer_src.join("workspace/from_upload.txt"),
        b"hello_from_uploaded_layer\n",
    )
    .unwrap();
    fs::write(
        layer_src.join("workspace/to_modify.txt"),
        b"original_content\n",
    )
    .unwrap();
    let tar_path = work_dir.join("dx_upload.tar.gz");
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&layer_src)
        .arg(".")
        .status()
        .expect("run tar -czf");
    assert!(tar_status.success());
    let tar_bytes = fs::read(&tar_path).unwrap();

    let uploaded: LayerInfo = client
        .post(format!("{base_url}/v1/layers"))
        .json(&UploadLayerRequest::from_bytes(
            "ws/dx-upload:v1",
            LayerKind::Workspace,
            &tar_bytes,
            true,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uploaded.layer_id, "ws/dx-upload:v1");
    assert!(uploaded.size_bytes > 0);
    assert!(!uploaded.sha256.is_empty());

    let listed: ListLayersResponse = client
        .get(format!("{base_url}/v1/layers?prefix=ws/dx"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let found_layer = listed
        .layers
        .iter()
        .find(|l| l.layer_id == "ws/dx-upload:v1")
        .expect("uploaded layer visible in GET /v1/layers");
    assert_eq!(
        found_layer.edge_ids,
        vec!["edge-01".to_string(), "edge-02".to_string()],
        "both edges must see uploaded layer via shared_3fs_dir"
    );

    for path in [
        "/v1/layers/ws/dx-upload:v1",
        "/v1/layers/ws%2Fdx-upload%3Av1",
    ] {
        let h = client
            .head(format!("{base_url}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(h.status().as_u16(), 200);
        let g: LayerInfo = client
            .get(format!("{base_url}{path}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(g.layer_id, "ws/dx-upload:v1");
        assert_eq!(g.edge_ids.len(), 2);
    }

    let proj_resp: CreateProjectResponse = client
        .post(format!("{base_url}/v1/iam/projects"))
        .json(&CreateProjectRequest {
            project_id: Some("proj-dx".into()),
            name: "DX Test Project".into(),
            parent_project_id: Some("root".into()),
            permissions: None,
            quotas: ProjectQuotas {
                max_cpu_cores: 8,
                max_memory_mb: 4096,
                max_sandboxes_total: 4,
                max_sandboxes_per_backend: BTreeMap::new(),
            },
            issue_initial_token: true,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let proj_token = proj_resp.initial_token.unwrap();
    let proj_client = http_client(&proj_token);

    let sbx1: SandboxInfo = proj_client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            workspace_layers: vec!["ws/dx-upload:v1".into()],
            memory_limit_mb: 256,
            cpu_cores_limit: 1,
            project_id: Some("proj-dx".into()),
            idle_auto_pause_ms: Some(1_000),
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
    assert_eq!(sbx1.idle_auto_pause_ms, Some(1_000));

    let sbx2: SandboxInfo = proj_client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            workspace_layers: vec!["ws/dx-upload:v1".into()],
            memory_limit_mb: 256,
            cpu_cores_limit: 1,
            project_id: Some("proj-dx".into()),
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

    let tar_sub_src = work_dir.join("dx_batch_tar_src");
    fs::create_dir_all(&tar_sub_src).unwrap();
    fs::write(tar_sub_src.join("packed.py"), b"print('TAR_OK')\n").unwrap();
    let batch_tar_path = work_dir.join("dx_batch.tar.gz");
    assert!(Command::new("tar")
        .args(["-czf"])
        .arg(&batch_tar_path)
        .arg("-C")
        .arg(&tar_sub_src)
        .arg(".")
        .status()
        .unwrap()
        .success());
    let batch_tar_b64 = base64_encode_bytes(&fs::read(&batch_tar_path).unwrap());

    let bw: BatchFileWriteResponse = proj_client
        .post(format!(
            "{base_url}/v1/sandboxes/{}/files/batch_write",
            sbx2.sandbox_id
        ))
        .json(&BatchFileWriteRequest {
            files: vec![
                FileWriteRequest::from_bytes("/workspace/added_file.py", b"x = 1\n"),
                FileWriteRequest::from_bytes("/workspace/to_modify.txt", b"modified_content\n"),
            ],
            tar_b64: Some(batch_tar_b64),
            dest_dir: Some("/workspace/repo".into()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bw.files_written, 3);

    proj_client
        .post(format!(
            "{base_url}/v1/sandboxes/{}/files/delete",
            sbx2.sandbox_id
        ))
        .json(&FileDeleteRequest {
            path: "/workspace/from_upload.txt".into(),
            recursive: false,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let diff: ListModifiedFilesResponse = proj_client
        .get(format!(
            "{base_url}/v1/sandboxes/{}/diff_files",
            sbx2.sandbox_id
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        diff.files
            .iter()
            .any(|e| e.path == "/workspace/added_file.py" && e.change == FileChangeKind::Added),
        "expected added_file.py in diff: {:?}",
        diff.files
    );
    assert!(
        diff.files
            .iter()
            .any(|e| e.path == "/workspace/repo/packed.py" && e.change == FileChangeKind::Added),
        "expected repo/packed.py in diff: {:?}",
        diff.files
    );
    assert!(
        diff.files
            .iter()
            .any(|e| e.path == "/workspace/to_modify.txt" && e.change == FileChangeKind::Modified),
        "expected to_modify.txt Modified in diff: {:?}",
        diff.files
    );
    assert!(
        diff.files
            .iter()
            .any(|e| e.path == "/workspace/from_upload.txt" && e.change == FileChangeKind::Deleted),
        "expected from_upload.txt Deleted in diff: {:?}",
        diff.files
    );

    let exec_before_idle: ExecResponse = proj_client
        .post(format!("{base_url}/v1/sandboxes/{}/exec", sbx1.sandbox_id))
        .json(&ExecRequest {
            cmd: "cat /workspace/from_upload.txt".into(),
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
    assert_eq!(exec_before_idle.stdout.trim(), "hello_from_uploaded_layer");

    tokio::time::sleep(Duration::from_millis(1_600)).await;
    let refreshed_paused: SandboxInfo = proj_client
        .get(format!("{base_url}/v1/sandboxes/{}", sbx1.sandbox_id))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        refreshed_paused.state,
        SandboxState::Paused,
        "sbx1 should have been auto-paused by edge after idle_auto_pause_ms"
    );

    let exec_after_idle: ExecResponse = proj_client
        .post(format!("{base_url}/v1/sandboxes/{}/exec", sbx1.sandbox_id))
        .json(&ExecRequest {
            cmd: "echo AUTO_RESUMED_OK".into(),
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
    assert_eq!(exec_after_idle.stdout.trim(), "AUTO_RESUMED_OK");

    let refreshed_running: SandboxInfo = proj_client
        .get(format!("{base_url}/v1/sandboxes/{}", sbx1.sandbox_id))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refreshed_running.state, SandboxState::Running);

    let daemon_bin = env!("CARGO_BIN_EXE_stratabox-daemon");
    let ps_out = tokio::process::Command::new(daemon_bin)
        .args([
            "ps",
            "--endpoint",
            &base_url,
            "--token",
            &root_token,
            "--project-id",
            "proj-dx",
        ])
        .output()
        .await
        .expect("run stratabox-daemon ps");
    assert!(
        ps_out.status.success(),
        "stratabox-daemon ps failed: {}",
        String::from_utf8_lossy(&ps_out.stderr)
    );
    let ps_stdout = String::from_utf8_lossy(&ps_out.stdout);
    assert!(ps_stdout.contains("SANDBOX_ID"));
    assert!(ps_stdout.contains(sbx1.sandbox_id.as_str()));
    assert!(ps_stdout.contains(sbx2.sandbox_id.as_str()));

    let ps_json_out = tokio::process::Command::new(daemon_bin)
        .args([
            "ps",
            "--endpoint",
            &base_url,
            "--token",
            &root_token,
            "--project-id",
            "proj-dx",
            "--json",
        ])
        .output()
        .await
        .expect("run stratabox-daemon ps --json");
    assert!(ps_json_out.status.success());
    let ps_parsed: ListSandboxesResponse =
        serde_json::from_slice(&ps_json_out.stdout).expect("valid ps --json");
    assert_eq!(ps_parsed.sandboxes.len(), 2);

    let rm1 = tokio::process::Command::new(daemon_bin)
        .args([
            "rm",
            "--endpoint",
            &base_url,
            "--token",
            &root_token,
            sbx1.sandbox_id.as_str(),
        ])
        .output()
        .await
        .expect("run stratabox-daemon rm <id>");
    assert!(
        rm1.status.success(),
        "stratabox-daemon rm failed: {}",
        String::from_utf8_lossy(&rm1.stderr)
    );
    assert!(String::from_utf8_lossy(&rm1.stdout).contains(sbx1.sandbox_id.as_str()));

    let rm_force_404 = tokio::process::Command::new(daemon_bin)
        .args([
            "rm",
            "-f",
            "--endpoint",
            &base_url,
            "--token",
            &root_token,
            "stratabox-edge-01-ctr-deadbeef0000",
        ])
        .output()
        .await
        .expect("run stratabox-daemon rm -f");
    assert!(rm_force_404.status.success());

    let rm_proj = tokio::process::Command::new(daemon_bin)
        .args([
            "rm",
            "--endpoint",
            &base_url,
            "--token",
            &root_token,
            "--project-id",
            "proj-dx",
        ])
        .output()
        .await
        .expect("run stratabox-daemon rm --project-id");
    assert!(
        rm_proj.status.success(),
        "stratabox-daemon rm --project-id failed: {}",
        String::from_utf8_lossy(&rm_proj.stderr)
    );
    assert!(String::from_utf8_lossy(&rm_proj.stdout).contains(sbx2.sandbox_id.as_str()));

    let after_rm: ListSandboxesResponse = client
        .get(format!("{base_url}/v1/sandboxes?project_id=proj-dx"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(after_rm.sandboxes.is_empty());

    let proj_after: Project = client
        .get(format!("{base_url}/v1/iam/projects/proj-dx"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proj_after.self_usage.sandboxes_total, 0);
    assert_eq!(
        cluster
            .control_plane()
            .apiserver
            .resting_sandbox_state_len(),
        0
    );

    let del_layer: DeleteLayerResponse = client
        .delete(format!("{base_url}/v1/layers/ws/dx-upload:v1"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del_layer.deleted);
    assert!(!del_layer.deleted_edges.is_empty());

    let head_deleted = client
        .head(format!("{base_url}/v1/layers/ws/dx-upload:v1"))
        .send()
        .await
        .unwrap();
    assert_eq!(head_deleted.status().as_u16(), 404);

    cluster.shutdown().await;
    cleanup_process_bootstrap_cache();
}

fn base64_encode_bytes(data: &[u8]) -> String {
    UploadLayerRequest::from_bytes("tmp", LayerKind::Workspace, data, true).archive_b64
}
