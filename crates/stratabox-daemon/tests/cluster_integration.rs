//! Full-stack cluster integration tests for `RunningCluster`, EROFS layer build/compaction,
//! stateless `ControlPlane` mid-session restart, `pack_diff` cross-edge sync, and `MicroVm`
//! pause/auto-resume.

mod common;

use common::http_client;
use std::collections::BTreeMap;
use std::fs;
use stratabox_daemon::fs_atomic::default_writable_work_base_dir;
use stratabox_daemon::{
    build_erofs_layer, cleanup_process_bootstrap_cache, compact_layer_specs, ClusterConfig,
    RunningCluster,
};
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, ExecRequest, ExecResponse, FleetSnapshot,
    FnCallInvokeRequest, FnCallInvokeResponse, GpuMode, LayerKind, PackDiffRequest,
    PackDiffResponse, PauseResponse, SandboxInfo, SandboxState, StopSandboxResponse,
};
use uuid::Uuid;

#[test]
fn layer_cli_build_and_offline_compaction_preserve_whiteouts() {
    let work = default_writable_work_base_dir().join(format!(
        "stratabox-daemon-layer-test-{}",
        Uuid::new_v4().simple()
    ));
    let l1 = work.join("l1");
    let l2 = work.join("l2");
    let out_dir = work.join("out");
    fs::create_dir_all(&l1).unwrap();
    fs::create_dir_all(&l2).unwrap();

    fs::write(l1.join("keep.txt"), b"from_layer_1").unwrap();
    fs::write(l1.join("obsolete.txt"), b"must_be_deleted").unwrap();
    fs::write(l2.join(".wh.obsolete.txt"), b"").unwrap();
    fs::write(l2.join("added.txt"), b"from_layer_2").unwrap();

    let single_erofs = work.join("single.erofs");
    let built = build_erofs_layer(&l1, &single_erofs, None, 262_144).unwrap();
    assert!(built.image_size_bytes > 0);
    assert!(single_erofs.is_file());

    let compacted = compact_layer_specs(
        &out_dir,
        3 * 1024 * 1024 * 1024,
        &[
            format!("base/l1={}", l1.display()),
            format!("base/l2={}", l2.display()),
        ],
    )
    .unwrap();
    assert_eq!(compacted.len(), 1);
    assert_eq!(compacted[0].merged_layer_ids, vec!["base/l1", "base/l2"]);
    assert!(compacted[0].erofs_path.is_file());

    let _ = fs::remove_dir_all(&work);
}

#[tokio::test]
async fn full_cluster_all_backends_stateless_restart_and_pack_diff_sync() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping full_cluster_all_backends test: host cgroup/mountns unavailable");
        return;
    }
    let cfg = ClusterConfig::multi_edge_ephemeral(2, true);
    let work_dir = cfg.work_dir.clone();
    let mut cluster = RunningCluster::start(cfg)
        .await
        .expect("start RunningCluster");
    let base_url = cluster.endpoint().to_string();
    let client = http_client(cluster.root_token());

    let src_ws = work_dir.join("test_ws_src");
    let src_tk = work_dir.join("test_tk_src");
    fs::create_dir_all(src_ws.join("workspace")).unwrap();
    fs::write(src_ws.join("workspace/hello.txt"), b"ws_layer_ok\n").unwrap();
    fs::create_dir_all(src_tk.join("opt/tk")).unwrap();
    fs::write(src_tk.join("opt/tk/tool.py"), b"print('TK_PY_OK')\n").unwrap();

    cluster
        .import_directory_layer("ws/demo:v1", LayerKind::Workspace, &src_ws)
        .unwrap();
    cluster
        .import_directory_layer("tk/demo:v1", LayerKind::Toolkit, &src_tk)
        .unwrap();

    let fn_resp: FnCallInvokeResponse = client
        .post(format!("{base_url}/v1/fncall/invoke"))
        .json(&FnCallInvokeRequest {
            language: "python".into(),
            code: "print(21 * 2)".into(),
            files: BTreeMap::new(),
            files_b64: BTreeMap::new(),
            compile_cmd: None,
            run_cmd: None,
            stdin: None,
            use_warm_python: true,
            gpu_mode: GpuMode::None,
            timeout_ms: 5_000,
            max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
            project_id: None,
            task_id: Some("rust-e2e".into()),
            env: BTreeMap::new(),
            return_workspace_files: false,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fn_resp.exit_code, 0);
    assert_eq!(fn_resp.stdout.trim(), "42");
    assert!(fn_resp.warm_hit);

    let ctr: SandboxInfo = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            workspace_layers: vec!["ws/demo:v1".into()],
            toolkit_layers: vec!["tk/demo:v1".into()],
            memory_limit_mb: 512,
            cpu_cores_limit: 2,
            task_id: Some("restart-check".into()),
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
    let ctr_id = ctr.sandbox_id.to_string();
    assert!(SandboxId::extract_edge_id(&ctr_id).is_ok());

    let exec1: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
        .json(&ExecRequest {
            session_id: "s1".into(),
            cmd: "cd /workspace && export KEEP_ALIVE=survived_restart && cat /workspace/hello.txt && python3 /opt/tk/tool.py".into(),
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
    assert_eq!(exec1.exit_code, 0, "stderr: {}", exec1.stderr);
    assert!(exec1.stdout.contains("ws_layer_ok"));
    assert!(exec1.stdout.contains("TK_PY_OK"));

    assert_eq!(
        cluster
            .control_plane()
            .apiserver
            .resting_sandbox_state_len(),
        0
    );
    cluster
        .restart_control_plane()
        .await
        .expect("restart stateless ControlPlane");

    let exec_after_restart: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/exec"))
        .json(&ExecRequest {
            session_id: "s1".into(),
            cmd: "pwd && echo $KEEP_ALIVE && echo BUILT_ARTIFACT > /workspace/built.txt && echo SECRET_KEY > /tmp/leak_key".into(),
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
    assert_eq!(exec_after_restart.exit_code, 0);
    assert!(exec_after_restart.stdout.contains("/workspace"));
    assert!(exec_after_restart.stdout.contains("survived_restart"));

    let fleet: FleetSnapshot = client
        .get(format!("{base_url}/v1/watcher/fleet"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fleet.edges.len(), 3);
    assert!(fleet.edges.iter().any(|e| e.active_sandboxes >= 1));

    let packed: PackDiffResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr_id}/pack_diff"))
        .json(&PackDiffRequest {
            layer_kind: LayerKind::Workspace,
            layer_id: Some("ws/packed-from-ctr:v1".into()),
            scrub_paths: vec!["/tmp/leak_key".into()],
            scrub_builder_uid: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(packed.scrubbed_entries >= 1);

    let ctr2: SandboxInfo = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("base:default".into()),
            workspace_layers: vec![packed.layer_id.clone()],
            memory_limit_mb: 512,
            cpu_cores_limit: 1,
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
    let ctr2_id = ctr2.sandbox_id.to_string();
    let verify_pack: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{ctr2_id}/exec"))
        .json(&ExecRequest {
            cmd: "cat /workspace/built.txt && (test ! -e /tmp/leak_key && echo SCRUBBED_CLEAN)"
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
    assert!(verify_pack.stdout.contains("BUILT_ARTIFACT"));
    assert!(verify_pack.stdout.contains("SCRUBBED_CLEAN"));

    let uvm: SandboxInfo = client
        .post(format!("{base_url}/v1/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            base_layer: Some("base:microvm".into()),
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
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
    let uvm_id = uvm.sandbox_id.to_string();
    let uvm_exec1: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{uvm_id}/exec"))
        .json(&ExecRequest {
            cmd: "echo FC_STATE_88 > /tmp/uvm_state && uname -s".into(),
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
    assert_eq!(uvm_exec1.exit_code, 0);

    let uvm_pause: PauseResponse = client
        .post(format!("{base_url}/v1/sandboxes/{uvm_id}/pause"))
        .body("{}")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uvm_pause.state, SandboxState::Paused);
    assert!(uvm_pause.reclaimed_bytes > 0);

    let uvm_autoresumed: ExecResponse = client
        .post(format!("{base_url}/v1/sandboxes/{uvm_id}/exec"))
        .json(&ExecRequest {
            cmd: "cat /tmp/uvm_state".into(),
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
    assert_eq!(uvm_autoresumed.stdout.trim(), "FC_STATE_88");

    for id in [&ctr_id, &ctr2_id, &uvm_id] {
        let stop_resp: StopSandboxResponse = client
            .delete(format!("{base_url}/v1/sandboxes/{id}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(stop_resp.state, SandboxState::Stopped);
    }

    cluster.shutdown().await;
    cleanup_process_bootstrap_cache();

    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !mounts.contains(&work_dir.to_string_lossy().to_string()),
        "leaked mount for {}",
        work_dir.display()
    );
}
