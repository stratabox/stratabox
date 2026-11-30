//! End-to-end tests for glibc-independent static `stratabox-agent` execution over minimal
//! foreign BusyBox and `FROM scratch` rootfses, and automatic static musl binary selection.

mod common;

use common::{
    assert_no_leaked_mounts, create_skeleton_dirs_without_host_glibc, create_tar_archive,
    populate_minimal_foreign_busybox_rootfs, ChildProcessGuard, Ext4TestDir,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use stratabox_daemon::{
    cleanup_process_bootstrap_cache, ensure_static_agent_binary, import_oci_image,
    locate_agent_binary, EdgeNodeConfig, OciImportOptions, RunningEdgeNode,
};
use stratabox_proto::elf::{inspect_elf_linkage, is_static_elf_binary};
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, ExecRequest, ExecResponse, FileDeleteRequest,
    FileDeleteResponse, FileListRequest, FileListResponse, FileReadRequest, FileReadResponse,
    FileWriteRequest, FileWriteResponse, LayerKind, SandboxInfo, StopSandboxResponse,
};

#[tokio::test]
async fn static_stratabox_agent_zero_dynlibs_and_foreign_minimal_and_scratch_containers() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping static_stratabox_agent container E2E test: host cgroup/mountns unavailable");
        return;
    }
    let work = Ext4TestDir::new("stratabox-oci-static-test");
    let tag_token = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let static_agent =
        ensure_static_agent_binary(None, false).expect("build static stratabox-agent");
    let auto_located = locate_agent_binary(None).expect("auto-locate static stratabox-agent");
    assert!(
        is_static_elf_binary(&auto_located),
        "locate_agent_binary(None) must prefer static stratabox-agent, got {}",
        auto_located.display()
    );

    let elf_info = inspect_elf_linkage(&static_agent).expect("inspect static stratabox-agent ELF");
    assert!(elf_info.is_elf);
    assert!(elf_info.is_static, "expected static ELF, got {elf_info:?}");
    assert_eq!(elf_info.interpreter, None, "must have no PT_INTERP");
    assert!(
        elf_info.needed_libs.is_empty(),
        "must have no DT_NEEDED shared libs, got {:?}",
        elf_info.needed_libs
    );

    let file_out = Command::new("file")
        .arg(&static_agent)
        .output()
        .expect("run file on static stratabox-agent");
    let file_stdout = String::from_utf8_lossy(&file_out.stdout);
    assert!(
        file_stdout.contains("static"),
        "expected `file` output to confirm static linking, got: {file_stdout}"
    );
    assert!(
        !file_stdout.contains("interpreter"),
        "static stratabox-agent must have no ELF interpreter in `file` output: {file_stdout}"
    );

    let ldd_out = Command::new("ldd")
        .env("LC_ALL", "C")
        .arg(&static_agent)
        .output()
        .expect("run ldd on static stratabox-agent");
    let ldd_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&ldd_out.stdout),
        String::from_utf8_lossy(&ldd_out.stderr)
    );
    assert!(
        !ldd_combined.contains("libc.so") && !ldd_combined.contains("ld-linux"),
        "static stratabox-agent must have zero glibc/ld-linux dependencies in ldd, got: {ldd_combined}"
    );

    let foreign_bb_dir = work.path().join("foreign_bb_src");
    populate_minimal_foreign_busybox_rootfs(&foreign_bb_dir);

    let scratch_dir = work.path().join("foreign_scratch_src");
    create_skeleton_dirs_without_host_glibc(&scratch_dir);
    fs::write(
        scratch_dir.join("etc/scratch-banner"),
        b"PURE_FROM_SCRATCH_ROOTFS\n",
    )
    .unwrap();

    let mut edge_cfg = EdgeNodeConfig::new_ephemeral("edge-foreign");
    edge_cfg.work_dir = work.path().join("edge_work");
    edge_cfg.bootstrap_default_base = false;
    edge_cfg.enable_container_veth = false;
    edge_cfg.warm_python_workers = 0;
    edge_cfg.agent_binary_path = Some(static_agent.clone());

    let mut edge = RunningEdgeNode::start(edge_cfg)
        .await
        .expect("start RunningEdgeNode");
    edge.storage()
        .import_directory("foreign/busybox:v1", LayerKind::Base, &foreign_bb_dir)
        .expect("import foreign busybox base");
    edge.storage()
        .import_directory("foreign/scratch:v1", LayerKind::Base, &scratch_dir)
        .expect("import pure scratch base");

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let endpoint = edge.endpoint().to_string();

    let sbx_bb: SandboxInfo = client
        .post(format!("{endpoint}/v1/edge/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("foreign/busybox:v1".into()),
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
    let bb_id = sbx_bb.sandbox_id.to_string();

    let check_no_glibc: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/exec"))
        .json(&ExecRequest {
            session_id: "foreign_s1".into(),
            cmd: "test ! -e /lib/x86_64-linux-gnu/libc.so.6 && \
                  test ! -e /usr/lib/x86_64-linux-gnu/libc.so.6 && \
                  test ! -e /lib64/ld-linux-x86-64.so.2 && \
                  cd /workspace && export FOREIGN_STATE=static_musl_ok && \
                  cat /etc/os-release && echo STATE=$FOREIGN_STATE"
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
        check_no_glibc.exit_code, 0,
        "foreign container exec failed: stderr={}",
        check_no_glibc.stderr
    );
    assert!(check_no_glibc.stdout.contains("ID=foreign-minimal"));
    assert!(check_no_glibc.stdout.contains("STATE=static_musl_ok"));

    let check_stateful: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/exec"))
        .json(&ExecRequest {
            session_id: "foreign_s1".into(),
            cmd: "pwd && echo PERSISTED=$FOREIGN_STATE".into(),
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
    assert_eq!(check_stateful.exit_code, 0);
    assert!(check_stateful.stdout.contains("/workspace"));
    assert!(check_stateful.stdout.contains("PERSISTED=static_musl_ok"));

    let payload = b"binary_foreign_file_op_payload\x00\xff\x42";
    let wr: FileWriteResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/files/write"))
        .json(&FileWriteRequest::from_bytes(
            "/workspace/sub/data.bin",
            payload,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wr.bytes_written, payload.len() as u64);

    let rd: FileReadResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/files/read"))
        .json(&FileReadRequest {
            path: "/workspace/sub/data.bin".into(),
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
    assert_eq!(rd.decode_bytes().unwrap(), payload);

    let ls: FileListResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/files/list"))
        .json(&FileListRequest {
            path: "/workspace/sub".into(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ls.entries.len(), 1);
    assert_eq!(ls.entries[0].name, "data.bin");

    let del: FileDeleteResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{bb_id}/files/delete"))
        .json(&FileDeleteRequest {
            path: "/workspace/sub".into(),
            recursive: true,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del.deleted);

    let sbx_scratch: SandboxInfo = client
        .post(format!("{endpoint}/v1/edge/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("foreign/scratch:v1".into()),
            memory_limit_mb: 256,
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
    let scratch_id = sbx_scratch.sandbox_id.to_string();

    let scratch_exec1: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{scratch_id}/exec"))
        .json(&ExecRequest {
            session_id: "scratch_s1".into(),
            cmd: "test ! -e /bin/sh && test ! -e /lib/x86_64-linux-gnu/libc.so.6 && \
                  cat /etc/scratch-banner && cd /workspace && export SCRATCH_KEY=zero_deps_99 && \
                  echo $SCRATCH_KEY > created.txt && cat created.txt"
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
        scratch_exec1.exit_code, 0,
        "scratch builtin sh failed: stderr={}",
        scratch_exec1.stderr
    );
    assert!(scratch_exec1.stdout.contains("PURE_FROM_SCRATCH_ROOTFS"));
    assert!(scratch_exec1.stdout.contains("zero_deps_99"));

    let scratch_exec2: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{scratch_id}/exec"))
        .json(&ExecRequest {
            session_id: "scratch_s1".into(),
            cmd: "pwd && echo AGAIN=$SCRATCH_KEY".into(),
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
    assert_eq!(scratch_exec2.exit_code, 0);
    assert!(scratch_exec2.stdout.contains("/workspace"));
    assert!(scratch_exec2.stdout.contains("AGAIN=zero_deps_99"));

    for id in [&bb_id, &scratch_id] {
        let _: StopSandboxResponse = client
            .delete(format!("{endpoint}/v1/edge/sandboxes/{id}"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
    }

    edge.shutdown().await;
    cleanup_process_bootstrap_cache();
    assert_no_leaked_mounts(&tag_token);
}

#[tokio::test]
async fn daemon_binary_auto_detects_static_musl_agent_over_dynamic_release_sibling() {
    if !common::host_kernel_isolation_available() {
        eprintln!("skipping daemon_binary_auto_detects_static_musl_agent test: host cgroup/mountns unavailable");
        return;
    }
    let work = Ext4TestDir::new("stratabox-daemon-musl-autodetect");
    let tag_token = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let static_agent =
        ensure_static_agent_binary(None, false).expect("build static stratabox-agent");
    assert!(is_static_elf_binary(&static_agent));

    let dynamic_host_elf = ["/bin/bash", "/usr/bin/bash", "/usr/bin/env"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file() && !is_static_elf_binary(p))
        .expect("need a dynamically linked host ELF binary for regression fixture");
    let dyn_info = inspect_elf_linkage(&dynamic_host_elf).unwrap();
    assert!(
        dyn_info.is_elf && !dyn_info.is_static && dyn_info.interpreter.is_some(),
        "expected dynamic ELF fixture, got {dyn_info:?}"
    );

    let fake_target = work.path().join("target");
    let staged_daemon = fake_target.join("release/stratabox-daemon");
    let staged_dyn_agent = fake_target.join("release/stratabox-agent");
    let staged_musl_agent = fake_target.join("x86_64-unknown-linux-musl/release/stratabox-agent");
    fs::create_dir_all(staged_daemon.parent().unwrap()).unwrap();
    fs::create_dir_all(staged_musl_agent.parent().unwrap()).unwrap();

    let daemon_bin = PathBuf::from(env!("CARGO_BIN_EXE_stratabox-daemon"));
    fs::copy(&daemon_bin, &staged_daemon).unwrap();
    fs::set_permissions(&staged_daemon, fs::Permissions::from_mode(0o755)).unwrap();
    fs::copy(&dynamic_host_elf, &staged_dyn_agent).unwrap();
    fs::set_permissions(&staged_dyn_agent, fs::Permissions::from_mode(0o755)).unwrap();
    fs::copy(&static_agent, &staged_musl_agent).unwrap();
    fs::set_permissions(&staged_musl_agent, fs::Permissions::from_mode(0o755)).unwrap();

    let edge_work = work.path().join("edge_work");
    let edge_layers = edge_work.join("layers");
    fs::create_dir_all(&edge_layers).unwrap();

    let foreign_src = work.path().join("foreign_bb_tree");
    populate_minimal_foreign_busybox_rootfs(&foreign_src);
    let foreign_layer_tar = work.path().join("foreign_bb_layer.tar");
    create_tar_archive(&foreign_src, &foreign_layer_tar, "none");

    let ds_stage = work.path().join("foreign_ds");
    fs::create_dir_all(ds_stage.join("l0")).unwrap();
    fs::copy(&foreign_layer_tar, ds_stage.join("l0/layer.tar")).unwrap();
    fs::write(
        ds_stage.join("cfg.json"),
        serde_json::to_vec_pretty(&json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "WorkingDir": "/workspace" }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        ds_stage.join("manifest.json"),
        serde_json::to_vec_pretty(&json!([{
            "Config": "cfg.json",
            "RepoTags": ["foreign/musl-reg:v1"],
            "Layers": ["l0/layer.tar"]
        }]))
        .unwrap(),
    )
    .unwrap();
    let foreign_oci_tar = work.path().join("foreign_oci.tar");
    create_tar_archive(&ds_stage, &foreign_oci_tar, "none");

    let imp_opts = OciImportOptions::new(
        foreign_oci_tar.to_string_lossy().to_string(),
        &edge_layers,
        "foreign/musl-reg:v1",
    );
    import_oci_image(&imp_opts).expect("import zero-glibc foreign OCI layer");

    let ready_file = work.path().join("edge.ready.json");
    let log_file_path = work.path().join("edge.log");
    let log_file = fs::File::create(&log_file_path).unwrap();
    let log_err = log_file.try_clone().unwrap();

    let child = Command::new(&staged_daemon)
        .args([
            "edge",
            "--edge-id",
            "edge-musl-reg",
            "--listen",
            "127.0.0.1:0",
            "--work-dir",
            &edge_work.to_string_lossy(),
            "--ready-file",
            &ready_file.to_string_lossy(),
        ])
        .current_dir(work.path())
        .env_remove("STRATABOX_AGENT_BIN")
        .env_remove("CARGO_TARGET_DIR")
        .env("RUST_LOG", "info")
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err))
        .spawn()
        .expect("spawn staged target/release/stratabox-daemon");
    let mut daemon_guard = ChildProcessGuard { child };

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready_file.is_file() {
        if let Some(status) = daemon_guard.child.try_wait().unwrap() {
            let log_txt = fs::read_to_string(&log_file_path).unwrap_or_default();
            panic!("staged stratabox-daemon exited early ({status}):\n{log_txt}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for staged stratabox-daemon ready file; log:\n{}",
            fs::read_to_string(&log_file_path).unwrap_or_default()
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    let ready_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&ready_file).unwrap()).unwrap();
    let endpoint = ready_json["endpoint"].as_str().unwrap().to_string();

    let log_txt = fs::read_to_string(&log_file_path).unwrap_or_default();
    assert!(
        log_txt.contains(&staged_musl_agent.to_string_lossy().to_string()),
        "expected daemon log to select static musl binary {}, got:\n{log_txt}",
        staged_musl_agent.display()
    );
    assert!(
        !log_txt.contains(&staged_dyn_agent.to_string_lossy().to_string()),
        "daemon must not select dynamic sibling {}, log:\n{log_txt}",
        staged_dyn_agent.display()
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let sbx: SandboxInfo = client
        .post(format!("{endpoint}/v1/edge/sandboxes"))
        .json(&CreateSandboxRequest {
            backend: BackendKind::Container,
            base_layer: Some("foreign/musl-reg:v1".into()),
            memory_limit_mb: 256,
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
    let sid = sbx.sandbox_id.to_string();

    let exec_res: ExecResponse = client
        .post(format!("{endpoint}/v1/edge/sandboxes/{sid}/exec"))
        .json(&ExecRequest {
            cmd: "test ! -e /lib64/ld-linux-x86-64.so.2 && test ! -e /lib/x86_64-linux-gnu/libc.so.6 && echo STATIC_MUSL_AUTODETECT_OK".into(),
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
        exec_res.exit_code, 0,
        "foreign zero-glibc container exec failed: stderr={}",
        exec_res.stderr
    );
    assert!(exec_res.stdout.contains("STATIC_MUSL_AUTODETECT_OK"));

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

    let pid = nix::unistd::Pid::from_raw(daemon_guard.child.id() as i32);
    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
    let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if daemon_guard.child.try_wait().unwrap().is_some() {
            break;
        }
        if std::time::Instant::now() >= stop_deadline {
            let _ = daemon_guard.child.kill();
            let _ = daemon_guard.child.wait();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    drop(daemon_guard);
    assert_no_leaked_mounts(&tag_token);
}
