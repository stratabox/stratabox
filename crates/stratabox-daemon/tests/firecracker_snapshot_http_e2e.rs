//! Full End-to-End HTTP Integration Test for Firecracker v1.18.0 Jailer + Diff Snapshots +
//! UFFD Lazy Demand-Paging + Cross-Sandbox Snapshot Template Clone across `EdgeDaemon` & `ControlPlane`.
//!
//! Exercises the real production stack:
//! `reqwest HTTP -> ControlPlane ApiServer -> EdgeDaemon HTTP -> LinuxStorageProvider (EROFS + /dev/loopN OverlayBD CoW disk) -> LinuxSandboxRuntime (Jailed Firecracker + UffdServer)`.

mod common;

use reqwest::StatusCode;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use stratabox_daemon::stratabox_proto::models::{
    BackendKind, CloneSnapshotRequest, CreateSandboxRequest, CreateSnapshotRequest,
    CreateSnapshotResponse, DeleteSnapshotResponse, ExecRequest, ExecResponse,
    ListSnapshotsResponse, SandboxInfo, SnapshotInfo, SnapshotKind, SnapshotRestoreMode,
};
use stratabox_daemon::stratabox_sandbox::{
    default_firecracker_jailer_path, is_effective_root, FirecrackerJailerConfig,
    FirecrackerSnapshotConfig, JailerMode,
};
use stratabox_daemon::{ClusterConfig, RunningCluster};
use tempfile::TempDir;

fn host_has_kvm_and_jailer() -> bool {
    Path::new("/dev/kvm").exists()
        && Path::new("/usr/local/bin/firecracker").is_file()
        && default_firecracker_jailer_path().is_file()
        && is_effective_root()
}

fn count_uffd_threads() -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/task") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            fs::read_to_string(e.path().join("comm"))
                .map(|c| c.trim() == "stratabox-uffd")
                .unwrap_or(false)
        })
        .count()
}

fn mountinfo_contains(needle: &str) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

async fn http_exec(
    client: &reqwest::Client,
    endpoint: &str,
    token: &str,
    sandbox_id: &str,
    cmd: &str,
) -> ExecResponse {
    let resp = client
        .post(format!("{endpoint}/v1/sandboxes/{sandbox_id}/exec"))
        .bearer_auth(token)
        .json(&ExecRequest {
            cmd: cmd.to_string(),
            timeout_ms: 25_000,
            ..Default::default()
        })
        .send()
        .await
        .expect("POST /exec");
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "exec `{cmd}` failed ({status}): {body}"
    );
    serde_json::from_str(&body).expect("parse ExecResponse")
}

#[tokio::test]
async fn edge_and_control_plane_http_firecracker_snapshot_template_and_clone_e2e() {
    if !host_has_kvm_and_jailer() || !common::host_kernel_isolation_available() {
        eprintln!(
            "skipping daemon HTTP Firecracker snapshot E2E test: KVM/jailer/cgroup/mountns unavailable"
        );
        return;
    }

    let tmp_chroot = TempDir::new_in(stratabox_daemon::fs_atomic::default_writable_work_base_dir())
        .expect("temp chroot base");
    let chroot_base = tmp_chroot.path().join("j");
    fs::create_dir_all(&chroot_base).unwrap();

    let mut cfg = ClusterConfig::multi_edge_ephemeral(1, false);
    cfg.firecracker_jailer = FirecrackerJailerConfig {
        mode: JailerMode::Required,
        jailer_bin: default_firecracker_jailer_path(),
        chroot_base_dir: chroot_base.clone(),
        ..Default::default()
    };
    cfg.firecracker_snapshots = FirecrackerSnapshotConfig {
        enable_diff_snapshots: true,
        enable_uffd_restore: true,
        max_diff_chain_depth: 8,
        snapshot_store_dir: None,
    };

    let mut cluster = RunningCluster::start(cfg)
        .await
        .expect("start RunningCluster with jailed Firecracker + UFFD");
    let endpoint = cluster.endpoint().to_string();
    let token = cluster.root_token().to_string();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let create_resp = client
        .post(format!("{endpoint}/v1/sandboxes"))
        .bearer_auth(&token)
        .json(&CreateSandboxRequest {
            backend: BackendKind::MicroVm,
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
            ..Default::default()
        })
        .send()
        .await
        .expect("create MicroVM A");
    let create_status = create_resp.status();
    let create_body = create_resp.text().await.unwrap();
    assert_eq!(
        create_status,
        StatusCode::OK,
        "create MicroVM A failed ({create_status}): {create_body}"
    );
    let vm_a: SandboxInfo = serde_json::from_str(&create_body).unwrap();
    let id_a = vm_a.sandbox_id.to_string();

    // Write both RAM state (`/tmp/seed.txt`) and writable `/dev/loopN` disk state (`/root/disk_state.txt`).
    let seed = http_exec(
        &client,
        &endpoint,
        &token,
        &id_a,
        "echo HTTP_RAM_FULL > /tmp/seed.txt && mkdir -p /root && echo HTTP_DISK_FULL > /root/disk_state.txt && sync",
    )
    .await;
    assert_eq!(seed.exit_code, 0, "stderr={}", seed.stderr);

    let mut labels = BTreeMap::new();
    labels.insert("tier".into(), "gold".into());
    let snap1_resp = client
        .post(format!("{endpoint}/v1/sandboxes/{id_a}/snapshots"))
        .bearer_auth(&token)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("http-tpl-full".into()),
            snapshot_kind: SnapshotKind::Full,
            keep_running: true,
            labels: labels.clone(),
        })
        .send()
        .await
        .expect("POST full snapshot");
    assert_eq!(snap1_resp.status(), StatusCode::OK);
    let snap1: CreateSnapshotResponse = snap1_resp.json().await.unwrap();
    assert_eq!(snap1.snapshot.snapshot_id, "http-tpl-full");
    assert_eq!(snap1.snapshot.snapshot_kind, SnapshotKind::Full);
    assert_eq!(snap1.snapshot.parent_snapshot_id, None);
    assert_eq!(snap1.snapshot.labels, labels);

    let mut_a = http_exec(
        &client,
        &endpoint,
        &token,
        &id_a,
        "echo HTTP_RAM_DIFF > /tmp/diff_seed.txt && echo HTTP_DISK_DIFF > /root/disk_diff.txt && sync",
    )
    .await;
    assert_eq!(mut_a.exit_code, 0, "stderr={}", mut_a.stderr);

    let snap2_resp = client
        .post(format!("{endpoint}/v1/sandboxes/{id_a}/snapshots"))
        .bearer_auth(&token)
        .json(&CreateSnapshotRequest {
            snapshot_id: Some("http-tpl-diff".into()),
            snapshot_kind: SnapshotKind::Diff,
            keep_running: true,
            labels: BTreeMap::new(),
        })
        .send()
        .await
        .expect("POST diff snapshot");
    assert_eq!(snap2_resp.status(), StatusCode::OK);
    let snap2: CreateSnapshotResponse = snap2_resp.json().await.unwrap();
    assert_eq!(snap2.snapshot.snapshot_id, "http-tpl-diff");
    assert_eq!(snap2.snapshot.snapshot_kind, SnapshotKind::Diff);
    assert_eq!(
        snap2.snapshot.parent_snapshot_id.as_deref(),
        Some("http-tpl-full")
    );
    assert!(
        snap2.snapshot.dirty_bytes > 0
            && snap2.snapshot.dirty_bytes < snap2.snapshot.mem_size_bytes
    );

    let list_resp: ListSnapshotsResponse = client
        .get(format!("{endpoint}/v1/snapshots"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_resp.snapshots.len(), 2);

    let get_resp: SnapshotInfo = client
        .get(format!("{endpoint}/v1/snapshots/http-tpl-diff"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_resp.snapshot_id, "http-tpl-diff");

    let clone_b_resp = client
        .post(format!("{endpoint}/v1/snapshots/http-tpl-diff/clone"))
        .bearer_auth(&token)
        .json(&CloneSnapshotRequest {
            restore_mode: SnapshotRestoreMode::Uffd,
            ..Default::default()
        })
        .send()
        .await
        .expect("POST /v1/snapshots/http-tpl-diff/clone");
    let clone_b_status = clone_b_resp.status();
    let clone_b_body = clone_b_resp.text().await.unwrap();
    assert_eq!(
        clone_b_status,
        StatusCode::OK,
        "clone B failed ({clone_b_status}): {clone_b_body}"
    );
    let vm_b: SandboxInfo = serde_json::from_str(&clone_b_body).unwrap();
    let id_b = vm_b.sandbox_id.to_string();

    let clone_c_resp = client
        .post(format!("{endpoint}/v1/sandboxes"))
        .bearer_auth(&token)
        .json(&json!({
            "backend": "microvm",
            "from_snapshot_id": "http-tpl-diff",
            "snapshot_restore_mode": "uffd"
        }))
        .send()
        .await
        .expect("POST /v1/sandboxes with from_snapshot_id");
    let clone_c_status = clone_c_resp.status();
    let clone_c_body = clone_c_resp.text().await.unwrap();
    assert_eq!(
        clone_c_status,
        StatusCode::OK,
        "clone C failed ({clone_c_status}): {clone_c_body}"
    );
    let vm_c: SandboxInfo = serde_json::from_str(&clone_c_body).unwrap();
    let id_c = vm_c.sandbox_id.to_string();

    for (label, sid) in [("B", &id_b), ("C", &id_c)] {
        let chk = http_exec(
            &client,
            &endpoint,
            &token,
            sid,
            "echo R1=$(cat /tmp/seed.txt) R2=$(cat /tmp/diff_seed.txt) D1=$(cat /root/disk_state.txt) D2=$(cat /root/disk_diff.txt)",
        )
        .await;
        assert_eq!(chk.exit_code, 0, "{label} stderr={}", chk.stderr);
        assert_eq!(
            chk.stdout.trim(),
            "R1=HTTP_RAM_FULL R2=HTTP_RAM_DIFF D1=HTTP_DISK_FULL D2=HTTP_DISK_DIFF",
            "clone {label} missed inherited state"
        );
    }

    assert_eq!(
        http_exec(
            &client,
            &endpoint,
            &token,
            &id_a,
            "echo ISOL_A > /tmp/who && echo D_A > /root/disk_state.txt"
        )
        .await
        .exit_code,
        0
    );
    assert_eq!(
        http_exec(
            &client,
            &endpoint,
            &token,
            &id_b,
            "echo ISOL_B > /tmp/who && echo D_B > /root/disk_state.txt"
        )
        .await
        .exit_code,
        0
    );
    assert_eq!(
        http_exec(
            &client,
            &endpoint,
            &token,
            &id_c,
            "echo ISOL_C > /tmp/who && echo D_C > /root/disk_state.txt"
        )
        .await
        .exit_code,
        0
    );

    for (sid, exp) in [
        (&id_a, "ISOL_A:D_A"),
        (&id_b, "ISOL_B:D_B"),
        (&id_c, "ISOL_C:D_C"),
    ] {
        let out = http_exec(
            &client,
            &endpoint,
            &token,
            sid,
            "echo $(cat /tmp/who):$(cat /root/disk_state.txt)",
        )
        .await;
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), exp);
    }

    // Record live Firecracker PIDs and TAP interfaces before teardown to verify cleanup.
    let edge = &cluster.edges()[0];
    let mut pids = Vec::new();
    for sid in [&vm_a.sandbox_id, &vm_b.sandbox_id, &vm_c.sandbox_id] {
        if let Some(pid) = edge.runtime().firecracker_pid(sid).await {
            pids.push(pid);
        }
    }
    assert_eq!(pids.len(), 3, "expected 3 distinct live Firecracker PIDs");
    let taps: Vec<String> = [&vm_a.sandbox_id, &vm_b.sandbox_id, &vm_c.sandbox_id]
        .into_iter()
        .filter_map(|sid| edge.runtime().vm_tap_link(sid).map(|t| t.host_ifname))
        .collect();
    assert_eq!(taps.len(), 3, "expected 3 distinct host TAP devices");

    for sid in [&id_a, &id_b, &id_c] {
        let del = client
            .delete(format!("{endpoint}/v1/sandboxes/{sid}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::OK);
    }

    // Parent snapshot cannot be deleted before its diff child.
    let bad_del = client
        .delete(format!("{endpoint}/v1/snapshots/http-tpl-full"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), StatusCode::BAD_REQUEST);

    for snap_id in ["http-tpl-diff", "http-tpl-full"] {
        let del: DeleteSnapshotResponse = client
            .delete(format!("{endpoint}/v1/snapshots/{snap_id}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(del.deleted);
    }

    let empty_list: ListSnapshotsResponse = client
        .get(format!("{endpoint}/v1/snapshots"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(empty_list.snapshots.is_empty());

    cluster.shutdown().await;
    for p in pids {
        assert!(!Path::new(&format!("/proc/{p}")).exists(), "pid {p} leaked");
    }
    for t in taps {
        assert!(
            !Path::new(&format!("/sys/class/net/{t}")).exists(),
            "TAP {t} leaked"
        );
    }
    assert!(!mountinfo_contains(&chroot_base.to_string_lossy()));
    assert_eq!(count_uffd_threads(), 0, "leaked stratabox-uffd thread");
    let fc_jail_dir = chroot_base.join("firecracker");
    if fc_jail_dir.exists() {
        let leftover: Vec<_> = fs::read_dir(&fc_jail_dir).unwrap().flatten().collect();
        assert!(leftover.is_empty(), "leftover jail dirs: {leftover:?}");
    }
}
