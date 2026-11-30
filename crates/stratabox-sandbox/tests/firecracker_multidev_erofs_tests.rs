//! Multi-device chunked EROFS (`mkfs.erofs --blobdev=blob.erofs --chunksize=262144`) manifest
//! serialization and Firecracker `MicroVm` cold-boot, pause/resume, and snapshot clone tests.

mod common;

use common::{
    build_erofs_image, build_ext4_image, count_uffd_threads, mountinfo_contains, rpc_exec,
    writable_var_tmp_or_temp_dir, FirecrackerHarness,
};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{
    BackendKind, CreateSandboxRequest, CreateSnapshotRequest, SnapshotChunkManifest, SnapshotInfo,
    SnapshotKind, SnapshotRestoreMode,
};
use stratabox_proto::traits::{MountedRootfs, SandboxRuntime, SandboxSpawnSpec};
use stratabox_sandbox::{
    default_firecracker_jailer_path, JailerMode, SnapshotTemplateManifest, SnapshotTemplateStore,
};
use tokio::sync::Mutex;
use uuid::Uuid;

static KVM_MULTIDEV_LOCK: Mutex<()> = Mutex::const_new(());

fn build_multidev_erofs_image(src_dir: &Path, meta_img: &Path, blob_img: &Path) {
    let st = Command::new("mkfs.erofs")
        .args(["--quiet", "--chunksize=262144", "--ovlfs-strip=0"])
        .arg(format!("--blobdev={}", blob_img.display()))
        .arg(meta_img)
        .arg(src_dir)
        .status()
        .expect("run mkfs.erofs --blobdev");
    assert!(
        st.success(),
        "mkfs.erofs --blobdev={} {} failed",
        blob_img.display(),
        meta_img.display()
    );
}

fn populate_multidev_fixture_dir(src_dir: &Path) -> String {
    fs::create_dir_all(src_dir.join("etc")).unwrap();
    fs::create_dir_all(src_dir.join("opt")).unwrap();

    // Write > 6 KiB `/etc/passwd` so EROFS stores it in external chunked `--blobdev` blocks
    // rather than tail-packing inline inside `meta.erofs`.
    let mut passwd = String::from(
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n",
    );
    for uid in 1000..1220 {
        passwd.push_str(&format!(
            "sbxuser{uid}:x:{uid}:{uid}:Sandbox User {uid}:/home/sbxuser{uid}:/bin/sh\n"
        ));
    }
    assert!(passwd.len() > 6 * 1024);
    fs::write(src_dir.join("etc/passwd"), passwd.as_bytes()).unwrap();

    // Write an executable script > 8 KiB and a > 300 KiB multi-chunk payload so reading/executing
    // exercises multiple 256 KiB chunks from `device_id = 1` (`blob.erofs`).
    let mut script = String::from("#!/bin/sh\nset -eu\n");
    for idx in 0..180 {
        script.push_str(&format!("# padding-line-{idx:04}-0123456789abcdef0123456789abcdef\n"));
    }
    script.push_str("echo MULTIDEV_SCRIPT_OK\n");
    assert!(script.len() > 8 * 1024);
    let script_path = src_dir.join("opt/verify_blob.sh");
    fs::write(&script_path, script.as_bytes()).unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    let payload = "CHUNK_PAYLOAD_LINE_0123456789ABCDEF\n".repeat(9_000);
    assert!(payload.len() > 300 * 1024);
    fs::write(src_dir.join("opt/large_blob.txt"), payload.as_bytes()).unwrap();

    passwd
}

fn probe_kvm_and_cgroup_writable() -> Result<JailerMode, String> {
    if !Path::new("/dev/kvm").exists() {
        return Err("/dev/kvm is unavailable".into());
    }
    if unsafe { libc::access(c"/dev/kvm".as_ptr(), libc::R_OK | libc::W_OK) != 0 } {
        return Err("/dev/kvm is not accessible".into());
    }
    if !Path::new("/usr/local/bin/firecracker").is_file() {
        return Err("/usr/local/bin/firecracker not found".into());
    }
    if !Path::new("/usr/bin/mkfs.erofs").is_file() {
        return Err("/usr/bin/mkfs.erofs not found".into());
    }

    let probe_cg = PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-fcprobe-{}",
        &Uuid::new_v4().simple().to_string()[..10]
    ));
    if let Err(err) = fs::create_dir_all(&probe_cg) {
        return Err(format!("cgroup write access unavailable: {err}"));
    }
    let _ = fs::remove_dir(&probe_cg);

    let mode = if unsafe { libc::geteuid() == 0 } && default_firecracker_jailer_path().is_file() {
        JailerMode::Auto
    } else {
        JailerMode::Disabled
    };
    Ok(mode)
}

#[test]
fn multidev_erofs_manifest_roundtrip_and_mkfs_blobdev_build() {
    let tmp = tempfile::Builder::new()
        .prefix("sbx-multidev-unit-")
        .tempdir_in(writable_var_tmp_or_temp_dir())
        .unwrap();

    if Path::new("/usr/bin/mkfs.erofs").is_file() {
        let src_dir = tmp.path().join("src");
        let _ = populate_multidev_fixture_dir(&src_dir);
        let meta_img = tmp.path().join("meta.erofs");
        let blob_img = tmp.path().join("blob.erofs");
        build_multidev_erofs_image(&src_dir, &meta_img, &blob_img);
        assert!(fs::metadata(&meta_img).unwrap().len() > 0);
        assert!(fs::metadata(&blob_img).unwrap().len() >= 300 * 1024);
    }

    let id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let single_rf = MountedRootfs {
        sandbox_id: id.clone(),
        merged_dir: tmp.path().join("m"),
        upper_dir: tmp.path().join("u"),
        work_dir: tmp.path().join("w"),
        lower_dirs: Vec::new(),
        pmem_layer_files: vec![PathBuf::from("/layers/single.erofs")],
        pmem_layer_blobs: Vec::new(),
        writable_block_dev: None,
        docker_block_dev: None,
    };
    let single_json = serde_json::to_string(&single_rf).unwrap();
    assert!(!single_json.contains("pmem_layer_blobs"));
    let decoded_single: MountedRootfs = serde_json::from_str(&single_json).unwrap();
    assert!(decoded_single.pmem_layer_blobs.is_empty());

    let store = SnapshotTemplateStore::new(tmp.path().join("store")).unwrap();
    let tpl_dir = store.prepare_template_dir("snap-multidev-1").unwrap();
    let snap_state = tpl_dir.join("vm.snap");
    let base_mem = tpl_dir.join("base.mem");
    fs::write(&snap_state, b"state").unwrap();
    fs::write(&base_mem, vec![0u8; 4096]).unwrap();

    let tpl = SnapshotTemplateManifest {
        snapshot_id: "snap-multidev-1".into(),
        source_sandbox_id: id.to_string(),
        project_id: None,
        backend: BackendKind::MicroVm,
        snapshot_kind: "full".into(),
        parent_snapshot_id: None,
        snap_state_file: snap_state,
        base_mem_file: base_mem,
        diff_mem_files: Vec::new(),
        memory_limit_mb: 256,
        vcpus: 2,
        mem_size_bytes: 256 * 1024 * 1024,
        dirty_bytes: 4096,
        pmem_layer_files: vec![
            PathBuf::from("/layers/tk.erofs"),
            PathBuf::from("/layers/meta.erofs"),
        ],
        pmem_layer_blobs: vec![None, Some(PathBuf::from("/layers/blob.erofs"))],
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        rw_disk_template: None,
        docker_disk_template: None,
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 5252,
        created_at_ms: 1_700_000_000_000,
        labels: BTreeMap::new(),
    };
    store.save_manifest(&tpl).unwrap();
    let loaded = store.get_manifest("snap-multidev-1").unwrap();
    assert_eq!(loaded, tpl);

    let chunk_manifest = SnapshotChunkManifest {
        info: SnapshotInfo {
            snapshot_id: "snap-multidev-1".into(),
            source_sandbox_id: id,
            edge_id: "edge01".into(),
            project_id: None,
            backend: BackendKind::MicroVm,
            snapshot_kind: SnapshotKind::Full,
            parent_snapshot_id: None,
            mem_size_bytes: 256 * 1024 * 1024,
            dirty_bytes: 4096,
            memory_limit_mb: 256,
            cpu_cores_limit: 2,
            created_at_ms: 1_700_000_000_000,
            labels: BTreeMap::new(),
        },
        chunk_size: 262_144,
        vmstate_b64: String::new(),
        mem_blob_bytes: 0,
        extents: Vec::new(),
        chunks: Vec::new(),
        rw_disk: None,
        docker_disk: None,
        pmem_layer_files: vec!["/layers/tk.erofs".into(), "/layers/meta.erofs".into()],
        pmem_layer_blobs: vec![None, Some("/layers/blob.erofs".into())],
        staged_pmem_backings: Vec::new(),
        staged_ro_drive_backings: Vec::new(),
        has_tap: false,
        guest_mac: None,
        guest_ip: None,
        host_ip: None,
        vsock_port: 5252,
        upper_files_b64: BTreeMap::new(),
        lower_dirs: Vec::new(),
    };
    let cm_json = serde_json::to_string(&chunk_manifest).unwrap();
    let cm_loaded: SnapshotChunkManifest = serde_json::from_str(&cm_json).unwrap();
    assert_eq!(cm_loaded, chunk_manifest);
}

#[tokio::test]
async fn firecracker_microvm_multidev_erofs_cold_boot_pause_resume_and_snapshot_clone() {
    let _guard = KVM_MULTIDEV_LOCK.lock().await;
    let jailer_mode = match probe_kvm_and_cgroup_writable() {
        Ok(mode) => mode,
        Err(reason) => {
            eprintln!("skipping Firecracker multi-dev EROFS VM test: {reason}");
            return;
        }
    };

    let harness = FirecrackerHarness::new(jailer_mode, true, true);
    let layers_dir = harness.temp_dir.path().join("layers");
    let tk_src = layers_dir.join("tk_src");
    fs::create_dir_all(tk_src.join("opt")).unwrap();
    fs::write(tk_src.join("opt/toolkit.txt"), "SINGLE_DEV_TOOLKIT_OK\n").unwrap();
    let tk_erofs = layers_dir.join("tk.erofs");
    build_erofs_image(&tk_src, &tk_erofs);

    let base_src = layers_dir.join("base_multidev_src");
    let expected_passwd = populate_multidev_fixture_dir(&base_src);
    let base_meta = layers_dir.join("base_meta.erofs");
    let base_blob = layers_dir.join("base_blob.erofs");
    build_multidev_erofs_image(&base_src, &base_meta, &base_blob);

    let rw_disk = layers_dir.join("rw.ext4");
    build_ext4_image(&rw_disk, 24);

    let id_a = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let (mut rootfs_a, rt_a) = harness.prepare_bare_rootfs(&id_a);
    rootfs_a.pmem_layer_files = vec![tk_erofs.clone(), base_meta.clone()];
    rootfs_a.pmem_layer_blobs = vec![None, Some(base_blob.clone())];
    rootfs_a.writable_block_dev = Some(rw_disk);

    let vm_a = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: id_a.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_a,
            },
            &rootfs_a,
        )
        .await
        .expect("spawn MicroVM with multi-device chunked EROFS layer");

    // Verify reading non-inlined `/etc/passwd` (> 6 KiB), executing `/opt/verify_blob.sh` (> 8 KiB),
    // and reading `/opt/large_blob.txt` (> 300 KiB across 256 KiB chunks) all succeed without EFAULT/EIO.
    let check_a = rpc_exec(
        &harness.runtime,
        &id_a,
        &vm_a.aether_endpoint,
        "cat /opt/toolkit.txt && /opt/verify_blob.sh && \
         wc -c < /etc/passwd && grep -c '^sbxuser1219:' /etc/passwd && \
         wc -c < /opt/large_blob.txt && echo STATE_BEFORE_SNAP > /root/persist.txt && sync",
    )
    .await;
    assert_eq!(check_a.exit_code, 0, "stderr={}", check_a.stderr);
    assert!(check_a.stdout.contains("SINGLE_DEV_TOOLKIT_OK"));
    assert!(check_a.stdout.contains("MULTIDEV_SCRIPT_OK"));
    assert!(check_a.stdout.contains(&expected_passwd.len().to_string()));

    // Pause + Resume across generations must re-stage `ro_drive_backings` (`layerblob1`).
    harness.runtime.pause(&id_a).await.expect("pause VM A");
    harness.runtime.resume(&id_a).await.expect("resume VM A");

    let after_resume = rpc_exec(
        &harness.runtime,
        &id_a,
        &vm_a.aether_endpoint,
        "/opt/verify_blob.sh && tail -n 1 /opt/large_blob.txt && cat /root/persist.txt",
    )
    .await;
    assert_eq!(after_resume.exit_code, 0, "stderr={}", after_resume.stderr);
    assert!(after_resume.stdout.contains("MULTIDEV_SCRIPT_OK"));
    assert!(after_resume.stdout.contains("CHUNK_PAYLOAD_LINE_0123456789ABCDEF"));
    assert!(after_resume.stdout.contains("STATE_BEFORE_SNAP"));

    // Snapshot template capture + clone must preserve companion `pmem_layer_blobs` / `ro_drive_backings`.
    let snap = harness
        .runtime
        .create_snapshot(
            &id_a,
            &CreateSnapshotRequest {
                snapshot_id: Some("tpl-multidev-v1".into()),
                snapshot_kind: SnapshotKind::Full,
                keep_running: true,
                labels: BTreeMap::new(),
            },
        )
        .await
        .expect("create snapshot template from multi-dev MicroVM");
    assert_eq!(snap.snapshot_id, "tpl-multidev-v1");

    let id_b = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
    let rt_b = harness.temp_dir.path().join("clone_b_rt");
    let vm_b = harness
        .runtime
        .clone_from_snapshot(
            &SandboxSpawnSpec {
                sandbox_id: id_b.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::MicroVm,
                    memory_limit_mb: 256,
                    cpu_cores_limit: 2,
                    ..Default::default()
                },
                host_runtime_dir: rt_b,
            },
            "tpl-multidev-v1",
            SnapshotRestoreMode::Auto,
        )
        .await
        .expect("clone MicroVM B from multi-dev snapshot template");

    let check_b = rpc_exec(
        &harness.runtime,
        &id_b,
        &vm_b.aether_endpoint,
        "/opt/verify_blob.sh && head -n 1 /etc/passwd && wc -c < /opt/large_blob.txt && cat /root/persist.txt",
    )
    .await;
    assert_eq!(check_b.exit_code, 0, "stderr={}", check_b.stderr);
    assert!(check_b.stdout.contains("MULTIDEV_SCRIPT_OK"));
    assert!(check_b.stdout.contains("root:x:0:0:root:/root:/bin/sh"));
    assert!(check_b.stdout.contains("STATE_BEFORE_SNAP"));

    harness.runtime.stop(&id_a).await.unwrap();
    harness.runtime.stop(&id_b).await.unwrap();
    harness
        .runtime
        .delete_snapshot("tpl-multidev-v1")
        .await
        .unwrap();
    assert_eq!(count_uffd_threads(), 0);
    assert!(!mountinfo_contains(&harness.chroot_base.to_string_lossy()));
}
